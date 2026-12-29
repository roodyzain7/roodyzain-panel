#!/usr/bin/env python3
"""Pasang routing HAProxy+Nginx /panel/ -> panel 127.0.0.1:<port>.

Idempoten dan jujur (audit panel):
- Config divalidasi (haproxy -c / nginx -t), rollback bila tidak valid.
- Reload SELALU dijalankan (walau config tidak berubah) dan rc-nya
  dicek; reload gagal = gagal, bukan sukses diam-diam.
- Healthz panel diverifikasi SEBELUM bind bootstrap ditutup; healthz
  gagal = bind tidak disentuh (panel tetap bisa diakses IP:port).
- Jalur HTTPS domain (HAProxy->Nginx->/panel/healthz) juga
  diverifikasi sebelum bootstrap ditutup: healthz lokal lolos tapi
  https://domain/panel/ 404 = sukses palsu + admin terkunci di luar.
- Env panel dibaca/ditulis per baris (bind/port efektif dari
  panel.env, bukan substring), duplikat baris bind dibersihkan.

Mode:
  (tanpa argumen)   routing + tutup bootstrap + restart panel terjadwal
  --keep-bootstrap  routing saja, bind TIDAK ditutup, panel tidak
                    direstart (installer bahan gagal: log tetap
                    bisa dibuka, bootstrap tetap terbuka)
  --no-restart      routing + tutup bootstrap, restart panel diserahkan
                    ke pemanggil (installer: restart paling akhir
                    sesudah result/banner persisten)
"""
import fcntl
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.request

CFG = os.environ.get("RZ_HAPROXY_CFG", "/etc/haproxy/haproxy.cfg")
NGINX_CFG = os.environ.get("RZ_NGINX_CFG", "/etc/nginx/conf.d/xray.conf")
ENV_FILE = os.environ.get("RZ_PANEL_ENV", "/etc/roodyzain-panel/panel.env")


def run_pg(args, timeout=30):
    """subprocess utf-8/errors=replace; timeout bunuh process group."""
    proc = subprocess.Popen(
        args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, text=True, encoding="utf-8",
        errors="replace", start_new_session=True)
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        if proc.poll() is not None:
            # Anak sudah exit, cucu memegang pipe:
            # tutup pipe, jangan tunggu EOF cucu.
            for pipa in (proc.stdout, proc.stderr,
                         proc.stdin):
                try:
                    if pipa:
                        pipa.close()
                except OSError:
                    pass
            raise
        # Cucu yang memegang pipe tidak boleh membuat
        # communicate menunggu EOF selamanya.
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except OSError:
            pass
        try:
            proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
            try:
                proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                for pipa in (proc.stdout, proc.stderr):
                    try:
                        if pipa:
                            pipa.close()
                    except OSError:
                        pass
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    try:
                        proc.kill()
                    except OSError:
                        pass
        raise
    return subprocess.CompletedProcess(args, proc.returncode, out, err)


def parse_env_file(path):
    """Baca file env per baris: KEY=VALUE, kutip/spasi dibersihkan,
    baris komentar/kosong dilewati, nilai terakhir yang menang
    (sama perilaku systemd EnvironmentFile)."""
    env = {}
    try:
        lines = open(path, encoding="utf-8", errors="replace").readlines()
    except OSError:
        return env
    for ln in lines:
        ln = ln.strip()
        if not ln or ln.startswith("#") or "=" not in ln:
            continue
        key, val = ln.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
            val = val[1:-1]
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", key):
            env[key] = val
    return env


def effective_port():
    raw = os.environ.get("RZ_PANEL_PORT") or \
        parse_env_file(ENV_FILE).get("RZ_PANEL_PORT") or "3000"
    try:
        port = int(str(raw).strip())
    except ValueError:
        return 3000
    return port if 1 <= port <= 65535 else 3000


def set_env_bind(path, value):
    """Tulis RZ_PANEL_BIND=<value> per baris: baris bind pertama
    diganti, duplikat sesudahnya dibuang, baris lain utuh.
    Return True bila file berubah."""
    try:
        lines = open(path, encoding="utf-8",
                     errors="replace").read().splitlines(True)
    except OSError:
        return False
    out, seen = [], False
    for ln in lines:
        m = re.match(r"\s*RZ_PANEL_BIND\s*=", ln)
        if m:
            if seen:
                continue  # duplikat: buang, satu nilai efektif saja
            seen = True
            out.append("RZ_PANEL_BIND=%s\n" % value)
        else:
            out.append(ln)
    if not seen:
        out.append("RZ_PANEL_BIND=%s\n" % value)
    new = "".join(out)
    old = "".join(lines)
    if new == old:
        return False
    tmp = path + ".tmp-panel-%d" % os.getpid()
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(new)
    try:
        os.chmod(tmp, os.stat(path).st_mode & 0o7777)
    except OSError:
        pass
    os.replace(tmp, path)
    return True


def healthz_ok(port):
    """Panel menjawab healthz di 127.0.0.1:<port> (isi 'ok v...')."""
    url = os.environ.get("RZ_PANEL_HEALTHZ_URL") or \
        "http://127.0.0.1:%d/panel/healthz" % port
    try:
        req = urllib.request.Request(url,
                                     headers={"User-Agent": "rz-routing"})
        with urllib.request.urlopen(req, timeout=5) as r:
            body = r.read(200).decode("utf-8", "replace").strip()
        return body == "ok" or body.startswith("ok ")
    except Exception:
        return False


def _record_a_mismatch(domain):
    """True hanya bila record A domain TERBUKTI tidak memuat IP
    server (/etc/xray/server-ip). Resolve gagal/IP server tidak
    diketahui = False (jangan menebak NAT salah)."""
    try:
        ip_server = open(os.environ.get(
            "RZ_XRAY_SERVER_IP_FILE",
            "/etc/xray/server-ip")).read().strip()
    except OSError:
        return False
    if not re.match(r"^[0-9]+(\.[0-9]+){3}$", ip_server):
        return False
    try:
        ips = socket.gethostbyname_ex(domain)[2]
    except OSError:
        return False
    return bool(ips) and ip_server not in ips


def https_healthz_ok():
    """Panel menjawab lewat https://<domain>/panel/healthz (jalur
    yang benar-benar dipakai admin sesudah bootstrap ditutup).

    Domain dari /etc/xray/domain; dicoba resolve ke 127.0.0.1, IP
    server (/etc/xray/server-ip), lalu DNS biasa — salah satu lolos
    cukup (bind HAProxy bisa *:443 atau IP publik saja). Tanpa file
    domain (panel lama/manual) cek dilewati. RZ_PANEL_HTTPS_HEALTHZ_URL
    untuk tes mock; RZ_PANEL_SKIP_HTTPS_CHECK=1 jalan keluar manual
    bila VPS NAT membuat cek dari dalam selalu gagal padahal dari
    HP jalan."""
    wajib = os.environ.get("RZ_PANEL_REQUIRE_HTTPS_CHECK") == "1"
    if os.environ.get("RZ_PANEL_SKIP_HTTPS_CHECK") == "1" and not wajib:
        print("Cek HTTPS dilewati (RZ_PANEL_SKIP_HTTPS_CHECK=1).")
        return True
    url_env = os.environ.get("RZ_PANEL_HTTPS_HEALTHZ_URL")
    # URL healthz tes tidak boleh melewati cek HTTPS wajib
    # (instalasi bahan): override basi di env panel yang menjawab
    # ok akan menutup bootstrap padahal domain tidak jalan.
    if url_env and not wajib:
        try:
            req = urllib.request.Request(
                url_env, headers={"User-Agent": "rz-routing"})
            with urllib.request.urlopen(req, timeout=10) as r:
                body = r.read(200).decode("utf-8", "replace").strip()
            return body == "ok" or body.startswith("ok ")
        except Exception:
            return False
    domain_file = os.environ.get("RZ_XRAY_DOMAIN_FILE",
                                 "/etc/xray/domain")
    try:
        domain = open(domain_file).read().strip().lower()
    except OSError:
        if wajib:
            print("File domain %s tidak ada — cek HTTPS wajib "
                  "gagal, bind bootstrap TIDAK ditutup."
                  % domain_file)
            return False
        return True
    if not re.match(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?"
                    r"(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$", domain):
        if wajib:
            print("Domain di %s tidak valid (%s) — cek HTTPS "
                  "wajib gagal, bind bootstrap TIDAK ditutup."
                  % (domain_file, domain))
            return False
        return True
    if not shutil.which("curl"):
        if wajib:
            print("curl tidak ada — cek HTTPS wajib gagal, bind "
                  "bootstrap TIDAK ditutup.")
            return False
        print("curl tidak ada, cek HTTPS domain dilewati.")
        return True
    target = ["127.0.0.1"]
    try:
        ip = open(os.environ.get("RZ_XRAY_SERVER_IP_FILE",
                                 "/etc/xray/server-ip")).read().strip()
        if re.match(r"^[0-9]+(\.[0-9]+){3}$", ip) and ip not in target:
            target.append(ip)
    except OSError:
        pass
    lokal_ok, dns_ok = False, False
    for ip in target + [None]:
        # Tanpa -k: sertifikat domain ikut terverifikasi.
        args = ["curl", "-fsS", "--max-time", "10"]
        if ip:
            args += ["--resolve", "%s:443:%s" % (domain, ip)]
        args.append("https://%s/panel/healthz" % domain)
        try:
            r = run_pg(args, timeout=15)
            body = r.stdout.strip()
            if r.returncode == 0 and (body == "ok" or
                                      body.startswith("ok ")):
                print("HTTPS https://%s/panel/ menjawab healthz "
                      "(%s, %s)." % (domain, body,
                                     "resolve lokal" if ip
                                     else "DNS biasa"))
                if ip:
                    lokal_ok = True
                else:
                    dns_ok = True
        except (OSError, subprocess.TimeoutExpired):
            continue
    if dns_ok:
        return True
    if lokal_ok:
        # Lokal sehat tapi DNS biasa gagal: bila record A
        # terbukti menunjuk IP lain dari IP server, menutup
        # bootstrap mengunci admin (domain publik tidak ke
        # VPS ini). NAT sah (record A = IP publik server,
        # hairpin gagal) tetap boleh tutup.
        if _record_a_mismatch(domain):
            print("[PERHATIAN] HTTPS lokal menjawab tapi DNS "
                  "biasa gagal DAN record A %s tidak menunjuk "
                  "IP server ini — bind bootstrap TIDAK "
                  "ditutup. Perbaiki record A dulu." % domain)
            return False
        return True
    print("HTTPS https://%s/panel/healthz TIDAK menjawab lewat "
          "HAProxy/Nginx — bind bootstrap TIDAK ditutup. Perbaiki "
          "routing/sertifikat, atau bila dari HP sebenarnya jalan "
          "(NAT) jalankan ulang dengan RZ_PANEL_SKIP_HTTPS_CHECK=1."
          % domain)
    return False


def reload_service(name):
    """Reload service, rc dicek. Reload gagal (mis. service belum
    jalan) dicoba restart sekali; tetap gagal = False."""
    try:
        r = run_pg(["systemctl", "reload", name], timeout=30)
        if r.returncode == 0:
            return True
        print("Reload %s gagal (rc=%d): %s — coba restart..."
              % (name, r.returncode, (r.stdout + r.stderr).strip()[:200]))
        r = run_pg(["systemctl", "restart", name], timeout=60)
        if r.returncode == 0:
            return True
        print("Restart %s juga gagal (rc=%d): %s"
              % (name, r.returncode, (r.stdout + r.stderr).strip()[:200]))
    except (OSError, subprocess.TimeoutExpired) as e:
        print("Reload %s gagal: %s" % (name, e))
    return False


def _backup(path):
    backup = path + ".bak-panel-" + time.strftime("%Y%m%d-%H%M%S") \
        + "-%d" % os.getpid()
    shutil.copy2(path, backup)
    # Backup routing lama tidak menumpuk: simpan 3 terbaru,
    # backup aktif ini tidak pernah ter-prune (jam mundur).
    try:
        folder = os.path.dirname(path) or "."
        awalan = os.path.basename(path) + ".bak-panel-"
        lama = sorted(f for f in os.listdir(folder)
                      if f.startswith(awalan))
        nama_aktif = os.path.basename(backup)
        lain = [f for f in lama if f != nama_aktif]
        for f in lain[:-2] if len(lain) > 2 else []:
            try:
                os.remove(os.path.join(folder, f))
            except OSError:
                pass
    except OSError:
        pass
    return backup


def _write(path, text):
    tmp = path + ".tmp-panel-%d" % os.getpid()
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    try:
        os.chmod(tmp, os.stat(path).st_mode & 0o7777)
    except OSError:
        pass
    os.replace(tmp, path)


def _rollback_copy(backup, path):
    """copy2 rollback dijaga: gagal mengembalikan config lama
    dicatat jujur, tidak melempar exception yang menutupi
    kegagalan routing aslinya. Return True bila berhasil."""
    if not backup:
        return False
    try:
        shutil.copy2(backup, path)
        return True
    except OSError as e:
        print("Rollback %s dari %s GAGAL: %s — config di file "
              "mungkin masih versi baru yang gagal."
              % (path, backup, e))
        return False


def _mask_komentar_string(text):
    """Samarkan isi komentar (#...) dan string kutip jadi spasi
    (panjang + newline dipertahankan): location/acl di komentar
    atau string tidak dihitung sebagai config nyata, dan kurung
    di dalamnya tidak mengacaukan brace matching."""
    out = list(text)
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "#":
            while i < n and text[i] != "\n":
                out[i] = " "
                i += 1
        elif ch in "\"'":
            kutip = ch
            out[i] = " "
            i += 1
            while i < n and text[i] != kutip:
                if text[i] == "\\" and i + 1 < n:
                    out[i] = " "
                    if text[i + 1] != "\n":
                        out[i + 1] = " "
                    i += 2
                    continue
                if text[i] != "\n":
                    out[i] = " "
                i += 1
            if i < n:
                out[i] = " "
                i += 1
        else:
            i += 1
    return "".join(out)


def _blok_location(masked, path):
    """[(awal_baris, akhir_blok, indent, isi)] location <path>
    nyata (bukan komentar/string), indentasi bebas, brace
    matching. akhir_blok sesudah kurung tutup + newline."""
    hasil = []
    pola = re.compile(r"(?m)^([ \t]*)location[ \t]+"
                      r"(?:=[ \t]*)?" + re.escape(path) +
                      r"[ \t]*\{")
    for m in pola.finditer(masked):
        dalam, i = 1, m.end()
        while i < len(masked) and dalam:
            dalam += {"{": 1, "}": -1}.get(masked[i], 0)
            i += 1
        if dalam:
            continue  # kurung tidak seimbang: bukan blok utuh
        akhir = i
        if akhir < len(masked) and masked[akhir] == "\n":
            akhir += 1
        hasil.append((m.start(), akhir, m.group(1),
                      masked[m.end():i - 1]))
    return hasil


def _panel_nginx_benar(text, port):
    """Semua location /panel/ nyata berisi proxy_pass persis
    panel port ini + header X-Forwarded-Proto https +
    X-Real-IP, location = /panel redirect 301 /panel/ sama
    banyak, dan minimal satu ada."""
    masked = _mask_komentar_string(text)
    blok = _blok_location(masked, "/panel/")
    tepat = _blok_location(masked, "/panel")
    if not blok or len(tepat) != len(blok):
        return False
    for _a, _b, _indent, isi in blok:
        if not re.search(r"proxy_pass[ \t]+http://127\.0\.0\.1:%d[ \t]*;"
                         % port, isi):
            return False
        if not re.search(r"proxy_set_header[ \t]+"
                         r"X-Forwarded-Proto[ \t]+https[ \t]*;",
                         isi):
            return False
        if not re.search(r"proxy_set_header[ \t]+X-Real-IP[ \t]+"
                         r"\$remote_addr[ \t]*;", isi):
            return False
    for _a, _b, _indent, isi in tepat:
        if not re.search(r"return[ \t]+301[ \t]+/panel/[ \t]*;",
                         isi):
            return False
    return True


def apply_nginx_panel(port):
    """HTTPS: HAProxy mode tcp menerima ssl_hello sebelum path HTTP
    terbaca, jadi acl path /panel tidak kena dan trafik jatuh ke
    nginx 18080 (404). Pasang location /panel/ di semua server nginx
    (penanda location / return 404, indentasi bebas), buang blok
    /panel/ lama apa pun indentasinya (port basi/proxy salah),
    komentar tidak dihitung, validasi, reload selalu + cek rc,
    gagal = rollback backup."""
    if not os.path.isfile(NGINX_CFG):
        print("Config nginx tidak ditemukan: %s — routing panel "
              "tidak terpasang, panel bisa 404." % NGINX_CFG)
        return 1
    try:
        text = open(NGINX_CFG, encoding="utf-8",
                    errors="replace").read()
    except OSError as e:
        print("Config nginx tidak terbaca: %s" % e)
        return 1
    masked = _mask_komentar_string(text)
    marker = [(a, b, indent) for a, b, indent, isi
              in _blok_location(masked, "/")
              if re.search(r"return[ \t]+404[ \t]*;", isi)]
    if not marker:
        if _panel_nginx_benar(text, port):
            new = text  # manual benar tanpa penanda: pertahankan
        else:
            print("Penanda nginx (location / return 404) tidak "
                  "ditemukan dan location /panel/ yang benar "
                  "tidak ada — routing panel tidak terpasang, "
                  "panel bisa 404.")
            return 1
    else:
        # Buang blok /panel/ lama (semua indentasi), lalu sisipkan
        # yang benar sebelum tiap penanda location / 404.
        # Satu baris kosong sesudah blok ikut dibuang (blok hasil
        # sisipan sendiri berakhir "}\n\n"): tanpa ini tiap
        # jalan menambah baris kosong, tidak idempoten.
        potong = [(a, b + 1 if text[b:b + 1] == "\n" else b)
                  for a, b, _i, _isi
                  in _blok_location(masked, "/panel/")
                  + _blok_location(masked, "/panel")]
        sisa, pos = [], 0
        for a, b in sorted(potong):
            sisa.append(text[pos:a])
            pos = b
        sisa.append(text[pos:])
        stripped = "".join(sisa)
        masked2 = _mask_komentar_string(stripped)
        marker2 = [(a, indent) for a, _b, indent, isi
                   in _blok_location(masked2, "/")
                   if re.search(r"return[ \t]+404[ \t]*;", isi)]
        if len(marker2) != len(marker):
            print("Penanda nginx berubah saat membersihkan "
                  "location /panel/ lama — routing dibatalkan, "
                  "config tidak disentuh.")
            return 1
        bagian, pos = [], 0
        for a, indent in marker2:
            loc = ("%slocation = /panel {\n"
                   "%s    return 301 /panel/;\n"
                   "%s}\n\n"
                   "%slocation /panel/ {\n"
                   "%s    proxy_http_version 1.1;\n"
                   "%s    proxy_pass http://127.0.0.1:%d;\n"
                   "%s    proxy_set_header Host $host;\n"
                   "%s    proxy_set_header X-Real-IP $remote_addr;\n"
                   "%s    proxy_set_header X-Forwarded-For "
                   "$proxy_add_x_forwarded_for;\n"
                   "%s    proxy_set_header X-Forwarded-Proto https;\n"
                   "%s    client_max_body_size 16m;\n"
                   "%s}\n\n"
                   % (indent, indent, indent, indent, indent,
                      indent, port, indent, indent, indent,
                      indent, indent, indent))
            bagian.append(stripped[pos:a])
            bagian.append(loc)
            pos = a
        bagian.append(stripped[pos:])
        new = "".join(bagian)
        if not _panel_nginx_benar(new, port) or len(
                _blok_location(_mask_komentar_string(new),
                               "/panel/")) != len(marker) or len(
                _blok_location(_mask_komentar_string(new),
                               "/panel")) != len(marker):
            print("Verifikasi location /panel/ hasil gagal "
                  "(proxy_pass port %d) — config tidak disentuh."
                  % port)
            return 1
    backup = None
    if new != text:
        try:
            backup = _backup(NGINX_CFG)
            _write(NGINX_CFG, new)
        except OSError as e:
            print("Gagal menulis config nginx: %s" % e)
            return 1
    if shutil.which("nginx"):
        try:
            r = run_pg(["nginx", "-t"], timeout=30)
        except (OSError, subprocess.TimeoutExpired) as e:
            r = None
            print("nginx -t gagal dijalankan: %s" % e)
        if r is None or r.returncode != 0:
            _rollback_copy(backup, NGINX_CFG)
            print("Config nginx tidak valid, rollback:\n"
                  + ((r.stdout + r.stderr) if r else ""))
            return 1
    if not reload_service("nginx"):
        if backup:
            _rollback_copy(backup, NGINX_CFG)
            if not reload_service("nginx"):
                print("Reload nginx gagal dan reload sesudah "
                      "rollback juga gagal — config lama sudah "
                      "dikembalikan di file, service belum tentu "
                      "memakainya.")
            else:
                print("Reload nginx gagal, config dikembalikan "
                      "(rollback).")
        return 1
    print("Routing nginx /panel/ terpasang%s."
          % ((" (backup: %s)" % backup) if backup else " (sudah ada)"))
    return 0


_SEKSI_HAPROXY = re.compile(
    r"^\s*(global|defaults|frontend|backend|listen|resolvers|"
    r"peers|cache|program|ring|fcgi-app|http-errors|mailers|"
    r"traces)\b\s*(\S*)")


def _seksi_haproxy(lines):
    """[(jenis, nama, awal, akhir)] seksi HAProxy; baris komentar
    tidak membuka seksi."""
    seksi = []
    for idx, ln in enumerate(lines):
        if ln.lstrip().startswith("#"):
            continue
        m = _SEKSI_HAPROXY.match(ln)
        if m:
            if seksi:
                seksi[-1] = seksi[-1][:3] + (idx,)
            seksi.append((m.group(1), m.group(2), idx, len(lines)))
    return seksi


def apply_haproxy_panel(port):
    if not os.path.isfile(CFG):
        print("haproxy.cfg tidak ditemukan: %s — routing panel "
              "tidak terpasang, panel bisa 404." % CFG)
        return 1
    try:
        text = open(CFG, encoding="utf-8", errors="replace").read()
    except OSError as e:
        print("haproxy.cfg tidak terbaca: %s" % e)
        return 1
    lines = text.splitlines(True)
    # Normalisasi: buang acl/use/backend panel lama (port bisa
    # basi) dari baris nyata; komentar dibiarkan dan tidak
    # dihitung sebagai routing. Idempoten.
    buang = set()
    for jenis, nama, awal, akhir in _seksi_haproxy(lines):
        if jenis == "backend" and nama == "panel_backend":
            buang.update(range(awal, akhir))
    for idx, ln in enumerate(lines):
        isi = ln.strip()
        if not isi or isi.startswith("#"):
            continue
        if re.match(r"acl\s+is_panel\s+.*path(_beg)?\s+/panel\b",
                    isi) or re.match(
                        r"use_backend\s+panel_backend\b", isi):
            buang.add(idx)
    bersih = [ln for idx, ln in enumerate(lines) if idx not in buang]
    # Frontend target: rz_frontend bahan, atau yang default-nya
    # nginx_backend, atau satu-satunya frontend ber-default.
    # Banyak kandidat ambigu = gagal jujur, jangan pasang ACL ke
    # frontend salah (panel 404 / trafik lain nyasar).
    kandidat = []
    for jenis, nama, awal, akhir in _seksi_haproxy(bersih):
        if jenis not in ("frontend", "listen"):
            continue
        for idx in range(awal, akhir):
            m = re.match(r"^(\s*)default_backend\s+(\S+)",
                         bersih[idx])
            if m and not bersih[idx].lstrip().startswith("#"):
                kandidat.append((nama, idx, m.group(1),
                                 m.group(2)))
                break
    target = None
    for nama, idx, indent, tujuan in kandidat:
        if nama == "rz_frontend" or tujuan == "nginx_backend":
            target = (nama, idx, indent)
            break
    if target is None and len(kandidat) == 1:
        target = kandidat[0][:3]
    if target is None:
        print("Frontend HAProxy target routing panel tidak "
              "jelas (kandidat: %s) — ACL /panel tidak dipasang "
              "ke frontend tebakan, panel bisa 404."
              % (", ".join(n or "?" for n, _i, _d, _t in kandidat)
                 or "tidak ada default_backend"))
        return 1
    # Buang header X-Forwarded-Proto/X-Real-IP lama di frontend
    # target (nilai basi/palsu), lalu pasang yang benar sesuai
    # ssl_fc + IP sumber. Frontend lain tidak disentuh.
    for jenis, nama, awal, akhir in _seksi_haproxy(bersih):
        if jenis in ("frontend", "listen") and nama == target[0]:
            bersih = bersih[:awal] + [
                ln for ln in bersih[awal:akhir]
                if ln.lstrip().startswith("#") or not re.match(
                    r"\s*http-request\s+set-header\s+"
                    r"X-(Forwarded-Proto|Real-IP)\b", ln)] \
                + bersih[akhir:]
            break
    # Index default_backend bergeser sesudah pembuangan header.
    for jenis, nama, awal, akhir in _seksi_haproxy(bersih):
        if jenis in ("frontend", "listen") and nama == target[0]:
            for idx in range(awal, akhir):
                m = re.match(r"^(\s*)default_backend\s+(\S+)",
                             bersih[idx])
                if m and not bersih[idx].lstrip().startswith("#"):
                    target = (nama, idx, m.group(1))
                    break
            break
    _nama, idx_default, indent = target
    acl = "%sacl is_panel path_beg /panel\n" % indent
    use = "%suse_backend panel_backend if is_panel\n" % indent
    header = (
        "%shttp-request set-header X-Forwarded-Proto https "
        "if { ssl_fc }\n"
        "%shttp-request set-header X-Forwarded-Proto http "
        "if !{ ssl_fc }\n"
        "%shttp-request set-header X-Real-IP %%[src]\n"
        % (indent, indent, indent))
    backend = ("\nbackend panel_backend\n"
               "    mode http\n"
               "    server rz_panel 127.0.0.1:%d check\n" % port)
    baru = (bersih[:idx_default] + [header, acl, use]
            + bersih[idx_default:])
    new = "".join(baru).rstrip("\n") + "\n" + backend
    # Verifikasi hasil: tepat satu acl/use di frontend target +
    # backend panel port benar, sebelum file disentuh.
    nlines = new.splitlines(True)
    nseksi = _seksi_haproxy(nlines)
    acl_di_target = use_di_target = 0
    header_benar = False
    backend_benar = False
    for jenis, nama, awal, akhir in nseksi:
        isi_seksi = "".join(
            ln for ln in nlines[awal:akhir]
            if not ln.lstrip().startswith("#"))
        if jenis in ("frontend", "listen") and nama == _nama:
            acl_di_target += len(re.findall(
                r"(?m)^\s*acl\s+is_panel\s+.*path_beg\s+/panel\b",
                isi_seksi))
            use_di_target += len(re.findall(
                r"(?m)^\s*use_backend\s+panel_backend\b",
                isi_seksi))
            header_benar = (
                len(re.findall(
                    r"(?m)^\s*http-request\s+set-header\s+"
                    r"X-Forwarded-Proto\s+https\s+if\s+"
                    r"\{\s*ssl_fc\s*\}", isi_seksi)) == 1
                and len(re.findall(
                    r"(?m)^\s*http-request\s+set-header\s+"
                    r"X-Forwarded-Proto\s+http\s+if\s+"
                    r"!\{\s*ssl_fc\s*\}", isi_seksi)) == 1
                and len(re.findall(
                    r"(?m)^\s*http-request\s+set-header\s+"
                    r"X-Real-IP\s+%\[src\]", isi_seksi)) == 1)
        if jenis == "backend" and nama == "panel_backend":
            backend_benar = bool(re.search(
                r"(?m)^\s*server\s+\S+\s+127\.0\.0\.1:%d\b"
                % port, isi_seksi))
    if acl_di_target != 1 or use_di_target != 1 \
            or not backend_benar or not header_benar:
        print("Verifikasi routing HAProxy hasil gagal "
              "(acl=%d use=%d backend=%s header=%s) — config "
              "tidak disentuh." % (acl_di_target, use_di_target,
                                   backend_benar, header_benar))
        return 1
    backup = None
    if new != text:
        try:
            backup = _backup(CFG)
            _write(CFG, new)
        except OSError as e:
            print("Gagal menulis haproxy.cfg: %s" % e)
            return 1
    if shutil.which("haproxy"):
        try:
            r = run_pg(["haproxy", "-c", "-f", CFG], timeout=30)
        except (OSError, subprocess.TimeoutExpired) as e:
            r = None
            print("haproxy -c gagal dijalankan: %s" % e)
        if r is None or r.returncode != 0:
            _rollback_copy(backup, CFG)
            print("Config HAProxy tidak valid, rollback:\n"
                  + ((r.stdout + r.stderr) if r else ""))
            return 1
    if not reload_service("haproxy"):
        if backup:
            _rollback_copy(backup, CFG)
            if not reload_service("haproxy"):
                print("Reload HAProxy gagal dan reload sesudah "
                      "rollback juga gagal — config lama sudah "
                      "dikembalikan di file, service belum tentu "
                      "memakainya.")
            else:
                print("Reload HAProxy gagal, config dikembalikan "
                      "(rollback).")
        return 1
    print("Routing HAProxy /panel/ terpasang%s."
          % ((" (backup: %s)" % backup) if backup else " (sudah ada)"))
    return 0


def _main_routing(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    # Argumen tidak dikenal (typo --keep-bootstrap) TIDAK boleh
    # jatuh ke mode default yang menutup bootstrap + restart
    # panel; mode bertentangan juga ditolak jujur.
    tidak_dikenal = [a for a in argv
                     if a not in ("--keep-bootstrap",
                                  "--no-restart")]
    if tidak_dikenal or len(argv) != len(set(argv)) or (
            "--keep-bootstrap" in argv and "--no-restart" in argv):
        print("Argumen routing tidak valid: %s. Pakai tanpa "
              "argumen, --keep-bootstrap, atau --no-restart."
              % " ".join(argv))
        return 2
    keep_bootstrap = "--keep-bootstrap" in argv
    no_restart = "--no-restart" in argv
    port = effective_port()
    # Dua file routing satu kesatuan: snapshot dulu, satu gagal
    # = file lain yang sempat berubah dikembalikan + di-reload,
    # bukan routing setengah terpasang.
    snapshot = {}
    for path in (CFG, NGINX_CFG):
        try:
            snapshot[path] = open(path, encoding="utf-8",
                                  errors="replace").read()
        except OSError:
            snapshot[path] = None
    rc = 0
    for label, fn in (("HAProxy", apply_haproxy_panel),
                      ("Nginx", apply_nginx_panel)):
        try:
            if fn(port):
                rc = 1
        except Exception as e:
            # Exception apply_* tetap rollback snapshot di
            # bawah, bukan routing setengah terpasang.
            print("Routing %s error: %s" % (label, e))
            rc = 1
    if rc:
        for path, svc in ((CFG, "haproxy"), (NGINX_CFG, "nginx")):
            lama = snapshot[path]
            try:
                sekarang = open(path, encoding="utf-8",
                                errors="replace").read()
            except OSError:
                sekarang = None
            if lama is not None and sekarang != lama:
                try:
                    _write(path, lama)
                    if not reload_service(svc):
                        print("Rollback %s: file dikembalikan "
                              "tapi reload %s gagal." % (path, svc))
                    else:
                        print("Rollback %s ke config sebelum "
                              "routing ini." % path)
                except Exception as e:
                    print("Rollback %s gagal: %s" % (path, e))
        print("Routing panel BELUM LENGKAP — bind bootstrap tidak "
              "ditutup.")
        return 1
    if keep_bootstrap:
        print("Routing terpasang, bootstrap tetap terbuka "
              "(--keep-bootstrap).")
        return 0
    # Verifikasi panel hidup sebelum menutup akses langsungnya:
    # healthz gagal = jangan tutup bind, admin masih bisa masuk
    # lewat IP:port untuk memperbaiki.
    if not healthz_ok(port):
        print("Healthz panel 127.0.0.1:%d tidak menjawab — bind "
              "bootstrap TIDAK ditutup." % port)
        return 1
    if not https_healthz_ok():
        return 1
    if not os.path.isfile(ENV_FILE):
        # Env hilang = bind bootstrap tidak bisa ditutup; dulu
        # diam-diam sukses padahal port panel tetap terbuka.
        print("File env panel tidak ditemukan: %s — bind "
              "bootstrap TIDAK ditutup." % ENV_FILE)
        return 1
    bind_lama = parse_env_file(ENV_FILE).get("RZ_PANEL_BIND",
                                             "0.0.0.0")
    try:
        berubah = set_env_bind(ENV_FILE, "127.0.0.1")
    except OSError as e:
        print("Gagal menulis bind panel ke %s: %s — bootstrap "
              "tidak ditutup." % (ENV_FILE, e))
        return 1
    print("Bind panel dikembalikan ke 127.0.0.1." if berubah
          else "Bind panel sudah 127.0.0.1.")
    if not no_restart:
        # Restart selalu (env bisa sudah 127 tapi proses lama
        # masih bind 0.0.0.0) + watchdog: healthz harus menjawab
        # dari proses BARU (MainPID berubah; healthz proses lama
        # yang gagal direstart tidak membuktikan bootstrap
        # tertutup), gagal = bind lama dibuka lagi.
        print("Restart panel terjadwal (watchdog healthz)...")
        skrip = (
            "pid_lama=$(systemctl show -p MainPID --value "
            "roodyzain-panel 2>/dev/null || echo 0); "
            "sleep 2; timeout 120 systemctl restart roodyzain-panel; "
            "for i in $(seq 1 15); do "
            "body=$(curl -fsS --max-time 3 "
            "\"http://127.0.0.1:%d/panel/healthz\" 2>/dev/null "
            "|| true); "
            "pid_baru=$(systemctl show -p MainPID --value "
            "roodyzain-panel 2>/dev/null || echo 0); "
            "case \"$body\" in ok|\"ok \"*) "
            "if [ -n \"$pid_baru\" ] && [ \"$pid_baru\" != \"0\" ] "
            "&& [ \"$pid_baru\" != \"$pid_lama\" ]; "
            "then exit 0; fi;; esac; "
            "sleep 2; done; "
            "python3 -c \"import re,sys; p=sys.argv[1]; "
            "t=open(p).read(); "
            "t=re.sub(r'(?m)^RZ_PANEL_BIND=.*$', "
            "'RZ_PANEL_BIND=%s', t, count=1) "
            "if 'RZ_PANEL_BIND=' in t else "
            "t+'RZ_PANEL_BIND=%s\\n'; "
            "open(p+'.tmp-watchdog','w').write(t); "
            "import os; os.chmod(p+'.tmp-watchdog',0o600); "
            "os.replace(p+'.tmp-watchdog',p)\" \"%s\"; "
            "timeout 120 systemctl restart roodyzain-panel"
            % (port,
               bind_lama if re.match(r"^[0-9]+(\.[0-9]+){3}$",
                                     bind_lama)
               and bind_lama != "127.0.0.1" else "0.0.0.0",
               bind_lama if re.match(r"^[0-9]+(\.[0-9]+){3}$",
                                     bind_lama)
               and bind_lama != "127.0.0.1" else "0.0.0.0",
               ENV_FILE))
        # Spawn watchdog WAJIB dicek: dulu Popen tanpa cek —
        # spawn gagal/exited dini = bind env sudah tertutup tapi
        # proses panel lama tetap 0.0.0.0 selamanya dan rc tetap
        # 0 (sukses palsu). Gagal = bind lama dipulihkan, rc 1.
        try:
            proc = subprocess.Popen(
                ["bash", "-c", skrip], start_new_session=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL)
        except OSError as e:
            print("Watchdog restart panel gagal dijalankan (%s) "
                  "— bind bootstrap dipulihkan, panel tidak "
                  "direstart." % e)
            try:
                set_env_bind(ENV_FILE, bind_lama)
            except OSError:
                pass
            return 1
        batas = time.time() + 0.6
        while time.time() < batas and proc.poll() is None:
            time.sleep(0.05)
        if proc.poll() is not None:
            print("Watchdog restart panel exited dini (rc=%s) "
                  "— bind bootstrap dipulihkan, panel tidak "
                  "direstart." % proc.returncode)
            try:
                set_env_bind(ENV_FILE, bind_lama)
            except OSError:
                pass
            return 1
    return 0


_ROUTING_LOCK_FD = [None]


def _ambil_lock_routing():
    """Flock eksklusif routing sendiri: dua apply-panel-routing
    bersamaan tidak saling menimpa config/snapshot. Tunggu maks
    120 detik; gagal dapat lock = gagal jujur."""
    kandidat = []
    if os.environ.get("RZ_PANEL_ROUTING_LOCK"):
        kandidat.append(os.environ["RZ_PANEL_ROUTING_LOCK"])
    kandidat.append("/var/lock/roodyzain-panel-routing.lock")
    folder_env = os.path.dirname(ENV_FILE)
    if folder_env:
        kandidat.append(os.path.join(folder_env, ".routing.lock"))
    for path in kandidat:
        try:
            os.makedirs(os.path.dirname(path) or ".",
                        exist_ok=True)
            fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o644)
        except OSError:
            continue
        batas = time.time() + 120
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                _ROUTING_LOCK_FD[0] = fd
                return True
            except BlockingIOError:
                if time.time() >= batas:
                    os.close(fd)
                    print("Routing panel lain masih berjalan "
                          "(flock %s) — dibatalkan." % path)
                    return False
                time.sleep(0.2)
            except OSError:
                os.close(fd)
                break
    print("Lock routing panel tidak bisa dipegang — routing "
          "dibatalkan supaya tidak jalan tanpa lock.")
    return False


def main(argv=None):
    if not _ambil_lock_routing():
        return 1
    try:
        return _main_routing(argv)
    finally:
        if _ROUTING_LOCK_FD[0] is not None:
            try:
                fcntl.flock(_ROUTING_LOCK_FD[0], fcntl.LOCK_UN)
                os.close(_ROUTING_LOCK_FD[0])
            except OSError:
                pass
            _ROUTING_LOCK_FD[0] = None


if __name__ == "__main__":
    sys.exit(main())
