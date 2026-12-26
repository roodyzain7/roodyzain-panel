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
import os
import re
import shutil
import signal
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
            proc.communicate()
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
    tmp = path + ".tmp-panel"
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
                print("HTTPS https://%s/panel/ menjawab healthz (%s)."
                      % (domain, body))
                return True
        except (OSError, subprocess.TimeoutExpired):
            continue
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
    backup = path + ".bak-panel-" + time.strftime("%Y%m%d-%H%M%S")
    shutil.copy2(path, backup)
    # Backup routing lama tidak menumpuk: simpan 3 terbaru.
    try:
        folder = os.path.dirname(path) or "."
        awalan = os.path.basename(path) + ".bak-panel-"
        lama = sorted(f for f in os.listdir(folder)
                      if f.startswith(awalan))
        for f in lama[:-3] if len(lama) > 3 else []:
            try:
                os.remove(os.path.join(folder, f))
            except OSError:
                pass
    except OSError:
        pass
    return backup


def _write(path, text):
    tmp = path + ".tmp-panel"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    try:
        os.chmod(tmp, os.stat(path).st_mode & 0o7777)
    except OSError:
        pass
    os.replace(tmp, path)


def apply_nginx_panel(port):
    """HTTPS: HAProxy mode tcp menerima ssl_hello sebelum path HTTP
    terbaca, jadi acl path /panel tidak kena dan trafik jatuh ke
    nginx 18080 (404). Pasang location /panel/ di semua server nginx
    (penanda location / 404), validasi, reload selalu + cek rc."""
    if not os.path.isfile(NGINX_CFG):
        print("Config nginx tidak ditemukan: %s — routing panel "
              "tidak terpasang, panel bisa 404." % NGINX_CFG)
        return 1
    text = open(NGINX_CFG, encoding="utf-8", errors="replace").read()
    marker = "    location / {\n        return 404;\n    }"
    loc = ("    location /panel/ {\n"
           "        proxy_http_version 1.1;\n"
           "        proxy_pass http://127.0.0.1:%d;\n"
           "        proxy_set_header Host $host;\n"
           "        proxy_set_header X-Real-IP $remote_addr;\n"
           "        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n"
           "        proxy_set_header X-Forwarded-Proto https;\n"
           "        client_max_body_size 16m;\n"
           "    }\n\n" % port)
    stripped = re.sub(r"(?ms)^    location /panel/ \{.*?^    \}\n\n?",
                      "", text)
    if marker not in stripped:
        print("Penanda nginx tidak ditemukan — routing panel tidak "
              "terpasang, panel bisa 404.")
        return 1
    new = stripped.replace(marker, loc + marker)
    backup = None
    if new != text:
        backup = _backup(NGINX_CFG)
        _write(NGINX_CFG, new)
    if shutil.which("nginx"):
        try:
            r = run_pg(["nginx", "-t"], timeout=30)
        except (OSError, subprocess.TimeoutExpired) as e:
            r = None
            print("nginx -t gagal dijalankan: %s" % e)
        if r is None or r.returncode != 0:
            if backup:
                shutil.copy2(backup, NGINX_CFG)
            print("Config nginx tidak valid, rollback:\n"
                  + ((r.stdout + r.stderr) if r else ""))
            return 1
    if not reload_service("nginx"):
        if backup:
            shutil.copy2(backup, NGINX_CFG)
            reload_service("nginx")
            print("Reload nginx gagal, config dikembalikan (rollback).")
        return 1
    print("Routing nginx /panel/ terpasang%s."
          % ((" (backup: %s)" % backup) if backup else " (sudah ada)"))
    return 0


def apply_haproxy_panel(port):
    if not os.path.isfile(CFG):
        print("haproxy.cfg tidak ditemukan: %s — routing panel "
              "tidak terpasang, panel bisa 404." % CFG)
        return 1
    text = open(CFG, encoding="utf-8", errors="replace").read()
    # Normalisasi: buang acl/use/backend panel lama (port bisa basi),
    # lalu pasang ulang yang benar. Idempoten.
    stripped = re.sub(r"(?m)^\s*acl\s+is_panel\b.*\n", "", text)
    stripped = re.sub(r"(?m)^\s*use_backend\s+panel_backend\b.*\n", "",
                      stripped)
    stripped = re.sub(
        r"(?ms)^backend\s+panel_backend\b.*?(?=^(?:backend|frontend|"
        r"listen|defaults|global)\b|\Z)", "", stripped)
    if "default_backend" not in stripped:
        print("default_backend tidak ditemukan — routing panel "
              "tidak terpasang, panel bisa 404.")
        return 1
    acl = "    acl is_panel path_beg /panel\n"
    use = "    use_backend panel_backend if is_panel\n"
    backend = ("\nbackend panel_backend\n"
               "    mode http\n"
               "    server rz_panel 127.0.0.1:%d check\n" % port)
    new = re.sub(r"(?m)^(\s*default_backend\b.*)$",
                 acl + use + r"\1", stripped, count=1)
    new = new.rstrip("\n") + "\n" + backend
    backup = None
    if new != text:
        backup = _backup(CFG)
        _write(CFG, new)
    if shutil.which("haproxy"):
        try:
            r = run_pg(["haproxy", "-c", "-f", CFG], timeout=30)
        except (OSError, subprocess.TimeoutExpired) as e:
            r = None
            print("haproxy -c gagal dijalankan: %s" % e)
        if r is None or r.returncode != 0:
            if backup:
                shutil.copy2(backup, CFG)
            print("Config HAProxy tidak valid, rollback:\n"
                  + ((r.stdout + r.stderr) if r else ""))
            return 1
    if not reload_service("haproxy"):
        if backup:
            shutil.copy2(backup, CFG)
            reload_service("haproxy")
            print("Reload HAProxy gagal, config dikembalikan (rollback).")
        return 1
    print("Routing HAProxy /panel/ terpasang%s."
          % ((" (backup: %s)" % backup) if backup else " (sudah ada)"))
    return 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    keep_bootstrap = "--keep-bootstrap" in argv
    no_restart = "--no-restart" in argv
    port = effective_port()
    rc = 0
    if apply_haproxy_panel(port):
        rc = 1
    if apply_nginx_panel(port):
        rc = 1
    if rc:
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
            "sleep 2; systemctl restart roodyzain-panel; "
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
            "systemctl restart roodyzain-panel"
            % (port,
               bind_lama if re.match(r"^[0-9]+(\.[0-9]+){3}$",
                                     bind_lama)
               and bind_lama != "127.0.0.1" else "0.0.0.0",
               bind_lama if re.match(r"^[0-9]+(\.[0-9]+){3}$",
                                     bind_lama)
               and bind_lama != "127.0.0.1" else "0.0.0.0",
               ENV_FILE))
        subprocess.Popen(["bash", "-c", skrip],
                         start_new_session=True,
                         stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL)
    return 0


if __name__ == "__main__":
    sys.exit(main())
