#!/usr/bin/env python3
"""ROODYZAIN Mode Panel — panel web di atas bahan ROODYZAIN sendiri.

Python stdlib saja (ringan 1 CPU/1 GB). Login password saja, sesi cookie
bertanda tangan HMAC + CSRF. Bind default 127.0.0.1:3000 di belakang
HAProxy path /panel/; mode bootstrap install-panel.sh membuka 0.0.0.0:3000
sebelum bahan terinstall, lalu routing HAProxy dipasang dan bind
dikembalikan ke 127.0.0.1 sesudah Start Installation berhasil.
Menu terminal password ROODYZAIN tetap ada — panel baca/tulis state
yang sama (/etc/xray) lewat rzstate.
"""
import hashlib
import hmac
import html
import io
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import tarfile
import threading
import time
import urllib.parse
import urllib.request
from datetime import date
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from rzstate import RzState, StateError, DOMAIN_RE, PROTOS

VERSION = "1.3.9"
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("RZ_PANEL_DATA", "/var/lib/roodyzain-panel")
STATE = RzState()
DRY_RUN = os.environ.get("RZ_PANEL_DRY_RUN") == "1" or STATE.mock


# ---------------------------------------------------------------- auth
def _secret():
    s = os.environ.get("RZ_PANEL_SECRET") or \
        os.environ.get("RZ_PANEL_PASSWORD_HASH") or \
        os.environ.get("RZ_PANEL_PASSWORD", "roodyzain-panel-dev")
    return hashlib.sha256(("rz-panel:" + s).encode()).digest()


def check_password(pw):
    stored = os.environ.get("RZ_PANEL_PASSWORD_HASH", "")
    if stored.startswith("pbkdf2$"):
        try:
            _, iters, salt, want = stored.split("$", 3)
            got = hashlib.pbkdf2_hmac("sha256", pw.encode(),
                                      bytes.fromhex(salt), int(iters)).hex()
            return hmac.compare_digest(got, want)
        except ValueError:
            return False
    plain = os.environ.get("RZ_PANEL_PASSWORD", "")
    return bool(plain) and hmac.compare_digest(pw, plain)


def make_session():
    sid = secrets.token_hex(16)
    exp = str(int(time.time()) + 7 * 24 * 3600)
    sig = hmac.new(_secret(), (sid + "." + exp).encode(),
                   hashlib.sha256).hexdigest()
    return "%s.%s.%s" % (sid, exp, sig)


def valid_session(cookie):
    try:
        sid, exp, sig = cookie.split(".", 2)
        if int(exp) < time.time():
            return None
        want = hmac.new(_secret(), (sid + "." + exp).encode(),
                        hashlib.sha256).hexdigest()
        return sid if hmac.compare_digest(sig, want) else None
    except (ValueError, AttributeError):
        return None


def csrf_token(sid):
    return hmac.new(_secret(), ("csrf:" + sid).encode(),
                    hashlib.sha256).hexdigest()[:32]


# ---------------------------------------------------------------- info
def service_status(name):
    if STATE.mock:
        return "mock"
    try:
        r = subprocess.run(["systemctl", "is-active", name],
                           timeout=3, capture_output=True, text=True)
        return r.stdout.strip() or "unknown"
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"


UDPGW_PORTS = (7100, 7200, 7300, 7400, 7500, 7600)


def udpgw_status():
    """[(port, status)] badvpn-udpgw per port (unit badvpn-<port>)."""
    return [(port, service_status("badvpn-udpgw@%d" % port))
            for port in UDPGW_PORTS]


def udpgw_row():
    sts = udpgw_status()
    aktif = [str(port) for port, st in sts if st in ("active", "mock")]
    if len(aktif) == len(sts):
        cls, text = "ok", "● Jalan " + "-".join(
            [str(UDPGW_PORTS[0]), str(UDPGW_PORTS[-1])])
    elif aktif:
        cls, text = "bad", "● Sebagian: " + ", ".join(aktif)
    else:
        cls, text = "bad", "● " + (sts[0][1] if sts else "unknown")
    return ('<div class="row"><span>UDPGW</span>'
            '<span class="%s">%s</span></div>' % (cls, esc(text)))


def ram_from_meminfo(text):
    """(used_kB, total_kB) dari /proc/meminfo.

    Terpakai = MemTotal - MemAvailable, jadi cache/buffer yang bisa
    dilepas kernel tidak dihitung terpakai. Kernel lama tanpa
    MemAvailable: pakai MemFree + Buffers + Cached.
    """
    mem = {}
    for ln in text.splitlines():
        if ":" not in ln:
            continue
        k, v = ln.split(":", 1)
        try:
            mem[k] = int(v.split()[0])  # kB
        except (ValueError, IndexError):
            continue
    total = mem["MemTotal"]
    if "MemAvailable" in mem:
        avail = mem["MemAvailable"]
    else:
        avail = (mem.get("MemFree", 0) + mem.get("Buffers", 0)
                 + mem.get("Cached", 0))
    avail = max(0, min(total, avail))
    return total - avail, total


def system_info():
    info = {"cpu_load": "-", "ram": "-", "ram_pct": 0,
            "disk": "-", "disk_pct": 0, "uptime": "-"}
    try:
        info["cpu_load"] = "%.2f" % os.getloadavg()[0]
    except OSError:
        pass
    try:
        used, total = ram_from_meminfo(open("/proc/meminfo").read())
        info["ram"] = "%d MB / %d MB" % (used // 1024, total // 1024)
        info["ram_pct"] = int(used * 100 / total) if total else 0
    except (OSError, KeyError, ValueError):
        pass
    try:
        st = os.statvfs("/")
        total = st.f_blocks * st.f_frsize
        free = st.f_bavail * st.f_frsize
        info["disk"] = "%.1f / %.1f GB" % ((total - free) / 1e9, total / 1e9)
        info["disk_pct"] = int((total - free) * 100 / total) if total else 0
    except OSError:
        pass
    try:
        up = int(float(open("/proc/uptime").read().split()[0]))
        info["uptime"] = "%d hari %d jam %d menit" % (up // 86400, up % 86400 // 3600, up % 3600 // 60)
    except (OSError, ValueError):
        pass
    return info


def traffic_text():
    """Total trafik antarmuka utama dari /proc/net/dev (sejak boot)."""
    try:
        best = 0
        for ln in open("/proc/net/dev").read().splitlines()[2:]:
            name, rest = ln.split(":", 1)
            if name.strip() == "lo":
                continue
            f = rest.split()
            best = max(best, int(f[0]) + int(f[8]))
        if best >= 1e9:
            return "%.1f GB" % (best / 1e9)
        return "%.0f MB" % (best / 1e6)
    except (OSError, ValueError, IndexError):
        return "-"



def fmt_bytes(n):
    try:
        n = float(n)
    except (TypeError, ValueError):
        return "-"
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(n) < 1024 or unit == "TiB":
            return "%.2f %s" % (n, unit) if unit != "B" else "%d B" % n
        n /= 1024
    return "-"

def traffic_vnstat(data=None):
    """Traffic bulan/hari ini RX/TX dari vnstat --json."""
    out = {"month_rx": "-", "month_tx": "-", "month_total": "-",
           "month_label": "-", "day_rx": "-", "day_tx": "-",
           "day_total": "-", "day_label": "-"}
    try:
        if data is None:
            r = subprocess.run(["vnstat", "--json"], timeout=10,
                               capture_output=True, text=True)
            data = json.loads(r.stdout)
        ifaces = data.get("interfaces") or []
        if not ifaces:
            return out
        # antarmuka dengan total terbesar (eth0, bukan tun/lo)
        iface = max(ifaces, key=lambda i: (i.get("traffic", {})
                    .get("total", {}).get("rx", 0)))
        tr = iface.get("traffic", {})
        today = date.today()
        for e in tr.get("month", []):
            d = e.get("date", {})
            if d.get("year") == today.year and d.get("month") == today.month:
                out["month_rx"] = fmt_bytes(e.get("rx", 0))
                out["month_tx"] = fmt_bytes(e.get("tx", 0))
                out["month_total"] = fmt_bytes(e.get("rx", 0) + e.get("tx", 0))
                out["month_label"] = today.strftime("%B %Y")
        for e in tr.get("day", []):
            d = e.get("date", {})
            if (d.get("year"), d.get("month"), d.get("day")) == \
                    (today.year, today.month, today.day):
                out["day_rx"] = fmt_bytes(e.get("rx", 0))
                out["day_tx"] = fmt_bytes(e.get("tx", 0))
                out["day_total"] = fmt_bytes(e.get("rx", 0) + e.get("tx", 0))
                out["day_label"] = today.strftime("%A %d-%m-%Y")
    except Exception:
        pass
    return out

def ip_info():
    """IP publik + kota + ISP (ipinfo.io), cache 24 jam di DATA_DIR."""
    cache = os.path.join(DATA_DIR, "ipinfo.json")
    try:
        st = json.load(open(cache))
        if time.time() - st.get("checked", 0) < 24 * 3600:
            return st
    except (OSError, ValueError):
        st = {}
    if STATE.mock:
        return {"ip": "-", "city": "-", "isp": "-"}
    try:
        req = urllib.request.Request("https://ipinfo.io/json",
                                     headers={"User-Agent": "rz-panel"})
        with urllib.request.urlopen(req, timeout=5) as r:
            d = json.loads(r.read().decode())
        st = {"ip": d.get("ip", "-"), "city": d.get("city", "-"),
              "isp": d.get("org", "-"), "checked": int(time.time())}
        os.makedirs(DATA_DIR, exist_ok=True)
        with open(cache, "w") as f:
            json.dump(st, f)
    except Exception:
        st = st or {"ip": "-", "city": "-", "isp": "-"}
    return st

def server_info():
    info = system_info()
    info["os"] = "-"
    try:
        for ln in open("/etc/os-release"):
            if ln.startswith("PRETTY_NAME="):
                info["os"] = ln.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    info["cpu_cores"] = os.cpu_count() or 0
    try:
        load = os.getloadavg()[0]
        info["cpu_pct"] = min(100, int(load * 100 /
                                       max(1, info["cpu_cores"])))
    except OSError:
        info["cpu_pct"] = 0
    info.update(ip_info())
    info["domain"] = STATE.domain()
    info.update(traffic_vnstat())
    return info

def server_info_card():
    s = server_info()
    os_ringkas = s["os"].replace("Debian GNU/Linux ", "Debian ") \
        .replace(" (bookworm)", "").replace(" (bullseye)", "")
    isp = s.get("isp", "-")
    if isp.startswith("AS") and " " in isp:
        isp = isp.split(" ", 1)[1]
    isp = isp.split(",")[0]
    up = s["uptime"].replace("0 hari 0 jam ", "").replace("0 hari ", "")
    def bar(pct):
        pct = max(0, min(100, int(pct)))
        warna = "ok" if pct < 70 else "warn" if pct < 90 else "bad"
        return ('<i class="info-bar %s"><i style="width:%d%%"></i></i>'
                % (warna, pct))
    rows = [
        ("OS", os_ringkas),
        ("CPU", "%d%% • %d core%s"
         % (s["cpu_pct"], s["cpu_cores"], bar(s["cpu_pct"]))),
        ("RAM", "%s (%d%%)%s"
         % (s["ram"], s["ram_pct"], bar(s["ram_pct"]))),
        ("Disk", "%s (%d%%)%s"
         % (s["disk"], s["disk_pct"], bar(s["disk_pct"]))),
        ("City", s.get("city", "-")),
        ("ISP", isp),
        ("IP", s.get("ip", "-")),
        ("Domain", s["domain"]),
        ("Uptime", up),
    ]
    html = "".join(
        '<div class="info-row"><span>%s</span><b>%s</b></div>'
        % (esc(k), v if "<i" in v else esc(v)) for k, v in rows)
    for label, total, rx, tx in (
            ("Traffic bulan ini", s["month_total"],
             s["month_rx"], s["month_tx"]),
            ("Traffic hari ini", s["day_total"],
             s["day_rx"], s["day_tx"])):
        html += ('<div class="info-row"><span>%s</span>'
                 '<b>%s<small>RX %s • TX %s</small></b></div>'
                 % (label, esc(total), esc(rx), esc(tx)))
    return ('<h2>Info Server</h2><section class="card info-card">%s'
            '</section>' % html)

def bahan_terinstall():
    return os.path.isfile(STATE.config) and \
        STATE._read("domain") != ""


# ---------------------------------------------------------------- installer

MENU_TERMINAL = ("menu", "menuvmess", "menuvless", "menutrojan",
                 "menushadowsocks", "menussh", "menuhysteria2",
                 "features")


def hapus_menu_terminal(root="/"):
    """Versi panel fokus panel: buang perintah menu terminal +
    auto-menu login SSH yang ikut terpasang bahan. Script pendukung
    non-menu (limitip, fix, exp, backup, dll.) tetap dipertahankan."""
    terhapus = []
    for d in ("usr/bin", "usr/local/bin"):
        for nama in MENU_TERMINAL:
            path = os.path.join(root, d, nama)
            try:
                os.remove(path)
                terhapus.append(path)
            except OSError:
                pass
    for rel in ("root/.bashrc", "root/.profile", "etc/bash.bashrc",
                "etc/profile"):
        path = os.path.join(root, rel)
        try:
            lines = open(path).read().splitlines(True)
        except OSError:
            continue
        baru = [ln for ln in lines
                if ln.strip() not in ("menu", "/usr/bin/menu",
                                      "exec menu", "bash /usr/bin/menu")]
        if len(baru) != len(lines):
            with open(path, "w") as f:
                f.writelines(baru)
            terhapus.append(path + " (auto-menu)")
    return terhapus


def pastikan_udpgw():
    """UDPGW nyala sesudah Start Installation: unit template
    badvpn-udpgw@<port> (yang dicek script fix) + enable 7100-7600.
    Binary dibangun bahan (RZ_INSTALL_BADVPN=1); tanpa binary dilewati."""
    if not os.path.isfile("/usr/bin/badvpn-udpgw"):
        return "binary badvpn-udpgw belum ada, UDPGW dilewati"
    unit = "/etc/systemd/system/badvpn-udpgw@.service"
    isi = ("[Unit]\nDescription=ROODYZAIN badvpn-udpgw UDP gateway "
           "(port %i)\nAfter=network.target\n\n[Service]\n"
           "Type=simple\nExecStart=/usr/bin/badvpn-udpgw "
           "--listen-addr 127.0.0.1:%i --max-clients 1000\n"
           "Restart=always\nRestartSec=3\n\n[Install]\n"
           "WantedBy=multi-user.target\n")
    try:
        if not os.path.isfile(unit) or open(unit).read() != isi:
            with open(unit, "w") as f:
                f.write(isi)
        subprocess.run(["systemctl", "daemon-reload"], timeout=30)
        for port in (7100, 7200, 7300):
            subprocess.run(["systemctl", "disable", "--now",
                            "badvpn-%d" % port], timeout=30,
                           capture_output=True)
        for port in UDPGW_PORTS:
            subprocess.run(["systemctl", "enable", "--now",
                            "badvpn-udpgw@%d" % port], timeout=30,
                           capture_output=True)
    except (OSError, subprocess.TimeoutExpired) as e:
        return "UDPGW gagal dinyalakan: %s" % e
    aktif = [str(port) for port, st in udpgw_status() if st == "active"]
    return "UDPGW aktif port: %s" % (", ".join(aktif) or "tidak ada")


def _ip_publik():
    for url in ("https://ipinfo.io/ip", "https://ifconfig.me/ip",
                "https://icanhazip.com"):
        try:
            req = urllib.request.Request(url,
                                         headers={"User-Agent": "rz-panel"})
            with urllib.request.urlopen(req, timeout=10) as r:
                ip = r.read().decode().strip()
            socket.inet_aton(ip)
            return ip
        except Exception:
            continue
    return ""


def _record_domain(domain):
    """(set IP A, ada AAAA) dari DNS publik (DoH) + resolver lokal.

    Dua sumber: resolver VPS bisa basi/split, DoH melihat yang dilihat
    Let's Encrypt. Salah satu menemukan record = record dianggap ada.
    """
    ips, ada_aaaa = set(), False
    for tipe in ("A", "AAAA"):
        try:
            req = urllib.request.Request(
                "https://cloudflare-dns.com/dns-query?name=%s&type=%s"
                % (urllib.parse.quote(domain), tipe),
                headers={"accept": "application/dns-json",
                         "User-Agent": "rz-panel"})
            with urllib.request.urlopen(req, timeout=10) as r:
                data = json.loads(r.read().decode())
            for ans in data.get("Answer") or []:
                if tipe == "A" and ans.get("type") == 1:
                    ips.add(str(ans.get("data", "")).strip())
                if tipe == "AAAA" and ans.get("type") == 28:
                    ada_aaaa = True
        except Exception:
            pass
    try:
        for info in socket.getaddrinfo(domain, 80, socket.AF_INET,
                                       socket.SOCK_STREAM):
            ips.add(info[4][0])
    except OSError:
        pass
    return {i for i in ips if i}, ada_aaaa


def cek_siap_install(domain, log, ip_publik=None, record=None,
                     bebas_disk=None):
    """Cek awal sebelum instalasi panjang (audit fresh 23 Des 2026).

    Dulu domain belum ada record A-nya baru ketahuan gagal sertifikat
    sesudah apt belasan menit. Sekarang: tidak ada record A sama
    sekali / disk penuh = berhenti di awal, belum ada yang diubah.
    Record A mengarah IP lain hanya diperingatkan (IP keluar VPS bisa
    beda dari IP masuk, mis. NAT/multi-IP) — sertifikat yang membuktikan.
    Parameter ip_publik/record/bebas_disk untuk tes mock.
    """
    if bebas_disk is None:
        bebas_disk = shutil.disk_usage("/").free
    log("Disk bebas: %.1f GB" % (bebas_disk / 1e9))
    if bebas_disk < 1_500_000_000:
        raise StateError(
            "Disk bebas tinggal %.1f GB — instalasi butuh minimal "
            "±1,5 GB (paket + Xray + build UDPGW). Kosongkan disk "
            "dulu, lalu ulangi. Belum ada yang diubah."
            % (bebas_disk / 1e9))
    ip = _ip_publik() if ip_publik is None else ip_publik
    ips, ada_aaaa = _record_domain(domain) if record is None else record
    if not ips:
        raise StateError(
            "Domain %s belum punya record A yang terbaca (DNS publik "
            "+ resolver VPS sama-sama kosong) — sertifikat pasti "
            "gagal. Buat record A %s ke IP VPS ini, tunggu propagasi, "
            "lalu ulangi. Belum ada yang diubah." % (domain, domain))
    if ip and ip in ips:
        log("Domain %s mengarah ke IP VPS ini (%s). ✅" % (domain, ip))
    elif ip:
        log("[PERHATIAN] Domain %s mengarah ke %s, IP publik VPS ini "
            "terbaca %s. Bila IP masuk VPS memang beda (NAT/multi-IP) "
            "instalasi bisa tetap jalan; bila tidak, perbaiki record A "
            "dulu — sertifikat akan gagal di tengah instalasi."
            % (domain, ", ".join(sorted(ips)), ip))
    else:
        log("[PERHATIAN] IP publik VPS tidak terbaca; domain %s "
            "mengarah ke %s." % (domain, ", ".join(sorted(ips))))
    if ada_aaaa:
        log("[PERHATIAN] Domain %s punya record AAAA (IPv6). Pastikan "
            "IPv6-nya benar-benar menunjuk VPS ini, atau hapus record "
            "AAAA-nya — validasi sertifikat bisa nyasar ke IPv6."
            % domain)


def _unduh_dengan_retry(url, dest, log, percobaan=3):
    """Unduh file, coba ulang bila jaringan/GitHub hiccup sesaat —
    dulu sekali gagal = instalasi gagal sebelum apa pun terpasang."""
    galat = None
    for i in range(1, percobaan + 1):
        try:
            req = urllib.request.Request(
                url, headers={"User-Agent": "rz-panel"})
            with urllib.request.urlopen(req, timeout=120) as r, \
                    open(dest, "wb") as f:
                shutil.copyfileobj(r, f)
            if os.path.getsize(dest) > 0:
                return
            galat = "file kosong"
        except Exception as e:  # jaringan putus di tengah termasuk
            galat = e
        if i < percobaan:
            log("Unduhan gagal (%s), coba lagi %d/%d..."
                % (galat, i + 1, percobaan))
            time.sleep(3 * i)
    raise StateError("Gagal mengunduh bahan dari GitHub sesudah %d "
                     "percobaan: %s" % (percobaan, galat))


class Installer:
    """Start Installation: unduh repo roodyzain-vpn, verifikasi password
    instalasi terhadap hash di setup.sh, jalankan mode non-interaktif
    (--background-run + env domain) dengan flock anti dobel + timeout,
    log streaming ke file yang dipoll halaman installer."""

    def __init__(self):
        self.lock = threading.Lock()
        self.running = False
        self.result = ""
        os.makedirs(DATA_DIR, exist_ok=True)
        self.log_path = os.path.join(DATA_DIR, "installer.log")

    def log(self, text):
        # Bersihkan kode warna ANSI dari installer bahan — di halaman
        # log panel kode itu tampil mentah ([1;34m dll, 22 Des 2026).
        text = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", text)
        with open(self.log_path, "a") as f:
            f.write(text if text.endswith("\n") else text + "\n")

    def read_log(self, offset):
        try:
            with open(self.log_path, errors="ignore") as f:
                f.seek(offset)
                data = f.read(65536)
                return data, offset + len(data.encode())
        except OSError:
            return "", offset

    def start(self, domain, domain_dnstt, install_password):
        with self.lock:
            if self.running:
                raise StateError("Instalasi sedang berjalan.")
            self.running = True
            self.result = ""
        open(self.log_path, "w").close()
        t = threading.Thread(target=self._run, daemon=True,
                             args=(domain, domain_dnstt, install_password))
        t.start()

    def _penutup(self, judul, detail=""):
        # Bacaan penutup mencolok di akhir log — di HP log berhenti
        # tampil terasa seperti macet kalau tidak ada tanda selesai
        # yang jelas (tes install sendiri Saitama 23 Des 2026).
        self.log("=" * 52)
        self.log(judul)
        if detail:
            self.log(detail)
        self.log("=" * 52)

    def _run(self, domain, domain_dnstt, install_password):
        try:
            self.result = self._run_inner(domain, domain_dnstt,
                                          install_password) or "sukses"
        except Exception as e:  # tampilkan ke log, jangan mati diam-diam
            self.log("[GAGAL] %s" % e)
            self._penutup("❌ INSTALASI GAGAL — lihat log di atas.")
            self.result = "gagal"
        finally:
            self.running = False

    def _run_inner(self, domain, domain_dnstt, install_password):
        if not DOMAIN_RE.match(domain):
            raise StateError("Format domain tidak valid.")
        domain_dnstt = domain_dnstt or ("dnstt." + domain)
        if not DOMAIN_RE.match(domain_dnstt):
            raise StateError("Format domain DNSTT tidak valid.")
        self.log("Domain utama : %s" % domain)
        self.log("Domain DNSTT : %s (record NS harus menunjuk ke VPS ini)"
                 % domain_dnstt)
        if DRY_RUN:
            self.log("[DRY-RUN] Unduh repo roodyzain-vpn — dilewati.")
            self.log("[DRY-RUN] Verifikasi password instalasi — dilewati.")
            self.log("[DRY-RUN] bash setup.sh --background-run "
                     "RZ_INSTALL_BADVPN=1 RZ_DOMAIN=%s RZ_DOMAIN_DNSTT=%s"
                     % (domain, domain_dnstt))
            self.log("[DRY-RUN] Pasang routing HAProxy /panel/ — dilewati.")
            self._penutup("✅ INSTALASI SELESAI (dry-run)")
            return
        if os.geteuid() != 0:
            raise StateError("Panel harus jalan sebagai root untuk install.")
        cek_siap_install(domain, self.log)
        work = "/tmp/roodyzain-panel-install"
        shutil.rmtree(work, ignore_errors=True)
        os.makedirs(work)
        tarball = os.path.join(work, "repo.tar.gz")
        url = ("https://github.com/roodyzain7/roodyzain-vpn/archive/"
               "refs/heads/main.tar.gz")
        self.log("Mengunduh bahan ROODYZAIN dari GitHub...")
        _unduh_dengan_retry(url, tarball, self.log)
        # Verifikasi tarball sebisanya: SHA-256 dicatat di log (bahan
        # dari branch main bergerak, tidak ada SHA patokan), isi tar
        # wajib aman (tanpa path absolut / .. keluar folder kerja)
        # dan file wajib bahan harus ada sebelum apa pun dijalankan.
        digest = hashlib.sha256(open(tarball, "rb").read()).hexdigest()
        self.log("SHA-256 bahan: %s" % digest)
        with tarfile.open(tarball) as tf:
            for member in tf.getmembers():
                name = member.name
                if name.startswith("/") or ".." in name.split("/"):
                    raise StateError("Tarball bahan berisi path tidak "
                                     "aman: %s" % name)
            tf.extractall(work)
        repo = os.path.join(work, "roodyzain-vpn-main")
        setup = os.path.join(repo, "setup.sh")
        if not os.path.isfile(setup):
            raise StateError("setup.sh tidak ditemukan di repo bahan.")
        # Password instalasi diverifikasi terhadap hash pemilik di
        # setup.sh — panel tidak menyimpan password/hash sendiri.
        m = re.search(r'RZ_INSTALL_PASS_HASH="([0-9a-f]{64})"',
                      open(setup).read())
        if not m:
            raise StateError("Hash password instalasi tidak ditemukan.")
        got = hashlib.sha256(install_password.encode()).hexdigest()
        if not hmac.compare_digest(got, m.group(1)):
            raise StateError("Password instalasi salah.")
        self.log("Password instalasi benar. Menjalankan installer bahan "
                 "(HAProxy/Nginx/Xray/SlowDNS/UDPGW)...")
        # HOME wajib /root eksplisit: service systemd panel jalan
        # dengan HOME=/, acme.sh lalu terinstall ke /.acme.sh dan
        # installer bahan gagal mencari /root/.acme.sh/acme.sh
        # (kejadian live noob 22 Des 2026).
        env = dict(os.environ, RZ_INSTALL_BADVPN="1", RZ_DOMAIN=domain,
                   RZ_DOMAIN_DNSTT=domain_dnstt, RZ_REPO_DIR=repo,
                   HOME="/root", USER="root", LOGNAME="root",
                   TERM="dumb", NO_COLOR="1",
                   DEBIAN_FRONTEND="noninteractive")
        # flock anti dobel + timeout anti-macet (maks 60 menit).
        proc = subprocess.Popen(
            ["flock", "-n", "/var/lock/roodyzain-panel-install.lock",
             "timeout", "3600", "bash", setup, "--background-run"],
            cwd=repo, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        belum_lengkap = False
        for ln in proc.stdout:
            if "BELUM LENGKAP" in ln or "BELUM AKTIF" in ln:
                belum_lengkap = True
            self.log(ln.rstrip("\n"))
        rc = proc.wait()
        self.log(pastikan_udpgw())
        terhapus = hapus_menu_terminal()
        self.log("Menu terminal dihapus (fokus panel): %d item."
                 % len(terhapus))
        # Routing panel dipasang WALAU installer bahan gagal di akhir:
        # HAProxy/Nginx sudah tertimpa config bahan, tanpa routing
        # panel 404 dari luar dan log di HP bengong (polling kena 404)
        # padahal instalasi sudah berhenti (tes fresh noob 22 Des 2026).
        self.log("Memasang routing panel /panel/...")
        routing = os.path.join(BASE_DIR, "apply-panel-routing.py")
        routing_ok = False
        if os.path.isfile(routing):
            try:
                r = subprocess.run(["python3", routing], timeout=60,
                                   capture_output=True, text=True)
                self.log((r.stdout + r.stderr).strip() or "routing selesai")
                routing_ok = r.returncode == 0
            except Exception as e:
                self.log("Routing panel gagal: %s" % e)
        else:
            self.log("Routing panel gagal: apply-panel-routing.py "
                     "tidak ditemukan.")
        # Config bisa tertimpa template bahan padahal DB akun lama
        # tetap ada: sinkron ulang akun ke config (noob 23 Des 2026).
        try:
            n_sync = STATE.sync_accounts_to_config()
            if n_sync:
                self.log("Akun lama disinkron ulang ke config: %d akun."
                         % n_sync)
        except Exception as e:
            self.log("Sinkron akun lama gagal: %s" % e)
        if rc != 0:
            raise StateError("Installer bahan berhenti dengan error — "
                             "lihat log di atas.")
        # Status jujur: routing gagal = panel bisa 404, jangan bilang
        # selesai; opsional gagal = selesai dengan catatan.
        if not routing_ok:
            raise StateError("Bahan terpasang tapi routing panel GAGAL "
                             "— panel bisa 404, lihat log di atas.")
        if belum_lengkap:
            self._penutup(
                "⚠️ INSTALASI SELESAI DENGAN CATATAN (BELUM LENGKAP)",
                "Ada bagian opsional belum aktif, lihat daftar BELUM "
                "AKTIF di log. Panel: https://%s/panel/" % domain)
            return "selesai dengan catatan (belum lengkap)"
        self._penutup("✅ INSTALASI SELESAI",
                      "Panel: https://%s/panel/" % domain)
        return "sukses"


INSTALLER = Installer()


class Job:
    """Pekerjaan latar Features (warp/guard/domain/update/restore):
    satu-satu, log ke file, halaman Features menampilkan log terakhir."""
    def __init__(self):
        self.lock = threading.Lock()
        self.running = False
        self.title = ""
        self.log_path = os.path.join(DATA_DIR, "features.log")

    def start(self, title, fn):
        with self.lock:
            if self.running:
                raise StateError("Pekerjaan lain sedang berjalan: %s"
                                 % self.title)
            self.running = True
            self.title = title
        os.makedirs(DATA_DIR, exist_ok=True)
        open(self.log_path, "w").write(title + "\n")
        threading.Thread(target=self._run, daemon=True,
                         args=(fn,)).start()

    def _run(self, fn):
        try:
            out = fn()
            self.log(out or "Selesai.")
        except Exception as e:
            self.log("[GAGAL] %s" % e)
        finally:
            self.running = False

    def log(self, text):
        text = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", str(text))
        with open(self.log_path, "a") as f:
            f.write(text if text.endswith("\n") else text + "\n")

    def read(self):
        try:
            return open(self.log_path, errors="ignore").read()[-8000:]
        except OSError:
            return ""


JOB = Job()


def run_cmd(args, timeout=120, env_extra=None, stdin_text=None):
    """Jalankan perintah terminal ROODYZAIN non-interaktif, tangkap output."""
    if DRY_RUN:
        return "[DRY-RUN] " + " ".join(args)
    env = dict(os.environ, HOME="/root", TERM="dumb", NO_COLOR="1")
    if env_extra:
        env.update(env_extra)
    try:
        r = subprocess.run(args, timeout=timeout, capture_output=True,
                           text=True, env=env, input=stdin_text)
    except FileNotFoundError:
        raise StateError("Perintah '%s' belum terpasang di server ini."
                         % args[0])
    except subprocess.TimeoutExpired:
        raise StateError("Perintah '%s' timeout %d detik."
                         % (args[0], timeout))
    out = (r.stdout + r.stderr).strip()
    if r.returncode not in (0, 2):
        raise StateError(out or ("Perintah gagal (kode %d)." % r.returncode))
    return out or "Selesai."


def cmd_status(args):
    try:
        return run_cmd(args, timeout=30).splitlines()[-1][:120]
    except Exception as e:
        return str(e)[:120]


# ---------------------------------------------------------------- update otomatis
UPDATE_STATE_PATH = os.path.join(DATA_DIR, "update-check.json")

def update_state():
    try:
        return json.load(open(UPDATE_STATE_PATH))
    except (OSError, ValueError):
        return {"auto": True, "latest": "", "checked": 0}

def save_update_state(st):
    os.makedirs(DATA_DIR, exist_ok=True)
    with open(UPDATE_STATE_PATH, "w") as f:
        json.dump(st, f)

def check_update_now():
    st = update_state()
    try:
        url = ("https://raw.githubusercontent.com/roodyzain7/"
               "roodyzain-panel/main/VERSION")
        req = urllib.request.Request(url, headers={"User-Agent": "rz-panel"})
        with urllib.request.urlopen(req, timeout=10) as r:
            st["latest"] = r.read().decode().strip()
    except Exception:
        pass
    st["checked"] = int(time.time())
    save_update_state(st)
    return st

def _update_watcher():
    while True:
        try:
            st = update_state()
            if st.get("auto", True) and \
                    time.time() - st.get("checked", 0) > 6 * 3600:
                check_update_now()
        except Exception:
            pass
        time.sleep(1800)


# ---------------------------------------------------------------- terjadwal
SCHED_STATE_PATH = os.path.join(DATA_DIR, "scheduled.json")

def _sched_state():
    try:
        return json.load(open(SCHED_STATE_PATH))
    except (OSError, ValueError):
        return {}

def _save_sched_state(st):
    os.makedirs(DATA_DIR, exist_ok=True)
    tmp = SCHED_STATE_PATH + ".tmp"
    with open(tmp, "w") as f:
        json.dump(st, f)
    os.replace(tmp, SCHED_STATE_PATH)

def backup_bytes():
    """tar.gz state akun; token Telegram tidak ikut terkirim."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        if os.path.isdir(STATE.dir):
            def _filter(ti):
                return None if os.path.basename(ti.name) == "telegram.conf" else ti
            tf.add(STATE.dir, arcname="xray-state", filter=_filter)
    return buf.getvalue()

def kirim_backup_telegram():
    nama = "roodyzain-backup-%s.tar.gz" % time.strftime("%Y%m%d-%H%M")
    return STATE.telegram_send_document(
        backup_bytes(), nama,
        "ROODYZAIN Panel — backup otomatis %s (%s)"
        % (STATE.domain(), time.strftime("%d-%m-%Y %H:%M")))

def akun_mau_expired(hari=3, today=None):
    today = today or date.today()
    out = []
    for a in STATE.accounts():
        try:
            left = (date.fromisoformat(a["exp"]) - today).days
        except ValueError:
            continue
        if 0 <= left <= hari:
            out.append(dict(a, left=left))
    return sorted(out, key=lambda a: (a["left"], a["proto"], a["user"]))

def run_scheduled(now=None):
    """Backup Telegram mingguan + notifikasi expired <=3 hari.
    Dedup di DATA_DIR/scheduled.json; diam bila Telegram mati."""
    now = now or time.time()
    st = _sched_state()
    hasil = []
    if not STATE.telegram_info()["enabled"]:
        return hasil
    # notifikasi expired: sekali per akun per tanggal exp
    terkirim = set(st.get("expired_notified", []))
    baru = []
    for a in akun_mau_expired():
        kunci = "%s/%s/%s" % (a["proto"], a["user"], a["exp"])
        if kunci not in terkirim:
            baru.append((kunci, a))
    if baru:
        baris = ["ROODYZAIN: akun mau expired (<=3 hari):"]
        for _, a in baru:
            baris.append("- %s %s exp %s (%d hari lagi)"
                         % (a["proto"].upper(), a["user"], a["exp"],
                            a["left"]))
        STATE.telegram_send("\n".join(baris))
        terkirim.update(k for k, _ in baru)
        st["expired_notified"] = sorted(terkirim)[-500:]
        hasil.append("expired:%d" % len(baru))
    # backup otomatis: tiap 7 hari
    if now - st.get("last_backup", 0) >= 7 * 24 * 3600:
        kirim_backup_telegram()
        st["last_backup"] = int(now)
        hasil.append("backup")
    if hasil:
        _save_sched_state(st)
    return hasil

def _scheduler():
    while True:
        try:
            run_scheduled()
        except Exception:
            pass
        time.sleep(3600)

LOGIN_FAILS = {}


# ---------------------------------------------------------------- halaman
CSS = """
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:#e8eef7}
.wrap{max-width:430px;margin:0 auto;padding:0 14px 92px}
header{background:var(--header);margin:0 -14px;padding:26px 20px 22px;border-radius:0 0 26px 26px}
.logo{font-size:28px;font-weight:800;letter-spacing:2px}
.sub{opacity:.85;font-size:13px;margin-top:4px}
.pill{display:inline-block;margin-top:14px;background:rgba(255,255,255,.16);padding:6px 12px;border-radius:999px;font-size:12px}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;background:#34d399;margin-right:6px}
h2{font-size:16px;margin:22px 2px 10px}
.card{background:var(--card);border:1px solid var(--border);border-radius:18px;padding:16px;margin-bottom:12px}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:12px}
.stat b{font-size:26px;display:block}.stat span{font-size:12px;color:var(--mut)}
.row{display:flex;justify-content:space-between;align-items:center;gap:10px;padding:10px 0;border-bottom:1px solid var(--line)}
.row:last-child{border:0}
.info-card{padding:6px 16px}
.info-row{display:grid;grid-template-columns:118px 1fr;gap:10px;align-items:center;padding:9px 0;border-bottom:1px solid var(--line);font-size:13px}
.info-row:last-child{border:0}
.info-row span{color:var(--mut);white-space:nowrap}
.info-row b{text-align:right;font-weight:700;overflow-wrap:anywhere}
.info-row small{display:block;color:var(--mut);font-size:11px;font-weight:400;margin-top:2px}
.info-bar{display:block;height:8px;margin-top:6px;border-radius:99px;background:var(--bg);overflow:hidden}
.info-bar>i{display:block;height:100%;border-radius:99px;background-size:28px 28px;animation:info-bar-move .8s linear infinite;transition:width .8s ease}
.info-bar.ok>i{background-image:repeating-linear-gradient(45deg,#34d399 0 10px,#2dd4bf 10px 20px)}
.info-bar.warn>i{background-image:repeating-linear-gradient(45deg,#fbbf24 0 10px,#f59e0b 10px 20px)}
.info-bar.bad>i{background-image:repeating-linear-gradient(45deg,#f87171 0 10px,#ef4444 10px 20px)}
@keyframes info-bar-move{from{background-position:0 0}to{background-position:28px 0}}
.ok{color:#34d399;font-size:12px;font-weight:700}.bad{color:#f87171;font-size:12px;font-weight:700}
.mut{color:var(--mut);font-size:12px}
label{font-size:12px;color:var(--mut);display:block;margin:12px 0 6px}
input,select{width:100%;background:var(--bg);border:1px solid var(--border2);color:#fff;border-radius:12px;padding:12px;font-size:15px}
.chips{display:flex;flex-wrap:wrap;gap:8px}
.chip{padding:9px 13px;border-radius:999px;background:var(--bg);border:1px solid var(--border2);font-size:13px;color:#e8eef7;cursor:pointer}
.chip.on{background:var(--accentdark);border-color:var(--accentdark);font-weight:700}
.btn{width:100%;margin-top:16px;background:linear-gradient(135deg,var(--accent),var(--accent2));color:#fff;border:0;padding:14px;border-radius:14px;font-size:15px;font-weight:800;cursor:pointer}
.btn.danger{background:#7f1d1d}.btn.ghost{background:var(--card2);border:1px solid var(--border2)}
.avatar{width:40px;height:40px;border-radius:12px;background:linear-gradient(135deg,var(--accent),var(--accent2));display:flex;align-items:center;justify-content:center;font-weight:800;flex:none}
.avatar-wrap{position:relative;flex:none}
.on-dot{position:absolute;right:-2px;bottom:-2px;width:13px;height:13px;border-radius:50%;background:#22c55e;border:2px solid var(--card)}
.off-dot{position:absolute;right:-2px;bottom:-2px;width:13px;height:13px;border-radius:50%;background:#475569;border:2px solid var(--card)}
.on-txt{color:#34d399;font-size:12px;font-weight:700}
.block-dot{position:absolute;right:-2px;bottom:-2px;width:13px;height:13px;border-radius:50%;background:#ef4444;border:2px solid var(--card)}
.block-txt{color:#f87171;font-size:12px;font-weight:800}
.badge.block{background:#450a0a;color:#fca5a5}
.unblock{margin-top:8px;padding:8px 14px;border-radius:10px;border:1px solid #14532d;background:#123524;color:#86efac;font-weight:800;cursor:pointer}
.badge{font-size:11px;padding:4px 8px;border-radius:999px;background:#123524;color:#34d399;white-space:nowrap}
.badge.warn{background:#3a2b10;color:#fbbf24}.badge.off{background:var(--line);color:var(--mut)}
.out{background:var(--bg);border:1px solid var(--border);border-radius:14px;padding:13px;margin-bottom:10px}
.out h3{font-size:13px;color:var(--accent);margin-bottom:8px}
.link{font-family:ui-monospace,monospace;font-size:11px;color:#c7d5ea;word-break:break-all;line-height:1.5;white-space:pre-wrap}
.copy{margin-top:10px;width:100%;padding:10px;border-radius:10px;border:1px solid var(--border2);background:var(--card2);color:#fff;font-weight:700;cursor:pointer}
.meter{height:8px;background:var(--bg);border-radius:99px;overflow:hidden;margin-top:8px}
.meter i{display:block;height:100%;background:linear-gradient(90deg,var(--accent),var(--accent2))}
nav{position:fixed;left:50%;transform:translateX(-50%);bottom:0;width:min(430px,100%);background:var(--navbg);border-top:1px solid var(--border);display:grid;grid-template-columns:repeat(6,1fr);padding:9px 4px 12px;text-align:center;font-size:11px;color:var(--mut);z-index:9}
nav a{color:var(--mut);text-decoration:none}nav b{display:block;font-size:19px;margin-bottom:3px}
nav .on{color:var(--accent)}
.flash{background:#123524;border:1px solid #14532d;color:#86efac;border-radius:14px;padding:12px;margin-top:14px;font-size:13px}
.flash.err{background:#3b1111;border-color:#7f1d1d;color:#fca5a5}
pre.log{background:#050a14;border:1px solid var(--border);border-radius:14px;padding:12px;font-size:11px;line-height:1.5;white-space:pre-wrap;word-break:break-all;max-height:55vh;overflow:auto}
a{color:var(--accent)}
"""

THEME_CSS = {
 "kotak-teal": "--bg:#0b1220;--card:#131e33;--card2:#16263f;--border:#223353;--border2:#2a3d63;--line:#1e2c47;--mut:#94a9c4;--accent:#2dd4bf;--accent2:#2563eb;--accentdark:#0f766e;--header:linear-gradient(135deg,#0f766e,#155e75 55%,#1e3a8a);--navbg:rgba(13,22,40,.97)",
 "neon": "--bg:#050914;--card:#0a1428;--card2:#0d1b36;--border:#123;--border2:#1d3a5f;--line:#10233f;--mut:#7dd3fc;--accent:#22d3ee;--accent2:#38bdf8;--accentdark:#0369a1;--header:linear-gradient(135deg,#164e63,#155e75 55%,#1e3a8a);--navbg:rgba(5,9,20,.97)",
 "gold": "--bg:#141003;--card:#211a08;--card2:#2a210c;--border:#4a3a12;--border2:#5c4a18;--line:#33270d;--mut:#d6c48a;--accent:#facc15;--accent2:#d97706;--accentdark:#a16207;--header:linear-gradient(135deg,#854d0e,#a16207 55%,#713f12);--navbg:rgba(20,16,3,.97)",
 "cyber": "--bg:#12041c;--card:#1e0a2e;--card2:#28123d;--border:#4c1d95;--border2:#6d28d9;--line:#33124d;--mut:#d8b4fe;--accent:#f0abfc;--accent2:#c026d3;--accentdark:#86198f;--header:linear-gradient(135deg,#701a75,#86198f 55%,#4c1d95);--navbg:rgba(18,4,28,.97)",
 "minimal": "--bg:#111;--card:#1c1c1c;--card2:#242424;--border:#333;--border2:#444;--line:#2a2a2a;--mut:#a3a3a3;--accent:#e5e5e5;--accent2:#737373;--accentdark:#404040;--header:linear-gradient(135deg,#262626,#171717);--navbg:rgba(17,17,17,.97)",
 "retro": "--bg:#1a0f05;--card:#2a1a0a;--card2:#35220f;--border:#5c3a17;--border2:#7c4a1d;--line:#3f2812;--mut:#e7c39a;--accent:#fb923c;--accent2:#ea580c;--accentdark:#9a3412;--header:linear-gradient(135deg,#9a3412,#c2410c 55%,#7c2d12);--navbg:rgba(26,15,5,.97)",
 "ocean": "--bg:#04121f;--card:#082033;--card2:#0b2a42;--border:#134e6f;--border2:#1a648c;--line:#0e3550;--mut:#93c5d8;--accent:#38bdf8;--accent2:#2563eb;--accentdark:#075985;--header:linear-gradient(135deg,#075985,#0369a1 55%,#1e3a8a);--navbg:rgba(4,18,31,.97)",
 "forest": "--bg:#06140a;--card:#0c2413;--card2:#102e19;--border:#1c4a28;--border2:#256b39;--line:#14351e;--mut:#a7c4ae;--accent:#4ade80;--accent2:#16a34a;--accentdark:#166534;--header:linear-gradient(135deg,#14532d,#166534 55%,#052e16);--navbg:rgba(6,20,10,.97)",
 "mono": "--bg:#0a0a0a;--card:#171717;--card2:#1f1f1f;--border:#2e2e2e;--border2:#3d3d3d;--line:#262626;--mut:#bdbdbd;--accent:#fafafa;--accent2:#a3a3a3;--accentdark:#525252;--header:linear-gradient(135deg,#404040,#171717);--navbg:rgba(10,10,10,.97)",
 "sunset": "--bg:#1c0a12;--card:#2e1120;--card2:#3a1629;--border:#6b2144;--border2:#8a2a57;--line:#471a30;--mut:#e8b4c8;--accent:#fb7185;--accent2:#f97316;--accentdark:#be123c;--header:linear-gradient(135deg,#be123c,#ea580c 55%,#7c2d12);--navbg:rgba(28,10,18,.97)",
}


def esc(s):
    return html.escape(str(s), quote=True)


def page(title, body, active="", flash="", flash_err=False):
    nav_items = [("", "⌂", "Dashboard"), ("buat", "＋", "Buat"),
                 ("akun", "☰", "Akun"), ("slowdns", "◉", "SlowDNS"),
                 ("features", "✦", "Features"),
                 ("pengaturan", "⚙", "Atur")]
    nav = "".join(
        '<a href="%s" class="%s"><b>%s</b>%s</a>'
        % ("/panel/" + href, "on" if active == href else "", icon, label)
        for href, icon, label in nav_items)
    flash_html = ('<div class="flash%s">%s</div>'
                  % (" err" if flash_err else "", esc(flash))) if flash else ""
    return ("<!doctype html><html lang=\"id\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width,"
            "initial-scale=1\"><title>ROODYZAIN — %s</title>"
            "<style>:root{%s}%s</style></head><body><div class=\"wrap\">"
            "<header><div class=\"logo\">ROODYZAIN</div>"
            "<div class=\"sub\">Mode Panel • %s</div>"
            "<span class=\"pill\"><span class=\"dot\"></span>%s</span>"
            "</header>%s%s</div><nav>%s</nav></body></html>"
            % (esc(title), THEME_CSS.get(STATE.theme_get(),
                                         THEME_CSS["kotak-teal"]),
               CSS, esc(STATE.domain()),
               "Bahan terinstall" if bahan_terinstall()
               else "Belum install bahan — Start Installation",
               flash_html, body, nav))


def csrf_field(sid):
    return '<input type="hidden" name="csrf" value="%s">' % csrf_token(sid)


def svc_row(name, label=None):
    st = service_status(name)
    cls = "ok" if st in ("active", "mock") else "bad"
    text = "● Jalan" if st == "active" else ("● Mock" if st == "mock"
                                             else "● " + st)
    return ('<div class="row"><span>%s</span><span class="%s">%s</span></div>'
            % (esc(label or name), cls, esc(text)))


# ---------------------------------------------------------------- handler
class Handler(BaseHTTPRequestHandler):
    server_version = "ROODYZAIN-Panel/" + VERSION
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    # ---- util ----
    def send_html(self, body, code=200, headers=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def redirect(self, path, headers=None):
        self.send_response(303)
        self.send_header("Location", path)
        self.send_header("Content-Length", "0")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()

    def form(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(min(n, 65536)).decode(errors="ignore")
        return {k: v[0] for k, v in urllib.parse.parse_qs(raw).items()}

    def session_id(self):
        for part in (self.headers.get("Cookie") or "").split(";"):
            part = part.strip()
            if part.startswith("rz_session="):
                return valid_session(part[len("rz_session="):])
        return None

    def require_login(self):
        sid = self.session_id()
        if not sid:
            self.redirect("/panel/login")
        return sid

    def check_csrf(self, sid, form):
        return hmac.compare_digest(form.get("csrf", ""), csrf_token(sid))

    # ---- GET ----
    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        if path in ("/", "/panel"):
            return self.redirect("/panel/")
        if path.startswith("/panel/"):
            path = path[len("/panel"):]
        query = urllib.parse.parse_qs(
            urllib.parse.urlparse(self.path).query)
        if path == "/healthz":
            return self.send_html("ok")
        if path == "/login":
            return self.login_page()
        sid = self.require_login()
        if not sid:
            return
        flash = query.get("msg", [""])[0]
        try:
            if path == "/online.json":
                online = STATE.online_detail()
                body = json.dumps({
                    "online": {u: d["count"] for u, d in online.items()},
                    "locked": sorted(STATE.locked_users())})
                return self.send_html(body, headers={
                    "Content-Type": "application/json",
                    "Cache-Control": "no-store"})
            if path == "/":
                return self.dashboard(flash)
            if path == "/buat":
                return self.buat_page(sid, flash)
            if path == "/akun":
                return self.akun_page(sid, flash)
            m = re.match(r"^/akun/(vless|vmess|trojan|shadowsocks|hysteria2|ssh)/([a-z0-9_-]+)$",
                         path)
            if m:
                return self.output_page(sid, m.group(1), m.group(2), flash)
            if path == "/slowdns":
                return self.slowdns_page(sid, flash)
            if path == "/features":
                return self.features_page(sid, flash)
            if path == "/sistem":
                return self.sistem_page()
            if path == "/log":
                return self.log_page(query.get("src", ["xray"])[0])
            if path == "/situs":
                return self.situs_page(query.get("user", [""])[0])
            if path == "/pengaturan":
                return self.pengaturan_page(sid, flash)
            if path == "/pengaturan/backup":
                return self.backup_download()
            if path == "/installer":
                return self.installer_page(sid, flash)
            if path == "/installer/log":
                offset = int(query.get("offset", ["0"])[0] or 0)
                data, nxt = INSTALLER.read_log(offset)
                body = json.dumps({"log": data, "offset": nxt,
                                   "running": INSTALLER.running,
                                   "result": INSTALLER.result})
                return self.send_html(body, headers={
                    "Content-Type": "application/json"})
        except StateError as e:
            return self.send_html(page("Error", "<h2>Error</h2>"
                                       "<section class=\"card\">%s</section>"
                                       % esc(e)), 400)
        except Exception as e:
            return self.send_html(page("Error", "<h2>Error</h2>"
                                       "<section class=\"card\">%s</section>"
                                       % esc(e)), 500)
        return self.send_html(page("404", "<h2>Tidak ditemukan</h2>"), 404)

    # ---- POST ----
    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        if path.startswith("/panel/"):
            path = path[len("/panel"):]
        form = self.form()
        if path == "/login":
            return self.login_submit(form)
        sid = self.require_login()
        if not sid:
            return
        if not self.check_csrf(sid, form):
            return self.send_html(page("Error", "<h2>CSRF tidak valid</h2>"),
                                  403)
        try:
            if path == "/logout":
                return self.redirect("/panel/login", {
                    "Set-Cookie": "rz_session=; Path=/panel; Max-Age=0; "
                                  "HttpOnly; SameSite=Lax"})
            if path == "/buat":
                acc = STATE.create_account(
                    form.get("proto", ""), form.get("user", ""),
                    int(form.get("days") or 0),
                    form.get("limit_ip") or None,
                    form.get("password", ""))
                self._tg_notify("ROODYZAIN: akun %s %s dibuat, exp %s."
                                % (acc["proto"].upper(), acc["user"],
                                   acc["exp"]))
                return self.redirect("/panel/akun/%s/%s?msg=%s" % (
                    acc["proto"], acc["user"],
                    urllib.parse.quote("Akun berhasil dibuat")))
            m = re.match(r"^/akun/(vless|vmess|trojan|shadowsocks|hysteria2|ssh)/"
                         r"([a-z0-9_-]+)/(hapus|renew|unblock|block)$", path)
            if m:
                proto, user, act = m.groups()
                if act in ("unblock", "block"):
                    (STATE.unblock_user if act == "unblock" else STATE.block_user)(user)
                    return self.redirect("/panel/akun?msg=" + urllib.parse.quote(
                        "Akun %s %s" % (user, "di-unblock" if act == "unblock" else "di-block")))
                if act == "hapus":
                    STATE.delete_account(proto, user)
                    return self.redirect("/panel/akun?msg=" +
                                         urllib.parse.quote(
                                             "Akun %s dihapus" % user))
                STATE.renew_account(proto, user, int(form.get("days") or 0))
                return self.redirect("/panel/akun/%s/%s?msg=%s" % (
                    proto, user, urllib.parse.quote("Masa aktif ditambah")))
            if path == "/pengaturan/domain":
                STATE.set_domain(form.get("domain", ""))
                return self.redirect("/panel/pengaturan?msg=" +
                                     urllib.parse.quote(
                                         "Domain disimpan. Ganti domain "
                                         "penuh (sertifikat) lewat menu "
                                         "terminal."))
            if path == "/pengaturan/update-check":
                return self.update_check()
            if path == "/pengaturan/telegram":
                STATE.telegram_set(form.get("token", "").strip(),
                                   form.get("chat_id", "").strip(),
                                   form.get("enabled") == "on")
                return self.redirect("/panel/pengaturan?msg=" +
                                     urllib.parse.quote(
                                         "Notifikasi Telegram disimpan."))
            if path == "/pengaturan/telegram-test":
                STATE.telegram_send(
                    "ROODYZAIN Panel — tes notifikasi Telegram OK.")
                return self.redirect("/panel/pengaturan?msg=" +
                                     urllib.parse.quote(
                                         "Pesan tes terkirim ke Telegram."))
            if path == "/pengaturan/backup-telegram":
                kirim_backup_telegram()
                st = _sched_state(); st["last_backup"] = int(time.time())
                _save_sched_state(st)
                return self.redirect("/panel/pengaturan?msg=" +
                                     urllib.parse.quote(
                                         "Backup terkirim ke Telegram."))
            if path == "/pengaturan/tema":
                STATE.theme_set(form.get("theme", ""))
                return self.redirect("/panel/pengaturan?msg=" +
                                     urllib.parse.quote("Tema diganti."))
            if path == "/pengaturan/update-auto":
                st = update_state()
                st["auto"] = form.get("auto") == "on"
                save_update_state(st)
                return self.redirect("/panel/pengaturan?msg=" +
                                     urllib.parse.quote(
                                         "Cek update otomatis disimpan."))
            if path == "/slowdns/nameserver":
                STATE.set_nameservers(
                    form.get("hc", ""), form.get("x1ft", ""),
                    form.get("ns1ft", ""), form.get("dnstt", ""))
                return self.redirect("/panel/slowdns?msg=" +
                                     urllib.parse.quote(
                                         "Nameserver disimpan, SlowDNS "
                                         "direstart. Pastikan record NS "
                                         "sudah dipasang."))
            if path == "/features/domain2":
                mode = form.get("mode", "")
                if mode == "set":
                    d2 = form.get("domain2", "").strip().lower()
                    if not DOMAIN_RE.match(d2):
                        raise StateError("Format domain kedua tidak valid.")
                    JOB.start("Domain kedua " + d2, lambda: run_cmd(
                        ["domain2", "set", d2], timeout=900))
                elif mode == "hapus":
                    JOB.start("Hapus domain kedua", lambda: run_cmd(
                        ["domain2", "hapus"], timeout=900))
                else:
                    raise StateError("Mode domain kedua tidak valid.")
                return self.redirect("/panel/features?msg=" +
                                     urllib.parse.quote(
                                         "Domain kedua dijalankan, "
                                         "lihat log Features."))
            if path == "/trial":
                acc = STATE.create_trial()
                self._tg_notify("ROODYZAIN: trial %s dibuat." % acc["user"])
                return self.redirect("/panel/akun/vless/%s?msg=%s" % (
                    acc["user"], urllib.parse.quote(
                        "Trial 1 hari berhasil dibuat")))
            if path.startswith("/features/"):
                return self.features_action(sid, path, form)
            if path == "/installer/start":
                INSTALLER.start(form.get("domain", "").strip().lower(),
                                form.get("domain_dnstt", "").strip().lower(),
                                form.get("install_password", ""))
                return self.redirect("/panel/installer")
        except (StateError, ValueError) as e:
            return self.send_html(page(
                "Error", "<h2>Gagal</h2><section class=\"card\">%s</section>"
                "<p class=\"mut\"><a href=\"/panel/\">Kembali</a></p>"
                % esc(e)), 400)
        return self.send_html(page("404", "<h2>Tidak ditemukan</h2>"), 404)

    def _tg_notify(self, text):
        try:
            STATE.telegram_send(text)
        except Exception:
            pass

    def log_page(self, src):
        sources = {
            "xray": ("Xray", ["journalctl", "-u", "xray", "-n", "100",
                              "--no-pager"]),
            "haproxy": ("HAProxy", ["journalctl", "-u", "haproxy",
                                    "-n", "100", "--no-pager"]),
            "nginx": ("Nginx", ["journalctl", "-u", "nginx", "-n", "100",
                                "--no-pager"]),
            "slowdns": ("SlowDNS", ["journalctl", "-u", "slowdns-1ftunnel",
                                    "-n", "100", "--no-pager"]),
            "panel": ("Panel", ["journalctl", "-u", "roodyzain-panel",
                                "-n", "100", "--no-pager"]),
            "access": ("Access Xray", None),
        }
        if src not in sources:
            src = "xray"
        label, cmd = sources[src]
        if cmd is None:
            try:
                lines = open(os.environ.get(
                    "RZ_ACCESS_LOG", "/var/log/xray/access.log"),
                    errors="ignore").read().splitlines()[-100:]
                text = "\n".join(lines) or "(log kosong)"
            except OSError:
                text = "(access log tidak ditemukan)"
        elif DRY_RUN:
            text = "[DRY-RUN] " + " ".join(cmd)
        else:
            try:
                r = subprocess.run(cmd, timeout=15, capture_output=True,
                                   text=True)
                text = (r.stdout + r.stderr).strip() or "(log kosong)"
            except Exception as e:
                text = "Gagal baca log: %s" % e
        chips = "".join(
            '<a class="chip%s" href="/panel/log?src=%s">%s</a>'
            % (" on" if k == src else "", k, v[0])
            for k, v in sources.items())
        body = ('<h2>Log Server — %s</h2><div class="chips" '
                'style="margin-bottom:12px">%s</div>'
                '<pre class="log">%s</pre>'
                '<p class="mut" style="margin-top:8px">100 baris '
                'terakhir. Refresh halaman buat log terbaru.</p>'
                % (label, chips, esc(text[-12000:])))
        self.send_html(page("Log Server", body, "pengaturan"))

    def situs_page(self, user=""):
        """Situs Dikunjungi: padanan Features [14] sitestat terminal —
        domain/IP tujuan + akun dari access log Xray, total + per akun."""
        if user and not re.match(r"^[a-z0-9_-]{1,32}$", user):
            user = ""
        d = STATE.sites_visited(user or None)
        chips = ('<a class="chip%s" href="/panel/situs">Semua akun</a>'
                 % ("" if user else " on"))
        chips += "".join(
            '<a class="chip%s" href="/panel/situs?user=%s">%s</a>'
            % (" on" if u == user else "", esc(u), esc(u))
            for u in d["users"])
        top_rows = "".join(
            '<div class="row"><span>%s</span><b>%d koneksi</b></div>'
            % (esc(dom), n) for dom, n in d["top"]) or \
            '<p class="mut">Belum ada koneksi tercatat di access log.</p>'
        user_rows = "".join(
            '<div class="row"><span><a href="/panel/situs?user=%s">%s</a>'
            '</span><b>%d koneksi</b></div>' % (esc(u), esc(u), n)
            for u, n in d["per_user"]) or \
            '<p class="mut">Belum ada akun tercatat di access log.</p>'
        judul = ("15 situs teratas — %s" % esc(user)) if user else \
            "15 situs teratas (semua akun)"
        body = """
<h2>Situs Dikunjungi</h2>
<div class="chips" style="margin-bottom:12px">%s</div>
<section class="card"><b>%s</b>
<div class="row"><span>Total koneksi tercatat</span><b>%d</b></div>
%s
<p class="mut" style="margin-top:8px">Hanya domain/IP tujuan.
Isi halaman HTTPS tidak tercatat (terenkripsi).</p></section>
<section class="card"><b>Koneksi per akun</b>%s</section>
""" % (chips, judul, d["total"], top_rows, user_rows)
        self.send_html(page("Situs Dikunjungi", body, "features"))

    # ---- halaman ----
    def login_page(self, error=""):
        body = """
<h2>Login</h2>
<section class="card" style="text-align:center;padding:24px 18px">
<div class="logo" style="font-size:24px">ROODYZAIN</div>
<p class="mut" style="margin:6px 0 14px">Masuk panel kelola akun</p>
%s
<form method="post" action="/panel/login">
<input type="password" name="password" placeholder="Password panel"
 autocomplete="current-password" required>
<button class="btn">Masuk</button></form>
<p class="mut" style="margin-top:10px">Password saja, tanpa username</p>
</section>""" % (('<div class="flash err">%s</div>' % esc(error))
                 if error else "")
        self.send_html(page("Login", body))

    def login_submit(self, form):
        ip = self.client_address[0]
        now = time.time()
        fails = [t for t in LOGIN_FAILS.get(ip, []) if now - t < 300]
        if len(fails) >= 10:
            return self.login_page("Terlalu banyak gagal. Tunggu 5 menit.")
        if check_password(form.get("password", "")):
            LOGIN_FAILS.pop(ip, None)
            cookie = ("rz_session=%s; Path=/panel; Max-Age=%d; HttpOnly; "
                      "SameSite=Lax" % (make_session(), 7 * 24 * 3600))
            return self.redirect("/panel/", {"Set-Cookie": cookie})
        fails.append(now)
        LOGIN_FAILS[ip] = fails
        return self.login_page("Password salah.")

    def dashboard(self, flash=""):
        accs = STATE.accounts()
        today = date.today()
        aktif = soon = 0
        for a in accs:
            try:
                left = (date.fromisoformat(a["exp"]) - today).days
            except ValueError:
                continue
            if left >= 0:
                aktif += 1
            if 0 <= left <= 3:
                soon += 1
        online = STATE.online_users()
        install_card = ""
        if not bahan_terinstall():
            install_card = """
<h2>Instalasi</h2><section class="card">
<b>Bahan ROODYZAIN belum terinstall</b>
<p class="mut" style="margin:8px 0">HAProxy, Nginx, Xray, dan SlowDNS
dipasang dari panel — tidak perlu install lewat terminal semua.</p>
<a href="/panel/installer"><button class="btn">Start Installation</button></a>
</section>"""
        upd = update_state()
        upd_card = ""
        if upd.get("latest") and upd["latest"] != VERSION:
            upd_card = ('<section class="card"><b>Update panel v%s '
                        'tersedia</b><p class="mut" style="margin:8px 0">'
                        'Sekarang v%s. Update lewat Features → Update '
                        'Panel.</p></section>' % (esc(upd["latest"]), VERSION))
        body = """
%s%s
<h2>Dashboard</h2>
<div class="grid">
<div class="card stat"><b>%d</b><span>Akun aktif</span></div>
<div class="card stat"><b id="online-count">%d</b><span>Online sekarang • auto-refresh</span></div>
<div class="card stat"><b>%s</b><span>Trafik sejak boot</span></div>
<div class="card stat"><b>%d</b><span>Expired ≤ 3 hari</span></div>
</div>
%s
<section class="card"><b>Status service</b>
%s%s%s%s%s
<div class="row"><span>Panel</span><span class="ok">● Jalan v%s</span></div>
</section>
<script>
setInterval(function(){fetch('/panel/online.json').then(function(r){return r.json()})
.then(function(d){document.getElementById('online-count').textContent=
Object.keys(d.online).length;}).catch(function(){});},5000);
</script>
<p class="mut"><a href="/panel/sistem">Sistem ›</a> ·
<a href="/panel/log">Log Server ›</a> ·
<a href="/panel/situs">Situs Dikunjungi ›</a> ·
<a href="/panel/installer">Installer ›</a></p>
""" % (upd_card, install_card, aktif, len(online), traffic_text(), soon,
       server_info_card(),
       svc_row("xray", "Xray"), svc_row("haproxy", "HAProxy"),
       svc_row("nginx", "Nginx"), svc_row("slowdns-1ftunnel", "SlowDNS"),
       udpgw_row(), VERSION)
        self.send_html(page("Dashboard", body, "", flash))

    def buat_page(self, sid, flash=""):
        labels = {"vless": "VLESS", "vmess": "VMess", "trojan": "Trojan",
                  "shadowsocks": "Shadowsocks", "hysteria2": "Hysteria2",
                  "ssh": "SSH"}
        chips = "".join(
            '<button type="button" class="chip%s" data-proto="%s">%s</button>'
            % (" on" if p == "vless" else "", p, labels[p])
            for p in PROTOS)
        body = """
<h2>Buat Akun</h2>
<section class="card">
<form method="post" action="/panel/buat">%s
<input type="hidden" name="proto" id="proto" value="vless">
<label>Protokol</label><div class="chips">%s</div>
<label>Username</label>
<input name="user" maxlength="32" required placeholder="pembeli01">
<div id="pwrow" style="display:none"><label id="pwlabel">Password</label>
<input name="password" maxlength="64"
 placeholder="kosong = dibuatkan (Hysteria2)"></div>
<label>Masa aktif (hari)</label>
<input name="days" type="number" min="1" max="3650" value="30" required>
<label>Limit IP (0 = Bebas, kosong = default %d)</label>
<input name="limit_ip" type="number" min="0" max="100" placeholder="%d">
<button class="btn">Buat Akun</button></form>
<p class="mut" style="margin-top:10px">Urutan sama menu terminal:
User → Masa aktif → Limit IP. Trojan passwordnya UUID, Shadowsocks acak 16 karakter.</p>
</section>
<section class="card"><b>Trial 1 hari</b>
<p class="mut" style="margin:8px 0">Sekali klik, akun VLESS trial
1 hari limit IP 3.</p>
<form method="post" action="/panel/trial">%s
<button class="btn ghost">Buat Trial 1 Hari</button></form></section>
<script>
document.querySelectorAll('.chip').forEach(function(c){
 c.onclick=function(){
  document.querySelectorAll('.chip').forEach(function(x){x.classList.remove('on')});
  c.classList.add('on');
  document.getElementById('proto').value=c.dataset.proto;
  document.getElementById('pwrow').style.display=
    (c.dataset.proto==='ssh'||c.dataset.proto==='hysteria2')?'block':'none';
  document.getElementById('pwlabel').textContent=c.dataset.proto==='ssh'?'Password SSH':'Password Hysteria2 (kosong = acak)';
 };});
</script>""" % (csrf_field(sid), chips, STATE.limit_ip_default(),
               STATE.limit_ip_default(), csrf_field(sid))
        self.send_html(page("Buat Akun", body, "buat", flash))

    def akun_page(self, sid=None, flash=""):
        online = STATE.online_detail()
        locked = STATE.locked_users()
        today = date.today()
        rows = []
        for a in sorted(STATE.accounts(),
                        key=lambda x: (x["proto"], x["user"])):
            try:
                left = (date.fromisoformat(a["exp"]) - today).days
            except ValueError:
                left = -999
            if left < 0:
                badge = '<span class="badge off">Expired</span>'
            elif left <= 3:
                badge = '<span class="badge warn">%d hari lagi</span>' % left
            else:
                badge = '<span class="badge off">%d hari</span>' % left
            lim = STATE.limit_ip_get(a["user"])
            limtxt = ("limit %d" % lim) if lim else "limit bebas"
            if a["user"] in locked and a["proto"] in (
                    "vless", "vmess", "trojan", "shadowsocks"):
                dot = '<span class="dot-st block-dot"></span>'
                badge = '<span class="badge block">⛔ Block</span>'
                status = '<span class="block-txt">● Block • melebihi %s</span>' % limtxt
                if sid:
                    status += ('<form method="post" action="/panel/akun/%s/%s/unblock">%s'
                               '<button class="unblock">Unblock</button></form>'
                               % (a["proto"], a["user"], csrf_field(sid)))
            elif (a["proto"] + ":" + a["user"]) in online or (
                    a["proto"] in ("vless", "vmess", "trojan",
                                   "shadowsocks")
                    and ("xray:" + a["user"]) in online):
                # Kunci per protokol: log Xray tidak menyalakan SSH.
                _k = a["proto"] + ":" + a["user"]
                if _k not in online:
                    _k = "xray:" + a["user"]
                n = online[_k]["count"]
                dot = '<span class="dot-st on-dot"></span>'
                status = ('<span class="st-txt on-txt">● Online • %d IP/device • %s</span>'
                          % (n, limtxt))
            else:
                dot = '<span class="dot-st off-dot"></span>'
                status = '<span class="st-txt mut">○ Offline • %s</span>' % limtxt
            rows.append(
                '<div class="row akun-row" data-user="%s" data-proto="%s" data-limit="%s">'
                '<div style="display:flex;gap:11px;'
                'align-items:center"><div class="avatar-wrap">'
                '<div class="avatar">%s</div>%s</div><div>'
                '<a href="/panel/akun/%s/%s"><b>%s</b></a>'
                '<div class="mut">%s • exp %s</div>'
                '<div>%s</div></div></div>%s</div>'
                % (esc(a["user"]), esc(a["proto"]), esc(limtxt),
                   esc(a["user"][:1].upper()), dot, a["proto"], a["user"],
                   esc(a["user"]), a["proto"].upper(), esc(a["exp"]),
                   status, badge))
        script = """<script>
function refreshOnline(){fetch('/panel/online.json')
 .then(function(r){return r.json()}).then(function(d){
  document.querySelectorAll('.akun-row').forEach(function(row){
   var u=row.dataset.user,pr=row.dataset.proto,
       dot=row.querySelector('.dot-st'),st=row.querySelector('.st-txt');
   if(!dot||!st)return;
   if(d.locked.indexOf(u)>=0&&(pr==='vless'||pr==='vmess'||
      pr==='trojan'||pr==='shadowsocks'))return;
   var n=d.online[pr+':'+u];
   if(!n&&(pr==='vless'||pr==='vmess'||pr==='trojan'||pr==='shadowsocks'))
     n=d.online['xray:'+u];
   if(n){dot.className='dot-st on-dot';
     st.className='st-txt on-txt';
     st.textContent='● Online • '+n+' IP/device • '+row.dataset.limit;}
   else{dot.className='dot-st off-dot';st.className='st-txt mut';
     st.textContent='○ Offline • '+row.dataset.limit;}
  });}).catch(function(){});}
setInterval(refreshOnline,5000);
</script>"""
        body = ("<h2>Akun</h2><p class=\"mut\">Status online "
                "auto-refresh tiap 5 detik.</p>"
                "<section class=\"card\">%s</section>%s"
                % ("".join(rows) or '<p class="mut">Belum ada akun.</p>',
                   script))
        self.send_html(page("Akun", body, "akun", flash))

    def output_page(self, sid, proto, user, flash=""):
        acc = STATE.get_account(proto, user)
        if not acc:
            raise StateError("Akun tidak ditemukan.")
        outs = []
        for title, content in STATE.output_sections(acc):
            outs.append(
                '<div class="out"><h3>%s</h3><div class="link">%s</div>'
                '<button class="copy" data-copy="%s">Salin</button></div>'
                % (esc(title), esc(content), esc(content)))
        body = """
<h2>Output Akun — %s</h2>
<section class="card">%s</section>
<section class="card"><b>Perpanjang</b>
<form method="post" action="/panel/akun/%s/%s/renew">%s
<label>Tambah masa aktif (hari)</label>
<input name="days" type="number" min="1" max="3650" value="30" required>
<button class="btn ghost">Perpanjang</button></form>
<form method="post" action="/panel/akun/%s/%s/hapus"
 onsubmit="return confirm('Hapus akun %s?')">%s
<button class="btn danger">Hapus Akun</button></form></section>
<script>
document.querySelectorAll('[data-copy]').forEach(function(b){
 b.onclick=function(){
  var t=b.dataset.copy;
  function done(){b.textContent='Tersalin ✓';
    setTimeout(function(){b.textContent='Salin'},1500);}
  if(navigator.clipboard&&navigator.clipboard.writeText){
    navigator.clipboard.writeText(t).then(done);
  }else{
    var ta=document.createElement('textarea');ta.value=t;
    document.body.appendChild(ta);ta.select();
    document.execCommand('copy');ta.remove();done();
  }};});
</script>""" % (esc(user), "".join(outs), proto, user, csrf_field(sid),
               proto, user, esc(user), csrf_field(sid))
        self.send_html(page("Output " + user, body, "akun", flash))

    def slowdns_page(self, sid=None, flash=""):
        sd = STATE.slowdns_info()
        rows = [svc_row("slowdns-1ftunnel", "SlowDNS (HC+1FTunnel+DNSTT)"),
                svc_row("xray", "Xray DNSTT")]
        if sd["x1ft_domain"]:
            rows.append('<div class="row"><span>Nameserver 1FTunnel</span>'
                        '<span class="mut">%s</span></div>'
                        % esc(sd["x1ft_domain"]))
        if sd.get("hc_domain"):
            rows.append('<div class="row"><span>SlowDNS HC</span>'
                        '<span class="mut">%s • type NULL</span></div>'
                        % esc(sd["hc_domain"]))
        if sd["dnstt_domain"]:
            rows.append('<div class="row"><span>DNSTT DeemXray</span>'
                        '<span class="mut">%s • type CAA</span></div>'
                        % esc(sd["dnstt_domain"]))
        rows.append('<div class="row"><span>Akun online %d menit</span>'
                    '<b>%d</b></div>' % (STATE.online_window(),
                                         len(STATE.online_users())))
        if sd.get("pubkey"):
            rows.append('<div class="row"><span>Public key 1FTunnel</span>'
                        '<span class="mut">%s…</span></div>'
                        % esc(sd["pubkey"][:16]))
        if sd.get("hc_pubkey"):
            rows.append('<div class="row"><span>Public key HC</span>'
                        '<span class="mut">%s…</span></div>'
                        % esc(sd["hc_pubkey"][:16]))
        trial = ""
        if sid:
            trial = ('<section class="card"><b>Trial 1 hari</b>'
                     '<form method="post" action="/panel/trial">%s'
                     '<button class="btn">Buat Trial 1 Hari</button>'
                     '</form></section>' % csrf_field(sid))
        dom = STATE.domain()
        ip = sd.get("ip") or dom
        ns_rows = "".join(
            '<div class="row"><span>NS %s</span><span class="mut">'
            '→ %s</span></div>' % (esc(n), esc(dom))
            for n in (sd["hc_domain"], sd["x1ft_domain"],
                      sd["ns1ft_domain"], sd["dnstt_domain"]) if n)
        edit = ""
        if sid:
            edit = """
<section class="card"><b>Edit Nameserver SlowDNS</b>
<p class="mut" style="margin:8px 0">Ganti nameserver tanpa terminal.
Sesudah simpan, SlowDNS direstart dan output akun ikut berubah.
Record NS di bawah wajib dipasang di DNS (Cloudflare) menunjuk ke
domain utama VPS ini, kalau tidak SlowDNS tidak connect dari HP.</p>
<form method="post" action="/panel/slowdns/nameserver">%s
<label>Nameserver HC (HTTP Custom, type NULL)</label>
<input name="hc" value="%s" placeholder="slow.id.contoh.web.id">
<label>Nameserver 1FTunnel Xray (type 1F)</label>
<input name="x1ft" value="%s" placeholder="x1ft-id.contoh.web.id">
<label>Nameserver 1FTunnel SSH (type 1F)</label>
<input name="ns1ft" value="%s" placeholder="ns1ft-id.contoh.web.id">
<label>Nameserver DNSTT DeemXray (type CAA)</label>
<input name="dnstt" value="%s" placeholder="dnstt.id.contoh.web.id">
<button class="btn">Simpan Nameserver</button></form>
<h2 style="margin-top:18px">Record DNS yang harus dipasang</h2>
<div class="row"><span>A %s</span><span class="mut">→ %s</span></div>
%s
<p class="mut" style="margin-top:8px">Di Cloudflare: record NS
proxy harus abu-abu (DNS only), TTL otomatis. Nameserver boleh
subdomain domain lain asal record NS-nya menunjuk domain utama ini.</p>
</section>""" % (csrf_field(sid), esc(sd["hc_domain"]),
                esc(sd["x1ft_domain"]), esc(sd["ns1ft_domain"]),
                esc(sd["dnstt_domain"]), esc(dom), esc(ip), ns_rows)
        body = ("<h2>Status SlowDNS</h2><section class=\"card\">%s"
                "<p class=\"mut\" style=\"margin-top:10px\">Output akun "
                "HC (VLESS/SSH, type NULL) + 1FTunnel + DNSTT DeemXray "
                "VLESS type CAA, MTU 1200.</p></section>%s%s"
                % ("".join(rows), edit, trial))
        self.send_html(page("SlowDNS", body, "slowdns", flash))

    # ---- Features ----
    def features_page(self, sid, flash=""):
        csrf = csrf_field(sid)
        quota = STATE.quota_list()
        quota_rows = "".join(
            '<div class="row"><span>%s</span><span class="mut">%s</span></div>'
            % (esc(u), "tanpa batas" if g == 0 else "%d GB" % g)
            for u, g in sorted(quota.items())) or \
            '<p class="mut">Belum ada kuota diset.</p>'
        backups = []
        try:
            backups = sorted(
                [f for f in os.listdir("/root")
                 if f.startswith("roodyzain-backup") and
                 f.endswith(".tar.gz")], reverse=True)[:10]
        except OSError:
            pass
        backup_rows = "".join(
            '<div class="row"><span class="mut">%s</span>'
            '<form method="post" action="/panel/features/restore" '
            'onsubmit="return confirm(\'Restore %s? Config sekarang '
            'ditimpa.\')">%s<input type="hidden" name="file" value="%s">'
            '<button class="chip">Restore</button></form></div>'
            % (esc(f), esc(f), csrf, esc(f)) for f in backups) or \
            '<p class="mut">Belum ada backup di /root.</p>'
        svc_btns = "".join(
            '<form method="post" action="/panel/features/restart" '
            'style="display:inline">%s<input type="hidden" name="svc" '
            'value="%s"><button class="chip">%s</button></form> '
            % (csrf, svc, label)
            for svc, label in (("xray", "Xray"), ("haproxy", "HAProxy"),
                               ("nginx", "Nginx"),
                               ("slowdns-1ftunnel", "SlowDNS"),
                               ("hysteria2", "Hysteria2"),
                               ("dropbear", "Dropbear"),
                               ("semua", "Semua")))
        log = JOB.read()
        udpgw_html = udpgw_row()
        body = """
<h2>Features</h2>
<section class="card"><b>Trial 1 hari</b>
<p class="mut" style="margin:8px 0">Sekali klik: akun VLESS trial
1 hari, limit IP 3, output lengkap HC + 1FTunnel + DNSTT.</p>
<form method="post" action="/panel/trial">%s
<button class="btn">Buat Trial 1 Hari</button></form></section>

<section class="card"><b>Situs Dikunjungi</b>
<p class="mut" style="margin:8px 0">Domain/IP yang dikunjungi akun
dari access log Xray — total + per akun, sama menu terminal
Features [14].</p>
<a href="/panel/situs"><button class="btn ghost">Lihat Situs
Dikunjungi ›</button></a></section>

<section class="card"><b>Limit IP</b>
<div class="row"><span>Default sekarang</span><b>%d IP</b></div>
<form method="post" action="/panel/features/limit-default">%s
<label>Limit IP default (0 = bebas)</label>
<input name="limit" type="number" min="0" max="100" required>
<button class="btn ghost">Simpan Default</button></form>
<form method="post" action="/panel/features/limit-user">%s
<label>Username</label><input name="user" maxlength="32" required>
<label>Limit IP user (0 = bebas)</label>
<input name="limit" type="number" min="0" max="100" required>
<button class="btn ghost">Simpan Limit User</button></form>
<form method="post" action="/panel/features/autolock">%s
<label>Auto-lock akun melebihi limit</label>
<select name="mode"><option value="on">Nyala</option>
<option value="off">Mati</option></select>
<button class="btn ghost">Terapkan Auto-lock</button></form></section>

<section class="card"><b>Kuota</b>%s
<form method="post" action="/panel/features/quota">%s
<label>Username</label><input name="user" maxlength="32" required>
<label>Kuota GB (0 = tanpa batas)</label>
<input name="gb" type="number" min="0" required>
<button class="btn ghost">Simpan Kuota</button></form>
<p class="mut" style="margin-top:8px">Kuota ambang laporan dari
jumlah koneksi, sama seperti menu terminal.</p></section>

<section class="card"><b>Guard</b>
<div class="row"><span>Status</span><span class="mut">%s</span></div>
<form method="post" action="/panel/features/guard">%s
<select name="mode"><option value="on">Nyalakan</option>
<option value="off">Matikan</option>
<option value="scan">Pindai sekarang</option></select>
<button class="btn ghost">Terapkan Guard</button></form></section>

<section class="card"><b>Cloudflare WARP</b>
<div class="row"><span>Status</span><span class="mut">%s</span></div>
<form method="post" action="/panel/features/warp">%s
<select name="mode"><option value="on">Nyalakan</option>
<option value="off">Matikan</option></select>
<button class="btn ghost">Terapkan WARP</button></form>
<p class="mut" style="margin-top:8px">Buat VPS routing jelek;
tidak memperbaiki SlowDNS RTO.</p></section>

<section class="card"><b>Backup / Restore</b>%s
<form method="post" action="/panel/features/backup">%s
<button class="btn ghost">Buat Backup Sekarang</button></form>
<div class="row" style="margin-top:8px"><span>Unduh state akun</span>
<a href="/panel/pengaturan/backup">Unduh ›</a></div></section>

<section class="card"><b>Domain Kedua</b>
<div class="row"><span>Domain kedua sekarang</span><b>%s</b></div>
<p class="mut" style="margin:8px 0">Satu VPS dua domain: record A
domain kedua menunjuk IP VPS ini, sertifikat SAN kedua domain
diterbitkan otomatis (Let's Encrypt, cadangan ZeroSSL). Link domain
kedua tampil di output akun.</p>
<form method="post" action="/panel/features/domain2"
 onsubmit="return confirm('Pasang domain kedua + terbitkan sertifikat?')">%s
<input type="hidden" name="mode" value="set">
<label>Domain kedua (sudah mengarah ke VPS ini)</label>
<input name="domain2" placeholder="id2.contoh.web.id" required>
<button class="btn ghost">Pasang Domain Kedua</button></form>
<form method="post" action="/panel/features/domain2"
 onsubmit="return confirm('Hapus domain kedua?')">%s
<input type="hidden" name="mode" value="hapus">
<button class="btn ghost">Hapus Domain Kedua</button></form></section>

<section class="card"><b>Ganti Domain</b>
<div class="row"><span>Domain sekarang</span><b>%s</b></div>
<form method="post" action="/panel/features/domain"
 onsubmit="return confirm('Ganti domain + terbitkan sertifikat baru?')">%s
<label>Domain baru (sudah mengarah ke VPS ini)</label>
<input name="domain" required placeholder="id.contoh.web.id">
<button class="btn ghost">Ganti Domain + Sertifikat</button></form></section>

<section class="card"><b>UDPGW</b>
%s
<p class="mut" style="margin:8px 0">Gateway UDP badvpn buat sesi SSH,
port 7100-7600. Output akun SSH menampilkan UDPGW.</p>
<form method="post" action="/panel/features/restart">%s
<input type="hidden" name="svc" value="udpgw">
<button class="btn ghost">Restart UDPGW</button></form></section>

<section class="card"><b>Fix</b>
<p class="mut" style="margin:8px 0">Perbaiki service yang mati
(Xray/HAProxy/Nginx/SlowDNS/UDPGW/dll.) — hanya yang OFF direstart.</p>
<form method="post" action="/panel/features/fix">%s
<input type="hidden" name="mode" value="fix">
<button class="btn">Fix — Perbaiki Service</button></form>
<form method="post" action="/panel/features/fix">%s
<input type="hidden" name="mode" value="check">
<button class="btn ghost">Cek Saja (tanpa restart)</button></form></section>

<section class="card"><b>Restart Service</b>
<p class="mut" style="margin:8px 0">Ketuk service yang mau direstart.</p>
%s</section>

<section class="card"><b>Update</b>
<form method="post" action="/panel/features/update-script">%s
<select name="mode"><option value="check">Cek update script</option>
<option value="update">Update script sekarang</option></select>
<button class="btn ghost">Script ROODYZAIN</button></form>
<form method="post" action="/panel/features/update-panel"
 onsubmit="return confirm('Update panel? Panel restart sebentar.')">%s
<button class="btn ghost">Update Panel dari GitHub</button></form></section>

<h2>Log Features%s</h2>
<pre class="log">%s</pre>
""" % (csrf, STATE.limit_ip_default(), csrf, csrf, csrf,
       quota_rows, csrf,
       esc(cmd_status(["guard", "status"])), csrf,
       esc(cmd_status(["warp", "status"])), csrf,
       backup_rows, csrf, esc(STATE.domain2() or "(belum ada)"),
       csrf, csrf, esc(STATE.domain()), csrf, udpgw_html, csrf, csrf,
       csrf, svc_btns, csrf, csrf,
       " (berjalan...)" if JOB.running else "",
       esc(log or "(belum ada log)"))
        self.send_html(page("Features", body, "features", flash))

    def features_action(self, sid, path, form):
        act = path[len("/features/"):]
        def go(msg):
            return self.redirect("/panel/features?msg=" +
                                 urllib.parse.quote(msg))
        if act == "limit-default":
            STATE.limit_ip_set_default(int(form.get("limit") or 0))
            return go("Limit IP default disimpan.")
        if act == "limit-user":
            user = form.get("user", "").strip().lower()
            STATE.limit_ip_set(user, int(form.get("limit") or 0))
            return go("Limit IP %s disimpan." % user)
        if act == "quota":
            STATE.quota_set(form.get("user", ""), int(form.get("gb") or 0))
            return go("Kuota disimpan.")
        if act == "restart":
            svc = form.get("svc", "")
            allowed = ("xray", "haproxy", "nginx", "slowdns-1ftunnel",
                       "hysteria2", "dropbear", "ssh")
            if svc == "udpgw":
                JOB.start("Restart UDPGW", lambda: "\n".join(
                    "badvpn-udpgw@%d: %s" % (port, run_cmd(
                        ["systemctl", "restart", "badvpn-udpgw@%d" % port],
                        timeout=60)) for port in UDPGW_PORTS))
            elif svc == "semua":
                JOB.start("Restart semua service", lambda: "\n".join(
                    "%s: %s" % (x, run_cmd(
                        ["systemctl", "restart", x], timeout=60))
                    for x in allowed))
            elif svc in allowed:
                JOB.start("Restart " + svc, lambda: run_cmd(
                    ["systemctl", "restart", svc], timeout=60))
            else:
                raise StateError("Service tidak dikenal.")
            return go("Restart dijalankan, lihat log.")
        if act == "fix":
            mode = form.get("mode", "fix")
            if mode not in ("fix", "check"):
                raise StateError("Mode fix tidak valid.")
            cmd = ["fix"] if mode == "fix" else ["fix", "--check"]
            JOB.start("Fix" if mode == "fix" else "Fix --check",
                      lambda: run_cmd(cmd, timeout=600))
            return go("Fix dijalankan, lihat log.")
        if act in ("guard", "warp", "autolock"):
            mode = form.get("mode", "")
            cmd = {"guard": ["guard", mode], "warp": ["warp", mode],
                   "autolock": ["limitip", "autolock", mode]}[act]
            if mode not in ("on", "off", "scan"):
                raise StateError("Mode tidak valid.")
            JOB.start("%s %s" % (act, mode),
                      lambda: run_cmd(cmd, timeout=600))
            return go("%s %s dijalankan, lihat log." % (act, mode))
        if act == "backup":
            JOB.start("Backup", lambda: run_cmd(
                ["backup", "backup"], timeout=300))
            return go("Backup dijalankan, lihat log.")
        if act == "restore":
            fname = os.path.basename(form.get("file", ""))
            if not (fname.startswith("roodyzain-backup") and
                    fname.endswith(".tar.gz")):
                raise StateError("File backup tidak valid.")
            JOB.start("Restore " + fname,
                      lambda: self._restore_backup(fname))
            return go("Restore dijalankan, lihat log.")
        if act == "domain":
            domain = form.get("domain", "").strip().lower()
            if not DOMAIN_RE.match(domain):
                raise StateError("Format domain tidak valid.")
            JOB.start("Ganti domain " + domain, lambda: run_cmd(
                ["manage-hostnames"], timeout=900,
                stdin_text=domain + "\ny\n"))
            return go("Ganti domain dijalankan, lihat log.")
        if act == "update-script":
            mode = form.get("mode", "check")
            if mode not in ("check", "update"):
                raise StateError("Mode tidak valid.")
            JOB.start("Update script " + mode, lambda: run_cmd(
                ["selfupdate", mode], timeout=900,
                env_extra={"RZ_SELFUPDATE_AUTO": "1"}))
            return go("Update script dijalankan, lihat log.")
        if act == "update-panel":
            JOB.start("Update panel", self._update_panel)
            return go("Update panel dijalankan, lihat log.")
        raise StateError("Aksi Features tidak dikenal.")

    def _restore_backup(self, fname):
        path = os.path.join("/root", fname)
        if DRY_RUN:
            return "[DRY-RUN] restore " + path
        if not os.path.isfile(path):
            raise StateError("File backup tidak ditemukan.")
        with tarfile.open(path) as tf:
            for m in tf.getmembers():
                if m.name.startswith("/") or ".." in m.name.split("/"):
                    raise StateError("Backup berisi path tidak aman.")
            tf.extractall("/")
        out = []
        for svc in ("xray", "haproxy", "nginx"):
            out.append("%s: %s" % (svc, run_cmd(
                ["systemctl", "restart", svc], timeout=60)))
        return "Restore selesai.\n" + "\n".join(out)

    def _update_panel(self):
        if DRY_RUN:
            return "[DRY-RUN] update panel dari GitHub"
        work = "/tmp/roodyzain-panel-update"
        shutil.rmtree(work, ignore_errors=True)
        os.makedirs(work)
        tarball = os.path.join(work, "panel.tar.gz")
        url = ("https://github.com/roodyzain7/roodyzain-panel/archive/"
               "refs/heads/main.tar.gz")
        req = urllib.request.Request(url, headers={"User-Agent": "rz-panel"})
        with urllib.request.urlopen(req, timeout=120) as r, \
                open(tarball, "wb") as f:
            shutil.copyfileobj(r, f)
        with tarfile.open(tarball) as tf:
            for m in tf.getmembers():
                if m.name.startswith("/") or ".." in m.name.split("/"):
                    raise StateError("Tarball panel berisi path tidak aman.")
            tf.extractall(work)
        src = os.path.join(work, "roodyzain-panel-main")
        files = ["panel.py", "rzstate.py", "apply-panel-routing.py",
                 "install-panel.sh", "VERSION", "README.md"]
        for fn in files:
            if not os.path.isfile(os.path.join(src, fn)):
                raise StateError("File panel %s tidak ditemukan." % fn)
        for fn in ("panel.py", "rzstate.py"):
            r = subprocess.run(["python3", "-m", "py_compile",
                                os.path.join(src, fn)],
                               capture_output=True, text=True, timeout=60)
            if r.returncode != 0:
                raise StateError("Panel baru gagal py_compile %s." % fn)
        backup = os.path.join(
            DATA_DIR, "backup-panel-" + time.strftime("%Y%m%d-%H%M%S"))
        os.makedirs(backup, exist_ok=True)
        for fn in files:
            cur = os.path.join(BASE_DIR, fn)
            if os.path.isfile(cur):
                shutil.copy2(cur, os.path.join(backup, fn))
            shutil.copy2(os.path.join(src, fn), cur)
        subprocess.Popen(["bash", "-c",
                          "sleep 2; systemctl restart roodyzain-panel"])
        return ("Panel diperbarui, backup lama di %s. "
                "Panel restart sebentar." % backup)

    def sistem_page(self):
        s = system_info()
        body = """<h2>Sistem</h2>
%s
<section class="card"><b>Pemakaian</b>
<div class="row"><span>RAM</span><b>%s</b></div>
<div class="meter"><i style="width:%d%%"></i></div>
<div class="row" style="margin-top:8px"><span>Disk</span><b>%s</b></div>
<div class="meter"><i style="width:%d%%"></i></div>
</section>
<section class="card"><b>Status service</b>%s%s%s%s%s</section>
""" % (server_info_card(), s["ram"], s["ram_pct"], s["disk"],
       s["disk_pct"], svc_row("xray", "Xray"),
       svc_row("haproxy", "HAProxy"), svc_row("nginx", "Nginx"),
       svc_row("slowdns-1ftunnel", "SlowDNS"), udpgw_row())
        self.send_html(page("Sistem", body, "pengaturan"))

    def pengaturan_page(self, sid, flash=""):
        tg = STATE.telegram_info()
        upd = update_state()
        checked = ("belum pernah" if not upd.get("checked") else
                   time.strftime("%d-%m-%Y %H:%M",
                                 time.localtime(upd["checked"])))
        theme_opts = "".join(
            '<option value="%s"%s>%s</option>'
            % (t, " selected" if t == STATE.theme_get() else "", t)
            for t in STATE.THEMES)
        body = """
<h2>Pengaturan</h2>
<section class="card"><b>Domain</b>
<form method="post" action="/panel/pengaturan/domain">%s
<label>Domain utama</label>
<input name="domain" value="%s" required>
<button class="btn ghost">Simpan Domain</button></form>
<p class="mut" style="margin-top:8px">Ganti domain penuh termasuk
sertifikat lewat Features → Ganti Domain.</p>
</section>
<section class="card"><b>Notifikasi Telegram</b>
<div class="row"><span>Status</span><b>%s</b></div>
<div class="row"><span>Token bot</span><span class="mut">%s</span></div>
<form method="post" action="/panel/pengaturan/telegram">%s
<label>Token bot dari @BotFather (kosong = token lama dipertahankan)</label>
<input name="token" type="password" autocomplete="off"
 placeholder="123456:ABC...">
<label>Chat ID pemilik</label>
<input name="chat_id" value="%s" placeholder="chat id angka">
<label>Notifikasi</label>
<select name="enabled"><option value="on"%s>Nyala</option>
<option value="off"%s>Mati</option></select>
<button class="btn ghost">Simpan Telegram</button></form>
<form method="post" action="/panel/pengaturan/telegram-test">%s
<button class="btn ghost">Tes Kirim Pesan</button></form>
<form method="post" action="/panel/pengaturan/backup-telegram">%s
<button class="btn ghost">Kirim Backup ke Telegram Sekarang</button></form>
<p class="mut" style="margin-top:8px">Akun/trial baru dari panel
dikirim ke bot Telegram pemilik sendiri. Token disimpan mode 600,
tidak pernah ditampilkan utuh. Backup otomatis terkirim tiap 7 hari
dan notifikasi akun expired ≤3 hari, selama Telegram nyala.</p></section>
<section class="card"><b>Tema Warna</b>
<form method="post" action="/panel/pengaturan/tema">%s
<label>Tema panel</label>
<select name="theme">%s</select>
<button class="btn ghost">Ganti Tema</button></form></section>
<section class="card"><b>Cek Update Otomatis</b>
<div class="row"><span>Versi panel</span><span class="badge">v%s</span></div>
<div class="row"><span>Versi terbaru diketahui</span>
<span class="mut">%s</span></div>
<div class="row"><span>Terakhir dicek</span><span class="mut">%s</span></div>
<form method="post" action="/panel/pengaturan/update-auto">%s
<select name="auto"><option value="on"%s>Nyala (cek tiap 6 jam)</option>
<option value="off"%s>Mati</option></select>
<button class="btn ghost">Simpan Cek Otomatis</button></form>
<p class="mut" style="margin-top:8px">Hanya mengecek + memberi tahu
di Dashboard; update tetap manual lewat Features.</p></section>
<section class="card">
<div class="row"><span>Log server</span>
<a href="/panel/log">Lihat ›</a></div>
<div class="row"><span>Backup database akun</span>
<a href="/panel/pengaturan/backup">Unduh ›</a></div>
<div class="row"><span>Versi panel</span><span class="badge">v%s</span></div>
<form method="post" action="/panel/pengaturan/update-check">%s
<button class="btn ghost">Cek Update Panel</button></form>
<div class="row" style="margin-top:8px"><span>Menu terminal (password)</span>
<span class="ok">Tidak dipasang — fokus panel</span></div>
<div class="row"><span>Installer bahan</span>
<a href="/panel/installer">Start Installation ›</a></div>
</section>
<section class="card">
<form method="post" action="/panel/logout">%s
<button class="btn danger">Keluar</button></form></section>
""" % (csrf_field(sid), esc(STATE._read("domain")),
       "AKTIF" if tg["enabled"] else "MATI",
       esc(tg["token_masked"] or "belum diatur"), csrf_field(sid),
       esc(tg["chat_id"]), " selected" if tg["enabled"] else "",
       "" if tg["enabled"] else " selected", csrf_field(sid),
       csrf_field(sid), csrf_field(sid), theme_opts, VERSION,
       esc("v" + upd["latest"] if upd.get("latest") else "-"),
       esc(checked), csrf_field(sid),
       " selected" if upd.get("auto", True) else "",
       "" if upd.get("auto", True) else " selected",
       VERSION, csrf_field(sid), csrf_field(sid))
        self.send_html(page("Pengaturan", body, "pengaturan", flash))

    def backup_download(self):
        data = backup_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "application/gzip")
        self.send_header("Content-Disposition",
                         "attachment; filename=roodyzain-backup.tar.gz")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def update_check(self):
        msg = "Tidak bisa cek update (jaringan?)."
        try:
            url = ("https://raw.githubusercontent.com/roodyzain7/"
                   "roodyzain-panel/main/VERSION")
            req = urllib.request.Request(
                url, headers={"User-Agent": "rz-panel"})
            with urllib.request.urlopen(req, timeout=10) as r:
                latest = r.read().decode().strip()
            msg = ("Panel sudah versi terbaru (v%s)." % VERSION
                   if latest == VERSION else
                   "Ada versi baru v%s (sekarang v%s). Update lewat "
                   "install-panel.sh ulang." % (latest, VERSION))
        except Exception:
            pass
        self.redirect("/panel/pengaturan?msg=" + urllib.parse.quote(msg))

    def installer_page(self, sid, flash=""):
        body = """
<h2>Start Installation</h2>
<section class="card">
<p class="mut">Pasang bahan ROODYZAIN (HAProxy, Nginx, Xray, SlowDNS,
tanpa menu terminal) langsung dari panel. Domain harus sudah mengarah ke VPS
ini; record NS domain DNSTT juga menunjuk ke VPS ini.</p>
<form method="post" action="/panel/installer/start">%s
<label>Domain utama</label>
<input name="domain" placeholder="id.contoh.web.id" required>
<label>Domain DNSTT DeemXray (kosong = dnstt.&lt;domain&gt;)</label>
<input name="domain_dnstt" placeholder="dnstt.id.contoh.web.id">
<label>Password instalasi ROODYZAIN</label>
<input name="install_password" type="password" required
 autocomplete="off">
<button class="btn" %s>%s</button></form>
<p class="mut" style="margin-top:10px">OS didukung: Ubuntu 20.04,
Ubuntu 22.04, Debian 12. Instalasi anti dobel (flock) dan anti-macet
(timeout 60 menit); log jalan langsung di bawah.</p>
</section>
<h2>Log instalasi</h2>
<div id="banner" style="display:none;text-align:center;font-size:22px;
 font-weight:800;padding:18px 12px;margin:12px 0;border-radius:14px;
 border:2px solid currentColor"></div>
<pre class="log" id="log">(belum ada log)</pre>
<p class="mut" id="status"></p>
<script>
var offset=0,logEl=document.getElementById('log'),
    stEl=document.getElementById('status'),
    bnEl=document.getElementById('banner');
function poll(){
 fetch('/panel/installer/log?offset='+offset)
  .then(function(r){if(!r.ok)throw new Error(r.status);return r.json()})
  .then(function(d){
   if(d.log){if(offset===0)logEl.textContent='';
     logEl.textContent+=d.log;logEl.scrollTop=logEl.scrollHeight;}
   offset=d.offset;
   stEl.textContent=d.running?'Instalasi berjalan...'
     :(d.result?'Selesai: '+d.result:'');
   if(!d.running&&d.result){
     bnEl.style.display='block';
     if(d.result==='gagal'){
       bnEl.textContent='❌ INSTALASI GAGAL';
       bnEl.style.color='#e5484d';
     }else if(d.result.indexOf('catatan')>=0){
       bnEl.textContent='⚠️ INSTALASI SELESAI DENGAN CATATAN';
       bnEl.style.color='#f5a524';
     }else{
       bnEl.textContent='✅ INSTALASI SELESAI';
       bnEl.style.color='#30a46c';
     }
     bnEl.scrollIntoView({behavior:'smooth',block:'center'});
   }
   if(d.running)setTimeout(poll,1500);
  }).catch(function(){setTimeout(poll,3000);});
}
poll();
</script>""" % (csrf_field(sid),
               "disabled" if INSTALLER.running else "",
               "Instalasi berjalan..." if INSTALLER.running
               else "Start Installation")
        self.send_html(page("Installer", body, "pengaturan", flash))


def main():
    bind = os.environ.get("RZ_PANEL_BIND", "127.0.0.1")
    port = int(os.environ.get("RZ_PANEL_PORT", "3000"))
    threading.Thread(target=_update_watcher, daemon=True).start()
    threading.Thread(target=_scheduler, daemon=True).start()
    server = ThreadingHTTPServer((bind, port), Handler)
    print("ROODYZAIN Panel v%s di http://%s:%d/panel/"
          % (VERSION, bind, port), flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
