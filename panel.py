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
import subprocess
import tarfile
import threading
import time
import urllib.parse
import urllib.request
from datetime import date
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from rzstate import RzState, StateError, DOMAIN_RE, PROTOS

VERSION = "1.1.2"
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


def system_info():
    info = {"cpu_load": "-", "ram": "-", "ram_pct": 0,
            "disk": "-", "disk_pct": 0, "uptime": "-"}
    try:
        info["cpu_load"] = "%.2f" % os.getloadavg()[0]
    except OSError:
        pass
    try:
        mem = {}
        for ln in open("/proc/meminfo"):
            k, v = ln.split(":", 1)
            mem[k] = int(v.split()[0])  # kB
        total, avail = mem["MemTotal"], mem.get("MemAvailable", 0)
        used = total - avail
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
        info["uptime"] = "%d hari %d jam" % (up // 86400, up % 86400 // 3600)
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


def bahan_terinstall():
    return os.path.isfile(STATE.config) and \
        STATE._read("domain") != ""


# ---------------------------------------------------------------- installer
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

    def _run(self, domain, domain_dnstt, install_password):
        try:
            self.result = self._run_inner(domain, domain_dnstt,
                                          install_password) or "sukses"
        except Exception as e:  # tampilkan ke log, jangan mati diam-diam
            self.log("[GAGAL] %s" % e)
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
                     "RZ_DOMAIN=%s RZ_DOMAIN_DNSTT=%s"
                     % (domain, domain_dnstt))
            self.log("[DRY-RUN] Pasang routing HAProxy /panel/ — dilewati.")
            self.log("INSTALASI SELESAI (dry-run)")
            return
        if os.geteuid() != 0:
            raise StateError("Panel harus jalan sebagai root untuk install.")
        work = "/tmp/roodyzain-panel-install"
        shutil.rmtree(work, ignore_errors=True)
        os.makedirs(work)
        tarball = os.path.join(work, "repo.tar.gz")
        url = ("https://github.com/roodyzain7/roodyzain-vpn/archive/"
               "refs/heads/main.tar.gz")
        self.log("Mengunduh bahan ROODYZAIN dari GitHub...")
        req = urllib.request.Request(url, headers={"User-Agent": "rz-panel"})
        with urllib.request.urlopen(req, timeout=120) as r, \
                open(tarball, "wb") as f:
            shutil.copyfileobj(r, f)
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
                 "(HAProxy/Nginx/Xray/SlowDNS)...")
        # HOME wajib /root eksplisit: service systemd panel jalan
        # dengan HOME=/, acme.sh lalu terinstall ke /.acme.sh dan
        # installer bahan gagal mencari /root/.acme.sh/acme.sh
        # (kejadian live noob 22 Des 2026).
        env = dict(os.environ, RZ_DOMAIN=domain,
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
        if rc != 0:
            raise StateError("Installer bahan berhenti dengan error — "
                             "lihat log di atas.")
        # Status jujur: routing gagal = panel bisa 404, jangan bilang
        # selesai; opsional gagal = selesai dengan catatan.
        if not routing_ok:
            raise StateError("Bahan terpasang tapi routing panel GAGAL "
                             "— panel bisa 404, lihat log di atas.")
        if belum_lengkap:
            self.log("INSTALASI SELESAI DENGAN CATATAN (BELUM LENGKAP) "
                     "— ada bagian opsional belum aktif, lihat daftar "
                     "BELUM AKTIF di log. Panel: https://%s/panel/"
                     % domain)
            return "selesai dengan catatan (belum lengkap)"
        self.log("INSTALASI SELESAI — panel: https://%s/panel/ "
                 "(menu terminal tetap: ketik menu)" % domain)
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

LOGIN_FAILS = {}


# ---------------------------------------------------------------- halaman
CSS = """
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:#0b1220;color:#e8eef7}
.wrap{max-width:430px;margin:0 auto;padding:0 14px 92px}
header{background:linear-gradient(135deg,#0f766e,#155e75 55%,#1e3a8a);margin:0 -14px;padding:26px 20px 22px;border-radius:0 0 26px 26px}
.logo{font-size:28px;font-weight:800;letter-spacing:2px}
.sub{opacity:.85;font-size:13px;margin-top:4px}
.pill{display:inline-block;margin-top:14px;background:rgba(255,255,255,.16);padding:6px 12px;border-radius:999px;font-size:12px}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;background:#34d399;margin-right:6px}
h2{font-size:16px;margin:22px 2px 10px}
.card{background:#131e33;border:1px solid #223353;border-radius:18px;padding:16px;margin-bottom:12px}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:12px}
.stat b{font-size:26px;display:block}.stat span{font-size:12px;color:#94a9c4}
.row{display:flex;justify-content:space-between;align-items:center;gap:10px;padding:10px 0;border-bottom:1px solid #1e2c47}
.row:last-child{border:0}
.ok{color:#34d399;font-size:12px;font-weight:700}.bad{color:#f87171;font-size:12px;font-weight:700}
.mut{color:#94a9c4;font-size:12px}
label{font-size:12px;color:#94a9c4;display:block;margin:12px 0 6px}
input,select{width:100%;background:#0b1220;border:1px solid #2a3d63;color:#fff;border-radius:12px;padding:12px;font-size:15px}
.chips{display:flex;flex-wrap:wrap;gap:8px}
.chip{padding:9px 13px;border-radius:999px;background:#0b1220;border:1px solid #2a3d63;font-size:13px;color:#e8eef7;cursor:pointer}
.chip.on{background:#0f766e;border-color:#0f766e;font-weight:700}
.btn{width:100%;margin-top:16px;background:linear-gradient(135deg,#14b8a6,#2563eb);color:#fff;border:0;padding:14px;border-radius:14px;font-size:15px;font-weight:800;cursor:pointer}
.btn.danger{background:#7f1d1d}.btn.ghost{background:#16263f;border:1px solid #2a3d63}
.avatar{width:40px;height:40px;border-radius:12px;background:linear-gradient(135deg,#14b8a6,#2563eb);display:flex;align-items:center;justify-content:center;font-weight:800;flex:none}
.avatar-wrap{position:relative;flex:none}
.on-dot{position:absolute;right:-2px;bottom:-2px;width:13px;height:13px;border-radius:50%;background:#22c55e;border:2px solid #131e33}
.off-dot{position:absolute;right:-2px;bottom:-2px;width:13px;height:13px;border-radius:50%;background:#475569;border:2px solid #131e33}
.on-txt{color:#34d399;font-size:12px;font-weight:700}
.block-dot{position:absolute;right:-2px;bottom:-2px;width:13px;height:13px;border-radius:50%;background:#ef4444;border:2px solid #131e33}
.block-txt{color:#f87171;font-size:12px;font-weight:800}
.badge.block{background:#450a0a;color:#fca5a5}
.unblock{margin-top:8px;padding:8px 14px;border-radius:10px;border:1px solid #14532d;background:#123524;color:#86efac;font-weight:800;cursor:pointer}
.badge{font-size:11px;padding:4px 8px;border-radius:999px;background:#123524;color:#34d399;white-space:nowrap}
.badge.warn{background:#3a2b10;color:#fbbf24}.badge.off{background:#1e2c47;color:#94a9c4}
.out{background:#0b1220;border:1px solid #223353;border-radius:14px;padding:13px;margin-bottom:10px}
.out h3{font-size:13px;color:#2dd4bf;margin-bottom:8px}
.link{font-family:ui-monospace,monospace;font-size:11px;color:#c7d5ea;word-break:break-all;line-height:1.5;white-space:pre-wrap}
.copy{margin-top:10px;width:100%;padding:10px;border-radius:10px;border:1px solid #2a3d63;background:#16263f;color:#fff;font-weight:700;cursor:pointer}
.meter{height:8px;background:#0b1220;border-radius:99px;overflow:hidden;margin-top:8px}
.meter i{display:block;height:100%;background:linear-gradient(90deg,#14b8a6,#2563eb)}
nav{position:fixed;left:50%;transform:translateX(-50%);bottom:0;width:min(430px,100%);background:rgba(13,22,40,.97);border-top:1px solid #223353;display:grid;grid-template-columns:repeat(6,1fr);padding:9px 4px 12px;text-align:center;font-size:11px;color:#94a9c4;z-index:9}
nav a{color:#94a9c4;text-decoration:none}nav b{display:block;font-size:19px;margin-bottom:3px}
nav .on{color:#2dd4bf}
.flash{background:#123524;border:1px solid #14532d;color:#86efac;border-radius:14px;padding:12px;margin-top:14px;font-size:13px}
.flash.err{background:#3b1111;border-color:#7f1d1d;color:#fca5a5}
pre.log{background:#050a14;border:1px solid #223353;border-radius:14px;padding:12px;font-size:11px;line-height:1.5;white-space:pre-wrap;word-break:break-all;max-height:55vh;overflow:auto}
a{color:#2dd4bf}
"""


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
            "<style>%s</style></head><body><div class=\"wrap\">"
            "<header><div class=\"logo\">ROODYZAIN</div>"
            "<div class=\"sub\">Mode Panel • %s</div>"
            "<span class=\"pill\"><span class=\"dot\"></span>%s</span>"
            "</header>%s%s</div><nav>%s</nav></body></html>"
            % (esc(title), CSS, esc(STATE.domain()),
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
            if path == "/trial":
                acc = STATE.create_trial()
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
        body = """
%s
<h2>Dashboard</h2>
<div class="grid">
<div class="card stat"><b>%d</b><span>Akun aktif</span></div>
<div class="card stat"><b>%d</b><span>Online %d menit</span></div>
<div class="card stat"><b>%s</b><span>Trafik sejak boot</span></div>
<div class="card stat"><b>%d</b><span>Expired ≤ 3 hari</span></div>
</div>
<section class="card"><b>Status service</b>
%s%s%s%s
<div class="row"><span>Panel</span><span class="ok">● Jalan v%s</span></div>
</section>
<p class="mut"><a href="/panel/sistem">Sistem ›</a> ·
<a href="/panel/installer">Installer ›</a></p>
""" % (install_card, aktif, len(online), STATE.online_window(), traffic_text(), soon,
       svc_row("xray", "Xray"), svc_row("haproxy", "HAProxy"),
       svc_row("nginx", "Nginx"), svc_row("slowdns-1ftunnel", "SlowDNS"),
       VERSION)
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
            if a["user"] in locked:
                dot = '<span class="block-dot"></span>'
                badge = '<span class="badge block">⛔ Block</span>'
                status = '<span class="block-txt">● Block • melebihi %s</span>' % limtxt
                if sid:
                    status += ('<form method="post" action="/panel/akun/%s/%s/unblock">%s'
                               '<button class="unblock">Unblock</button></form>'
                               % (a["proto"], a["user"], csrf_field(sid)))
            elif a["user"] in online:
                n = online[a["user"]]["count"]
                dot = '<span class="on-dot"></span>'
                status = ('<span class="on-txt">● Online • %d IP/device • %s</span>'
                          % (n, limtxt))
            else:
                dot = '<span class="off-dot"></span>'
                status = '<span class="mut">○ Offline • %s</span>' % limtxt
            rows.append(
                '<div class="row"><div style="display:flex;gap:11px;'
                'align-items:center"><div class="avatar-wrap">'
                '<div class="avatar">%s</div>%s</div><div>'
                '<a href="/panel/akun/%s/%s"><b>%s</b></a>'
                '<div class="mut">%s • exp %s</div>'
                '<div>%s</div></div></div>%s</div>'
                % (esc(a["user"][:1].upper()), dot, a["proto"], a["user"],
                   esc(a["user"]), a["proto"].upper(), esc(a["exp"]),
                   status, badge))
        body = ("<h2>Akun</h2><section class=\"card\">%s</section>"
                % ("".join(rows) or '<p class="mut">Belum ada akun.</p>'))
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
        body = ("<h2>Status SlowDNS</h2><section class=\"card\">%s"
                "<p class=\"mut\" style=\"margin-top:10px\">Output akun "
                "HC (VLESS/SSH, type NULL) + 1FTunnel + DNSTT DeemXray "
                "VLESS type CAA, MTU 1200.</p></section>%s"
                % ("".join(rows), trial))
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
        body = """
<h2>Features</h2>
<section class="card"><b>Trial 1 hari</b>
<p class="mut" style="margin:8px 0">Sekali klik: akun VLESS trial
1 hari, limit IP 3, output lengkap HC + 1FTunnel + DNSTT.</p>
<form method="post" action="/panel/trial">%s
<button class="btn">Buat Trial 1 Hari</button></form></section>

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

<section class="card"><b>Ganti Domain</b>
<div class="row"><span>Domain sekarang</span><b>%s</b></div>
<form method="post" action="/panel/features/domain"
 onsubmit="return confirm('Ganti domain + terbitkan sertifikat baru?')">%s
<label>Domain baru (sudah mengarah ke VPS ini)</label>
<input name="domain" required placeholder="id.contoh.web.id">
<button class="btn ghost">Ganti Domain + Sertifikat</button></form></section>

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
       backup_rows, csrf, esc(STATE.domain()), csrf, svc_btns,
       csrf, csrf,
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
            if svc == "semua":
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
        body = """
<h2>Sistem</h2><section class="card">
<div class="row"><span>Load CPU</span><b>%s</b></div>
<div class="row"><span>RAM</span><b>%s</b></div>
<div class="meter"><i style="width:%d%%"></i></div>
<div class="row" style="margin-top:8px"><span>Disk</span><b>%s</b></div>
<div class="meter"><i style="width:%d%%"></i></div>
<div class="row"><span>Uptime</span><span class="mut">%s</span></div>
<div class="row"><span>Trafik sejak boot</span><b>%s</b></div>
</section>
<section class="card"><b>Status service</b>%s%s%s%s</section>
""" % (s["cpu_load"], s["ram"], s["ram_pct"], s["disk"], s["disk_pct"],
       s["uptime"], traffic_text(), svc_row("xray", "Xray"),
       svc_row("haproxy", "HAProxy"), svc_row("nginx", "Nginx"),
       svc_row("slowdns-1ftunnel", "SlowDNS"))
        self.send_html(page("Sistem", body, "pengaturan"))

    def pengaturan_page(self, sid, flash=""):
        body = """
<h2>Pengaturan</h2>
<section class="card"><b>Domain</b>
<form method="post" action="/panel/pengaturan/domain">%s
<label>Domain utama</label>
<input name="domain" value="%s" required>
<button class="btn ghost">Simpan Domain</button></form>
<p class="mut" style="margin-top:8px">Ganti domain penuh termasuk
sertifikat tetap lewat menu terminal (Features → Ganti Domain).</p>
</section>
<section class="card">
<div class="row"><span>Backup database akun</span>
<a href="/panel/pengaturan/backup">Unduh ›</a></div>
<div class="row"><span>Versi panel</span><span class="badge">v%s</span></div>
<form method="post" action="/panel/pengaturan/update-check">%s
<button class="btn ghost">Cek Update Panel</button></form>
<div class="row" style="margin-top:8px"><span>Menu terminal (password)</span>
<span class="ok">Tetap ada — ketik menu</span></div>
<div class="row"><span>Installer bahan</span>
<a href="/panel/installer">Start Installation ›</a></div>
</section>
<section class="card">
<form method="post" action="/panel/logout">%s
<button class="btn danger">Keluar</button></form></section>
""" % (csrf_field(sid), esc(STATE._read("domain")), VERSION,
       csrf_field(sid), csrf_field(sid))
        self.send_html(page("Pengaturan", body, "pengaturan", flash))

    def backup_download(self):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            if os.path.isdir(STATE.dir):
                tf.add(STATE.dir, arcname="xray-state")
        data = buf.getvalue()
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
menu terminal) langsung dari panel. Domain harus sudah mengarah ke VPS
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
<pre class="log" id="log">(belum ada log)</pre>
<p class="mut" id="status"></p>
<script>
var offset=0,logEl=document.getElementById('log'),
    stEl=document.getElementById('status');
function poll(){
 fetch('/panel/installer/log?offset='+offset)
  .then(function(r){if(!r.ok)throw new Error(r.status);return r.json()})
  .then(function(d){
   if(d.log){if(offset===0)logEl.textContent='';
     logEl.textContent+=d.log;logEl.scrollTop=logEl.scrollHeight;}
   offset=d.offset;
   stEl.textContent=d.running?'Instalasi berjalan...'
     :(d.result?'Selesai: '+d.result:'');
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
    server = ThreadingHTTPServer((bind, port), Handler)
    print("ROODYZAIN Panel v%s di http://%s:%d/panel/"
          % (VERSION, bind, port), flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
