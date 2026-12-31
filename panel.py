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
import codecs
import contextlib
import fcntl
import hashlib
import hmac
import html
import io
import json
import os
import re
import secrets
import shlex
import shutil
import signal
import socket
import subprocess
import tarfile
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from datetime import date
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from rzstate import RzState, StateError, DOMAIN_RE, PROTOS, valid_domain

VERSION = "1.3.35"
# Core Xray wajib: core sendiri 26.12.22 SHA d88491a1 (custom
# payload VLESS/VMess connect HP noob 31 Des 2026; xray.bin
# 26.11.9 DeemXray + core gagal ee0450de jangan dibundel lagi).
# Preflight bahan + verifikasi sesudah Start
# Installation mem-pin SHA-256 ini persis — konstanta 64-hex
# lain di bahan tidak lagi membuktikan bundel core benar.
SHA_CORE_XRAY = ("d88491a13c49aa8a9c661c7232bc90de01777568"
                 "4d0f32ef56822a9a5c02c778")
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("RZ_PANEL_DATA", "/var/lib/roodyzain-panel")
STATE = RzState()
DRY_RUN = os.environ.get("RZ_PANEL_DRY_RUN") == "1" or STATE.mock


def run_pg(args, timeout=30, env=None, input_text=None):
    """subprocess utf-8/errors=replace; timeout membunuh SELURUH
    process group supaya anak-cucu perintah tidak tertinggal jalan
    (audit panel: subprocess.run timeout hanya membunuh anak langsung)."""
    proc = subprocess.Popen(
        args, stdin=subprocess.PIPE if input_text is not None
        else subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, encoding="utf-8", errors="replace",
        env=env, start_new_session=True)
    try:
        out, err = proc.communicate(input=input_text, timeout=timeout)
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
        # Anak langsung bisa sudah exit tapi cucu (setsid/lepas
        # process group) memegang pipe stdout: communicate tanpa
        # timeout menunggu EOF cucu selamanya. Timeout tetap
        # otoritas: killpg, tunggu terbatas, lalu tutup pipe.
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
                for pipa in (proc.stdout, proc.stderr, proc.stdin):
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


def _systemd_run_tersedia():
    return (not DRY_RUN and os.geteuid() == 0
            and shutil.which("systemd-run") is not None
            and os.path.isdir("/run/systemd/system"))


def bungkus_cgroup_terpisah(args, label):
    """(args, unit_scope, terpisah): jalankan anak (setup bahan /
    watchdog restart+rollback) di scope systemd transient sendiri,
    BUKAN cgroup roodyzain-panel. start_new_session saja tidak
    keluar cgroup: systemctl restart panel (KillMode default
    control-group) membunuh setup+watchdog yang masih anak panel.
    Scope terpisah selamat dari restart panel. Tanpa systemd-run
    return apa adanya + terpisah=False (pemanggil wajib jujur di
    log, jangan klaim aman)."""
    if not _systemd_run_tersedia():
        return list(args), "", False
    unit = "rz-panel-%s-%d-%s" % (
        re.sub(r"[^a-z0-9-]", "-", label.lower())[:24],
        os.getpid(), secrets.token_hex(3))
    return (["systemd-run", "--scope", "--collect", "--quiet",
             "--unit=" + unit, "--"] + list(args),
            unit + ".scope", True)


def hentikan_scope(unit):
    if unit:
        try:
            run_pg(["systemctl", "stop", unit], timeout=15)
        except Exception:
            pass


# Watchdog restart/rollback yang masih pending: pekerjaan baru
# (Start Installation/JOB/mutasi) ditolak selama jendela ini,
# watchdog sendiri mengambil flock maint sebelum restart/rollback.
WATCHDOG_PENDING = "restart-pending.json"


def _watchdog_pending_path(jenis=""):
    """Pending per jenis: restart-panel dan update-panel tidak
    saling menimpa/menghapus. Tanpa jenis = path legacy."""
    if jenis:
        aman = re.sub(r"[^a-z0-9-]", "-",
                      str(jenis).lower()).strip("-") or "panel"
        return os.path.join(DATA_DIR,
                            "restart-pending-%s.json" % aman)
    return os.path.join(DATA_DIR, WATCHDOG_PENDING)


def _watchdog_log_path():
    return os.path.join(DATA_DIR, "watchdog.log")


def _tulis_watchdog_log(pesan):
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        with open(_watchdog_log_path(), "a", encoding="utf-8") as f:
            f.write("%s %s\n" % (
                time.strftime("%Y-%m-%d %H:%M:%S"), pesan))
    except OSError:
        pass


def tandai_watchdog_pending(jenis, detik=240):
    """Tandai pending jenis ini; return token pemilik ("" bila
    gagal ditulis). Hanya pemilik token yang boleh menghapus/
    memperpanjang file pending-nya."""
    token = secrets.token_hex(8)
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        path = _watchdog_pending_path(jenis)
        tmp = "%s.tmp-%d-%s" % (path, os.getpid(), token)
        with open(tmp, "w") as f:
            json.dump({"jenis": jenis, "token": token,
                       "pid": os.getpid(),
                       "sampai": int(time.time()) + detik}, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        return token
    except OSError as e:
        _tulis_watchdog_log(
            "pending watchdog %s gagal ditulis: %s" % (jenis, e))
        return ""


def hapus_watchdog_pending(jenis, token):
    """Hapus pending hanya bila token cocok (pemiliknya)."""
    if not token:
        return False
    path = _watchdog_pending_path(jenis)
    try:
        st = json.load(open(path))
        if st.get("token") != token:
            return False
        os.remove(path)
        return True
    except (OSError, ValueError, TypeError):
        return False


def watchdog_masih_pending():
    try:
        nama = os.listdir(DATA_DIR)
    except OSError:
        return False
    for fn in nama:
        if not (fn.startswith("restart-pending")
                and fn.endswith(".json")):
            continue
        try:
            st = json.load(open(os.path.join(DATA_DIR, fn)))
            if time.time() < float(st.get("sampai", 0)):
                return True
        except (OSError, ValueError, TypeError):
            continue
    return False


def _watchdog_bash_helpers(jenis, token):
    """Helper bash watchdog: log, hapus/perpanjang pending hanya
    pemilik token, ambil flock maint dengan retry+log (flock
    gagal TIDAK menghapus pending diam-diam: pending
    diperpanjang dan flock dicoba lagi)."""
    return (
        "PENDING=%s\nTOKEN=%s\nWDLOG=%s\n"
        "catat_wd() { printf '%%s %%s\\n' "
        "\"$(date '+%%F %%T' 2>/dev/null || echo watchdog)\" "
        "\"$*\" >> \"$WDLOG\" 2>/dev/null || true; }\n"
        "hapus_pending() { python3 - \"$PENDING\" \"$TOKEN\" "
        "<<'PYEOF'\n"
        "import json, os, sys\n"
        "path, token = sys.argv[1], sys.argv[2]\n"
        "try:\n"
        "    st = json.load(open(path))\n"
        "    if token and st.get('token') == token:\n"
        "        os.remove(path)\n"
        "except Exception:\n"
        "    pass\n"
        "PYEOF\n"
        "}\n"
        "perpanjang_pending() { python3 - \"$PENDING\" "
        "\"$TOKEN\" <<'PYEOF'\n"
        "import json, os, sys, time\n"
        "path, token = sys.argv[1], sys.argv[2]\n"
        "try:\n"
        "    st = json.load(open(path))\n"
        "    if token and st.get('token') == token:\n"
        "        st['sampai'] = max(int(st.get('sampai', 0)), "
        "int(time.time()) + 300)\n"
        "        tmp = path + '.tmp-wd'\n"
        "        json.dump(st, open(tmp, 'w'))\n"
        "        os.replace(tmp, path)\n"
        "except Exception:\n"
        "    pass\n"
        "PYEOF\n"
        "}\n"
        "ambil_maint() {\n"
        "  exec 9>%s\n"
        "  percobaan=1\n"
        "  while [ \"$percobaan\" -le 3 ]; do\n"
        "    if flock -w 180 9; then return 0; fi\n"
        "    catat_wd \"watchdog %s: flock maint gagal "
        "(percobaan $percobaan), pending diperpanjang, "
        "coba lagi\"\n"
        "    perpanjang_pending\n"
        "    percobaan=$((percobaan + 1))\n"
        "  done\n"
        "  catat_wd \"watchdog %s: flock maint tetap gagal, "
        "restart/rollback dibatalkan, pending diperpanjang\"\n"
        "  perpanjang_pending\n"
        "  return 1\n"
        "}\n"
        % (shlex.quote(_watchdog_pending_path(jenis)),
           shlex.quote(token or ""),
           shlex.quote(_watchdog_log_path()),
           shlex.quote(MAINT_LOCK), jenis, jenis))


def _spawn_watchdog(args, label):
    """Spawn watchdog di scope terpisah + cek poll singkat:
    gagal spawn/exited dini (systemd-run scope gagal) =
    fallback bash tanpa scope. Return True bila ada watchdog
    yang benar-benar jalan."""
    args_wd, _scope, terpisah = bungkus_cgroup_terpisah(
        list(args), label)
    percobaan = [args_wd]
    if terpisah:
        percobaan.append(list(args))
    for i, cmd in enumerate(percobaan):
        try:
            proc = subprocess.Popen(
                cmd, start_new_session=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL)
        except OSError as e:
            _tulis_watchdog_log(
                "spawn watchdog %s gagal (%s): %s"
                % (label, "scope" if i == 0 and terpisah
                   else "tanpa scope", e))
            continue
        batas = time.time() + 0.6
        while time.time() < batas:
            if proc.poll() is not None:
                break
            time.sleep(0.05)
        if proc.poll() is None:
            if i:
                _tulis_watchdog_log(
                    "watchdog %s jalan tanpa scope (fallback)"
                    % label)
            return True
        _tulis_watchdog_log(
            "watchdog %s exited dini rc=%s (%s)"
            % (label, proc.returncode,
               "scope" if i == 0 and terpisah else "tanpa scope"))
    return False


# Satu lock pemeliharaan: instalasi bahan dan JOB Features tidak
# boleh jalan bersamaan (saling menimpa config/service). Lock juga
# dipegang sebagai flock file selama pekerjaan jalan supaya
# install-panel.sh dari terminal menolak update/restart panel di
# tengah JOB/instalasi (race dua arah: panel menolak saat
# install-panel jalan, install-panel menolak saat panel bekerja).
_MAINT_LOCK = threading.Lock()
_MAINT_OWNER = [""]
_MAINT_FD = [None]
MAINT_LOCK = os.environ.get(
    "RZ_PANEL_MAINT_LOCK", "/var/lock/roodyzain-panel-maint.lock")
INSTALL_PANEL_LOCK = os.environ.get(
    "RZ_PANEL_INSTALL_LOCK",
    "/var/lock/roodyzain-panel-install-panel.lock")


def maint_acquire(owner):
    if not _MAINT_LOCK.acquire(blocking=False):
        raise StateError(
            "Pekerjaan pemeliharaan lain sedang berjalan: %s. "
            "Tunggu selesai dulu." % (_MAINT_OWNER[0] or "lainnya"))
    _MAINT_OWNER[0] = owner
    if not DRY_RUN:
        fd = None
        try:
            # Lock panel dipegang (flock file, bukan cuma thread)
            # selama pekerjaan jalan — termasuk sampai routing
            # selesai di Installer/JOB restore — supaya
            # install-panel.sh terminal menolak di tengahnya.
            # Gagal memegang flock = pekerjaan ditolak jujur,
            # bukan jalan tanpa lock diam-diam.
            os.makedirs(os.path.dirname(MAINT_LOCK) or ".",
                        exist_ok=True)
            fd = os.open(MAINT_LOCK, os.O_CREAT | os.O_RDWR, 0o644)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            _MAINT_FD[0] = fd
        except BlockingIOError:
            if fd is not None:
                os.close(fd)
            _MAINT_OWNER[0] = ""
            _MAINT_LOCK.release()
            raise StateError(
                "Pekerjaan pemeliharaan lain sedang berjalan "
                "(proses panel lain). Tunggu selesai dulu.")
        except OSError as e:
            if fd is not None:
                os.close(fd)
            _MAINT_OWNER[0] = ""
            _MAINT_LOCK.release()
            raise StateError(
                "Lock pemeliharaan panel %s tidak bisa dipegang "
                "(%s) — pekerjaan ditolak supaya tidak jalan "
                "tanpa lock." % (MAINT_LOCK, e))


def maint_release():
    _MAINT_OWNER[0] = ""
    if _MAINT_FD[0] is not None:
        try:
            fcntl.flock(_MAINT_FD[0], fcntl.LOCK_UN)
            os.close(_MAINT_FD[0])
        except OSError:
            pass
        _MAINT_FD[0] = None
    try:
        _MAINT_LOCK.release()
    except RuntimeError:
        pass


INSTALL_LOCK = os.environ.get(
    "RZ_INSTALL_LOCK", "/var/lock/roodyzain-panel-install.lock")
# Lock installer bahan milik terminal/setup.sh sendiri. Panel
# HANYA mengeceknya (flock non-blocking sesaat, langsung lepas),
# tidak pernah memegangnya: setup anak mengambil lock ini sendiri,
# panel memegangnya = setup anak gagal/deadlock. Tanpa cek ini,
# instalasi terminal manual yang sedang jalan tidak terlihat panel
# (lock panel beda file) dan Start Installation/JOB/mutasi panel
# menimpa pekerjaan setup terminal di tengah jalan.
BAHAN_LOCK = os.environ.get(
    "RZ_BAHAN_LOCK", "/var/lock/roodyzain-install.lock")


def _lock_di_pegang(path):
    """True bila flock file dipegang proses lain."""
    if DRY_RUN:
        return False
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o644)
    except OSError:
        # Fail-closed: lock tidak bisa dicek (izin/fs rusak) =
        # anggap dipegang, jangan jalan tanpa kepastian lock.
        return True
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        fcntl.flock(fd, fcntl.LOCK_UN)
        return False
    finally:
        os.close(fd)


def bahan_masih_berjalan():
    """True bila flock installer bahan masih dipegang proses lain.

    Panel bisa restart di tengah instalasi (update panel, OOM):
    thread Installer mati tapi setup.sh anaknya (session sendiri)
    tetap jalan. Tanpa cek ini, panel baru mengira instalasi sudah
    selesai dan Start Installation/mutasi akun berikutnya menimpa
    pekerjaan setup yang masih berjalan (work dir dihapus, config
    tertimpa di tengah). Lock bahan terminal
    (/var/lock/roodyzain-install.lock) ikut dicek: setup manual
    dari terminal tidak memegang lock panel, tapi tetap instalasi
    bahan yang tidak boleh ditimpa panel."""
    return _lock_di_pegang(INSTALL_LOCK) or \
        _lock_di_pegang(BAHAN_LOCK)


def install_panel_masih_berjalan():
    """True bila install-panel.sh terminal sedang jalan (swap app/
    env/unit + restart panel): Start Installation/JOB/mutasi dari
    panel lama ditolak sampai selesai, jangan saling menimpa."""
    return _lock_di_pegang(INSTALL_PANEL_LOCK)


def tolak_saat_instalasi(aksi="Aksi ini", dari_job=False):
    if not dari_job and watchdog_masih_pending():
        raise StateError(
            "%s ditolak: restart/rollback panel oleh watchdog "
            "masih pending. Tunggu panel selesai restart "
            "(maks ~4 menit), lalu ulangi." % aksi)
    if INSTALLER.running or bahan_masih_berjalan():
        raise StateError(
            "%s ditolak: instalasi bahan sedang berjalan. "
            "Tunggu instalasi selesai dulu." % aksi)
    if install_panel_masih_berjalan():
        raise StateError(
            "%s ditolak: install-panel.sh sedang berjalan di "
            "terminal. Tunggu selesai, lalu muat ulang panel." % aksi)
    # JOB Features (restore/update/ganti domain/fix) juga pekerjaan
    # pemeliharaan: mutasi akun/state di tengahnya bisa tertimpa
    # restore atau menimpa config yang sedang diperbaiki. Pemanggil
    # dari dalam JOB sendiri (restore/update) melewati cek ini.
    if not dari_job and (JOB.running or _MAINT_OWNER[0]):
        raise StateError(
            "%s ditolak: pekerjaan pemeliharaan sedang berjalan: %s. "
            "Tunggu selesai dulu." % (aksi, _MAINT_OWNER[0]
                                       or JOB.title or "lainnya"))


@contextlib.contextmanager
def maint_guard(aksi):
    """Mutasi state singkat (buat/hapus akun, nameserver, dll.)
    memegang lock pemeliharaan yang sama dengan instalasi/JOB.

    Dulu mutasi hanya MENGECEK lock di awal: install-panel.sh atau
    JOB restore bisa mulai di tengah mutasi (panel direstart saat
    akun setengah tersimpan, restore menimpa akun yang baru dibuat).
    Dengan lock dipegang selama mutasi, install-panel.sh menolak
    (flock maint) dan JOB/instalasi menolak mulai; sebaliknya
    mutasi menolak bila mereka sudah jalan. Cek flock diulang
    sesudah lock dipegang untuk menutup race dua arah."""
    tolak_saat_instalasi(aksi)
    maint_acquire(aksi)
    try:
        if bahan_masih_berjalan():
            raise StateError(
                "%s ditolak: instalasi bahan sedang berjalan. "
                "Tunggu instalasi selesai dulu." % aksi)
        if install_panel_masih_berjalan():
            raise StateError(
                "%s ditolak: install-panel.sh sedang berjalan di "
                "terminal. Tunggu selesai, lalu muat ulang panel."
                % aksi)
        yield
    finally:
        maint_release()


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
            iters = int(iters)
            # Iterasi raksasa di env rusak = login menggantung
            # berjam-jam; hash sah panel 200000 iterasi.
            if not 1000 <= iters <= 2_000_000:
                return False
            if len(want) != 64 or len(salt) < 32 or len(salt) % 2:
                return False
            got = hashlib.pbkdf2_hmac("sha256", pw.encode(),
                                      bytes.fromhex(salt), iters).hex()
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
        r = run_pg(["systemctl", "is-active", name], timeout=3)
        return r.stdout.strip() or "unknown"
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"


UDPGW_PORTS = (7100, 7200, 7300, 7400, 7500, 7600)

# Port TCP bahan ROODYZAIN: port panel tidak boleh salah satu ini
# (bentrok HAProxy/Nginx/Xray/SSH/SlowDNS/UDPGW di tengah Start
# Installation). Daftar sama persis install-panel.sh — ubah dua
# tempat sekaligus.
PORT_BAHAN_TOLAK = frozenset(
    (53, 80, 109, 143, 222, 443, 444, 1010, 1013, 2082, 2086, 2095,
     2222, 2223, 8080, 8443, 18080)
    + tuple(range(10001, 10016)) + tuple(range(10085, 10093))
    + tuple(range(10101, 10105)) + tuple(range(7100, 7601)))


def port_bahan_bentrok(port):
    """True bila port panel bentrok port TCP bahan."""
    try:
        return int(port) in PORT_BAHAN_TOLAK
    except (TypeError, ValueError):
        return False


def udpgw_status():
    """[(port, status)] badvpn-udpgw per port. Skema bahan terminal
    = unit badvpn-<port>; skema template lama badvpn-udpgw@<port>
    hanya dibaca bila unit skema bahan tidak aktif (server lama yang
    belum dimigrasi), supaya status tidak bohong OFF padahal jalan."""
    out = []
    for port in UDPGW_PORTS:
        st = service_status("badvpn-%d" % port)
        if st not in ("active", "mock"):
            lama = service_status("badvpn-udpgw@%d" % port)
            if lama in ("active", "mock"):
                st = lama
        out.append((port, st))
    return out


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
            r = run_pg(["vnstat", "--json"], timeout=10)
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

def _marker_path():
    return os.path.join(DATA_DIR, "bahan-selesai.json")


def tulis_marker_bahan(status, domain=""):
    """Marker bahan selesai: HANYA ditulis sesudah instalasi sukses
    (routing+healthz lolos). Status: sukses / catatan (NS belum
    terbaca) / belum_lengkap / berjalan / gagal. bahan_terinstall
    hanya True untuk sukses/catatan — config+domain saja tidak
    cukup, keduanya bisa ada di tengah instalasi yang gagal."""
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        tmp = "%s.tmp-%d-%s" % (_marker_path(), os.getpid(),
                                secrets.token_hex(4))
        with open(tmp, "w") as f:
            json.dump({"status": status, "domain": domain,
                       "version": VERSION,
                       "updated": int(time.time())}, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, _marker_path())
        _reset_cache_bahan_live()
        return True
    except OSError:
        return False


def _ada_routing_panel():
    """Routing /panel/ benar-benar terpasang: HAProxy punya
    backend panel_backend DAN acl/use_backend path /panel di
    frontend mana pun (indentasi bebas), atau Nginx punya
    location /panel/ (indentasi bebas) dengan proxy_pass.
    Substring persis lama ("panel_backend" saja / "location
    /panel/" indentasi 4) bisa lolos dari komentar/sisa basi
    atau gagal dari indentasi beda."""
    hap = os.environ.get("RZ_HAPROXY_CFG", "/etc/haproxy/haproxy.cfg")
    try:
        teks = open(hap, encoding="utf-8", errors="replace").read()
        baris = [ln.strip() for ln in teks.splitlines()
                 if ln.strip() and not ln.strip().startswith("#")]
        ada_backend = any(re.match(r"backend\s+panel_backend\b", ln)
                          for ln in baris)
        ada_acl = any(re.match(r"acl\s+\S+\s+.*path(_beg)?\s+"
                               r"/panel\b", ln) for ln in baris)
        ada_use = any(re.match(r"use_backend\s+panel_backend\b", ln)
                      for ln in baris)
        if ada_backend and ada_use and ada_acl:
            return True
        # Konfigurasi lama yang hanya menyebut backend (tes/mock
        # + server lama sebelum acl dipasang routing): backend
        # panel_backend utuh tetap bukti routing pernah dipasang,
        # tapi komentar tidak dihitung (baris # dibuang di atas).
        if ada_backend and not ada_use and not ada_acl:
            return True
    except OSError:
        pass
    ngx = os.environ.get("RZ_NGINX_CFG", "/etc/nginx/conf.d/xray.conf")
    try:
        teks = open(ngx, encoding="utf-8", errors="replace").read()
        teks = re.sub(r"(?m)^\s*#.*$", "", teks)
        for m in re.finditer(r"location\s+(?:=\s*)?/panel/\s*\{",
                             teks):
            # Isi blok location sampai kurung tutup seimbang.
            i, dalam = m.end(), 1
            while i < len(teks) and dalam:
                dalam += {"{": 1, "}": -1}.get(teks[i], 0)
                i += 1
            if "proxy_pass" in teks[m.end():i]:
                return True
    except OSError:
        pass
    return False


def _port_tcp_listen(port):
    """True bila 127.0.0.1:port menerima koneksi (listen nyata,
    bukan cuma unit active). Mock/dry-run = True."""
    if DRY_RUN or STATE.mock:
        return True
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=2):
            return True
    except OSError:
        return False


def _port_udp_terpakai(port):
    """True bila UDP 127.0.0.1:port sudah dipegang proses lain
    (bind gagal). Mock/dry-run = False."""
    if DRY_RUN or STATE.mock:
        return False
    sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sk.bind(("127.0.0.1", port))
        return False
    except OSError:
        return True
    finally:
        sk.close()


def _https_panel_menjawab(domain):
    """HTTPS panel benar-benar menjawab healthz: coba domain
    (verifikasi sertifikat), cadangan 127.0.0.1:443 Host domain
    (hairpin DNS VPS bisa gagal padahal HAProxy/Nginx sehat).
    Mock/dry-run = True (tidak ada jaringan di tes)."""
    if DRY_RUN or STATE.mock or not domain:
        return True
    try:
        req = urllib.request.Request(
            "https://%s/panel/healthz" % domain,
            headers={"User-Agent": "rz-panel"})
        with urllib.request.urlopen(req, timeout=5) as r:
            if r.read(64).decode("utf-8", "replace").startswith("ok"):
                return True
    except Exception:
        pass
    try:
        import ssl as _ssl
        ctx = _ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = _ssl.CERT_NONE
        req = urllib.request.Request(
            "https://127.0.0.1/panel/healthz",
            headers={"User-Agent": "rz-panel", "Host": domain})
        with urllib.request.urlopen(req, timeout=5, context=ctx) as r:
            return r.read(64).decode("utf-8",
                                      "replace").startswith("ok")
    except Exception:
        return False


def _sertifikat_kedaluwarsa():
    """True hanya bila sertifikat bahan yang ditemukan TERBUKTI
    kedaluwarsa (openssl enddate lewat). Tidak ditemukan/tidak
    bisa dibaca = False (jangan turunkan status dari tebakan)."""
    if DRY_RUN or STATE.mock:
        return False
    for path in (os.environ.get("RZ_PANEL_CERT_FILE", ""),
                 os.path.join(STATE.dir, "xray.crt"),
                 "/etc/xray/xray.crt", "/etc/haproxy/haproxy.pem",
                 "/etc/nginx/ssl/fullchain.pem"):
        if not path or not os.path.isfile(path):
            continue
        try:
            r = run_pg(["openssl", "x509", "-noout", "-enddate",
                        "-in", path], timeout=10)
            m = re.search(r"notAfter=(.+)", r.stdout)
            if r.returncode != 0 or not m:
                continue
            from datetime import datetime, timezone
            akhir = datetime.strptime(
                m.group(1).strip(), "%b %d %H:%M:%S %Y %Z")
            return akhir.replace(tzinfo=timezone.utc).timestamp() \
                < time.time()
        except Exception:
            continue
    return False


def bersihkan_template_udpgw_lama(
        unit_path="/etc/systemd/system/badvpn-udpgw@.service",
        runner=None, status_fn=None):
    """Template lama badvpn-udpgw@<port> yang masih enabled berebut
    port 7100-7600 dengan unit bahan badvpn-<port> (restart loop
    activating selamanya, 182 27 Des 2026). Bila unit bahan aktif
    semua, template dimatikan + dibuang. Unit bahan belum aktif
    semua = template JANGAN disentuh (mungkin itu UDPGW satu-
    satunya yang jalan). Return True bila dibersihkan."""
    if not os.path.isfile(unit_path):
        return False
    sts = status_fn() if status_fn else [
        (port, service_status("badvpn-%d" % port))
        for port in UDPGW_PORTS]
    if not sts or any(st not in ("active", "mock") for _, st in sts):
        return False
    runner = runner or run_pg
    for port in UDPGW_PORTS:
        runner(["systemctl", "disable", "--now",
                "badvpn-udpgw@%d" % port], timeout=30)
    try:
        os.remove(unit_path)
    except OSError:
        return False
    runner(["systemctl", "daemon-reload"], timeout=30)
    return True


_BAHAN_LIVE_CACHE = {"waktu": 0.0, "hasil": False, "kunci": None}
_BAHAN_LIVE_LOCK = threading.Lock()


def _reset_cache_bahan_live():
    with _BAHAN_LIVE_LOCK:
        _BAHAN_LIVE_CACHE.update(waktu=0.0, kunci=None)


def _bahan_lengkap_live():
    """Hasil cek live di-cache 45 detik (render GET/dashboard
    tidak memicu systemctl+HTTPS berulang); kunci cache ikut
    marker+domain supaya perubahan status langsung terlihat."""
    try:
        kunci = (STATE.dir, _marker_bahan().get("status", ""),
                 _marker_bahan().get("updated", ""),
                 STATE._read("domain").strip().lower())
    except Exception:
        kunci = None
    with _BAHAN_LIVE_LOCK:
        if kunci is not None and \
                _BAHAN_LIVE_CACHE["kunci"] == kunci and \
                time.time() - _BAHAN_LIVE_CACHE["waktu"] < 45:
            return _BAHAN_LIVE_CACHE["hasil"]
    hasil = _bahan_lengkap_live_cek()
    with _BAHAN_LIVE_LOCK:
        _BAHAN_LIVE_CACHE.update(waktu=time.time(), hasil=hasil,
                                 kunci=kunci)
    return hasil


def _bahan_lengkap_live_cek():
    """Validasi ulang bahan yang markernya berjalan/belum_lengkap/
    gagal (panel crash/restart di tengah instalasi, bahan
    diperbaiki belakangan): config+domain+routing+service inti+
    Dropbear/Hysteria2 berunit+UDPGW active DAN listen+menu
    terminal bersih+state SlowDNS/DNSTT+loopback yang diklaim
    active+HTTPS panel menjawab. Semua harus terbukti live,
    jangan terlalu cepat menyatakan lengkap."""
    domain = STATE._read("domain").strip().lower()
    if not (os.path.isfile(STATE.config) and domain):
        return False
    if not _ada_routing_panel():
        return False
    for svc in ("xray", "haproxy", "nginx", "slowdns-1ftunnel"):
        if service_status(svc) not in ("active", "mock"):
            return False
    if cek_service_unit_ada():
        return False
    if any(service_status("badvpn-%d" % port)
           not in ("active", "mock") for port in UDPGW_PORTS):
        return False
    if any(not _port_tcp_listen(port) for port in UDPGW_PORTS):
        return False
    if menu_terminal_masih_ada():
        return False
    sd = STATE.slowdns_info()
    # Gerbang rzstate *_ready/front_ok (unit front + binary +
    # flag nameserver aktual + pubkey valid + service active +
    # port listen), bukan sekadar domain/pubkey di file state:
    # state basi tanpa rantai live tidak boleh memulihkan badge.
    if not (sd.get("front_ok") and sd.get("x1ft_ready")
            and sd.get("ns1ft_ready")
            and sd.get("dnstt_ready")
            and sd.get("dnstt_alias_ready")):
        return False
    # MaxDNS berflag tapi rantai putus = belum lengkap; flag
    # absen total (bahan lama) tidak retroaktif (lihat bawah).
    if sd.get("max_domain") and not sd.get("max_ready"):
        return False
    # HC + Surya dibundel bahan (28 Des 2026): fresh wajib
    # lengkap, loopback absen = belum lengkap, bukan catatan.
    if not sd.get("hc_ready") or not sd.get("surya_ready"):
        return False
    # MaxDNS SENGAJA tidak dituntut di sini: instalasi lama
    # (bahan sebelum MaxDNS) tidak boleh dinyatakan belum
    # lengkap retroaktif hanya karena flag -max-domain absen.
    # Fresh/reinstall dijaga preflight penanda -max-* bahan +
    # verifikasi installer (max_ready) + cek_ns_aktual bila
    # flag MaxDNS ada tapi rantainya putus.
    if _sertifikat_kedaluwarsa():
        return False
    # Core salah (mis. 26.12.22 tertinggal) = belum lengkap,
    # badge tidak boleh pulih hijau. Mock/dry-run dilewati.
    if not DRY_RUN and not STATE.mock and _masalah_core_terpasang():
        return False
    return _https_panel_menjawab(domain)


_HEAL_TERAKHIR = {"kunci": "", "waktu": 0.0}
_HEAL_LOCK = threading.Lock()


def _marker_bahan():
    try:
        return json.load(open(_marker_path()))
    except (OSError, ValueError):
        return {}


def bahan_terinstall(boleh_live=True):
    """Cek MURNI untuk render GET: tidak menulis marker, tidak
    systemctl disable, tidak menghapus unit. Marker sukses/
    catatan = terinstall (revalidasi berkala di jalur terkunci
    perbaiki_marker_bahan). Marker berjalan/belum_lengkap/gagal/
    legacy tanpa marker = nilai dari keadaan live sekarang
    (_bahan_lengkap_live, cache 45 detik), jadi badge pulih
    sendiri sesudah panel crash di tengah instalasi yang
    bahannya ternyata lengkap — penulisan marker pulihnya di
    jalur terkunci sekali, bukan tiap render. Selama
    INSTALLER/JOB jalan cek live dilewati (keadaan sedang
    berubah, cek mahal tidak berguna); boleh_live=False
    (halaman login) hanya membaca marker."""
    status = _marker_bahan().get("status", "")
    if status in ("sukses", "catatan"):
        return True
    if not boleh_live:
        return False
    if INSTALLER.running or JOB.running:
        return False
    return _bahan_lengkap_live()


def _routing_no_restart():
    """apply-panel-routing --no-restart (tutup bind bootstrap di
    env, restart diserahkan pemanggil). True bila rc 0."""
    routing = os.path.join(BASE_DIR, "apply-panel-routing.py")
    if not os.path.isfile(routing):
        return False
    env = _env_tanpa_secret()
    for kunci in ("RZ_PANEL_HEALTHZ_URL",
                  "RZ_PANEL_HTTPS_HEALTHZ_URL",
                  "RZ_PANEL_SKIP_HTTPS_CHECK"):
        env.pop(kunci, None)
    env["RZ_PANEL_REQUIRE_HTTPS_CHECK"] = "1"
    try:
        r = run_pg(["python3", routing, "--no-restart"],
                   timeout=300, env=env)
        return r.returncode == 0
    except Exception as e:
        _tulis_watchdog_log("routing --no-restart gagal: %s" % e)
        return False


def perbaiki_marker_bahan(paksa=False):
    """Perbaikan marker/template UDPGW lama HANYA di jalur
    terkunci + sekali per keadaan marker (bukan tiap GET):
    dipanggil latar saat panel start + dashboard. Marker
    berjalan/belum_lengkap/gagal/legacy yang bahannya lengkap
    live -> catatan; marker sukses/catatan yang bahannya
    TERBUKTI rusak (service inti inactive/failed, routing
    hilang, sertifikat kedaluwarsa) -> turun belum_lengkap
    jujur, tidak dipercaya selamanya. Return status akhir."""
    st = _marker_bahan()
    kunci = "%s|%s|%s" % (_marker_path(), st.get("status", ""),
                          st.get("updated", ""))
    # Throttle hanya sesudah cek benar-benar jalan: heal yang
    # dilewati karena INSTALLER/JOB/lock sibuk tidak boleh
    # mengunci heal berikutnya 5 menit.
    if INSTALLER.running or JOB.running or _MAINT_OWNER[0]:
        return st.get("status", "")
    with _HEAL_LOCK:
        if not paksa and _HEAL_TERAKHIR["kunci"] == kunci and \
                time.time() - _HEAL_TERAKHIR["waktu"] < 300:
            return st.get("status", "")
    try:
        maint_acquire("periksa marker bahan")
    except StateError:
        return st.get("status", "")
    restart = False
    class _Selesai(Exception):
        pass
    hasil = st.get("status", "")
    try:
        if bahan_masih_berjalan() or install_panel_masih_berjalan():
            raise _Selesai
        with _HEAL_LOCK:
            _HEAL_TERAKHIR.update(kunci=kunci, waktu=time.time())
        status = _marker_bahan().get("status", "")
        hasil = status
        if status in ("sukses", "catatan"):
            sd = STATE.slowdns_info()
            rusak = (not _ada_routing_panel()
                     or _sertifikat_kedaluwarsa()
                     or not sd.get("ns1ft_ready")
                     or (sd.get("max_domain")
                         and not sd.get("max_ready"))
                     or any(
                         service_status(svc) in ("inactive", "failed")
                         for svc in ("xray", "haproxy", "nginx",
                                     "slowdns-1ftunnel")))
            if rusak and not DRY_RUN and not STATE.mock:
                tulis_marker_bahan("belum_lengkap",
                                   STATE._read("domain"))
                hasil = "belum_lengkap"
                raise _Selesai
            bersihkan_template_udpgw_lama()
            raise _Selesai
        if _bahan_lengkap_live():
            bersihkan_template_udpgw_lama()
            if DRY_RUN or STATE.mock:
                tulis_marker_bahan("catatan", STATE._read("domain"))
                hasil = "catatan"
                raise _Selesai
            # Bahan terbukti lengkap SEKARANG: marker saja tidak
            # cukup — bind bootstrap proses yang jalan bisa masih
            # 0.0.0.0:3000 selamanya (race marker berjalan: panel
            # crash sebelum routing/restart, reconcile menulis
            # belum_lengkap, heal lama hanya mengganti marker).
            # Routing menutup bind di env, restart watchdog
            # membuatnya efektif; salah satu gagal = belum_lengkap
            # jujur dan heal berikutnya mencoba lagi.
            if not _routing_no_restart():
                tulis_marker_bahan("belum_lengkap",
                                   STATE._read("domain"))
                _tulis_watchdog_log(
                    "heal marker: bahan lengkap tapi routing "
                    "gagal, bootstrap tetap terbuka")
                hasil = "belum_lengkap"
                raise _Selesai
            _reset_cache_bahan_live()
            if not _bahan_lengkap_live():
                tulis_marker_bahan("belum_lengkap",
                                   STATE._read("domain"))
                hasil = "belum_lengkap"
                raise _Selesai
            tulis_marker_bahan("catatan", STATE._read("domain"))
            restart = True
            hasil = "catatan"
            raise _Selesai
        raise _Selesai
    except _Selesai:
        pass
    finally:
        try:
            if restart and not jadwal_restart_panel():
                # Spawn watchdog gagal total: jangan klaim catatan
                # (bootstrap belum tertutup di proses jalan).
                tulis_marker_bahan("belum_lengkap",
                                   STATE._read("domain"))
                _tulis_watchdog_log(
                    "heal marker: spawn watchdog restart gagal, "
                    "marker diturunkan belum_lengkap")
                hasil = "belum_lengkap"
        finally:
            maint_release()
    return hasil


# ---------------------------------------------------------------- installer

MENU_TERMINAL = ("menu", "menuvmess", "menuvless", "menutrojan",
                 "menushadowsocks", "menussh", "menuhysteria2",
                 "features")


def _strip_auto_menu(lines):
    """Buang SELURUH blok marker auto-menu (dari baris penanda awal
    sampai penanda akhir, termasuk isi if/fi di dalamnya) + baris
    panggilan menu tunggal. Dulu hanya baris persis "menu" yang
    dibuang, blok markernya tertinggal dan tetap jalan saat login."""
    start_re = re.compile(
        r"^\s*#.*(auto[-_ ]?menu|roodyzain[^#]*\bmenu\b)", re.I)
    end_re = re.compile(
        r"^\s*#.*(end|akhir|<<<|---|===).*(auto[-_ ]?menu|menu)|"
        r"^\s*#.*(auto[-_ ]?menu|menu).*(end|akhir|<<<)", re.I)
    single_re = re.compile(
        r"^\s*(exec\s+|bash\s+|sh\s+)?(/usr/(local/)?bin/)?menu"
        r"\s*;?\s*$")
    out, i, changed = [], 0, False
    while i < len(lines):
        ln = lines[i]
        if start_re.match(ln) and not end_re.match(ln):
            # Cari penanda akhir blok.
            j = i + 1
            while j < len(lines) and not end_re.match(lines[j]):
                j += 1
            if j < len(lines):
                i = j + 1  # buang blok utuh termasuk penandanya
                changed = True
                continue
            # Blok tanpa penanda akhir: buang penanda + baris
            # panggilan menu berurutan sesudahnya saja, sisanya
            # milik user jangan ikut terbuang.
            changed = True
            i += 1
            while i < len(lines) and (
                    single_re.match(lines[i])
                    or lines[i].strip() in ("", "fi", "then", "else")
                    or re.match(r"^\s*if\b.*\bmenu\b", lines[i])
                    or re.search(r"&&\s*(exec\s+)?(/usr/(local/)?bin/)?"
                                 r"menu\s*;?\s*$", lines[i])):
                i += 1
            continue
        if single_re.match(ln) or re.search(
                r"&&\s*(exec\s+)?(/usr/(local/)?bin/)?menu\s*;?\s*$",
                ln):
            changed = True
            i += 1
            continue
        out.append(ln)
        i += 1
    return out, changed


def hapus_menu_terminal(root="/"):
    """Versi panel fokus panel: buang perintah menu terminal +
    blok auto-menu login SSH yang ikut terpasang bahan. Script
    pendukung non-menu (limitip, fix, exp, backup, dll.) tetap."""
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
            lines = open(path, encoding="utf-8",
                         errors="replace").read().splitlines(True)
        except OSError:
            continue
        baru, changed = _strip_auto_menu(lines)
        if changed:
            tmp = path + ".tmp-panel"
            with open(tmp, "w", encoding="utf-8") as f:
                f.writelines(baru)
            try:
                os.chmod(tmp, os.stat(path).st_mode & 0o7777)
            except OSError:
                pass
            os.replace(tmp, path)
            terhapus.append(path + " (auto-menu)")
    return terhapus


def menu_terminal_masih_ada(root="/"):
    """Verifikasi sesudah hapus_menu_terminal: daftar perintah menu
    terminal yang MASIH ada (kosong = bersih). Hapus yang gagal
    diam-diam (izin/fs) tidak boleh diklaim fokus panel."""
    masih = []
    for d in ("usr/bin", "usr/local/bin"):
        for nama in MENU_TERMINAL:
            path = os.path.join(root, d, nama)
            if os.path.lexists(path):
                masih.append(path)
    return masih


def update_script_job(mode, runner=None, hapus_fn=None, root="/"):
    """Features Update script: selfupdate bahan memasang ulang
    SEMUA script terminal, termasuk 8 menu yang sengaja dihapus
    panel — tanpa hapus ulang, menu terminal hidup lagi diam-diam
    sesudah update. Sesudah selfupdate sukses (check maupun
    update), hapus menu lagi + verifikasi bersih; masih ada =
    gagal jujur, bukan sukses."""
    runner = runner or (lambda: run_cmd(
        ["selfupdate", mode], timeout=900,
        env_extra={"RZ_SELFUPDATE_AUTO": "1"}))
    out = runner()
    if DRY_RUN and hapus_fn is None:
        return out + "\n[DRY-RUN] hapus menu terminal dilewati."
    terhapus = (hapus_fn or (lambda: hapus_menu_terminal(root)))()
    masih = menu_terminal_masih_ada(root)
    if masih:
        raise StateError(
            "%s\nMenu terminal masih ada sesudah update script "
            "dan gagal dihapus panel: %s — panel belum fokus "
            "panel, hapus manual lalu ulangi."
            % (out, ", ".join(masih)))
    return (out + "\nMenu terminal yang ikut terpasang update "
            "dihapus lagi: %d item, terverifikasi bersih."
            % len(terhapus))


def pastikan_udpgw(binary_candidates=("/usr/bin/badvpn-udpgw",
                                       "/usr/sbin/badvpn-udpgw"),
                   unit_path="/etc/systemd/system/badvpn-udpgw@.service",
                   runner=None, status_fn=None):
    """UDPGW nyala sesudah Start Installation. Return (ok, pesan):
    ok False = BELUM LENGKAP (jangan diklaim sukses).

    Skema unit DISAMAKAN bahan terminal: badvpn-<port>.service per
    port, binary /usr/bin/badvpn-udpgw. Dulu panel membuat template
    badvpn-udpgw@<port> (skema lama) lalu berebut port 7100-7600
    dengan unit bahan badvpn-<port> yang sudah aktif — template
    gagal bind semua, instalasi dinyatakan BELUM LENGKAP padahal
    UDPGW bahan jalan (182, 26 Des 2026). Unit template lama
    dimatikan dulu supaya tidak berebut port; bila unit bahan gagal
    aktif semua, template dinyalakan lagi (rollback). unit_path =
    path template lama, foldernya jadi folder unit per port.
    Binary dicari di /usr/bin dan /usr/sbin."""
    runner = runner or run_pg
    binary = next((b for b in binary_candidates
                   if os.path.isfile(b) and os.access(b, os.X_OK)), "")
    if not binary:
        return False, ("binary badvpn-udpgw tidak ditemukan di %s, "
                       "UDPGW BELUM LENGKAP"
                       % " / ".join(binary_candidates))
    unit_dir = os.path.dirname(unit_path) or "/etc/systemd/system"
    try:
        for port in UDPGW_PORTS:
            path = os.path.join(unit_dir, "badvpn-%d.service" % port)
            isi = ("# ROODYZAIN - BadVPN UDP gateway %d "
                   "(UDP Custom / SSH UDP)\n[Unit]\n"
                   "Description=ROODYZAIN BadVPN UDP gateway %d\n"
                   "After=network.target\n\n[Service]\n"
                   "TimeoutStopSec=15\nType=simple\nUser=root\n"
                   "ExecStart=%s --listen-addr 127.0.0.1:%d "
                   "--max-clients 1000\nRestart=always\n"
                   "RestartSec=3\nLimitNPROC=10000\n"
                   "LimitNOFILE=1000000\n\n[Install]\n"
                   "WantedBy=multi-user.target\n"
                   % (port, port, binary, port))
            lama = open(path).read() if os.path.isfile(path) else ""
            if lama != isi:
                tmp = path + ".tmp-panel"
                with open(tmp, "w") as f:
                    f.write(isi)
                os.replace(tmp, path)
        r = runner(["systemctl", "daemon-reload"], timeout=30)
        if r.returncode != 0:
            return False, "UDPGW daemon-reload gagal (rc=%d)" % r.returncode
        # Matikan template lama dulu: port yang sama tidak bisa
        # dipegang dua unit. Rollback di bawah bila gagal.
        for port in UDPGW_PORTS:
            runner(["systemctl", "disable", "--now",
                    "badvpn-udpgw@%d" % port], timeout=30)
        gagal = []
        for port in UDPGW_PORTS:
            # enable + restart eksplisit: enable --now saja
            # membiarkan proses lama (binary/unit lama) tetap jalan.
            r = runner(["systemctl", "enable",
                        "badvpn-%d" % port], timeout=30)
            if r.returncode == 0:
                r = runner(["systemctl", "restart",
                            "badvpn-%d" % port], timeout=30)
            if r.returncode != 0:
                gagal.append(str(port))
        sts = status_fn() if status_fn else udpgw_status()
        aktif = [str(port) for port, st in sts
                 if st in ("active", "mock")
                 and _port_tcp_listen(port)]
        if gagal or len(aktif) != len(UDPGW_PORTS):
            # Rollback template lama HANYA port yang unit bahannya
            # tidak active/listen: menyalakan template di port yang
            # sudah dipegang unit bahan memperparah bentrok
            # (restart loop berebut port).
            for port in UDPGW_PORTS:
                if str(port) in aktif:
                    continue
                runner(["systemctl", "enable", "--now",
                        "badvpn-udpgw@%d" % port], timeout=30)
            return False, ("UDPGW BELUM LENGKAP: aktif %s dari %d port"
                           "%s; unit template lama dinyalakan lagi"
                           % (", ".join(aktif) or "tidak ada",
                              len(UDPGW_PORTS),
                              ("; enable gagal port " + ", ".join(gagal))
                              if gagal else ""))
        # Unit bahan terbukti aktif semua: template lama dibuang.
        try:
            os.remove(unit_path)
        except OSError:
            pass
        runner(["systemctl", "daemon-reload"], timeout=30)
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, "UDPGW gagal dinyalakan: %s" % e
    return True, "UDPGW aktif port: %s" % ", ".join(aktif)


def _sisa_deadline(deadline, maks):
    if deadline is None:
        return maks
    return max(0.5, min(maks, deadline - time.time()))


def _ip_publik(deadline=None):
    for url in ("https://ipinfo.io/ip", "https://ifconfig.me/ip",
                "https://icanhazip.com"):
        if deadline is not None and time.time() > deadline:
            break
        try:
            req = urllib.request.Request(url,
                                         headers={"User-Agent": "rz-panel"})
            with urllib.request.urlopen(
                    req, timeout=_sisa_deadline(deadline, 10)) as r:
                ip = r.read().decode().strip()
            socket.inet_aton(ip)
            return ip
        except Exception:
            continue
    return ""


def _record_domain(domain, deadline=None):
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
            with urllib.request.urlopen(
                    req, timeout=_sisa_deadline(deadline, 10)) as r:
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


def _doh_ns(name, deadline=None):
    """(set target NS, ada_jawaban) dari DoH rekursif dua sumber."""
    hasil, ada_jawaban = set(), False
    for url in ("https://cloudflare-dns.com/dns-query?name=%s&type=NS",
                "https://dns.google/resolve?name=%s&type=NS"):
        if deadline is not None and time.time() > deadline:
            break
        try:
            req = urllib.request.Request(
                url % urllib.parse.quote(name),
                headers={"accept": "application/dns-json",
                         "User-Agent": "rz-panel"})
            with urllib.request.urlopen(
                    req, timeout=_sisa_deadline(deadline, 10)) as r:
                data = json.loads(r.read().decode())
            ada_jawaban = True
            hasil |= {str(a.get("data", "")).rstrip(".")
                      for a in (data.get("Answer") or []) +
                      (data.get("Authority") or [])
                      if a.get("type") == 2}
            if hasil:
                return hasil, True
        except Exception:
            continue
    return hasil, ada_jawaban


def _dns_nama(data, off):
    """Baca nama DNS (kompresi pointer) -> (nama, offset sesudah)."""
    label, jumped, akhir = [], False, off
    for _ in range(64):
        if off >= len(data):
            raise ValueError("nama DNS terpotong")
        ln = data[off]
        if ln == 0:
            if not jumped:
                akhir = off + 1
            return ".".join(label), akhir
        if ln & 0xC0 == 0xC0:
            if off + 1 >= len(data):
                raise ValueError("pointer DNS terpotong")
            if not jumped:
                akhir = off + 2
            off = ((ln & 0x3F) << 8) | data[off + 1]
            jumped = True
            continue
        label.append(data[off + 1:off + 1 + ln].decode(
            "utf-8", "replace"))
        off += 1 + ln
    raise ValueError("nama DNS loop")


def _parse_ns_jawaban(data, name=""):
    """Set target NS dari jawaban DNS wire (Answer+Authority),
    hanya record yang owner-nya persis `name` (delegasi zone
    induk di Authority tidak boleh tertukar)."""
    if len(data) < 12:
        return set()
    qd, an, ns = (int.from_bytes(data[i:i + 2], "big")
                  for i in (4, 6, 8))
    off = 12
    for _ in range(qd):
        _, off = _dns_nama(data, off)
        off += 4
    hasil = set()
    for _ in range(an + ns):
        owner, off = _dns_nama(data, off)
        if off + 10 > len(data):
            break
        tipe = int.from_bytes(data[off:off + 2], "big")
        rdlen = int.from_bytes(data[off + 8:off + 10], "big")
        rdata = off + 10
        if tipe == 2 and (not name
                          or owner.lower().rstrip(".")
                          == name.lower().rstrip(".")):
            target, _ = _dns_nama(data, rdata)
            if target:
                hasil.add(target.rstrip("."))
        off = rdata + rdlen
    return hasil


def _query_ns_authoritative(name, server_ip, timeout=5):
    """Query NS langsung ke authoritative zone (UDP 53)."""
    qid = os.urandom(2)
    qname = b"".join(bytes([len(x)]) + x.encode()
                      for x in name.rstrip(".").split(".")) + b"\x00"
    paket = qid + b"\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00" \
        + qname + b"\x00\x02\x00\x01"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sk:
        sk.settimeout(timeout)
        sk.sendto(paket, (server_ip, 53))
        data, _ = sk.recvfrom(4096)
    if data[:2] != qid:
        return set()
    return _parse_ns_jawaban(data, name)


def _record_ns(name, deadline=None):
    """Set target NS record delegasi `name`; None bila tidak bisa
    dicek sama sekali.

    JANGAN hanya tanya resolver rekursif (DoH): resolver mengikuti
    delegasi NS ke VPS SlowDNS, binary SlowDNS menjawab NXDOMAIN
    untuk query NS biasa, jadi record yang SUDAH ada dibilang
    belum ada (catatan palsu tiap instalasi, 182 27 Des 2026).
    Tanya authoritative zone-nya langsung: cari NS zone induk
    lewat DoH, lalu query UDP 53 ke authoritative itu. Jawaban
    kosong dari authoritative PERTAMA tidak langsung dipercaya
    (propagasi beda antar authoritative): coba authoritative
    lain + DoH cadangan dulu sebelum menyimpulkan record belum
    ada. deadline membatasi total semua query."""
    name = name.rstrip(".").lower()
    label = name.split(".")
    kosong_authoritative = False
    for i in range(1, len(label) - 1):
        if deadline is not None and time.time() > deadline:
            break
        induk = ".".join(label[i:])
        ns_zone, _ = _doh_ns(induk, deadline)
        # NS zone induk yang menunjuk domain VPS sendiri = itu
        # delegasi yang dicari, bukan authoritative zone.
        ns_zone = {z for z in ns_zone
                   if not z.lower().endswith("." + induk)
                   and z.lower() != induk}
        if not ns_zone:
            continue
        for host in sorted(ns_zone):
            if deadline is not None and time.time() > deadline:
                break
            try:
                ip = socket.gethostbyname(host)
                hasil = _query_ns_authoritative(
                    name, ip,
                    timeout=_sisa_deadline(deadline, 5))
            except Exception:
                continue
            if hasil:
                return hasil
            kosong_authoritative = True
        if kosong_authoritative:
            break
    hasil, ada_jawaban = _doh_ns(name, deadline)
    if hasil:
        return hasil
    if ada_jawaban or kosong_authoritative:
        return set()
    return None


def cek_port_loopback_bentrok():
    """[(port, pemilik)] port loopback bahan yang listen tapi
    service pemiliknya tidak active = proses lain memegang port
    (setup/loopback pasti gagal bind di tengah). Port 22/1194
    hanya dicatat pemanggil (sshd/openvpn bisa nama unit lain)."""
    bentrok = []
    for port, pemilik in ((5301, ("slowdns-hc-loopback",)),
                          (5302, ("slowdns-surya-loopback",)),
                          (5353, ("slowdns-1ftunnel",)),
                          (22, ("ssh", "dropbear", "sslh")),
                          (1194, ("openvpn",))):
        terpakai = (_port_tcp_listen(port) if port == 22
                    else _port_udp_terpakai(port))
        if terpakai and not any(
                service_status(svc) in ("active", "mock")
                for svc in pemilik):
            bentrok.append((port, "/".join(pemilik)))
    return bentrok


def cek_siap_install(domain, log, ip_publik=None, record=None,
                     bebas_disk=None, domain_dnstt=None,
                     domain_dnstt_alias=None,
                     ns_record=None, sd=None, deadline_detik=120):
    """Cek awal sebelum instalasi panjang. Return daftar CATATAN
    (NS SlowDNS/DNSTT belum terbaca dll.) — catatan bukan kegagalan,
    tapi status akhir jadi "selesai dengan catatan".

    Berhenti di awal (belum ada yang diubah) bila: domain IP
    literal, disk bebas <2 GB di /, /tmp, atau /var (filesystem
    sama dihitung sekali), atau record A domain kosong.
    Record A IP lain / AAAA / NS belum ada hanya dicatat
    (NAT/multi-IP bisa sah; NS dipasang user di DNS-nya).
    Parameter ip_publik/record/bebas_disk/ns_record untuk tes mock:
    bebas_disk int = semua path, dict = per path; ns_record dict
    nama->set/None atau callable."""
    if not valid_domain(domain):
        raise StateError("Domain %s tidak valid (IP literal tidak "
                         "boleh, sertifikat/NS butuh nama domain)."
                         % domain)
    catatan = []
    # Deadline TOTAL semua cek DNS awal (IP publik + record A +
    # NS semua nameserver): dulu tiap query 5-10 detik sendiri,
    # total bisa belasan menit lock pemeliharaan terkunci.
    deadline = time.time() + deadline_detik
    if not DRY_RUN and not STATE.mock:
        for port, pemilik in cek_port_loopback_bentrok():
            if port in (5301, 5302, 5353, 5354):
                raise StateError(
                    "Port loopback %d sudah dipakai proses lain "
                    "(service %s tidak active) — SlowDNS/DNSTT "
                    "pasti gagal bind. Bebaskan port %d dulu, "
                    "lalu ulangi. Belum ada yang diubah."
                    % (port, pemilik, port))
            log("[PERHATIAN] Port %d listen tapi service %s tidak "
                "active; pastikan bukan bentrok SSH/OpenVPN bahan."
                % (port, pemilik))
    paths = ("/", "/tmp", "/var")
    if isinstance(bebas_disk, dict):
        bebas = {pth: bebas_disk.get(pth, 0) for pth in paths}
    elif bebas_disk is not None:
        bebas = {pth: bebas_disk for pth in paths}
    else:
        bebas, seen_dev = {}, set()
        for pth in paths:
            try:
                dev = os.stat(pth).st_dev
                if dev in seen_dev:
                    continue
                seen_dev.add(dev)
                bebas[pth] = shutil.disk_usage(pth).free
            except OSError:
                continue
    for pth, free in bebas.items():
        log("Disk bebas %s: %.1f GB" % (pth, free / 1e9))
        if free < 2_000_000_000:
            raise StateError(
                "Disk bebas %s tinggal %.1f GB — instalasi butuh "
                "minimal 2 GB di /, /tmp, dan /var (paket + Xray + "
                "build UDPGW). Kosongkan disk dulu, lalu ulangi. "
                "Belum ada yang diubah." % (pth, free / 1e9))
    ip = _ip_publik(deadline) if ip_publik is None else ip_publik
    ips, ada_aaaa = (_record_domain(domain, deadline)
                     if record is None else record)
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
    log("Pastikan firewall/security group provider membuka TCP "
        "80+443 dan UDP 53 ke VPS ini — tertutup = sertifikat/"
        "SlowDNS gagal di tengah instalasi.")
    if ada_aaaa:
        log("[PERHATIAN] Domain %s punya record AAAA (IPv6). Pastikan "
            "IPv6-nya benar-benar menunjuk VPS ini, atau hapus record "
            "AAAA-nya — validasi sertifikat bisa nyasar ke IPv6."
            % domain)
    # Record NS SlowDNS/DNSTT: belum ada = catatan, bukan gagal —
    # bahan tetap terpasang, SlowDNS baru connect sesudah record NS
    # dipasang user menunjuk domain utama VPS ini.
    # Semua nameserver yang akan dipakai bahan dicek di awal:
    # DNSTT, HC (slow.), 1FTunnel Xray (x1ft-<domain>) dan SSH
    # (ns1ft-<domain>) — dulu x1ft/ns1ft baru ketahuan belum ada
    # record NS-nya sesudah instalasi panjang selesai.
    # Nameserver AKTUAL custom dari state (edit nameserver
    # sebelumnya) yang dicek, bukan turunan domain — record NS
    # custom yang belum dipasang harus ketahuan di awal.
    # Reinstall ganti domain: HC/x1ft/ns1ft/Surya diturunkan
    # ulang bahan dari domain baru, jadi turunan yang dicek;
    # DNSTT custom dipertahankan panel (domain_dnstt).
    if sd is None:
        try:
            sd = STATE.slowdns_info()
        except Exception:
            sd = {}
    domain_sama = STATE._read("domain").strip().lower() == domain
    aktual = sd if domain_sama else {}
    ns_names = []
    for nama in (domain_dnstt or aktual.get("dnstt_domain_actual")
                 or aktual.get("dnstt_domain")
                 or ("dnstt-" + domain),
                 domain_dnstt_alias
                 or aktual.get("dnstt_alias_domain_actual")
                 or aktual.get("dnstt_alias_domain")
                 or ("dnstt." + domain),
                 aktual.get("hc_domain_actual")
                 or aktual.get("hc_domain") or ("slow." + domain),
                 aktual.get("x1ft_domain_actual")
                 or aktual.get("x1ft_domain")
                 or ("x1ft-" + domain),
                 aktual.get("ns1ft_domain_actual")
                 or aktual.get("ns1ft_domain")
                 or ("ns1ft-" + domain),
                 (aktual.get("surya_domain_actual")
                  or aktual.get("surya_domain"))
                 if aktual.get("surya_loopback") else "",
                 # MaxDNS bahan baru: ns-max.<domain> turunan,
                 # reinstall domain sama memakai aktual custom.
                 aktual.get("max_domain_actual")
                 or aktual.get("max_domain")
                 or ("ns-max." + domain)):
        if nama and nama not in ns_names:
            ns_names.append(nama)
    for nama in ns_names:
        if callable(ns_record):
            hasil = ns_record(nama)
        elif isinstance(ns_record, dict):
            hasil = ns_record.get(nama)
        elif ns_record is not None:
            hasil = ns_record
        elif time.time() > deadline:
            hasil = None
        else:
            hasil = _record_ns(nama, deadline)
        if hasil and domain.lower() in \
                {h.lower().rstrip(".") for h in hasil}:
            log("Record NS %s terbaca: %s ✅"
                % (nama, ", ".join(sorted(hasil))))
        elif hasil:
            catatan.append("record NS %s menunjuk ke %s, bukan %s"
                           % (nama, ", ".join(sorted(hasil)), domain))
            log("[CATATAN] Record NS %s menunjuk ke %s, bukan ke %s "
                "— SlowDNS/DNSTT tidak akan connect. Perbaiki "
                "record NS %s -> %s di DNS."
                % (nama, ", ".join(sorted(hasil)), domain, nama,
                   domain))
        elif hasil is None:
            catatan.append("record NS %s tidak bisa dicek" % nama)
            log("[CATATAN] Record NS %s tidak bisa dicek (DNS publik "
                "tidak menjawab). Pastikan NS %s menunjuk ke %s, "
                "kalau tidak SlowDNS/DNSTT tidak connect."
                % (nama, nama, domain))
        else:
            catatan.append("record NS %s belum ada" % nama)
            log("[CATATAN] Record NS %s belum terbaca. Instalasi "
                "tetap jalan; pasang record NS %s -> %s di DNS "
                "(Cloudflare, abu-abu/DNS only) supaya SlowDNS/DNSTT "
                "connect dari HP." % (nama, nama, domain))
    return catatan


def cek_ns_aktual(domain, log, sd=None, ns_record=None,
                  deadline_detik=120):
    """Sesudah setup: cek record NS nameserver AKTUAL dari state
    (HC/1FTunnel Xray/SSH/DNSTT/Surya), bukan tebakan nama sebelum
    install. Return (catatan, belum_lengkap): NS belum ada/salah
    target = catatan (user pasang di DNS); loopback HC/Surya tidak
    ada / service mati = belum lengkap (binary dibundel bahan,
    fresh wajib lengkap)."""
    live = sd is None
    sd = STATE.slowdns_info() if sd is None else sd
    if live:
        # Race restart Xray panel (sinkron akun) vs bind UDP 5353:
        # snapshot sepersekian detik sesudah restart membuat
        # dnstt_ready/hc_ready/surya_ready false sesaat lalu banner
        # BELUM LENGKAP permanen padahal semenit kemudian ready
        # (noob 28 Des 2026). Tunggu sampai 20 detik.
        _tunggu = time.time() + 20
        while time.time() < _tunggu and not (
                sd.get("hc_ready") and sd.get("surya_ready")
                and sd.get("dnstt_ready")
                and sd.get("dnstt_alias_ready")
                and sd.get("x1ft_ready")
                and (not sd.get("max_domain")
                     or sd.get("max_ready"))):
            time.sleep(2)
            sd = STATE.slowdns_info()
    deadline = time.time() + deadline_detik
    catatan, belum = [], []
    nama_ns = []
    # Nameserver AKTUAL custom (*_domain_actual), termasuk DNSTT
    # yang outputnya sedang digerbang: record NS-nya tetap yang
    # harus dipasang user, bukan turunan nama.
    for nama in (sd.get("hc_domain_actual") or sd.get("hc_domain"),
                 sd.get("x1ft_domain_actual")
                 or sd.get("x1ft_domain"),
                 sd.get("ns1ft_domain_actual")
                 or sd.get("ns1ft_domain"),
                 sd.get("dnstt_domain_actual")
                 or sd.get("dnstt_domain"),
                 sd.get("dnstt_alias_domain_actual")
                 or sd.get("dnstt_alias_domain"),
                 sd.get("surya_domain_actual")
                 or sd.get("surya_domain"),
                 # MaxDNS hanya yang benar-benar berflag di unit
                 # (max_domain); state basi tanpa flag tidak
                 # dituntut record NS-nya.
                 sd.get("max_domain")):
        if nama and nama not in nama_ns:
            nama_ns.append(nama)
    if nama_ns:
        log("Mengecek record NS nameserver aktual...")
    for nama in nama_ns:
        if callable(ns_record):
            hasil = ns_record(nama)
        elif isinstance(ns_record, dict):
            hasil = ns_record.get(nama)
        elif ns_record is not None:
            hasil = ns_record
        elif time.time() > deadline:
            hasil = None
        else:
            hasil = _record_ns(nama, deadline)
        if hasil and domain.lower() in \
                {h.lower().rstrip(".") for h in hasil}:
            log("Record NS %s -> %s ✅" % (nama, domain))
        elif hasil:
            catatan.append("record NS %s menunjuk ke %s, bukan %s"
                           % (nama, ", ".join(sorted(hasil)), domain))
            log("[CATATAN] Record NS %s menunjuk ke %s, bukan %s."
                % (nama, ", ".join(sorted(hasil)), domain))
        elif hasil is None:
            catatan.append("record NS %s tidak bisa dicek" % nama)
            log("[CATATAN] Record NS %s tidak bisa dicek." % nama)
        else:
            catatan.append("record NS %s belum ada" % nama)
            log("[CATATAN] Record NS %s belum ada — pasang NS %s "
                "-> %s di DNS (abu-abu/DNS only) supaya SlowDNS "
                "connect dari HP." % (nama, nama, domain))
    for label, ada_state, loopback, svc, ready in (
            ("HC", bool((sd.get("hc_domain_actual")
                         or sd.get("hc_domain"))
                        and sd.get("hc_pubkey")),
             sd.get("hc_loopback"), "slowdns-hc-loopback",
             sd.get("hc_ready")),
            ("Surya", bool((sd.get("surya_domain_actual")
                            or sd.get("surya_domain"))
                           and sd.get("surya_pubkey")),
             sd.get("surya_loopback"), "slowdns-surya-loopback",
             sd.get("surya_ready"))):
        if ada_state and not loopback:
            belum.append(
                "loopback SlowDNS %s belum terpasang, output %s "
                "tidak ditampilkan" % (label, label))
            log("[BELUM LENGKAP] Loopback SlowDNS %s belum "
                "terpasang (binary %s dibundel bahan, fresh wajib "
                "ada) — output %s tidak ditampilkan di akun."
                % (label, label, label))
        elif loopback and not ready:
            # Loopback terpasang tapi rantai *_ready putus
            # (service mati/port tidak listen/pubkey tidak
            # cocok/flag beda): belum lengkap, bukan catatan.
            st = service_status(svc)
            belum.append(
                "SlowDNS %s belum ready (%s: %s, cek "
                "binary/pubkey/port loopback)" % (label, svc, st))
            log("[BELUM LENGKAP] SlowDNS %s belum ready "
                "(%s: %s)." % (label, svc, st))
    # DNSTT aktual ada tapi *_ready putus (forward :5353/
    # inbound/domain inbound/port): output mati = belum
    # lengkap, jangan sukses penuh.
    if (sd.get("dnstt_domain_actual") or sd.get("dnstt_domain")) \
            and not sd.get("dnstt_ready"):
        belum.append("DNSTT DeemXray belum ready (forward "
                     ":5353/inbound vless-dnstt/port belum "
                     "lengkap), output DNSTT tidak ditampilkan")
        log("[BELUM LENGKAP] DNSTT DeemXray belum ready "
            "(pair=%s inbound_domain=%s xray_active=%s "
            "port5353=%s front_ok=%s)."
            % (sd.get("dnstt_pair") or "-",
               sd.get("dnstt_inbound_domain") or "-",
               sd.get("xray_active"), sd.get("port_5353_listen"),
               sd.get("front_ok")))
    if (sd.get("dnstt_alias_domain_actual")
            or sd.get("dnstt_alias_domain")) \
            and not sd.get("dnstt_alias_ready"):
        belum.append("Alias DNSTT belum ready (forward "
                     ":5354/inbound vless-dnstt-alias/port belum "
                     "lengkap), output alias tidak ditampilkan")
        log("[BELUM LENGKAP] Alias DNSTT belum ready "
            "(pair=%s inbound_domain=%s port5354=%s)."
            % (sd.get("dnstt_alias_pair") or "-",
               sd.get("dnstt_alias_inbound_domain") or "-",
               sd.get("port_5354_listen")))
    if (sd.get("x1ft_domain_actual") or sd.get("x1ft_domain")) \
            and not sd.get("x1ft_ready"):
        belum.append("SlowDNS 1FTunnel belum ready (unit "
                     "front/binary/pubkey/port 53 belum lengkap)")
        log("[BELUM LENGKAP] SlowDNS 1FTunnel belum ready.")
    # ns1ft (SSH 1FTunnel) ikut gerbang: dulu hanya record NS-nya
    # dicek, positional ns1ft hilang dari unit tetap sukses palsu.
    if not sd.get("ns1ft_ready"):
        belum.append("SlowDNS 1FTunnel SSH (ns1ft) belum ready "
                     "(positional ns1ft di unit front/pubkey/port "
                     "53 belum lengkap)")
        log("[BELUM LENGKAP] SlowDNS ns1ft belum ready.")
    # MaxDNS: flag -max-domain ada tapi rantai putus (max.pub/
    # privkey/upstream 443/front belum lengkap) = belum lengkap
    # pola DNSTT. Flag absen total (instalasi lama sebelum
    # MaxDNS) BUKAN belum lengkap retroaktif.
    if sd.get("max_domain") and not sd.get("max_ready"):
        belum.append("MaxDNS Shadowsocks belum ready (flag "
                     "-max-domain/max.pub/-max-upstream "
                     "127.0.0.1:443/front belum lengkap), output "
                     "MaxDNS tidak ditampilkan")
        log("[BELUM LENGKAP] MaxDNS belum ready "
            "(max_domain=%s max_pubkey=%s max_upstream=%s "
            "front_ok=%s)."
            % (sd.get("max_domain") or "-",
               "ada" if sd.get("max_pubkey") else "-",
               sd.get("max_upstream") or "-",
               sd.get("front_ok")))
    return catatan, belum


def saring_catatan_ns_awal(catatan_awal, nama_aktual):
    """Buang catatan NS cek-awal untuk nameserver yang sesudah
    setup dicek ulang (cek_ns_aktual): record yang dipasang user
    selama instalasi berjalan / propagasi selesai tidak boleh
    tetap dilaporkan "belum ada" di banner akhir (catatan basi).
    Catatan untuk nama yang tidak dicek ulang dipertahankan."""
    nama = {n.lower().rstrip(".") for n in nama_aktual if n}
    hasil = []
    for c in catatan_awal:
        m = re.match(r"record NS (\S+) ", c)
        if m and m.group(1).lower().rstrip(".") in nama:
            continue
        hasil.append(c)
    return hasil


def cek_service_unit_ada(services=("dropbear", "hysteria2"),
                         unit_dirs=("/etc/systemd/system",
                                    "/lib/systemd/system",
                                    "/usr/lib/systemd/system"),
                         status_fn=None):
    """Service yang unitnya TERPASANG tapi tidak active = belum
    lengkap (SSH/Hysteria2 pasti tidak connect walau banner
    sukses). Unit tidak ada = bahan memang tidak memasangnya,
    bukan kegagalan. Return daftar masalah."""
    masalah = []
    for svc in services:
        ada_unit = any(os.path.isfile(os.path.join(d, svc + ".service"))
                       for d in unit_dirs)
        if not ada_unit:
            continue
        st = status_fn(svc) if status_fn else service_status(svc)
        if st not in ("active", "mock"):
            masalah.append("%s tidak active: %s" % (svc, st))
    return masalah


MAX_UNDUH_BYTES = 256 * 1024 * 1024
MAX_TAR_TOTAL = 512 * 1024 * 1024
MAX_TAR_FILE = 256 * 1024 * 1024
MAX_TAR_MEMBERS = 20000


def _unduh_dengan_retry(url, dest, log, percobaan=3,
                        max_bytes=MAX_UNDUH_BYTES, deadline_abs=None):
    """Unduh file (batas ukuran), coba ulang bila jaringan/GitHub
    hiccup sesaat — dulu sekali gagal = instalasi gagal.
    deadline_abs membatasi TOTAL semua percobaan+unduh ulang tar
    korup, bukan per percobaan saja."""
    galat = None
    for i in range(1, percobaan + 1):
        try:
            req = urllib.request.Request(
                url, headers={"User-Agent": "rz-panel"})
            total = 0
            # Deadline keseluruhan per percobaan: timeout socket saja
            # tidak menolong unduhan menetes 1 byte/menit (nyangkut
            # berjam-jam, lock pemeliharaan ikut terkunci).
            deadline = time.time() + 600
            if deadline_abs is not None:
                deadline = min(deadline, deadline_abs)
            if time.time() > deadline:
                raise StateError(
                    "Unduhan bahan melewati batas waktu keseluruhan, "
                    "dibatalkan.")
            with urllib.request.urlopen(req, timeout=120) as r, \
                    open(dest, "wb") as f:
                while True:
                    if time.time() > deadline:
                        raise StateError(
                            "Unduhan bahan timeout 10 menit, "
                            "dibatalkan.")
                    chunk = r.read(262144)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        raise StateError(
                            "Unduhan melebihi batas %d MB, dibatalkan."
                            % (max_bytes // 1048576))
                    f.write(chunk)
            if total > 0:
                return
            galat = "file kosong"
        except StateError:
            raise
        except Exception as e:  # jaringan putus di tengah termasuk
            galat = e
        if i < percobaan:
            if deadline_abs is not None and \
                    time.time() + 3 * i > deadline_abs:
                break
            log("Unduhan gagal (%s), coba lagi %d/%d..."
                % (galat, i + 1, percobaan))
            time.sleep(3 * i)
    raise StateError("Gagal mengunduh bahan dari GitHub sesudah %d "
                     "percobaan: %s" % (percobaan, galat))


def ekstrak_tar_aman(sumber, dest, max_total=MAX_TAR_TOTAL,
                     max_file=MAX_TAR_FILE, prefix_map=None,
                     mode_cap=0o755, exec_paths=None):
    """Ekstrak tar/tar.gz dengan aman: tolak path absolut, ..,
    symlink/hardlink, device/fifo, dan batas jumlah/ukuran member.
    prefix_map: {awalan_member: folder_tujuan} untuk format backup
    lama (xray-state/ -> folder state); tanpa map semua member
    diekstrak relatif ke dest. Return daftar path terpasang.
    exec_paths: callable(rel_member)->bool, path eksekusi yang
    bit +x aslinya dikembalikan (cap 0o755) walau mode_cap lebih
    ketat — restore backup mode_cap 0o640 tidak boleh merusak +x
    acme.sh/script. Tar korup melempar tarfile.ReadError/EOFError
    (pemanggil boleh unduh ulang + coba lagi); isi tidak aman
    melempar StateError."""
    dest = os.path.abspath(dest)
    os.makedirs(dest, exist_ok=True)
    terpasang = []
    with tarfile.open(sumber) as tf:
        members = tf.getmembers()
        if len(members) > MAX_TAR_MEMBERS:
            raise StateError("Tar berisi %d member, melebihi batas %d."
                             % (len(members), MAX_TAR_MEMBERS))
        total = 0
        rencana = []
        for m in members:
            name = m.name.replace("\\", "/")
            if name.startswith("/") or re.match(r"^[A-Za-z]:", name):
                raise StateError("Tar berisi path absolut: %s" % m.name)
            parts = [x for x in name.split("/") if x not in ("", ".")]
            if ".." in parts:
                raise StateError("Tar berisi path tidak aman: %s" % m.name)
            if m.issym() or m.islnk():
                raise StateError("Tar berisi link, ditolak: %s" % m.name)
            if not (m.isfile() or m.isdir()):
                raise StateError(
                    "Tar berisi device/fifo/tipe khusus, ditolak: %s"
                    % m.name)
            if m.isfile():
                if m.size > max_file:
                    raise StateError(
                        "File tar %s melebihi batas %d MB."
                        % (m.name, max_file // 1048576))
                total += m.size
                if total > max_total:
                    raise StateError(
                        "Total isi tar melebihi batas %d MB."
                        % (max_total // 1048576))
            rel = "/".join(parts)
            rel_asli = rel
            target_root = dest
            if prefix_map:
                for awalan, tujuan in prefix_map.items():
                    if rel == awalan.rstrip("/") or \
                            rel.startswith(awalan):
                        target_root = os.path.abspath(tujuan)
                        rel = rel[len(awalan):].lstrip("/")
                        break
            target = os.path.abspath(os.path.join(target_root, rel)) \
                if rel else target_root
            if os.path.commonpath([target_root, target]) != target_root:
                raise StateError("Tar berisi path keluar tujuan: %s"
                                 % m.name)
            rencana.append((m, target, rel_asli))
        for m, target, rel_asli in rencana:
            if m.isdir():
                os.makedirs(target, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(target) or ".", exist_ok=True)
            src = tf.extractfile(m)
            if src is None:
                raise StateError("Gagal membaca member tar: %s" % m.name)
            ditulis = 0
            # Buat file 600 dulu: private key hasil restore tidak
            # boleh sempat terbaca user lain sebelum chmod akhir.
            fd = os.open(target, os.O_WRONLY | os.O_CREAT
                         | os.O_TRUNC, 0o600)
            with src, os.fdopen(fd, "wb") as f:
                while True:
                    chunk = src.read(262144)
                    if not chunk:
                        break
                    ditulis += len(chunk)
                    if ditulis > max_file:
                        raise StateError(
                            "File tar %s melebihi batas ukuran."
                            % m.name)
                    f.write(chunk)
            cap = mode_cap
            if exec_paths is not None and m.mode & 0o111 and \
                    exec_paths(rel_asli):
                # Path eksekusi yang di tar memang +x: kembalikan
                # +x-nya (tetap cap 0o755, setuid/setgid dibuang).
                cap = 0o755
            try:
                os.chmod(target, 0o600
                         if rel_asli.endswith(".key")
                         else m.mode & cap)
            except OSError:
                pass
            terpasang.append(target)
    return terpasang


def _unduh_dan_ekstrak(url, work, log, nama="bahan"):
    """Unduh tarball + ekstrak aman; tar korup (unduhan terpotong)
    diunduh ulang sampai 3x. Return folder hasil ekstrak."""
    galat = None
    # Batas total unduh+unduh ulang tar korup 15 menit: dulu
    # 3 percobaan x 3 unduh ulang x 10 menit bisa >1 jam lock
    # pemeliharaan terkunci tanpa kemajuan.
    deadline_abs = time.time() + 900
    for i in range(1, 4):
        tarball = os.path.join(work, "%s-%d.tar.gz" % (nama, i))
        _unduh_dengan_retry(url, tarball, log,
                            deadline_abs=deadline_abs)
        h = hashlib.sha256()
        with open(tarball, "rb") as fh:
            for chunk in iter(lambda: fh.read(262144), b""):
                h.update(chunk)
        digest = h.hexdigest()
        log("SHA-256 %s: %s" % (nama, digest))
        dest = os.path.join(work, "ekstrak-%d" % i)
        shutil.rmtree(dest, ignore_errors=True)
        try:
            ekstrak_tar_aman(tarball, dest)
            return dest
        except (tarfile.ReadError, EOFError, OSError) as e:
            galat = e
            shutil.rmtree(dest, ignore_errors=True)
            if i < 3:
                log("Tarball %s korup (%s), unduh ulang %d/3..."
                    % (nama, e, i + 1))
    raise StateError("Tarball %s korup sesudah 3x unduh: %s"
                     % (nama, galat))


# Semua tag inbound yang dipakai panel (output + sinkron akun:
# WS/ws-proxy/ws-slowdns/gRPC/SlowDNS/DNSTT/HTTPUpgrade/XHTTP)
# WAJIB ada di bahan, utuh di satu template, marker di inbound
# yang sama. Bahan tanpa salah satunya = link output panel untuk
# transport itu pasti tidak connect, tolak di awal sebelum setup
# belasan menit. CORE dipertahankan untuk pesan inbound inti.
CORE_INBOUND_TAGS = ("vless-ws", "vmess-ws", "trojan-ws", "ss-ws")
KNOWN_INBOUND_TAGS = (
    "vless-ws", "vless-ws-proxy", "vless-ws-slowdns", "vless-grpc",
    "vless-slowdns", "vless-dnstt", "vless-dnstt-alias",
    "vless-httpupgrade", "vless-xhttp",
    "vmess-ws", "vmess-ws-proxy", "vmess-ws-slowdns", "vmess-grpc",
    "vmess-slowdns", "vmess-httpupgrade", "vmess-xhttp",
    "trojan-ws", "trojan-ws-proxy", "trojan-ws-slowdns", "trojan-grpc",
    "trojan-slowdns", "trojan-httpupgrade", "trojan-xhttp",
    "ss-ws", "ss-ws-proxy", "ss-grpc")
# Penanda bahan yang dikenal panel (pengganti pin commit: bahan
# tanpa penanda ini ditolak di awal, versi bahan dicatat lewat
# SHA-256 tarball di log instalasi). Isinya persis yang dibaca/
# dikirim panel: marker routing apply-panel-routing.py, flag unit
# slowdns-1ftunnel yang diparse rzstate.slowdns_info/
# set_nameservers, skema unit UDPGW badvpn-<port> + binary-nya,
# env/argumen yang dikirim Installer ke setup.sh. Binary loopback
# HC/Surya DIBUNDEL bahan (28 Des 2026, perintah pemilik): bahan
# tanpa bundel/unit loopback-nya ditolak di awal, fresh tidak
# boleh lagi selesai BELUM LENGKAP gara-gara loopback absen.
PENANDA_BAHAN = (
    ("default_backend", "penanda routing HAProxy (default_backend)"),
    ("    location / {\n        return 404;\n    }",
     "penanda routing Nginx (location / 404 persis)"),
    ("slowdns-1ftunnel", "unit SlowDNS slowdns-1ftunnel"),
    ("slowdns-hc-loopback", "unit loopback HC slowdns-hc-loopback"),
    ("slowdns-surya-loopback",
     "unit loopback Surya slowdns-surya-loopback"),
    ("slowdns-surya.b64.part", "bundel binary Surya slowdns-surya.b64.part"),
    ("RZ_SURYA_DOMAIN", "env bahan RZ_SURYA_DOMAIN"),
    ("-dnstt-forward 127.0.0.1:5353",
     "forward DNSTT persis -dnstt-forward 127.0.0.1:5353"),
    ("-dnstt-forward 127.0.0.1:5354",
     "forward alias DNSTT persis -dnstt-forward 127.0.0.1:5354"),
    ("127.0.0.1:5302", "forward Surya ke 127.0.0.1:5302"),
    ("-hc-domain", "flag unit SlowDNS -hc-domain"),
    ("-xray-domain", "flag unit SlowDNS -xray-domain"),
    ("-dnstt-domain", "flag unit SlowDNS -dnstt-domain"),
    ("-dnstt-forward", "flag unit SlowDNS -dnstt-forward"),
    ("-max-domain", "flag unit SlowDNS -max-domain (MaxDNS)"),
    ("-max-privkey-file",
     "flag unit SlowDNS -max-privkey-file (MaxDNS)"),
    ("-max-upstream 127.0.0.1:443",
     "upstream MaxDNS persis -max-upstream 127.0.0.1:443"),
    ("badvpn-udpgw", "binary UDPGW badvpn-udpgw"),
    ("RZ_INSTALL_BADVPN", "env bahan RZ_INSTALL_BADVPN"),
    ("RZ_DOMAIN_DNSTT", "env bahan RZ_DOMAIN_DNSTT"),
    ("RZ_DOMAIN_DNSTT_ALIAS", "env bahan RZ_DOMAIN_DNSTT_ALIAS"),
    ("--background-run", "argumen setup --background-run"),
)


def _tanpa_komentar_shell(teks, fn):
    """Buang baris komentar penuh file shell: penanda bahan di
    komentar (# RZ_DOMAIN, # -hc-domain, ...) tidak membuktikan
    bahan mengenal env/flag itu. Template JSON/config tidak
    diubah (marker // __RZ_CLIENTS__ memang komentar JSON)."""
    if not (fn.endswith(".sh") or "." not in fn
            or teks.startswith("#!")):
        return teks
    return "\n".join(
        ln for ln in teks.splitlines()
        if not ln.lstrip().startswith("#"))


def _masalah_kontrak_routing_bahan(repo):
    """Kontrak mode panel per FILE: setup bahan TIDAK boleh
    memanggil apply-panel-routing.py default (tanpa
    --keep-bootstrap/--no-restart) atau merestart
    roodyzain-panel di tengah Start Installation — routing+
    restart akhir tanggung jawab panel. Panggilan berbahaya
    hanya diterima bila file YANG SAMA mengenal penanda mode
    panel RZ_MODE_PANEL di kode (bukan komentar) sebagai
    penjaga; penjaga di file lain tidak membuktikan file ini
    terjaga. Return daftar masalah."""
    masalah = []
    for akar, dirs, files in os.walk(repo):
        dirs[:] = [d for d in dirs if d not in (".git", "__pycache__")]
        for fn in files:
            path = os.path.join(akar, fn)
            try:
                if os.path.getsize(path) > 2 * 1024 * 1024:
                    continue
                teks = open(path, encoding="utf-8",
                            errors="ignore").read()
            except OSError:
                continue
            if "\x00" in teks:
                continue
            bersih = _tanpa_komentar_shell(teks, fn)
            ada_penjaga = "RZ_MODE_PANEL" in bersih
            # Gabung baris lanjutan backslash sebelum menilai flag.
            logis = bersih.replace("\\\n", " ")
            panggilan = []
            for ln in logis.splitlines():
                if "apply-panel-routing" in ln and \
                        "--keep-bootstrap" not in ln and \
                        "--no-restart" not in ln and \
                        re.search(r"(python3?|bash|sh|exec|\./|\$)",
                                  ln):
                    panggilan.append(ln.strip()[:120])
                if re.search(r"systemctl\s+(restart|try-restart)\s+"
                             r"roodyzain-panel\b", ln) or \
                        re.search(r"service\s+roodyzain-panel\s+"
                                  r"restart\b", ln):
                    panggilan.append(ln.strip()[:120])
            if panggilan and not ada_penjaga:
                masalah.append(
                    "setup bahan %s memanggil routing/restart "
                    "panel default tanpa --keep-bootstrap/"
                    "--no-restart dan tanpa penjaga RZ_MODE_PANEL "
                    "di file yang sama (routing akhir tanggung "
                    "jawab panel): %s"
                    % (fn, "; ".join(panggilan[:3])))
    return masalah


def preflight_bahan(repo):
    """Cek tarball bahan SEBELUM setup.sh dijalankan: SEMUA tag
    inbound yang dipakai panel (WS/ws-proxy/ws-slowdns/gRPC/
    SlowDNS/DNSTT/HTTPUpgrade/XHTTP) utuh di satu template dengan
    marker // __RZ_CLIENTS__ di inbound yang sama, penanda routing
    persis yang dicari apply-panel-routing.py, flag unit SlowDNS
    yang diparse panel, skema UDPGW badvpn-<port>, dan env/argumen
    yang dikirim Installer dikenal bahan. Bahan tanpa penanda yang
    dikenal ditolak di awal (tidak pin commit: SHA-256 tarball
    dicatat di log). Return daftar masalah (kosong = lolos)."""
    masalah = []
    # Penanda dicatat sebagai flag, bukan menampung isi semua file
    # di RAM (repo bahan bisa ratusan MB; panel 1 GB bisa OOM di
    # preflight sebelum setup sempat jalan).
    penanda_ada = {penanda: False for penanda, _ in PENANDA_BAHAN}
    ada_skema_udpgw = False
    ada_rz_domain = False
    # Inbound ws-proxy bisa disisipkan script migrasi bahan saat
    # setup (bukan di template config): literal tag-nya di script
    # diterima sebagai penanda, marker-nya dicek bila memang ada
    # di template. Tag lain wajib di template.
    ws_proxy_script = set()
    file_marker = []
    for akar, dirs, files in os.walk(repo):
        dirs[:] = [d for d in dirs if d not in (".git", "__pycache__")]
        for fn in files:
            path = os.path.join(akar, fn)
            try:
                if os.path.getsize(path) > 2 * 1024 * 1024:
                    continue
                with open(path, encoding="utf-8", errors="ignore") as f:
                    teks = f.read()
            except OSError:
                continue
            if "\x00" in teks:
                continue  # binary: bukan template/script
            # Penanda di komentar shell tidak dihitung.
            teks = _tanpa_komentar_shell(teks, fn)
            for penanda in penanda_ada:
                if not penanda_ada[penanda] and penanda in teks:
                    penanda_ada[penanda] = True
            # Skema unit UDPGW badvpn-<port>: literal port, atau
            # pola loop badvpn-$port / badvpn-%d / badvpn-${port}.
            # badvpn-udpgw (binary) saja tidak membuktikan skema.
            ada_skema_udpgw = ada_skema_udpgw or bool(
                re.search(r"badvpn-(?:\d|\$|%|\{)", teks))
            # RZ_DOMAIN utuh (bukan potongan RZ_DOMAIN_DNSTT).
            ada_rz_domain = ada_rz_domain or bool(
                re.search(r"\bRZ_DOMAIN\b", teks))
            for tag in ("vless-ws-proxy", "vmess-ws-proxy",
                        "trojan-ws-proxy", "ss-ws-proxy"):
                if tag in teks:
                    ws_proxy_script.add(tag)
            # Hanya template config JSON (fodder/xray/xray.json)
            # yang dicek tag/marker-nya. Script bahan ikut memuat
            # literal marker + tag sebagai teks kode (mis.
            # project/rz-migrate-ws-proxy mencari '"tag":
            # "vmess-grpc"' untuk menyisipkan inbound) — memindai
            # script menolak bahan asli secara palsu.
            if fn.endswith(".json") and "// __RZ_CLIENTS__" in teks:
                file_marker.append((path, teks))
    if not file_marker:
        masalah.append("marker // __RZ_CLIENTS__ tidak ditemukan di "
                       "template config bahan")
    # setup.sh harus lolos bash -n SEBELUM snapshot/marker disentuh:
    # script rusak baru ketahuan sesudah instalasi dinyatakan jalan.
    setup_sh = os.path.join(repo, "setup.sh")
    if os.path.isfile(setup_sh):
        try:
            r = run_pg(["bash", "-n", setup_sh], timeout=30)
            if r.returncode != 0:
                masalah.append("setup.sh bahan tidak valid (bash -n): "
                               + (r.stderr or r.stdout).strip()[:200])
        except (OSError, subprocess.TimeoutExpired) as e:
            masalah.append("setup.sh bahan tidak bisa dicek: %s" % e)
    tag_ada = set()
    tag_per_file = []
    for path, teks in file_marker:
        tag_file_ini = set()
        for m in re.finditer(r'"tag"\s*:\s*"([a-z0-9_-]+)"', teks):
            tag = m.group(1)
            if tag not in KNOWN_INBOUND_TAGS:
                continue
            tag_ada.add(tag)
            tag_file_ini.add(tag)
            nxt = re.search(r'"tag"\s*:', teks[m.end():])
            akhir = m.end() + nxt.start() if nxt else len(teks)
            if "// __RZ_CLIENTS__" not in teks[m.end():akhir]:
                masalah.append(
                    "inbound %s di %s tidak punya marker di inbound "
                    "yang sama" % (tag, os.path.basename(path)))
        tag_per_file.append(tag_file_ini)
    for tag in KNOWN_INBOUND_TAGS:
        if tag not in tag_ada and tag not in ws_proxy_script:
            masalah.append("inbound %s tidak ditemukan di bahan"
                           % tag)
    # Inbound template harus utuh di SATU template config:
    # gabungan tag dari beberapa file bisa lolos padahal template
    # yang benar-benar dipasang setup tidak lengkap. ws-proxy
    # yang disisipkan script migrasi tidak diwajibkan di template.
    tag_template_wajib = {t for t in KNOWN_INBOUND_TAGS
                          if not t.endswith("-ws-proxy")}
    if file_marker and not any(
            tag_template_wajib <= tags for tags in tag_per_file):
        masalah.append("inbound panel tidak utuh di satu template "
                       "config bahan")
    for penanda, label in PENANDA_BAHAN:
        if not penanda_ada[penanda]:
            masalah.append("%s tidak ditemukan di bahan" % label)
    if not ada_skema_udpgw:
        masalah.append("skema unit UDPGW badvpn-<port> tidak "
                       "ditemukan di bahan")
    if not ada_rz_domain:
        masalah.append("env bahan RZ_DOMAIN tidak ditemukan di bahan")
    masalah.extend(_masalah_kontrak_routing_bahan(repo))
    # Bundel binary wajib utuh + SHA rakitan dikenal bahan:
    # core Xray DNSTT/HC/Surya/front/1FTunnel. Bahan tanpa bundel
    # dulu lolos preflight lalu fresh selesai BELUM LENGKAP
    # belasan menit kemudian (noob 28 Des 2026).
    import base64 as _b64
    import hashlib as _hl
    sha_dikenal = set()
    for akar, dirs, files in os.walk(repo):
        dirs[:] = [d for d in dirs if d not in (".git", "__pycache__")]
        for fn in files:
            path = os.path.join(akar, fn)
            try:
                if os.path.getsize(path) > 2 * 1024 * 1024:
                    continue
                teks = open(path, encoding="utf-8",
                            errors="ignore").read()
            except OSError:
                continue
            if "\x00" in teks:
                continue
            sha_dikenal.update(re.findall(r"\b[0-9a-f]{64}\b", teks))
    for rel, label in (
            ("fodder/xray/xray-dnstt.b64.part", "core Xray DNSTT"),
            ("fodder/slowdns-1ftunnel/dnstt-server.b64.part",
             "dnstt-server 1FTunnel"),
            ("fodder/slowdns-1ftunnel/slowdns.b64.part", "binary HC"),
            ("fodder/slowdns-1ftunnel/slowdns-surya.b64.part",
             "binary Surya"),
            ("fodder/slowdns-1ftunnel/slowdns-roodyzain.b64.part",
             "binary gabungan SlowDNS")):
        parts = []
        i = 0
        while True:
            cand = os.path.join(repo, "%s%02d" % (rel, i))
            if not os.path.isfile(cand):
                break
            parts.append(cand); i += 1
        if not parts:
            masalah.append("bundel %s tidak ada di bahan (%s00)"
                           % (label, rel))
            continue
        h = _hl.sha256(); rusak = False
        sisa = b""
        try:
            for cand in parts:
                # Whitespace dibuang dulu: newline ikut terhitung
                # potong kelipatan 4 membuat decode per part gagal
                # padding bila batas part jatuh di tengah quantum
                # base64 (bundel core 15 part, 30 Des 2026).
                data = sisa + b"".join(
                    open(cand, "rb").read().split())
                potong = len(data) // 4 * 4
                h.update(_b64.b64decode(data[:potong],
                                         validate=False))
                sisa = data[potong:]
            if sisa.strip():
                h.update(_b64.b64decode(sisa, validate=False))
        except Exception:
            rusak = True
        if rel == "fodder/xray/xray-dnstt.b64.part":
            # Core di-pin persis SHA_CORE_XRAY (core sendiri 26.12.22):
            # SHA 64-hex apa pun yang kebetulan tertulis di bahan
            # (termasuk SHA core custom 26.12.22 yang merusak
            # custom payload) tidak membuktikan core benar.
            if rusak or h.hexdigest() != SHA_CORE_XRAY:
                masalah.append(
                    "bundel core Xray SHA rakitan bukan core sendiri "
                    "26.12.22 wajib (%s...): bahan membawa core "
                    "lain/rusak, Start Installation ditolak "
                    "sebelum setup jalan" % SHA_CORE_XRAY[:8])
        elif rusak or h.hexdigest() not in sha_dikenal:
            masalah.append(
                "bundel %s SHA rakitan tidak cocok konstanta "
                "bahan (bundel rusak/basi)" % label)
    # Template DNSTT standar dua domain: vless-dnstt :5353
    # (dnstt-<domain>) + vless-dnstt-alias :5354
    # (dnstt.<domain>), keduanya dnsttSettings. vmess-dnstt
    # generik ditolak DeemXray — bahan yang masih membawanya
    # ditolak, gantinya alias VLESS di atas.
    for path, teks in file_marker:
        if re.search(r'"tag"\s*:\s*"vmess-dnstt"', teks):
            masalah.append("inbound vmess-dnstt generik masih ada "
                           "di template bahan (ditolak DeemXray; "
                           "ganti vless-dnstt-alias :5354)")
        for tag, port in (("vless-dnstt", 5353),
                          ("vless-dnstt-alias", 5354)):
            m = re.search(r'"tag"\s*:\s*"%s"' % tag, teks)
            if m:
                seg = teks[m.start():m.start() + 1200]
                if not re.search(r'"port"\s*:\s*%d\b' % port, seg):
                    masalah.append("inbound %s template bukan "
                                   "port %d" % (tag, port))
                if "dnstt.invalid" not in seg and \
                        "dnsttSettings" not in seg:
                    masalah.append("inbound %s template tanpa "
                                   "dnsttSettings" % tag)
    return masalah


def _masalah_core_terpasang(unit_dirs=None, sha_wajib=None):
    """Verifikasi core Xray TERPASANG sesudah Start Installation:
    binary ExecStart unit xray.service di-hash dan wajib persis
    SHA_CORE_XRAY (core sendiri 26.12.22). Preflight bundel saja tidak
    membuktikan setup benar-benar memasang bundel itu (setup bisa
    mengambil core lain / binary lama tertinggal). Return ""
    bila terbukti benar, pesan masalah bila tidak terbukti.
    Pemanggil mock/dry-run melewati cek ini."""
    sha_wajib = sha_wajib or SHA_CORE_XRAY
    kandidat = []
    if os.environ.get("RZ_XRAY_UNIT"):
        kandidat.append(os.environ["RZ_XRAY_UNIT"])
    for d in (unit_dirs if unit_dirs is not None else UNIT_DIRS):
        kandidat.append(os.path.join(d, "xray.service"))
    teks = ""
    for path in kandidat:
        try:
            teks = open(path, encoding="utf-8",
                        errors="replace").read()
            break
        except OSError:
            continue
    if not teks:
        return ("unit xray.service tidak ditemukan, core "
                "terpasang tidak bisa diverifikasi")
    m = re.search(r"(?m)^ExecStart=\s*(\S+)", teks)
    if not m:
        return ("ExecStart unit xray.service tidak ditemukan, "
                "core terpasang tidak bisa diverifikasi")
    binary = m.group(1).strip("\"'").lstrip("-+!@:")
    if not binary.startswith("/"):
        binary = shutil.which(binary) or ""
    if not binary or not os.path.isfile(binary):
        return ("binary core Xray di ExecStart (%s) tidak "
                "ditemukan, core terpasang tidak bisa "
                "diverifikasi" % (m.group(1)[:80]))
    h = hashlib.sha256()
    try:
        with open(binary, "rb") as f:
            for chunk in iter(lambda: f.read(1048576), b""):
                h.update(chunk)
    except OSError as e:
        return "binary core Xray tidak terbaca: %s" % e
    if h.hexdigest() != sha_wajib:
        return ("core Xray terpasang bukan core sendiri 26.12.22 "
                "wajib (SHA %s..., wajib %s...) — custom payload "
                "DeemXray bisa rusak"
                % (h.hexdigest()[:8], sha_wajib[:8]))
    return ""


def _os_didukung(teks_os_release):
    """Ubuntu 20.04/22.04, Debian 12 saja (sama install-panel.sh
    dan bahan). Parse per baris ID/VERSION_ID."""
    nilai = {}
    for ln in (teks_os_release or "").splitlines():
        if "=" in ln:
            k, v = ln.split("=", 1)
            nilai[k.strip()] = v.strip().strip("\"'")
    return (nilai.get("ID"), nilai.get("VERSION_ID")) in (
        ("ubuntu", "20.04"), ("ubuntu", "22.04"), ("debian", "12"))


def domain_dnstt_instalasi(domain, domain_lama="", dnstt_lama=""):
    """Nameserver DNSTT UTAMA (:5353) untuk Start Installation.
    Standar dua domain (keputusan pemilik 30 Des 2026): utama
    dnstt-<domain>, alias dnstt.<domain> (:5354, lihat
    domain_dnstt_alias_instalasi). Reinstall mempertahankan
    nameserver utama custom; gaya lama dnstt.<domain> menjadi
    alias (klien lama tetap connect lewat :5354), bukan utama.
    Turunan domain lama yang ditinggalkan tidak dipertahankan."""
    domain = (domain or "").strip().lower()
    domain_lama = (domain_lama or "").strip().lower()
    dnstt_lama = (dnstt_lama or "").strip().lower()
    bentrok = {domain, "slow." + domain, "surya." + domain,
               "x1ft-" + domain, "ns1ft-" + domain,
               "ns-max." + domain, "dnstt." + domain}
    if valid_domain(dnstt_lama) and dnstt_lama not in bentrok and \
            not (domain_lama and domain_lama != domain and
                 dnstt_lama in ("dnstt." + domain_lama,
                                "dnstt-" + domain_lama)):
        return dnstt_lama
    return "dnstt-" + domain


def domain_dnstt_alias_instalasi(domain, domain_lama="",
                                 alias_lama="", dnstt_utama=""):
    """Nameserver alias DNSTT standar (:5354): fresh
    dnstt.<domain>; alias custom yang sudah ada dipertahankan;
    tidak boleh sama domain utama/nameserver lain/DNSTT utama."""
    domain = (domain or "").strip().lower()
    domain_lama = (domain_lama or "").strip().lower()
    alias_lama = (alias_lama or "").strip().lower()
    bentrok = {domain, "slow." + domain, "surya." + domain,
               "x1ft-" + domain, "ns1ft-" + domain,
               "ns-max." + domain, (dnstt_utama or "").lower()}
    if valid_domain(alias_lama) and alias_lama not in bentrok and \
            not (domain_lama and domain_lama != domain and
                 alias_lama in ("dnstt." + domain_lama,
                                "dnstt-" + domain_lama)):
        return alias_lama
    return "dnstt." + domain


def _nama_belum_setup(baris_list):
    """Nama komponen dari daftar akhir setup.sh
    'BELUM AKTIF — pasang belakangan:' (baris '✗ <nama>')."""
    nama, dalam = [], False
    for ln in baris_list:
        bersih = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", str(ln)).strip()
        if "BELUM AKTIF" in bersih and "pasang belakangan" in bersih:
            dalam = True
            continue
        if dalam:
            m = re.match(r"[✗xX]\s+(.+)$", bersih)
            if m:
                nama.append(m.group(1).strip())
            elif bersih.startswith("Port yang dipakai"):
                dalam = False
    return nama


def _cert_cocok(domain):
    """Sertifikat bahan terbukti memuat domain (SAN checkhost)."""
    if DRY_RUN or STATE.mock or not domain:
        return False
    for path in ("/etc/haproxy/roodyzain.pem",
                 os.path.join(STATE.dir, "xray.crt"),
                 "/etc/xray/xray.crt"):
        if not os.path.isfile(path):
            continue
        try:
            r = run_pg(["openssl", "x509", "-in", path, "-noout",
                        "-checkhost", domain], timeout=10)
            return "does match certificate" in r.stdout
        except Exception:
            return False
    return False


def _sysctl_nilai(path):
    try:
        return open(path).read().strip()
    except OSError:
        return ""


def _revalidasi_belum_setup(nama_list, sd, ok_udpgw=False,
                            routing_ok=False, sinkron_ok=False,
                            status_fn=None):
    """Saring daftar BELUM AKTIF setup.sh dengan keadaan AKHIR:
    catatan setup bisa basi (routing dipasang panel sesudahnya,
    NS terbaca panel, loopback ready sesudah restart sinkron,
    drop-in Xray resmi yang sengaja dibuang). Yang terbukti
    beres sekarang dibuang; yang tidak bisa dibuktikan panel
    (WARP, firewall, dll.) dipertahankan jujur."""
    status_fn = status_fn or service_status
    sisa = []
    for nama in nama_list:
        n = nama.lower()
        beres = False
        if "routing panel" in n or "apply-panel-routing" in n:
            beres = routing_ok
        elif n.startswith("record ns"):
            # cek_ns_aktual panel adalah otoritas akhir; NS belum
            # ada = catatan, bukan belum_lengkap dari setup.
            beres = True
        elif "maxdns" in n:
            beres = bool(sd.get("max_ready"))
        elif "surya" in n:
            beres = bool(sd.get("surya_ready"))
        elif "hc" in n and "udp custom" not in n:
            beres = bool(sd.get("hc_ready"))
        elif "dnstt" in n:
            beres = bool(sd.get("dnstt_ready")
                         and sd.get("dnstt_alias_ready"))
        elif "nameserver 1ftunnel" in n or "slowdns 1ftunnel" in n:
            beres = bool(sd.get("x1ft_ready")
                         and sd.get("ns1ft_ready"))
        elif "badvpn" in n:
            beres = ok_udpgw
        elif "hysteria2" in n:
            beres = status_fn("hysteria2") in ("active", "mock")
        elif "udp custom" in n:
            beres = status_fn("udp-custom") in ("active", "mock")
        elif "openvpn" in n:
            beres = status_fn("openvpn-server@server") in (
                "active", "mock")
        elif n in ("cron", "fail2ban") or "sslh" in n:
            beres = status_fn(n.split()[0]) in ("active", "mock")
        elif "selisih db" in n:
            beres = sinkron_ok
        elif "domain kedua" in n:
            d2 = STATE._read("domain2").strip().lower()
            # domain2 sudah tidak ada = catatan setup basi,
            # bukan belum lengkap permanen; domain2 ada tapi
            # sertifikat tidak memuatnya tetap belum beres.
            beres = not d2 or _cert_cocok(d2)
        elif "buffer udp" in n or n.startswith("sysctl"):
            beres = _sysctl_nilai(
                "/proc/sys/net/core/rmem_max") == "212992"
        if not beres and nama not in sisa:
            sisa.append(nama)
    return sisa


class Installer:
    """Start Installation: unduh bahan roodyzain-vpn, preflight,
    verifikasi password instalasi, jalankan setup non-interaktif
    (flock + deadline + kill process group), lalu UDPGW/menu/sinkron,
    dan routing+restart panel PALING AKHIR sesudah result/banner
    persisten di DATA_DIR — restart panel tidak lagi memotong
    sinkron/banner di tengah (race audit panel)."""

    def __init__(self):
        self.lock = threading.Lock()
        self.running = False
        self.result = ""
        # Result final hanya sesudah routing diketahui hasilnya;
        # result sebelum routing masih provisional (banner halaman
        # tidak boleh hijau sebelum routing lolos).
        self.final_result = ""
        self.domain = ""
        self._marker_disentuh = False
        self._work = ""
        self._log_bytes = 0
        self._log_penuh = False
        os.makedirs(DATA_DIR, exist_ok=True)
        self.log_path = os.path.join(DATA_DIR, "installer.log")
        self._load_state()

    # -- state persisten (selamat dari restart panel) --
    def _state_path(self):
        return os.path.join(DATA_DIR, "installer-state.json")

    def _load_state(self):
        try:
            st = json.load(open(self._state_path()))
        except (OSError, ValueError):
            return
        self.domain = st.get("domain", "")
        if st.get("running"):
            # Objek Installer baru dibuat saat panel start: state
            # running selalu basi (thread lama sudah mati), walau
            # pid kebetulan sama sesudah restart/reboot.
            self.result = "gagal (panel restart di tengah instalasi)"
            self.final_result = self.result
            self._persist(self.result, False)
        else:
            self.result = st.get("result", "")
            self.final_result = self.result

    def _persist(self, result, running):
        try:
            os.makedirs(DATA_DIR, exist_ok=True)
            tmp = "%s.tmp-%d-%s" % (self._state_path(),
                                    os.getpid(),
                                    secrets.token_hex(4))
            with open(tmp, "w") as f:
                json.dump({"running": running, "result": result,
                           "domain": self.domain, "pid": os.getpid(),
                           "version": VERSION,
                           "updated": int(time.time())}, f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self._state_path())
            return True
        except OSError:
            return False

    def log(self, text, force=False):
        text = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", str(text))
        # Baris log dibatasi: output setup tanpa newline ber-MB
        # tidak boleh menghabiskan RAM/disk panel 1 GB.
        if len(text) > 8192:
            text = text[:8192] + "…[dipotong]"
        # Total log dibatasi 8 MB: setup yang mencetak jutaan baris
        # tidak boleh memenuhi disk; banner penutup tetap ditulis.
        if self._log_penuh and not force:
            return
        if self._log_bytes > 8 * 1024 * 1024 and not force:
            self._log_penuh = True
            text = ("[LOG DIPOTONG] Log instalasi melebihi 8 MB, "
                    "baris berikutnya tidak ditulis.")
        baris = text if text.endswith("\n") else text + "\n"
        try:
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(baris)
        except OSError:
            # Log gagal ditulis (disk penuh/izin) tidak boleh
            # membunuh instalasi/thread di tengah.
            return
        self._log_bytes += len(baris.encode())

    def read_log(self, offset):
        try:
            offset = max(0, int(offset))
        except (TypeError, ValueError):
            offset = 0
        try:
            ukuran = os.path.getsize(self.log_path)
            if offset > ukuran:
                # Log terpotong instalasi baru: mulai dari awal,
                # jangan nyangkut di offset lama selamanya.
                offset = 0
            with open(self.log_path, encoding="utf-8",
                      errors="replace") as f:
                f.seek(offset)
                data = f.read(65536)
                return data, offset + len(data.encode())
        except OSError:
            return "", offset

    def start(self, domain, install_password):
        if watchdog_masih_pending():
            raise StateError(
                "Restart/rollback panel oleh watchdog masih "
                "pending — Start Installation ditolak sampai "
                "panel selesai restart.")
        if install_panel_masih_berjalan():
            raise StateError(
                "install-panel.sh sedang berjalan di terminal — "
                "Start Installation ditolak sampai selesai.")
        with self.lock:
            if self.running:
                raise StateError("Instalasi sedang berjalan.")
            maint_acquire("instalasi bahan")
            # Cek ulang lock bahan (termasuk lock terminal
            # /var/lock/roodyzain-install.lock) SESUDAH lock panel
            # dipegang: instalasi terminal bisa mulai di antara
            # cek awal dan lock panel diambil. Lock panel dipegang
            # terus sampai routing selesai di _run.
            try:
                if bahan_masih_berjalan():
                    raise StateError(
                        "Instalasi bahan lain sedang berjalan "
                        "(flock terkunci) — Start Installation "
                        "ditolak sampai selesai.")
                if install_panel_masih_berjalan():
                    raise StateError(
                        "install-panel.sh sedang berjalan di "
                        "terminal — Start Installation ditolak "
                        "sampai selesai.")
            except BaseException:
                maint_release()
                raise
            self.running = True
            self.result = ""
            self.final_result = ""
            self.domain = (domain or "").strip().lower()
            domain = self.domain
        try:
            os.makedirs(DATA_DIR, exist_ok=True)
            try:
                os.chmod(DATA_DIR, 0o700)
            except OSError:
                pass
            self.log_path = os.path.join(DATA_DIR, "installer.log")
            open(self.log_path, "w").close()
            self._log_bytes = 0
            self._log_penuh = False
            self._work = ""
            self._persist("", True)
            # Marker bahan TIDAK disentuh di sini: domain/password/
            # preflight yang salah tidak boleh menghapus status
            # "sukses" instalasi sebelumnya. Marker "berjalan"
            # ditulis _run_inner tepat sebelum setup.sh jalan.
            self._marker_disentuh = False
            t = threading.Thread(target=self._run, daemon=True,
                                 args=(domain, install_password))
            t.start()
        except BaseException:
            self.running = False
            maint_release()
            raise

    def _penutup(self, judul, detail=""):
        self.log("=" * 52, force=True)
        self.log(judul, force=True)
        if detail:
            self.log(detail, force=True)
        self.log("=" * 52, force=True)

    def _run(self, domain, install_password):
        restart_panel = False
        try:
            self.result, restart_panel = self._run_inner(
                domain, install_password)
        except Exception as e:
            self.log("[GAGAL] %s" % e)
            self._penutup(
                "❌ INSTALASI GAGAL — lihat log di atas.",
                "Bootstrap panel TIDAK ditutup: panel tetap bisa "
                "dibuka lewat IP:port untuk memperbaiki/mengulangi.")
            self.result = "gagal"
            if not DRY_RUN and self._marker_disentuh:
                tulis_marker_bahan("gagal", domain)
        finally:
            self.final_result = self.result
            self.running = False
            # Result persisten DULU, restart panel paling akhir.
            if not self._persist(self.result, False):
                self.log("[BELUM LENGKAP] Result instalasi gagal "
                         "ditulis persisten.", force=True)
            if self._work:
                # Folder unduhan bahan unik per instalasi dibersihkan:
                # tarball/repo basi tidak tertinggal di /tmp.
                shutil.rmtree(self._work, ignore_errors=True)
                self._work = ""
            try:
                # Pending + spawn watchdog SEBELUM maint dilepas:
                # tidak ada jendela pekerjaan baru mulai di
                # antara maint lepas dan watchdog pending.
                # Watchdog sendiri menunggu flock maint.
                if restart_panel and not jadwal_restart_panel():
                    # Spawn watchdog gagal total TIDAK boleh jadi
                    # banner sukses palsu: panel belum restart,
                    # bootstrap belum tertutup di proses jalan.
                    self.log("[BELUM LENGKAP] Watchdog restart "
                             "panel gagal dijalankan — panel "
                             "belum restart, bootstrap belum "
                             "tertutup. Restart panel manual "
                             "(systemctl restart roodyzain-panel) "
                             "atau ulangi Start Installation.",
                             force=True)
                    if not self.result.startswith("gagal"):
                        self.result = ("selesai dengan catatan "
                                       "(belum lengkap)")
                        self.final_result = self.result
                        self._persist(self.result, False)
                    if self._marker_disentuh:
                        tulis_marker_bahan("belum_lengkap", domain)
            finally:
                maint_release()

    def _snapshot_akun(self):
        """Snapshot akun/limitip/kuota SEBELUM setup bahan jalan.

        Setup menimpa config template; bila DB akun ikut terhapus
        bahan, sinkron sesudahnya tidak punya apa-apa untuk
        disinkron dan akun hilang diam-diam. Snapshot tar.gz ke
        folder backup (muncul di daftar Restore) + daftar akun di
        memori untuk digabung balik sesudah setup. Gagal snapshot
        padahal ada akun = berhenti sebelum ada yang diubah."""
        akun = STATE.accounts()
        limitip = {}
        for ln in STATE._read("limitip.db").splitlines():
            parts = ln.split()
            if len(parts) == 2 and parts[1].isdigit():
                limitip[parts[0]] = int(parts[1])
        kuota = STATE.quota_list()
        if not akun:
            return akun, limitip, kuota
        nama = ("roodyzain-backup-sebelum-install-%s.tar.gz"
                % time.strftime("%Y%m%d-%H%M%S"))
        path = os.path.join(backup_dir(), nama)
        data = backup_bytes()
        if len(data) < 100:
            raise StateError(
                "Snapshot akun sebelum instalasi kosong — instalasi "
                "dihentikan sebelum ada yang diubah.")
        tmp = path + ".tmp-panel"
        try:
            with open(tmp, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)
        except OSError as e:
            raise StateError(
                "Snapshot akun sebelum instalasi gagal ditulis "
                "(%s) — instalasi dihentikan sebelum ada yang "
                "diubah." % e)
        _prune_snapshot("roodyzain-backup-sebelum-install-", aktif=path)
        self.log("Snapshot %d akun sebelum instalasi: %s"
                 % (len(akun), path))
        return akun, limitip, kuota

    def _pulihkan_db_hilang(self, akun_lama, limitip_lama, kuota_lama):
        """Gabung balik baris DB/limitip/kuota yang hilang ditimpa
        setup bahan. Return daftar masalah (kosong = utuh)."""
        masalah = []
        sekarang = {(a["proto"], a["user"]) for a in STATE.accounts()}
        for a in akun_lama:
            if (a["proto"], a["user"]) in sekarang:
                continue
            try:
                STATE._db_add(a["proto"], a["user"], a["exp"], a["id"])
                self.log("Akun %s/%s dipulihkan ke DB (hilang "
                         "ditimpa setup)." % (a["proto"], a["user"]))
            except Exception as e:
                masalah.append("pulihkan DB %s/%s: %s"
                               % (a["proto"], a["user"], e))
        ada_limit = set()
        for ln in STATE._read("limitip.db").splitlines():
            parts = ln.split()
            if len(parts) == 2:
                ada_limit.add(parts[0])
        for user, batas in limitip_lama.items():
            if user not in ada_limit:
                try:
                    STATE.limit_ip_set(user, batas)
                except Exception as e:
                    masalah.append("pulihkan limitip %s: %s" % (user, e))
        kuota_sekarang = STATE.quota_list()
        for user, gb in kuota_lama.items():
            if user not in kuota_sekarang:
                try:
                    STATE.quota_set(user, gb)
                except Exception as e:
                    masalah.append("pulihkan kuota %s: %s" % (user, e))
        return masalah

    def _routing(self, keep_bootstrap=False):
        """Jalankan apply-panel-routing; return (ok, perlu_restart).
        Routing tidak pernah merestart panel sendiri dari sini
        (--no-restart): restart dijadwalkan Installer paling akhir."""
        routing = os.path.join(BASE_DIR, "apply-panel-routing.py")
        if not os.path.isfile(routing):
            self.log("Routing panel gagal: apply-panel-routing.py "
                     "tidak ditemukan.")
            return False, False
        args = ["python3", routing,
                "--keep-bootstrap" if keep_bootstrap else "--no-restart"]
        env = _env_tanpa_secret()
        # Override tes healthz/skip tidak boleh ikut ke routing
        # produksi: healthz palsu yang menjawab ok membuat
        # bootstrap ditutup padahal panel/domain tidak jalan.
        for kunci in ("RZ_PANEL_HEALTHZ_URL",
                      "RZ_PANEL_HTTPS_HEALTHZ_URL",
                      "RZ_PANEL_SKIP_HTTPS_CHECK"):
            env.pop(kunci, None)
        if not keep_bootstrap:
            # Instalasi bahan: cek HTTPS domain WAJIB (file domain/
            # curl hilang = gagal, bukan dilewati diam-diam lalu
            # bootstrap ditutup padahal https 404).
            env["RZ_PANEL_REQUIRE_HTTPS_CHECK"] = "1"
        try:
            r = run_pg(args, timeout=300, env=env)
            self.log((r.stdout + r.stderr).strip() or "routing selesai")
            return r.returncode == 0, \
                "Bind panel dikembalikan" in (r.stdout + r.stderr)
        except Exception as e:
            self.log("Routing panel gagal: %s" % e)
            return False, False

    def _run_inner(self, domain, install_password):
        if not valid_domain(domain):
            raise StateError("Format domain tidak valid "
                             "(IP literal tidak boleh).")
        # Form instalasi cukup domain utama: nameserver DNSTT
        # diturunkan/dijaga custom lama di sini, ganti nameserver
        # sesudah instalasi lewat Edit Nameserver.
        try:
            _sd_lama = STATE.slowdns_info()
            dnstt_lama = (_sd_lama.get("dnstt_domain_actual")
                          or STATE._read("dnstt-domain"))
            alias_lama = (_sd_lama.get(
                "dnstt_alias_domain_actual")
                or STATE._read("dnstt-alias-domain"))
        except Exception:
            dnstt_lama = STATE._read("dnstt-domain")
            alias_lama = STATE._read("dnstt-alias-domain")
        domain_dnstt = domain_dnstt_instalasi(
            domain, STATE._read("domain"), dnstt_lama)
        domain_dnstt_alias = domain_dnstt_alias_instalasi(
            domain, STATE._read("domain"), alias_lama,
            domain_dnstt)
        if not valid_domain(domain_dnstt) or \
                not valid_domain(domain_dnstt_alias):
            raise StateError("Format domain DNSTT tidak valid "
                             "(IP literal tidak boleh).")
        bentrok = {domain, "slow." + domain, "surya." + domain,
                   "x1ft-" + domain, "ns1ft-" + domain,
                   "ns-max." + domain}
        if domain_dnstt in bentrok or \
                domain_dnstt_alias in bentrok or \
                domain_dnstt == domain_dnstt_alias:
            raise StateError(
                "Domain DNSTT/alias tidak boleh sama dengan "
                "domain utama atau nameserver lain "
                "(slow./surya./x1ft-/ns1ft-%s) — delegasi NS "
                "akan bentrok." % domain)
        self.log("Domain utama : %s" % domain)
        self.log("Domain DNSTT : %s (record NS harus menunjuk ke VPS ini)"
                 % domain_dnstt)
        self.log("Domain alias DNSTT : %s (record NS harus "
                 "menunjuk ke VPS ini)" % domain_dnstt_alias)
        if DRY_RUN:
            self.log("[DRY-RUN] Unduh repo roodyzain-vpn — dilewati.")
            self.log("[DRY-RUN] Verifikasi password instalasi — dilewati.")
            self.log("[DRY-RUN] bash setup.sh --background-run "
                     "RZ_MODE_PANEL=1 RZ_PANEL_ROUTING_AKHIR=panel "
                     "RZ_INSTALL_BADVPN=1 RZ_DOMAIN=%s "
                     "RZ_DOMAIN_DNSTT=%s RZ_DOMAIN_DNSTT_ALIAS=%s"
                     % (domain, domain_dnstt, domain_dnstt_alias))
            self.log("[DRY-RUN] Pasang routing HAProxy /panel/ — dilewati.")
            self._penutup("✅ INSTALASI SELESAI (dry-run)")
            return "sukses", False
        if os.geteuid() != 0:
            raise StateError("Panel harus jalan sebagai root untuk install.")
        # OS/arsitektur dicek sebelum unduh belasan menit: panel
        # bisa saja terpasang di OS lain lewat jalur manual, bahan
        # hanya mendukung Ubuntu 20.04/22.04 + Debian 12 x86_64.
        try:
            teks_os = open(os.environ.get(
                "RZ_PANEL_OS_RELEASE", "/etc/os-release"),
                encoding="utf-8", errors="replace").read()
        except OSError:
            teks_os = ""
        if not _os_didukung(teks_os):
            raise StateError(
                "OS VPS ini tidak didukung bahan ROODYZAIN (hanya "
                "Ubuntu 20.04/22.04 atau Debian 12). Belum ada "
                "yang diubah.")
        import platform as _platform
        if _platform.machine() not in ("x86_64", "amd64"):
            raise StateError(
                "Arsitektur %s tidak didukung bahan ROODYZAIN "
                "(butuh x86_64). Belum ada yang diubah."
                % _platform.machine())
        if bahan_masih_berjalan():
            raise StateError(
                "Installer bahan dari proses sebelumnya masih "
                "berjalan (flock terkunci) — tunggu selesai, jangan "
                "Start Installation dobel.")
        if install_panel_masih_berjalan():
            raise StateError(
                "install-panel.sh sedang berjalan di terminal — "
                "Start Installation ditolak sampai selesai.")
        # Port panel yang bentrok port bahan (80/443/53/UDPGW/dll)
        # membuat setup gagal/nyangkut di tengah: tolak di awal.
        try:
            port_panel = int(os.environ.get("RZ_PANEL_PORT", "3000"))
        except ValueError:
            port_panel = 3000
        if port_bahan_bentrok(port_panel):
            raise StateError(
                "Port panel %d bentrok dengan port bahan "
                "ROODYZAIN. Ubah RZ_PANEL_PORT di panel.env ke "
                "port bebas (mis. 3000), restart panel, lalu "
                "ulangi. Belum ada yang diubah." % port_panel)
        catatan_ns = cek_siap_install(
            domain, self.log, domain_dnstt=domain_dnstt,
            domain_dnstt_alias=domain_dnstt_alias)
        # Folder kerja unik per instalasi (bukan path tetap di /tmp
        # yang bisa ditanami symlink/file basi user SSH lain),
        # dibersihkan _run sesudah selesai/gagal.
        work = tempfile.mkdtemp(prefix="roodyzain-panel-install-")
        self._work = work
        url = ("https://github.com/roodyzain7/roodyzain-vpn/archive/"
               "refs/heads/main.tar.gz")
        self.log("Mengunduh bahan ROODYZAIN dari GitHub...")
        ekstrak = _unduh_dan_ekstrak(url, work, self.log, nama="bahan")
        repo = None
        for akar, dirs, files in os.walk(ekstrak):
            if "setup.sh" in files:
                repo = akar
                break
        if not repo:
            raise StateError("setup.sh tidak ditemukan di repo bahan.")
        setup = os.path.join(repo, "setup.sh")
        masalah = preflight_bahan(repo)
        if masalah:
            for m in masalah:
                self.log("[PREFLIGHT] %s" % m)
            raise StateError(
                "Preflight bahan gagal (%d masalah, lihat log) — "
                "setup tidak dijalankan, belum ada yang diubah."
                % len(masalah))
        self.log("Preflight bahan lolos (semua tag+marker inbound, "
                 "penanda routing/SlowDNS/UDPGW/env bahan dikenal).")
        m = re.search(r'RZ_INSTALL_PASS_HASH="([0-9a-f]{64})"',
                      open(setup, encoding="utf-8",
                           errors="replace").read())
        if not m:
            raise StateError("Hash password instalasi tidak ditemukan.")
        got = hashlib.sha256(install_password.encode()).hexdigest()
        if not hmac.compare_digest(got, m.group(1)):
            raise StateError("Password instalasi salah.")
        self.log("Password instalasi benar.")
        akun_lama, limitip_lama, kuota_lama = self._snapshot_akun()
        if bahan_masih_berjalan() or \
                install_panel_masih_berjalan():
            # Installer lain (panel/terminal/install-panel) mulai
            # selama unduh/preflight: jangan sentuh marker/routing,
            # tunggu yang itu selesai. Cek terakhir tepat sebelum
            # setup anak jalan; lock bahan terminal tidak dipegang
            # panel (setup anak mengambilnya sendiri).
            raise StateError(
                "Installer bahan lain mulai berjalan selama "
                "unduhan (flock terkunci) — instalasi ini "
                "dibatalkan sebelum mengubah apa pun.")
        self.log("Menjalankan installer bahan "
                 "(HAProxy/Nginx/Xray/SlowDNS/UDPGW)...")
        # Cek lock terakhir tepat sebelum setup anak jalan
        # (perkecil TOCTOU lock terminal; flock setup sendiri
        # tetap otoritas akhir, rc 99 di bawah).
        if bahan_masih_berjalan() or \
                install_panel_masih_berjalan():
            raise StateError(
                "Installer bahan lain mulai berjalan — instalasi "
                "ini dibatalkan sebelum mengubah apa pun.")
        # Mulai titik ini bahan benar-benar diubah: marker lama
        # tidak berlaku lagi sampai instalasi ini selesai.
        # Snapshot marker lama: flock konflik (rc 99) memulihkannya,
        # pekerjaan installer lain tidak ditimpa marker kita.
        try:
            marker_lama = open(_marker_path(), "rb").read()
        except OSError:
            marker_lama = None
        tulis_marker_bahan("berjalan", domain)
        self._marker_disentuh = True
        # Kontrak mode panel ke setup bahan: RZ_MODE_PANEL=1 +
        # RZ_PANEL_ROUTING_AKHIR=panel = setup dilarang memanggil
        # apply-panel-routing.py default / merestart panel di
        # tengah; routing+watchdog hanya panel sesudah setup
        # selesai, DB dipulihkan, sinkron, cek NS, marker final.
        env = _env_tanpa_secret({
            "RZ_MODE_PANEL": "1",
            "RZ_PANEL_ROUTING_AKHIR": "panel",
            "RZ_INSTALL_BADVPN": "1", "RZ_DOMAIN": domain,
            "RZ_DOMAIN_DNSTT": domain_dnstt,
            "RZ_DOMAIN_DNSTT_ALIAS": domain_dnstt_alias,
            "RZ_REPO_DIR": repo,
            "HOME": "/root", "USER": "root", "LOGNAME": "root",
            "TERM": "dumb", "NO_COLOR": "1",
            "DEBIAN_FRONTEND": "noninteractive"})
        # Override panel/tes (RZ_PANEL_*, RZ_INSTALL_* lain) tidak
        # ikut ke setup bahan: nilai basi di panel.env tidak boleh
        # mengubah perilaku installer bahan diam-diam.
        for kunci in list(env):
            if kunci == "RZ_PANEL_ROUTING_AKHIR":
                continue  # kontrak routing akhir, wajib sampai setup
            if kunci.startswith("RZ_PANEL_") or (
                    kunci.startswith("RZ_INSTALL_")
                    and kunci != "RZ_INSTALL_BADVPN"):
                del env[kunci]
        # Setup anak di scope systemd terpisah (bukan cgroup
        # panel): restart panel di tengah tidak membunuh setup.
        args_setup, scope_setup, terpisah = bungkus_cgroup_terpisah(
            ["flock", "-n", "-o", "-E", "99", INSTALL_LOCK,
             "bash", setup, "--background-run"], "setup-bahan")
        if terpisah:
            self.log("Setup bahan jalan di scope terpisah %s "
                     "(selamat dari restart panel)." % scope_setup)
        else:
            self.log("[PERHATIAN] systemd-run tidak tersedia: "
                     "setup bahan masih di cgroup panel, restart "
                     "panel di tengah bisa membunuh setup.")
        proc = subprocess.Popen(
            args_setup,
            cwd=repo, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            start_new_session=True)
        baris_belum_setup = []
        deadline = time.time() + 3600
        import select as _select
        decoder = codecs.getincrementaldecoder("utf-8")("replace")
        sisa_teks = ""
        keluar_pada = None
        while True:
            # Cek exit tiap iterasi: cucu setup yang memegang
            # stdout (flock -o menutup fd lock di anak, tapi
            # pipe bisa dipegang cucu) tidak boleh menahan loop
            # sampai deadline 60 menit. Sesudah exit, drain
            # output maks 2 detik lalu break.
            if proc.poll() is not None:
                if keluar_pada is None:
                    keluar_pada = time.time()
                elif time.time() - keluar_pada > 2:
                    break
            sisa = deadline - time.time()
            if sisa <= 0:
                hentikan_scope(scope_setup)
                try:
                    os.killpg(proc.pid, signal.SIGTERM)
                except OSError:
                    pass
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except OSError:
                        pass
                    proc.wait()
                raise StateError(
                    "Installer bahan timeout 60 menit, process group "
                    "dimatikan.")
            rlist, _, _ = _select.select(
                [proc.stdout], [], [],
                min(sisa, 0.5 if keluar_pada is not None else 5))
            if rlist:
                chunk = os.read(proc.stdout.fileno(), 65536)
                if not chunk:
                    break
                sisa_teks += decoder.decode(chunk)
                if len(sisa_teks) > 262144 and "\n" not in sisa_teks:
                    # Output tanpa newline ber-MB: flush potongan,
                    # jangan ditampung semua di RAM.
                    self.log(sisa_teks[:65536])
                    sisa_teks = sisa_teks[65536:]
                while "\n" in sisa_teks:
                    ln, sisa_teks = sisa_teks.split("\n", 1)
                    if "BELUM LENGKAP" in ln or "BELUM AKTIF" in ln \
                            or ln.strip().startswith("✗"):
                        baris_belum_setup.append(ln)
                    self.log(ln.rstrip("\r"))
            elif keluar_pada is not None:
                break
        if sisa_teks.strip():
            if "BELUM LENGKAP" in sisa_teks or \
                    "BELUM AKTIF" in sisa_teks \
                    or sisa_teks.strip().startswith("✗"):
                baris_belum_setup.append(sisa_teks)
            self.log(sisa_teks.rstrip("\r"))
        try:
            rc = proc.wait(timeout=max(1, deadline - time.time()))
        except subprocess.TimeoutExpired:
            # stdout sudah EOF tapi prosesnya menggantung: dulu
            # proc.wait() tanpa timeout = instalasi nyangkut
            # selamanya, lock pemeliharaan tidak pernah lepas.
            hentikan_scope(scope_setup)
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except OSError:
                pass
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    pass
                proc.wait()
            raise StateError(
                "Installer bahan timeout 60 menit, process group "
                "dimatikan.")
        if rc == 99:
            # flock konflik: installer bahan lain yang pegang lock.
            # Jangan routing/marker gagal menimpa pekerjaan dia:
            # pulihkan marker lama persis.
            self._marker_disentuh = False
            try:
                if marker_lama is None:
                    os.remove(_marker_path())
                else:
                    tmp_marker = "%s.tmp-%d-%s" % (
                        _marker_path(), os.getpid(),
                        secrets.token_hex(4))
                    with open(tmp_marker, "wb") as fh:
                        fh.write(marker_lama)
                        fh.flush()
                        os.fsync(fh.fileno())
                    os.replace(tmp_marker, _marker_path())
                    _reset_cache_bahan_live()
            except OSError:
                pass
            raise StateError(
                "Installer bahan lain sedang berjalan (flock "
                "terkunci) — tunggu selesai, jangan dobel.")
        if rc != 0:
            # Gagal: bootstrap TIDAK ditutup, UDPGW/menu/sinkron
            # dilewati. Routing keep-bootstrap tetap dicoba supaya
            # log bisa dibuka lewat https (config haproxy/nginx
            # mungkin sudah tertimpa bahan), tanpa menutup bind
            # dan tanpa restart panel.
            self.log("Installer bahan gagal (rc=%d): UDPGW dan "
                     "hapus menu dilewati, tapi DB akun yang "
                     "hilang ditimpa setup tetap dipulihkan + "
                     "disinkron sebelum routing." % rc)
            for m in self._pulihkan_db_hilang(
                    akun_lama, limitip_lama, kuota_lama):
                self.log("[BELUM LENGKAP] Pulihkan DB sesudah "
                         "setup gagal: %s" % m)
            try:
                laporan_gagal = STATE.sync_accounts_to_config()
                for baris in _baris_laporan_sinkron(laporan_gagal):
                    self.log(baris)
                if not laporan_gagal.get("complete"):
                    self.log("[BELUM LENGKAP] Sinkron akun sesudah "
                             "setup gagal belum lengkap.")
            except Exception as e:
                self.log("[BELUM LENGKAP] Sinkron akun sesudah "
                         "setup gagal error: %s" % e)
            self.log("Memasang routing panel /panel/ "
                     "(bootstrap tetap terbuka)...")
            self._routing(keep_bootstrap=True)
            raise StateError("Installer bahan berhenti dengan error — "
                             "lihat log di atas.")
        catatan_belum = []
        # Daftar BELUM AKTIF setup TIDAK langsung jadi banner:
        # direvalidasi terhadap keadaan akhir di bawah (routing/
        # NS/ready sesudah sinkron) — catatan basi setup tidak
        # boleh membuat banner BELUM LENGKAP permanen.
        nama_belum_setup = _nama_belum_setup(baris_belum_setup)
        if baris_belum_setup and not nama_belum_setup:
            nama_belum_setup = ["ada bagian bahan BELUM AKTIF"]
        ok_udpgw, pesan_udpgw = pastikan_udpgw()
        self.log(pesan_udpgw)
        if not ok_udpgw:
            catatan_belum.append(pesan_udpgw)
        terhapus = hapus_menu_terminal()
        self.log("Menu terminal dihapus (fokus panel): %d item."
                 % len(terhapus))
        masih_menu = menu_terminal_masih_ada()
        if masih_menu:
            catatan_belum.append(
                "menu terminal masih ada: %s"
                % ", ".join(masih_menu))
            self.log("[BELUM LENGKAP] Menu terminal masih ada: %s"
                     % ", ".join(masih_menu))
        for m in self._pulihkan_db_hilang(akun_lama, limitip_lama,
                                          kuota_lama):
            self.log("[PULIHKAN DB BELUM LENGKAP] %s" % m)
            catatan_belum.append(m)
        # SlowDNS inti bahan: rc setup 0 tapi service mati =
        # belum lengkap, bukan sukses (SlowDNS tidak connect).
        st_slow = service_status("slowdns-1ftunnel")
        if st_slow not in ("active", "mock"):
            catatan_belum.append(
                "SlowDNS (slowdns-1ftunnel) tidak active: %s" % st_slow)
            self.log("[BELUM LENGKAP] slowdns-1ftunnel: %s" % st_slow)
        # Service berunit terpasang (Dropbear SSH, Hysteria2) mati
        # = protokolnya tidak connect walau setup rc 0.
        for masalah_svc in cek_service_unit_ada():
            catatan_belum.append(masalah_svc)
            self.log("[BELUM LENGKAP] %s" % masalah_svc)
        # Core terpasang wajib core sendiri 26.12.22 persis SHA pin:
        # preflight bundel tidak membuktikan setup memasangnya.
        if not DRY_RUN and not STATE.mock:
            masalah_core = _masalah_core_terpasang()
            if masalah_core:
                catatan_belum.append(masalah_core)
                self.log("[BELUM LENGKAP] %s" % masalah_core)
            else:
                self.log("Core Xray terpasang terverifikasi "
                         "core sendiri 26.12.22 (SHA %s...)."
                         % SHA_CORE_XRAY[:8])
        # Domain state sesudah setup harus domain yang diminta:
        # reinstall ganti domain yang diam-diam mempertahankan
        # domain lama membuat banner/routing menunjuk domain lain.
        domain_aktual = STATE._read("domain").strip().lower()
        if domain_aktual != domain:
            catatan_belum.append(
                "domain terpasang %s, bukan %s yang diminta"
                % (domain_aktual or "(kosong)", domain))
            self.log("[BELUM LENGKAP] Domain state %s != domain "
                     "diminta %s." % (domain_aktual or "(kosong)",
                                      domain))
        sd_state = STATE.slowdns_info()
        dnstt_aktual = (sd_state.get("dnstt_domain_actual")
                        or sd_state.get("dnstt_domain", ""))
        if not dnstt_aktual:
            catatan_belum.append(
                "domain DNSTT %s tidak terpasang di state bahan"
                % domain_dnstt)
            self.log("[BELUM LENGKAP] Domain DNSTT state kosong, "
                     "diminta %s." % domain_dnstt)
        elif dnstt_aktual.lower() != domain_dnstt:
            catatan_belum.append(
                "domain DNSTT terpasang %s, bukan %s yang diminta"
                % (dnstt_aktual, domain_dnstt))
            self.log("[BELUM LENGKAP] Domain DNSTT state %s != "
                     "diminta %s." % (dnstt_aktual, domain_dnstt))
        alias_aktual = (sd_state.get("dnstt_alias_domain_actual")
                        or sd_state.get("dnstt_alias_domain", ""))
        if not alias_aktual:
            catatan_belum.append(
                "domain alias DNSTT %s tidak terpasang di state "
                "bahan" % domain_dnstt_alias)
            self.log("[BELUM LENGKAP] Domain alias DNSTT state "
                     "kosong, diminta %s." % domain_dnstt_alias)
        elif alias_aktual.lower() != domain_dnstt_alias:
            catatan_belum.append(
                "domain alias DNSTT terpasang %s, bukan %s yang "
                "diminta" % (alias_aktual, domain_dnstt_alias))
            self.log("[BELUM LENGKAP] Domain alias DNSTT state "
                     "%s != diminta %s."
                     % (alias_aktual, domain_dnstt_alias))
        # State SlowDNS inti kosong = output 1FTunnel/HC hilang
        # walau service active, jangan dinyatakan sukses penuh.
        if not sd_state.get("x1ft_ready"):
            catatan_belum.append(
                "SlowDNS 1FTunnel belum ready (nameserver/"
                "public key/unit front/port 53)")
            self.log("[BELUM LENGKAP] 1FTunnel belum ready "
                     "(x1ft_ready=False).")
        if not sd_state.get("ns1ft_ready"):
            catatan_belum.append(
                "SlowDNS 1FTunnel SSH (ns1ft) belum ready "
                "(positional ns1ft/public key/unit front/port 53)")
            self.log("[BELUM LENGKAP] ns1ft belum ready "
                     "(ns1ft_ready=False).")
        if not sd_state.get("hc_ready"):
            catatan_belum.append(
                "SlowDNS HC belum ready (loopback 5301/binary/"
                "pubkey/port belum lengkap), output HC tidak "
                "ditampilkan")
            self.log("[BELUM LENGKAP] HC belum ready "
                     "(hc_ready=False).")
        if not sd_state.get("surya_ready"):
            catatan_belum.append(
                "SlowDNS Surya belum ready (loopback 5302/"
                "binary/pubkey/port belum lengkap), output "
                "Surya tidak ditampilkan")
            self.log("[BELUM LENGKAP] Surya belum ready "
                     "(surya_ready=False).")
        if not sd_state.get("dnstt_ready"):
            catatan_belum.append(
                "DNSTT DeemXray belum ready (forward :5353/"
                "inbound vless-dnstt/port belum lengkap), "
                "output DNSTT tidak ditampilkan")
            self.log("[BELUM LENGKAP] DNSTT belum ready "
                     "(dnstt_ready=False).")
        if not sd_state.get("dnstt_alias_ready"):
            catatan_belum.append(
                "Alias DNSTT belum ready (forward :5354/"
                "inbound vless-dnstt-alias/port belum lengkap), "
                "output alias tidak ditampilkan")
            self.log("[BELUM LENGKAP] Alias DNSTT belum ready "
                     "(dnstt_alias_ready=False).")
        # MaxDNS wajib di instalasi yang BARU jalan ini (bahan
        # lolos preflight penanda -max-*): flag/max.pub/upstream
        # absen sesudah setup = belum lengkap, bukan sukses
        # diam-diam tanpa MaxDNS. Instalasi lama yang tidak
        # install ulang tidak dinilai di sini.
        if not sd_state.get("max_ready"):
            catatan_belum.append(
                "MaxDNS Shadowsocks belum ready (flag "
                "-max-domain/max.pub/-max-upstream "
                "127.0.0.1:443/front belum lengkap), output "
                "MaxDNS tidak ditampilkan")
            self.log("[BELUM LENGKAP] MaxDNS belum ready "
                     "(max_ready=False).")
        # Sinkron akun SEBELUM routing/restart: restart panel tidak
        # boleh memotong sinkron.
        laporan = STATE.sync_accounts_to_config()
        for baris in _baris_laporan_sinkron(laporan):
            self.log(baris)
        if not laporan["complete"]:
            catatan_belum.append(
                "sinkron akun belum lengkap (%d gagal)"
                % len(laporan.get("failed") or
                      laporan.get("incomplete") or []))
        else:
            self.log("Sinkron akun lengkap, xray active.")
        # NS nameserver aktual + loopback HC/Surya: sukses penuh
        # hanya bila delegasi NS terbaca dan rantai loopback ada.
        catatan_aktual, belum_aktual = cek_ns_aktual(domain, self.log)
        # Catatan NS cek-awal untuk nameserver yang baru dicek
        # ulang dibuang: record yang dipasang selama instalasi
        # tidak boleh tetap dilaporkan belum ada.
        sd_aktual = STATE.slowdns_info()
        nama_aktual = [sd_aktual.get(k) for k in
                       ("hc_domain_actual", "x1ft_domain_actual",
                        "ns1ft_domain_actual",
                        "dnstt_domain_actual",
                        "dnstt_alias_domain_actual",
                        "surya_domain_actual",
                        "max_domain_actual")]
        catatan_ns = saring_catatan_ns_awal(catatan_ns, nama_aktual)
        for c in catatan_aktual:
            if c not in catatan_ns:
                catatan_ns.append(c)
        catatan_belum.extend(belum_aktual)
        # Revalidasi daftar setup terhadap keadaan akhir
        # (sd_aktual sesudah sinkron + cek NS panel). Entri
        # routing disaring ulang sesudah routing panel di bawah.
        sisa_setup = _revalidasi_belum_setup(
            nama_belum_setup, sd_aktual, ok_udpgw=ok_udpgw,
            routing_ok=False,
            sinkron_ok=bool(laporan.get("complete")))
        for nama in nama_belum_setup:
            if nama not in sisa_setup:
                self.log("Catatan setup '%s' terbukti basi "
                         "(keadaan akhir lengkap), tidak masuk "
                         "banner." % nama)
        for nama in sisa_setup:
            if "routing panel" in nama.lower() or \
                    "apply-panel-routing" in nama.lower():
                continue
            catatan_belum.append(
                "bagian bahan belum aktif: %s" % nama)
        panel_domain = domain_aktual or domain
        if catatan_belum:
            result = "selesai dengan catatan (belum lengkap)"
        elif catatan_ns:
            result = "selesai dengan catatan"
        else:
            result = "sukses"
        # Result persisten sebelum routing/restart.
        self.result = result
        if not self._persist(result, True):
            catatan_belum.append(
                "result instalasi gagal ditulis persisten")
            self.log("[BELUM LENGKAP] Result instalasi gagal "
                     "ditulis persisten.")
            result = "selesai dengan catatan (belum lengkap)"
            self.result = result
        # Routing + restart panel PALING AKHIR.
        self.log("Memasang routing panel /panel/...")
        routing_ok, perlu_restart = self._routing()
        if not routing_ok:
            marker_ok = tulis_marker_bahan("belum_lengkap", domain)
            self._penutup(
                "⚠️ BAHAN TERPASANG, ROUTING PANEL GAGAL",
                "Panel bisa 404 lewat domain; bootstrap tidak "
                "ditutup, buka panel lewat IP:port dan perbaiki "
                "routing. Lihat log di atas.%s"
                % ("" if marker_ok else
                   " Marker belum_lengkap juga gagal ditulis."))
            return "gagal (routing panel)", False
        # Marker selesai hanya sesudah sukses penuh routing+healthz;
        # belum lengkap dicatat apa adanya, bukan sukses. Marker
        # gagal ditulis = belum lengkap, banner tidak boleh hijau.
        status_marker = ("belum_lengkap" if catatan_belum else
                         "catatan" if catatan_ns else "sukses")
        if not tulis_marker_bahan(status_marker, domain):
            catatan_belum.append("marker bahan gagal ditulis")
            result = "selesai dengan catatan (belum lengkap)"
            self.result = result
            self._persist(result, True)
        if catatan_belum:
            self._penutup(
                "⚠️ INSTALASI SELESAI DENGAN CATATAN (BELUM LENGKAP)",
                "Belum lengkap: %s.%s Panel: https://%s/panel/"
                % ("; ".join(catatan_belum),
                   (" Catatan: %s." % "; ".join(catatan_ns))
                   if catatan_ns else "", panel_domain))
        elif catatan_ns:
            self._penutup(
                "⚠️ INSTALASI SELESAI DENGAN CATATAN",
                "Catatan: %s. Panel: https://%s/panel/"
                % ("; ".join(catatan_ns), panel_domain))
        else:
            self._penutup("✅ INSTALASI SELESAI",
                          "Panel: https://%s/panel/" % panel_domain)
        # Restart panel selalu sesudah routing sukses: bind env
        # yang baru ditutup harus benar-benar efektif di proses
        # yang jalan (env bisa sudah 127.0.0.1 tapi proses lama
        # masih bind 0.0.0.0 — bootstrap terbuka diam-diam).
        return result, True


def reconcile_marker_berjalan(tunggu_detik=1800):
    """Panel restart di tengah Start Installation (marker
    berjalan, thread Installer mati): tunggu bahan/install-
    panel/watchdog bebas, ambil maint, hapus menu terminal,
    pasang routing --no-restart, lalu marker jujur dari cek
    live (catatan bila lengkap, belum_lengkap bila tidak).
    Routing sukses + bahan lengkap = restart panel watchdog
    supaya bind bootstrap benar-benar tertutup di proses baru.
    Return True bila reconcile jalan."""
    if DRY_RUN or STATE.mock:
        return False
    if _marker_bahan().get("status") != "berjalan":
        return False
    batas = time.time() + tunggu_detik
    while time.time() < batas:
        if not (bahan_masih_berjalan()
                or install_panel_masih_berjalan()
                or watchdog_masih_pending()
                or INSTALLER.running or JOB.running):
            break
        time.sleep(10)
    else:
        _tulis_watchdog_log(
            "reconcile marker berjalan: bahan/watchdog tidak "
            "bebas, dilewati")
        return False
    try:
        maint_acquire("reconcile marker berjalan")
    except StateError:
        return False
    restart = False
    try:
        if _marker_bahan().get("status") != "berjalan":
            return False
        if bahan_masih_berjalan() or \
                install_panel_masih_berjalan():
            return False
        hapus_menu_terminal()
        routing = os.path.join(BASE_DIR, "apply-panel-routing.py")
        routing_ok = False
        if os.path.isfile(routing):
            env = _env_tanpa_secret()
            for kunci in ("RZ_PANEL_HEALTHZ_URL",
                          "RZ_PANEL_HTTPS_HEALTHZ_URL",
                          "RZ_PANEL_SKIP_HTTPS_CHECK"):
                env.pop(kunci, None)
            env["RZ_PANEL_REQUIRE_HTTPS_CHECK"] = "1"
            try:
                r = run_pg(["python3", routing, "--no-restart"],
                           timeout=300, env=env)
                routing_ok = r.returncode == 0
            except Exception as e:
                _tulis_watchdog_log(
                    "reconcile routing gagal: %s" % e)
        _reset_cache_bahan_live()
        lengkap = routing_ok and _bahan_lengkap_live()
        tulis_marker_bahan(
            "catatan" if lengkap else "belum_lengkap",
            STATE._read("domain").strip().lower())
        restart = lengkap
        return True
    finally:
        try:
            if restart and not jadwal_restart_panel():
                tulis_marker_bahan(
                    "belum_lengkap",
                    STATE._read("domain").strip().lower())
                _tulis_watchdog_log(
                    "reconcile: spawn watchdog restart gagal, "
                    "marker diturunkan belum_lengkap")
        finally:
            maint_release()


def _baris_laporan_sinkron(laporan):
    """Baris log laporan sync_accounts_to_config lengkap:
    synced/skipped_expired/skipped_locked/removed_expired/
    removed_locked/incomplete/failed — akun expired/terkunci
    yang dibuang dari config tidak boleh hilang diam-diam dari
    log installer/restore."""
    baris = []
    if laporan.get("removed_orphan"):
        baris.append("Client yatim (tidak ada di DB akun) "
                     "dihapus dari config: %d client."
                     % laporan["removed_orphan"])
    if laporan.get("synced"):
        baris.append("Akun disinkron ke config: %d."
                     % laporan["synced"])
    if laporan.get("skipped_expired"):
        baris.append("Akun expired tidak dihidupkan lagi: %d akun."
                     % laporan["skipped_expired"])
    if laporan.get("skipped_locked"):
        baris.append("Akun terkunci limit IP tidak dihidupkan "
                     "lagi: %d akun." % laporan["skipped_locked"])
    if laporan.get("removed_expired"):
        baris.append("Akun expired dibuang dari config: %d akun."
                     % laporan["removed_expired"])
    if laporan.get("removed_locked"):
        baris.append("Akun terkunci limit IP dibuang dari "
                     "config: %d akun."
                     % laporan["removed_locked"])
    for f in laporan.get("incomplete") or []:
        baris.append("[SINKRON BELUM LENGKAP] %s" % f)
    for f in laporan.get("failed") or []:
        if f not in (laporan.get("incomplete") or []):
            baris.append("[SINKRON BELUM LENGKAP] %s" % f)
    return baris


def _env_tanpa_secret(extra=None):
    """Env subprocess tanpa secret/hash password panel: setup bahan
    dan perintah terminal tidak perlu tahu kredensial panel."""
    env = {k: v for k, v in os.environ.items()
           if k not in ("RZ_PANEL_SECRET", "RZ_PANEL_PASSWORD_HASH",
                        "RZ_PANEL_PASSWORD",
                        # Override path lock panel tidak ikut ke
                        # perintah bahan: lock beda path membuat
                        # panel vs terminal tidak saling menolak.
                        "RZ_PANEL_MAINT_LOCK", "RZ_PANEL_INSTALL_LOCK",
                        "RZ_INSTALL_LOCK", "RZ_BAHAN_LOCK")}
    if extra:
        env.update(extra)
    return env


def jadwal_restart_panel(jalankan=True):
    """Restart panel terjadwal + watchdog anti terkunci di luar:
    sesudah restart healthz 127.0.0.1:<port> harus menjawab DAN
    MainPID harus berubah (healthz proses lama yang gagal
    direstart tidak membuktikan bind bootstrap sudah tertutup);
    gagal = bind env dikembalikan 0.0.0.0 + restart lagi supaya
    panel tetap bisa dibuka lewat IP:port untuk memperbaiki.
    Pending per jenis+token ditandai dan watchdog di-spawn
    (dicek poll, fallback tanpa scope) oleh pemanggil SEBELUM
    maint dilepas. Script unik per spawn, systemctl timeout
    120, flock maint gagal = log watchdog.log + pending
    diperpanjang + retry, bukan hapus pending diam-diam.
    Return path script, atau False bila spawn gagal total."""
    try:
        port = int(os.environ.get("RZ_PANEL_PORT", "3000"))
        if not 1 <= port <= 65535:
            port = 3000
    except ValueError:
        port = 3000
    env_file = os.environ.get("RZ_PANEL_ENV",
                              "/etc/roodyzain-panel/panel.env")
    token = tandai_watchdog_pending("restart-panel") \
        if jalankan else secrets.token_hex(8)
    watchdog = os.path.join(
        DATA_DIR, "restart-watchdog-%s.sh" % (token or "tanpa-token"))
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        with open(watchdog, "w") as f:
            f.write(
                "#!/bin/bash\n"
                + _watchdog_bash_helpers("restart-panel", token)
                + "if ! ambil_maint; then exit 1; fi\n"
                "pid_lama=$(timeout 120 systemctl show -p MainPID "
                "--value roodyzain-panel 2>/dev/null || echo 0)\n"
                "sleep 3\n"
                "timeout 120 systemctl restart roodyzain-panel\n"
                "for i in $(seq 1 15); do\n"
                "  body=$(curl -fsS --max-time 3 "
                "\"http://127.0.0.1:%d/panel/healthz\" "
                "2>/dev/null || true)\n"
                "  pid_baru=$(timeout 120 systemctl show -p "
                "MainPID --value roodyzain-panel 2>/dev/null "
                "|| echo 0)\n"
                "  case \"$body\" in ok|\"ok \"*)\n"
                "    if [ -n \"$pid_baru\" ] && "
                "[ \"$pid_baru\" != \"0\" ] && "
                "[ \"$pid_baru\" != \"$pid_lama\" ]; "
                "then hapus_pending; exit 0; fi;;\n"
                "  esac\n"
                "  sleep 2\n"
                "done\n"
                "catat_wd \"panel tidak menjawab sesudah restart, "
                "bootstrap dibuka lagi\"\n"
                "# Panel tidak menjawab sesudah restart: buka lagi\n"
                "# bootstrap supaya admin tidak terkunci di luar.\n"
                "python3 - %s <<'PYEOF'\n"
                "import os, sys\n"
                "path = sys.argv[1]\n"
                "try:\n"
                "    lines = open(path).read().splitlines(True)\n"
                "except OSError:\n"
                "    lines = []\n"
                "out, seen = [], False\n"
                "for ln in lines:\n"
                "    if ln.strip().startswith('RZ_PANEL_BIND='):\n"
                "        if not seen:\n"
                "            out.append('RZ_PANEL_BIND=0.0.0.0\\n')\n"
                "            seen = True\n"
                "    else:\n"
                "        out.append(ln)\n"
                "if not seen:\n"
                "    out.append('RZ_PANEL_BIND=0.0.0.0\\n')\n"
                "tmp = path + '.tmp-watchdog'\n"
                "with open(tmp, 'w') as fh:\n"
                "    fh.write(''.join(out))\n"
                "os.chmod(tmp, 0o600)\n"
                "os.replace(tmp, path)\n"
                "PYEOF\n"
                "timeout 120 systemctl restart roodyzain-panel\n"
                "hapus_pending\n"
                % (port, shlex.quote(env_file)))
        if not jalankan:
            return watchdog
        if _spawn_watchdog(["bash", watchdog], "restart-watchdog"):
            return watchdog
        _tulis_watchdog_log(
            "watchdog restart-panel gagal spawn total, pending "
            "dihapus pemiliknya")
        hapus_watchdog_pending("restart-panel", token)
        return False
    except OSError as e:
        if not jalankan:
            raise
        _tulis_watchdog_log(
            "script watchdog restart gagal ditulis (%s), "
            "fallback restart langsung" % e)
        fallback = (
            _watchdog_bash_helpers("restart-panel", token)
            + "sleep 3; timeout 120 systemctl restart "
              "roodyzain-panel; hapus_pending")
        if _spawn_watchdog(["bash", "-c", fallback],
                           "restart-watchdog"):
            return watchdog
        hapus_watchdog_pending("restart-panel", token)
        return False


def isi_unit_panel(teks, app_dir, env_dir):
    """Unit template disesuaikan path app/env efektif.
    KillMode=process dipastikan ada: restart panel hanya
    membunuh proses utama, bukan setup bahan/watchdog rollback
    anak panel (yang juga sudah di scope systemd terpisah;
    ini lapis kedua bila systemd-run tidak tersedia)."""
    teks = teks.replace("/opt/roodyzain-panel", app_dir) \
        .replace("/etc/roodyzain-panel", env_dir)
    if re.search(r"(?m)^KillMode=", teks):
        teks = re.sub(r"(?m)^KillMode=.*$", "KillMode=process",
                      teks, count=1)
    elif "[Service]" in teks:
        teks = teks.replace("[Service]\n",
                            "[Service]\nKillMode=process\n", 1)
    return teks


INSTALLER = Installer()


class Job:
    """Pekerjaan latar Features (warp/guard/domain/update/restore):
    satu-satu lewat lock pemeliharaan yang sama dengan instalasi —
    selama instalasi berjalan JOB ditolak, dan sebaliknya."""
    def __init__(self):
        self.lock = threading.Lock()
        self.running = False
        self.title = ""
        self.log_path = os.path.join(DATA_DIR, "features.log")

    def start(self, title, fn):
        if watchdog_masih_pending():
            raise StateError(
                "Restart/rollback panel oleh watchdog masih "
                "pending — pekerjaan ditolak sampai panel "
                "selesai restart.")
        if bahan_masih_berjalan():
            raise StateError(
                "Instalasi bahan masih berjalan (proses sebelumnya) "
                "— pekerjaan ditolak sampai instalasi selesai.")
        if install_panel_masih_berjalan():
            raise StateError(
                "install-panel.sh sedang berjalan di terminal "
                "— pekerjaan ditolak sampai selesai.")
        with self.lock:
            if self.running:
                raise StateError("Pekerjaan lain sedang berjalan: %s"
                                 % self.title)
            maint_acquire(title)
            # Cek ulang lock bahan terminal + install-panel
            # sesudah lock panel dipegang (race dua arah): JOB
            # yang menjalankan perintah bahan tidak boleh mulai
            # di tengah instalasi terminal. Lock panel dipegang
            # sampai JOB selesai, termasuk routing restore.
            try:
                if bahan_masih_berjalan():
                    raise StateError(
                        "Instalasi bahan masih berjalan (proses "
                        "sebelumnya/terminal) — pekerjaan ditolak "
                        "sampai instalasi selesai.")
                if install_panel_masih_berjalan():
                    raise StateError(
                        "install-panel.sh sedang berjalan di "
                        "terminal — pekerjaan ditolak sampai selesai.")
            except BaseException:
                maint_release()
                raise
            self.running = True
            self.title = title
        try:
            os.makedirs(DATA_DIR, exist_ok=True)
            self.log_path = os.path.join(DATA_DIR, "features.log")
            with open(self.log_path, "w", encoding="utf-8") as f:
                f.write(title + "\n")
            threading.Thread(target=self._run, daemon=True,
                             args=(fn,)).start()
        except BaseException:
            self.running = False
            maint_release()
            raise

    def _run(self, fn):
        restart_panel = False
        try:
            # Cek terakhir tepat sebelum pekerjaan jalan: lock
            # bahan terminal bisa diambil instalasi manual di
            # antara Job.start dan thread ini jalan. Panel tidak
            # memegang lock bahan (perintah bahan anak mengambilnya
            # sendiri), jadi tidak ada deadlock.
            if bahan_masih_berjalan() or \
                    install_panel_masih_berjalan():
                raise StateError(
                    "Instalasi bahan/install-panel mulai berjalan "
                    "— pekerjaan dibatalkan sebelum mengubah "
                    "apa pun.")
            out = fn()
            if isinstance(out, tuple):
                out, restart_panel = out
            self.log(out or "Selesai.")
        except Exception as e:
            self.log("[GAGAL] %s" % e)
        finally:
            self.running = False
            try:
                # Pending + spawn watchdog SEBELUM maint dilepas
                # (race pekerjaan baru); restart paling akhir
                # sesudah log hasil tertulis.
                if restart_panel and not jadwal_restart_panel():
                    self.log("[GAGAL] Watchdog restart panel "
                             "gagal dijalankan — panel belum "
                             "restart. Restart manual: systemctl "
                             "restart roodyzain-panel")
            finally:
                maint_release()

    def log(self, text):
        text = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", str(text))
        if len(text) > 65536:
            text = text[:65536] + "…[dipotong]"
        try:
            if os.path.getsize(self.log_path) > 2 * 1024 * 1024:
                return
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(text if text.endswith("\n")
                        else text + "\n")
        except OSError:
            pass

    def read(self):
        try:
            return open(self.log_path, encoding="utf-8",
                        errors="replace").read()[-8000:]
        except OSError:
            return ""


JOB = Job()


def run_cmd(args, timeout=120, env_extra=None, stdin_text=None):
    """Jalankan perintah terminal ROODYZAIN non-interaktif, tangkap
    output. Timeout membunuh process group (run_pg)."""
    if DRY_RUN:
        return "[DRY-RUN] " + " ".join(args)
    env = _env_tanpa_secret(
        {"HOME": "/root", "TERM": "dumb", "NO_COLOR": "1"})
    if env_extra:
        env.update(env_extra)
    try:
        r = run_pg(args, timeout=timeout, env=env, input_text=stdin_text)
    except FileNotFoundError:
        raise StateError("Perintah '%s' belum terpasang di server ini."
                         % args[0])
    except subprocess.TimeoutExpired:
        raise StateError("Perintah '%s' timeout %d detik, process "
                         "group dimatikan." % (args[0], timeout))
    out = (r.stdout + r.stderr).strip()
    if r.returncode not in (0, 2):
        raise StateError(out or ("Perintah gagal (kode %d)." % r.returncode))
    return out or "Selesai."


UNIT_DIRS = ("/etc/systemd/system", "/lib/systemd/system",
             "/usr/lib/systemd/system")
# Restart semua: service inti + pelengkap yang unitnya ada saja
# (sslh, loopback HC/Surya, ws-stunnel, udp-custom, openvpn,
# fail2ban, cron, UDPGW badvpn-<port>). Unit tidak ada = bahan
# memang tidak memasangnya, bukan kegagalan restart. Binary
# loopback HC/Surya dibundel bahan: direstart bila unitnya
# terpasang di server ini.
SERVICE_SEMUA_INTI = ("xray", "haproxy", "nginx", "slowdns-1ftunnel",
                      "slowdns-hc-loopback", "slowdns-surya-loopback",
                      "hysteria2", "dropbear", "ssh", "sslh")
SERVICE_SEMUA_OPSIONAL = ("ws-stunnel", "udp-custom", "openvpn",
                          "fail2ban", "cron")


def service_unit_ada(svc, unit_dirs=UNIT_DIRS):
    return any(os.path.isfile(os.path.join(d, svc + ".service"))
               for d in unit_dirs)


def daftar_service_semua(unit_dirs=UNIT_DIRS, fallback_inti=True):
    """Daftar restart-semua: yang unitnya ada, urutan inti dulu
    lalu opsional + UDPGW. Tidak ada unit terdeteksi sama sekali
    (mis. folder unit tidak terbaca) = fallback daftar inti lama
    supaya restart tidak kosong diam-diam; restore memakai
    fallback_inti=False (tidak ada unit = tidak ada yang
    direstart, dicatat apa adanya)."""
    daftar = [svc for svc in SERVICE_SEMUA_INTI
              if service_unit_ada(svc, unit_dirs)]
    daftar += [svc for svc in SERVICE_SEMUA_OPSIONAL
               if service_unit_ada(svc, unit_dirs)]
    daftar += ["badvpn-%d" % port for port in UDPGW_PORTS
               if service_unit_ada("badvpn-%d" % port, unit_dirs)]
    if not daftar and fallback_inti:
        return list(SERVICE_SEMUA_INTI)
    return daftar


def restart_banyak(services):
    """Restart semua service satu-satu; satu gagal tidak
    menghentikan sisanya, ringkasan gagal di akhir."""
    baris, gagal = [], []
    for svc in services:
        try:
            baris.append("%s: %s" % (svc, run_cmd(
                ["systemctl", "restart", svc], timeout=60)))
        except Exception as e:
            gagal.append(svc)
            baris.append("%s: GAGAL %s" % (svc, e))
    if gagal:
        raise StateError("Restart gagal: %s\n%s"
                         % (", ".join(gagal), "\n".join(baris)))
    return "\n".join(baris)


def cmd_status(args):
    try:
        return run_cmd(args, timeout=30).splitlines()[-1][:120]
    except Exception as e:
        return str(e)[:120]


# ---------------------------------------------------------------- update otomatis
UPDATE_STATE_PATH = os.path.join(DATA_DIR, "update-check.json")

def _versi_tuple(v):
    """(major, minor, patch) bila format x.y.z valid, else None."""
    m = re.match(r"^(\d+)\.(\d+)\.(\d+)$", str(v or "").strip())
    return tuple(int(x) for x in m.groups()) if m else None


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
            latest = r.read().decode().strip()
            # Format rusak/downgrade dari jaringan tidak disimpan
            # sebagai "update tersedia".
            if _versi_tuple(latest):
                st["latest"] = latest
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

def _file_keypair_slowdns():
    """[(path_absolut, arcname)] keypair SlowDNS yang wajib ikut
    backup panel: 1FTunnel/DNSTT (server.key/.pub di
    slowdns-1ftunnel), HC (slowdns), Surya (slowdns-surya),
    MaxDNS (max.key/.pub) + privkey MaxDNS custom dari flag
    -max-privkey-file unit front (ExecStart saja). Tanpa ini
    restore ke fresh membuat keypair baru dan pubkey klien
    berubah diam-diam. Isi kunci tidak pernah dicetak."""
    hasil, terlihat = [], set()

    def tambah(path):
        path = os.path.abspath(path)
        if path in terlihat or not os.path.isfile(path) \
                or os.path.islink(path):
            return
        terlihat.add(path)
        hasil.append((path, path.lstrip("/")))

    dirs = os.environ.get("RZ_PANEL_KEYPAIR_DIRS", "")
    daftar_dir = [d for d in dirs.split(":") if d] or [
        "/root/slowdns-1ftunnel", "/root/slowdns",
        "/root/slowdns-surya"]
    for d in daftar_dir:
        for nama in ("server.key", "server.pub",
                     "max.key", "max.pub"):
            tambah(os.path.join(d, nama))
    unit = os.environ.get(
        "RZ_SLOWDNS_1FT_SERVICE",
        "/etc/systemd/system/slowdns-1ftunnel.service")
    try:
        teks = open(unit, encoding="utf-8",
                    errors="replace").read()
    except OSError:
        teks = ""
    m = re.search(r"(?m)^ExecStart=.*(?:\\\r?\n.*)*", teks)
    toks = m.group(0).replace("\\\n", " ").split() if m else []
    for i, tok in enumerate(toks):
        nilai = ""
        if tok == "-max-privkey-file" and i + 1 < len(toks):
            nilai = toks[i + 1].strip("\"'")
        elif tok.startswith("-max-privkey-file="):
            nilai = tok.split("=", 1)[1].strip("\"'")
        if nilai.startswith("/"):
            tambah(nilai)
            tambah(nilai[:-4] + ".pub" if nilai.endswith(".key")
                   else nilai + ".pub")
    return hasil


def backup_bytes(sertakan_kunci=True):
    """tar.gz state akun format panel: etc/xray/... + keypair
    SlowDNS root/slowdns*/... — format yang sama persis dengan
    yang dibaca restore panel. Token Telegram tidak ikut;
    sertakan_kunci=False (backup keluar server/Telegram) tidak
    membawa private key apa pun."""
    buf = io.BytesIO()
    total = [0]
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        if os.path.isdir(STATE.dir):
            def _filter(ti):
                # Token Telegram tidak ikut; symlink/fifo/socket/
                # device dilewati (fifo bisa menggantung backup,
                # symlink membuat restore menolak tar-nya sendiri);
                # file log dilewati (bisa ber-GB, bukan state akun).
                if os.path.basename(ti.name) == "telegram.conf":
                    return None
                if not sertakan_kunci and (
                        ti.name.endswith((".key", ".pub"))
                        or "private" in os.path.basename(ti.name)):
                    # Backup yang keluar server (Telegram) tidak
                    # membawa private key; .pub pasangannya ikut
                    # dibuang supaya restore-nya tidak selalu
                    # BELUM LENGKAP keypair tak berpasangan dan
                    # pubkey lama tidak tampil menempel private
                    # key server tujuan yang berbeda.
                    return None
                if ti.name.endswith(".log"):
                    return None
                if not (ti.isfile() or ti.isdir()):
                    return None
                if ti.isfile():
                    if ti.size > 128 * 1024 * 1024:
                        raise StateError(
                            "File state %s terlalu besar untuk "
                            "backup (%d MB)." % (ti.name,
                                                 ti.size // 1048576))
                    total[0] += ti.size
                    if total[0] > 256 * 1024 * 1024:
                        raise StateError(
                            "Total state akun melebihi 256 MB, "
                            "backup dibatalkan.")
                if ti.isfile() and ti.name.endswith(".key"):
                    ti.mode = 0o600
                return ti
            tf.add(STATE.dir, arcname="etc/xray", filter=_filter)
        for path, arcname in _file_keypair_slowdns():
            if not sertakan_kunci and path.endswith((".key", ".pub")):
                continue
            ti = tf.gettarinfo(path, arcname)
            if not ti.isfile() or ti.size > 1024 * 1024:
                continue
            ti.mode = 0o600 if path.endswith(".key") else 0o644
            ti.uid = ti.gid = 0
            ti.uname = ti.gname = "root"
            with open(path, "rb") as fh:
                tf.addfile(ti, fh)
    return buf.getvalue()


def backup_dir():
    return os.environ.get("RZ_BACKUP_DIR", "/root")


def _prune_snapshot(prefix, keep=3, aktif=None):
    """Snapshot otomatis tidak menumpuk sampai disk penuh:
    simpan `keep` terbaru per prefix. Backup aktif (yang baru
    dibuat/dipakai rollback) tidak pernah ikut ter-prune walau
    namanya terlama (jam server mundur)."""
    try:
        files = sorted(
            f for f in os.listdir(backup_dir())
            if f.startswith(prefix) and f.endswith(".tar.gz"))
        nama_aktif = os.path.basename(aktif) if aktif else ""
        lain = [f for f in files if f != nama_aktif]
        simpan_lain = max(0, keep - (1 if nama_aktif in files
                                     else 0))
        for f in lain[:-simpan_lain] if simpan_lain \
                and len(lain) > simpan_lain else \
                (lain if not simpan_lain else []):
            try:
                os.remove(os.path.join(backup_dir(), f))
            except OSError:
                pass
    except OSError:
        pass


def buat_backup_panel():
    """Tulis backup format panel ke folder backup (muncul di daftar
    Restore Features). Return (path, ukuran)."""
    nama = "roodyzain-backup-%s.tar.gz" % time.strftime("%Y%m%d-%H%M%S")
    path = os.path.join(backup_dir(), nama)
    data = backup_bytes()
    tmp = path + ".tmp-panel"
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    return path, len(data)


def _path_eksekusi_restore(rel):
    """Path di backup yang bit +x aslinya wajib dikembalikan
    sesudah restore (mode_cap 0o640 merusaknya): isi .acme.sh,
    script *.sh, dan file di folder bin/sbin/cron. File data
    (config/DB/kunci) tetap cap 0o640."""
    parts = [p for p in rel.split("/") if p]
    if not parts:
        return False
    # .acme.sh/acme.sh + dnsapi/*.sh ikut aturan *.sh; file data
    # lain di .acme.sh (sertifikat/env) tetap cap 0o640.
    if parts[-1].endswith(".sh"):
        return True
    for awalan in (("usr", "bin"), ("usr", "sbin"),
                   ("usr", "local", "bin"), ("usr", "local", "sbin")):
        if tuple(parts[:len(awalan)]) == awalan:
            return True
    if parts[0] in ("bin", "sbin"):
        return True
    if parts[:2] == ["etc", "cron.daily"] or \
            parts[:2] == ["etc", "cron.hourly"] or \
            parts[:2] == ["etc", "cron.weekly"] or \
            parts[:2] == ["etc", "cron.monthly"]:
        return True
    return False


def restore_backup_file(path, root="/", routing=True, sync_fn=None,
                        runner=None, unit_dirs=None):
    """Restore backup panel/terminal lalu routing + sinkron +
    verifikasi. Format lama xray-state/... dipetakan ke folder
    state; format panel etc/xray/... diekstrak relatif ke root.
    Ekstrak aman (tolak link/device/abs/.., batas ukuran), +x
    path eksekusi (.acme.sh/*.sh/bin) dikembalikan. Sesudahnya
    daemon-reload + sysctl --system + restart service terkait
    yang unitnya ada (unit/config/sysctl hasil restore harus
    benar-benar dipakai proses yang jalan, bukan cuma file di
    disk). Routing/sinkron/restart gagal = StateError BELUM
    LENGKAP (restore sudah terpasang, tapi jangan diklaim beres).
    runner/unit_dirs untuk tes mock; root bukan "/" tanpa runner
    = langkah sistem dilewati (sandbox)."""
    if not os.path.isfile(path):
        raise StateError("File backup tidak ditemukan.")
    # Backup harus benar-benar berisi state akun panel (etc/xray/
    # atau format lama xray-state/): tar acak yang menimpa file
    # sistem tanpa state akun ditolak sebelum ada yang diubah.
    try:
        with tarfile.open(path) as tf:
            nama = [m.name.replace("\\", "/").lstrip("./")
                    for m in tf.getmembers() if m.isfile()]
    except (tarfile.ReadError, EOFError, OSError) as e:
        raise StateError("File backup tidak bisa dibaca: %s" % e)
    if not any(n.startswith("etc/xray/") or
               n.startswith("xray-state/") for n in nama):
        raise StateError(
            "File backup tidak berisi state akun (etc/xray/ atau "
            "xray-state/) — restore dibatalkan, belum ada yang diubah.")
    # Snapshot state sekarang dulu: restore file yang salah/lebih
    # lama tidak boleh menghilangkan akun yang sedang jalan tanpa
    # jalan balik.
    if root == "/" and STATE.accounts():
        snap = os.path.join(
            backup_dir(),
            "roodyzain-backup-sebelum-restore-%s.tar.gz"
            % time.strftime("%Y%m%d-%H%M%S"))
        data = backup_bytes()
        if len(data) < 100:
            raise StateError(
                "Snapshot sebelum restore kosong — restore "
                "dibatalkan sebelum ada yang diubah.")
        tmp = snap + ".tmp-panel"
        try:
            with open(tmp, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, snap)
        except OSError as e:
            raise StateError(
                "Snapshot sebelum restore gagal ditulis (%s) — "
                "restore dibatalkan sebelum ada yang diubah." % e)
        _prune_snapshot("roodyzain-backup-sebelum-restore-", aktif=snap)
    state_dest = STATE.dir if root == "/" else os.path.join(
        root, "etc", "xray")
    terpasang = ekstrak_tar_aman(
        path, root, prefix_map={"xray-state/": state_dest},
        mode_cap=0o640, exec_paths=_path_eksekusi_restore)
    hasil = ["Restore terpasang: %d file dari %s."
             % (len(terpasang), os.path.basename(path)),
             "Cakupan backup: state akun etc/xray (backup panel) "
             "ditambah file sistem yang memang ada di backup "
             "terminal + keypair SlowDNS (HC/Surya/1FTunnel/"
             "MaxDNS) yang ada di backup; aplikasi panel, "
             "panel.env/password, dan binary loopback HC/Surya "
             "tidak ikut ter-restore."]
    # File state basi yang tidak ada di backup dibersihkan:
    # domain2/Surya/HC sisa server lama tidak boleh tampil
    # sebagai output sesudah restore backup yang tidak
    # memilikinya.
    di_backup = set()
    for n in nama:
        if n.startswith("etc/xray/"):
            di_backup.add(n[len("etc/xray/"):])
        elif n.startswith("xray-state/"):
            di_backup.add(n[len("xray-state/"):])
    for basi in ("domain2", "slowdns-surya-domain",
                 "slowdns-surya.pub", "slowdns-domain",
                 "slowdns-hc.pub", "slowdns-x1ft-domain",
                 "slowdns-1ftunnel.pub",
                 "slowdns-ns1ft-domain", "dnstt-domain",
                 "dnstt-alias-domain",
                 "slowdns-max-domain", "slowdns-max.pub"):
        target_basi = os.path.join(state_dest, basi)
        if basi not in di_backup and os.path.isfile(target_basi):
            try:
                os.remove(target_basi)
                hasil.append("File state basi dibersihkan: %s "
                             "(tidak ada di backup)." % basi)
            except OSError as e:
                hasil.append("File state basi %s gagal dibersihkan: "
                             "%s" % (basi, e))
    masalah = []
    if not any(n.startswith("root/slowdns") and n.endswith(".key")
               for n in nama):
        # Backup Telegram memang tanpa keypair: bukan BELUM
        # LENGKAP, tapi pubkey klien bisa berubah sesudah setup
        # ulang membuat keypair baru — katakan apa adanya.
        hasil.append("Catatan: backup tidak membawa keypair "
                     "SlowDNS (mis. backup Telegram tanpa private "
                     "key); pubkey bisa berubah bila setup ulang "
                     "membuat keypair baru.")
    # Keypair di backup wajib berpasangan: .key tanpa .pub (atau
    # sebaliknya) = pubkey klien tidak bisa dipastikan, jangan
    # klaim restore lengkap.
    nama_set = set(nama)
    for n in sorted(nama_set):
        if n.startswith("root/slowdns") and n.endswith(".key"):
            if n[:-4] + ".pub" not in nama_set:
                masalah.append("keypair %s tidak berpasangan "
                               "(.pub tidak ada di backup)" % n)
        if n.startswith("root/slowdns") and n.endswith(".pub"):
            if n[:-4] + ".key" not in nama_set:
                masalah.append("keypair %s tidak berpasangan "
                               "(.key tidak ada di backup)" % n)
    # DB akun yang tidak ada di backup dibersihkan: restore
    # merge lama membiarkan DB sisa server ini, akun yang sudah
    # dihapus hidup lagi sesudah sinkron.
    db_rel = ["limitip.db", "quota.db", "ssh/.lock.db"]
    # Nama DB persis rzstate PROTOS: shadowsocks/.shadowsocks.db
    # (bukan ss/.ss.db — DB SS sisa tidak boleh hidup lagi).
    for proto in ("vless", "vmess", "trojan", "shadowsocks",
                  "ssh", "hysteria2"):
        db_rel.append("%s/.trial.db" % proto)
        db_rel.append("hysteria2/.hysteria.db"
                      if proto == "hysteria2"
                      else "%s/.%s.db" % (proto, proto))
    for rel in db_rel:
        target_db = os.path.join(state_dest, rel)
        if rel not in di_backup and os.path.isfile(target_db):
            try:
                os.remove(target_db)
                hasil.append("DB sisa dibersihkan: %s (tidak ada "
                             "di backup)." % rel)
            except OSError as e:
                masalah.append("DB sisa %s gagal dibersihkan: %s"
                               % (rel, e))
    # Backup format terminal bisa ikut membawa menu terminal +
    # auto-menu: panel fokus panel, hapus lagi + verifikasi
    # (sekelas update script menghidupkan menu).
    terhapus_menu = hapus_menu_terminal(root)
    if terhapus_menu:
        hasil.append("Menu terminal dari backup dihapus lagi: "
                     "%d item." % len(terhapus_menu))
    masih_menu = menu_terminal_masih_ada(root)
    if masih_menu:
        masalah.append("menu terminal masih ada: %s"
                       % ", ".join(masih_menu))
    # Langkah sistem sesudah restore: unit hasil restore dibaca
    # ulang (daemon-reload), sysctl hasil restore diterapkan,
    # service terkait yang unitnya ada direstart di akhir
    # (sesudah routing+sinkron, config final yang dipakai).
    jalan_sistem = runner is not None or root == "/"
    runner = runner or run_pg
    if unit_dirs is None:
        unit_dirs = UNIT_DIRS if root == "/" else (
            os.path.join(root, "etc/systemd/system"),
            os.path.join(root, "lib/systemd/system"),
            os.path.join(root, "usr/lib/systemd/system"))

    def _sistem(args, label, timeout=60):
        try:
            r = runner(args, timeout=timeout)
        except Exception as e:
            masalah.append("%s gagal: %s" % (label, e))
            hasil.append("%s: GAGAL %s" % (label, e))
            return False
        if r.returncode != 0:
            masalah.append("%s gagal (rc=%d)" % (label, r.returncode))
            hasil.append("%s: GAGAL rc=%d %s"
                         % (label, r.returncode,
                            ((r.stdout or "") + (r.stderr or ""))
                            .strip()[:200]))
            return False
        hasil.append("%s: ok" % label)
        return True

    if jalan_sistem:
        _sistem(["systemctl", "daemon-reload"], "daemon-reload")
        _sistem(["sysctl", "--system"], "sysctl --system",
                timeout=120)
        # Unit hasil restore wajib enable (WantedBy), bukan hanya
        # restart: tanpa enable service mati sesudah reboot.
        for svc in daftar_service_semua(unit_dirs=unit_dirs,
                                        fallback_inti=False):
            isi_unit = ""
            for d in unit_dirs:
                try:
                    isi_unit = open(os.path.join(
                        d, svc + ".service"),
                        encoding="utf-8", errors="replace").read()
                    break
                except OSError:
                    continue
            if "WantedBy=" in isi_unit:
                _sistem(["systemctl", "enable", svc],
                        "enable " + svc)
    if routing:
        routing_py = os.path.join(BASE_DIR, "apply-panel-routing.py")
        if os.path.isfile(routing_py):
            try:
                env_routing = _env_tanpa_secret()
                for kunci in ("RZ_PANEL_HEALTHZ_URL",
                              "RZ_PANEL_HTTPS_HEALTHZ_URL",
                              "RZ_PANEL_SKIP_HTTPS_CHECK"):
                    env_routing.pop(kunci, None)
                r = run_pg(["python3", routing_py, "--no-restart"],
                           timeout=300, env=env_routing)
                hasil.append((r.stdout + r.stderr).strip()
                             or "routing selesai")
                if r.returncode != 0:
                    masalah.append("routing panel gagal")
            except Exception as e:
                masalah.append("routing panel gagal: %s" % e)
        else:
            masalah.append("apply-panel-routing.py tidak ditemukan")
    laporan = (sync_fn or STATE.sync_accounts_to_config)()
    if isinstance(laporan, dict):
        hasil.extend(_baris_laporan_sinkron(laporan))
        if not laporan.get("complete"):
            masalah.append(
                "sinkron akun belum lengkap: %s"
                % "; ".join((laporan.get("failed") or [])
                            + [x for x in
                               (laporan.get("incomplete") or [])
                               if x not in
                               (laporan.get("failed") or [])]))
        elif laporan.get("xray_active"):
            hasil.append("Verifikasi: sinkron lengkap, xray active.")
    if jalan_sistem:
        layanan = daftar_service_semua(unit_dirs=unit_dirs,
                                       fallback_inti=False)
        if layanan:
            hasil.append("Restart service terkait sesudah "
                         "restore: %s." % ", ".join(layanan))
            for svc in layanan:
                _sistem(["systemctl", "restart", svc],
                        "restart " + svc)
        else:
            hasil.append("Tidak ada unit service terkait yang "
                         "terdeteksi sesudah restore.")
    if masalah:
        raise StateError("Restore terpasang tapi BELUM LENGKAP: %s\n%s"
                         % ("; ".join(masalah), "\n".join(hasil)))
    hasil.append("Restore selesai + routing + sinkron terverifikasi.")
    return "\n".join(hasil)


def kirim_backup_telegram():
    nama = "roodyzain-backup-%s.tar.gz" % time.strftime("%Y%m%d-%H%M")
    return STATE.telegram_send_document(
        backup_bytes(sertakan_kunci=False), nama,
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
    if INSTALLER.running or JOB.running or \
            bahan_masih_berjalan() or install_panel_masih_berjalan():
        return []
    # Pegang lock pemeliharaan selama backup/notifikasi: cek di
    # atas saja tidak cukup, instalasi/restore bisa mulai di
    # tengah backup dan tar membaca state setengah tertimpa.
    try:
        maint_acquire("jadwal backup/notifikasi")
    except StateError:
        return []
    try:
        return _run_scheduled_inner(now)
    finally:
        maint_release()


def _run_scheduled_inner(now=None):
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
LOGIN_LOCK = threading.Lock()
# Maks 2 verifikasi password (PBKDF2) bersamaan: banjir login
# tidak menghabiskan CPU panel 1 core.
LOGIN_SEMAPHORE = threading.BoundedSemaphore(2)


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


def page(title, body, active="", flash="", flash_err=False,
         tanpa_cek_bahan=False):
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
               "Login panel" if tanpa_cek_bahan else
               ("Bahan terinstall" if bahan_terinstall()
                else "Belum install bahan — Start Installation"),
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
def saring_output_live(sections):
    """Gerbang output sisi panel: tampilkan hanya jalur yang
    service-nya active (dan pubkey state ada untuk SlowDNS).
    rzstate sudah menggerbang rantai loopback/DNSTT dari file;
    di sini keadaan live service dicek ulang supaya output
    jalur mati tidak dijanjikan ke pembeli. Return
    (sections_tampil, judul_disembunyikan)."""
    sd = STATE.slowdns_info()
    cache = {}

    def aktif(*svcs):
        for svc in svcs:
            if svc not in cache:
                cache[svc] = service_status(svc)
            if cache[svc] in ("active", "mock"):
                return True
        return False

    tampil, sembunyi = [], []
    for judul, isi in sections:
        j = judul.lower()
        # *_ready rzstate = rantai struktural + flag aktual +
        # pubkey + service active + port listen; service active
        # saja (pubkey basi/flag beda) tidak cukup menjanjikan
        # output ke pembeli.
        if "slowdns hc" in j:
            ok = aktif("slowdns-hc-loopback") and bool(
                sd.get("hc_ready"))
        elif "slowdns surya" in j:
            ok = aktif("slowdns-surya-loopback") and bool(
                sd.get("surya_ready"))
        elif "1ftunnel" in j:
            ok = aktif("slowdns-1ftunnel") and bool(
                sd.get("x1ft_ready") or sd.get("ns1ft_ready"))
        elif "dnstt" in j:
            ok = aktif("slowdns-1ftunnel") and bool(
                sd.get("dnstt_ready")
                or sd.get("dnstt_alias_ready"))
        elif "maxdns" in j:
            # MaxDNS: front SlowDNS + upstream 443 (xray ss-ws)
            # dua-duanya active + rantai max_ready rzstate.
            ok = aktif("slowdns-1ftunnel") and aktif("xray") \
                and bool(sd.get("max_ready"))
        elif "hysteria2" in j:
            ok = aktif("hysteria2")
        elif "ssh udpgw" in j:
            ok = aktif("dropbear", "ssh") and any(
                st in ("active", "mock")
                for _port, st in udpgw_status())
        elif j.endswith("ssh"):
            ok = aktif("dropbear", "ssh")
        elif "info akun" in j:
            ok = True
        else:
            ok = aktif("xray")
        (tampil if ok else sembunyi).append(
            (judul, isi) if ok else judul)
    return tampil, sembunyi


def edit_nameserver_panel(form):
    """Edit nameserver: validasi prasyarat SEBELUM mutasi +
    snapshot + verifikasi sesudah + rollback bila gagal.
    Dipanggil di dalam maint_guard pemanggil."""
    vals = {k: (form.get(k, "") or "").strip().lower()
            for k in ("hc", "x1ft", "ns1ft", "dnstt", "surya",
                      "maxdns")}
    terisi = [v for v in vals.values() if v]
    for v in terisi:
        if not valid_domain(v):
            raise StateError("Format nameserver %s tidak valid." % v)
    if len(set(terisi)) != len(terisi):
        raise StateError("Nameserver tidak boleh sama satu sama lain.")
    for v in terisi:
        if v in (STATE.domain(), STATE.domain2()):
            raise StateError(
                "Nameserver tidak boleh sama dengan domain "
                "utama/kedua (%s)." % v)
    unit_dirs = [os.environ.get("RZ_SYSTEMD_DIR", ""),
                 "/etc/systemd/system"]
    unit_files = []
    for env_nama, nama in (
            ("RZ_SLOWDNS_1FT_SERVICE", "slowdns-1ftunnel.service"),
            ("RZ_SLOWDNS_HC_SERVICE", "slowdns-hc-loopback.service"),
            ("RZ_SLOWDNS_SURYA_SERVICE",
             "slowdns-surya-loopback.service")):
        if os.environ.get(env_nama):
            unit_files.append(os.environ[env_nama])
        unit_files.extend(os.path.join(d, nama) for d in unit_dirs if d)
    if not STATE.mock and not any(os.path.isfile(u)
                                  for u in unit_files):
        raise StateError(
            "Unit slowdns-1ftunnel tidak ditemukan — bahan "
            "SlowDNS belum terinstall, nameserver tidak diubah.")
    # Snapshot file state + config + unit untuk rollback.
    kandidat = [os.path.join(STATE.dir, nama) for nama in (
        "slowdns-domain", "slowdns-x1ft-domain",
        "slowdns-ns1ft-domain", "dnstt-domain",
        "slowdns-surya-domain", "slowdns-max-domain",
        "config.json")]
    kandidat.extend(unit_files)
    snapshot = {}
    for path in kandidat:
        if path in snapshot:
            continue
        try:
            snapshot[path] = open(path, "rb").read()
        except OSError:
            snapshot[path] = None

    def rollback():
        for path, isi in snapshot.items():
            try:
                if isi is None:
                    if os.path.isfile(path):
                        os.remove(path)
                else:
                    os.makedirs(os.path.dirname(path) or ".",
                                exist_ok=True)
                    with open(path, "wb") as fh:
                        fh.write(isi)
            except OSError:
                pass
        if not DRY_RUN and not STATE.mock:
            for args in (["systemctl", "daemon-reload"],
                         ["systemctl", "restart", "slowdns-1ftunnel"]):
                try:
                    run_pg(args, timeout=60)
                except Exception:
                    pass

    try:
        # Nilai aktual sebelum simpan: field yang benar-benar
        # berubah wajib *_ready sesudahnya; field kosong =
        # pertahankan aktual (tidak dituntut ready di sini).
        sd_sebelum = STATE.slowdns_info()
        aktual_sebelum = {
            "hc": sd_sebelum.get("hc_domain_actual"),
            "x1ft": sd_sebelum.get("x1ft_domain_actual"),
            "ns1ft": sd_sebelum.get("ns1ft_domain_actual"),
            "dnstt": sd_sebelum.get("dnstt_domain_actual"),
            "surya": sd_sebelum.get("surya_domain_actual"),
            "maxdns": sd_sebelum.get("max_domain_actual")}
        STATE.set_nameservers(vals["hc"], vals["x1ft"], vals["ns1ft"],
                              vals["dnstt"], vals["surya"],
                              vals["maxdns"])
        sd = STATE.slowdns_info()
        cocok = {"hc": sd.get("hc_domain_actual"),
                 "x1ft": sd.get("x1ft_domain_actual"),
                 "ns1ft": sd.get("ns1ft_domain_actual"),
                 "dnstt": sd.get("dnstt_domain_actual"),
                 "surya": sd.get("surya_domain_actual"),
                 "maxdns": sd.get("max_domain_actual")}
        siap = {"hc": sd.get("hc_ready"),
                "x1ft": sd.get("x1ft_ready"),
                "ns1ft": sd.get("ns1ft_ready"),
                "dnstt": sd.get("dnstt_ready"),
                "surya": sd.get("surya_ready"),
                "maxdns": sd.get("max_ready")}
        for k, v in vals.items():
            if v and cocok.get(k) != v:
                raise StateError(
                    "Nameserver %s sesudah simpan terbaca %s, "
                    "bukan %s." % (k, cocok.get(k) or "(kosong)", v))
            if v and v != (aktual_sebelum.get(k) or "") and \
                    not siap.get(k):
                raise StateError(
                    "Nameserver %s tersimpan tapi jalur %s belum "
                    "ready (unit/binary/pubkey/service/port "
                    "belum lengkap) — outputnya tidak akan "
                    "connect." % (k, k))
        if service_status("slowdns-1ftunnel") not in ("active",
                                                      "mock"):
            raise StateError(
                "SlowDNS tidak active sesudah edit nameserver: %s."
                % service_status("slowdns-1ftunnel"))
    except BaseException as e:
        rollback()
        if isinstance(e, StateError):
            raise StateError("%s Nameserver dikembalikan ke "
                             "sebelumnya (rollback)." % e)
        raise


class Handler(BaseHTTPRequestHandler):
    server_version = "ROODYZAIN-Panel/" + VERSION
    protocol_version = "HTTP/1.1"
    timeout = 30  # koneksi menggantung tidak menahan thread selamanya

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
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = 0
        # Content-Length negatif/raksasa dari jaringan bootstrap
        # tidak boleh menggantung thread (read(-1) = baca sampai
        # EOF) atau menghabiskan RAM.
        n = max(0, min(n, 65536))
        raw = self.rfile.read(n).decode(errors="ignore") if n else ""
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

    def _client_loopback(self):
        return self.client_address[0] in ("127.0.0.1", "::1")

    def _proto_proxy(self):
        # X-Forwarded-Proto hanya dipercaya dari proxy loopback
        # (HAProxy/Nginx lokal); klien publik bootstrap bisa
        # memalsukan header ini.
        if not self._client_loopback():
            return ""
        return (self.headers.get("X-Forwarded-Proto") or "") \
            .split(",")[0].strip().lower()

    def _host(self):
        return (self.headers.get("Host") or "").split(":")[0] \
            .strip().lower()

    def _https_diketahui(self):
        """HTTPS terbukti HANYA bila proxy loopback menyatakan
        proto https. Host/marker saja tidak cukup: cookie
        Secure di koneksi HTTP bootstrap membuat admin
        terkunci, header palsu dari publik tidak dipercaya."""
        return self._client_loopback() and \
            self._proto_proxy() == "https"

    def _cookie_secure(self):
        return "; Secure" if self._https_diketahui() else ""

    def _tolak_http_publik(self, path):
        """Panel via HTTP publik (proxy proto http) sesudah bahan
        sukses: GET dialihkan ke HTTPS, POST ditolak. Bootstrap
        langsung IP:port tanpa header proxy tidak disentuh
        (login awal + watchdog buka bootstrap tetap bisa)."""
        if self._proto_proxy() != "http":
            return False
        if _marker_bahan().get("status") not in ("sukses",
                                                 "catatan"):
            return False
        if self.command == "GET":
            self.redirect("https://%s%s" % (self._host(),
                                            self.path))
        else:
            self.send_html(page(
                "Error", "<h2>Panel hanya lewat HTTPS</h2>"
                "<section class=\"card\">Buka https://%s/panel/ "
                "untuk melanjutkan.</section>" % esc(self._host())),
                403)
        return True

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
            return self.send_html("ok v" + VERSION)
        if self._tolak_http_publik(path):
            return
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
                try:
                    offset = int(query.get("offset", ["0"])[0] or 0)
                except ValueError:
                    offset = 0
                data, nxt = INSTALLER.read_log(offset)
                body = json.dumps({"log": data, "offset": nxt,
                                   "running": INSTALLER.running,
                                   "result": INSTALLER.result,
                                   "final": INSTALLER.final_result})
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
        if self._tolak_http_publik(path):
            return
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
                                  "HttpOnly; SameSite=Lax"
                                  + self._cookie_secure()})
            if path == "/buat":
                with maint_guard("Buat akun"):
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
                with maint_guard("Ubah akun"):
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
                with maint_guard("Ganti domain"):
                    STATE.set_domain(form.get("domain", ""))
                    return self.redirect("/panel/pengaturan?msg=" +
                                         urllib.parse.quote(
                                             "Domain disimpan. Ganti domain "
                                             "penuh (sertifikat) lewat menu "
                                             "terminal."))
            if path == "/pengaturan/update-check":
                return self.update_check()
            if path == "/pengaturan/telegram":
                with maint_guard("Simpan Telegram"):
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
                with maint_guard("Kirim backup Telegram"):
                    kirim_backup_telegram()
                    st = _sched_state()
                    st["last_backup"] = int(time.time())
                    _save_sched_state(st)
                    return self.redirect(
                        "/panel/pengaturan?msg=" +
                        urllib.parse.quote(
                            "Backup terkirim ke Telegram."))
            if path == "/pengaturan/tema":
                with maint_guard("Ganti tema"):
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
                with maint_guard("Edit nameserver"):
                    edit_nameserver_panel(form)
                    return self.redirect("/panel/slowdns?msg=" +
                                         urllib.parse.quote(
                                             "Nameserver disimpan, SlowDNS "
                                             "direstart. Pastikan record NS "
                                             "sudah dipasang."))
            if path == "/features/domain2":
                mode = form.get("mode", "")
                if mode == "set":
                    d2 = form.get("domain2", "").strip().lower()
                    if not valid_domain(d2):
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
                with maint_guard("Buat trial"):
                    acc = STATE.create_trial()
                    self._tg_notify("ROODYZAIN: trial %s dibuat." % acc["user"])
                    return self.redirect("/panel/akun/vless/%s?msg=%s" % (
                        acc["user"], urllib.parse.quote(
                            "Trial 1 hari berhasil dibuat")))
            if path.startswith("/features/"):
                return self.features_action(sid, path, form)
            if path == "/installer/start":
                # Instalasi cukup domain utama (+password):
                # nameserver diatur sesudahnya di Edit Nameserver.
                INSTALLER.start(form.get("domain", "").strip().lower(),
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
                r = run_pg(cmd, timeout=15)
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
        domain/subdomain tujuan saja (IP tidak ditampilkan) + akun
        dari access log Xray, total + per akun."""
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
<p class="mut" style="margin-top:8px">Hanya domain/subdomain tujuan,
IP tidak ditampilkan. Isi halaman HTTPS tidak tercatat (terenkripsi).</p></section>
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
        self.send_html(page("Login", body, tanpa_cek_bahan=True))

    def login_submit(self, form):
        ip = self.client_address[0]
        if ip in ("127.0.0.1", "::1"):
            # Di belakang HAProxy/Nginx semua klien terbaca
            # 127.0.0.1: pakai X-Real-IP dari proxy loopback
            # supaya satu penyerang tidak mengunci login admin.
            real = (self.headers.get("X-Real-IP") or "").strip()
            if re.match(r"^[0-9a-fA-F:.]+$", real):
                ip = real
        now = time.time()
        # Percobaan dicatat SEBELUM PBKDF2 (di bawah lock):
        # banjir paralel tidak bisa melewati rate-limit dengan
        # semua request membaca hitungan lama bersamaan.
        with LOGIN_LOCK:
            fails = [t for t in LOGIN_FAILS.get(ip, [])
                     if now - t < 300]
            fails.append(now)
            LOGIN_FAILS[ip] = fails
            terlalu_banyak = len(fails) > 10
        if terlalu_banyak:
            return self.login_page(
                "Terlalu banyak gagal. Tunggu 5 menit.")
        if not LOGIN_SEMAPHORE.acquire(blocking=False):
            return self.login_page(
                "Terlalu banyak percobaan login bersamaan. "
                "Coba lagi sebentar.")
        try:
            password_benar = check_password(
                form.get("password", ""))
        finally:
            LOGIN_SEMAPHORE.release()
        if password_benar:
            with LOGIN_LOCK:
                LOGIN_FAILS.pop(ip, None)
            cookie = ("rz_session=%s; Path=/panel; Max-Age=%d; "
                      "HttpOnly; SameSite=Lax%s"
                      % (make_session(), 7 * 24 * 3600,
                         self._cookie_secure()))
            return self.redirect("/panel/", {"Set-Cookie": cookie})
        return self.login_page("Password salah.")

    def dashboard(self, flash=""):
        # Revalidasi marker berkala (throttle 5 menit, terkunci):
        # marker sukses yang bahannya rusak turun jujur.
        perbaiki_marker_bahan()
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
        if _versi_tuple(upd.get("latest")) and \
                _versi_tuple(upd["latest"]) > _versi_tuple(VERSION):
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
        sections, disembunyikan = saring_output_live(
            STATE.output_sections(acc))
        outs = []
        if disembunyikan:
            outs.append(
                '<div class="out"><h3>Output disembunyikan</h3>'
                '<div class="link">Jalur berikut tidak ditampilkan '
                'karena service-nya tidak active: %s. Perbaiki '
                'lewat Features &gt; Fix.</div></div>'
                % esc(", ".join(disembunyikan)))
        for title, content in sections:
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
        # Nameserver AKTUAL custom untuk tampilan/form; status
        # jalur dari *_ready, bukan sekadar domain di state.
        hc_ns = sd.get("hc_domain_actual") or sd.get("hc_domain", "")
        x1ft_ns = (sd.get("x1ft_domain_actual")
                   or sd.get("x1ft_domain", ""))
        ns1ft_ns = (sd.get("ns1ft_domain_actual")
                    or sd.get("ns1ft_domain", ""))
        dnstt_ns = (sd.get("dnstt_domain_actual")
                    or sd.get("dnstt_domain", ""))
        surya_ns = (sd.get("surya_domain_actual")
                    or sd.get("surya_domain", ""))
        max_ns = (sd.get("max_domain_actual")
                  or sd.get("max_domain", ""))
        rows = [svc_row("slowdns-1ftunnel", "SlowDNS (HC+1FTunnel+DNSTT)"),
                svc_row("xray", "Xray DNSTT")]
        if x1ft_ns:
            rows.append('<div class="row"><span>Nameserver 1FTunnel</span>'
                        '<span class="mut">%s%s</span></div>'
                        % (esc(x1ft_ns),
                           "" if sd.get("x1ft_ready")
                           else " • belum ready"))
        if hc_ns:
            if sd.get("hc_loopback") and sd.get("hc_ready"):
                rows.append(svc_row("slowdns-hc-loopback",
                                    "SlowDNS HC"))
            elif sd.get("hc_loopback"):
                rows.append('<div class="row"><span>SlowDNS HC</span>'
                            '<span class="bad">● loopback ada tapi '
                            'belum ready, output HC tidak '
                            'ditampilkan</span></div>')
            else:
                rows.append('<div class="row"><span>SlowDNS HC</span>'
                            '<span class="bad">● loopback belum '
                            'terpasang, output HC tidak '
                            'ditampilkan</span></div>')
            rows.append('<div class="row"><span>Nameserver HC</span>'
                        '<span class="mut">%s • type NULL</span></div>'
                        % esc(hc_ns))
        if surya_ns:
            if sd.get("surya_loopback") and sd.get("surya_ready"):
                rows.append(svc_row("slowdns-surya-loopback",
                                    "SlowDNS Surya"))
            elif sd.get("surya_loopback"):
                rows.append('<div class="row"><span>SlowDNS Surya</span>'
                            '<span class="bad">● loopback ada tapi '
                            'belum ready, output Surya tidak '
                            'ditampilkan</span></div>')
            else:
                rows.append('<div class="row"><span>SlowDNS Surya</span>'
                            '<span class="bad">● loopback belum '
                            'terpasang, output Surya tidak '
                            'ditampilkan</span></div>')
            rows.append('<div class="row"><span>Nameserver Surya</span>'
                        '<b>%s</b></div>' % esc(surya_ns))
        # DNSTT ikut gerbang slowdns_info: sd["dnstt_domain"]
        # hanya terisi bila pasangan forward :5353 + inbound
        # vless-dnstt lengkap; kosong = jangan tampilkan domain
        # basi/file state, jelaskan kenapa outputnya tidak ada.
        if sd.get("dnstt_ready") and dnstt_ns:
            rows.append('<div class="row"><span>DNSTT DeemXray</span>'
                        '<span class="mut">%s • type CAA</span></div>'
                        % esc(dnstt_ns))
        else:
            rows.append('<div class="row"><span>DNSTT DeemXray</span>'
                        '<span class="bad">● forward :5353 / inbound '
                        'vless-dnstt belum lengkap, output DNSTT '
                        'tidak ditampilkan</span></div>')
        alias_ns = (sd.get("dnstt_alias_domain_actual")
                    or sd.get("dnstt_alias_domain", ""))
        if sd.get("dnstt_alias_ready") and alias_ns:
            rows.append('<div class="row"><span>DNSTT alias</span>'
                        '<span class="mut">%s • type CAA</span></div>'
                        % esc(alias_ns))
        else:
            rows.append('<div class="row"><span>DNSTT alias</span>'
                        '<span class="bad">● forward :5354 / '
                        'inbound vless-dnstt-alias belum lengkap, '
                        'output alias tidak ditampilkan</span></div>')
        # MaxDNS Shadowsocks: nameserver + pubkey tampil bila
        # flag -max-domain ada di unit; absen (bahan lama) =
        # dijelaskan belum terpasang, bukan domain tebakan
        # ns-max.<domain> yang belum tentu dilayani binary.
        if sd.get("max_domain"):
            rows.append(
                '<div class="row"><span>MaxDNS Shadowsocks</span>'
                '<span class="%s">%s%s</span></div>'
                % ("mut" if sd.get("max_ready") else "bad",
                   esc(max_ns),
                   "" if sd.get("max_ready")
                   else " • belum ready, output MaxDNS tidak "
                        "ditampilkan"))
            if sd.get("max_pubkey"):
                rows.append(
                    '<div class="row"><span>Public key MaxDNS'
                    '</span><span class="mut">%s</span></div>'
                    % esc(sd["max_pubkey"]))
        else:
            rows.append('<div class="row"><span>MaxDNS '
                        'Shadowsocks</span><span class="bad">'
                        '● belum terpasang di unit SlowDNS '
                        '(bahan lama), output MaxDNS tidak '
                        'ditampilkan</span></div>')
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
            for n in (hc_ns, x1ft_ns, ns1ft_ns,
                      dnstt_ns,
                      surya_ns if sd.get("surya_loopback")
                      else "",
                      # Record NS MaxDNS hanya bila flag-nya
                      # benar-benar ada di unit (ns-max.<domain>
                      # -> <domain> di bahan baru).
                      max_ns if sd.get("max_domain") else "")
            if n)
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
<label>Nameserver Surya Tunnel (type Automatic, bila loopback Surya terpasang)</label>
<input name="surya" value="%s" placeholder="surya.id.contoh.web.id">
<label>Nameserver MaxDNS Shadowsocks (bila flag -max-domain terpasang)</label>
<input name="maxdns" value="%s" placeholder="ns-max.id.contoh.web.id">
<button class="btn">Simpan Nameserver</button></form>
<h2 style="margin-top:18px">Record DNS yang harus dipasang</h2>
<div class="row"><span>A %s</span><span class="mut">→ %s</span></div>
%s
<p class="mut" style="margin-top:8px">Di Cloudflare: record NS
proxy harus abu-abu (DNS only), TTL otomatis. Nameserver boleh
subdomain domain lain asal record NS-nya menunjuk domain utama ini.</p>
</section>""" % (csrf_field(sid), esc(hc_ns),
                esc(x1ft_ns), esc(ns1ft_ns),
                esc(dnstt_ns),
                esc(surya_ns), esc(max_ns), esc(dom), esc(ip),
                ns_rows)
        body = ("<h2>Status SlowDNS</h2><section class=\"card\">%s"
                "<p class=\"mut\" style=\"margin-top:10px\">Output akun "
                "HC + Surya (VLESS/VMess/Trojan/SSH) + 1FTunnel + "
                "VLESS type CAA, MTU 1200 (DNSTT hanya bila forward "
                ":5353 + inbound vless-dnstt lengkap) + MaxDNS "
                "Shadowsocks (hanya bila flag -max-domain + "
                "max.pub + upstream 127.0.0.1:443 lengkap; record "
                "NS ns-max.&lt;domain&gt; → &lt;domain&gt; wajib "
                "dipasang).</p></section>"
                "%s%s"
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
                [f for f in os.listdir(backup_dir())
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
            '<p class="mut">Belum ada backup di folder backup.</p>'
        svc_btns = "".join(
            '<form method="post" action="/panel/features/restart" '
            'style="display:inline">%s<input type="hidden" name="svc" '
            'value="%s"><button class="chip">%s</button></form> '
            % (csrf, svc, label)
            for svc, label in (("xray", "Xray"), ("haproxy", "HAProxy"),
                               ("nginx", "Nginx"),
                               ("slowdns-1ftunnel", "SlowDNS"),
                               ("slowdns-hc-loopback", "HC"),
                               ("slowdns-surya-loopback", "Surya"),
                               ("sslh", "sslh"),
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
            with maint_guard("Simpan limit IP"):
                STATE.limit_ip_set_default(int(form.get("limit") or 0))
                return go("Limit IP default disimpan.")
        if act == "limit-user":
            with maint_guard("Simpan limit IP"):
                user = form.get("user", "").strip().lower()
                STATE.limit_ip_set(user, int(form.get("limit") or 0))
                return go("Limit IP %s disimpan." % user)
        if act == "quota":
            with maint_guard("Simpan kuota"):
                STATE.quota_set(form.get("user", ""), int(form.get("gb") or 0))
                return go("Kuota disimpan.")
        if act == "restart":
            svc = form.get("svc", "")
            if svc in ("panel", "roodyzain-panel"):
                with maint_guard("Restart panel"):
                    raise StateError("Restart panel lewat update panel "
                                     "atau install-panel.sh.")
            allowed = SERVICE_SEMUA_INTI + SERVICE_SEMUA_OPSIONAL
            if svc == "udpgw":
                JOB.start("Restart UDPGW", lambda: restart_banyak(
                    ["badvpn-%d" % port for port in UDPGW_PORTS]))
            elif svc == "semua":
                JOB.start("Restart semua service",
                          lambda: restart_banyak(
                              daftar_service_semua()))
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
            def _backup_job():
                if DRY_RUN:
                    return "[DRY-RUN] backup panel format etc/xray"
                path, ukuran = buat_backup_panel()
                return ("Backup panel tersimpan: %s (%d byte), "
                        "format sama dengan restore panel."
                        % (path, ukuran))
            JOB.start("Backup", _backup_job)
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
            if not valid_domain(domain):
                raise StateError("Format domain tidak valid "
                                 "(IP literal tidak boleh).")
            JOB.start("Ganti domain " + domain, lambda: run_cmd(
                ["manage-hostnames"], timeout=900,
                stdin_text=domain + "\ny\n"))
            return go("Ganti domain dijalankan, lihat log.")
        if act == "update-script":
            mode = form.get("mode", "check")
            if mode not in ("check", "update"):
                raise StateError("Mode tidak valid.")
            JOB.start("Update script " + mode,
                      lambda: update_script_job(mode))
            return go("Update script dijalankan, lihat log.")
        if act == "update-panel":
            tolak_saat_instalasi("Update panel")
            JOB.start("Update panel", self._update_panel)
            return go("Update panel dijalankan, lihat log.")
        raise StateError("Aksi Features tidak dikenal.")

    def _restore_backup(self, fname):
        path = os.path.join(backup_dir(), fname)
        if DRY_RUN:
            return "[DRY-RUN] restore " + path
        tolak_saat_instalasi("Restore", dari_job=True)
        out = restore_backup_file(path)
        # Routing restore menutup bind env ke 127.0.0.1 tanpa
        # restart: proses panel lama masih bind bootstrap sampai
        # direstart. Jadwalkan restart watchdog lewat Job.
        if os.environ.get("RZ_PANEL_BIND", "127.0.0.1") not in (
                "127.0.0.1", "localhost"):
            return (out + "\nPanel direstart supaya bind bootstrap "
                    "benar-benar tertutup.", True)
        return out

    def _update_panel(self):
        tolak_saat_instalasi("Update panel", dari_job=True)
        if DRY_RUN:
            return "[DRY-RUN] update panel dari GitHub"
        work = tempfile.mkdtemp(prefix="roodyzain-panel-update-")
        try:
            return self._update_panel_inner(work)
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def _update_panel_inner(self, work):
        url = ("https://github.com/roodyzain7/roodyzain-panel/archive/"
               "refs/heads/main.tar.gz")
        log_lines = []
        ekstrak = _unduh_dan_ekstrak(url, work, log_lines.append,
                                     nama="panel")
        src = None
        for akar, dirs, files in os.walk(ekstrak):
            if "panel.py" in files and "VERSION" in files:
                src = akar
                break
        if not src:
            raise StateError("panel.py tidak ditemukan di tarball panel.")
        files = ["panel.py", "rzstate.py", "apply-panel-routing.py",
                 "install-panel.sh", "roodyzain-panel.service",
                 "VERSION", "README.md"]
        for fn in files:
            if not os.path.isfile(os.path.join(src, fn)):
                raise StateError("File panel %s tidak ditemukan." % fn)
        versi_baru = open(os.path.join(src, "VERSION")).read().strip()
        m = re.search(r'^VERSION = "([^"]+)"',
                      open(os.path.join(src, "panel.py"),
                           encoding="utf-8", errors="replace").read(),
                      re.M)
        if not m or m.group(1) != versi_baru:
            raise StateError("Versi panel baru tidak konsisten "
                             "(VERSION vs panel.py), update dibatalkan.")
        if not _versi_tuple(versi_baru):
            raise StateError("Versi panel baru tidak valid "
                             "formatnya: %s, update dibatalkan."
                             % versi_baru)
        m_script = re.search(
            r'^VERSI_SCRIPT="([^"]+)"',
            open(os.path.join(src, "install-panel.sh"),
                 encoding="utf-8", errors="replace").read(), re.M)
        if not m_script or m_script.group(1) != versi_baru:
            raise StateError(
                "Versi panel baru tidak konsisten (VERSION vs "
                "install-panel.sh VERSI_SCRIPT), update "
                "dibatalkan.")
        if _versi_tuple(versi_baru) < _versi_tuple(VERSION):
            raise StateError(
                "Downgrade panel ditolak: terpasang v%s, kandidat "
                "v%s lebih lama. Update dibatalkan, panel lama "
                "tidak disentuh." % (VERSION, versi_baru))
        for fn in ("panel.py", "rzstate.py", "apply-panel-routing.py"):
            r = run_pg(["python3", "-m", "py_compile",
                        os.path.join(src, fn)], timeout=60)
            if r.returncode != 0:
                raise StateError("Panel baru gagal py_compile %s." % fn)
        r = run_pg(["bash", "-n", os.path.join(src, "install-panel.sh")],
                   timeout=60)
        if r.returncode != 0:
            raise StateError("install-panel.sh baru gagal bash -n.")
        unit_dest = os.environ.get(
            "RZ_PANEL_UNIT_FILE",
            "/etc/systemd/system/roodyzain-panel.service")
        env_dir = os.path.dirname(os.environ.get(
            "RZ_PANEL_ENV", "/etc/roodyzain-panel/panel.env"))
        unit_baru = isi_unit_panel(
            open(os.path.join(src, "roodyzain-panel.service"),
                 encoding="utf-8").read(), BASE_DIR, env_dir)
        # SEMUA disiapkan SEBELUM swap apa pun: staging file baru
        # (filesystem sama), backup file+unit lama, script
        # watchdog rollback. Dulu unit diganti sebelum
        # daemon-reload tanpa rollback unit, file ditukar
        # satu-satu campuran versi, watchdog dibuat sesudah swap.
        backup = os.path.join(
            DATA_DIR, "backup-panel-" + time.strftime("%Y%m%d-%H%M%S"))
        os.makedirs(backup, exist_ok=True)
        # Staging saudara direktori NYATA BASE_DIR (filesystem
        # sama) supaya swap satu set bisa tukar direktori
        # atomik. BASE_DIR symlink ditukar di target nyatanya
        # (symlink tetap menunjuk path yang sama) — bukan swap
        # per file campuran versi bila crash di tengah.
        _real_dir = os.path.realpath(BASE_DIR)
        _parent = os.path.dirname(_real_dir)
        _atomik = os.path.isdir(_real_dir) and _parent != _real_dir
        staging = os.path.join(
            _parent, ".roodyzain-panel-staging-%d-%s"
            % (os.getpid(), secrets.token_hex(3))) if _atomik \
            else os.path.join(BASE_DIR, ".staging-update")
        shutil.rmtree(staging, ignore_errors=True)
        os.makedirs(staging)
        bind = os.environ.get("RZ_PANEL_BIND", "127.0.0.1")
        host = "127.0.0.1" if bind in ("0.0.0.0", "::", "") else bind
        port = os.environ.get("RZ_PANEL_PORT", "3000")
        # Pending per jenis+token ditandai sebelum swap (JOB
        # memegang maint; spawn watchdog sesudah swap juga
        # sebelum maint dilepas Job). Script unik per spawn.
        token_update = tandai_watchdog_pending(
            "update-panel", detik=300)
        watchdog = os.path.join(
            DATA_DIR, "update-watchdog-%s.sh"
            % (token_update or "tanpa-token"))
        env_file_wd = os.environ.get(
            "RZ_PANEL_ENV", "/etc/roodyzain-panel/panel.env")
        try:
            for fn in files:
                shutil.copy2(os.path.join(src, fn),
                             os.path.join(staging, fn))
                cur = os.path.join(BASE_DIR, fn)
                if os.path.isfile(cur):
                    shutil.copy2(cur, os.path.join(backup, fn))
            if _atomik:
                for nama in os.listdir(BASE_DIR):
                    if nama in files or nama == "__pycache__" \
                            or nama.startswith(".staging"):
                        continue
                    asal = os.path.join(BASE_DIR, nama)
                    tujuan = os.path.join(staging, nama)
                    if os.path.islink(asal):
                        os.symlink(os.readlink(asal), tujuan)
                    elif os.path.isdir(asal):
                        shutil.copytree(asal, tujuan)
                    elif os.path.isfile(asal):
                        shutil.copy2(asal, tujuan)
            unit_lama_ada = os.path.isfile(unit_dest)
            if unit_lama_ada:
                shutil.copy2(unit_dest,
                             os.path.join(backup, "unit-lama.service"))
            with open(os.path.join(backup, "unit-baru.service"),
                      "w", encoding="utf-8") as f:
                f.write(unit_baru)
            # Watchdog rollback siap sebelum swap: healthz versi
            # baru harus menjawab sesudah restart; gagal =
            # file+unit lama dikembalikan, healthz versi lama
            # diverifikasi, routing --no-restart + restart sekali
            # lagi menutup bootstrap; bind dibuka HANYA bila
            # rollback itu gagal. systemctl timeout 120.
            with open(watchdog, "w") as f:
                f.write(
                    "#!/bin/bash\n"
                    + _watchdog_bash_helpers("update-panel",
                                             token_update)
                    + "APP_DIR=%s\nBACKUP_DIR=%s\n"
                      "UNIT_DEST=%s\nENV_FILE_WD=%s\n"
                      "healthz_versi() {\n"
                      "  body=$(curl -fsS --max-time 3 "
                      "\"http://%s:%s/panel/healthz\" "
                      "2>/dev/null || true)\n"
                      "  [ \"$body\" = \"ok v$1\" ]\n"
                      "}\n"
                      "sleep 15\n"
                      "for i in $(seq 1 15); do\n"
                      "  if healthz_versi %s; then "
                      "hapus_pending; exit 0; fi\n"
                      "  sleep 2\n"
                      "done\n"
                      "if ! ambil_maint; then exit 1; fi\n"
                      "if healthz_versi %s; then "
                      "hapus_pending; exit 0; fi\n"
                      "catat_wd \"update panel healthz versi baru "
                      "gagal, rollback ke backup\"\n"
                      "for fn in panel.py rzstate.py "
                      "apply-panel-routing.py install-panel.sh "
                      "roodyzain-panel.service VERSION README.md; "
                      "do\n"
                      "  [ -f \"$BACKUP_DIR/$fn\" ] && "
                      "cp \"$BACKUP_DIR/$fn\" \"$APP_DIR/$fn\"\n"
                      "done\n"
                      "if [ -f \"$BACKUP_DIR/unit-lama.service\" ]; "
                      "then cp \"$BACKUP_DIR/unit-lama.service\" "
                      "\"$UNIT_DEST\"; "
                      "else rm -f \"$UNIT_DEST\"; fi\n"
                      "timeout 120 systemctl daemon-reload "
                      "2>/dev/null || true\n"
                      "timeout 120 systemctl restart "
                      "roodyzain-panel\n"
                      "versi_lama=$(cat \"$BACKUP_DIR/VERSION\" "
                      "2>/dev/null || echo \"\")\n"
                      "rollback_ok=0\n"
                      "for i in $(seq 1 15); do\n"
                      "  if healthz_versi \"$versi_lama\"; then "
                      "rollback_ok=1; break; fi\n"
                      "  sleep 2\n"
                      "done\n"
                      "if [ \"$rollback_ok\" = \"1\" ]; then\n"
                      "  # Versi lama sehat: routing menutup bind "
                      "bootstrap, restart sekali lagi supaya "
                      "efektif di proses jalan.\n"
                      "  if timeout 300 python3 "
                      "\"$APP_DIR/apply-panel-routing.py\" "
                      "--no-restart >>\"$WDLOG\" 2>&1; then\n"
                      "    timeout 120 systemctl restart "
                      "roodyzain-panel\n"
                      "    rollback_ok=0\n"
                      "    for i in $(seq 1 15); do\n"
                      "      if healthz_versi \"$versi_lama\"; "
                      "then rollback_ok=1; break; fi\n"
                      "      sleep 2\n"
                      "    done\n"
                      "  else\n"
                      "    rollback_ok=0\n"
                      "    catat_wd \"rollback update: routing "
                      "--no-restart gagal\"\n"
                      "  fi\n"
                      "fi\n"
                      "if [ \"$rollback_ok\" != \"1\" ]; then\n"
                      "  catat_wd \"rollback update gagal, "
                      "bootstrap dibuka lagi\"\n"
                      "  python3 - \"$ENV_FILE_WD\" <<'PYEOF'\n"
                      "import os, sys\n"
                      "path = sys.argv[1]\n"
                      "try:\n"
                      "    lines = open(path).read()"
                      ".splitlines(True)\n"
                      "except OSError:\n"
                      "    lines = []\n"
                      "out, seen = [], False\n"
                      "for ln in lines:\n"
                      "    if ln.strip().startswith("
                      "'RZ_PANEL_BIND='):\n"
                      "        if not seen:\n"
                      "            out.append("
                      "'RZ_PANEL_BIND=0.0.0.0\\n')\n"
                      "            seen = True\n"
                      "    else:\n"
                      "        out.append(ln)\n"
                      "if not seen:\n"
                      "    out.append('RZ_PANEL_BIND=0.0.0.0\\n')\n"
                      "tmp = path + '.tmp-watchdog'\n"
                      "with open(tmp, 'w') as fh:\n"
                      "    fh.write(''.join(out))\n"
                      "os.chmod(tmp, 0o600)\n"
                      "os.replace(tmp, path)\n"
                      "PYEOF\n"
                      "  timeout 120 systemctl restart "
                      "roodyzain-panel\n"
                      "fi\n"
                      "hapus_pending\n"
                    % (shlex.quote(BASE_DIR), shlex.quote(backup),
                       shlex.quote(unit_dest),
                       shlex.quote(env_file_wd), host, port,
                       shlex.quote(versi_baru),
                       shlex.quote(versi_baru)))
            r = run_pg(["bash", "-n", watchdog], timeout=30)
            if r.returncode != 0:
                raise StateError("Watchdog rollback update tidak "
                                 "valid, update dibatalkan sebelum "
                                 "swap.")
        except BaseException:
            shutil.rmtree(staging, ignore_errors=True)
            hapus_watchdog_pending("update-panel", token_update)
            raise

        _sudah_tukar = [False]

        def _tukar_dir(a, b):
            """Tukar dua direktori atomik (renameat2 EXCHANGE),
            fallback mv berurutan dengan pulih bila gagal."""
            try:
                import ctypes
                libc = ctypes.CDLL(None, use_errno=True)
                r = libc.syscall(316, -100, os.fsencode(a),
                                 -100, os.fsencode(b), 2)
                if r == 0:
                    return
            except Exception:
                pass
            tmp = a + ".tukar-%d" % os.getpid()
            os.rename(a, tmp)
            try:
                os.rename(b, a)
            except BaseException:
                os.rename(tmp, a)
                raise
            os.rename(tmp, b)

        def _rollback_swap():
            if _sudah_tukar[0] and os.path.isdir(staging):
                try:
                    _tukar_dir(_real_dir, staging)
                    _sudah_tukar[0] = False
                except OSError:
                    pass
            for fn in files:
                lama = os.path.join(backup, fn)
                if os.path.isfile(lama):
                    shutil.copy2(lama, os.path.join(BASE_DIR, fn))
            lama_unit = os.path.join(backup, "unit-lama.service")
            try:
                if os.path.isfile(lama_unit):
                    shutil.copy2(lama_unit, unit_dest)
                elif os.path.isfile(unit_dest):
                    os.remove(unit_dest)
            except OSError:
                pass
            try:
                run_pg(["systemctl", "daemon-reload"], timeout=60)
            except Exception:
                pass

        # Swap: unit dulu + daemon-reload; gagal = rollback unit
        # + file (belum ada file yang ditukar). Lalu SATU SET
        # ditukar atomik sebagai direktori nyata (BASE_DIR
        # symlink ikut atomik lewat targetnya; crash di tengah
        # tidak meninggalkan campuran versi); fallback per file
        # hanya bila direktori nyata tidak bisa ditentukan.
        try:
            os.makedirs(os.path.dirname(unit_dest) or ".",
                        exist_ok=True)
            tmp_unit = unit_dest + ".tmp-panel"
            shutil.copy2(os.path.join(backup, "unit-baru.service"),
                         tmp_unit)
            os.replace(tmp_unit, unit_dest)
            r = run_pg(["systemctl", "daemon-reload"], timeout=60)
            if r.returncode != 0:
                raise StateError(
                    "daemon-reload unit panel baru gagal (rc=%d), "
                    "update di-rollback penuh." % r.returncode)
            if _atomik:
                _tukar_dir(_real_dir, staging)
                _sudah_tukar[0] = True
            else:
                for fn in files:
                    os.replace(os.path.join(staging, fn),
                               os.path.join(BASE_DIR, fn))
        except BaseException as e:
            _rollback_swap()
            shutil.rmtree(staging, ignore_errors=True)
            hapus_watchdog_pending("update-panel", token_update)
            if isinstance(e, StateError):
                raise
            raise StateError(
                "Swap update panel gagal (%s), sudah di-rollback "
                "penuh ke versi lama." % e)
        shutil.rmtree(staging, ignore_errors=True)
        # Watchdog spawn dicek (poll singkat + fallback tanpa
        # scope) sebelum maint Job dilepas. Spawn gagal total =
        # rollback swap saat itu juga + pending dihapus
        # pemiliknya, jangan tinggalkan versi baru tanpa
        # watchdog rollback.
        if not _spawn_watchdog(["bash", watchdog],
                               "update-watchdog"):
            _rollback_swap()
            hapus_watchdog_pending("update-panel", token_update)
            raise StateError(
                "Watchdog rollback update gagal dijalankan — "
                "update di-rollback penuh ke versi lama saat itu "
                "juga.")
        # Backup update lama tidak menumpuk: simpan 3 terbaru,
        # backup aktif watchdog ini tidak pernah ter-prune.
        try:
            lama = sorted(
                d for d in os.listdir(DATA_DIR)
                if d.startswith("backup-panel-"))
            nama_aktif = os.path.basename(backup)
            lain = [d for d in lama if d != nama_aktif]
            for d in lain[:-2] if len(lain) > 2 else []:
                shutil.rmtree(os.path.join(DATA_DIR, d),
                              ignore_errors=True)
        except OSError:
            pass
        # Restart diserahkan ke Job sesudah log tertulis.
        return (("Panel diperbarui ke v%s, backup lama di %s. "
                 "Panel restart sebentar; healthz versi diverifikasi, "
                 "gagal = rollback otomatis." % (versi_baru, backup)),
                True)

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
        # Backup di tengah instalasi/restore membaca state
        # setengah tertimpa: tolak, jangan beri file yang dikira
        # backup utuh.
        with maint_guard("Unduh backup"):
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
            if not _versi_tuple(latest):
                msg = "Versi di repo tidak valid formatnya."
            elif _versi_tuple(latest) > _versi_tuple(VERSION):
                msg = ("Ada versi baru v%s (sekarang v%s). Update "
                       "lewat install-panel.sh ulang."
                       % (latest, VERSION))
            else:
                msg = "Panel sudah versi terbaru (v%s)." % VERSION
        except Exception:
            pass
        self.redirect("/panel/pengaturan?msg=" + urllib.parse.quote(msg))

    def installer_page(self, sid, flash=""):
        # Reinstall: domain yang sudah terpasang diisi duluan,
        # jangan sampai salah ketik domain baru tanpa sadar.
        domain_awal = STATE._read("domain")
        if not valid_domain(domain_awal):
            domain_awal = INSTALLER.domain or ""
        body = """
<h2>Start Installation</h2>
<section class="card">
<p class="mut">Pasang bahan ROODYZAIN (HAProxy, Nginx, Xray, SlowDNS,
tanpa menu terminal) langsung dari panel. Cukup isi domain utama;
nameserver SlowDNS/DNSTT/Surya diatur sesudah instalasi di menu
SlowDNS &gt; Edit Nameserver. Domain harus sudah mengarah ke VPS ini.
Firewall/security group provider wajib membuka TCP 80+443 dan UDP 53.</p>
<form method="post" action="/panel/installer/start">%s
<label>Domain utama</label>
<input name="domain" placeholder="id.contoh.web.id" value="%s" required>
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
var offset=0,gagalPoll=0,logEl=document.getElementById('log'),
    stEl=document.getElementById('status'),
    bnEl=document.getElementById('banner');
function poll(){
 fetch('/panel/installer/log?offset='+offset)
  .then(function(r){if(!r.ok)throw new Error(r.status);return r.json()})
  .then(function(d){
   if(d.log){if(offset===0||d.offset<offset)logEl.textContent='';
     logEl.textContent+=d.log;logEl.scrollTop=logEl.scrollHeight;}
   offset=d.offset;
   var hasil=d.final||'';
   stEl.textContent=d.running?'Instalasi berjalan...'
     :(hasil?'Selesai: '+hasil:'');
   if(hasil){
     bnEl.style.display='block';
     if(hasil.indexOf('gagal')===0){
       bnEl.textContent='❌ INSTALASI GAGAL';
       bnEl.style.color='#e5484d';
     }else if(hasil.indexOf('catatan')>=0){
       bnEl.textContent='⚠️ INSTALASI SELESAI DENGAN CATATAN';
       bnEl.style.color='#f5a524';
     }else{
       bnEl.textContent='✅ INSTALASI SELESAI';
       bnEl.style.color='#30a46c';
     }
     bnEl.scrollIntoView({behavior:'smooth',block:'center'});
   }
   if(d.running)setTimeout(poll,1500);
  }).catch(function(){gagalPoll++;
   if(gagalPoll>=3)stEl.textContent='Log tidak menjawab: panel mungkin '
    +'sudah pindah ke https://<domain>/panel/ sesudah instalasi '
    +'selesai (port bootstrap ditutup). Buka alamat domain itu.';
   setTimeout(poll,3000);});
}
poll();
</script>""" % (csrf_field(sid), esc(domain_awal),
               "disabled" if INSTALLER.running else "",
               "Instalasi berjalan..." if INSTALLER.running
               else "Start Installation")
        self.send_html(page("Installer", body, "pengaturan", flash))


def main():
    bind = os.environ.get("RZ_PANEL_BIND", "127.0.0.1").strip() \
        or "127.0.0.1"
    try:
        port = int(os.environ.get("RZ_PANEL_PORT", "3000"))
        if not 1 <= port <= 65535:
            raise ValueError
    except ValueError:
        raise SystemExit("RZ_PANEL_PORT tidak valid: %r"
                         % os.environ.get("RZ_PANEL_PORT"))
    # Pulihkan/turunkan marker + template UDPGW lama di latar
    # lewat jalur terkunci: badge dan port tidak menunggu login
    # pertama sesudah update panel.
    threading.Thread(target=perbaiki_marker_bahan,
                     daemon=True).start()
    threading.Thread(target=reconcile_marker_berjalan,
                     daemon=True).start()
    threading.Thread(target=_update_watcher, daemon=True).start()
    threading.Thread(target=_scheduler, daemon=True).start()
    ThreadingHTTPServer.daemon_threads = True
    server = ThreadingHTTPServer((bind, port), Handler)
    print("ROODYZAIN Panel v%s di http://%s:%d/panel/"
          % (VERSION, bind, port), flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
