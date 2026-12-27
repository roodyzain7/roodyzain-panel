#!/usr/bin/env python3
"""rzstate — baca/tulis state akun ROODYZAIN yang sama dengan menu terminal.

State (konvensi rzlib):
  domain      : <state>/domain
  config Xray : <state>/config.json, marker // __RZ_CLIENTS__ per inbound
  DB akun     : <state>/<proto>/.<proto>.db  "### <user> <exp> <id>"
  Limit IP    : <state>/limitip.db "<user> <batas>" (0=bebas, absen=default)
Config TIDAK pernah ditulis ulang dengan json.dumps (marker hilang);
client disisipkan/dihapus tekstual sebelum marker, pola sama rzlib,
dengan lock flock + tulis atomik + validasi JSON hasil edit.
"""
import base64
import contextlib
import fcntl
import json
import os
import re
import secrets
import signal
import string
import subprocess
import tempfile
import uuid
from datetime import date, timedelta

MARKER = "// __RZ_CLIENTS__"
PROTOS = ("vless", "vmess", "trojan", "shadowsocks", "hysteria2", "ssh")
XRAY_PROTOS = ("vless", "vmess", "trojan", "shadowsocks")
SS_METHOD = "aes-128-gcm"
# Semua inbound protokol (sinkron client ke semuanya yang ada di config).
PROTO_INBOUNDS = {
    "vless": ["vless-ws", "vless-grpc", "vless-slowdns", "vless-ws-slowdns", "vless-dnstt",
              "vless-httpupgrade", "vless-xhttp"],
    "vmess": ["vmess-ws", "vmess-grpc", "vmess-slowdns", "vmess-ws-slowdns",
              "vmess-httpupgrade", "vmess-xhttp"],
    "trojan": ["trojan-ws", "trojan-grpc", "trojan-slowdns", "trojan-ws-slowdns",
               "trojan-httpupgrade", "trojan-xhttp"],
    "shadowsocks": ["ss-ws", "ss-grpc"],
}
# Mirror WS: ws-proxy (PROXY protocol dari nginx) + ws-slowdns (khusus
# SlowDNS 1FTunnel, TANPA PROXY protocol — stream SlowDNS masuk polos).
WS_MIRROR = {"vless-ws": ("vless-ws-proxy", "vless-ws-slowdns"),
             "vmess-ws": ("vmess-ws-proxy", "vmess-ws-slowdns"),
             "trojan-ws": ("trojan-ws-proxy", "trojan-ws-slowdns"),
             "ss-ws": ("ss-ws-proxy",)}
USER_RE = re.compile(r"^[a-z0-9_-]{1,32}$")
DOMAIN_RE = re.compile(
    r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")


def valid_domain(domain):
    """Domain sah dan BUKAN IP literal (1.2.3.4 lolos DOMAIN_RE
    padahal sertifikat/NS untuk IP pasti gagal — audit panel)."""
    domain = (domain or "").strip().lower()
    if not DOMAIN_RE.match(domain):
        return False
    labels = domain.split(".")
    if all(x.isdigit() for x in labels):
        return False
    if labels[-1].isdigit():
        return False
    return True


def run_pg(args, timeout=30, input_text=None):
    """subprocess utf-8/errors=replace; timeout membunuh SELURUH
    process group (anak-cucu tidak tertinggal jalan sendiri)."""
    proc = subprocess.Popen(
        args, stdin=subprocess.PIPE if input_text is not None
        else subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, encoding="utf-8", errors="replace",
        start_new_session=True)
    try:
        out, err = proc.communicate(input=input_text, timeout=timeout)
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


class StateError(Exception):
    pass


class RzState:
    def __init__(self, state_dir=None, mock=False):
        self.dir = state_dir or os.environ.get("RZ_XRAY_DIR", "/etc/xray")
        self.config = os.environ.get(
            "RZ_XRAY_CONFIG", os.path.join(self.dir, "config.json"))
        # Mock: jangan sentuh user sistem / systemctl (tes lokal).
        self.mock = mock or os.environ.get("RZ_PANEL_MOCK") == "1"

    # ---------- file dasar ----------
    def _read(self, name, default=""):
        try:
            with open(os.path.join(self.dir, name)) as f:
                return f.read().strip()
        except OSError:
            return default

    def domain(self):
        return self._read("domain") or "belum-diatur"

    def set_domain(self, domain):
        domain = domain.strip().lower()
        if not valid_domain(domain):
            raise StateError("Format domain tidak valid "
                             "(IP literal tidak boleh).")
        os.makedirs(self.dir, exist_ok=True)
        self._atomic_write(os.path.join(self.dir, "domain"), domain + "\n")

    def db_file(self, proto):
        if proto == "hysteria2":
            return os.path.join(self.dir, "hysteria2", ".hysteria.db")
        return os.path.join(self.dir, proto, ".%s.db" % proto)

    def _atomic_write(self, path, text):
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or ".",
                                   prefix=".rz-panel-")
        try:
            with os.fdopen(fd, "w") as f:
                f.write(text)
                f.flush()
                os.fsync(f.fileno())
            try:
                os.chmod(tmp, os.stat(path).st_mode & 0o7777)
            except OSError:
                pass
            os.replace(tmp, path)
            # Fsync folder supaya rename ikut awet sesudah mati
            # listrik/reboot paksa di tengah reinstall.
            try:
                dfd = os.open(os.path.dirname(path) or ".",
                              os.O_RDONLY)
                try:
                    os.fsync(dfd)
                finally:
                    os.close(dfd)
            except OSError:
                pass
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    # ---------- DB akun ----------
    @contextlib.contextmanager
    def _db_locked(self):
        """Flock DB akun yang sama dengan terminal:
        <state>/.rz-db.lock (/etc/xray/.rz-db.lock). Semua
        baca-ubah-tulis DB akun/limitip/quota panel dipegang lock
        ini supaya panel vs terminal (exp/limitip dari cron/menu)
        tidak saling menimpa baris yang baru ditulis. Tulisnya
        sendiri atomik (_atomic_write), lock menutup race
        read-modify-write antar proses."""
        os.makedirs(self.dir, exist_ok=True)
        lock_path = os.path.join(self.dir, ".rz-db.lock")
        with open(lock_path, "a+") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            yield

    def accounts(self, proto=None):
        out = []
        for p in ([proto] if proto else PROTOS):
            try:
                lines = open(self.db_file(p)).read().splitlines()
            except OSError:
                lines = []
            for ln in lines:
                m = re.match(r"^###\s+(\S+)\s+(\S+)\s+(\S+)\s*$", ln)
                if m:
                    out.append({"proto": p, "user": m.group(1),
                                "exp": m.group(2), "id": m.group(3)})
        return out

    def get_account(self, proto, user):
        for a in self.accounts(proto):
            if a["user"] == user:
                return a
        return None

    def _db_add(self, proto, user, exp, cid):
        with self._db_locked():
            path = self.db_file(proto)
            rows = [a for a in self.accounts(proto)
                    if a["user"] != user]
            rows.append({"user": user, "exp": exp, "id": cid})
            self._atomic_write(path, "".join(
                "### %s %s %s\n" % (a["user"], a["exp"], a["id"])
                for a in rows))

    def _db_del(self, proto, user):
        with self._db_locked():
            rows = [a for a in self.accounts(proto)
                    if a["user"] != user]
            self._atomic_write(self.db_file(proto), "".join(
                "### %s %s %s\n" % (a["user"], a["exp"], a["id"])
                for a in rows))

    def _db_set_exp(self, proto, user, exp):
        with self._db_locked():
            rows = self.accounts(proto)
            found = False
            for a in rows:
                if a["user"] == user:
                    a["exp"] = exp
                    found = True
            if not found:
                raise StateError("Akun tidak ditemukan.")
            self._atomic_write(self.db_file(proto), "".join(
                "### %s %s %s\n" % (a["user"], a["exp"], a["id"])
                for a in rows))

    # ---------- limit IP ----------
    def limit_ip_default(self):
        m = re.search(r"^IP_LIMIT=([0-9]+)", self._read("limitip.conf"),
                      re.M)
        return int(m.group(1)) if m else 2

    def limit_ip_get(self, user):
        for ln in self._read("limitip.db").splitlines():
            parts = ln.split()
            if len(parts) == 2 and parts[0] == user and parts[1].isdigit():
                return int(parts[1])
        return self.limit_ip_default()

    def limit_ip_set(self, user, limit):
        with self._db_locked():
            rows = []
            for ln in self._read("limitip.db").splitlines():
                parts = ln.split()
                if len(parts) == 2 and parts[0] != user:
                    rows.append(ln)
            rows.append("%s %d" % (user, limit))
            self._atomic_write(os.path.join(self.dir, "limitip.db"),
                               "\n".join(rows) + "\n")

    def limit_ip_del(self, user):
        with self._db_locked():
            rows = [ln for ln in self._read("limitip.db").splitlines()
                    if ln.split()[:1] != [user]]
            self._atomic_write(os.path.join(self.dir, "limitip.db"),
                               ("\n".join(rows) + "\n") if rows else "")

    # ---------- config Xray (tekstual, pola rzlib) ----------
    def _config_text(self):
        try:
            with open(self.config) as f:
                return f.read()
        except OSError:
            raise StateError("Config Xray tidak ditemukan: %s" % self.config)

    def has_tag(self, text, tag):
        return re.search(r'"tag"\s*:\s*"%s"' % re.escape(tag), text) is not None

    def _validate(self, text):
        stripped = "\n".join(
            ln for ln in text.splitlines()
            if not ln.strip().startswith("//")
            and not ln.strip().startswith("###"))
        try:
            json.loads(stripped)
        except ValueError as e:
            raise StateError("Hasil edit config bukan JSON valid: %s" % e)

    def _inbound_bounds(self, text, tag):
        """(awal, akhir) wilayah inbound `tag`: dari tag-nya sampai
        tag inbound berikutnya. Marker/client di luar wilayah ini
        milik inbound lain — tidak boleh ikut terbaca/teredit
        (dulu marker dicari sampai akhir file: inbound tanpa marker
        menyisipkan client ke inbound sesudahnya)."""
        m = re.search(r'"tag"\s*:\s*"%s"' % re.escape(tag), text)
        if not m:
            return None
        nxt = re.search(r'"tag"\s*:', text[m.end():])
        end = m.end() + nxt.start() if nxt else len(text)
        return m.start(), end

    def _clients_span(self, text, tag):
        """(lb, mi, rb) posisi [ clients, marker, ] di inbound `tag`
        saja, atau None bila tag/marker/array tidak ada di inbound
        itu sendiri."""
        b = self._inbound_bounds(text, tag)
        if not b:
            return None
        start, end = b
        mi = text.find(MARKER, start, end)
        if mi < 0:
            return None
        lb = text.rfind("[", start, mi)
        rb = text.find("]", mi, end)
        if lb < 0 or rb < 0:
            return None
        return lb, mi, rb

    def client_in_inbound(self, text, tag, cid):
        """Client ada di clients inbound `tag` ini (bukan substring
        global: id yang cuma ada di inbound lain tidak dihitung)."""
        span = self._clients_span(text, tag)
        if not span:
            return False
        lb, mi, rb = span
        return cid in text[lb + 1:rb]

    def _add_one(self, text, tag, client_json):
        if not self.has_tag(text, tag):
            raise StateError("Inbound '%s' tidak ditemukan." % tag)
        span = self._clients_span(text, tag)
        if not span:
            raise StateError("Marker tidak ditemukan di inbound '%s'."
                             % tag)
        lb, mi, rb = span
        head, tail = text[:mi], text[mi:]
        if head[lb + 1:].strip() == "":
            new_head = head + client_json + "\n  "
        else:
            h = head.rstrip()
            if not h.endswith(","):
                h += ","
            new_head = h + "\n  " + client_json + "\n  "
        return new_head + tail

    def _del_one(self, text, tag, cid):
        span = self._clients_span(text, tag)
        if not span:
            return text, 0
        lb, mi, rb = span
        seg = text[lb + 1:rb]
        pat = re.compile(r'\{[^{}]*"(?:id|password)"\s*:\s*"%s"[^{}]*\},?\s*'
                         % re.escape(cid))
        new_seg, n = pat.subn("", seg)
        if n == 0:
            return text, 0
        new_seg = re.sub(r",\s*,", ",", new_seg)
        new_seg = re.sub(r",(\s*" + re.escape(MARKER) + r")", r"\1", new_seg)
        new_seg = new_seg.rstrip()
        if new_seg.endswith(","):
            new_seg = new_seg[:-1]
        new_seg += "\n  "
        return text[:lb + 1] + new_seg + text[rb:], n

    def _locked_config_edit(self, fn):
        os.makedirs(os.path.dirname(self.config) or ".", exist_ok=True)
        lock_path = os.path.join(os.path.dirname(self.config) or ".",
                                 ".rz-config.lock")
        with open(lock_path, "a+") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            text = self._config_text()
            new_text = fn(text)
            if new_text != text:
                self._validate(new_text)
                self._atomic_write(self.config, new_text)
            return new_text

    @staticmethod
    def client_json(proto, user, cid):
        if proto in ("vless", "vmess"):
            return '{"id":"%s","email":"%s"}' % (cid, user)
        if proto == "shadowsocks":
            return ('{"method":"%s","password":"%s","email":"%s"}'
                    % (SS_METHOD, cid, user))
        return '{"password":"%s","email":"%s"}' % (cid, user)

    def proto_tags(self, text, proto):
        """Semua tag inbound protokol (+mirror WS) yang ada di config."""
        tags = []
        for t in PROTO_INBOUNDS[proto]:
            if self.has_tag(text, t):
                tags.append(t)
                for mirror in WS_MIRROR.get(t, ()):
                    if mirror not in tags and self.has_tag(text, mirror):
                        tags.append(mirror)
        return tags

    def xray_add_account(self, proto, user, cid, only_tags=None):
        """Sisip client ke inbound protokol yang ada (+mirror WS),
        atau hanya `only_tags` (sinkron sebagian). Satu edit atomik:
        gagal di tengah = config tidak berubah."""
        client = self.client_json(proto, user, cid)

        def fn(text):
            tags = self.proto_tags(text, proto)
            if only_tags is not None:
                tags = [t for t in tags if t in only_tags]
            if not tags:
                raise StateError(
                    "Tidak ada inbound %s di config — bahan belum terinstall?"
                    % proto)
            for tag in tags:
                if not self.client_in_inbound(text, tag, cid):
                    text = self._add_one(text, tag, client)
            return text
        self._locked_config_edit(fn)

    @staticmethod
    def _ssh_shell_akun(shell):
        """Shell akun SSH panel/terminal: nologin/false. Shell
        login biasa berarti user itu bukan akun jualan."""
        return os.path.basename(shell or "") in ("nologin", "false")

    def _sync_ssh_account(self, a):
        """Pastikan user sistem SSH akun DB ada. Return True bila
        baru dibuat ulang. User sistem bawaan (uid<1000/root) tidak
        pernah disentuh — DB restore berisi nama itu = gagal jujur,
        bukan chage/password akun sistem."""
        if self.mock:
            return False
        import pwd
        try:
            pw = pwd.getpwnam(a["user"])
        except KeyError:
            pw = None
        if pw is not None:
            if pw.pw_uid < 1000:
                raise StateError(
                    "nama bentrok user sistem (uid %d), tidak disentuh"
                    % pw.pw_uid)
            if not self._ssh_shell_akun(pw.pw_shell):
                # User login biasa (mis. user bawaan provider)
                # bukan akun SSH panel: chage/password-nya tidak
                # boleh diubah, output password DB juga tidak akan
                # cocok. Gagal jujur, jangan sukses palsu.
                raise StateError(
                    "nama bentrok user login biasa (shell %s), "
                    "tidak disentuh" % pw.pw_shell)
            # Sudah ada: samakan tanggal expired saja, password yang
            # mungkin sudah diganti pemilik tidak ditimpa DB lama.
            r = run_pg(["chage", "-E", a["exp"], a["user"]], timeout=15)
            if r.returncode != 0:
                raise StateError("chage gagal (rc=%d)" % r.returncode)
            return False
        if not (1 <= len(a["id"]) <= 32):
            raise StateError("password SSH di DB tidak valid")
        self._ssh_create_system(a["user"], a["id"], a["exp"])
        return True

    def _sync_hy2_account(self, a):
        """Pastikan akun Hysteria2 DB ada di auth.userpass config.
        Return True bila baru disisipkan/diperbaiki. Config hilang
        = gagal (dulu akun hy2 hilang diam-diam sesudah reinstall,
        panel tetap bilang sukses)."""
        cfg = self._hy2_config()
        if not os.path.isfile(cfg):
            raise StateError("config Hysteria2 tidak ditemukan: %s" % cfg)
        try:
            import yaml
        except ImportError:
            raise StateError("PyYAML tidak tersedia (python3-yaml).")
        with open(cfg) as f:
            data = yaml.safe_load(f) or {}
        auth = data.get("auth") if isinstance(data, dict) else None
        up = auth.get("userpass") if isinstance(auth, dict) else None
        if isinstance(up, dict) and str(up.get(a["user"], "")) == a["id"]:
            return False
        self._hy2_cfg("add", a["user"], a["id"])
        return True

    def _hy2_restart_verified(self):
        if self.mock:
            return True
        try:
            r = run_pg(["systemctl", "restart", "hysteria2"], timeout=30)
            if r.returncode != 0:
                return False
            for _ in range(5):
                r = run_pg(["systemctl", "is-active", "hysteria2"],
                           timeout=5)
                if r.stdout.strip() == "active":
                    return True
                import time as _t
                _t.sleep(1)
        except (OSError, subprocess.TimeoutExpired):
            return False
        return False

    def sync_accounts_to_config(self):
        """Sisip ulang akun DB yang hilang sesudah Start Installation
        ulang / restore (config Xray tertimpa template, user sistem
        SSH terhapus, userpass Hysteria2 tertimpa).

        Cek PER INBOUND (id di inbound lain tidak menutupi inbound
        yang kosong), satu akun gagal tidak menghentikan sisanya,
        xray (dan hysteria2 bila ada akunnya) diverifikasi active.
        Akun expired TIDAK dihidupkan lagi. Return laporan
        {synced, ok, skipped_expired, failed, xray_active, complete}
        — complete False = BELUM LENGKAP, jangan diklaim sukses."""
        report = {"synced": 0, "ok": 0, "skipped_expired": 0,
                  "failed": [], "xray_active": False, "complete": False}
        try:
            cfg = self._config_text()
        except Exception as e:
            report["failed"].append("config: %s" % e)
            return report
        today = date.today()
        ada_hy2 = False
        for a in self.accounts():
            try:
                try:
                    exp = date.fromisoformat(a["exp"])
                except ValueError:
                    raise StateError("tanggal exp tidak valid: %s"
                                     % a["exp"])
                if exp < today:
                    report["skipped_expired"] += 1
                    continue
                if a["proto"] == "ssh":
                    if self._sync_ssh_account(a):
                        report["synced"] += 1
                    else:
                        report["ok"] += 1
                    continue
                if a["proto"] == "hysteria2":
                    ada_hy2 = True
                    if self._sync_hy2_account(a):
                        report["synced"] += 1
                    else:
                        report["ok"] += 1
                    continue
                if a["proto"] not in XRAY_PROTOS:
                    continue
                cfg = self._config_text()
                tags = self.proto_tags(cfg, a["proto"])
                if not tags:
                    raise StateError("tidak ada inbound %s" % a["proto"])
                missing = [t for t in tags
                           if not self.client_in_inbound(cfg, t, a["id"])]
                if missing:
                    self.xray_add_account(a["proto"], a["user"],
                                          a["id"], only_tags=missing)
                    cfg = self._config_text()
                    still = [t for t in tags
                             if not self.client_in_inbound(
                                 cfg, t, a["id"])]
                    if still:
                        raise StateError(
                            "masih hilang di inbound %s"
                            % ", ".join(still))
                    report["synced"] += 1
                else:
                    report["ok"] += 1
            except Exception as e:
                report["failed"].append("%s/%s: %s"
                                        % (a["proto"], a["user"], e))
        report["xray_active"] = self.xray_restart()
        if not report["xray_active"]:
            report["failed"].append("xray tidak active sesudah restart")
        if ada_hy2 and not self._hy2_restart_verified():
            report["failed"].append(
                "hysteria2 tidak active sesudah restart")
        report["complete"] = not report["failed"]
        return report

    def xray_del_account(self, proto, cid):
        def fn(text):
            for tag in PROTO_INBOUNDS[proto] + [m for v in WS_MIRROR.values() for m in v]:
                if self.has_tag(text, tag):
                    text, _ = self._del_one(text, tag, cid)
            return text
        try:
            self._locked_config_edit(fn)
        except StateError:
            if not self.mock:
                raise

    def xray_restart(self):
        """Restart xray + verifikasi active. Return True bila active
        (mock selalu True), False bila gagal/tidak active."""
        if self.mock:
            return True
        try:
            r = run_pg(["systemctl", "restart", "xray"], timeout=30)
            if r.returncode != 0:
                return False
            for _ in range(5):
                r = run_pg(["systemctl", "is-active", "xray"], timeout=5)
                if r.stdout.strip() == "active":
                    return True
                import time as _t
                _t.sleep(1)
        except (OSError, subprocess.TimeoutExpired):
            return False
        return False

    # ---------- buat / hapus / renew ----------
    def create_account(self, proto, user, days, limit_ip=None, password=""):
        """Urutan sama menu terminal: User -> Masa aktif -> Limit IP.
        limit_ip None = default, 0 = bebas."""
        if proto not in PROTOS:
            raise StateError("Protokol tidak dikenal.")
        user = (user or "").strip().lower()
        if not USER_RE.match(user):
            raise StateError("Username hanya a-z 0-9 _ - , maks 32 karakter.")
        if not (1 <= int(days) <= 3650):
            raise StateError("Masa aktif harus 1-3650 hari.")
        if self.get_account(proto, user):
            raise StateError("Akun %s '%s' sudah ada." % (proto, user))
        exp = (date.today() + timedelta(days=int(days))).isoformat()
        if limit_ip is None or limit_ip == "":
            limit_ip = self.limit_ip_default()
        limit_ip = int(limit_ip)
        if not (0 <= limit_ip <= 100):
            raise StateError("Limit IP harus 0-100 (0 = bebas).")

        if proto == "hysteria2":
            cid = password or "".join(secrets.choice(
                string.ascii_letters + string.digits) for _ in range(16))
            if not (1 <= len(cid) <= 64) or any(c.isspace() for c in cid):
                raise StateError("Password Hysteria2 1-64 karakter tanpa spasi.")
            self._hy2_cfg("add", user, cid)
            try:
                self._db_add(proto, user, exp, cid)
            except BaseException:
                self._hy2_cfg("del", user)
                raise
            if not self._hy2_restart():
                raise StateError(
                    "Akun Hysteria2 tersimpan, tapi service hysteria2 "
                    "tidak active sesudah restart — perbaiki service "
                    "dulu, akun tidak perlu dibuat ulang.")
        elif proto == "ssh":
            cid = password or ""
            if not (1 <= len(cid) <= 32):
                raise StateError("Password SSH 1-32 karakter.")
            self._ssh_create_system(user, cid, exp)
            try:
                self._db_add(proto, user, exp, cid)
                self.limit_ip_set(user, limit_ip)
            except BaseException:
                self._ssh_delete_system(user)
                raise
        else:
            # Trojan baru passwordnya UUID; Shadowsocks password acak
            # 16 karakter (sama menu terminal).
            cid = ("".join(secrets.choice(
                string.ascii_letters + string.digits) for _ in range(16))
                if proto == "shadowsocks" else str(uuid.uuid4()))
            self.xray_add_account(proto, user, cid)
            try:
                self._db_add(proto, user, exp, cid)
                self.limit_ip_set(user, limit_ip)
            except BaseException:
                self.xray_del_account(proto, cid)
                raise
            if not self.xray_restart():
                raise StateError(
                    "Akun tersimpan di DB+config, tapi xray tidak "
                    "active sesudah restart — perbaiki xray dulu, "
                    "akun tidak perlu dibuat ulang.")
        return self.get_account(proto, user)

    def delete_account(self, proto, user):
        acc = self.get_account(proto, user)
        if not acc:
            raise StateError("Akun tidak ditemukan.")
        if proto == "ssh":
            self._ssh_delete_system(user)
        elif proto == "hysteria2":
            self._hy2_cfg("del", user)
        else:
            self.xray_del_account(proto, acc["id"])
        self._db_del(proto, user)
        self.limit_ip_del(user)
        if proto == "hysteria2":
            if not self._hy2_restart():
                raise StateError(
                    "Akun terhapus, tapi hysteria2 tidak active "
                    "sesudah restart — periksa service hysteria2.")
        elif proto != "ssh":
            if not self.xray_restart():
                raise StateError(
                    "Akun terhapus, tapi xray tidak active sesudah "
                    "restart — periksa service xray.")

    def renew_account(self, proto, user, days):
        acc = self.get_account(proto, user)
        if not acc:
            raise StateError("Akun tidak ditemukan.")
        if not (1 <= int(days) <= 3650):
            raise StateError("Tambah masa aktif harus 1-3650 hari.")
        try:
            base = max(date.fromisoformat(acc["exp"]), date.today())
        except ValueError:
            base = date.today()
        exp = (base + timedelta(days=int(days))).isoformat()
        self._db_set_exp(proto, user, exp)
        if proto == "ssh" and not self.mock:
            r = run_pg(["chage", "-E", exp, user], timeout=15)
            if r.returncode != 0:
                raise StateError(
                    "Expired DB tersimpan, tapi chage user sistem "
                    "gagal (rc=%d) — user SSH bisa tetap expired."
                    % r.returncode)
        return self.get_account(proto, user)


    # ---------- Hysteria2 (config YAML auth.userpass) ----------
    def _hy2_config(self):
        return os.environ.get("RZ_HYSTERIA_CONFIG",
                              "/etc/hysteria2/config.yaml")

    def _hy2_cfg(self, op, user, password=""):
        if self.mock and not os.path.isfile(self._hy2_config()):
            return
        try:
            import yaml
        except ImportError:
            raise StateError("PyYAML tidak tersedia (python3-yaml).")
        cfg = self._hy2_config()
        try:
            with open(cfg) as f:
                data = yaml.safe_load(f) or {}
        except OSError:
            raise StateError("Config Hysteria2 tidak ditemukan: %s" % cfg)
        auth = data.setdefault("auth", {})
        if not isinstance(auth, dict):
            raise StateError("Bagian auth config Hysteria2 rusak.")
        up = auth.setdefault("userpass", {})
        if not isinstance(up, dict):
            raise StateError("auth.userpass config Hysteria2 rusak.")
        if op == "add":
            auth["type"] = "userpass"
            up[user] = password
        elif op == "del":
            up.pop(user, None)
        self._atomic_write(cfg, yaml.safe_dump(
            data, sort_keys=False, default_flow_style=False,
            allow_unicode=True))

    def _hy2_restart(self):
        """Restart hysteria2 eksplisit + verifikasi active."""
        return self._hy2_restart_verified()

    # ---------- trial 1 hari ----------
    def create_trial(self):
        """Trial sekali klik: VLESS 1 hari, limit IP 3."""
        for _ in range(20):
            user = "trial" + secrets.token_hex(2)
            if not self.get_account("vless", user):
                return self.create_account("vless", user, 1, 3)
        raise StateError("Gagal membuat nama trial unik.")

    # ---------- kuota / limit default (Features) ----------
    def quota_list(self):
        out = {}
        for ln in self._read("quota.db").splitlines():
            parts = ln.split()
            if len(parts) == 2 and parts[1].isdigit():
                out[parts[0]] = int(parts[1])
        return out

    def quota_set(self, user, gb):
        user = (user or "").strip().lower()
        if not USER_RE.match(user):
            raise StateError("Username tidak valid.")
        gb = int(gb)
        if not (0 <= gb <= 100000):
            raise StateError("Kuota harus 0-100000 GB.")
        with self._db_locked():
            rows = ["%s %d" % (u, g)
                    for u, g in self.quota_list().items()
                    if u != user]
            rows.append("%s %d" % (user, gb))
            self._atomic_write(os.path.join(self.dir, "quota.db"),
                               "\n".join(rows) + "\n")

    def limit_ip_set_default(self, limit):
        limit = int(limit)
        if not (0 <= limit <= 100):
            raise StateError("Limit IP default harus 0-100.")
        with self._db_locked():
            text = self._read("limitip.conf")
            if re.search(r"^IP_LIMIT=", text, re.M):
                text = re.sub(r"^IP_LIMIT=.*$", "IP_LIMIT=%d" % limit,
                              text, flags=re.M)
            else:
                text = (text + "\n" if text else "") + \
                    "IP_LIMIT=%d\n" % limit
            if not text.endswith("\n"):
                text += "\n"
            self._atomic_write(os.path.join(self.dir, "limitip.conf"),
                               text)

    def _ssh_create_system(self, user, password, exp):
        if self.mock:
            return
        r = run_pg(
            ["useradd", "-M", "-s", "/usr/sbin/nologin", "-e", exp, user],
            timeout=15)
        if r.returncode != 0:
            raise StateError("Gagal membuat user sistem '%s'." % user)
        r = run_pg(["chpasswd"], timeout=15,
                   input_text="%s:%s\n" % (user, password))
        if r.returncode != 0:
            run_pg(["userdel", "-f", user], timeout=15)
            raise StateError("Gagal mengatur password SSH.")

    def _ssh_delete_system(self, user):
        if self.mock:
            return
        run_pg(["userdel", "-f", user], timeout=15)

    # ---------- SlowDNS / output ----------
    def _unit_path(self, env_name, filename):
        return os.environ.get(env_name) or os.path.join(
            os.environ.get("RZ_SYSTEMD_DIR", "/etc/systemd/system"),
            filename)

    @staticmethod
    def _loopback_unit_ok(path):
        """Unit loopback ada DAN binary ExecStart-nya ada+executable.
        Unit tertinggal sesudah reinstall tapi binary terhapus =
        loopback tidak ada, output HC/Surya tidak boleh tampil."""
        try:
            text = open(path, encoding="utf-8", errors="replace").read()
        except OSError:
            return False
        m = re.search(r"(?m)^ExecStart=\s*(\S+)", text)
        if not m:
            return False
        binary = m.group(1).strip("\"'").lstrip("-+!@:")
        if "$" in binary or not binary.startswith("/"):
            return True  # tidak bisa dipastikan dari sini
        return os.path.isfile(binary) and os.access(binary, os.X_OK)

    def slowdns_info(self):
        """Baca domain+pubkey SlowDNS (HC + Surya + 1FTunnel + DNSTT).

        hc_loopback/surya_loopback True hanya bila SEMUA rantai ada:
        forward di unit binary kita (-hc-forward ...:5301 /
        -dnstt-forward ...:5302) DAN unit loopback + binarynya.
        Domain+pubkey saja (file state bahan fresh / sisa reinstall)
        tidak cukup — binary tertutup HC/Surya tidak dibundel bahan,
        outputnya pasti tidak connect dari HP.
        dnstt_domain (DNSTT DeemXray) hanya terisi bila pasangan
        -dnstt-domain/-dnstt-forward ...:5353 ada di unit DAN
        inbound vless-dnstt ada di config Xray; file dnstt-domain
        saja (sisa reinstall / domain basi) tidak cukup — forward
        tanpa inbound = 5353 tidak listen, outputnya jalur mati."""
        svc = ""
        for p in (self._unit_path("RZ_SLOWDNS_1FT_SERVICE",
                                  "slowdns-1ftunnel.service"),):
            try:
                svc = open(p).read()
            except OSError:
                pass
        m = re.search(r"-xray-domain\s+(\S+)", svc)
        x1ft = m.group(1) if m else self._read("slowdns-x1ft-domain")
        m = re.search(r"-hc-domain\s+(\S+)", svc)
        hc = m.group(1) if m else self._read("slowdns-domain")
        m = re.search(r"-dnstt-forward\s+\S+\s+(\S+)\s+127\.0\.0\.1:2222", svc)
        ns1ft = m.group(1) if m else self._read("slowdns-ns1ft-domain")
        # Pasangan -dnstt-domain/-dnstt-forward yang bersebelahan
        # di unit binary kita: Surya :5302, DNSTT DeemXray :5353
        # (SSH 1FTunnel :2222 pola lain di atas). Urutan pasangan
        # (DNSTT dulu/Surya dulu) dan urutan flag dalam pasangan
        # bebas; pemasangan rakus kiri-ke-kanan + hanya flag yang
        # bersebelahan (di antaranya cuma spasi) supaya domain
        # tidak tertukar forward pasangan sebelahnya.
        svc_pair = svc.replace("\\\r\n", " ").replace("\\\n", " ")
        flag = list(re.finditer(
            r"-(dnstt-domain|dnstt-forward)[\s=]+(\S+)", svc_pair))
        pasangan = []
        i = 0
        while i + 1 < len(flag):
            a, b = flag[i], flag[i + 1]
            if a.group(1) != b.group(1) and \
                    not svc_pair[a.end():b.start()].strip():
                nilai = {a.group(1): a.group(2).strip("\"'"),
                         b.group(1): b.group(2).strip("\"'")}
                pasangan.append((nilai["dnstt-domain"],
                                 nilai["dnstt-forward"]))
                i += 2
            else:
                i += 1
        # Surya: domain dari pasangan :5302 atau file state
        # (outputnya tetap digerbang surya_loopback di bawah).
        surya = ""
        for dm, fw in pasangan:
            if fw.endswith(":5302"):
                surya = dm
                break
        surya_forward = bool(re.search(
            r"-dnstt-forward[\s=]+\S*:5302\b", svc))
        if not surya:
            surya = self._read("slowdns-surya-domain")
        # DNSTT DeemXray: HANYA pasangan forward :5353 + inbound
        # vless-dnstt di config Xray. Tanpa fallback file
        # dnstt-domain: file/domain basi atau forward tanpa
        # inbound (5353 tidak listen) tidak boleh dijanjikan
        # sebagai output/halaman SlowDNS.
        dnstt = ""
        for dm, fw in pasangan:
            if fw.endswith(":5353"):
                dnstt = dm
                break
        if dnstt:
            try:
                ada_inbound = self.has_tag(self._config_text(),
                                           "vless-dnstt")
            except (StateError, OSError):
                ada_inbound = False
            if not ada_inbound:
                dnstt = ""
        surya_pub = ""
        for p in (os.environ.get("RZ_SLOWDNS_SURYA_PUBKEY_FILE",
                                 "/root/slowdns-surya/server.pub"),
                  os.path.join(self.dir, "slowdns-surya.pub")):
            try:
                surya_pub = open(p).read().strip()
                if surya_pub:
                    break
            except OSError:
                pass
        hc_pub = ""
        for p in (os.environ.get("RZ_SLOWDNS_HC_PUBKEY_FILE",
                                 "/root/slowdns/server.pub"),
                  os.path.join(self.dir, "slowdns-hc.pub")):
            try:
                hc_pub = open(p).read().strip()
                if hc_pub:
                    break
            except OSError:
                pass
        pub = ""
        for p in (os.environ.get("RZ_SLOWDNS_1FT_PUBKEY_FILE",
                                 "/root/slowdns-1ftunnel/server.pub"),
                  os.path.join(self.dir, "slowdns-1ftunnel.pub")):
            try:
                pub = open(p).read().strip()
                if pub:
                    break
            except OSError:
                pass
        hc_forward = bool(re.search(
            r"-hc-(?:forward|upstream)\b[^\n]*127\.0\.0\.1:5301\b",
            svc))
        return {
            "x1ft_domain": x1ft,
            "ns1ft_domain": ns1ft or (re.sub(r"^x1ft", "ns1ft", x1ft) if x1ft else ""),
            "pubkey": pub,
            "hc_domain": hc,
            "hc_pubkey": hc_pub,
            "hc_loopback": bool(hc_forward and self._loopback_unit_ok(
                self._unit_path("RZ_SLOWDNS_HC_SERVICE",
                                "slowdns-hc-loopback.service"))),
            # Domain DNSTT DeemXray hanya bila gerbang :5353 +
            # inbound vless-dnstt lengkap (lihat di atas).
            "dnstt_domain": dnstt,
            "surya_domain": surya,
            "surya_pubkey": surya_pub,
            "surya_loopback": bool(
                surya_forward and self._loopback_unit_ok(
                    self._unit_path("RZ_SLOWDNS_SURYA_SERVICE",
                                    "slowdns-surya-loopback.service"))),
            "ip": self._read("server-ip"),
        }

    def output_sections(self, acc):
        """[(judul, isi)] format ◇: WS + HC + Surya
        (VLESS/VMess/Trojan/SSH) + 1FTunnel + DNSTT DeemXray
        (VLESS saja). Tanpa QR."""
        proto, user, cid = acc["proto"], acc["user"], acc["id"]
        dom = self.domain()
        sd = self.slowdns_info()
        secs = [("◇ Info Akun",
                 "Protokol : %s\nUsername : %s\nExpired  : %s\nLimit IP : %s"
                 % (proto.upper(), user, acc["exp"],
                    "Bebas" if self.limit_ip_get(user) == 0
                    else "%d IP" % self.limit_ip_get(user)))]
        if proto == "vless":
            secs.append(("◇ VLESS WS TLS",
                         "vless://%s@%s:443?encryption=none&security=tls"
                         "&sni=%s&type=ws&host=%s&path=%%2Fvless#%s"
                         % (cid, dom, dom, dom, user)))
            secs.append(("◇ VLESS WS non-TLS",
                         "vless://%s@%s:80?encryption=none&security=none"
                         "&type=ws&host=%s&path=%%2Fvless#%s"
                         % (cid, dom, dom, user)))
            secs.append(("◇ VLESS gRPC",
                         "vless://%s@%s:443?encryption=none&security=tls"
                         "&sni=%s&type=grpc&serviceName=vless-grpc&mode=gun#%s"
                         % (cid, dom, dom, user)))
            # HTTPUpgrade + XHTTP, sama rz_link_vless terminal.
            secs.append(("◇ VLESS HTTPUpgrade TLS",
                         "vless://%s@%s:443?encryption=none&security=tls"
                         "&sni=%s&type=httpupgrade"
                         "&path=%%2Fvless-httpupgrade#VLESS-HTTPUpgrade-%s"
                         % (cid, dom, dom, user)))
            secs.append(("◇ VLESS HTTPUpgrade non-TLS",
                         "vless://%s@%s:80?encryption=none&security=none"
                         "&type=httpupgrade&path=%%2Fvless-httpupgrade"
                         "#VLESS-HTTPUpgrade-%s" % (cid, dom, user)))
            secs.append(("◇ VLESS XHTTP TLS",
                         "vless://%s@%s:443?encryption=none&security=tls"
                         "&sni=%s&type=xhttp&host=%s&mode=auto&path=%%2Fvless-xhttp"
                         "#VLESS-XHTTP-%s" % (cid, dom, dom, dom, user)))
            secs.append(("◇ VLESS XHTTP non-TLS",
                         "vless://%s@%s:80?encryption=none&security=none"
                         "&type=xhttp&host=%s&mode=auto&path=%%2Fvless-xhttp"
                         "#VLESS-XHTTP-%s" % (cid, dom, dom, user)))
        elif proto == "vmess":
            # WS + gRPC + HTTPUpgrade + XHTTP, sama rz_link_vmess.
            for label, port, net, path, tls in (
                    ("WS TLS", "443", "ws", "/vmess", "tls"),
                    ("WS non-TLS", "80", "ws", "/vmess", "none"),
                    ("gRPC", "443", "grpc", "vmess-grpc", "tls"),
                    ("HTTPUpgrade TLS", "443", "httpupgrade",
                     "/vmess-httpupgrade", "tls"),
                    ("HTTPUpgrade non-TLS", "80", "httpupgrade",
                     "/vmess-httpupgrade", ""),
                    ("XHTTP TLS", "443", "xhttp", "/vmess-xhttp", "tls"),
                    ("XHTTP non-TLS", "80", "xhttp", "/vmess-xhttp", "")):
                j = json.dumps(
                    {"v": "2", "ps": user, "add": dom, "port": port,
                     "id": cid, "aid": "0", "net": net, "path": path,
                     "type": "none", "host": dom, "tls": tls},
                    separators=(",", ":"))
                secs.append(("◇ VMess " + label, "vmess://" +
                             base64.b64encode(j.encode()).decode()))
        elif proto == "trojan":
            secs.append(("◇ Trojan WS TLS",
                         "trojan://%s@%s:443?sni=%s&type=ws&host=%s"
                         "&path=%%2Ftrojan#%s" % (cid, dom, dom, dom, user)))
            secs.append(("◇ Trojan WS non-TLS",
                         "trojan://%s@%s:80?security=none&type=ws&host=%s"
                         "&path=%%2Ftrojan#%s" % (cid, dom, dom, user)))
            secs.append(("◇ Trojan gRPC",
                         "trojan://%s@%s:443?security=tls&sni=%s&type=grpc"
                         "&serviceName=trojan-grpc&mode=gun#%s"
                         % (cid, dom, dom, user)))
            secs.append(("◇ Trojan HTTPUpgrade TLS",
                         "trojan://%s@%s:443?security=tls&sni=%s"
                         "&type=httpupgrade&path=%%2Ftrojan-httpupgrade"
                         "#Trojan-HTTPUpgrade-%s" % (cid, dom, dom, user)))
            secs.append(("◇ Trojan HTTPUpgrade non-TLS",
                         "trojan://%s@%s:80?security=none&type=httpupgrade"
                         "&path=%%2Ftrojan-httpupgrade"
                         "#Trojan-HTTPUpgrade-%s" % (cid, dom, user)))
            secs.append(("◇ Trojan XHTTP TLS",
                         "trojan://%s@%s:443?security=tls&sni=%s&type=xhttp&host=%s"
                         "&mode=auto&path=%%2Ftrojan-xhttp#Trojan-XHTTP-%s"
                         % (cid, dom, dom, dom, user)))
            secs.append(("◇ Trojan XHTTP non-TLS",
                         "trojan://%s@%s:80?security=none&type=xhttp&host=%s"
                         "&mode=auto&path=%%2Ftrojan-xhttp#Trojan-XHTTP-%s"
                         % (cid, dom, dom, user)))
        elif proto == "shadowsocks":
            for label, port in (("WS TLS", 443), ("WS non-TLS", 80)):
                raw = "%s:%s@%s:%d" % (SS_METHOD, cid, dom, port)
                secs.append(("◇ Shadowsocks " + label,
                             "ss://" + base64.b64encode(
                                 raw.encode()).decode() + "#" + user +
                             "\nMethod : %s\nPath   : /ss-ws" % SS_METHOD))
            raw = "%s:%s@%s:443" % (SS_METHOD, cid, dom)
            secs.append(("◇ Shadowsocks gRPC",
                         "ss://" + base64.b64encode(raw.encode()).decode() +
                         "?type=grpc&serviceName=ss-grpc#" + user))
        elif proto == "hysteria2":
            import urllib.parse as _up
            secs.append(("◇ Hysteria2",
                         "hysteria2://%s:%s@%s:443?insecure=0&sni=%s"
                         "#Hysteria2-%s\nTransport : UDP\nPort      : 443"
                         % (_up.quote(user, safe=""),
                            _up.quote(cid, safe=""), dom, dom, user)))
        elif proto == "ssh":
            secs.append(("◇ SSH",
                         "Host     : %s\nPort     : 443 / 80 / 22\n"
                         "Username : %s\nPassword : %s" % (dom, user, cid)))
            secs.append(("◇ SSH UDPGW",
                         "Host     : %s\nUDPGW    : 7100-7600\n"
                         "Username : %s\nPassword : %s" % (dom, user, cid)))
        # Domain kedua: link WS TLS domain2 (sertifikat SAN kedua domain).
        dom2 = self._read("domain2")
        if dom2 and proto in ("vless", "vmess", "trojan", "shadowsocks"):
            if proto == "vless":
                link2 = ("vless://%s@%s:443?encryption=none&security=tls"
                         "&sni=%s&type=ws&host=%s&path=%%2Fvless#%s-domain2"
                         % (cid, dom2, dom2, dom2, user))
            elif proto == "vmess":
                j = json.dumps(
                    {"v": "2", "ps": user + "-domain2", "add": dom2,
                     "port": "443", "id": cid, "aid": "0", "net": "ws",
                     "path": "/vmess", "type": "none", "host": dom2,
                     "tls": "tls"}, separators=(",", ":"))
                link2 = "vmess://" + base64.b64encode(j.encode()).decode()
            elif proto == "trojan":
                link2 = ("trojan://%s@%s:443?sni=%s&type=ws&host=%s"
                         "&path=%%2Ftrojan#%s-domain2"
                         % (cid, dom2, dom2, dom2, user))
            else:
                raw = "%s:%s@%s:443" % (SS_METHOD, cid, dom2)
                link2 = ("ss://" + base64.b64encode(raw.encode()).decode()
                         + "#" + user + "-domain2")
            secs.append(("◇ Domain Kedua", "Domain : %s\nLink   : %s"
                         % (dom2, link2)))
        # SlowDNS HC (Type NULL) VLESS/VMess/Trojan/SSH. VLESS masuk
        # mux raw TCP (10089->10086) type=tcp port 443; VMess/Trojan
        # WS non-TLS port 80 path /vmess|/trojan lewat sslh --http
        # 127.0.0.1:80 -> HAProxy 80 (WS upgrade balas 101, terbukti
        # live noob 25 Des 2026; SSH tetap lewat sslh --ssh).
        if proto in ("vless", "vmess", "trojan", "ssh") \
                and sd["hc_domain"] and sd["hc_pubkey"] \
                and sd.get("hc_loopback"):
            body = ("Nameserver : %s\nDNS Server : %s\nPublic Key : %s\n"
                    "Type       : NULL"
                    % (sd["hc_domain"], sd["ip"] or dom, sd["hc_pubkey"]))
            if proto == "vless":
                body += ("\nLink       : vless://%s@%s:443?encryption=none"
                         "&security=none&type=tcp"
                         "#%s-slowdns" % (cid, dom, user))
            elif proto == "vmess":
                j = json.dumps(
                    {"v": "2", "ps": user + "-slowdns", "add": dom,
                     "port": "80", "id": cid, "aid": "0", "net": "ws",
                     "type": "none", "host": dom, "path": "/vmess",
                     "tls": ""}, separators=(",", ":"))
                body += "\nLink       : vmess://" + \
                    base64.b64encode(j.encode()).decode()
            elif proto == "trojan":
                body += ("\nLink       : trojan://%s@%s:80?security=none"
                         "&type=ws&host=%s&path=%%2Ftrojan#%s-slowdns"
                         % (cid, dom, dom, user))
            else:
                body += "\nConfig     : %s:53@%s:%s" % (dom, user, cid)
            secs.append(("◇ SlowDNS HC", body))
        # SlowDNS Surya (Surya Tunnel): binary resmi loopback 5302.
        # VLESS TCP 443 lewat sslh -> mux raw TCP (terbukti connect);
        # VMess/Trojan WS non-TLS port 80 path /vmess|/trojan lewat
        # -sniff-http binary Surya -> HAProxy 80 (mux raw tidak bisa
        # membedakan VMess/Trojan, jadi jangan link TCP).
        # Tampil hanya bila rantai loopback Surya lengkap
        # (forward :5302 + unit + binary), bukan domain+pubkey saja.
        if proto in ("vless", "vmess", "trojan", "ssh") and sd.get("surya_domain") and sd.get("surya_pubkey") and sd.get("surya_loopback"):
            body = ("Nameserver : %s\nDNS Server : %s\nPublic Key : %s\n"
                    "Type       : Automatic\nVerifikasi : Nyalakan (SuryaVPN)"
                    % (sd["surya_domain"], sd["ip"] or dom, sd["surya_pubkey"]))
            if proto == "vless":
                body += ("\nLink       : vless://%s@%s:443?encryption=none"
                         "&security=none&type=tcp"
                         "#%s-surya" % (cid, dom, user))
            elif proto == "vmess":
                j = json.dumps(
                    {"v": "2", "ps": user + "-surya", "add": dom,
                     "port": "80", "id": cid, "aid": "0", "net": "ws",
                     "type": "none", "host": dom, "path": "/vmess",
                     "tls": ""}, separators=(",", ":"))
                body += "\nLink       : vmess://" + \
                    base64.b64encode(j.encode()).decode()
            elif proto == "trojan":
                body += ("\nLink       : trojan://%s@%s:80?security=none"
                         "&type=ws&host=%s&path=%%2Ftrojan#%s-surya"
                         % (cid, dom, dom, user))
            else:
                body += "\nConfig     : %s:53@%s:%s" % (dom, user, cid)
            secs.append(("◇ SlowDNS Surya", body))
        # SlowDNS 1FTunnel (semua protokol Xray + SSH ns1ft)
        if sd["x1ft_domain"] and sd["pubkey"]:
            ns = sd["ns1ft_domain"] if proto == "ssh" else sd["x1ft_domain"]
            body = ("Nameserver : %s\nDNS Server : %s\nPublic Key : %s\n"
                    "Type       : 1F" % (ns, sd["ip"] or dom, sd["pubkey"]))
            if proto == "vless":
                body += ("\nLink       : vless://%s@%s:80?encryption=none"
                         "&security=none&type=ws&host=%s&path=%%2Fvless"
                         "#%s-1ftunnel" % (cid, dom, dom, user))
            elif proto == "vmess":
                j = json.dumps(
                    {"v": "2", "ps": user + "-1ftunnel", "add": dom,
                     "port": "80", "id": cid, "aid": "0", "net": "ws",
                     "type": "none", "host": dom, "path": "/vmess",
                     "tls": ""}, separators=(",", ":"))
                body += "\nLink       : vmess://" + \
                    base64.b64encode(j.encode()).decode()
            elif proto == "trojan":
                body += ("\nLink       : trojan://%s@%s:80?security=none"
                         "&type=ws&host=%s&path=%%2Ftrojan#%s-1ftunnel"
                         % (cid, dom, dom, user))
            secs.append(("◇ SlowDNS 1FTunnel", body))
        # DNSTT DeemXray hanya VLESS, type CAA.
        if proto == "vless" and sd["dnstt_domain"]:
            secs.append(("◇ DNSTT DeemXray",
                         "dnstt://%s@%s:53?protocol=vless&domain=%s"
                         "&dns=1.1.1.1%%3A53&qtype=CAA&transport=udp"
                         "&utls=none#%s-DNSTT\nType DNS : CAA\n"
                         "MTU      : 1200 (turunkan 1000/800 bila bengong)"
                         % (cid, sd["ip"] or dom, sd["dnstt_domain"], user)))
        return secs


    # ---------- telegram / tema / domain2 / nameserver ----------
    THEMES = ("kotak-teal", "neon", "gold", "cyber", "minimal",
              "retro", "ocean", "forest", "mono", "sunset")

    def telegram_info(self):
        """Status notifikasi Telegram; token TIDAK pernah ditampilkan utuh."""
        conf = {}
        try:
            for ln in open(os.environ.get(
                    "RZ_TG_CONF", os.path.join(self.dir, "telegram.conf"))):
                m = re.match(r'^(TG_BOT_TOKEN|TG_CHAT_ID|TG_ENABLED)="?([^"\n]*)"?', ln.strip())
                if m:
                    conf[m.group(1)] = m.group(2)
        except OSError:
            pass
        tok = conf.get("TG_BOT_TOKEN", "")
        return {"enabled": conf.get("TG_ENABLED") == "1",
                "chat_id": conf.get("TG_CHAT_ID", ""),
                "token_masked": ("****..." + tok[-4:]) if tok else "",
                "has_token": bool(tok)}

    def telegram_set(self, token, chat_id, enabled):
        cur = self.telegram_info()
        # token kosong = pertahankan token lama (tidak ditampilkan di panel)
        if token:
            if not re.match(r"^[0-9]+:[A-Za-z0-9_-]+$", token):
                raise StateError("Format token bot tidak valid "
                                 "(angka:huruf dari @BotFather).")
        else:
            token = self._telegram_token()
        if chat_id and not re.match(r"^-?[0-9]+$", chat_id):
            raise StateError("Chat ID harus angka.")
        path = os.environ.get("RZ_TG_CONF",
                              os.path.join(self.dir, "telegram.conf"))
        self._atomic_write(path, 'TG_BOT_TOKEN="%s"\nTG_CHAT_ID="%s"\n'
                           'TG_ENABLED="%s"\n'
                           % (token, chat_id, "1" if enabled else "0"))
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return self.telegram_info()

    def _telegram_token(self):
        try:
            for ln in open(os.environ.get(
                    "RZ_TG_CONF", os.path.join(self.dir, "telegram.conf"))):
                m = re.match(r'^TG_BOT_TOKEN="?([^"\n]*)"?', ln.strip())
                if m:
                    return m.group(1)
        except OSError:
            pass
        return ""

    def telegram_send(self, text):
        info = self.telegram_info()
        if not info["enabled"]:
            raise StateError("Notifikasi Telegram masih mati.")
        token = self._telegram_token()
        if not token or not info["chat_id"]:
            raise StateError("Token bot / chat ID belum diatur.")
        if self.mock:
            return "mock terkirim"
        import urllib.parse
        import urllib.request
        data = urllib.parse.urlencode(
            {"chat_id": info["chat_id"], "text": text}).encode()
        req = urllib.request.Request(
            "https://api.telegram.org/bot%s/sendMessage" % token, data=data)
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                if r.status != 200:
                    raise StateError("Telegram menolak (HTTP %d)." % r.status)
        except StateError:
            raise
        except Exception as e:
            raise StateError("Gagal kirim ke Telegram: %s" % e)
        return "terkirim"


    def telegram_send_document(self, data, filename, caption=""):
        info = self.telegram_info()
        if not info["enabled"]:
            raise StateError("Notifikasi Telegram masih mati.")
        token = self._telegram_token()
        if not token or not info["chat_id"]:
            raise StateError("Token bot / chat ID belum diatur.")
        if self.mock:
            return "mock dokumen terkirim"
        import urllib.request
        boundary = "----rzpanel" + secrets.token_hex(8)
        body = b""
        for name, val in (("chat_id", info["chat_id"]),
                          ("caption", caption)):
            body += ("--%s\r\nContent-Disposition: form-data; "
                     "name=\"%s\"\r\n\r\n%s\r\n"
                     % (boundary, name, val)).encode()
        body += ("--%s\r\nContent-Disposition: form-data; "
                 "name=\"document\"; filename=\"%s\"\r\n"
                 "Content-Type: application/gzip\r\n\r\n"
                 % (boundary, filename)).encode() + data + \
            ("\r\n--%s--\r\n" % boundary).encode()
        req = urllib.request.Request(
            "https://api.telegram.org/bot%s/sendDocument" % token,
            data=body, headers={
                "Content-Type": "multipart/form-data; boundary=" + boundary})
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                if resp.status != 200:
                    raise StateError(
                        "Telegram menolak dokumen (HTTP %d)." % resp.status)
        except StateError:
            raise
        except Exception as e:
            raise StateError("Gagal kirim dokumen ke Telegram: %s" % e)
        return "terkirim"

    def theme_get(self):
        t = self._read("theme")
        return t if t in self.THEMES else "kotak-teal"

    def theme_set(self, theme):
        if theme not in self.THEMES:
            raise StateError("Tema tidak dikenal.")
        self._atomic_write(os.path.join(self.dir, "theme"), theme + "\n")
        return theme

    def domain2(self):
        return self._read("domain2")

    def set_nameservers(self, hc, x1ft, ns1ft, dnstt, surya=""):
        """Edit nameserver SlowDNS (HC/1FTunnel Xray/1FTunnel SSH/
        DNSTT/Surya Tunnel): tulis file state + unit
        slowdns-1ftunnel (+hc/surya-loopback) + domain inbound
        vless-dnstt, backup unit, restart service.
        Kosong = pertahankan nilai sekarang."""
        sd = self.slowdns_info()
        vals = {"hc": (hc or sd["hc_domain"]).strip().lower(),
                "x1ft": (x1ft or sd["x1ft_domain"]).strip().lower(),
                "ns1ft": (ns1ft or sd["ns1ft_domain"]).strip().lower(),
                "dnstt": (dnstt or sd["dnstt_domain"]).strip().lower(),
                "surya": (surya or sd.get("surya_domain", ""))
                .strip().lower()}
        for k, v in vals.items():
            if v and not valid_domain(v):
                raise StateError("Format nameserver %s tidak valid." % k)
        if len({v for v in vals.values() if v}) != \
                len([v for v in vals.values() if v]):
            raise StateError("Nameserver tidak boleh sama satu sama lain.")
        if self.domain() and self.domain() in vals.values():
            raise StateError(
                "Nameserver tidak boleh sama dengan domain utama "
                "(%s)." % self.domain())
        unit = self._unit_path("RZ_SLOWDNS_1FT_SERVICE",
                               "slowdns-1ftunnel.service")
        hc_unit = self._unit_path("RZ_SLOWDNS_HC_SERVICE",
                                  "slowdns-hc-loopback.service")
        surya_unit = self._unit_path(
            "RZ_SLOWDNS_SURYA_SERVICE",
            "slowdns-surya-loopback.service")
        # Validasi flag unit SEBELUM menulis apa pun: flag hilang =
        # file state berubah + output berubah tapi binary tetap
        # nameserver lama (sukses palsu, SlowDNS tidak connect).
        unit_baru = hc_unit_baru = surya_unit_baru = None
        if os.path.isfile(unit):
            orig = open(unit).read()
            text = orig
            for flag, kunci, sekarang in (
                    ("-hc-domain", "hc", sd["hc_domain"]),
                    ("-xray-domain", "x1ft", sd["x1ft_domain"]),
                    ("-dnstt-domain", "dnstt", sd["dnstt_domain"])):
                if not vals[kunci]:
                    continue
                pat = re.compile(r"(%s[\s=]+)(\S+)" % re.escape(flag))
                # -dnstt-domain muncul juga untuk Surya: utamakan
                # kemunculan yang nilainya domain DNSTT sekarang
                # (pasangan :5353 dari slowdns_info), jangan timpa
                # pasangan Surya / domain -dnstt-domain lain.
                pilihan = None
                for mm in pat.finditer(text):
                    nilai = mm.group(2).strip("\"'")
                    if kunci == "dnstt" and (
                            nilai == sd.get("surya_domain")
                            or nilai.startswith("surya.")):
                        continue
                    if pilihan is None:
                        pilihan = mm
                    if kunci != "dnstt" or \
                            nilai == sd["dnstt_domain"]:
                        pilihan = mm
                        break
                if pilihan is None:
                    if vals[kunci] != sekarang:
                        raise StateError(
                            "Flag %s tidak ditemukan di unit "
                            "slowdns-1ftunnel — nameserver %s tidak "
                            "bisa diganti dari panel, belum ada yang "
                            "diubah." % (flag, kunci))
                    continue
                text = (text[:pilihan.start(2)] + vals[kunci]
                        + text[pilihan.end(2):])
            if vals["ns1ft"]:
                pat_ns = re.compile(
                    r"(-dnstt-forward[\s=]+\S+\s+)\S+"
                    r"(\s+127\.0\.0\.1:2222)")
                if not pat_ns.search(text):
                    if vals["ns1ft"] != sd["ns1ft_domain"]:
                        raise StateError(
                            "Pola nameserver SSH (-dnstt-forward "
                            "... 127.0.0.1:2222) tidak ditemukan di "
                            "unit slowdns-1ftunnel — belum ada yang "
                            "diubah.")
                else:
                    text = pat_ns.sub(r"\g<1>" + vals["ns1ft"]
                                      + r"\g<2>", text, count=1)
            if vals["surya"]:
                # Surya: HANYA domain pasangan forward :5302 yang
                # diganti (urutan flag dalam pasangan bebas, boleh
                # beda baris continuation) — pasangan DNSTT :5353
                # dan -dnstt-domain lain tidak disentuh.
                pisah = r"(?:\s|\\\r?\n)+"
                pat_surya = (
                    re.compile(
                        r"(-dnstt-domain[\s=]+)(\S+)"
                        r"(" + pisah +
                        r"-dnstt-forward[\s=]+\S*:5302(?![0-9]))"),
                    re.compile(
                        r"(-dnstt-forward[\s=]+\S*:5302(?![0-9])"
                        + pisah + r"-dnstt-domain[\s=]+)(\S+)"))
                cocok = None
                for pat_s in pat_surya:
                    cocok = pat_s.search(text)
                    if cocok:
                        text = (text[:cocok.start(2)] + vals["surya"]
                                + text[cocok.end(2):])
                        break
                if cocok is None and \
                        vals["surya"] != sd.get("surya_domain", ""):
                    raise StateError(
                        "Pasangan nameserver Surya (forward "
                        "127.0.0.1:5302) tidak ditemukan di unit "
                        "slowdns-1ftunnel — loopback Surya belum "
                        "terpasang, nameserver Surya tidak bisa "
                        "diganti dari panel, belum ada yang diubah.")
            if text != orig:
                unit_baru = (orig, text)
        elif vals["surya"] and \
                vals["surya"] != sd.get("surya_domain", ""):
            raise StateError(
                "Unit slowdns-1ftunnel tidak ditemukan — loopback "
                "Surya belum terpasang, nameserver Surya tidak "
                "bisa diganti dari panel, belum ada yang diubah.")
        if vals["hc"] and os.path.isfile(hc_unit):
            text = open(hc_unit).read()
            pat_hc = re.compile(
                r"(server\.key\s+)\S+(\s+127\.0\.0\.1:2222)")
            if not pat_hc.search(text):
                if vals["hc"] != sd["hc_domain"]:
                    raise StateError(
                        "Pola domain HC (server.key <domain> "
                        "127.0.0.1:2222) tidak ditemukan di unit "
                        "slowdns-hc-loopback — belum ada yang diubah.")
            else:
                new = pat_hc.sub(r"\g<1>" + vals["hc"] + r"\g<2>",
                                 text, count=1)
                if new != text:
                    hc_unit_baru = (text, new)
        if vals["surya"] and os.path.isfile(surya_unit):
            # Domain di unit loopback Surya ikut berubah: binary
            # loopback hanya menjawab nameserver yang jadi
            # argumennya, front saja diganti = Surya mati.
            # Ganti token domain lama persis (upstream boleh
            # 2222/22, flag sniff apa pun), bukan pola tetap.
            text = open(surya_unit).read()
            lama = sd.get("surya_domain", "")
            pat_surya_unit = re.compile(
                r"(?<![A-Za-z0-9.-])" + re.escape(lama) +
                r"(?![A-Za-z0-9.-])") if lama else None
            # Hanya di ExecStart (termasuk baris continuation):
            # domain sama di komentar unit tidak boleh ikut
            # terganti sementara argumen binary tetap lama.
            m_exec = re.search(
                r"(?m)^ExecStart=.*(?:\\\r?\n.*)*", text)
            seg = m_exec.group(0) if m_exec else ""
            if not pat_surya_unit or not pat_surya_unit.search(seg):
                if vals["surya"] != lama:
                    raise StateError(
                        "Nameserver Surya sekarang (%s) tidak "
                        "ditemukan di ExecStart unit "
                        "slowdns-surya-loopback — belum ada yang "
                        "diubah." % (lama or "kosong"))
            else:
                seg_baru = pat_surya_unit.sub(vals["surya"], seg,
                                              count=1)
                new = (text[:m_exec.start()] + seg_baru
                       + text[m_exec.end():])
                if new != text:
                    surya_unit_baru = (text, new)
        elif vals["surya"] and \
                vals["surya"] != sd.get("surya_domain", ""):
            raise StateError(
                "Unit slowdns-surya-loopback tidak ditemukan — "
                "loopback Surya belum terpasang, nameserver Surya "
                "tidak bisa diganti dari panel, belum ada yang "
                "diubah.")
        if vals["dnstt"] and vals["dnstt"] != sd["dnstt_domain"] \
                and os.path.isfile(self.config):
            seg_b = self._inbound_bounds(self._config_text(),
                                         "vless-dnstt")
            if not seg_b or not re.search(
                    r'"domain"\s*:\s*"[^"]*"',
                    self._config_text()[seg_b[0]:seg_b[1]]):
                raise StateError(
                    "Inbound vless-dnstt/domain tidak ditemukan di "
                    "config Xray — nameserver DNSTT tidak bisa "
                    "diganti dari panel, belum ada yang diubah.")
        if unit_baru:
            self._atomic_write(unit + ".bak-panel", unit_baru[0])
            self._atomic_write(unit, unit_baru[1])
        if hc_unit_baru:
            self._atomic_write(hc_unit + ".bak-panel", hc_unit_baru[0])
            self._atomic_write(hc_unit, hc_unit_baru[1])
        if surya_unit_baru:
            self._atomic_write(surya_unit + ".bak-panel",
                               surya_unit_baru[0])
            self._atomic_write(surya_unit, surya_unit_baru[1])
        for fname, val in (("slowdns-domain", vals["hc"]),
                           ("slowdns-x1ft-domain", vals["x1ft"]),
                           ("slowdns-ns1ft-domain", vals["ns1ft"]),
                           ("dnstt-domain", vals["dnstt"]),
                           ("slowdns-surya-domain", vals["surya"])):
            if val:
                self._atomic_write(os.path.join(self.dir, fname),
                                   val + "\n")
        # Domain inbound vless-dnstt di config Xray ikut berubah.
        if vals["dnstt"] and os.path.isfile(self.config):
            def fn(text):
                b = self._inbound_bounds(text, "vless-dnstt")
                if not b:
                    return text
                seg = text[b[0]:b[1]]
                seg2 = re.sub(r'("domain"\s*:\s*")[^"]*(")',
                              r"\g<1>" + vals["dnstt"] + r"\g<2>",
                              seg, count=1)
                return text[:b[0]] + seg2 + text[b[1]:]
            self._locked_config_edit(fn)
        if not self.mock:
            # Restart eksplisit SEMUA service yang unitnya diubah,
            # termasuk slowdns-hc/surya-loopback (dulu tertinggal
            # jalan dengan domain lama), rc + active diverifikasi.
            layanan = ["slowdns-1ftunnel"]
            if os.path.isfile(hc_unit):
                layanan.append("slowdns-hc-loopback")
            if os.path.isfile(surya_unit):
                layanan.append("slowdns-surya-loopback")
            layanan.append("xray")
            gagal = []
            try:
                r = run_pg(["systemctl", "daemon-reload"], timeout=60)
                if r.returncode != 0:
                    gagal.append("daemon-reload rc=%d" % r.returncode)
            except (OSError, subprocess.TimeoutExpired) as e:
                gagal.append("daemon-reload: %s" % e)
            for svc in layanan:
                try:
                    r = run_pg(["systemctl", "restart", svc],
                               timeout=60)
                    if r.returncode != 0:
                        gagal.append("restart %s rc=%d"
                                     % (svc, r.returncode))
                        continue
                    r = run_pg(["systemctl", "is-active", svc],
                               timeout=10)
                    if r.stdout.strip() != "active":
                        gagal.append("%s tidak active (%s)"
                                     % (svc, r.stdout.strip()
                                        or "unknown"))
                except (OSError, subprocess.TimeoutExpired) as e:
                    gagal.append("restart %s: %s" % (svc, e))
            if gagal:
                raise StateError(
                    "Nameserver tersimpan, tapi restart service "
                    "gagal: %s. Periksa journalctl service itu."
                    % "; ".join(gagal))
        return vals

    # ---------- online ----------
    # Status hijau hanya bila aktivitas terakhir <=10 detik: sesudah
    # VPN dimatikan titik cepat abu-abu, tidak menunggu jendela
    # limitip 10 menit habis. Riwayat 10 menit tetap dipakai buat
    # hitung device bersamaan (mode pesawat bukan device baru).
    ONLINE_FRESH_SEC = 10

    def online_window(self):
        """Jendela menit online: WINDOW_MIN limitip.conf, default 10
        (sama jendela hitung limitip)."""
        m = re.search(r"^WINDOW_MIN=([0-9]+)", self._read("limitip.conf"),
                      re.M)
        if m and int(m.group(1)) > 0:
            return int(m.group(1))
        return 10

    @staticmethod
    def _ip_publik(ip):
        """IP device pembeli? Lewati localhost/privat (proxy/SlowDNS
        internal) dan edge Cloudflare (berganti tiap koneksi, satu HP
        terbaca ratusan IP) — pola sama scan_log limitip."""
        if ":" in ip:  # IPv6: hanya lewati awalan edge Cloudflare
            return not re.match(
                r"(2400:cb00|2606:4700|2803:f800|2405:b500|2405:8100|"
                r"2a06:98c0|2c0f:f248):", ip)
        o = ip.split(".")
        if len(o) != 4 or not all(x.isdigit() for x in o):
            return False
        a, b, c = int(o[0]), int(o[1]), int(o[2])
        if a in (127, 10) or (a, b) == (192, 168) or \
                (a == 172 and 16 <= b <= 31):
            return False
        cf = [(173, 245, 48, 63), (103, 21, 244, 247), (103, 22, 200, 203),
              (103, 31, 4, 7), (141, 101, 64, 127), (108, 162, 192, 255),
              (190, 93, 240, 255), (188, 114, 96, 111), (197, 234, 240, 243),
              (198, 41, 128, 255), (131, 0, 72, 75)]
        if any((a, b) == (x, y) and lo <= c <= hi for x, y, lo, hi in cf):
            return False
        if a == 162 and b in (158, 159):
            return False
        if a == 104 and 16 <= b <= 27:
            return False
        if a == 172 and 64 <= b <= 71:
            return False
        return True

    def locked_users(self):
        d=os.path.join(self.dir,"limitip-state","locked")
        try: return set(os.listdir(d))
        except OSError: return set()
    def unblock_user(self,user):
        if not USER_RE.match(user): raise StateError("User tidak valid.")
        if self.mock:
            f=os.path.join(self.dir,"limitip-state","locked",user)
            try: os.remove(f)
            except OSError: pass
            return
        r=run_pg([os.environ.get("RZ_LIMITIP_BIN","limitip"),"unlock",user],timeout=60)
        if r.returncode!=0: raise StateError("Unblock gagal: "+(r.stdout+r.stderr)[-300:])
    def block_user(self,user):
        if not USER_RE.match(user): raise StateError("User tidak valid.")
        if self.mock:
            d=os.path.join(self.dir,"limitip-state","locked"); os.makedirs(d,exist_ok=True)
            open(os.path.join(d,user),"w").write("# mock block\n"); return
        r=run_pg([os.environ.get("RZ_LIMITIP_BIN","limitip"),"lock",user],timeout=60)
        if r.returncode!=0: raise StateError("Block gagal: "+(r.stdout+r.stderr)[-300:])
    @staticmethod
    def _device_count(times):
        """Jumlah device bersamaan dari {identitas:(pertama,terakhir)}.

        Bukan jumlah IP/sesi kumulatif jendela 10 menit: 1 HP mode
        pesawat/reconnect DNSTT berganti IP/port berurutan adalah
        1 device. Identitas hanya dihitung device lain bila masa
        aktifnya benar-benar tumpang tindih lama (>45 detik, di luar
        masa drain koneksi lama), mulai hampir bersamaan, atau
        muncul di tengah masa aktif panjang identitas lain."""
        items=sorted(times.values())
        if not items: return 1
        def concurrent(a,b):
            overlap=min(a[1],b[1])-max(a[0],b[0])
            if overlap<0: return False
            if overlap>45: return True
            if abs(a[0]-b[0])<=10: return True
            # Titik singkat di tengah aktif panjang identitas lain.
            for p,q in ((a,b),(b,a)):
                if p[0]==p[1] and q[1]-q[0]>=90 and \
                        p[0]-q[0]>45 and q[1]-p[0]>45:
                    return True
            return False
        tracks=[]
        for it in items:
            for tr in tracks:
                if not any(concurrent(it,old) for old in tr):
                    tr.append(it); break
            else:
                tracks.append([it])
        return len(tracks)
    def online_detail(self, minutes=None):
        """{"proto:user":{ips,sessions,count}}; sesi SlowDNS/DNSTT
        digabung jadi SATU identitas (IP asli tidak terlihat dan
        1 HP membuka banyak sesi/stream paralel berport sumber
        beda — noob 23 Des 2026: 1 HP terbaca 4 device), IP publik
        unik untuk WS/gRPC langsung. count = device bersamaan
        (mode pesawat ganti IP bukan device baru). Konsekuensi:
        berbagi akun sesama jalur SlowDNS tidak terdeteksi dari
        log; lebih baik daripada mengunci palsu 1 HP."""
        raw=self.online_ips(minutes,detail=True)
        out={}
        for u,d in raw.items():
            ips=d["ips"]; ses=d["sessions"]
            out[u]={"ips":ips,"sessions":ses,
                    "count":self._device_count(d.get("times",{}))}
        return out
    def online_ips(self, minutes=None, detail=False):
        """{"proto:user": {IP publik}} online sekarang: aktivitas
        terakhir <=10 detik (riwayat jendela menit hitung device).

        Kunci per protokol, BUKAN nama user saja: akun SSH dan VLESS
        bernama sama (mis. "aku") tidak boleh ikut online bareng.
        Access log Xray hanya menyalakan akun Xray; SSH hanya dari
        sesi login `who`. Format log per baris:
        "2026/12/22 23:13:39.196288 from tcp:<IP>:<port> accepted ...
        email: <user>" (awalan tcp:/udp: bisa absen di jalur PROXY,
        tag inbound "[vless-ws >> direct]" juga bisa absen).
        Tag absen + user cuma punya satu akun Xray = protokol itu;
        selain itu kunci "xray:user" (panel cocokkan ke akun Xray
        saja, tidak pernah ke SSH/Hysteria2).
        User yang terlihat tapi IP-nya internal/CF (SlowDNS, DNSTT,
        proxy oranye) tetap masuk dengan set kosong = online, jumlah
        IP/device tidak terbaca dari log.
        """
        import time
        if minutes is None:
            minutes = self.online_window()
        now = time.time()
        cutoff = now - minutes * 60
        out = {}
        last_seen = {}
        ssh_now = set()
        xray_protos = {}
        ssh_users = set()
        for a in self.accounts():
            if a["proto"] in XRAY_PROTOS:
                xray_protos.setdefault(a["user"], set()).add(a["proto"])
            elif a["proto"] == "ssh":
                ssh_users.add(a["user"])
        log = os.environ.get("RZ_ACCESS_LOG", "/var/log/xray/access.log")
        try:
            with open(log, errors="ignore") as f:
                for ln in f:
                    m = re.match(
                        r"(\d{4})/(\d{2})/(\d{2}) (\d{2}):(\d{2}):(\d{2})"
                        r".*?\bfrom (?:tcp:|udp:)?(\S+) accepted .*"
                        r"\bemail:\s*(\S+)", ln)
                    if not m:
                        continue
                    try:
                        ts = time.mktime(tuple(
                            int(m.group(i)) for i in range(1, 7)) +
                            (0, 0, -1))
                    except (ValueError, OverflowError):
                        continue
                    if ts < cutoff:
                        continue
                    user = m.group(8)
                    tm = re.search(r"\[(vless|vmess|trojan|ss)-[a-z0-9_-]+\s*>>", ln)
                    if tm:
                        proto = ("shadowsocks" if tm.group(1) == "ss"
                                 else tm.group(1))
                    elif len(xray_protos.get(user, ())) == 1:
                        proto = next(iter(xray_protos[user]))
                    else:
                        proto = "xray"
                    key = proto + ":" + user
                    if ts > last_seen.get(key, 0):
                        last_seen[key] = ts
                    full=m.group(7); src = re.sub(r":\d+$", "", full).strip("[]")
                    port=full.rsplit(":",1)[-1]
                    if detail:
                        d=out.setdefault(key,{"ips":set(),"sessions":set(),"times":{}})
                        ident=None
                        if self._ip_publik(src):
                            d["ips"].add(src); ident="ip:"+src
                        elif re.match(r"(127\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)",src) and ("dnstt" in ln or "slowdns" in ln or "[" not in ln) and port.isdigit():
                            d["sessions"].add(port); ident="sesi:slowdns"
                        if ident:
                            a,b=d["times"].get(ident,(ts,ts))
                            d["times"][ident]=(min(a,ts),max(b,ts))
                    else:
                        ips = out.setdefault(key, set())
                        if self._ip_publik(src): ips.add(src)
                        elif re.match(r"(127\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)",src) and ("dnstt" in ln or "slowdns" in ln or "[" not in ln) and port.isdigit():
                            ips.add("sesi-slowdns")
        except OSError:
            pass
        who_out = os.environ.get("RZ_WHO_OUTPUT")
        if who_out is None and not self.mock:
            try:
                r = run_pg(["who"], timeout=5)
                who_out = r.stdout
            except (OSError, subprocess.TimeoutExpired):
                who_out = ""
        if who_out:
            try:
                for ln in who_out.splitlines():
                    p = ln.split()
                    if not p or p[0] not in ssh_users:
                        continue
                    key = "ssh:" + p[0]
                    ssh_now.add(key)
                    m = re.search(r"\(([^)]+)\)\s*$", ln)
                    if detail:
                        d=out.setdefault(key,{"ips":set(),"sessions":set(),"times":{}})
                        if m and self._ip_publik(m.group(1)):
                            d["ips"].add(m.group(1))
                            d["times"]["ip:"+m.group(1)]=(time.time(),time.time())
                        elif m:
                            d["sessions"].add(m.group(1))
                            d["times"]["sesi:"+m.group(1)]=(time.time(),time.time())
                    else:
                        ips = out.setdefault(key, set())
                        if m and self._ip_publik(m.group(1)): ips.add(m.group(1))
            except (OSError, subprocess.TimeoutExpired):
                pass
        # Cepat abu-abu: aktivitas terakhir >10 detik = offline,
        # walau masih dalam jendela riwayat limitip. Sesi SSH yang
        # sedang login (who) selalu online.
        fresh = now - self.ONLINE_FRESH_SEC
        res = {u: v for u, v in out.items()
               if u in ssh_now or last_seen.get(u, 0) >= fresh}
        # Baris bertag + tanpa tag user sama = aktivitas sama:
        # kunci "xray:" kalah dari kunci protokol spesifik.
        for k in list(res):
            if k.startswith("xray:") and any(
                    (pr + k[4:]) in res for pr in XRAY_PROTOS):
                del res[k]
        return res

    def online_users(self, minutes=None):
        return set(self.online_ips(minutes))

    # ---------- situs dikunjungi ----------
    def sites_visited(self, user=None, limit=15):
        """Situs/domain yang dikunjungi akun dari access log Xray.

        Padanan menu terminal Features [14] `sitestat`: hanya baris
        'accepted' yang dihitung, tujuan = domain/subdomain sesudah
        tcp:/udp: tanpa port, akun dari email:. Tujuan IP (v4/v6)
        tidak dihitung/ditampilkan sama sekali — total, teratas, dan
        koneksi per akun semuanya domain saja. Untuk HTTPS hanya
        domain yang kelihatan, bukan isi halaman/URL lengkap.
        Return {"total", "top": [(domain, jumlah)], "per_user":
        [(user, jumlah)], "users": [user tercatat]}; top/total
        disaring ke `user` bila diisi, per_user selalu semua akun.
        Log tidak ada/kosong = semua nol, bukan error.
        """
        from collections import Counter
        log = os.environ.get("RZ_ACCESS_LOG", "/var/log/xray/access.log")
        top, per_user = Counter(), Counter()
        try:
            with open(log, errors="ignore") as f:
                for ln in f:
                    m = re.search(
                        r"\baccepted (?:tcp|udp):(\S+).*?\bemail:\s*(\S+)",
                        ln)
                    if not m:
                        continue
                    dest = re.sub(r":\d+$", "", m.group(1)).strip("[]")
                    dest = dest.strip().lower().rstrip(".")
                    who = m.group(2)
                    # Domain/subdomain saja: IP tujuan (8.8.8.8,
                    # 57.144.x.x, IPv6) tidak ditampilkan/dihitung.
                    if not who or not valid_domain(dest):
                        continue
                    per_user[who] += 1
                    if not user or who == user:
                        top[dest] += 1
        except OSError:
            pass
        return {"total": sum(top.values()),
                "top": top.most_common(limit),
                "per_user": per_user.most_common(20),
                "users": sorted(per_user)}
