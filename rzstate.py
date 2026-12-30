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
import shlex
import shutil
import signal
import string
import subprocess
import tempfile
import threading
import time
import uuid
from datetime import date, timedelta

MARKER = "// __RZ_CLIENTS__"
PROTOS = ("vless", "vmess", "trojan", "shadowsocks", "hysteria2", "ssh")
XRAY_PROTOS = ("vless", "vmess", "trojan", "shadowsocks")
SS_METHOD = "aes-128-gcm"
# Semua inbound protokol (sinkron client ke semuanya yang ada di config).
PROTO_INBOUNDS = {
    "vless": ["vless-ws", "vless-grpc", "vless-slowdns", "vless-ws-slowdns", "vless-dnstt",
              "vless-dnstt-alias", "vless-httpupgrade", "vless-xhttp"],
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
    if len(domain) > 253:
        return False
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

    # Lock installer bahan terminal (setup.sh): sinkron akun dan
    # edit nameserver tidak boleh jalan bersamaan instalasi bahan
    # yang menimpa config/unit. Dipegang non-blocking selama
    # pekerjaan; gagal = pekerjaan ditolak/belum lengkap, bukan
    # jalan tanpa lock. Reentrant untuk thread yang sama (panel
    # bisa memanggil sync dari dalam pekerjaan yang sudah
    # memegang lock ini lewat konteks yang sama), dan pemanggil
    # yang memegang flock-nya sendiri di proses lain/fd lain
    # wajib menyatakan install_lock_held=True pada pemanggilan —
    # flock fd kedua di proses yang sama tetap bentrok walau
    # pemiliknya proses itu sendiri.
    _install_lock_registry = {}
    _install_lock_guard = threading.Lock()

    @staticmethod
    def _install_lock_path():
        return (os.environ.get("RZ_BAHAN_LOCK")
                or os.environ.get("RZ_INSTALL_LOCK")
                or "/var/lock/roodyzain-install.lock")

    @contextlib.contextmanager
    def _install_lock(self, already_held=False):
        if already_held:
            yield
            return
        path = self._install_lock_path()
        ident = threading.get_ident()
        with RzState._install_lock_guard:
            entry = RzState._install_lock_registry.get(path)
            if entry is not None and entry[1] == ident:
                entry[2] += 1
                reentrant = True
            else:
                reentrant = False
        if reentrant:
            try:
                yield
            finally:
                with RzState._install_lock_guard:
                    entry = RzState._install_lock_registry.get(path)
                    if entry is not None and entry[2] > 0:
                        entry[2] -= 1
            return
        fd = None
        try:
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
            fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o644)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as e:
            if fd is not None:
                os.close(fd)
            raise StateError(
                "Instalasi bahan sedang berjalan (lock %s tidak "
                "bisa dipegang: %s) — tunggu instalasi selesai "
                "dulu, pekerjaan ini tidak dijalankan tanpa lock."
                % (path, e))
        with RzState._install_lock_guard:
            RzState._install_lock_registry[path] = [fd, ident, 1]
        try:
            yield
        finally:
            with RzState._install_lock_guard:
                RzState._install_lock_registry.pop(path, None)
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            os.close(fd)

    def _ssh_locked_users(self):
        """User SSH terkunci manual (ssh/.lock.db, satu per baris,
        pola lockssh/rzlib)."""
        out = set()
        try:
            lines = open(os.path.join(
                self.dir, "ssh", ".lock.db")).read().splitlines()
        except OSError:
            return out
        for ln in lines:
            user = ln.strip()
            if USER_RE.match(user):
                out.add(user)
        return out

    def _trial_accounts(self):
        """(akun_trial, problems): baca .trial.db per protokol
        (### <user> <epoch> <id>). Baris ### yang tidak terparse /
        epoch tidak wajar masuk problems (incomplete), tidak
        diam-diam dilewati dan kredensialnya tidak dilaporkan."""
        akun, problems = [], []
        for proto in PROTOS:
            path = os.path.join(self.dir, proto, ".trial.db")
            try:
                lines = open(path).read().splitlines()
            except OSError:
                continue
            for ln in lines:
                if not ln.lstrip().startswith("###"):
                    continue
                m = re.match(r"^###\s+(\S+)\s+(\S+)\s+(\S+)\s*$",
                             ln)
                user = m.group(1) if m else ""
                epoch = None
                if m and USER_RE.match(user) and m.group(2).isdigit():
                    epoch = int(m.group(2))
                    if not (1577836800 <= epoch < 4102444800):
                        epoch = None
                if epoch is None:
                    problems.append({
                        "proto": proto,
                        "user": user if USER_RE.match(user) else "",
                        "inbound": "",
                        "masalah": "baris trial tidak terparse"})
                    continue
                akun.append({"proto": proto, "user": user,
                             "exp": date.fromtimestamp(epoch)
                             .isoformat(),
                             "id": m.group(3),
                             "trial_epoch": epoch})
        return akun, problems

    def _db_unparsed_problems(self):
        """Baris ### DB utama yang tidak terparse: akunnya tidak
        bisa dibuktikan tersinkron, jadi incomplete."""
        problems = []
        for proto in PROTOS:
            try:
                lines = open(self.db_file(proto)).read().splitlines()
            except OSError:
                continue
            for ln in lines:
                if not ln.lstrip().startswith("###"):
                    continue
                m = re.match(r"^###\s+(\S+)\s+(\S+)\s+(\S+)\s*$",
                             ln)
                if not m or not USER_RE.match(m.group(1)):
                    user = m.group(1) if m else ""
                    problems.append({
                        "proto": proto,
                        "user": user if USER_RE.match(user) else "",
                        "inbound": "",
                        "masalah": "baris DB tidak terparse"})
        return problems

    def _semua_akun_sinkron(self):
        """DB utama + trial digabung per (proto,user,id): trial
        SSH/Hysteria2 juga tercatat di DB utama, epoch trial yang
        menentukan kedaluwarsa; trial Xray hanya ada di .trial.db
        dan tetap wajib disisipkan selama belum lewat."""
        utama = self.accounts()
        trial, problems = self._trial_accounts()
        problems = self._db_unparsed_problems() + problems
        kunci = {(a["proto"], a["user"], a["id"]): a for a in utama}
        for t in trial:
            k = (t["proto"], t["user"], t["id"])
            if k in kunci:
                kunci[k]["trial_epoch"] = t["trial_epoch"]
            else:
                utama.append(t)
                kunci[k] = t
        return utama, problems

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
            self._buang_trial(proto, user)

    def _buang_trial(self, proto, user):
        """Buang epoch trial user (akun jadi reguler)."""
        trial_path = os.path.join(self.dir, proto, ".trial.db")
        try:
            baris = open(trial_path).read().splitlines(True)
        except OSError:
            return
        sisa = [ln for ln in baris
                if not (ln.split()[:2] == ["###", user])]
        if len(sisa) != len(baris):
            self._atomic_write(trial_path, "".join(sisa))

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
            # Renew = akun reguler: epoch trial lama wajib dibuang.
            self._buang_trial(proto, user)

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
        """Client berkredensial persis `cid` ada di clients inbound
        `tag` ini. Bukan substring: cid yang cuma muncul sebagai
        bagian string lain / email salah / di inbound lain tidak
        dihitung ada."""
        clients, masalah = self._clients_in_inbound(text, tag)
        if masalah:
            return False
        return any(str(c.get("id", "")) == cid
                   or str(c.get("password", "")) == cid
                   for c in clients)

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

    def _extra_dnstt_tags(self, text):
        """Inbound DNSTT varian lain yang SUDAH ada di config
        dan punya marker clients: akun VLESS wajib ikut sinkron
        ke sana. Alias standar vless-dnstt-alias :5354 sudah di
        PROTO_INBOUNDS (keputusan pemilik 30 Des 2026: domain
        kedua dnstt.<domain> di samping dnstt-<domain>)."""
        out = []
        for tag in self._all_config_tags(text or ""):
            if re.fullmatch(r"vless-dnstt[-_].+", tag) and \
                    tag not in out and self._clients_span(text, tag):
                out.append(tag)
        return out

    def expected_tags(self, proto, text=None):
        """Semua inbound yang SEHARUSNYA memuat client protokol ini:
        PROTO_INBOUNDS + mirror WS, urutan stabil tanpa dobel.
        Beda dengan proto_tags() yang hanya mengembalikan yang ada
        di config — fan-out yang hilang sebagian tidak boleh
        dihitung lengkap hanya karena tag-nya absen dari config.
        Inbound alias DNSTT yang sudah ada di config (bermarker)
        ikut untuk VLESS."""
        tags = []
        for t in PROTO_INBOUNDS[proto]:
            for tag in (t,) + WS_MIRROR.get(t, ()):
                if tag not in tags:
                    tags.append(tag)
        if proto == "vless":
            if text is None:
                try:
                    text = self._config_text()
                except Exception:
                    text = ""
            for tag in self._extra_dnstt_tags(text):
                if tag not in tags:
                    tags.append(tag)
        return tags

    def _clients_in_inbound(self, text, tag):
        """(clients, masalah): daftar client terparse dari array
        clients inbound `tag`, atau ([], kode masalah) bila tag /
        marker / isi clients tidak bisa dibuktikan. Parse hanya
        segmen clients inbound itu; config utuh tidak ditulis
        ulang (marker tetap tekstual)."""
        if not self.has_tag(text, tag):
            return [], "inbound tidak ada"
        span = self._clients_span(text, tag)
        if not span:
            return [], "marker clients tidak ada"
        lb, mi, rb = span
        seg = text[lb + 1:rb].replace(MARKER, " ")
        seg = "\n".join(
            ln for ln in seg.splitlines()
            if not ln.strip().startswith("//")
            and not ln.strip().startswith("###"))
        seg = seg.strip()
        if seg.endswith(","):
            seg = seg[:-1].strip()
        if not seg:
            return [], None
        try:
            clients = json.loads("[%s]" % seg)
        except ValueError:
            return [], "clients tidak terbaca"
        if not isinstance(clients, list) or \
                not all(isinstance(c, dict) for c in clients):
            return [], "clients tidak terbaca"
        return clients, None

    def _client_problems(self, text, proto, user, cid, tags=None):
        """(problems, missing): verifikasi exact per inbound tujuan.

        problems = [{"proto","user","inbound","masalah"}] tanpa
        kredensial/secret; missing = tag yang client-nya benar-
        benar belum ada (bisa disisipkan). Email salah, client
        dobel, email dipakai kredensial lain, method SS salah,
        tag/marker hilang, clients tidak terbaca semuanya masalah
        — bukan ok, dan tidak diperbaiki dengan menyisipkan client
        kedua beremail sama."""
        if tags is None:
            tags = self.expected_tags(proto)
        cred = "id" if proto in ("vless", "vmess") else "password"
        problems, missing = [], []
        for tag in tags:
            clients, masalah = self._clients_in_inbound(text, tag)
            if masalah:
                problems.append({"proto": proto, "user": user,
                                 "inbound": tag, "masalah": masalah})
                continue
            by_cred = [c for c in clients
                       if str(c.get(cred, "")) == cid]
            by_email = [c for c in clients
                        if str(c.get("email", "")) == user]
            if len(by_cred) > 1 or len(by_email) > 1:
                problems.append({"proto": proto, "user": user,
                                 "inbound": tag,
                                 "masalah": "client dobel"})
            elif len(by_cred) == 1:
                if str(by_cred[0].get("email", "")) != user:
                    problems.append({"proto": proto, "user": user,
                                     "inbound": tag,
                                     "masalah": "email client salah"})
                elif proto == "shadowsocks" and \
                        str(by_cred[0].get("method", "")) != SS_METHOD:
                    problems.append(
                        {"proto": proto, "user": user, "inbound": tag,
                         "masalah": "method shadowsocks salah"})
            elif by_email:
                problems.append(
                    {"proto": proto, "user": user, "inbound": tag,
                     "masalah": "email dipakai kredensial lain"})
            else:
                missing.append(tag)
                problems.append({"proto": proto, "user": user,
                                 "inbound": tag,
                                 "masalah": "client hilang"})
        return problems, missing

    @staticmethod
    def _format_problems(problems):
        return "; ".join("%s@%s: %s" % (p["user"], p["inbound"],
                                        p["masalah"])
                         for p in problems)

    @staticmethod
    def _all_config_tags(text):
        tags = []
        for m in re.finditer(r'"tag"\s*:\s*"([^"]+)"', text):
            if m.group(1) not in tags:
                tags.append(m.group(1))
        return tags

    def _purge_client_text(self, text, proto, user, cid,
                           lindungi_tags=None, purge_email=True):
        """Hapus client berkredensial `cid` dari SEMUA inbound dan
        client beremail `user` dari inbound protokolnya (akun
        expired/terkunci yang ter-merge restore tidak boleh tetap
        hidup dengan email/kredensial salah satu saja). Akun
        protokol lain bernama sama tidak disentuh emailnya.
        Return (text_baru, jumlah_terhapus, problems_sisa)."""
        expected = set(self.expected_tags(proto))
        lindungi = set(lindungi_tags or ())
        removed = 0
        for tag in self._all_config_tags(text):
            span = self._clients_span(text, tag)
            if not span:
                continue
            lb, mi, rb = span
            seg = text[lb + 1:rb]

            def _buang(m, tag=tag):
                nonlocal removed
                teks_obj = m.group(0).strip()
                if teks_obj.endswith(","):
                    teks_obj = teks_obj[:-1]
                try:
                    c = json.loads(teks_obj)
                except ValueError:
                    c = {}
                cocok = (purge_email and tag in expected
                         and str(c.get("email", "")) == user) or \
                    (tag not in lindungi
                     and (str(c.get("id", "")) == cid
                          or str(c.get("password", "")) == cid))
                if cocok:
                    removed += 1
                    return ""
                return m.group(0)

            new_seg = re.sub(r"\{[^{}]*\},?\s*", _buang, seg)
            if new_seg == seg:
                continue
            new_seg = re.sub(r",\s*,", ",", new_seg)
            new_seg = re.sub(r",(\s*" + re.escape(MARKER) + r")",
                             r"\1", new_seg)
            new_seg = new_seg.rstrip()
            if new_seg.endswith(","):
                new_seg = new_seg[:-1]
            new_seg += "\n  "
            text = text[:lb + 1] + new_seg + text[rb:]
        # Verifikasi sisa: kredensial tidak boleh ada di inbound
        # mana pun, email tidak boleh ada di inbound protokolnya.
        # Clients yang tidak terbaca = tidak bisa dibuktikan bersih.
        problems = []
        for tag in self._all_config_tags(text):
            clients, masalah = self._clients_in_inbound(text, tag)
            if masalah:
                if tag in expected:
                    problems.append(
                        {"proto": proto, "user": user, "inbound": tag,
                         "masalah": masalah})
                continue
            if any((purge_email and tag in expected
                    and str(c.get("email", "")) == user)
                   or (tag not in lindungi
                       and (str(c.get("id", "")) == cid
                            or str(c.get("password", "")) == cid))
                   for c in clients):
                problems.append(
                    {"proto": proto, "user": user, "inbound": tag,
                     "masalah": "client masih ada sesudah dihapus"})
        return text, removed, problems

    def _repair_client_text(self, text, proto, user, cid):
        """Perbaiki client terkait di inbound protokolnya memakai
        DB sebagai otoritas: email salah dibetulkan, kredensial
        salah diganti, dobel disisakan tepat satu, method SS
        dibetulkan. Field client lain (flow/level/dll) dipertahan-
        kan. Hanya segmen clients inbound yang disentuh, marker
        disisipkan kembali tekstual; config utuh tidak ditulis
        ulang. Inbound/tag/marker/clients tidak terbaca dibiarkan
        jadi masalah incomplete. Return (text, ada_perbaikan)."""
        cred = "id" if proto in ("vless", "vmess") else "password"
        berubah = False
        for tag in self.expected_tags(proto):
            clients, masalah = self._clients_in_inbound(text, tag)
            if masalah:
                continue
            span = self._clients_span(text, tag)
            if not span:
                continue

            def terkait(c):
                return str(c.get(cred, "")) == cid or \
                    str(c.get("email", "")) == user

            def benar(c):
                return str(c.get(cred, "")) == cid and \
                    str(c.get("email", "")) == user and \
                    (proto != "shadowsocks"
                     or str(c.get("method", "")) == SS_METHOD)

            rel = [c for c in clients if terkait(c)]
            if not rel or (len(rel) == 1 and benar(rel[0])):
                continue
            keeper = next((c for c in rel if benar(c)), rel[0])
            keeper = dict(keeper)
            keeper[cred] = cid
            keeper["email"] = user
            if proto == "shadowsocks":
                keeper["method"] = SS_METHOD
            baru_clients = []
            keeper_dipakai = False
            for c in clients:
                if terkait(c):
                    if not keeper_dipakai:
                        baru_clients.append(keeper)
                        keeper_dipakai = True
                    # terkait lain = dobel/salah, dibuang
                else:
                    baru_clients.append(c)
            lb, mi, rb = span
            isi = ",\n  ".join(
                json.dumps(c, separators=(",", ":"),
                           ensure_ascii=False)
                for c in baru_clients)
            seg = ("\n  " + isi + "\n  " + MARKER + "\n") if isi \
                else ("\n  " + MARKER + "\n")
            text = text[:lb + 1] + seg + text[rb:]
            berubah = True
        return text, berubah

    def _purge_orphan_text(self, text, aktif_per_proto):
        """Hapus client YATIM dari inbound yang dikenal panel:
        client yang (email, kredensial)-nya tidak cocok akun
        AKTIF mana pun di DB protokol inbound itu. Restore
        backup parsial tanpa config.json meninggalkan client
        akun terhapus di config lama — sinkron lama hanya
        membersihkan expired/terkunci yang masih ada di DB,
        yatim tetap bisa connect. Inbound tak dikenal panel
        (api/dokodemo/dll) tidak disentuh. Return
        (text_baru, jumlah_terhapus, problems)."""
        tag_proto = {}
        for proto in XRAY_PROTOS:
            for tag in self.expected_tags(proto, text):
                tag_proto.setdefault(tag, proto)
        removed, problems = 0, []
        for tag, proto in tag_proto.items():
            clients, masalah = self._clients_in_inbound(text, tag)
            if masalah:
                continue  # fan-out struktural melaporkannya
            cred = "id" if proto in ("vless", "vmess") else "password"
            sah = aktif_per_proto.get(proto, set())
            simpan = [c for c in clients
                      if (str(c.get("email", "")),
                          str(c.get(cred, ""))) in sah]
            if len(simpan) == len(clients):
                continue
            span = self._clients_span(text, tag)
            if not span:
                problems.append({"proto": proto, "user": "",
                                 "inbound": tag,
                                 "masalah": "client yatim tidak "
                                            "bisa dihapus (marker "
                                            "tidak ada)"})
                continue
            removed += len(clients) - len(simpan)
            isi = ",\n  ".join(
                json.dumps(c, separators=(",", ":"),
                           ensure_ascii=False) for c in simpan)
            seg = ("\n  " + isi + "\n  " + MARKER + "\n") if isi \
                else ("\n  " + MARKER + "\n")
            lb, _mi, rb = span
            text = text[:lb + 1] + seg + text[rb:]
        return text, removed, problems

    def xray_add_account(self, proto, user, cid, only_tags=None):
        """Sisip client ke SEMUA inbound protokol yang seharusnya
        (+mirror WS), atau hanya `only_tags` (sinkron sebagian ke
        inbound yang client-nya hilang). Inbound tujuan hilang /
        marker hilang / email salah / client dobel = gagal jujur
        sebelum config ditulis, bukan sukses sebagian. Satu edit
        atomik tekstual di marker: gagal di tengah = config tidak
        berubah, hasil akhir diverifikasi exact sebelum ditulis."""
        client = self.client_json(proto, user, cid)

        def fn(text):
            tags = (list(only_tags) if only_tags is not None
                    else self.expected_tags(proto))
            if not tags:
                raise StateError(
                    "Tidak ada inbound %s di config — bahan belum terinstall?"
                    % proto)
            problems, missing = self._client_problems(
                text, proto, user, cid, tags)
            keras = [p for p in problems
                     if p["masalah"] != "client hilang"]
            if keras:
                raise StateError(
                    "Client %s/%s tidak lengkap di config: %s"
                    % (proto, user, self._format_problems(keras)))
            for tag in missing:
                text = self._add_one(text, tag, client)
            problems, _ = self._client_problems(
                text, proto, user, cid, tags)
            if problems:
                raise StateError(
                    "Client %s/%s belum lengkap sesudah disisipkan: %s"
                    % (proto, user, self._format_problems(problems)))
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
            # Trial: expiry shadow = tanggal epoch + 1 hari (sshd
            # menolak login bila expiry == hari ini; penghapusan
            # utama tetap epoch .trial.db lewat exp/sinkron).
            exp_efektif = a["exp"]
            if a.get("trial_epoch"):
                exp_efektif = (date.fromtimestamp(a["trial_epoch"])
                               + timedelta(days=1)).isoformat()
            r = run_pg(["chage", "-E", exp_efektif, a["user"]],
                       timeout=15)
            if r.returncode != 0:
                raise StateError("chage gagal (rc=%d)" % r.returncode)
            return False
        if not (1 <= len(a["id"]) <= 32):
            raise StateError("password SSH di DB tidak valid")
        exp_efektif = a["exp"]
        if a.get("trial_epoch"):
            exp_efektif = (date.fromtimestamp(a["trial_epoch"])
                           + timedelta(days=1)).isoformat()
        self._ssh_create_system(a["user"], a["id"], exp_efektif)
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
        # Baca balik: tulis yang tidak benar-benar masuk config
        # tidak boleh dihitung tersinkron.
        with open(cfg) as f:
            data = yaml.safe_load(f) or {}
        auth = data.get("auth") if isinstance(data, dict) else None
        up = auth.get("userpass") if isinstance(auth, dict) else None
        if not isinstance(up, dict) or \
                str(up.get(a["user"], "")) != a["id"]:
            raise StateError(
                "akun Hysteria2 tidak terbaca di config sesudah "
                "disisipkan")
        return True

    def _purge_hy2_account(self, a):
        """Hapus akun Hysteria2 expired dari auth.userpass bila
        config ada (ter-merge restore). Return True bila ada yang
        dihapus; config tidak ada = tidak ada jalur hidup hy2."""
        cfg = self._hy2_config()
        if not os.path.isfile(cfg):
            return False
        try:
            import yaml
        except ImportError:
            raise StateError("PyYAML tidak tersedia (python3-yaml).")
        with open(cfg) as f:
            data = yaml.safe_load(f) or {}
        auth = data.get("auth") if isinstance(data, dict) else None
        up = auth.get("userpass") if isinstance(auth, dict) else None
        if not isinstance(up, dict) or a["user"] not in up:
            return False
        self._hy2_cfg("del", a["user"])
        with open(cfg) as f:
            data = yaml.safe_load(f) or {}
        auth = data.get("auth") if isinstance(data, dict) else None
        up = auth.get("userpass") if isinstance(auth, dict) else None
        if isinstance(up, dict) and a["user"] in up:
            raise StateError(
                "akun Hysteria2 expired masih ada di config "
                "sesudah dihapus")
        return True

    def _ssh_system_locked(self, user):
        """True/False dari passwd -S (status L), None bila user
        sistem tidak ada / tidak bisa dibuktikan."""
        try:
            r = run_pg(["passwd", "-S", user], timeout=15)
        except (OSError, subprocess.TimeoutExpired):
            return None
        parts = r.stdout.split()
        if r.returncode != 0 or len(parts) < 2:
            return None
        return parts[1].upper().startswith("L")

    def _lock_ssh_account(self, a):
        """Akun SSH terkunci (.lock.db): JANGAN dibuat aktif.
        User sistem yang sudah ada dikunci passwd -l lalu
        diverifikasi statusnya L; yang belum ada dilewati (tidak
        dibuat, pemanggil menghitung skipped_locked) supaya
        restore/reinstall tidak menghidupkan akun terkunci.
        User sistem/login biasa bernama sama tidak disentuh."""
        if self.mock:
            return
        import pwd
        try:
            pw = pwd.getpwnam(a["user"])
        except KeyError:
            return
        if pw.pw_uid < 1000 or not self._ssh_shell_akun(pw.pw_shell):
            raise StateError(
                "nama bentrok user sistem/login biasa, tidak "
                "disentuh untuk dikunci")
        if self._ssh_system_locked(a["user"]) is not True:
            r = run_pg(["passwd", "-l", a["user"]], timeout=15)
            if r.returncode != 0:
                raise StateError("passwd -l gagal (rc=%d)"
                                 % r.returncode)
        if self._ssh_system_locked(a["user"]) is not True:
            raise StateError(
                "user SSH terkunci tidak terbukti terkunci "
                "sesudah passwd -l")

    def _expire_ssh_account(self, a):
        """Akun SSH expired: user sistem akun jualan yang masih ada
        disamakan tanggal expired-nya ke DB (sudah lewat), tidak
        dihapus dan tidak dihidupkan. User sistem/login biasa
        bernama sama tidak disentuh."""
        if self.mock:
            return
        import pwd
        try:
            pw = pwd.getpwnam(a["user"])
        except KeyError:
            return
        if pw.pw_uid < 1000 or not self._ssh_shell_akun(pw.pw_shell):
            return
        r = run_pg(["chage", "-E", a["exp"], a["user"]], timeout=15)
        if r.returncode != 0:
            raise StateError("chage expired gagal (rc=%d)"
                             % r.returncode)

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

    def sync_accounts_to_config(self, install_lock_held=False):
        """Sinkron akun di bawah lock installer bahan non-blocking.

        Lock gagal dipegang = laporan incomplete dan TIDAK ada
        yang disinkron/direstart (instalasi bahan yang sedang
        jalan tidak ditimpa). Pemanggil yang sudah memegang flock
        /var/lock/roodyzain-install.lock sendiri wajib mengoper
        install_lock_held=True; panggilan bersarang dari thread
        yang sama lewat konteks lock ini reentrant."""
        try:
            with self._install_lock(
                    already_held=install_lock_held):
                return self._sync_accounts_to_config_locked()
        except StateError as e:
            return {"synced": 0, "ok": 0, "skipped_expired": 0,
                    "skipped_locked": 0, "removed_expired": 0,
                    "removed_locked": 0,
                    "failed": ["lock/: %s" % e],
                    "incomplete": [{"proto": "lock", "user": "",
                                     "inbound": "",
                                     "masalah": str(e)}],
                    "xray_active": False, "complete": False}

    def _sync_accounts_to_config_locked(self):
        """Sisip ulang akun DB yang hilang sesudah Start Installation
        ulang / restore (config Xray tertimpa template, user sistem
        SSH terhapus, userpass Hysteria2 tertimpa).

        Verifikasi exact PER USER PER INBOUND yang seharusnya
        (expected_tags): client ada tepat sekali, email dan
        kredensial sesuai protokol, inbound tujuan lengkap. Fan-out
        hilang sebagian = incomplete dengan rincian user/inbound,
        bukan ok; email/kredensial salah dan client dobel
        diperbaiki dari DB lalu diverifikasi ulang, sisa yang
        tidak bisa diperbaiki tetap incomplete. Akun limitip-locked
        tidak disisipkan ulang dan client-nya yang ter-merge
        dihapus; akun expired tidak dihidupkan dan client-nya yang
        ter-merge dihapus dari semua inbound. Satu akun gagal tidak
        menghentikan sisanya, xray (dan hysteria2 bila ada
        akunnya) diverifikasi active.

        Return laporan {synced, ok, skipped_expired, skipped_locked,
        removed_expired, removed_locked, failed, incomplete,
        xray_active, complete} — field lama tetap ada, field baru
        aditif. complete False = BELUM LENGKAP, jangan diklaim
        sukses. failed/incomplete tidak memuat kredensial."""
        report = {"synced": 0, "ok": 0, "skipped_expired": 0,
                  "skipped_locked": 0, "removed_expired": 0,
                  "removed_locked": 0, "removed_orphan": 0,
                  "failed": [], "incomplete": [],
                  "xray_active": False, "complete": False}

        def gagal(proto, user, pesan, problems=None):
            report["failed"].append("%s/%s: %s" % (proto, user, pesan))
            if problems:
                report["incomplete"].extend(problems)
            else:
                report["incomplete"].append(
                    {"proto": proto, "user": user, "inbound": "",
                     "masalah": pesan})

        try:
            cfg = self._config_text()
        except Exception as e:
            gagal("config", "", str(e))
            return report
        today = date.today()
        locked = self.locked_users()
        ssh_locked = self._ssh_locked_users()
        ada_hy2 = False
        semua_akun, masalah_db = self._semua_akun_sinkron()
        for masalah in masalah_db:
            gagal(masalah["proto"], masalah["user"],
                  masalah["masalah"], [masalah])
        terhitung = {}
        for a in semua_akun:
            try:
                try:
                    exp = date.fromisoformat(a["exp"])
                except ValueError:
                    raise StateError("tanggal exp tidak valid: %s"
                                     % a["exp"])
                if a.get("trial_epoch"):
                    expired = a["trial_epoch"] <= time.time()
                else:
                    expired = exp < today
                terkunci = (a["proto"] in XRAY_PROTOS and
                            a["user"] in locked) or \
                    (a["proto"] == "ssh" and
                     a["user"] in ssh_locked)
                if expired or terkunci:
                    if expired:
                        report["skipped_expired"] += 1
                    if terkunci:
                        report["skipped_locked"] += 1
                    if a["proto"] in XRAY_PROTOS:
                        hasil = {}
                        # Kredensial yang sama dipakai akun aktif
                        # protokol lain tidak ikut terhapus dari
                        # inbound protokol itu.
                        lindungi = set()
                        email_aktif_lain = False
                        for lain in semua_akun:
                            if lain is a or \
                                    lain["proto"] not in XRAY_PROTOS:
                                continue
                            try:
                                lain_exp = date.fromisoformat(
                                    lain["exp"])
                            except ValueError:
                                continue
                            lain_aktif = (
                                lain["trial_epoch"] > time.time()
                                if lain.get("trial_epoch")
                                else lain_exp >= today) and \
                                lain["user"] not in locked
                            if not lain_aktif:
                                continue
                            if lain["id"] == a["id"]:
                                lindungi.update(
                                    self.expected_tags(
                                        lain["proto"]))
                            if lain["proto"] == a["proto"] and \
                                    lain["user"] == a["user"]:
                                email_aktif_lain = True

                        def fn_purge(text, a=a, hasil=hasil,
                                     lindungi=lindungi,
                                     purge_email=not email_aktif_lain):
                            baru, terhapus, sisa = \
                                self._purge_client_text(
                                    text, a["proto"], a["user"],
                                    a["id"],
                                    lindungi_tags=lindungi,
                                    purge_email=purge_email)
                            hasil["terhapus"] = terhapus
                            hasil["sisa"] = sisa
                            return baru

                        self._locked_config_edit(fn_purge)
                        if hasil.get("terhapus"):
                            kunci = ("removed_expired" if expired
                                     else "removed_locked")
                            report[kunci] += 1
                        if hasil.get("sisa"):
                            gagal(a["proto"], a["user"],
                                  "client %s belum bersih: %s"
                                  % ("expired" if expired
                                     else "terkunci",
                                     self._format_problems(
                                         hasil["sisa"])),
                                  hasil["sisa"])
                    elif a["proto"] == "hysteria2" and expired:
                        if self._purge_hy2_account(a):
                            ada_hy2 = True
                            report["removed_expired"] += 1
                    elif a["proto"] == "ssh":
                        if expired:
                            self._expire_ssh_account(a)
                        if terkunci:
                            self._lock_ssh_account(a)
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
                    gagal(a["proto"], a["user"],
                          "protokol tidak dikenal, tidak disinkron")
                    continue
                cfg = self._config_text()
                problems, missing = self._client_problems(
                    cfg, a["proto"], a["user"], a["id"])
                missing_awal = list(missing)
                diperbaiki = False
                if any(p["masalah"] in (
                        "email client salah", "client dobel",
                        "email dipakai kredensial lain",
                        "method shadowsocks salah")
                       for p in problems):
                    hasil = {}

                    def fn_repair(text, a=a, hasil=hasil):
                        baru, berubah = self._repair_client_text(
                            text, a["proto"], a["user"], a["id"])
                        hasil["berubah"] = berubah
                        return baru

                    self._locked_config_edit(fn_repair)
                    diperbaiki = bool(hasil.get("berubah"))
                    cfg = self._config_text()
                    problems, missing = self._client_problems(
                        cfg, a["proto"], a["user"], a["id"])
                if missing:
                    # Sisip hanya inbound yang client-nya hilang;
                    # masalah keras di inbound lain tetap dilaporkan
                    # incomplete sesudah perbaikan sebagian ini.
                    self.xray_add_account(a["proto"], a["user"],
                                          a["id"], only_tags=missing)
                    cfg = self._config_text()
                    problems, missing = self._client_problems(
                        cfg, a["proto"], a["user"], a["id"])
                if problems:
                    gagal(a["proto"], a["user"],
                          "client belum lengkap: %s"
                          % self._format_problems(problems),
                          problems)
                elif missing:
                    gagal(a["proto"], a["user"],
                          "client masih hilang di inbound %s"
                          % ", ".join(missing))
                else:
                    # synced hanya bila benar-benar ada yang
                    # disisipkan dan hasil akhir lengkap exact.
                    kunci_hitung = ("synced"
                                    if (missing_awal or diperbaiki)
                                    else "ok")
                    report[kunci_hitung] += 1
                    terhitung[(a["proto"], a["user"])] = \
                        kunci_hitung
            except Exception as e:
                gagal(a["proto"], a["user"], str(e))
        # Client yatim dibersihkan sebelum verifikasi akhir:
        # hanya bila DB terbaca bersih semua (baris DB rusak =
        # akunnya tidak dikenal, client-nya jangan ikut terhapus
        # diam-diam; incomplete DB sudah dilaporkan).
        try:
            _akun_yatim, _masalah_yatim = \
                self._semua_akun_sinkron()
            if not _masalah_yatim:
                _locked_y = self.locked_users()
                _today_y = date.today()
                aktif_per_proto = {p: set() for p in XRAY_PROTOS}
                for _a in _akun_yatim:
                    if _a["proto"] not in XRAY_PROTOS:
                        continue
                    try:
                        _exp_y = date.fromisoformat(_a["exp"])
                    except ValueError:
                        continue
                    _aktif_y = (
                        _a["trial_epoch"] > time.time()
                        if _a.get("trial_epoch")
                        else _exp_y >= _today_y) and \
                        _a["user"] not in _locked_y
                    if _aktif_y:
                        aktif_per_proto[_a["proto"]].add(
                            (_a["user"], _a["id"]))
                _hasil_yatim = {}

                def _fn_yatim(text, _h=_hasil_yatim,
                              _aktif=aktif_per_proto):
                    baru, terhapus, sisa = \
                        self._purge_orphan_text(text, _aktif)
                    _h["terhapus"] = terhapus
                    _h["sisa"] = sisa
                    return baru

                self._locked_config_edit(_fn_yatim)
                report["removed_orphan"] = \
                    _hasil_yatim.get("terhapus", 0)
                for _p in _hasil_yatim.get("sisa") or []:
                    gagal(_p["proto"], _p["user"], _p["masalah"],
                          [_p])
        except Exception as e:
            gagal("config", "", "bersihkan client yatim: %s" % e)
        # Verifikasi akhir: DB + trial + locked DIBACA ULANG dulu
        # (akun/kunci bisa berubah selama sinkron; purge/repair
        # akun lain juga tidak boleh membuat akun yang tadi ok
        # jadi hilang tanpa incomplete). Akun aktif wajib lengkap
        # exact, akun expired/terkunci wajib bersih dari config,
        # SSH terkunci wajib terbukti terkunci/tidak dibuat.
        try:
            today = date.today()
            locked = self.locked_users()
            ssh_locked = self._ssh_locked_users()
            semua_akun, masalah_db = self._semua_akun_sinkron()
            for masalah in masalah_db:
                if not any(q["proto"] == masalah["proto"]
                           and q["user"] == masalah["user"]
                           and q["masalah"] == masalah["masalah"]
                           for q in report["incomplete"]):
                    gagal(masalah["proto"], masalah["user"],
                          masalah["masalah"], [masalah])
            cfg = self._config_text()

            def _aktif(a):
                try:
                    exp_a = date.fromisoformat(a["exp"])
                except ValueError:
                    return False
                if a.get("trial_epoch"):
                    if a["trial_epoch"] <= time.time():
                        return False
                elif exp_a < today:
                    return False
                if a["proto"] in XRAY_PROTOS and \
                        a["user"] in locked:
                    return False
                if a["proto"] == "ssh" and a["user"] in ssh_locked:
                    return False
                return True

            for a in semua_akun:
                if a["proto"] == "hysteria2":
                    ada_hy2 = True
                if a["proto"] == "ssh":
                    if a["user"] in ssh_locked and not self.mock:
                        import pwd
                        try:
                            pw = pwd.getpwnam(a["user"])
                        except KeyError:
                            pw = None
                        if pw is not None and pw.pw_uid >= 1000 and \
                                self._ssh_shell_akun(pw.pw_shell) and \
                                self._ssh_system_locked(
                                    a["user"]) is not True:
                            gagal(a["proto"], a["user"],
                                  "user SSH terkunci masih aktif "
                                  "(verifikasi akhir)")
                    continue
                if a["proto"] == "hysteria2":
                    if not _aktif(a) and \
                            os.path.isfile(self._hy2_config()):
                        try:
                            import yaml
                            with open(self._hy2_config()) as f:
                                data = yaml.safe_load(f) or {}
                            up = (data.get("auth") or {}).get(
                                "userpass") or {}
                            if a["user"] in up:
                                gagal(a["proto"], a["user"],
                                      "akun Hysteria2 expired "
                                      "masih ada di config "
                                      "(verifikasi akhir)")
                        except Exception as e:
                            gagal(a["proto"], a["user"], str(e))
                    continue
                if a["proto"] not in XRAY_PROTOS:
                    continue
                if _aktif(a):
                    problems, _ = self._client_problems(
                        cfg, a["proto"], a["user"], a["id"])
                else:
                    email_lain = any(
                        lain is not a and _aktif(lain)
                        and lain["proto"] == a["proto"]
                        and lain["user"] == a["user"]
                        for lain in semua_akun)
                    problems = []
                    for tag in self._all_config_tags(cfg):
                        clients, masalah = \
                            self._clients_in_inbound(cfg, tag)
                        if masalah:
                            continue
                        if any(str(c.get("id", "")) == a["id"]
                               or str(c.get("password", ""))
                               == a["id"]
                               or (not email_lain
                                   and tag in self.expected_tags(
                                       a["proto"])
                                   and str(c.get("email", ""))
                                   == a["user"])
                               for c in clients):
                            problems.append({
                                "proto": a["proto"],
                                "user": a["user"], "inbound": tag,
                                "masalah": "client expired/"
                                           "terkunci masih ada"})
                baru = [p for p in problems if not any(
                    q["proto"] == p["proto"]
                    and q["user"] == p["user"]
                    and q["inbound"] == p["inbound"]
                    and q["masalah"] == p["masalah"]
                    for q in report["incomplete"])]
                if baru:
                    kunci_hitung = terhitung.pop(
                        (a["proto"], a["user"]), None)
                    if kunci_hitung and report[kunci_hitung] > 0:
                        report[kunci_hitung] -= 1
                    gagal(a["proto"], a["user"],
                          "client belum lengkap (verifikasi akhir): "
                          "%s" % self._format_problems(baru), baru)
        except Exception as e:
            gagal("config", "", str(e))
        # Fan-out struktural: inbound tujuan yang hilang/marker
        # hilang/clients tidak terbaca membuat sinkron belum
        # lengkap walau tidak ada akun aktif protokol itu.
        try:
            cfg = self._config_text()
            for proto in XRAY_PROTOS:
                for tag in self.expected_tags(proto):
                    _, masalah = self._clients_in_inbound(cfg, tag)
                    if masalah:
                        pesan = "inbound %s: %s" % (tag, masalah)
                        if not any(p["inbound"] == tag and
                                   p["masalah"] == masalah
                                   for p in report["incomplete"]):
                            gagal("config", "", pesan,
                                  [{"proto": proto, "user": "",
                                    "inbound": tag,
                                    "masalah": masalah}])
        except Exception as e:
            gagal("config", "", str(e))
        report["xray_active"] = self.xray_restart()
        if not report["xray_active"]:
            gagal("xray", "", "xray tidak active sesudah restart")
        if ada_hy2 and not self._hy2_restart_verified():
            gagal("hysteria2", "",
                  "hysteria2 tidak active sesudah restart")
        report["complete"] = not report["failed"]
        return report

    def xray_del_account(self, proto, cid, user=""):
        """Hapus client berkredensial `cid` dari semua inbound
        (dan beremail `user` dari inbound protokolnya bila user
        diketahui). Parameter user aditif, pemanggil lama tetap
        jalan."""
        lindungi = set()
        for lain in self.accounts():
            if lain["id"] == cid and lain["proto"] != proto \
                    and lain["proto"] in XRAY_PROTOS:
                lindungi.update(self.expected_tags(lain["proto"]))

        def fn(text):
            baru, _, _ = self._purge_client_text(
                text, proto, user, cid, lindungi_tags=lindungi)
            return baru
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
                self.xray_del_account(proto, cid, user)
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
            self.xray_del_account(proto, acc["id"], user)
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
        if acc.get("trial_epoch"):
            base = max(base, date.fromtimestamp(acc["trial_epoch"]))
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

    @staticmethod
    def _unit_text(path):
        try:
            return open(path, encoding="utf-8",
                        errors="replace").read()
        except OSError:
            return ""

    @staticmethod
    def _exec_tokens(unit_text):
        m = re.search(r"(?m)^ExecStart=(.*(?:\\\r?\n.*)*)",
                      unit_text or "")
        if not m:
            return []
        isi = m.group(1).replace("\\\r\n", " ").replace("\\\n", " ")
        try:
            return shlex.split(isi)
        except ValueError:
            return isi.split()

    @classmethod
    def _unit_binary_ok(cls, unit_text):
        """Binary ExecStart unit benar-benar ada+executable.
        Berbeda dengan _loopback_unit_ok lama yang meloloskan
        path tak terverifikasi: untuk gerbang output (*_ready),
        binary yang tidak bisa dibuktikan ada = jalur mati."""
        tokens = cls._exec_tokens(unit_text)
        if not tokens:
            return False
        binary = tokens[0].strip("\"'").lstrip("-+!@:")
        if not binary or "$" in binary:
            return False
        if not binary.startswith("/"):
            binary = shutil.which(binary) or ""
            if not binary:
                return False
        return os.path.isfile(binary) and os.access(binary, os.X_OK)

    @classmethod
    def _domain_di_exec(cls, unit_text, domain):
        if not domain:
            return False
        for tok in cls._exec_tokens(unit_text):
            tok = tok.strip("\"'").rstrip(",")
            if tok == domain or tok.startswith(domain + ":") or \
                    tok.endswith("=" + domain):
                return True
        return False

    @staticmethod
    def _pubkey_ok(pub):
        pub = (pub or "").strip()
        return bool(re.match(r"^[0-9a-fA-F]{64}$", pub)
                    or re.match(r"^[A-Za-z0-9+/]{43}=$", pub))

    @classmethod
    def _pubkey_cocok(cls, unit_text, pub, hanya_max=False):
        """Pubkey yang ditampilkan cocok dengan pasangan kunci di
        unit, SEJAUH bisa ditentukan: token path *.key di
        ExecStart (relatif terhadap WorkingDirectory=) yang file
        *.pub pasangannya ada harus sama persis. Tidak ada token
        kunci yang bisa ditentukan = tidak terbukti salah (panel
        tetap harus cek live), pasangan ada tapi beda = jalur
        mati, jangan tampilkan. Unit front memuat DUA keypair
        (1FTunnel server.key + MaxDNS -max-privkey-file max.key):
        token sesudah -max-privkey-file hanya untuk pubkey
        MaxDNS (hanya_max=True), jalur lain mengabaikannya —
        kalau dicampur, pubkey 1FTunnel dinilai tidak cocok
        gara-gara pasangan max.pub."""
        if not pub:
            return False
        m = re.search(r"(?m)^WorkingDirectory=\s*(\S+)",
                      unit_text or "")
        workdir = m.group(1).strip("\"'") if m else ""
        pasangan = set()
        tokens = cls._exec_tokens(unit_text)
        for i, tok in enumerate(tokens):
            tok = tok.strip("\"'").rstrip(",")
            kunci_max = tok.startswith("-max-privkey-file=") or (
                i > 0 and tokens[i - 1].strip("\"'")
                == "-max-privkey-file")
            if kunci_max != hanya_max:
                continue
            if "=" in tok and tok.rsplit("=", 1)[1].endswith(
                    (".key", ".pub")):
                tok = tok.rsplit("=", 1)[1]
            if not tok.endswith((".key", ".pub")):
                continue
            path = tok
            if not os.path.isabs(path):
                if not workdir:
                    continue
                path = os.path.join(workdir, path)
            pub_path = path[:-4] + ".pub" if path.endswith(".key") \
                else path
            try:
                isi = open(pub_path).read().strip()
            except OSError:
                continue
            if isi:
                pasangan.add(isi)
        # Unit bisa memuat kunci jalur lain; pubkey tampil cukup
        # cocok dengan salah satu pasangan yang bisa ditentukan.
        # Tidak ada pasangan terbaca = tidak terbukti salah.
        return not pasangan or pub.strip() in pasangan

    def _service_active(self, nama):
        """systemctl is-active; mock = tidak dicek live (gerbang
        file/unit tetap jalan). Non-mock yang tidak bisa
        dibuktikan active = tidak ready."""
        if self.mock:
            return True
        try:
            r = run_pg(["systemctl", "is-active", nama], timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            return False
        return r.stdout.strip() == "active"

    def _port_listen(self, port, udp_only=False):
        """Port lokal benar-benar listen dari /proc/net/{udp,tcp}
        (mock = tidak dicek live). UDP: remote port 0; TCP: state
        LISTEN (0A)."""
        if self.mock:
            return True
        hexport = "%04X" % port
        berkas = [("/proc/net/udp", True), ("/proc/net/udp6", True)]
        if not udp_only:
            berkas += [("/proc/net/tcp", False),
                       ("/proc/net/tcp6", False)]
        for path, is_udp in berkas:
            try:
                lines = open(path).read().splitlines()[1:]
            except OSError:
                continue
            for ln in lines:
                parts = ln.split()
                if len(parts) < 4:
                    continue
                local, remote, state = parts[1], parts[2], parts[3]
                if not local.upper().endswith(":" + hexport):
                    continue
                if is_udp:
                    if remote.upper().endswith(":0000"):
                        return True
                elif state.upper() == "0A":
                    return True
        return False

    @staticmethod
    def _slowdns_pairs(svc):
        """Pasangan -dnstt-domain/-dnstt-forward yang bersebelahan
        di unit binary kita: Surya :5302, DNSTT DeemXray :5353.
        Urutan pasangan dan urutan flag dalam pasangan bebas;
        pemasangan rakus kiri-ke-kanan + hanya flag bersebelahan
        supaya domain tidak tertukar pasangan sebelahnya."""
        m_exec = re.search(r"(?m)^ExecStart=.*(?:\\\r?\n.*)*",
                           svc or "")
        svc_pair = (m_exec.group(0) if m_exec else "") \
            .replace("\\\r\n", " ").replace("\\\n", " ")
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
        return pasangan

    @staticmethod
    def _exec_token_spans(text):
        """[(token_bersih, awal, akhir)] token ExecStart saja
        (baris continuation ikut), offset terhadap text utuh.
        Komentar/baris lain unit tidak pernah ikut terbaca."""
        m = re.search(r"(?m)^ExecStart=.*(?:\\\r?\n.*)*",
                      text or "")
        if not m:
            return [], None
        seg = m.group(0)
        toks = []
        for tm in re.finditer(r"\S+", seg):
            tok = tm.group(0)
            if tok == "\\":
                continue
            toks.append((tok.strip("\"'"),
                         m.start() + tm.start(),
                         m.start() + tm.end()))
        return toks, m

    @classmethod
    def _ns1ft_dari_unit(cls, svc):
        """Domain positional ns1ft sebelum 127.0.0.1:2222 di
        ExecStart, TANPA syarat ada pasangan DNSTT :5353 di
        depannya: bentuk template `-dnstt-forward 127.0.0.1:5353
        <ns1ft> 127.0.0.1:2222`, bentuk tanpa DNSTT `<ns1ft>
        127.0.0.1:2222`, dan bentuk lama `-dnstt-forward x
        <ns1ft> 127.0.0.1:2222` semuanya dikenali. Nilai flag
        -hc-domain/-xray-domain/-dnstt-domain/-hc-upstream yang
        kebetulan sebelum 2222 bukan ns1ft. Positional terakhir
        yang menang (custom operator ditempel sesudah turunan)."""
        toks, _m = cls._exec_token_spans(svc)
        nilai = [t[0] for t in toks]
        hasil = ""
        for i, tok in enumerate(nilai):
            if tok != "127.0.0.1:2222" or i < 1:
                continue
            dom = nilai[i - 1]
            if not valid_domain(dom):
                continue
            sebelum = nilai[i - 2] if i >= 2 else ""
            if sebelum in ("-hc-domain", "-xray-domain",
                           "-dnstt-domain", "-dnstt-forward",
                           "-hc-upstream", "-hc-forward"):
                continue
            hasil = dom
        return hasil

    @classmethod
    def _ganti_ns1ft_unit(cls, text, baru):
        """Ganti token positional ns1ft di ExecStart saja.
        Return text baru, atau None bila pola tidak ditemukan."""
        toks, _m = cls._exec_token_spans(text)
        nilai = [t[0] for t in toks]
        target = None
        for i, tok in enumerate(nilai):
            if tok != "127.0.0.1:2222" or i < 1:
                continue
            dom = nilai[i - 1]
            if not valid_domain(dom):
                continue
            sebelum = nilai[i - 2] if i >= 2 else ""
            if sebelum in ("-hc-domain", "-xray-domain",
                           "-dnstt-domain", "-dnstt-forward",
                           "-hc-upstream", "-hc-forward"):
                continue
            target = toks[i - 1]
        if target is None:
            return None
        _dom, awal, akhir = target
        lama = text[awal:akhir]
        if len(lama) >= 2 and lama[0] in "'\"" and \
                lama[-1] == lama[0]:
            return text[:awal + 1] + baru + text[akhir - 1:]
        return text[:awal] + baru + text[akhir:]

    @classmethod
    def _seg_exec(cls, text):
        m = re.search(r"(?m)^ExecStart=.*(?:\\\r?\n.*)*",
                      text or "")
        return m.group(0) if m else ""

    @classmethod
    def _ganti_flag_exec(cls, text, flag, baru):
        """Ganti nilai flag `flag` HANYA di ExecStart (bentuk
        spasi maupun =). Flag sama di komentar/Description unit
        tidak disentuh dan tidak dihitung ada. Return text baru
        atau None bila flag tidak ada di ExecStart."""
        toks, _m = cls._exec_token_spans(text)
        nilai = [t[0] for t in toks]
        for i, tok in enumerate(nilai):
            if tok == flag and i + 1 < len(toks):
                _v, awal, akhir = toks[i + 1]
                lama = text[awal:akhir]
                if len(lama) >= 2 and lama[0] in "'\"" and \
                        lama[-1] == lama[0]:
                    return text[:awal + 1] + baru + text[akhir - 1:]
                return text[:awal] + baru + text[akhir:]
            if tok.startswith(flag + "="):
                _v, awal, akhir = toks[i]
                lama = text[awal:akhir]
                pos = lama.find("=")
                return text[:awal + pos + 1] + baru + text[akhir:]
        return None

    @classmethod
    def _ganti_pasangan_forward(cls, text, port, baru):
        """Ganti domain pasangan -dnstt-domain/-dnstt-forward
        yang forward-nya berakhir :<port>, HANYA di ExecStart
        (5353 DNSTT, 5302 Surya; urutan flag dalam pasangan dan
        bentuk -flag nilai / -flag=nilai bebas, continuation
        ikut). Pasangan port lain dan -dnstt-domain di komentar
        tidak disentuh. Return text baru / None bila pasangan
        tidak ditemukan."""
        toks, _m = cls._exec_token_spans(text)
        nilai = [t[0] for t in toks]

        def flag_nilai(i, nama):
            """(nilai, indeks_token_nilai, awalan_=) bila token i
            flag `nama` bentuk spasi maupun =."""
            if i >= len(nilai):
                return None
            if nilai[i] == nama and i + 1 < len(nilai):
                return nilai[i + 1], i + 1, ""
            if nilai[i].startswith(nama + "="):
                return nilai[i][len(nama) + 1:], i, nama + "="
            return None

        i = 0
        while i < len(nilai):
            dom = flag_nilai(i, "-dnstt-domain")
            fwd = flag_nilai(i, "-dnstt-forward")
            pasangan = None
            if dom:
                j = dom[1] + 1
                fwd2 = flag_nilai(j, "-dnstt-forward")
                if fwd2 and fwd2[0].endswith(":%d" % port):
                    pasangan = dom
            elif fwd and fwd[0].endswith(":%d" % port):
                j = fwd[1] + 1
                dom2 = flag_nilai(j, "-dnstt-domain")
                if dom2:
                    pasangan = dom2
            if pasangan:
                _v, idx, awalan = pasangan
                _tok, awal, akhir = toks[idx]
                lama = text[awal:akhir]
                if awalan:
                    # -dnstt-domain=<lama>: ganti sesudah '='.
                    pos = lama.find("=")
                    return (text[:awal + pos + 1] + baru
                            + text[akhir:])
                if len(lama) >= 2 and lama[0] in "\"'" and \
                        lama[-1] == lama[0]:
                    return (text[:awal + 1] + baru
                            + text[akhir - 1:])
                return text[:awal] + baru + text[akhir:]
            i += 1
        return None

    def slowdns_info(self):
        """Baca domain+pubkey SlowDNS (HC + Surya + 1FTunnel + DNSTT + MaxDNS).

        Field domain lama tetap: nilai aktual dari unit/file state
        custom yang ada (BUKAN turunan nama — ns1ft tidak lagi
        ditebak dari x1ft), kecuali dnstt_domain yang tetap
        digerbang pasangan :5353 + inbound vless-dnstt seperti
        sebelumnya. Field *_actual aditif memuat nilai custom
        existing apa adanya untuk form edit nameserver, termasuk
        DNSTT yang outputnya sedang digerbang.

        hc_loopback/surya_loopback = rantai struktural lengkap:
        forward di unit front + unit loopback + binarynya + domain
        di ExecStart loopback sama dengan nameserver aktual.
        Field *_ready aditif adalah gerbang output: struktural +
        domain persis flag unit front + pubkey valid/cocok sejauh
        bisa ditentukan + (non-mock) service active + port listen.
        Domain+pubkey dari file state saja tidak pernah ready."""
        front_path = self._unit_path("RZ_SLOWDNS_1FT_SERVICE",
                                     "slowdns-1ftunnel.service")
        hc_path = self._unit_path("RZ_SLOWDNS_HC_SERVICE",
                                  "slowdns-hc-loopback.service")
        surya_path = self._unit_path(
            "RZ_SLOWDNS_SURYA_SERVICE",
            "slowdns-surya-loopback.service")
        svc = self._unit_text(front_path)
        hc_unit = self._unit_text(hc_path)
        surya_unit = self._unit_text(surya_path)

        def flag_domain(flag):
            # Hanya token ExecStart: flag di komentar/Description
            # unit bukan flag yang dijalankan binary (dulu regex
            # seluruh file membuat jalur mati terlihat ready).
            toks = self._exec_tokens(svc)
            for i, tok in enumerate(toks):
                tok = tok.strip("\"'")
                if tok == flag and i + 1 < len(toks):
                    return toks[i + 1].strip("\"'")
                if tok.startswith(flag + "="):
                    return tok[len(flag) + 1:].strip("\"'")
            return ""

        x1ft_flag = flag_domain("-xray-domain")
        hc_flag = flag_domain("-hc-domain")
        # MaxDNS (Shadowsocks SlowDNS): flag di unit front yang
        # sama, keypair sendiri (max.key/max.pub), upstream
        # loopback 443 (HAProxy -> ss-ws TLS). Absen di bahan
        # lama = jalur tidak ada, bukan instalasi rusak.
        max_flag = flag_domain("-max-domain")
        max_privkey = flag_domain("-max-privkey-file")
        max_upstream = flag_domain("-max-upstream")
        max_actual = max_flag or self._read("slowdns-max-domain")
        ns1ft_flag = self._ns1ft_dari_unit(svc)
        x1ft = x1ft_flag or self._read("slowdns-x1ft-domain")
        hc = hc_flag or self._read("slowdns-domain")
        # Aktual custom existing, bukan turunan x1ft->ns1ft:
        # nameserver SSH yang tidak ada di unit/state memang kosong.
        ns1ft = ns1ft_flag or self._read("slowdns-ns1ft-domain")
        pasangan = self._slowdns_pairs(svc)
        surya_pair = next((dm for dm, fw in pasangan
                           if fw.endswith(":5302")), "")
        dnstt_pair = next((dm for dm, fw in pasangan
                           if fw.endswith(":5353")), "")
        alias_pair = next((dm for dm, fw in pasangan
                           if fw.endswith(":5354")), "")
        surya = surya_pair or self._read("slowdns-surya-domain")
        dnstt_actual = dnstt_pair or self._read("dnstt-domain")
        alias_actual = alias_pair or self._read("dnstt-alias-domain")
        # DNSTT DeemXray: dnstt_domain HANYA pasangan forward
        # :5353 + inbound vless-dnstt (gerbang lama dipertahankan).
        dnstt = ""
        inbound_domain = ""
        alias_domain = ""
        alias_inbound_domain = ""
        try:
            cfg = self._config_text()
        except (StateError, OSError):
            cfg = ""
        if dnstt_pair and cfg and self.has_tag(cfg, "vless-dnstt"):
            dnstt = dnstt_pair
            b = self._inbound_bounds(cfg, "vless-dnstt")
            if b:
                dm = re.search(r'"domain"\s*:\s*"([^"]*)"',
                               cfg[b[0]:b[1]])
                inbound_domain = dm.group(1) if dm else ""
        # Alias standar: pasangan :5354 + inbound
        # vless-dnstt-alias, gerbang sama pola :5353.
        if alias_pair and cfg and \
                self.has_tag(cfg, "vless-dnstt-alias"):
            alias_domain = alias_pair
            b = self._inbound_bounds(cfg, "vless-dnstt-alias")
            if b:
                dm = re.search(r'"domain"\s*:\s*"([^"]*)"',
                               cfg[b[0]:b[1]])
                alias_inbound_domain = dm.group(1) if dm else ""

        def baca_pub(env_name, bawaan, state_name):
            for pth in (os.environ.get(env_name, bawaan),
                        os.path.join(self.dir, state_name)):
                try:
                    isi = open(pth).read().strip()
                    if isi:
                        return isi
                except OSError:
                    pass
            return ""

        surya_pub = baca_pub("RZ_SLOWDNS_SURYA_PUBKEY_FILE",
                             "/root/slowdns-surya/server.pub",
                             "slowdns-surya.pub")
        hc_pub = baca_pub("RZ_SLOWDNS_HC_PUBKEY_FILE",
                          "/root/slowdns/server.pub",
                          "slowdns-hc.pub")
        pub = baca_pub("RZ_SLOWDNS_1FT_PUBKEY_FILE",
                       "/root/slowdns-1ftunnel/server.pub",
                       "slowdns-1ftunnel.pub")
        # max.pub pasangan -max-privkey-file di unit didahulukan:
        # pubkey yang ditampilkan harus pasangan kunci yang
        # benar-benar dipakai binary, bukan file sisa. Tanpa flag
        # privkey, jalur baku bahan + state panel jadi cadangan.
        max_pub = ""
        if max_privkey:
            pasangan_pub = (max_privkey[:-4] + ".pub"
                            if max_privkey.endswith(".key")
                            else max_privkey + ".pub")
            try:
                max_pub = open(pasangan_pub).read().strip()
            except OSError:
                max_pub = ""
        if not max_pub:
            max_pub = baca_pub("RZ_SLOWDNS_MAX_PUBKEY_FILE",
                               "/root/slowdns-1ftunnel/max.pub",
                               "slowdns-max.pub")
        hc_forward = flag_domain("-hc-forward") == "127.0.0.1:5301" \
            or flag_domain("-hc-upstream") == "127.0.0.1:5301"
        front_ok = bool(svc) and self._unit_binary_ok(svc)
        hc_loopback = bool(
            hc_forward and self._loopback_unit_ok(hc_path)
            and self._unit_binary_ok(hc_unit)
            and self._domain_di_exec(hc_unit, hc))
        surya_loopback = bool(
            surya_pair and self._loopback_unit_ok(surya_path)
            and self._unit_binary_ok(surya_unit)
            and self._domain_di_exec(surya_unit, surya))
        front_live = bool(front_ok
                          and self._service_active(
                              "slowdns-1ftunnel")
                          and self._port_listen(53, udp_only=True))
        return {
            "x1ft_domain": x1ft,
            "x1ft_domain_actual": x1ft,
            "ns1ft_domain": ns1ft,
            "ns1ft_domain_actual": ns1ft,
            "pubkey": pub,
            "hc_domain": hc,
            "hc_domain_actual": hc,
            "hc_pubkey": hc_pub,
            "hc_loopback": hc_loopback,
            "dnstt_domain": dnstt,
            "dnstt_domain_actual": dnstt_actual,
            "surya_domain": surya,
            "surya_domain_actual": surya,
            "surya_pubkey": surya_pub,
            "surya_loopback": surya_loopback,
            "front_ok": front_ok,
            "x1ft_ready": bool(
                front_live and x1ft_flag and x1ft_flag == x1ft
                and self._pubkey_ok(pub)
                and self._pubkey_cocok(svc, pub)),
            "ns1ft_ready": bool(
                front_live and ns1ft_flag and ns1ft_flag == ns1ft
                and self._pubkey_ok(pub)
                and self._pubkey_cocok(svc, pub)),
            "hc_ready": bool(
                front_live and hc_flag and hc_flag == hc
                and hc_loopback and self._pubkey_ok(hc_pub)
                and self._pubkey_cocok(hc_unit, hc_pub)
                and self._service_active("slowdns-hc-loopback")
                and self._port_listen(5301)),
            "surya_ready": bool(
                front_live and surya_pair and surya_pair == surya
                and surya_loopback and self._pubkey_ok(surya_pub)
                and self._pubkey_cocok(surya_unit, surya_pub)
                and self._service_active("slowdns-surya-loopback")
                and self._port_listen(5302)),
            "dnstt_ready": bool(
                front_live and dnstt and dnstt_pair == dnstt
                and inbound_domain.strip().lower().rstrip(".")
                == dnstt.strip().lower().rstrip(".")
                and self._service_active("xray")
                and self._port_listen(5353)),
            "dnstt_pair": dnstt_pair,
            "dnstt_inbound_domain": inbound_domain,
            "dnstt_alias_domain": alias_domain,
            "dnstt_alias_domain_actual": alias_actual,
            "dnstt_alias_pair": alias_pair,
            "dnstt_alias_inbound_domain": alias_inbound_domain,
            "dnstt_alias_ready": bool(
                front_live and alias_domain
                and alias_pair == alias_domain
                and alias_inbound_domain.strip().lower().rstrip(".")
                == alias_domain.strip().lower().rstrip(".")
                and self._service_active("xray")
                and self._port_listen(5354)),
            "port_5354_listen": self._port_listen(5354),
            "max_domain": max_flag,
            "max_domain_actual": max_actual,
            "max_pubkey": max_pub,
            "max_upstream": max_upstream,
            # Ready MaxDNS: flag -max-domain aktual di unit front
            # + max.pub terbaca 64 hex (format link maxdns://)
            # dan cocok pasangan kunci unit sejauh bisa ditentukan
            # + upstream loopback 443 persis tujuan link SS WS TLS
            # + front live. Method aes-128-gcm dicek di output
            # (SS_METHOD). Flag absen (bahan lama) = tidak ready
            # tapi TIDAK belum lengkap retroaktif.
            "max_ready": bool(
                front_live and max_flag and max_flag == max_actual
                and max_privkey
                and max_upstream in ("127.0.0.1:443",
                                     "localhost:443")
                and re.match(r"^[0-9a-fA-F]{64}$", max_pub or "")
                and self._pubkey_cocok(svc, max_pub,
                                       hanya_max=True)),
            "xray_active": self._service_active("xray"),
            "port_5353_listen": self._port_listen(5353),
            "ip": self._read("server-ip"),
        }

    def output_sections(self, acc):
        """[(judul, isi)] format ◇: WS + HC + Surya
        (VLESS/VMess/Trojan/SSH) + 1FTunnel + DNSTT DeemXray
        (VLESS saja) + MaxDNS (Shadowsocks saja). Tanpa QR."""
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
                         "&sni=%s&alpn=http/1.1&type=ws&host=%s&path=%%2Fvless#%s"
                         % (cid, dom, dom, dom, user)))
            secs.append(("◇ VLESS WS non-TLS",
                         "vless://%s@%s:80?encryption=none&security=none"
                         "&type=ws&host=%s&path=%%2Fvless#%s"
                         % (cid, dom, dom, user)))
            secs.append(("◇ VLESS gRPC",
                         "vless://%s@%s:443?encryption=none&security=tls"
                         "&sni=%s&alpn=h2&type=grpc&serviceName=vless-grpc&mode=gun#%s"
                         % (cid, dom, dom, user)))
            # HTTPUpgrade + XHTTP, sama rz_link_vless terminal.
            secs.append(("◇ VLESS HTTPUpgrade TLS",
                         "vless://%s@%s:443?encryption=none&security=tls"
                         "&sni=%s&alpn=http/1.1&type=httpupgrade"
                         "&path=%%2Fvless-httpupgrade#VLESS-HTTPUpgrade-%s"
                         % (cid, dom, dom, user)))
            secs.append(("◇ VLESS HTTPUpgrade non-TLS",
                         "vless://%s@%s:80?encryption=none&security=none"
                         "&type=httpupgrade&path=%%2Fvless-httpupgrade"
                         "#VLESS-HTTPUpgrade-%s" % (cid, dom, user)))
            secs.append(("◇ VLESS XHTTP TLS",
                         "vless://%s@%s:443?encryption=none&security=tls"
                         "&sni=%s&alpn=h2,http/1.1&type=xhttp&host=%s&mode=auto&path=%%2Fvless-xhttp"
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
                alpn = {"ws": "http/1.1", "httpupgrade": "http/1.1",
                        "grpc": "h2", "xhttp": "h2,http/1.1"}.get(net, "")
                j = json.dumps(
                    {"v": "2", "ps": user, "add": dom, "port": port,
                     "id": cid, "aid": "0", "net": net, "path": path,
                     "type": "none", "host": dom, "tls": tls,
                     "sni": dom if tls else "",
                     "alpn": alpn if tls else ""},
                    separators=(",", ":"))
                secs.append(("◇ VMess " + label, "vmess://" +
                             base64.b64encode(j.encode()).decode()))
        elif proto == "trojan":
            secs.append(("◇ Trojan WS TLS",
                         "trojan://%s@%s:443?sni=%s&alpn=http/1.1&type=ws&host=%s"
                         "&path=%%2Ftrojan#%s" % (cid, dom, dom, dom, user)))
            secs.append(("◇ Trojan WS non-TLS",
                         "trojan://%s@%s:80?security=none&type=ws&host=%s"
                         "&path=%%2Ftrojan#%s" % (cid, dom, dom, user)))
            secs.append(("◇ Trojan gRPC",
                         "trojan://%s@%s:443?security=tls&sni=%s&alpn=h2&type=grpc"
                         "&serviceName=trojan-grpc&mode=gun#%s"
                         % (cid, dom, dom, user)))
            secs.append(("◇ Trojan HTTPUpgrade TLS",
                         "trojan://%s@%s:443?security=tls&sni=%s&alpn=http/1.1"
                         "&type=httpupgrade&path=%%2Ftrojan-httpupgrade"
                         "#Trojan-HTTPUpgrade-%s" % (cid, dom, dom, user)))
            secs.append(("◇ Trojan HTTPUpgrade non-TLS",
                         "trojan://%s@%s:80?security=none&type=httpupgrade"
                         "&path=%%2Ftrojan-httpupgrade"
                         "#Trojan-HTTPUpgrade-%s" % (cid, dom, user)))
            secs.append(("◇ Trojan XHTTP TLS",
                         "trojan://%s@%s:443?security=tls&sni=%s&alpn=h2,http/1.1&type=xhttp&host=%s"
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
        dom2 = self._read("domain2").strip().lower()
        if dom2 and self.domain2_ready() and proto in (
                "vless", "vmess", "trojan", "shadowsocks"):
            if proto == "vless":
                link2 = ("vless://%s@%s:443?encryption=none&security=tls"
                         "&sni=%s&alpn=http/1.1&type=ws&host=%s&path=%%2Fvless#%s-domain2"
                         % (cid, dom2, dom2, dom2, user))
            elif proto == "vmess":
                j = json.dumps(
                    {"v": "2", "ps": user + "-domain2", "add": dom2,
                     "port": "443", "id": cid, "aid": "0", "net": "ws",
                     "path": "/vmess", "type": "none", "host": dom2,
                     "tls": "tls", "sni": dom2, "alpn": "http/1.1"},
                    separators=(",", ":"))
                link2 = "vmess://" + base64.b64encode(j.encode()).decode()
            elif proto == "trojan":
                link2 = ("trojan://%s@%s:443?sni=%s&alpn=http/1.1&type=ws&host=%s"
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
                and sd.get("hc_ready"):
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
        if proto in ("vless", "vmess", "trojan", "ssh") and sd.get("surya_domain") and sd.get("surya_pubkey") and sd.get("surya_ready"):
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
        # SlowDNS 1FTunnel: VLESS/VMess/Trojan lewat x1ft, SSH
        # lewat ns1ft. Shadowsocks/Hysteria2 tidak punya jalur
        # 1FTunnel di output ini — jangan tampilkan nameserver
        # tanpa link/config yang bisa dipakai. Ready = unit front
        # + binary + flag domain persis + pubkey + live check.
        if proto in ("vless", "vmess", "trojan", "ssh") and \
                sd["pubkey"] and \
                sd.get("ns1ft_ready" if proto == "ssh"
                       else "x1ft_ready"):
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
        # DNSTT DeemXray hanya VLESS, type CAA. Dua domain
        # standar ditampilkan keduanya bila ready: utama
        # dnstt-<domain> :5353 + alias dnstt.<domain> :5354.
        if proto == "vless" and (
                (sd["dnstt_domain"] and sd.get("dnstt_ready"))
                or (sd.get("dnstt_alias_domain")
                    and sd.get("dnstt_alias_ready"))):
            baris_dnstt = []
            if sd["dnstt_domain"] and sd.get("dnstt_ready"):
                baris_dnstt.append(
                    "dnstt://%s@%s:53?protocol=vless&domain=%s"
                    "&dns=1.1.1.1%%3A53&qtype=CAA&transport=udp"
                    "&utls=none#%s-DNSTT"
                    % (cid, sd["ip"] or dom, sd["dnstt_domain"],
                       user))
            if sd.get("dnstt_alias_domain") and \
                    sd.get("dnstt_alias_ready"):
                baris_dnstt.append(
                    "dnstt://%s@%s:53?protocol=vless&domain=%s"
                    "&dns=1.1.1.1%%3A53&qtype=CAA&transport=udp"
                    "&utls=none#%s-DNSTT-alias"
                    % (cid, sd["ip"] or dom,
                       sd["dnstt_alias_domain"], user))
            secs.append(("◇ DNSTT DeemXray",
                         "\n".join(baris_dnstt)
                         + "\nType DNS : CAA\n"
                         "MTU      : 1200 (turunkan 1000/800 bila bengong)"))
        # MaxDNS Shadowsocks SlowDNS: hanya bila rantai lengkap
        # (max_ready: flag -max-domain di unit front + max.pub
        # 64 hex terbaca/cocok + upstream loopback 443 + front
        # live) DAN method akun aes-128-gcm. Bahan lama tanpa
        # flag MaxDNS tidak menampilkan link jalur mati.
        if proto == "shadowsocks" and SS_METHOD == "aes-128-gcm" \
                and sd.get("max_ready") and sd.get("max_domain") \
                and sd.get("max_pubkey"):
            secs.append(("◇ MaxDNS Shadowsocks",
                         "maxdns://%s@%s:53?domain=%s&mode=max"
                         "&resolver=auto&proto=shadowsocks"
                         "&password=%s&method=aes-128-gcm&addr=%s"
                         "&port=443&sni=%s&path=%%2Fss-ws&net=ws"
                         "&tls=1#maxss"
                         % (sd["max_pubkey"], dom, sd["max_domain"],
                            cid, dom, dom)))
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

    def domain2_ready(self):
        """Domain kedua layak ditampilkan sebagai link WS TLS:
        format domain sah, bukan domain utama, dan bila file
        sertifikat bisa ditemukan (env RZ_DOMAIN_CERT/
        RZ_XRAY_CERT atau kandidat di folder state) SAN/CN-nya
        harus memuat domain kedua. Sertifikat tidak ditemukan di
        kandidat itu bukan bukti mati (path bahan tidak dikenal
        rzstate) — panel tetap harus cek sertifikat/routing/DNS
        live sebelum mengklaim domain2 jalan."""
        dom2 = self._read("domain2").strip().lower()
        if not valid_domain(dom2):
            return False
        if dom2 == self.domain().strip().lower():
            return False
        env_cert = os.environ.get("RZ_DOMAIN_CERT") or \
            os.environ.get("RZ_XRAY_CERT")
        kandidat = [env_cert] if env_cert else \
            [os.path.join(self.dir, nama) for nama in
             ("xray.crt", "cert.pem", "fullchain.pem",
              "domain.pem", "haproxy.pem")]
        for path in kandidat:
            if not path or not os.path.isfile(path):
                continue
            try:
                import ssl
                info = ssl._ssl._test_decode_cert(path)
            except Exception:
                # File kandidat tidak terbaca parser bukan bukti
                # sertifikat live mati (format gabungan dll).
                return True
            try:
                from datetime import datetime, timezone
                akhir = datetime.strptime(
                    info.get("notAfter", ""),
                    "%b %d %H:%M:%S %Y %Z").replace(
                        tzinfo=timezone.utc)
                if akhir <= datetime.now(timezone.utc):
                    return False
            except (ValueError, TypeError):
                pass
            nama = {str(v).lower() for k, v in
                    info.get("subjectAltName", ()) if k == "DNS"}
            for rdn in info.get("subject", ()):
                for k, v in rdn:
                    if k == "commonName":
                        nama.add(str(v).lower())
            return dom2 in nama or any(
                n.startswith("*.") and
                dom2.endswith(n[1:]) and
                dom2.count(".") == n.count(".")
                for n in nama)
        return True

    def set_nameservers(self, hc, x1ft, ns1ft, dnstt, surya="",
                        maxdns="", install_lock_held=False):
        """Edit nameserver di bawah lock installer bahan
        non-blocking: instalasi bahan yang sedang jalan tidak
        ditimpa unit/state-nya. Pemanggil yang sudah memegang
        flock bahan sendiri wajib install_lock_held=True."""
        with self._install_lock(already_held=install_lock_held):
            return self._set_nameservers_locked(
                hc, x1ft, ns1ft, dnstt, surya, maxdns)

    def _set_nameservers_locked(self, hc, x1ft, ns1ft, dnstt,
                                surya="", maxdns=""):
        """Edit nameserver SlowDNS (HC/1FTunnel Xray/1FTunnel SSH/
        DNSTT/Surya Tunnel/MaxDNS): tulis file state + unit
        slowdns-1ftunnel (+hc/surya-loopback) + domain inbound
        vless-dnstt, backup unit, restart service.
        Kosong = pertahankan nilai aktual sekarang (custom
        existing dari unit/state, bukan turunan dan bukan nilai
        yang sedang digerbang outputnya).

        Semua prasyarat divalidasi SEBELUM mutasi: unit front
        wajib ada, flag/pasangan nameserver yang diganti wajib
        ada di unit, binary front/loopback yang diganti wajib
        ada, pasangan DNSTT :5353 + inbound/domain config wajib
        ada untuk ganti DNSTT. Kegagalan tulis/config/restart
        sesudah mutasi mengembalikan snapshot unit/state/config
        (rollback) dan restart ulang service lama bila restart
        sempat dimulai — tidak ada state baru tertinggal dengan
        service lama, atau sebaliknya."""
        sd = self.slowdns_info()
        aktual = {"hc": sd.get("hc_domain_actual", sd["hc_domain"]),
                  "x1ft": sd.get("x1ft_domain_actual",
                                 sd["x1ft_domain"]),
                  "ns1ft": sd.get("ns1ft_domain_actual",
                                  sd["ns1ft_domain"]),
                  "dnstt": sd.get("dnstt_domain_actual",
                                  sd["dnstt_domain"]),
                  "surya": sd.get("surya_domain_actual",
                                  sd.get("surya_domain", "")),
                  "max": sd.get("max_domain_actual",
                                sd.get("max_domain", ""))}
        vals = {"hc": (hc or aktual["hc"]).strip().lower(),
                "x1ft": (x1ft or aktual["x1ft"]).strip().lower(),
                "ns1ft": (ns1ft or aktual["ns1ft"]).strip().lower(),
                "dnstt": (dnstt or aktual["dnstt"]).strip().lower(),
                "surya": (surya or aktual["surya"]).strip().lower(),
                "max": (maxdns or aktual["max"]).strip().lower()}
        berubah = {k: vals[k] != (aktual[k] or "").strip().lower()
                   for k in vals}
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
        # Alias DNSTT standar (:5354) tidak ikut diganti Edit
        # Nameserver dan tidak boleh ditimpa nilai field lain.
        alias_actual = (sd.get("dnstt_alias_domain_actual")
                        or "").strip().lower()
        if alias_actual and alias_actual in vals.values() and \
                vals["dnstt"] != alias_actual:
            raise StateError(
                "Nameserver tidak boleh sama dengan alias DNSTT "
                "(%s) — alias standar tidak diganti dari sini."
                % alias_actual)
        if alias_actual and vals["dnstt"] == alias_actual:
            raise StateError(
                "Nameserver DNSTT utama tidak boleh sama dengan "
                "alias DNSTT (%s)." % alias_actual)
        domain2 = self._read("domain2").strip().lower().rstrip(".")
        if domain2 and domain2 in vals.values():
            raise StateError(
                "Nameserver tidak boleh sama dengan domain kedua "
                "(%s)." % domain2)
        unit = self._unit_path("RZ_SLOWDNS_1FT_SERVICE",
                               "slowdns-1ftunnel.service")
        hc_unit = self._unit_path("RZ_SLOWDNS_HC_SERVICE",
                                  "slowdns-hc-loopback.service")
        surya_unit = self._unit_path(
            "RZ_SLOWDNS_SURYA_SERVICE",
            "slowdns-surya-loopback.service")
        # Unit front wajib ada sebelum apa pun ditulis: tanpa unit
        # front, state berubah dulu lalu restart gagal dan output
        # menunjuk nameserver yang tidak dilayani binary mana pun.
        if not os.path.isfile(unit):
            raise StateError(
                "Unit slowdns-1ftunnel tidak ditemukan — "
                "nameserver tidak bisa diganti dari panel, belum "
                "ada yang diubah.")
        if any(berubah.values()) and not sd.get("front_ok"):
            raise StateError(
                "Binary unit slowdns-1ftunnel tidak ditemukan/"
                "tidak executable — nameserver tidak bisa diganti "
                "dari panel, belum ada yang diubah.")
        if not self.mock and not shutil.which("systemctl"):
            raise StateError(
                "systemctl tidak ditemukan — nameserver tidak "
                "bisa diganti dari panel, belum ada yang diubah.")
        # Validasi flag unit SEBELUM menulis apa pun: flag hilang =
        # file state berubah + output berubah tapi binary tetap
        # nameserver lama (sukses palsu, SlowDNS tidak connect).
        unit_baru = hc_unit_baru = surya_unit_baru = None
        if os.path.isfile(unit):
            try:
                orig = open(unit).read()
            except OSError as e:
                raise StateError(
                    "Unit slowdns-1ftunnel tidak terbaca: %s — "
                    "belum ada yang diubah." % e)
            text = orig
            for flag, kunci, sekarang in (
                    ("-hc-domain", "hc", aktual["hc"]),
                    ("-xray-domain", "x1ft", aktual["x1ft"]),
                    ("-max-domain", "max", aktual["max"])):
                # MaxDNS diganti hanya bila rantai flag-nya
                # lengkap di unit: domain saja tanpa privkey/
                # upstream 443 = link maxdns jalur mati, tolak
                # sebelum mutasi (bahan lama belum ada MaxDNS).
                _exec_teks = self._seg_exec(text)
                if kunci == "max" and berubah["max"] and not (
                        re.search(r"-max-privkey-file[\s=]+\S+",
                                  _exec_teks)
                        and re.search(
                            r"-max-upstream[\s=]+"
                            r"(?:127\.0\.0\.1|localhost):443\b",
                            _exec_teks)):
                    raise StateError(
                        "Flag -max-privkey-file/-max-upstream "
                        "127.0.0.1:443 tidak ditemukan di unit "
                        "slowdns-1ftunnel — MaxDNS belum terpasang, "
                        "nameserver MaxDNS tidak bisa diganti dari "
                        "panel, belum ada yang diubah.")
                if not vals[kunci]:
                    continue
                # Hanya ExecStart: flag sama di komentar/
                # Description tidak boleh ikut terganti sementara
                # argumen binary tetap lama (edit nyangkut/
                # sukses palsu).
                diganti = self._ganti_flag_exec(
                    text, flag, vals[kunci])
                if diganti is None:
                    if vals[kunci] != sekarang:
                        raise StateError(
                            "Flag %s tidak ditemukan di ExecStart "
                            "unit slowdns-1ftunnel — nameserver %s "
                            "tidak bisa diganti dari panel, belum "
                            "ada yang diubah." % (flag, kunci))
                    continue
                text = diganti
            if vals["dnstt"]:
                # DNSTT: HANYA domain pasangan forward :5353 di
                # ExecStart yang diganti — pasangan Surya :5302,
                # -dnstt-domain tanpa pasangan, dan komentar unit
                # tidak disentuh.
                diganti = self._ganti_pasangan_forward(
                    text, 5353, vals["dnstt"])
                if diganti is None:
                    if berubah["dnstt"]:
                        raise StateError(
                            "Pasangan nameserver DNSTT (forward "
                            "127.0.0.1:5353) tidak ditemukan di "
                            "ExecStart unit slowdns-1ftunnel — "
                            "nameserver DNSTT tidak bisa diganti "
                            "dari panel, belum ada yang diubah.")
                else:
                    text = diganti
            if vals["ns1ft"]:
                diganti = self._ganti_ns1ft_unit(text, vals["ns1ft"])
                if diganti is None:
                    if vals["ns1ft"] != aktual["ns1ft"]:
                        raise StateError(
                            "Pola nameserver SSH (positional "
                            "<domain> 127.0.0.1:2222 di ExecStart) "
                            "tidak ditemukan di unit "
                            "slowdns-1ftunnel — belum ada yang "
                            "diubah.")
                else:
                    text = diganti
            if vals["surya"]:
                # Surya: HANYA domain pasangan forward :5302 di
                # ExecStart yang diganti — pasangan DNSTT :5353
                # dan -dnstt-domain lain tidak disentuh.
                diganti = self._ganti_pasangan_forward(
                    text, 5302, vals["surya"])
                if diganti is not None:
                    text = diganti
                if diganti is None and berubah["surya"]:
                    raise StateError(
                        "Pasangan nameserver Surya (forward "
                        "127.0.0.1:5302) tidak ditemukan di unit "
                        "slowdns-1ftunnel — loopback Surya belum "
                        "terpasang, nameserver Surya tidak bisa "
                        "diganti dari panel, belum ada yang diubah.")
            if text != orig:
                unit_baru = (orig, text)
        if vals["hc"] and berubah["hc"] and \
                not os.path.isfile(hc_unit):
            raise StateError(
                "Unit slowdns-hc-loopback tidak ditemukan — "
                "loopback HC belum terpasang, nameserver HC "
                "tidak bisa diganti dari panel, belum ada yang "
                "diubah.")
        if vals["hc"] and os.path.isfile(hc_unit):
            try:
                text = open(hc_unit).read()
            except OSError as e:
                raise StateError(
                    "Unit slowdns-hc-loopback tidak terbaca: %s — "
                    "belum ada yang diubah." % e)
            if berubah["hc"] and not re.search(
                    r"-hc-(?:forward|upstream)\b[^\n]*"
                    r"127\.0\.0\.1:5301\b", self._seg_exec(orig)):
                raise StateError(
                    "Forward HC (-hc-forward 127.0.0.1:5301) "
                    "tidak ditemukan di unit slowdns-1ftunnel — "
                    "nameserver HC tidak bisa diganti dari panel, "
                    "belum ada yang diubah.")
            if berubah["hc"] and not self._unit_binary_ok(text):
                raise StateError(
                    "Binary unit slowdns-hc-loopback tidak "
                    "ditemukan/tidak executable — nameserver HC "
                    "tidak bisa diganti dari panel, belum ada "
                    "yang diubah.")
            pat_hc = re.compile(
                r"(server\.key\s+)\S+(\s+127\.0\.0\.1:2222)")
            m_exec_hc = re.search(
                r"(?m)^ExecStart=.*(?:\\\r?\n.*)*", text)
            seg_hc = m_exec_hc.group(0) if m_exec_hc else ""
            if not pat_hc.search(seg_hc):
                if berubah["hc"]:
                    raise StateError(
                        "Pola domain HC (server.key <domain> "
                        "127.0.0.1:2222) tidak ditemukan di "
                        "ExecStart unit slowdns-hc-loopback — "
                        "belum ada yang diubah.")
            else:
                seg_baru = pat_hc.sub(
                    r"\g<1>" + vals["hc"] + r"\g<2>", seg_hc,
                    count=1)
                new = (text[:m_exec_hc.start()] + seg_baru
                       + text[m_exec_hc.end():])
                if new != text:
                    hc_unit_baru = (text, new)
        if vals["surya"] and os.path.isfile(surya_unit):
            # (binary loopback dicek sesudah unit terbaca di bawah)
            # Domain di unit loopback Surya ikut berubah: binary
            # loopback hanya menjawab nameserver yang jadi
            # argumennya, front saja diganti = Surya mati.
            # Ganti token domain lama persis (upstream boleh
            # 2222/22, flag sniff apa pun), bukan pola tetap.
            try:
                text = open(surya_unit).read()
            except OSError as e:
                raise StateError(
                    "Unit slowdns-surya-loopback tidak terbaca: "
                    "%s — belum ada yang diubah." % e)
            if berubah["surya"] and not self._unit_binary_ok(text):
                raise StateError(
                    "Binary unit slowdns-surya-loopback tidak "
                    "ditemukan/tidak executable — nameserver "
                    "Surya tidak bisa diganti dari panel, belum "
                    "ada yang diubah.")
            lama = aktual["surya"]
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
        elif vals["surya"] and berubah["surya"]:
            raise StateError(
                "Unit slowdns-surya-loopback tidak ditemukan — "
                "loopback Surya belum terpasang, nameserver Surya "
                "tidak bisa diganti dari panel, belum ada yang "
                "diubah.")
        if berubah["dnstt"]:
            # Ganti DNSTT hanya bila rantai lengkapnya ada:
            # pasangan forward :5353 di unit front DAN inbound
            # vless-dnstt + field domain di config. Salah satu
            # hilang = output DNSTT jalur mati, tolak sebelum
            # mutasi (bukan tulis state lalu gagal restart).
            pasangan = self._slowdns_pairs(orig)
            if not any(fw.endswith(":5353")
                       for _, fw in pasangan):
                raise StateError(
                    "Pasangan nameserver DNSTT (forward "
                    "127.0.0.1:5353) tidak ditemukan di unit "
                    "slowdns-1ftunnel — nameserver DNSTT tidak "
                    "bisa diganti dari panel, belum ada yang "
                    "diubah.")
            if not os.path.isfile(self.config):
                raise StateError(
                    "Config Xray tidak ditemukan — nameserver "
                    "DNSTT tidak bisa diganti dari panel, belum "
                    "ada yang diubah.")
            try:
                cfg_text = self._config_text()
            except StateError as e:
                raise StateError(
                    "%s — belum ada yang diubah." % e)
            seg_b = self._inbound_bounds(cfg_text, "vless-dnstt")
            if not seg_b or not re.search(
                    r'"domain"\s*:\s*"[^"]*"',
                    cfg_text[seg_b[0]:seg_b[1]]):
                raise StateError(
                    "Inbound vless-dnstt/domain tidak ditemukan di "
                    "config Xray — nameserver DNSTT tidak bisa "
                    "diganti dari panel, belum ada yang diubah.")
        # Snapshot semua file yang akan disentuh untuk rollback:
        # kegagalan tulis/config/restart di tengah tidak boleh
        # meninggalkan state/unit baru dengan service lama (atau
        # sebaliknya) tanpa jalan kembali.
        state_files = [(os.path.join(self.dir, fname), val)
                       for fname, val in
                       (("slowdns-domain", vals["hc"]),
                        ("slowdns-x1ft-domain", vals["x1ft"]),
                        ("slowdns-ns1ft-domain", vals["ns1ft"]),
                        ("dnstt-domain", vals["dnstt"]),
                        ("slowdns-surya-domain", vals["surya"]),
                        ("slowdns-max-domain", vals["max"]))
                       if val]
        sentuh = []
        for path, baru in ((unit, unit_baru), (hc_unit, hc_unit_baru),
                           (surya_unit, surya_unit_baru)):
            if baru:
                sentuh += [path + ".bak-panel", path]
        sentuh += [path for path, _ in state_files]
        if vals["dnstt"] and os.path.isfile(self.config):
            sentuh.append(self.config)
        snapshot = {}
        for path in sentuh:
            if path in snapshot:
                continue
            try:
                with open(path, "rb") as f:
                    snapshot[path] = (f.read(),
                                      os.stat(path).st_mode & 0o7777)
            except OSError:
                snapshot[path] = None
        # Restart HANYA service yang unit/config-nya benar-benar
        # berubah: edit Surya tidak memutus sesi 1FTunnel/Xray,
        # edit tanpa perubahan tidak merestart apa pun.
        xray_berubah = False
        if vals["dnstt"] and os.path.isfile(self.config):
            try:
                cfg_awal = self._config_text()
                b_awal = self._inbound_bounds(cfg_awal,
                                              "vless-dnstt")
                if b_awal:
                    dm_awal = re.search(
                        r'"domain"\s*:\s*"([^"]*)"',
                        cfg_awal[b_awal[0]:b_awal[1]])
                    xray_berubah = not dm_awal or \
                        dm_awal.group(1).strip().lower() != \
                        vals["dnstt"]
            except StateError:
                xray_berubah = berubah["dnstt"]
        layanan = []
        if unit_baru:
            layanan.append("slowdns-1ftunnel")
        if hc_unit_baru:
            layanan.append("slowdns-hc-loopback")
        if surya_unit_baru:
            layanan.append("slowdns-surya-loopback")
        if xray_berubah:
            layanan.append("xray")
        restart_dimulai = False
        try:
            if unit_baru:
                self._atomic_write(unit + ".bak-panel", unit_baru[0])
                self._atomic_write(unit, unit_baru[1])
            if hc_unit_baru:
                self._atomic_write(hc_unit + ".bak-panel",
                                   hc_unit_baru[0])
                self._atomic_write(hc_unit, hc_unit_baru[1])
            if surya_unit_baru:
                self._atomic_write(surya_unit + ".bak-panel",
                                   surya_unit_baru[0])
                self._atomic_write(surya_unit, surya_unit_baru[1])
            for path, val in state_files:
                self._atomic_write(path, val + "\n")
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
            if not self.mock and layanan:
                # Restart eksplisit hanya service berubah di atas,
                # rc + active diverifikasi. Gagal = rollback.
                restart_dimulai = True
                gagal = []
                if unit_baru or hc_unit_baru or surya_unit_baru:
                    try:
                        r = run_pg(["systemctl", "daemon-reload"],
                                   timeout=60)
                        if r.returncode != 0:
                            gagal.append("daemon-reload rc=%d"
                                         % r.returncode)
                    except (OSError,
                            subprocess.TimeoutExpired) as e:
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
                                         % (svc,
                                            r.stdout.strip()
                                            or "unknown"))
                    except (OSError,
                            subprocess.TimeoutExpired) as e:
                        gagal.append("restart %s: %s" % (svc, e))
                if gagal:
                    raise StateError(
                        "restart service gagal: %s. Periksa "
                        "journalctl service itu."
                        % "; ".join(gagal))
            # Verifikasi domain EFEKTIF + listen sesudah restart:
            # state/unit tertulis belum membuktikan binary
            # melayani nameserver baru. Gagal = rollback di bawah.
            sd_baru = self.slowdns_info()
            efektif = {
                "hc": sd_baru.get("hc_domain_actual",
                                  sd_baru["hc_domain"]),
                "x1ft": sd_baru.get("x1ft_domain_actual",
                                    sd_baru["x1ft_domain"]),
                "ns1ft": sd_baru.get("ns1ft_domain_actual",
                                     sd_baru["ns1ft_domain"]),
                "dnstt": sd_baru.get("dnstt_domain_actual",
                                     sd_baru["dnstt_domain"]),
                "surya": sd_baru.get("surya_domain_actual",
                                     sd_baru.get("surya_domain",
                                                 "")),
                "max": sd_baru.get("max_domain_actual",
                                   sd_baru.get("max_domain", ""))}
            masalah_verif = []
            for kunci in vals:
                if berubah[kunci] and vals[kunci] and \
                        (efektif[kunci] or "").strip().lower() != \
                        vals[kunci]:
                    masalah_verif.append(
                        "nameserver %s efektif %s, bukan %s"
                        % (kunci, efektif[kunci] or "(kosong)",
                           vals[kunci]))
            if berubah["hc"] and vals["hc"] and \
                    os.path.isfile(hc_unit) and not \
                    self._domain_di_exec(
                        self._unit_text(hc_unit), vals["hc"]):
                masalah_verif.append(
                    "domain HC tidak ada di ExecStart loopback")
            if berubah["surya"] and vals["surya"] and \
                    os.path.isfile(surya_unit) and not \
                    self._domain_di_exec(
                        self._unit_text(surya_unit), vals["surya"]):
                masalah_verif.append(
                    "domain Surya tidak ada di ExecStart loopback")
            if "slowdns-1ftunnel" in layanan and not \
                    self._port_listen(53, udp_only=True):
                masalah_verif.append("UDP 53 tidak listen")
            if "slowdns-hc-loopback" in layanan and not \
                    self._port_listen(5301):
                masalah_verif.append("port 5301 HC tidak listen")
            if "slowdns-surya-loopback" in layanan and not \
                    self._port_listen(5302):
                masalah_verif.append("port 5302 Surya tidak listen")
            if "xray" in layanan and berubah["dnstt"] and not \
                    self._port_listen(5353):
                masalah_verif.append("port 5353 DNSTT tidak listen")
            if masalah_verif:
                raise StateError(
                    "verifikasi nameserver sesudah restart gagal: "
                    "%s" % "; ".join(masalah_verif))
        except BaseException as e:
            # Rollback snapshot; file yang tadinya tidak ada
            # dihapus lagi. Error rollback dilaporkan apa adanya,
            # tidak ditelan dan tidak mengklaim berhasil kembali.
            rb_gagal = []
            berubah_file = False
            for path, lama in snapshot.items():
                try:
                    sekarang = None
                    try:
                        with open(path, "rb") as f:
                            sekarang = f.read()
                    except OSError:
                        sekarang = None
                    if lama is None:
                        if sekarang is not None:
                            berubah_file = True
                            os.unlink(path)
                    elif sekarang != lama[0]:
                        berubah_file = True
                        fd, tmp = tempfile.mkstemp(
                            dir=os.path.dirname(path) or ".",
                            prefix=".rz-rollback-")
                        try:
                            with os.fdopen(fd, "wb") as f:
                                f.write(lama[0])
                                f.flush()
                                os.fsync(f.fileno())
                            os.chmod(tmp, lama[1])
                            os.replace(tmp, path)
                        except BaseException:
                            try:
                                os.unlink(tmp)
                            except OSError:
                                pass
                            raise
                except OSError as rb_e:
                    rb_gagal.append("%s: %s" % (path, rb_e))
            if restart_dimulai and berubah_file and not self.mock:
                try:
                    if unit_baru or hc_unit_baru or surya_unit_baru:
                        run_pg(["systemctl", "daemon-reload"],
                               timeout=60)
                    for svc in layanan:
                        r = run_pg(["systemctl", "restart", svc],
                                   timeout=60)
                        if r.returncode != 0:
                            rb_gagal.append(
                                "restart rollback %s rc=%d"
                                % (svc, r.returncode))
                except (OSError, subprocess.TimeoutExpired) as rb_e:
                    rb_gagal.append("restart rollback: %s" % rb_e)
            if isinstance(e, StateError):
                pesan = str(e)
            else:
                pesan = "gagal menyimpan nameserver: %s" % e
            if rb_gagal:
                raise StateError(
                    "Nameserver TIDAK tersimpan (%s) dan rollback "
                    "sebagian gagal: %s. Periksa unit/state "
                    "SlowDNS manual."
                    % (pesan, "; ".join(rb_gagal)))
            if berubah_file:
                raise StateError(
                    "Nameserver TIDAK tersimpan (%s); unit/state/"
                    "config dikembalikan ke sebelum edit." % pesan)
            raise StateError(
                "Nameserver TIDAK tersimpan (%s); belum ada file "
                "yang berubah." % pesan)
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
