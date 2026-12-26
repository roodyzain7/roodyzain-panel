#!/bin/bash
# install-panel.sh — pasang ROODYZAIN Mode Panel (satu perintah).
#
#   curl -fsSL https://raw.githubusercontent.com/roodyzain7/roodyzain-panel/main/install-panel.sh -o /tmp/install-panel.sh && bash /tmp/install-panel.sh
#
# Yang dipasang HANYA panelnya (ringan, Python stdlib). Bahan
# HAProxy/Nginx/Xray/SlowDNS dipasang sesudahnya dari panel lewat
# tombol Start Installation — tidak perlu install lewat terminal semua.
# Password panel: SELALU ditanyakan saat install, walau panel lama
# sudah ada. Tulis sendiri = mengganti; kosong = password lama
# dipertahankan (fresh: dibuatkan zain+16hex). Argumen pertama juga
# mengganti, untuk install otomatis.
# Mode bootstrap: panel membuka 0.0.0.0:3000 supaya bisa diakses
# http://IP:3000/panel/ sebelum bahan terinstall. Sesudah Start
# Installation berhasil, routing HAProxy /panel/ dipasang dan bind
# panel dikembalikan ke 127.0.0.1 (port tertutup dari luar).
# Bind/port efektif dibaca per baris dari panel.env lama dan
# dipertahankan (banner/healthz memakai nilai efektif itu).
# File baru disiapkan di staging lalu ditukar atomik; healthz versi
# gagal = rollback ke panel/env/unit lama. Port dicek SEBELUM ada
# yang diubah. Update/restart panel ditolak selama instalasi bahan
# sedang berjalan. Dua install-panel bersamaan ditolak (flock).
# File lokal di samping script hanya dipakai bila lengkap semua dan
# script tidak di /tmp (perintah satu baris mengunduh script ke
# /tmp: file panel basi tertinggal di /tmp tidak boleh ikut
# terpasang diam-diam); RZ_PANEL_LOCAL=1 memaksa file lokal.
# OS: Ubuntu 20.04, Ubuntu 22.04, Debian 12 saja.
set -e
export DEBIAN_FRONTEND=noninteractive

REPO_TARBALL="https://github.com/roodyzain7/roodyzain-panel/archive/refs/heads/main.tar.gz"
APP_DIR="${RZ_PANEL_APP_DIR:-/opt/roodyzain-panel}"
ENV_DIR="${RZ_PANEL_ENV_DIR:-/etc/roodyzain-panel}"
ENV_FILE="${ENV_DIR}/panel.env"
DATA_DIR="${RZ_PANEL_DATA_DIR:-/var/lib/roodyzain-panel}"
UNIT_FILE="${RZ_PANEL_UNIT_FILE:-/etc/systemd/system/roodyzain-panel.service}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd || echo /tmp)"
STAGE=""
OLD_DIR=""
ENV_CANDIDATE=""
ENV_BACKUP=""
UNIT_BACKUP=""
ADA_APP_LAMA=0
ADA_ENV_LAMA=0
ADA_UNIT_LAMA=0

ARG_PASSWORD="${1:-}"
gagal() { echo "[GAGAL] $*" >&2; exit 1; }
info()  { echo "[INFO] $*"; }
cleanup() {
    [ -n "$STAGE" ] && rm -rf "$STAGE"
    [ -n "$ENV_CANDIDATE" ] && rm -f "$ENV_CANDIDATE"
    [ -n "$ENV_BACKUP" ] && rm -f "$ENV_BACKUP"
    [ -n "$UNIT_BACKUP" ] && rm -f "$UNIT_BACKUP"
    return 0
}
trap cleanup EXIT

# Baca env per baris: nilai terakhir menang, kutip/spasi dibersihkan
# (sama perilaku systemd EnvironmentFile).
env_get() {
    local key="$1" file="$2" line val="" k v
    [ -f "$file" ] || return 0
    while IFS= read -r line || [ -n "$line" ]; do
        case "$line" in ''|'#'*) continue ;; esac
        case "$line" in *=*) ;; *) continue ;; esac
        k="${line%%=*}"; v="${line#*=}"
        k="$(printf '%s' "$k" | tr -d ' \t')"
        v="$(printf '%s' "$v" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
        case "$v" in
            \"*\") v="${v#\"}"; v="${v%\"}" ;;
            \'*\') v="${v#\'}"; v="${v%\'}" ;;
        esac
        [ "$k" = "$key" ] && val="$v"
    done < "$file"
    printf '%s' "$val"
}

[ "$(id -u)" -eq 0 ] || gagal "Jalankan sebagai root."
if [ ! -d /run/systemd/system ] || ! command -v systemctl >/dev/null 2>&1; then
    gagal "systemd tidak jalan di VPS ini (container tanpa systemd?). ROODYZAIN butuh VPS KVM dengan systemd."
fi
case "$(uname -m)" in
    x86_64|amd64) info "Arsitektur $(uname -m) didukung." ;;
    *) gagal "Arsitektur $(uname -m) belum didukung. Butuh VPS x86_64." ;;
esac
OS_RELEASE="${RZ_PANEL_OS_RELEASE:-/etc/os-release}"
[ -f "$OS_RELEASE" ] || gagal "OS tidak dikenali."
# shellcheck disable=SC1091
. "$OS_RELEASE"
case "${ID:-}-${VERSION_ID:-}" in
    ubuntu-20.04|ubuntu-22.04|debian-12) info "OS ${ID} ${VERSION_ID} didukung." ;;
    *) gagal "OS ${ID:-?} ${VERSION_ID:-?} belum didukung. Pakai Ubuntu 20.04/22.04 atau Debian 12." ;;
esac

# Anti dobel: dua install-panel bersamaan saling menimpa staging/
# swap/env/password (sukses palsu, panel hilang). Lock dipegang
# sampai script selesai. Sekalian tolak bila installer BAHAN masih
# jalan (flock dipegang setup.sh walau panel/state sudah restart).
LOCK_DIAMBIL=0
ambil_lock() {
    [ "$LOCK_DIAMBIL" = "1" ] && return 0
    command -v flock >/dev/null 2>&1 || return 0
    LOCK_FILE="${RZ_PANEL_INSTALL_LOCK:-/var/lock/roodyzain-panel-install-panel.lock}"
    mkdir -p "$(dirname "$LOCK_FILE")" 2>/dev/null || true
    exec 9>"$LOCK_FILE" || gagal "Tidak bisa membuka lock $LOCK_FILE."
    flock -n 9 || gagal "install-panel lain sedang berjalan. Tunggu selesai dulu, jangan jalankan dobel."
    LOCK_DIAMBIL=1
    BAHAN_LOCK="${RZ_INSTALL_LOCK:-/var/lock/roodyzain-panel-install.lock}"
    if [ -e "$BAHAN_LOCK" ] && ! flock -n "$BAHAN_LOCK" true; then
        gagal "Instalasi bahan sedang berjalan — update/restart panel ditolak sampai instalasi selesai."
    fi
    # Lock installer bahan milik terminal/setup.sh sendiri: setup
    # manual dari terminal tidak memegang lock panel, tapi tetap
    # tidak boleh ditimpa update/restart panel. Hanya dicek
    # sesaat (flock -n), tidak dipegang — setup anak mengambil
    # lock ini sendiri.
    BAHAN_TERMINAL_LOCK="${RZ_BAHAN_LOCK:-/var/lock/roodyzain-install.lock}"
    if [ -e "$BAHAN_TERMINAL_LOCK" ] && ! flock -n "$BAHAN_TERMINAL_LOCK" true; then
        gagal "Instalasi bahan (terminal) sedang berjalan — update/restart panel ditolak sampai instalasi selesai."
    fi
    MAINT_LOCK="${RZ_PANEL_MAINT_LOCK:-/var/lock/roodyzain-panel-maint.lock}"
    if [ -e "$MAINT_LOCK" ] && ! flock -n "$MAINT_LOCK" true; then
        gagal "Panel sedang menjalankan instalasi/JOB pemeliharaan — update/restart panel ditolak sampai pekerjaan itu selesai."
    fi
}
ambil_lock

# Disk: minimal 2 GB bebas di /, /tmp, /var (filesystem sama sekali
# hitung), dicek sebelum apa pun diubah.
SEEN_DEV=""
for p in / /tmp /var; do
    dev="$(stat -c %d "$p" 2>/dev/null || echo "$p")"
    case " $SEEN_DEV " in *" $dev "*) continue ;; esac
    SEEN_DEV="$SEEN_DEV $dev"
    bebas_kb="$(df -Pk "$p" 2>/dev/null | awk 'NR==2 {print $4}')"
    if [ -n "${bebas_kb:-}" ] && [ "$bebas_kb" -lt 2097152 ]; then
        gagal "Disk bebas $p tinggal $((bebas_kb / 1024)) MB — butuh minimal 2 GB di /, /tmp, dan /var. Kosongkan disk dulu."
    fi
done

# Bind/port/data efektif dari env lama (per baris), default bootstrap.
BIND="$(env_get RZ_PANEL_BIND "$ENV_FILE")"; BIND="${BIND:-0.0.0.0}"
PORT="$(env_get RZ_PANEL_PORT "$ENV_FILE")"; PORT="${PORT:-3000}"
case "$PORT" in ''|*[!0-9]*) gagal "RZ_PANEL_PORT di panel.env tidak valid: $PORT" ;; esac
PORT=$((10#$PORT))
if [ "$PORT" -lt 1 ] || [ "$PORT" -gt 65535 ]; then
    gagal "RZ_PANEL_PORT di panel.env di luar jangkauan: $PORT"
fi
case "$BIND" in
    '::') gagal "RZ_PANEL_BIND=:: (IPv6) belum didukung panel. Ubah panel.env jadi RZ_PANEL_BIND=0.0.0.0 atau 127.0.0.1, lalu ulangi. Belum ada yang diubah." ;;
    0.0.0.0|127.0.0.1|localhost) ;;
    *[!0-9.]*) gagal "RZ_PANEL_BIND di panel.env tidak valid: $BIND (pakai 0.0.0.0, 127.0.0.1, atau IP VPS ini). Belum ada yang diubah." ;;
    *)
        # IPv4 literal: 4 oktet 0-255.
        _ifs="$IFS"; IFS=.; set -- $BIND; IFS="$_ifs"
        if [ "$#" -ne 4 ]; then
            gagal "RZ_PANEL_BIND di panel.env tidak valid: $BIND. Belum ada yang diubah."
        fi
        for _o in "$@"; do
            case "$_o" in ''|*[!0-9]*) gagal "RZ_PANEL_BIND di panel.env tidak valid: $BIND. Belum ada yang diubah." ;; esac
            [ "$((10#$_o))" -le 255 ] || gagal "RZ_PANEL_BIND di panel.env tidak valid: $BIND. Belum ada yang diubah."
        done
        ;;
esac
DATA_EFEKTIF="$(env_get RZ_PANEL_DATA "$ENV_FILE")"
DATA_EFEKTIF="${DATA_EFEKTIF:-$DATA_DIR}"
case "$BIND" in
    0.0.0.0|'') HEALTH_HOST="127.0.0.1" ;;
    *) HEALTH_HOST="$BIND" ;;
esac

# Path efektif wajib absolut + bukan folder sistem: path relatif
# membuat installer dan service menunjuk folder berbeda; APP_DIR
# folder sistem membuat swap direktori memindahkan isi sistem.
cek_path_aman() {
    local nama="$1" p="$2"
    case "$p" in
        /*) ;;
        *) gagal "$nama harus path absolut: $p. Belum ada yang diubah." ;;
    esac
    case "$p" in
        *[[:space:]]*)
            gagal "$nama mengandung spasi ($p), unit systemd/watchdog tidak aman. Belum ada yang diubah." ;;
    esac
    case "$p" in
        /|/opt|/etc|/usr|/var|/root|/home|/tmp|/bin|/sbin|/lib|/lib64)
            gagal "$nama menunjuk folder sistem ($p), ditolak. Belum ada yang diubah." ;;
        */../*|*/..|*/./*|*/.)
            gagal "$nama mengandung komponen .. atau . ($p), ditolak. Belum ada yang diubah." ;;
    esac
}
APP_DIR="${APP_DIR%/}"; ENV_DIR="${ENV_DIR%/}"
DATA_EFEKTIF="${DATA_EFEKTIF%/}"; UNIT_FILE="${UNIT_FILE%/}"
cek_path_aman "APP_DIR" "$APP_DIR"
cek_path_aman "ENV_DIR" "$ENV_DIR"
cek_path_aman "RZ_PANEL_DATA" "$DATA_EFEKTIF"
cek_path_aman "UNIT_FILE" "$UNIT_FILE"
case "$UNIT_FILE" in
    *.service) ;;
    *) gagal "UNIT_FILE harus berakhiran .service: $UNIT_FILE. Belum ada yang diubah." ;;
esac
# Port panel bentrok port bahan = Start Installation nyangkut.
# Daftar port TCP bahan sama persis PORT_BAHAN_TOLAK panel.py:
# 53,80,109,143,222,443,444,1010,1013,2082,2086,2095,2222,2223,
# 8080,8443,10001-10015,10085-10092,10101-10104,18080,7100-7600.
case "$PORT" in
    53|80|109|143|222|443|444|1010|1013|2082|2086|2095|2222|2223|8080|8443|18080|1000[1-9]|1001[0-5]|1008[5-9]|1009[0-2]|1010[1-4]|7[1-5][0-9][0-9]|7600)
        gagal "RZ_PANEL_PORT=$PORT bentrok dengan port bahan ROODYZAIN. Ubah panel.env ke port bebas (mis. 3000), lalu ulangi. Belum ada yang diubah." ;;
esac

# Tipe path dicek sebelum mutasi: APP_DIR berupa file / ENV_FILE
# berupa direktori membuat mv/cp berperilaku aneh (file masuk ke
# dalam direktori) dan panel gagal dengan pesan membingungkan.
[ ! -e "$APP_DIR" ] || [ -d "$APP_DIR" ] \
    || gagal "$APP_DIR ada tapi bukan direktori. Pindahkan dulu, lalu ulangi. Belum ada yang diubah."
[ ! -e "$ENV_DIR" ] || [ -d "$ENV_DIR" ] \
    || gagal "$ENV_DIR ada tapi bukan direktori. Pindahkan dulu, lalu ulangi. Belum ada yang diubah."
[ ! -e "$ENV_FILE" ] || [ -f "$ENV_FILE" ] \
    || gagal "$ENV_FILE ada tapi bukan file. Pindahkan dulu, lalu ulangi. Belum ada yang diubah."
[ ! -e "$DATA_EFEKTIF" ] || [ -d "$DATA_EFEKTIF" ] \
    || gagal "$DATA_EFEKTIF (RZ_PANEL_DATA) ada tapi bukan direktori. Perbaiki panel.env, lalu ulangi. Belum ada yang diubah."
[ ! -e "$UNIT_FILE" ] || [ -f "$UNIT_FILE" ] \
    || gagal "$UNIT_FILE ada tapi bukan file. Pindahkan dulu, lalu ulangi. Belum ada yang diubah."

# Tolak update/restart panel selama instalasi bahan berjalan.
STATE_FILE="${DATA_EFEKTIF}/installer-state.json"
if [ -f "$STATE_FILE" ] && grep -q '"running"[[:space:]]*:[[:space:]]*true' "$STATE_FILE"; then
    PID_INSTALL="$(grep -o '"pid"[[:space:]]*:[[:space:]]*[0-9]*' "$STATE_FILE" | grep -o '[0-9]*$' || true)"
    if [ -z "${PID_INSTALL:-}" ] || kill -0 "$PID_INSTALL" 2>/dev/null; then
        gagal "Instalasi bahan sedang berjalan — update/restart panel ditolak sampai instalasi selesai."
    fi
    info "State instalasi lama basi (pid mati), dilanjutkan."
fi

healthz_body() {
    curl -fsS --max-time 3 "http://${HEALTH_HOST}:${PORT}/panel/healthz" 2>/dev/null || true
}

# Cek port SEBELUM mutasi: healthz panel kita menjawab = port memang
# milik panel; service panel aktif = milik kita walau healthz macet;
# selain itu port harus bisa di-bind.
cek_port() {
    local body
    body="$(healthz_body)"
    case "$body" in
        ok|ok\ *) info "Panel lama menjawab healthz di port ${PORT} (${body})."; return 0 ;;
    esac
    if systemctl is-active --quiet roodyzain-panel 2>/dev/null; then
        info "Service panel aktif di port ${PORT}, akan direstart."
        return 0
    fi
    if command -v python3 >/dev/null 2>&1; then
        _bind_rc=0
        RZ_BIND="$BIND" RZ_PORT="$PORT" python3 -c '
import errno, os, socket, sys
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
try:
    s.bind((os.environ["RZ_BIND"], int(os.environ["RZ_PORT"])))
except OSError as e:
    sys.exit(2 if e.errno == errno.EADDRNOTAVAIL else 1)
s.close()' 2>/dev/null || _bind_rc=$?
        if [ "$_bind_rc" = "2" ]; then
            gagal "RZ_PANEL_BIND=${BIND} bukan IP di VPS ini (panel.env lama dari VPS lain?). Ubah jadi 0.0.0.0 atau 127.0.0.1, lalu ulangi. Belum ada yang diubah."
        elif [ "$_bind_rc" != "0" ]; then
            gagal "Port ${PORT} sudah dipakai aplikasi lain di VPS ini. Matikan aplikasi itu dulu (cek: ss -tlnp | grep ${PORT}), lalu ulangi. Belum ada yang diubah."
        fi
    elif (exec 3<>"/dev/tcp/${HEALTH_HOST}/${PORT}") 2>/dev/null; then
        exec 3>&- 3<&-
        gagal "Port ${PORT} sudah dipakai aplikasi lain di VPS ini. Matikan aplikasi itu dulu (cek: ss -tlnp | grep ${PORT}), lalu ulangi. Belum ada yang diubah."
    fi
    info "Port ${PORT} bebas."
}
cek_port

# Paket wajib panel saja (timeout anti-macet, non-interaktif).
# PyYAML ikut wajib: akun/sinkron Hysteria2 panel membutuhkannya,
# panel fresh tanpa yaml = buat akun Hysteria2 pasti gagal.
if ! command -v python3 >/dev/null 2>&1 || ! command -v curl >/dev/null 2>&1 \
    || ! command -v flock >/dev/null 2>&1 \
    || ! python3 -c 'import yaml' >/dev/null 2>&1 \
    || [ ! -f /etc/ssl/certs/ca-certificates.crt ]; then
    info "Memasang python3 + curl + ca-certificates + python3-yaml..."
    timeout 600 apt-get -o DPkg::Lock::Timeout=300 update -qq \
        || timeout 600 apt-get -o DPkg::Lock::Timeout=300 update -qq \
        || gagal "apt-get update gagal. Periksa jaringan/mirror, lalu ulangi."
    timeout 600 apt-get -o DPkg::Lock::Timeout=300 install -y -qq \
        python3 curl ca-certificates util-linux python3-yaml \
        || gagal "apt-get install python3/curl gagal. Periksa jaringan/mirror, lalu ulangi."
fi
command -v python3 >/dev/null 2>&1 || gagal "python3 tidak tersedia."
command -v curl >/dev/null 2>&1 || gagal "curl tidak tersedia."
python3 -c 'import yaml' >/dev/null 2>&1 \
    || gagal "PyYAML (python3-yaml) tidak tersedia, akun Hysteria2 panel tidak bisa jalan."
ambil_lock
# Ulangi cek port dengan bind-test python sebelum mutasi aplikasi.
cek_port

# Password panel: selalu ditanyakan, walau panel lama sudah ada.
PASSWORD_BARU="$ARG_PASSWORD"
case "$PASSWORD_BARU" in
    *$'\n'*|*$'\r'*|*$'\t'*)
        gagal "Password panel tidak boleh mengandung newline/tab." ;;
esac
# Password lama hanya dianggap ada bila hash efektif (baris
# terakhir, sama systemd) formatnya pbkdf2 valid KETAT: iterasi
# 1000-2000000, salt hex >=32, hash hex tepat 64. Hash kosong/
# rusak/iterasi raksasa dipertahankan = healthz ok tapi login
# mustahil atau menggantung (terkunci).
HASH_LAMA="$(env_get RZ_PANEL_PASSWORD_HASH "$ENV_FILE")"
ADA_LAMA=0
if RZ_HASH="$HASH_LAMA" python3 -c '
import os, re, sys
m = re.fullmatch(r"pbkdf2\$([0-9]+)\$([0-9a-fA-F]+)\$([0-9a-fA-F]{64})",
                 os.environ["RZ_HASH"])
sys.exit(0 if m and 1000 <= int(m.group(1)) <= 2000000
         and len(m.group(2)) >= 32 and len(m.group(2)) % 2 == 0
         else 1)
'; then
    ADA_LAMA=1
fi
if [ -z "$PASSWORD_BARU" ] && [ -t 0 ]; then
    echo ""
    if [ "$ADA_LAMA" = "1" ]; then
        if ! read -r -p "Password panel (tulis sendiri untuk mengganti, kosong = pakai yang lama): " PASSWORD_BARU; then
            PASSWORD_BARU=""
            info "Input tertutup (EOF): password panel lama dipertahankan."
        fi
    else
        if ! read -r -p "Password panel (tulis sendiri, kosong = dibuatkan otomatis): " PASSWORD_BARU; then
            PASSWORD_BARU=""
            info "Input tertutup (EOF): password panel dibuatkan otomatis dan ditampilkan di banner akhir."
        fi
    fi
fi
HASH_BARU=""
if [ -z "$PASSWORD_BARU" ] && [ "$ADA_LAMA" = "1" ]; then
    info "Password panel lama dipertahankan."
else
    if [ -z "$PASSWORD_BARU" ]; then
        # 16 hex (64 bit) — dulu 6 hex terlalu pendek ditebak.
        PASSWORD_BARU="zain$(head -c 8 /dev/urandom | od -An -tx1 | tr -d ' \n')"
        [ "${#PASSWORD_BARU}" -eq 20 ] \
            || gagal "Gagal membuat password otomatis. Ulangi install."
    fi
    HASH_BARU="$(RZ_PW="$PASSWORD_BARU" python3 -c '
import hashlib, os, secrets
salt = secrets.token_bytes(16)
h = hashlib.pbkdf2_hmac("sha256", os.environ["RZ_PW"].encode(), salt, 200000)
print("pbkdf2$200000$%s$%s" % (salt.hex(), h.hex()))
')"
fi

# Kandidat env disiapkan di file sementara (belum menyentuh env
# lama). Baris kunci panel ditulis ulang KANONIK satu baris dengan
# nilai efektif (terakhir menang, sama systemd): dulu duplikat
# bind/port/data/hash yang dipertahankan baris PERTAMA padahal yang
# efektif baris terakhir — banner/healthz memakai nilai lain dari
# yang benar-benar dipakai panel (bootstrap terbuka diam-diam,
# password lama berubah, healthz gagal rollback). Baris asing
# dipertahankan; RZ_PANEL_DRY_RUN/MOCK/PASSWORD polos dibuang
# (dry-run tertinggal = Start Installation sukses palsu), begitu
# juga override tes healthz/skip-HTTPS dan path lock custom
# (healthz palsu menutup bootstrap, lock beda path membuat
# install-panel vs panel tidak saling menolak). Path env/unit
# efektif ditulis kanonik supaya watchdog/update panel tidak
# menunjuk file default yang salah saat path dioverride.
ENV_CANDIDATE="$(mktemp /tmp/.panel.env.candidate.XXXXXX)"
chmod 600 "$ENV_CANDIDATE"
RZ_ENV_LAMA="$ENV_FILE" RZ_ENV_BARU="$ENV_CANDIDATE" \
RZ_HASH="$HASH_BARU" RZ_HASH_LAMA="$HASH_LAMA" \
RZ_BIND="$BIND" RZ_PORT="$PORT" \
RZ_DATA="$DATA_EFEKTIF" RZ_ENV_FILE="$ENV_FILE" \
RZ_UNIT_FILE="$UNIT_FILE" python3 - <<'PYEOF'
import os, secrets
lama, baru = os.environ["RZ_ENV_LAMA"], os.environ["RZ_ENV_BARU"]
lines = []
if os.path.isfile(lama):
    lines = open(lama, encoding="utf-8", errors="replace").read().splitlines()
KANONIK = {"RZ_PANEL_BIND", "RZ_PANEL_PORT", "RZ_PANEL_DATA",
           "RZ_PANEL_PASSWORD_HASH", "RZ_PANEL_SECRET",
           "RZ_PANEL_ENV", "RZ_PANEL_UNIT_FILE"}
BUANG = {"RZ_PANEL_DRY_RUN", "RZ_PANEL_MOCK", "RZ_PANEL_PASSWORD",
         "RZ_PANEL_HEALTHZ_URL", "RZ_PANEL_HTTPS_HEALTHZ_URL",
         "RZ_PANEL_SKIP_HTTPS_CHECK",
         "RZ_PANEL_REQUIRE_HTTPS_CHECK",
         "RZ_PANEL_MAINT_LOCK", "RZ_PANEL_INSTALL_LOCK",
         "RZ_INSTALL_LOCK", "RZ_BAHAN_LOCK"}
out, secret_lama = [], ""
for ln in lines:
    key = ln.split("=", 1)[0].strip() if "=" in ln else ""
    if key == "RZ_PANEL_SECRET":
        v = ln.split("=", 1)[1].strip().strip("\"'")
        if v:
            secret_lama = v  # terakhir menang
        continue
    if key in KANONIK or key in BUANG:
        continue
    out.append(ln)
hash_final = os.environ["RZ_HASH"] or os.environ["RZ_HASH_LAMA"]
out.append("RZ_PANEL_PASSWORD_HASH=" + hash_final)
out.append("RZ_PANEL_SECRET=" + (secret_lama or secrets.token_hex(32)))
out.append("RZ_PANEL_BIND=" + os.environ["RZ_BIND"])
out.append("RZ_PANEL_PORT=" + os.environ["RZ_PORT"])
out.append("RZ_PANEL_DATA=" + os.environ["RZ_DATA"])
out.append("RZ_PANEL_ENV=" + os.environ["RZ_ENV_FILE"])
out.append("RZ_PANEL_UNIT_FILE=" + os.environ["RZ_UNIT_FILE"])
with open(baru, "w", encoding="utf-8") as f:
    f.write("\n".join(out) + "\n")
PYEOF

# Staging di filesystem yang sama dengan APP_DIR supaya tukar
# direktori atomik (rename), bukan salin file satu-satu ke live.
APP_PARENT="$(dirname "$APP_DIR")"
mkdir -p "$APP_PARENT"
STAGE="$(mktemp -d "${APP_PARENT}/.roodyzain-panel-stage.XXXXXX")"
# File lokal hanya bila LENGKAP semua (campuran lokal basi + unduhan
# baru = versi campur) dan script tidak langsung di /tmp (jalur
# perintah satu baris: file panel basi tertinggal di /tmp tidak
# boleh terpasang diam-diam menggantikan unduhan segar).
PAKAI_LOKAL=0
if [ "${RZ_PANEL_LOCAL:-}" = "1" ] || [ "$SCRIPT_DIR" != "/tmp" ]; then
    PAKAI_LOKAL=1
    for f in panel.py rzstate.py apply-panel-routing.py install-panel.sh roodyzain-panel.service VERSION; do
        [ -f "${SCRIPT_DIR}/${f}" ] || PAKAI_LOKAL=0
    done
fi
if [ "$PAKAI_LOKAL" = "1" ]; then
    info "Memakai file panel lokal dari ${SCRIPT_DIR}."
fi
if [ "$PAKAI_LOKAL" = "1" ]; then
    for f in panel.py rzstate.py apply-panel-routing.py install-panel.sh roodyzain-panel.service VERSION; do
        cp "${SCRIPT_DIR}/${f}" "${STAGE}/${f}"
    done
else
    # Satu tarball = satu snapshot repo. Unduh file raw satu-satu
    # bisa campur versi (push/cache CDN di tengah unduhan:
    # panel.py baru + rzstate lama, healthz versi tetap ok).
    curl -fsSL --retry 3 --retry-delay 2 --max-time 120 \
        --max-filesize 67108864 \
        "$REPO_TARBALL" -o "${STAGE}/.panel.tar.gz" \
        || gagal "Gagal mengunduh panel dari repo. Panel lama tidak disentuh. Periksa jaringan ke GitHub, lalu ulangi."
    RZ_STAGE="$STAGE" python3 - <<'PYEOF' \
        || gagal "Tarball panel tidak valid/tidak lengkap. Panel lama tidak disentuh."
import os, tarfile
stage = os.environ["RZ_STAGE"]
wajib = {"panel.py", "rzstate.py", "apply-panel-routing.py",
         "install-panel.sh", "roodyzain-panel.service", "VERSION"}
ditemukan = {}
with tarfile.open(os.path.join(stage, ".panel.tar.gz")) as tf:
    for m in tf.getmembers():
        nama = m.name.replace("\\", "/")
        bagian = [x for x in nama.split("/") if x not in ("", ".")]
        if len(bagian) != 2 or bagian[1] not in wajib:
            continue
        if not m.isfile() or m.size > 2 * 1024 * 1024:
            raise SystemExit("member tarball tidak aman: " + m.name)
        ditemukan[bagian[1]] = m
    if set(ditemukan) != wajib:
        raise SystemExit("tarball panel tidak lengkap: %s"
                         % sorted(wajib - set(ditemukan)))
    for nama, m in ditemukan.items():
        src = tf.extractfile(m)
        if src is None:
            raise SystemExit("gagal membaca " + nama)
        with src, open(os.path.join(stage, nama), "wb") as f:
            f.write(src.read())
PYEOF
    rm -f "${STAGE}/.panel.tar.gz"
fi
# Unit mengikuti APP_DIR/ENV_DIR efektif (unit bawaan menunjuk path
# default; override tanpa penyesuaian = service menunjuk folder
# yang tidak ada, healthz gagal).
if [ "$APP_DIR" != "/opt/roodyzain-panel" ] || [ "$ENV_DIR" != "/etc/roodyzain-panel" ]; then
    RZ_APP_DIR="$APP_DIR" RZ_ENV_DIR="$ENV_DIR" \
    RZ_UNIT="${STAGE}/roodyzain-panel.service" python3 - <<'PYEOF'
import os
path = os.environ["RZ_UNIT"]
teks = open(path, encoding="utf-8").read()
teks = teks.replace("/opt/roodyzain-panel", os.environ["RZ_APP_DIR"])
teks = teks.replace("/etc/roodyzain-panel", os.environ["RZ_ENV_DIR"])
open(path, "w", encoding="utf-8").write(teks)
PYEOF
fi
python3 -m py_compile "${STAGE}/panel.py" "${STAGE}/rzstate.py" \
    "${STAGE}/apply-panel-routing.py" \
    || gagal "File panel baru tidak valid. Panel lama tidak disentuh."
bash -n "${STAGE}/install-panel.sh" \
    || gagal "install-panel.sh baru tidak valid. Panel lama tidak disentuh."
VERSI_BARU="$(tr -d ' \n' < "${STAGE}/VERSION")"
VERSI_PANEL="$(sed -n 's/^VERSION = "\([^"]*\)".*/\1/p' "${STAGE}/panel.py" | head -1)"
[ -n "$VERSI_BARU" ] && [ "$VERSI_BARU" = "$VERSI_PANEL" ] \
    || gagal "Versi panel baru tidak konsisten (VERSION=${VERSI_BARU} panel.py=${VERSI_PANEL}). Panel lama tidak disentuh."

# Cadangan untuk rollback.
[ -d "$APP_DIR" ] && ADA_APP_LAMA=1
[ -f "$ENV_FILE" ] && ADA_ENV_LAMA=1
[ -f "$UNIT_FILE" ] && ADA_UNIT_LAMA=1
if [ "$ADA_ENV_LAMA" = "1" ]; then
    ENV_BACKUP="$(mktemp /tmp/.panel.env.backup.XXXXXX)"
    cp "$ENV_FILE" "$ENV_BACKUP"; chmod 600 "$ENV_BACKUP"
fi
if [ "$ADA_UNIT_LAMA" = "1" ]; then
    UNIT_BACKUP="$(mktemp /tmp/.roodyzain-panel.service.backup.XXXXXX)"
    cp "$UNIT_FILE" "$UNIT_BACKUP"
fi

rollback() {
    local alasan="$1"
    echo "[GAGAL] ${alasan} — rollback ke panel lama..." >&2
    systemctl stop roodyzain-panel >/dev/null 2>&1 || true
    rm -rf "${APP_DIR}.gagal.$$"
    if [ -d "$APP_DIR" ]; then mv "$APP_DIR" "${APP_DIR}.gagal.$$"; fi
    if [ "$ADA_APP_LAMA" = "1" ] && [ -n "$OLD_DIR" ] && [ -d "$OLD_DIR" ]; then
        mv "$OLD_DIR" "$APP_DIR"
    fi
    rm -rf "${APP_DIR}.gagal.$$"
    if [ "$ADA_ENV_LAMA" = "1" ] && [ -n "$ENV_BACKUP" ]; then
        mkdir -p "$ENV_DIR"
        cp "$ENV_BACKUP" "${ENV_FILE}.tmp.$$"; chmod 600 "${ENV_FILE}.tmp.$$"
        mv "${ENV_FILE}.tmp.$$" "$ENV_FILE"
    elif [ "$ADA_ENV_LAMA" = "0" ]; then
        rm -f "$ENV_FILE"
    fi
    if [ "$ADA_UNIT_LAMA" = "1" ] && [ -n "$UNIT_BACKUP" ]; then
        cp "$UNIT_BACKUP" "${UNIT_FILE}.tmp.$$"
        mv "${UNIT_FILE}.tmp.$$" "$UNIT_FILE"
    elif [ "$ADA_UNIT_LAMA" = "0" ]; then
        rm -f "$UNIT_FILE"
    fi
    systemctl daemon-reload >/dev/null 2>&1 || true
    if [ "$ADA_APP_LAMA" = "1" ]; then
        systemctl enable roodyzain-panel >/dev/null 2>&1 || true
        systemctl restart roodyzain-panel >/dev/null 2>&1 || true
        local i body=""
        for i in $(seq 1 10); do
            body="$(healthz_body)"
            case "$body" in ok|ok\ *) break ;; esac
            sleep 2
        done
        case "$body" in
            ok|ok\ *) echo "[INFO] Rollback berhasil, panel lama jalan lagi (${body})." >&2 ;;
            *) echo "[GAGAL] Rollback terpasang tapi panel lama belum menjawab healthz. Cek: journalctl -u roodyzain-panel -n 50" >&2 ;;
        esac
    else
        echo "[INFO] Instalasi baru dibatalkan bersih (belum ada panel lama)." >&2
    fi
    exit 1
}

# Tukar atomik: app lama -> .old, staging -> app. Folder tujuan
# env/data/unit disiapkan SEBELUM swap; sesudah swap setiap
# langkah gagal = rollback (dulu set -e keluar diam-diam dengan
# panel baru + env/unit lama dan backup ikut terhapus trap).
mkdir -p "$ENV_DIR" "$DATA_EFEKTIF" "$(dirname "$UNIT_FILE")"
chmod 700 "$ENV_DIR" "$DATA_EFEKTIF"
if [ "$ADA_APP_LAMA" = "1" ]; then
    OLD_DIR="${APP_DIR}.old.$$"
    rm -rf "$OLD_DIR"
    mv "$APP_DIR" "$OLD_DIR" || gagal "Gagal memindahkan panel lama."
fi
if ! mv "$STAGE" "$APP_DIR"; then
    [ "$ADA_APP_LAMA" = "1" ] && mv "$OLD_DIR" "$APP_DIR"
    gagal "Gagal memasang panel baru dari staging."
fi
STAGE=""
# Env + unit dipasang atomik (tmp + rename), gagal = rollback.
cp "$ENV_CANDIDATE" "${ENV_FILE}.tmp.$$" \
    || rollback "Gagal menyalin env panel baru"
chmod 600 "${ENV_FILE}.tmp.$$" \
    || rollback "Gagal chmod env panel baru"
mv "${ENV_FILE}.tmp.$$" "$ENV_FILE" \
    || rollback "Gagal memasang env panel baru"
cp "${APP_DIR}/roodyzain-panel.service" "${UNIT_FILE}.tmp.$$" \
    || rollback "Gagal menyalin unit panel baru"
mv "${UNIT_FILE}.tmp.$$" "$UNIT_FILE" \
    || rollback "Gagal memasang unit panel baru"

systemctl daemon-reload || rollback "daemon-reload gagal"
# enable gagal = gagal (dulu diabaikan, panel tidak jalan sesudah reboot).
systemctl enable roodyzain-panel >/dev/null \
    || rollback "systemctl enable roodyzain-panel gagal"
systemctl restart roodyzain-panel \
    || rollback "Service panel gagal restart. Cek: journalctl -u roodyzain-panel -n 50"

# Verifikasi healthz + versi yang benar-benar terpasang.
OK=0
for _ in $(seq 1 15); do
    if [ "$(healthz_body)" = "ok v${VERSI_BARU}" ]; then
        OK=1; break
    fi
    sleep 2
done
[ "$OK" = "1" ] || rollback "Panel baru tidak menjawab healthz ok v${VERSI_BARU}. Cek: journalctl -u roodyzain-panel -n 50"
if [ -n "$OLD_DIR" ]; then
    rm -rf "$OLD_DIR" \
        || info "Panel baru jalan, tapi folder panel lama ${OLD_DIR} gagal dihapus (hapus manual)."
fi
info "Panel v${VERSI_BARU} terpasang, healthz ok."

# Banner URL sesuai bind/port efektif.
DOMAIN_LAMA=""
[ -f /etc/xray/domain ] && DOMAIN_LAMA="$(tr -d ' \n' < /etc/xray/domain)"
echo ""
echo "════════════════════════════════════════════════════════════"
echo "  ROODYZAIN Mode Panel v${VERSI_BARU} terpasang"
case "$BIND" in
    127.0.0.1|localhost)
        if [ -n "$DOMAIN_LAMA" ]; then
            echo "  Buka   : https://${DOMAIN_LAMA}/panel/"
        else
            echo "  Buka   : http://127.0.0.1:${PORT}/panel/ (bind lokal saja)"
        fi
        echo "  Bootstrap sudah tertutup (bind ${BIND}:${PORT})."
        ;;
    0.0.0.0|'::')
        IP_VPS="$(curl -fsS --max-time 10 https://ipinfo.io/ip 2>/dev/null || hostname -I 2>/dev/null | awk '{print $1}')"
        IP_VPS="${IP_VPS:-<IP-VPS>}"
        echo "  Buka   : http://${IP_VPS}:${PORT}/panel/"
        echo ""
        echo "  PERINGATAN port ${PORT}: bila halaman tidak terbuka, port"
        echo "  ketutup firewall cloud. Buka TCP ${PORT} di security group"
        echo "  provider (dan 'ufw allow ${PORT}/tcp' bila ufw aktif)."
        echo "  Sesudah instalasi bahan selesai panel pindah ke"
        echo "  https://<domain>/panel/ dan port ${PORT} ditutup otomatis."
        ;;
    *)
        echo "  Buka   : http://${BIND}:${PORT}/panel/"
        ;;
esac
if [ -n "$PASSWORD_BARU" ] && [ "$ADA_LAMA" = "0" -o -n "$HASH_BARU" ]; then
    echo "  Password panel: ${PASSWORD_BARU}"
fi
echo "  Lalu tekan Start Installation di panel untuk memasang"
echo "  HAProxy + Nginx + Xray + SlowDNS (fokus panel, tanpa menu terminal)."
echo "════════════════════════════════════════════════════════════"
