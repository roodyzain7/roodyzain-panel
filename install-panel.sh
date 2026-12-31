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
# dipertahankan (fresh: dibuatkan zain+24hex). Argumen pertama juga
# mengganti, untuk install otomatis. Ketikan password
# DITAMPILKAN di terminal (permintaan pemilik: di HP harus
# kelihatan apa yang diketik, bukan disamarkan) dan tidak
# dicetak ulang di banner/log; password buatan otomatis
# ditampilkan SEKALI di banner akhir (catat saat itu).
# Downgrade versi ditolak; hanya jalan bila RZ_PANEL_ALLOW_DOWNGRADE=1
# eksplisit, dan backup panel lama disimpan persisten.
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
BACKUP_DIR=""
LOG_APT=""
ANAK_PANJANG_PID=""
# Versi script ini sendiri (sama VERSION repo saat dirilis):
# tarball unduhan yang lebih tua dari script ditolak (cache basi).
VERSI_SCRIPT="1.3.35"
ADA_APP_LAMA=0
ADA_ENV_LAMA=0
ADA_UNIT_LAMA=0
VERSI_LAMA=""
VERSI_BARU=""
# State swap untuk trap: sesudah SWAP_DIMULAI=1 dan sebelum
# SELESAI=1, sinyal/kegagalan apa pun wajib rollback best-effort.
# Backup (OLD_DIR + BACKUP_DIR) TIDAK dihapus trap sebelum sukses
# terverifikasi atau rollback selesai.
SWAP_DIMULAI=0
APP_LAMA_DIPINDAH=0
APP_BARU_TERPASANG=0
SELESAI=0
ROLLBACK_JALAN=0
ROLLBACK_SELESAI=0
BACKUP_PERSISTEN=0

ARG_PASSWORD="${1:-}"
gagal() { echo "[GAGAL] $*" >&2; exit 1; }
info()  { echo "[INFO] $*"; }
# Argumen: maksimal satu (password). Diawali "-" hampir pasti
# opsi salah ketik (--help dsb), bukan password yang disengaja.
if [ "$#" -gt 1 ]; then
    gagal "Terlalu banyak argumen. Pemakaian: bash install-panel.sh [password-panel]. Belum ada yang diubah."
fi
case "$ARG_PASSWORD" in
    -*) gagal "Argumen password diawali '-' ditolak (terlihat seperti opsi). Ketik password lewat prompt saja. Belum ada yang diubah." ;;
esac
cleanup() {
    # Staging hanya dibersihkan bila isinya bukan panel lama hasil
    # tukar atomik (APP_LAMA_DIPINDAH=1 + OLD_DIR belum ada =
    # panel lama masih di $STAGE, jangan dihapus).
    if [ -n "$STAGE" ] && { [ "$APP_LAMA_DIPINDAH" = "0" ] \
        || [ -n "$OLD_DIR" ] || [ "$SELESAI" = "1" ] \
        || [ "$ROLLBACK_SELESAI" = "1" ]; }; then
        rm -rf "$STAGE" 2>/dev/null || true
    fi
    [ -n "$ENV_CANDIDATE" ] && rm -f "$ENV_CANDIDATE" 2>/dev/null
    [ -n "$LOG_APT" ] && rm -f "$LOG_APT" "${LOG_APT}.titik" 2>/dev/null
    # Backup pra-swap (gagal sebelum panel ditukar) tidak ada
    # gunanya disimpan; sesudah swap rollback/sukses yang
    # memutuskan nasib backup, bukan cleanup.
    if [ -n "$BACKUP_DIR" ] && [ "$SWAP_DIMULAI" = "0" ] \
        && [ "$SELESAI" = "0" ]; then
        rm -rf "$BACKUP_DIR" 2>/dev/null || true
    fi
    return 0
}
# EXIT: keluar tak terduga sesudah swap (set -e, gagal(), sinyal
# yang lolos) = rollback dulu, baru cleanup. Backup tidak disentuh
# di sini; rollback()/sukses yang memutuskan nasib backup.
trap_exit() {
    local rc=$?
    trap - EXIT INT TERM
    [ -n "$ANAK_PANJANG_PID" ] && kill "$ANAK_PANJANG_PID" 2>/dev/null
    if [ "$SWAP_DIMULAI" = "1" ] && [ "$SELESAI" = "0" ] \
        && [ "$ROLLBACK_SELESAI" = "0" ] \
        && declare -F rollback >/dev/null 2>&1; then
        rollback "Installer berhenti di tengah pemasangan (rc=${rc})" 1
    fi
    cleanup
    exit "$rc"
}
trap_sinyal() {
    local nama="$1" rc="$2"
    trap - INT TERM
    [ -n "$ANAK_PANJANG_PID" ] && kill "$ANAK_PANJANG_PID" 2>/dev/null
    echo "" >&2
    if [ "$SELESAI" = "1" ]; then
        echo "[INFO] Terinterupsi ${nama} sesudah panel baru terpasang dan banner tampil; panel baru tetap jalan, tidak di-rollback." >&2
        cleanup
        exit "$rc"
    fi
    if [ "$SWAP_DIMULAI" = "1" ] \
        && declare -F rollback >/dev/null 2>&1; then
        rollback "Terinterupsi ${nama} sesudah panel ditukar" "$rc"
    fi
    echo "[GAGAL] Terinterupsi ${nama} sebelum panel ditukar; panel lama tidak disentuh." >&2
    cleanup
    exit "$rc"
}
trap trap_exit EXIT
trap 'trap_sinyal SIGINT 130' INT
trap 'trap_sinyal SIGTERM 143' TERM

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

# Normalisasi path: symlink komponen yang ada diresolusi
# (readlink -m), .. / . dilipat, slash ganda/akhir dibuang.
# Tanpa ini RZ_PANEL_DATA=/opt/roodyzain-panel/data atau symlink
# ke dalam APP_DIR lolos cek teks lalu state ikut terhapus saat
# folder lama dibuang sesudah healthz ok.
normalisasi_path() {
    local p="$1"
    case "$p" in
        /*) ;;
        *) printf '%s' "$p"; return 0 ;;
    esac
    if command -v readlink >/dev/null 2>&1; then
        readlink -m "$p" 2>/dev/null || printf '%s' "${p%/}"
    else
        printf '%s' "${p%/}"
    fi
}

# Path wajib absolut, cukup dalam, dan bukan folder sistem/home:
# swap direktori di path seperti /etc, /usr, /home/<user> akan
# memindahkan/menghapus isi sistem atau rumah user.
cek_path_aman() {
    local nama="$1" p="$2" jenis="${3:-dir}" dalam
    case "$p" in
        /*) ;;
        *) gagal "$nama harus path absolut: $p. Belum ada yang diubah." ;;
    esac
    case "$p" in
        *[[:space:]]*)
            gagal "$nama mengandung spasi ($p), unit systemd/watchdog tidak aman. Belum ada yang diubah." ;;
    esac
    dalam="$(printf '%s' "$p" | awk -F/ '{print NF-1}')"
    if [ "$dalam" -lt 2 ]; then
        gagal "$nama menunjuk folder sistem/terlalu dangkal ($p), ditolak. Pakai folder khusus mis. /opt/roodyzain-panel. Belum ada yang diubah."
    fi
    case "$p" in
        /opt|/etc|/usr|/var|/root|/home|/tmp|/bin|/sbin|/lib|/lib64|\
        /boot|/dev|/proc|/sys|/run|/srv|/mnt|/media|\
        /etc/systemd|/etc/systemd/system|/var/lib|/var/lock|\
        /var/log|/usr/local|/usr/lib|/usr/share)
            gagal "$nama menunjuk folder sistem ($p), ditolak. Belum ada yang diubah." ;;
        /home/*)
            # /home/<user> persis = rumah user; subfolder di
            # dalamnya masih boleh (dalam>=3).
            if [ "$dalam" -lt 3 ]; then
                gagal "$nama menunjuk folder home user ($p), ditolak. Belum ada yang diubah."
            fi
            ;;
    esac
    if [ -n "${HOME:-}" ] && [ "$p" = "$(normalisasi_path "$HOME")" ]; then
        gagal "$nama menunjuk folder home ($p), ditolak. Belum ada yang diubah."
    fi
    case "$p" in
        /proc/*|/sys/*|/dev/*|/boot/*)
            gagal "$nama di dalam folder sistem khusus ($p), ditolak. Belum ada yang diubah." ;;
    esac
    case "$jenis" in
        app)
            case "$p" in
                /etc/*|/usr/*|/bin/*|/sbin/*|/lib/*|/lib64/*|/run/*)
                    gagal "$nama di dalam folder sistem ($p), ditolak. Belum ada yang diubah." ;;
            esac
            ;;
        env|data)
            case "$p" in
                /usr/*|/bin/*|/sbin/*|/lib/*|/lib64/*|/run/*|\
                /etc/systemd/*)
                    gagal "$nama di dalam folder sistem ($p), ditolak. Belum ada yang diubah." ;;
            esac
            ;;
        unit)
            case "$p" in
                /usr/*|/bin/*|/sbin/*|/lib/*|/lib64/*|/run/*)
                    gagal "$nama di dalam folder sistem ($p), ditolak. Belum ada yang diubah." ;;
            esac
            ;;
    esac
}

# Tumpang-tindih: sama persis atau satu di dalam yang lain.
tumpang_tindih() {
    [ "$1" = "$2" ] && return 0
    case "$1" in "$2"/*) return 0 ;; esac
    case "$2" in "$1"/*) return 0 ;; esac
    return 1
}
cek_tidak_tumpang() {
    if tumpang_tindih "$2" "$3"; then
        gagal "Path tumpang-tindih: $1 ($2) vs $4 ($3). Data/env/unit di dalam folder panel akan ikut terhapus saat reinstall. Pisahkan foldernya, lalu ulangi. Belum ada yang diubah."
    fi
}

# Validasi semua path efektif SEBELUM mutasi apa pun (lock/apt/
# staging): app, env, data, unit, dan file lock tidak boleh
# saling menelan. ENV_FILE di dalam ENV_DIR memang disengaja,
# pasangan itu tidak dicek.
validasi_semua_path() {
    # Unit berupa symlink (termasuk masked -> /dev/null) ditolak
    # sebelum normalisasi menyembunyikan targetnya.
    if [ -L "$UNIT_FILE" ]; then
        if [ "$(readlink "$UNIT_FILE" 2>/dev/null)" = "/dev/null" ]; then
            gagal "Unit panel ter-mask ($UNIT_FILE -> /dev/null). Jalankan: systemctl unmask roodyzain-panel, lalu ulangi. Belum ada yang diubah."
        fi
        gagal "UNIT_FILE berupa symlink ($UNIT_FILE -> $(readlink "$UNIT_FILE" 2>/dev/null)), ditolak. Hapus symlink itu, lalu ulangi. Belum ada yang diubah."
    fi
    APP_DIR="$(normalisasi_path "$APP_DIR")"
    ENV_DIR="$(normalisasi_path "$ENV_DIR")"
    DATA_EFEKTIF="$(normalisasi_path "$DATA_EFEKTIF")"
    UNIT_FILE="$(normalisasi_path "$UNIT_FILE")"
    ENV_FILE="${ENV_DIR}/panel.env"
    cek_path_aman "APP_DIR" "$APP_DIR" app
    cek_path_aman "ENV_DIR" "$ENV_DIR" env
    cek_path_aman "RZ_PANEL_DATA" "$DATA_EFEKTIF" data
    cek_path_aman "UNIT_FILE" "$UNIT_FILE" unit
    case "$(basename "$UNIT_FILE")" in
        roodyzain-panel.service) ;;
        *) gagal "UNIT_FILE wajib bernama roodyzain-panel.service (dapat: $UNIT_FILE), kalau tidak systemctl restart/enable menunjuk unit lain. Belum ada yang diubah." ;;
    esac
    # Di luar /etc/systemd/system hanya boleh lewat override
    # eksplisit RZ_PANEL_UNIT_FILE (pola tes yang sudah ada).
    if [ -z "${RZ_PANEL_UNIT_FILE:-}" ] \
        && [ "$UNIT_FILE" != "/etc/systemd/system/roodyzain-panel.service" ]; then
        gagal "UNIT_FILE wajib /etc/systemd/system/roodyzain-panel.service (dapat: $UNIT_FILE). Belum ada yang diubah."
    fi
    cek_tidak_tumpang "APP_DIR" "$APP_DIR" "$ENV_DIR" "ENV_DIR"
    cek_tidak_tumpang "APP_DIR" "$APP_DIR" "$DATA_EFEKTIF" "RZ_PANEL_DATA"
    cek_tidak_tumpang "APP_DIR" "$APP_DIR" "$UNIT_FILE" "UNIT_FILE"
    cek_tidak_tumpang "APP_DIR" "$APP_DIR" "$ENV_FILE" "panel.env"
    cek_tidak_tumpang "ENV_DIR" "$ENV_DIR" "$DATA_EFEKTIF" "RZ_PANEL_DATA"
    cek_tidak_tumpang "ENV_DIR" "$ENV_DIR" "$UNIT_FILE" "UNIT_FILE"
    cek_tidak_tumpang "RZ_PANEL_DATA" "$DATA_EFEKTIF" "$UNIT_FILE" "UNIT_FILE"
    cek_tidak_tumpang "RZ_PANEL_DATA" "$DATA_EFEKTIF" "$ENV_FILE" "panel.env"
    # Lock di dalam folder yang ditukar/dihapus = lock hilang di
    # tengah jalan, installer kedua bisa masuk bersamaan.
    local lock
    for lock in "${RZ_PANEL_INSTALL_LOCK:-/var/lock/roodyzain-panel-install-panel.lock}" \
                "${RZ_INSTALL_LOCK:-/var/lock/roodyzain-panel-install.lock}" \
                "${RZ_BAHAN_LOCK:-/var/lock/roodyzain-install.lock}" \
                "${RZ_PANEL_MAINT_LOCK:-/var/lock/roodyzain-panel-maint.lock}"; do
        lock="$(normalisasi_path "$lock")"
        cek_tidak_tumpang "file lock" "$lock" "$APP_DIR" "APP_DIR"
        cek_tidak_tumpang "file lock" "$lock" "$DATA_EFEKTIF" "RZ_PANEL_DATA"
        if [ "$lock" = "$ENV_FILE" ] || [ "$lock" = "$UNIT_FILE" ]; then
            gagal "Path file lock sama dengan env/unit panel ($lock), ditolak. Belum ada yang diubah."
        fi
    done
}

# Versi x.y.z numerik; bandingkan tanpa sort -V (tidak selalu ada).
versi_valid() {
    case "$1" in
        [0-9]*.[0-9]*.[0-9]*) ;;
        *) return 1 ;;
    esac
    case "$1" in *[!0-9.]*) return 1 ;; esac
    [ "$(printf '%s' "$1" | awk -F. '{print NF}')" = "3" ]
}
# versi_lebih_kecil A B: benar bila A < B.
versi_lebih_kecil() {
    local a1 a2 a3 b1 b2 b3
    IFS=. read -r a1 a2 a3 <<EOF
$1
EOF
    IFS=. read -r b1 b2 b3 <<EOF
$2
EOF
    [ "$((10#$a1))" -ne "$((10#$b1))" ] && [ "$((10#$a1))" -lt "$((10#$b1))" ] && return 0
    [ "$((10#$a1))" -ne "$((10#$b1))" ] && return 1
    [ "$((10#$a2))" -ne "$((10#$b2))" ] && [ "$((10#$a2))" -lt "$((10#$b2))" ] && return 0
    [ "$((10#$a2))" -ne "$((10#$b2))" ] && return 1
    [ "$((10#$a3))" -lt "$((10#$b3))" ]
}
# Versi panel lama dari APP_DIR (VERSION, cadangan panel.py).
baca_versi_lama() {
    VERSI_LAMA=""
    if [ -f "${APP_DIR}/VERSION" ]; then
        VERSI_LAMA="$(tr -d ' \n\r' < "${APP_DIR}/VERSION" 2>/dev/null || true)"
    fi
    if ! versi_valid "$VERSI_LAMA" && [ -f "${APP_DIR}/panel.py" ]; then
        VERSI_LAMA="$(sed -n 's/^VERSION = "\([^"]*\)".*/\1/p' \
            "${APP_DIR}/panel.py" 2>/dev/null | head -1)"
    fi
    versi_valid "$VERSI_LAMA" || VERSI_LAMA=""
}
cek_downgrade() {
    # $1 = versi baru kandidat. Tolak diam-diam turun versi:
    # state/env format baru bisa rusak dibaca panel lama.
    baca_versi_lama
    [ -n "$VERSI_LAMA" ] || return 0
    versi_valid "$1" || return 0
    if versi_lebih_kecil "$1" "$VERSI_LAMA"; then
        if [ "${RZ_PANEL_ALLOW_DOWNGRADE:-}" = "1" ]; then
            BACKUP_PERSISTEN=1
            echo "[PERINGATAN] DOWNGRADE panel v${VERSI_LAMA} -> v$1 diizinkan eksplisit (RZ_PANEL_ALLOW_DOWNGRADE=1). Backup panel lama disimpan persisten sesudah selesai." >&2
        else
            gagal "Downgrade panel ditolak: terpasang v${VERSI_LAMA}, kandidat v$1 lebih lama. Bila memang sengaja, jalankan ulang dengan RZ_PANEL_ALLOW_DOWNGRADE=1. Belum ada panel yang diubah."
        fi
    fi
}

# IPv4 literal ketat: 4 oktet, maks 3 digit (batasi sebelum
# aritmetika), tiap oktet 0-255.
valid_ipv4() {
    local _ifs="$IFS" _o
    case "$1" in ''|*[!0-9.]*|.*|*.|*..*) return 1 ;; esac
    IFS=.; set -- $1; IFS="$_ifs"
    [ "$#" -eq 4 ] || return 1
    for _o in "$@"; do
        case "$_o" in ''|*[!0-9]*) return 1 ;; esac
        [ "${#_o}" -le 3 ] || return 1
        [ "$((10#$_o))" -le 255 ] || return 1
    done
    return 0
}
# systemctl mutasi dibatasi 60 detik; fd lock (9) tidak diwarisi
# anak panjang. Baca dibatasi 10 detik. Tanpa timeout (belum
# terpasang) jalan langsung.
systemctl_mutasi() {
    if command -v timeout >/dev/null 2>&1; then
        timeout 60 systemctl "$@" 9>&-
    else
        systemctl "$@" 9>&-
    fi
}
systemctl_baca() {
    if command -v timeout >/dev/null 2>&1; then
        timeout 10 systemctl "$@" 9>&-
    else
        systemctl "$@" 9>&-
    fi
}
# Masked/drop-in/FragmentPath dicek sebelum swap: drop-in atau
# unit runtime bisa menimpa ExecStart/bind diam-diam walau file
# unit utama baru. Hanya nilai pasti dari systemctl yang
# menggagalkan (output kosong/mock tidak dianggap bukti).
cek_unit_systemd() {
    command -v systemctl >/dev/null 2>&1 || return 0
    local _enabled _load _fragment _dropins _tok
    _enabled="$(systemctl_baca is-enabled roodyzain-panel 2>/dev/null || true)"
    case "$_enabled" in
        masked|masked-runtime)
            gagal "Unit roodyzain-panel ter-mask (${_enabled}). Jalankan: systemctl unmask roodyzain-panel, lalu ulangi. Belum ada panel yang diubah." ;;
    esac
    _load="$(systemctl_baca show -p LoadState --value roodyzain-panel 2>/dev/null || true)"
    case "$_load" in
        masked|masked-runtime)
            gagal "Unit roodyzain-panel ter-mask (LoadState=${_load}). Jalankan: systemctl unmask roodyzain-panel, lalu ulangi. Belum ada panel yang diubah." ;;
    esac
    _fragment="$(systemctl_baca show -p FragmentPath --value roodyzain-panel 2>/dev/null || true)"
    case "$_fragment" in
        /lib/systemd/system/roodyzain-panel.service|\
        /usr/lib/systemd/system/roodyzain-panel.service)
            info "Unit vendor di ${_fragment} akan ditimpa ${UNIT_FILE}." ;;
        /*.service)
            if [ "$_fragment" != "$UNIT_FILE" ]; then
                gagal "FragmentPath unit roodyzain-panel adalah ${_fragment}, bukan ${UNIT_FILE} — systemctl akan memakai file itu, bukan yang dipasang installer. Periksa/hapus unit penimpa itu dulu, lalu ulangi. Belum ada panel yang diubah."
            fi ;;
    esac
    _dropins="$(systemctl_baca show -p DropInPaths --value roodyzain-panel 2>/dev/null || true)"
    for _tok in $_dropins; do
        case "$_tok" in
            /*) gagal "Unit roodyzain-panel punya drop-in (${_dropins}) yang bisa menimpa ExecStart/bind panel. Periksa isinya; hapus drop-in itu dulu bila tidak disengaja, lalu ulangi. Belum ada panel yang diubah." ;;
        esac
    done
    return 0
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

# Path efektif (data dari panel.env lama) divalidasi + dicek
# tumpang-tindih SEBELUM lock/apt/staging/mutasi apa pun.
DATA_EFEKTIF="$(env_get RZ_PANEL_DATA "$ENV_FILE")"
DATA_EFEKTIF="${DATA_EFEKTIF:-$DATA_DIR}"
validasi_semua_path
# Downgrade dicek sedini mungkin bila file lokal lengkap yang akan
# dipakai (jalur unduh: versi baru baru diketahui sesudah staging,
# dicek lagi di sana sebelum swap).
_lokal_lengkap=1
for _f in panel.py rzstate.py apply-panel-routing.py install-panel.sh roodyzain-panel.service VERSION; do
    [ -f "${SCRIPT_DIR}/${_f}" ] || _lokal_lengkap=0
done
if { [ "${RZ_PANEL_LOCAL:-}" = "1" ] || [ "$SCRIPT_DIR" != "/tmp" ]; } \
    && [ "$_lokal_lengkap" = "1" ]; then
    cek_downgrade "$(tr -d ' \n\r' < "${SCRIPT_DIR}/VERSION")"
fi

# Anti dobel: dua install-panel bersamaan saling menimpa staging/
# swap/env/password (sukses palsu, panel hilang). Lock dipegang
# sampai script selesai. Sekalian tolak bila installer BAHAN masih
# jalan (flock dipegang setup.sh walau panel/state sudah restart).
LOCK_DIAMBIL=0
# Lock orang lain hanya dicek sesaat, TIDAK diikuti bila symlink
# dan tidak ditruncate (append). Benar (0) = sedang dipegang.
lock_terpegang() {
    local _f="$1" _rc=0
    [ -e "$_f" ] || [ -L "$_f" ] || return 1
    if [ -L "$_f" ]; then
        gagal "File lock $_f berupa symlink, ditolak (tidak diikuti). Hapus symlink itu, lalu ulangi. Belum ada panel yang diubah."
    fi
    [ -f "$_f" ] \
        || gagal "File lock $_f bukan file biasa, ditolak. Pindahkan dulu, lalu ulangi. Belum ada panel yang diubah."
    ( exec 8>>"$_f" || exit 2
      if command -v stat >/dev/null 2>&1 && [ -e /proc/self/fd/8 ]; then
          [ "$(stat -c '%d:%i' "$_f" 2>/dev/null)" \
              = "$(stat -Lc '%d:%i' /proc/self/fd/8 2>/dev/null)" ] || exit 3
      fi
      flock -n 8 ) 9>&- || _rc=$?
    case "$_rc" in
        0) return 1 ;;
        1) return 0 ;;
        *) gagal "Tidak bisa membuka/memverifikasi lock $_f (rc=${_rc}). Belum ada panel yang diubah." ;;
    esac
}
# Sapu staging/backup basi >1 hari. Hanya dipanggil saat lock
# installer dipegang. Backup berisi PULIH-MANUAL.txt yang paling
# baru TIDAK dihapus (jalan pulih manual terakhir).
sapu_basi() {
    local _parent _d _terbaru="" _terbaru_mtime=0 _mtime
    _parent="$(dirname "$APP_DIR")"
    [ -d "$_parent" ] || return 0
    command -v find >/dev/null 2>&1 || return 0
    for _d in "$_parent"/.roodyzain-panel-backup.*; do
        [ -d "$_d" ] && [ ! -L "$_d" ] && [ -f "${_d}/PULIH-MANUAL.txt" ] || continue
        _mtime="$(stat -c %Y "$_d" 2>/dev/null || echo 0)"
        case "$_mtime" in ''|*[!0-9]*) _mtime=0 ;; esac
        if [ "$_mtime" -gt "$_terbaru_mtime" ]; then
            _terbaru_mtime="$_mtime"; _terbaru="$_d"
        fi
    done
    while IFS= read -r -d '' _d; do
        [ -n "$_d" ] && [ ! -L "$_d" ] || continue
        case "$_d" in
            "$_parent"/.roodyzain-panel-stage.*)
                rm -rf "$_d" 2>/dev/null || true ;;
            "$_parent"/.roodyzain-panel-backup.*)
                [ "$_d" = "$_terbaru" ] || rm -rf "$_d" 2>/dev/null || true ;;
        esac
    done < <(find "$_parent" -maxdepth 1 -type d \
        \( -name '.roodyzain-panel-stage.*' \
           -o -name '.roodyzain-panel-backup.*' \) \
        -mmin +1440 -print0 2>/dev/null)
    return 0
}
ambil_lock() {
    [ "$LOCK_DIAMBIL" = "1" ] && return 0
    command -v flock >/dev/null 2>&1 || return 0
    LOCK_FILE="${RZ_PANEL_INSTALL_LOCK:-/var/lock/roodyzain-panel-install-panel.lock}"
    mkdir -p "$(dirname "$LOCK_FILE")" 2>/dev/null || true
    # Symlink lock ditolak dan file dibuka append (bukan
    # truncate): truncate symlink bisa mengosongkan file lain.
    if [ -L "$LOCK_FILE" ]; then
        gagal "File lock $LOCK_FILE berupa symlink, ditolak (tidak diikuti). Hapus symlink itu, lalu ulangi. Belum ada yang diubah."
    fi
    if [ -e "$LOCK_FILE" ] && [ ! -f "$LOCK_FILE" ]; then
        gagal "File lock $LOCK_FILE bukan file biasa, ditolak. Pindahkan dulu, lalu ulangi. Belum ada yang diubah."
    fi
    exec 9>>"$LOCK_FILE" || gagal "Tidak bisa membuka lock $LOCK_FILE."
    if command -v stat >/dev/null 2>&1 && [ -e /proc/self/fd/9 ] \
        && [ "$(stat -c '%d:%i' "$LOCK_FILE" 2>/dev/null)" \
             != "$(stat -Lc '%d:%i' /proc/self/fd/9 2>/dev/null)" ]; then
        exec 9>&-
        gagal "Lock $LOCK_FILE berubah saat dibuka (inode tidak sama), dibatalkan. Ulangi install."
    fi
    flock -n 9 || gagal "install-panel lain sedang berjalan. Tunggu selesai dulu, jangan jalankan dobel."
    LOCK_DIAMBIL=1
    BAHAN_LOCK="${RZ_INSTALL_LOCK:-/var/lock/roodyzain-panel-install.lock}"
    if lock_terpegang "$BAHAN_LOCK"; then
        gagal "Instalasi bahan sedang berjalan — update/restart panel ditolak sampai instalasi selesai."
    fi
    # Lock installer bahan milik terminal/setup.sh sendiri: setup
    # manual dari terminal tidak memegang lock panel, tapi tetap
    # tidak boleh ditimpa update/restart panel. Hanya dicek
    # sesaat, tidak dipegang — setup anak mengambil lock ini
    # sendiri.
    BAHAN_TERMINAL_LOCK="${RZ_BAHAN_LOCK:-/var/lock/roodyzain-install.lock}"
    if lock_terpegang "$BAHAN_TERMINAL_LOCK"; then
        gagal "Instalasi bahan (terminal) sedang berjalan — update/restart panel ditolak sampai instalasi selesai."
    fi
    MAINT_LOCK="${RZ_PANEL_MAINT_LOCK:-/var/lock/roodyzain-panel-maint.lock}"
    if lock_terpegang "$MAINT_LOCK"; then
        gagal "Panel sedang menjalankan instalasi/JOB pemeliharaan — update/restart panel ditolak sampai pekerjaan itu selesai."
    fi
    sapu_basi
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
[ "${#PORT}" -le 5 ] || gagal "RZ_PANEL_PORT di panel.env tidak valid: $PORT"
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
            [ "${#_o}" -le 3 ] || gagal "RZ_PANEL_BIND di panel.env tidak valid: $BIND. Belum ada yang diubah."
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

# Path efektif divalidasi ulang (nilai bind/port/data baru saja
# dibaca ulang dari panel.env): absolut, bukan folder sistem,
# dan app/env/data/unit/lock tidak tumpang-tindih.
validasi_semua_path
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

# Sidik env/unit saat mulai: panel yang sedang jalan bisa menulis
# ulang panel.env (mis. bind ditutup routing) selama installer
# menunggu password/unduhan. Bila berubah, kandidat env basi
# tidak boleh menimpa (bootstrap terbuka lagi diam-diam) —
# dicek ulang tepat sebelum swap, abort tanpa menyentuh live.
sidik_file() {
    if [ -f "$1" ]; then
        sha256sum "$1" 2>/dev/null | awk '{print $1}' \
            || cksum "$1" 2>/dev/null | awk '{print $1"-"$2}'
    else
        echo "tidak-ada"
    fi
}
SNAP_ENV="$(sidik_file "$ENV_FILE")"
SNAP_UNIT="$(sidik_file "$UNIT_FILE")"
baca_versi_lama
SNAP_VERSI_LAMA="$VERSI_LAMA"

healthz_body() {
    curl --noproxy '*' -fsS --max-time 3 "http://${HEALTH_HOST}:${PORT}/panel/healthz" 9>&- 2>/dev/null || true
}
# Identitas healthz panel.py hanya "ok vX.Y.Z" persis (tidak ada
# nonce). "ok" polos / "ok apa pun" dari aplikasi lain BUKAN
# identitas panel dan tidak diterima sebagai pemilik port.
healthz_panel_valid() {
    case "$1" in
        "ok v"[0-9]*.[0-9]*.[0-9]*) ;;
        *) return 1 ;;
    esac
    versi_valid "${1#ok v}"
}
# MainPID service menurut systemctl. Kosong = systemctl tidak
# memberi data (mock tes); angka = data nyata wajib diverifikasi.
main_pid_panel() {
    systemctl_baca show -p MainPID --value roodyzain-panel 2>/dev/null \
        | tr -d ' \n'
}
# Proses $1 benar panel kita? cmdline menunjuk APP_DIR/panel.py,
# atau panel.py relatif dengan cwd = APP_DIR.
proses_panel_kita() {
    local pid="$1" cmd cwd
    case "$pid" in ''|*[!0-9]*|0) return 1 ;; esac
    [ -r "/proc/${pid}/cmdline" ] || return 1
    cmd="$(tr '\0' ' ' < "/proc/${pid}/cmdline" 2>/dev/null)"
    case "$cmd" in
        *"${APP_DIR}/panel.py"*) return 0 ;;
    esac
    cwd="$(readlink "/proc/${pid}/cwd" 2>/dev/null || true)"
    case "$cmd" in
        *" panel.py"*|*" ./panel.py"*)
            [ "$cwd" = "$APP_DIR" ] && return 0 ;;
    esac
    return 1
}
# PID pendengar TCP port panel menurut ss (kosong bila ss tidak
# ada / tidak ada pendengar / pid tidak ditampilkan).
pid_pendengar_port() {
    command -v ss >/dev/null 2>&1 || return 0
    ss -tlnpH "sport = :${PORT}" 2>/dev/null \
        | grep -o 'pid=[0-9]*' | head -1 | cut -d= -f2
}
ada_pendengar_port() {
    command -v ss >/dev/null 2>&1 || return 1
    [ -n "$(ss -tlnH "sport = :${PORT}" 2>/dev/null)" ]
}
unit_milik_panel() {
    [ -f "$UNIT_FILE" ] || return 1
    grep -q "panel\.py" "$UNIT_FILE" 2>/dev/null
}

# Cek port SEBELUM mutasi: port harus benar-benar bebas, atau
# dimiliki panel lama yang sah (healthz identitas persis +
# pemilik socket/MainPID terverifikasi bila data nyata ada).
# HTTP 200 sembarang / "ok" polos tidak cukup.
cek_port() {
    local body pid_ss pid_main
    body="$(healthz_body)"
    pid_ss="$(pid_pendengar_port)"
    if [ -n "$pid_ss" ]; then
        if proses_panel_kita "$pid_ss"; then
            info "Port ${PORT} milik panel lama (pid ${pid_ss})."
            return 0
        fi
        gagal "Port ${PORT} sudah dipakai aplikasi lain (pid ${pid_ss}, bukan panel ROODYZAIN). Matikan aplikasi itu dulu (cek: ss -tlnp | grep ${PORT}), lalu ulangi. Belum ada yang diubah."
    fi
    if healthz_panel_valid "$body"; then
        baca_versi_lama
        if [ -n "$VERSI_LAMA" ] && [ "$body" != "ok v${VERSI_LAMA}" ]; then
            pid_main="$(main_pid_panel)"
            if [ -n "$pid_main" ] && proses_panel_kita "$pid_main"; then
                info "Panel lama menjawab healthz di port ${PORT} (${body}, proses terverifikasi)."
                return 0
            fi
            gagal "Port ${PORT} menjawab '${body}' tapi panel terpasang v${VERSI_LAMA} — itu bukan panel lama yang sah (aplikasi lain meniru healthz?). Periksa: ss -tlnp | grep ${PORT}. Belum ada yang diubah."
        fi
        if ada_pendengar_port; then
            # Ada pendengar nyata tapi ss tidak menampilkan pid-nya
            # (izin/capability): healthz persis saja tidak cukup,
            # wajib proses MainPID terverifikasi panel kita.
            pid_main="$(main_pid_panel)"
            if [ -n "$pid_main" ] && proses_panel_kita "$pid_main"; then
                info "Panel lama menjawab healthz di port ${PORT} (${body}, proses terverifikasi)."
                return 0
            fi
            gagal "Port ${PORT} ada pendengarnya dan menjawab '${body}', tapi pemiliknya tidak terverifikasi sebagai panel ROODYZAIN. Periksa: ss -tlnp | grep ${PORT}. Belum ada yang diubah."
        fi
        # Tanpa pendengar terlihat ss tapi healthz menjawab: di
        # VPS nyata itu hanya mungkin lewat proxy/NAT; terima
        # hanya identitas persis di atas, verifikasi proses
        # sesudah restart tetap wajib (verifikasi_panel_baru).
        info "Panel lama menjawab healthz di port ${PORT} (${body})."
        return 0
    fi
    if systemctl_baca is-active --quiet roodyzain-panel 2>/dev/null; then
        pid_main="$(main_pid_panel)"
        if [ -n "$pid_main" ] && [ "$pid_main" != "0" ] \
            && ! proses_panel_kita "$pid_main"; then
            gagal "Service roodyzain-panel aktif tapi prosesnya (pid ${pid_main}) bukan panel di ${APP_DIR}. Periksa unit/prosesnya dulu. Belum ada yang diubah."
        fi
        if unit_milik_panel || [ -n "$pid_main" ]; then
            info "Service panel aktif di port ${PORT}, akan direstart."
            return 0
        fi
        gagal "Service roodyzain-panel aktif tapi unit ${UNIT_FILE} bukan unit panel. Periksa dulu. Belum ada yang diubah."
    fi
    if ada_pendengar_port; then
        gagal "Port ${PORT} sudah dipakai aplikasi lain di VPS ini. Matikan aplikasi itu dulu (cek: ss -tlnp | grep ${PORT}), lalu ulangi. Belum ada yang diubah."
    fi
    if command -v python3 >/dev/null 2>&1; then
        _bind_rc=0
        RZ_BIND="$BIND" RZ_PORT="$PORT" python3 -c '
import errno, os, socket, sys
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
try:
    s.bind((os.environ["RZ_BIND"], int(os.environ["RZ_PORT"])))
    s.listen(1)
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
cek_unit_systemd

# Paket wajib panel saja (timeout anti-macet, non-interaktif).
# PyYAML ikut wajib: akun/sinkron Hysteria2 panel membutuhkannya,
# panel fresh tanpa yaml = buat akun Hysteria2 pasti gagal.
# Heartbeat apt: satu titik tiap ~15 detik di baris yang sama
# (layar HP tetap 2 baris INFO, ekor log hanya bila gagal).
apt_hening() {
    local _rc=0 _hb=""
    rm -f "${LOG_APT}.titik" 2>/dev/null
    ( _tidur=""
      trap 'kill "$_tidur" 2>/dev/null; exit 0' TERM INT
      while :; do
          sleep 15 & _tidur=$!
          wait "$_tidur" 2>/dev/null
          touch "${LOG_APT}.titik" 2>/dev/null
          printf '.'
      done ) 9>&- &
    _hb=$!
    ANAK_PANJANG_PID="$_hb"
    "$@" >>"$LOG_APT" 2>&1 9>&- || _rc=$?
    kill "$_hb" 2>/dev/null || true
    wait "$_hb" 2>/dev/null || true
    ANAK_PANJANG_PID=""
    if [ -e "${LOG_APT}.titik" ]; then
        echo ""
        rm -f "${LOG_APT}.titik" 2>/dev/null
    fi
    return "$_rc"
}
apt_hening_timeout() {
    local _detik="$1"; shift
    if command -v timeout >/dev/null 2>&1; then
        apt_hening timeout "$_detik" "$@"
    else
        apt_hening "$@"
    fi
}
if ! command -v python3 >/dev/null 2>&1 || [ ! -x /usr/bin/python3 ] \
    || ! command -v curl >/dev/null 2>&1 \
    || ! command -v flock >/dev/null 2>&1 \
    || ! command -v ss >/dev/null 2>&1 \
    || ! command -v timeout >/dev/null 2>&1 \
    || ! command -v od >/dev/null 2>&1 \
    || ! command -v seq >/dev/null 2>&1 \
    || ! python3 -c 'import yaml' >/dev/null 2>&1 \
    || [ ! -f /etc/ssl/certs/ca-certificates.crt ]; then
    # Output apt/dpkg disembunyikan (dulu memenuhi layar HP);
    # log hanya ditampilkan ekornya bila gagal.
    info "Menyiapkan paket panel, tunggu sebentar..."
    LOG_APT="$(mktemp /tmp/.rz-panel-apt.XXXXXX)"
    chmod 600 "$LOG_APT" 2>/dev/null || true
    # dpkg setengah konfigurasi (install sebelumnya terputus)
    # dibereskan dulu; conffile lama dipertahankan, tidak ada
    # prompt interaktif yang menggantung.
    if command -v dpkg >/dev/null 2>&1 \
        && ! apt_hening_timeout 300 dpkg --force-confold --force-confdef --configure -a; then
        tail -n 30 "$LOG_APT" >&2
        rm -f "$LOG_APT"; LOG_APT=""
        gagal "dpkg --configure -a gagal. Periksa ekor log di atas, lalu ulangi."
    fi
    if ! apt_hening_timeout 600 apt-get -o DPkg::Lock::Timeout=300 update -qq \
        && ! apt_hening_timeout 600 apt-get -o DPkg::Lock::Timeout=300 update -qq; then
        tail -n 30 "$LOG_APT" >&2
        rm -f "$LOG_APT"; LOG_APT=""
        gagal "apt-get update gagal. Periksa jaringan/mirror, lalu ulangi."
    fi
    if ! apt_hening_timeout 600 apt-get -o DPkg::Lock::Timeout=300 \
        -o Dpkg::Options::="--force-confold" \
        -o Dpkg::Options::="--force-confdef" install -y -qq \
        python3 curl ca-certificates util-linux coreutils iproute2 python3-yaml; then
        tail -n 30 "$LOG_APT" >&2
        rm -f "$LOG_APT"; LOG_APT=""
        gagal "apt-get install python3/curl gagal. Periksa jaringan/mirror, lalu ulangi."
    fi
    rm -f "$LOG_APT"; LOG_APT=""
    info "Paket panel siap."
fi
command -v python3 >/dev/null 2>&1 || gagal "python3 tidak tersedia."
[ -x /usr/bin/python3 ] || gagal "/usr/bin/python3 tidak executable (unit panel memakainya). Periksa paket python3, lalu ulangi."
command -v curl >/dev/null 2>&1 || gagal "curl tidak tersedia."
command -v timeout >/dev/null 2>&1 || gagal "timeout (coreutils) tidak tersedia."
command -v od >/dev/null 2>&1 || gagal "od (coreutils) tidak tersedia."
command -v seq >/dev/null 2>&1 || gagal "seq (coreutils) tidak tersedia."
command -v ss >/dev/null 2>&1 || gagal "ss (iproute2) tidak tersedia."
python3 -c 'import yaml' >/dev/null 2>&1 \
    || gagal "PyYAML (python3-yaml) tidak tersedia, akun Hysteria2 panel tidak bisa jalan."
ambil_lock
# Ulangi cek port dengan bind-test python sebelum mutasi aplikasi.
cek_port

# Password panel: selalu ditanyakan, walau panel lama sudah ada.
PASSWORD_BARU="$ARG_PASSWORD"
PASSWORD_DIGENERATE=0
case "$PASSWORD_BARU" in
    *$'\n'*|*$'\r'*|*$'\t'*)
        gagal "Password panel tidak boleh mengandung newline/tab." ;;
esac
# Password lama hanya dianggap ada bila hash efektif (baris
# terakhir, sama systemd) formatnya pbkdf2 valid KETAT: iterasi
# 1000-2000000, salt hex >=32, hash hex tepat 64. Hash kosong/
# rusak/iterasi raksasa dipertahankan = healthz ok tapi login
# mustahil atau menggantung (terkunci). Hex uppercase diterima
# di sini tapi dinormalisasi lowercase saat env ditulis:
# check_password panel.py membandingkan hex lowercase persis,
# hash uppercase yang dipertahankan apa adanya = login mustahil.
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
# Satu kali baca password DENGAN echo: ketikan tampil di
# terminal, tidak disamarkan (permintaan pemilik, biar salah
# ketik di HP langsung kelihatan). stty echo dipaksa nyala
# supaya sisa -echo dari proses lama yang terputus tidak
# menyamarkan ketikan. PW_RC: 0=Enter, >128=timeout,
# lain=EOF (PW_INPUT bisa berisi ketikan parsial).
baca_satu_password() {
    PW_INPUT=""; PW_RC=0
    stty echo 2>/dev/null || true
    printf '%s' "$1" >&2
    IFS= read -r -t 180 PW_INPUT || PW_RC=$?
    echo "" >&2
}
if [ -z "$PASSWORD_BARU" ] && [ -t 0 ]; then
    echo ""
    if [ "$ADA_LAMA" = "1" ]; then
        PROMPT_PW="Password panel (tulis sendiri untuk mengganti, kosong = pakai yang lama): "
    else
        PROMPT_PW="Password panel (tulis sendiri, kosong = dibuatkan otomatis): "
    fi
    # Timeout 180 detik: prompt yang ditinggal tidak memegang
    # lock installer selamanya.
    baca_satu_password "$PROMPT_PW"
    if [ "$PW_RC" -gt 128 ]; then
        gagal "Prompt password timeout 180 detik, installer dibatalkan agar lock tidak nyangkut. Panel lama tidak disentuh; jalankan lagi bila siap."
    elif [ "$PW_RC" -ne 0 ] && [ -n "$PW_INPUT" ]; then
        # EOF di tengah ketikan: jangan buang diam-diam dan jangan
        # pakai password setengah jadi.
        gagal "Input password terputus (EOF) di tengah ketikan, dibatalkan agar password setengah tidak terpakai. Panel lama tidak disentuh; jalankan lagi dan akhiri password dengan Enter."
    elif [ "$PW_RC" -ne 0 ]; then
        if [ "$ADA_LAMA" = "1" ]; then
            info "Input tertutup (EOF): password panel lama dipertahankan."
        else
            info "Input tertutup (EOF): password panel dibuatkan otomatis dan ditampilkan sekali di banner akhir."
        fi
    fi
    PASSWORD_BARU="$PW_INPUT"
    case "$PASSWORD_BARU" in
        *$'\t'*) gagal "Password panel tidak boleh mengandung tab." ;;
    esac
    # Ketikan manual wajib dikonfirmasi sekali: salah ketik di HP
    # = terkunci dari panel sendiri. Kosong tidak dikonfirmasi
    # (tetap lama/otomatis seperti sebelumnya).
    if [ -n "$PASSWORD_BARU" ]; then
        baca_satu_password "Ulangi password panel untuk konfirmasi: "
        if [ "$PW_RC" -gt 128 ]; then
            gagal "Prompt konfirmasi password timeout 180 detik, installer dibatalkan. Panel lama tidak disentuh; jalankan lagi bila siap."
        fi
        if [ "$PW_INPUT" != "$PASSWORD_BARU" ]; then
            gagal "Konfirmasi password tidak sama dengan ketikan pertama, dibatalkan. Panel lama tidak disentuh; jalankan lagi."
        fi
    fi
fi
HASH_BARU=""
if [ -z "$PASSWORD_BARU" ] && [ "$ADA_LAMA" = "1" ]; then
    info "Password panel lama dipertahankan."
else
    if [ -z "$PASSWORD_BARU" ]; then
        # 24 hex (96 bit): bootstrap 0.0.0.0:3000 publik sebelum
        # bahan terinstall, password generate tidak boleh lemah.
        PASSWORD_BARU="zain$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')"
        PASSWORD_DIGENERATE=1
        [ "${#PASSWORD_BARU}" -eq 28 ] \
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
# password lama berubah, healthz gagal rollback).
# Baris asing DIBUANG, bukan dipertahankan: panel.env dimuat
# systemd sebagai EnvironmentFile proses root, baris seperti
# PYTHONPATH/LD_PRELOAD/PATH yang tertinggal/tertulis pihak lain
# = kode asing jalan sebagai root tiap panel restart. Hanya
# kunci RZ_* yang benar-benar dibaca panel/rzstate yang boleh
# lewat (allowlist), sekali, nilai terakhir, format kanonik.
# RZ_PANEL_DRY_RUN/MOCK/PASSWORD polos + override tes healthz/
# skip-HTTPS + path lock custom ikut dibuang (dry-run tertinggal
# = Start Installation sukses palsu; healthz palsu menutup
# bootstrap; lock beda path membuat install-panel vs panel tidak
# saling menolak). Path env/unit efektif ditulis kanonik supaya
# watchdog/update panel tidak menunjuk file default yang salah
# saat path dioverride. Hash lama dinormalisasi lowercase
# (check_password panel.py membandingkan hex lowercase persis).
ENV_CANDIDATE="$(mktemp /tmp/.panel.env.candidate.XXXXXX)"
chmod 600 "$ENV_CANDIDATE"
RZ_ENV_LAMA="$ENV_FILE" RZ_ENV_BARU="$ENV_CANDIDATE" \
RZ_HASH="$HASH_BARU" RZ_HASH_LAMA="$HASH_LAMA" \
RZ_BIND="$BIND" RZ_PORT="$PORT" \
RZ_DATA="$DATA_EFEKTIF" RZ_ENV_FILE="$ENV_FILE" \
RZ_UNIT_FILE="$UNIT_FILE" python3 - <<'PYEOF'
import os, re, secrets, sys
lama, baru = os.environ["RZ_ENV_LAMA"], os.environ["RZ_ENV_BARU"]
lines = []
if os.path.isfile(lama):
    lines = open(lama, encoding="utf-8", errors="replace").read().splitlines()
KANONIK = {"RZ_PANEL_BIND", "RZ_PANEL_PORT", "RZ_PANEL_DATA",
           "RZ_PANEL_PASSWORD_HASH", "RZ_PANEL_SECRET",
           "RZ_PANEL_ENV", "RZ_PANEL_UNIT_FILE"}
# Kunci path yang benar-benar dibaca panel.py/rzstate.py.
BOLEH = {"RZ_ACCESS_LOG", "RZ_BACKUP_DIR", "RZ_HAPROXY_CFG",
         "RZ_HYSTERIA_CONFIG", "RZ_LIMITIP_BIN", "RZ_NGINX_CFG",
         "RZ_SLOWDNS_1FT_PUBKEY_FILE", "RZ_SLOWDNS_HC_PUBKEY_FILE",
         "RZ_SLOWDNS_SURYA_PUBKEY_FILE", "RZ_SLOWDNS_MAX_PUBKEY_FILE",
         "RZ_SYSTEMD_DIR",
         "RZ_TG_CONF", "RZ_WHO_OUTPUT", "RZ_XRAY_DIR",
         "RZ_XRAY_DOMAIN_FILE", "RZ_XRAY_SERVER_IP_FILE"}
out, secret_lama, dibuang, nilai_boleh = [], "", [], {}
for ln in lines:
    if "=" not in ln or ln.lstrip().startswith("#"):
        if ln.strip() and not ln.lstrip().startswith("#"):
            dibuang.append(ln.strip().split("=")[0][:40])
        continue
    key, val = ln.split("=", 1)
    key, val = key.strip(), val.strip().strip("\"'")
    if key == "RZ_PANEL_SECRET":
        if val:
            secret_lama = val  # terakhir menang
        continue
    if key in KANONIK:
        continue
    if key in BOLEH and re.fullmatch(r"[A-Za-z0-9_./:@%+=,-]*", val):
        nilai_boleh[key] = val  # terakhir menang, satu baris
        continue
    dibuang.append(key[:40])
for key in sorted(nilai_boleh):
    out.append("%s=%s" % (key, nilai_boleh[key]))
if dibuang:
    print("[INFO] Baris panel.env asing dibuang (bukan kunci panel "
          "yang dikenal): %s" % ", ".join(sorted(set(dibuang))),
          file=sys.stderr)
hash_final = os.environ["RZ_HASH"] or os.environ["RZ_HASH_LAMA"]
m = re.fullmatch(r"pbkdf2\$([0-9]+)\$([0-9a-fA-F]+)\$([0-9a-fA-F]{64})",
                 hash_final)
if m:  # normalisasi hex ke lowercase agar login mungkin
    hash_final = "pbkdf2$%s$%s$%s" % (m.group(1), m.group(2).lower(),
                                      m.group(3).lower())
out.append("RZ_PANEL_PASSWORD_HASH=" + hash_final)
if not re.fullmatch(r"[A-Za-z0-9_\-]{16,}", secret_lama):
    secret_lama = secrets.token_hex(32)  # secret rusak: buat baru
out.append("RZ_PANEL_SECRET=" + secret_lama)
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
    info "Mengunduh panel dari repo (tarball main, bukan file lokal)..."
    # Satu tarball = satu snapshot repo. Unduh file raw satu-satu
    # bisa campur versi (push/cache CDN di tengah unduhan:
    # panel.py baru + rzstate lama, healthz versi tetap ok).
    curl -fsSL --retry 3 --retry-delay 2 --retry-connrefused \
        --connect-timeout 15 --max-time 120 \
        --proto '=https' --proto-redir '=https' \
        --max-filesize 67108864 \
        "$REPO_TARBALL" -o "${STAGE}/.panel.tar.gz" 9>&- \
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
# yang tidak ada, healthz gagal) + KillMode=process SELALU
# dipastikan (sama isi_unit_panel panel.py): restart panel hanya
# membunuh proses utama, bukan setup bahan/watchdog anak panel.
RZ_APP_DIR="$APP_DIR" RZ_ENV_DIR="$ENV_DIR" \
RZ_UNIT="${STAGE}/roodyzain-panel.service" python3 - <<'PYEOF'
import os, re
path = os.environ["RZ_UNIT"]
teks = open(path, encoding="utf-8").read()
teks = teks.replace("/opt/roodyzain-panel", os.environ["RZ_APP_DIR"])
teks = teks.replace("/etc/roodyzain-panel", os.environ["RZ_ENV_DIR"])
if re.search(r"(?m)^KillMode=", teks):
    teks = re.sub(r"(?m)^KillMode=.*$", "KillMode=process",
                  teks, count=1)
elif "[Service]" in teks:
    teks = teks.replace("[Service]\n",
                        "[Service]\nKillMode=process\n", 1)
else:
    raise SystemExit("unit panel tanpa [Service]")
# Panel yang restart beruntun tidak boleh kena start-limit dan
# stop tidak boleh menggantung lama (sama isi unit repo).
if re.search(r"(?m)^StartLimitIntervalSec=", teks):
    teks = re.sub(r"(?m)^StartLimitIntervalSec=.*$",
                  "StartLimitIntervalSec=0", teks, count=1)
elif "[Unit]" in teks:
    teks = teks.replace("[Unit]\n",
                        "[Unit]\nStartLimitIntervalSec=0\n", 1)
else:
    raise SystemExit("unit panel tanpa [Unit]")
if re.search(r"(?m)^TimeoutStopSec=", teks):
    teks = re.sub(r"(?m)^TimeoutStopSec=.*$",
                  "TimeoutStopSec=15", teks, count=1)
else:
    teks = teks.replace("[Service]\n",
                        "[Service]\nTimeoutStopSec=15\n", 1)
open(path, "w", encoding="utf-8").write(teks)
PYEOF
python3 -m py_compile "${STAGE}/panel.py" "${STAGE}/rzstate.py" \
    "${STAGE}/apply-panel-routing.py" \
    || gagal "File panel baru tidak valid. Panel lama tidak disentuh."
bash -n "${STAGE}/install-panel.sh" \
    || gagal "install-panel.sh baru tidak valid. Panel lama tidak disentuh."
chmod 755 "${STAGE}/install-panel.sh" \
    || gagal "Gagal chmod install-panel.sh staging. Panel lama tidak disentuh."
rm -rf "${STAGE}/__pycache__"
VERSI_BARU="$(tr -d ' \n' < "${STAGE}/VERSION")"
VERSI_PANEL="$(sed -n 's/^VERSION = "\([^"]*\)".*/\1/p' "${STAGE}/panel.py" | head -1)"
[ -n "$VERSI_BARU" ] && [ "$VERSI_BARU" = "$VERSI_PANEL" ] \
    || gagal "Versi panel baru tidak konsisten (VERSION=${VERSI_BARU} panel.py=${VERSI_PANEL}). Panel lama tidak disentuh."

versi_valid "$VERSI_BARU" \
    || gagal "Versi panel baru tidak valid: ${VERSI_BARU}. Panel lama tidak disentuh."
# install-panel.sh staging wajib seversi VERSION/panel.py:
# campuran snapshot (script installer basi + panel baru) membuat
# reinstall berikutnya memakai logika installer versi lain.
VERSI_SCRIPT_STAGING="$(sed -n 's/^VERSI_SCRIPT="\([^"]*\)".*/\1/p' "${STAGE}/install-panel.sh" | head -1)"
[ "$VERSI_SCRIPT_STAGING" = "$VERSI_BARU" ] \
    || gagal "Versi panel baru tidak konsisten (VERSION=${VERSI_BARU} install-panel.sh VERSI_SCRIPT=${VERSI_SCRIPT_STAGING}). Panel lama tidak disentuh."
# Downgrade otoritatif sesudah staging (jalur unduh baru tahu
# versi di sini), tetap sebelum swap/mutasi live apa pun.
cek_downgrade "$VERSI_BARU"
if [ "$PAKAI_LOKAL" = "0" ] \
    && versi_lebih_kecil "$VERSI_BARU" "$VERSI_SCRIPT" \
    && [ "${RZ_PANEL_ALLOW_DOWNGRADE:-}" != "1" ]; then
    gagal "Tarball panel v${VERSI_BARU} lebih tua dari script installer v${VERSI_SCRIPT} (unduhan/cache basi). Panel lama tidak disentuh; ulangi beberapa saat lagi."
fi
if [ -d "$APP_DIR" ] && [ -z "$VERSI_LAMA" ]; then
    echo "[PERINGATAN] Versi panel lama di ${APP_DIR} tidak terbaca; downgrade tidak bisa dipastikan. Dilanjutkan sebagai reinstall pemulihan." >&2
fi

# Cek ulang tepat sebelum swap: env/unit tidak berubah selama
# installer jalan, instalasi bahan/JOB tidak mulai di tengah,
# port masih bebas/milik panel lama.
if [ "$(sidik_file "$ENV_FILE")" != "$SNAP_ENV" ] \
    || [ "$(sidik_file "$UNIT_FILE")" != "$SNAP_UNIT" ]; then
    gagal "panel.env/unit berubah selama installer berjalan (panel lama menulis ulang?). Dibatalkan sebelum swap agar tidak menimpa perubahan itu; jalankan lagi. Panel lama tidak disentuh."
fi
for _lock in "${RZ_INSTALL_LOCK:-/var/lock/roodyzain-panel-install.lock}" \
             "${RZ_BAHAN_LOCK:-/var/lock/roodyzain-install.lock}" \
             "${RZ_PANEL_MAINT_LOCK:-/var/lock/roodyzain-panel-maint.lock}"; do
    if command -v flock >/dev/null 2>&1 && lock_terpegang "$_lock"; then
        gagal "Instalasi bahan/JOB pemeliharaan mulai berjalan di tengah installer — dibatalkan sebelum swap. Tunggu selesai, lalu ulangi."
    fi
done
if [ -f "$STATE_FILE" ] && grep -q '"running"[[:space:]]*:[[:space:]]*true' "$STATE_FILE"; then
    PID_INSTALL="$(grep -o '"pid"[[:space:]]*:[[:space:]]*[0-9]*' "$STATE_FILE" | grep -o '[0-9]*$' || true)"
    if [ -z "${PID_INSTALL:-}" ] || kill -0 "$PID_INSTALL" 2>/dev/null; then
        gagal "Instalasi bahan mulai berjalan di tengah installer — dibatalkan sebelum swap. Tunggu selesai, lalu ulangi."
    fi
fi
cek_port
cek_unit_systemd

# Cadangan untuk rollback: PERSISTEN di filesystem APP_DIR
# (bukan /tmp yang bisa dibersihkan reboot/tmpwatch), tidak
# dihapus trap; hanya dibuang sesudah healthz versi baru lolos
# atau rollback selesai. Marker di dalamnya menjelaskan cara
# pulih manual bila proses mati paksa (SIGKILL/listrik).
[ -d "$APP_DIR" ] && ADA_APP_LAMA=1
[ -f "$ENV_FILE" ] && ADA_ENV_LAMA=1
[ -f "$UNIT_FILE" ] && ADA_UNIT_LAMA=1
BACKUP_DIR="$(mktemp -d "${APP_PARENT}/.roodyzain-panel-backup.XXXXXX")"
chmod 700 "$BACKUP_DIR"
if [ "$ADA_ENV_LAMA" = "1" ]; then
    ENV_BACKUP="${BACKUP_DIR}/panel.env.lama"
    cp "$ENV_FILE" "$ENV_BACKUP" || gagal "Gagal mencadangkan panel.env lama. Panel lama tidak disentuh."
    chmod 600 "$ENV_BACKUP"
fi
if [ "$ADA_UNIT_LAMA" = "1" ]; then
    UNIT_BACKUP="${BACKUP_DIR}/roodyzain-panel.service.lama"
    cp "$UNIT_FILE" "$UNIT_BACKUP" || gagal "Gagal mencadangkan unit lama. Panel lama tidak disentuh."
fi
OLD_DIR="${APP_DIR}.old.$$.$(head -c 4 /dev/urandom | od -An -tx1 | tr -d ' \n')"
{
    echo "Backup installer panel ROODYZAIN $(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null)"
    echo "versi lama: ${VERSI_LAMA:-tidak ada} -> versi baru: ${VERSI_BARU}"
    echo "APP_DIR=${APP_DIR}"
    echo "folder panel lama sesudah swap: ${OLD_DIR} (atau staging .roodyzain-panel-stage.* di ${APP_PARENT})"
    echo "ENV_FILE=${ENV_FILE} cadangan: ${ENV_BACKUP:-tidak ada}"
    echo "UNIT_FILE=${UNIT_FILE} cadangan: ${UNIT_BACKUP:-tidak ada}"
    echo "Pulih manual: systemctl stop roodyzain-panel; pindahkan folder panel lama ke APP_DIR; salin cadangan env/unit ke tempatnya; systemctl daemon-reload; systemctl restart roodyzain-panel"
} > "${BACKUP_DIR}/PULIH-MANUAL.txt" 2>/dev/null || true
PID_LAMA="$(main_pid_panel)"

# Rollback best-effort di state parsial apa pun: tiap langkah
# dicoba walau langkah lain gagal (symlink enable menggantung,
# env/unit yatim, file hilang), kegagalan dicatat dan dilaporkan
# jujur di akhir. Sinyal kedua diabaikan supaya rollback tuntas.
rollback() {
    local alasan="$1" kode="${2:-1}" gagal_langkah="" body="" i
    local gagal_dir="${APP_DIR}.gagal.$$.$(head -c 4 /dev/urandom 2>/dev/null | od -An -tx1 2>/dev/null | tr -d ' \n')"
    [ "$ROLLBACK_JALAN" = "1" ] && exit "$kode"
    ROLLBACK_JALAN=1
    trap '' INT TERM
    set +e
    echo "[GAGAL] ${alasan} — rollback ke panel lama..." >&2
    systemctl_mutasi stop roodyzain-panel >/dev/null 2>&1
    # --- app ---
    if [ "$ADA_APP_LAMA" = "1" ]; then
        if [ -n "$OLD_DIR" ] && [ -d "$OLD_DIR" ]; then
            if [ -e "$APP_DIR" ]; then
                mv "$APP_DIR" "$gagal_dir" 2>/dev/null \
                    || gagal_langkah="${gagal_langkah} pindah-panel-baru"
            fi
            if [ ! -e "$APP_DIR" ]; then
                mv "$OLD_DIR" "$APP_DIR" 2>/dev/null \
                    || gagal_langkah="${gagal_langkah} pulih-folder-lama"
            fi
        elif [ -n "$STAGE" ] && [ -d "$STAGE" ] \
            && [ "$APP_LAMA_DIPINDAH" = "1" ]; then
            # Tukar atomik sudah jalan, panel lama masih di staging.
            if [ -e "$APP_DIR" ]; then
                mv "$APP_DIR" "$gagal_dir" 2>/dev/null \
                    || gagal_langkah="${gagal_langkah} pindah-panel-baru"
            fi
            if [ ! -e "$APP_DIR" ]; then
                mv "$STAGE" "$APP_DIR" 2>/dev/null \
                    || gagal_langkah="${gagal_langkah} pulih-folder-lama"
                [ -d "$APP_DIR" ] && STAGE=""
            fi
        elif [ "$APP_BARU_TERPASANG" = "1" ]; then
            gagal_langkah="${gagal_langkah} folder-lama-hilang"
        fi
        # APP_BARU belum terpasang + folder lama utuh di APP_DIR:
        # tidak ada yang perlu dipulihkan untuk app.
    else
        if [ "$APP_BARU_TERPASANG" = "1" ] && [ -e "$APP_DIR" ]; then
            mv "$APP_DIR" "$gagal_dir" 2>/dev/null \
                || gagal_langkah="${gagal_langkah} buang-panel-baru"
        fi
    fi
    if [ -e "$gagal_dir" ]; then
        rm -rf "$gagal_dir" 2>/dev/null \
            || gagal_langkah="${gagal_langkah} hapus-panel-gagal(${gagal_dir})"
    fi
    # --- env ---
    if [ "$ADA_ENV_LAMA" = "1" ]; then
        if [ -n "$ENV_BACKUP" ] && [ -f "$ENV_BACKUP" ]; then
            mkdir -p "$ENV_DIR" 2>/dev/null
            if cp "$ENV_BACKUP" "${ENV_FILE}.tmp.$$" 2>/dev/null; then
                chmod 600 "${ENV_FILE}.tmp.$$" 2>/dev/null
                mv "${ENV_FILE}.tmp.$$" "$ENV_FILE" 2>/dev/null \
                    || gagal_langkah="${gagal_langkah} pulih-env"
            else
                gagal_langkah="${gagal_langkah} pulih-env"
            fi
            rm -f "${ENV_FILE}.tmp.$$" 2>/dev/null
        else
            gagal_langkah="${gagal_langkah} cadangan-env-hilang(env-saat-ini-dipertahankan)"
        fi
    else
        rm -f "$ENV_FILE" 2>/dev/null \
            || gagal_langkah="${gagal_langkah} hapus-env-yatim"
    fi
    # --- unit + symlink enable ---
    if [ "$ADA_UNIT_LAMA" = "1" ]; then
        if [ -n "$UNIT_BACKUP" ] && [ -f "$UNIT_BACKUP" ]; then
            mkdir -p "$(dirname "$UNIT_FILE")" 2>/dev/null
            if cp "$UNIT_BACKUP" "${UNIT_FILE}.tmp.$$" 2>/dev/null; then
                mv "${UNIT_FILE}.tmp.$$" "$UNIT_FILE" 2>/dev/null \
                    || gagal_langkah="${gagal_langkah} pulih-unit"
            else
                gagal_langkah="${gagal_langkah} pulih-unit"
            fi
            rm -f "${UNIT_FILE}.tmp.$$" 2>/dev/null
        else
            gagal_langkah="${gagal_langkah} cadangan-unit-hilang(unit-saat-ini-dipertahankan)"
        fi
    else
        systemctl_mutasi disable roodyzain-panel >/dev/null 2>&1 \
            || gagal_langkah="${gagal_langkah} disable-panel-baru"
        rm -f "$UNIT_FILE" 2>/dev/null \
            || gagal_langkah="${gagal_langkah} hapus-unit-yatim"
        # Symlink enable menggantung ke unit yang baru dihapus.
        local wants="$(dirname "$UNIT_FILE")/multi-user.target.wants/$(basename "$UNIT_FILE")"
        if [ -L "$wants" ]; then
            case "$(readlink "$wants" 2>/dev/null)" in
                "$UNIT_FILE"|"$(basename "$UNIT_FILE")"|*roodyzain-panel.service)
                    rm -f "$wants" 2>/dev/null \
                        || gagal_langkah="${gagal_langkah} hapus-symlink-enable" ;;
            esac
        fi
    fi
    systemctl_mutasi daemon-reload >/dev/null 2>&1 \
        || gagal_langkah="${gagal_langkah} daemon-reload"
    # --- nyalakan lagi panel lama ---
    if [ "$ADA_APP_LAMA" = "1" ]; then
        systemctl_mutasi enable roodyzain-panel >/dev/null 2>&1 \
            || gagal_langkah="${gagal_langkah} enable-panel-lama"
        systemctl_mutasi reset-failed roodyzain-panel >/dev/null 2>&1 || true
        systemctl_mutasi restart roodyzain-panel >/dev/null 2>&1 \
            || gagal_langkah="${gagal_langkah} restart-panel-lama"
        body=""
        for i in $(seq 1 10); do
            body="$(healthz_body)"
            if [ -n "$VERSI_LAMA" ]; then
                [ "$body" = "ok v${VERSI_LAMA}" ] && break
            else
                healthz_panel_valid "$body" && break
            fi
            sleep 2
        done
        if { [ -n "$VERSI_LAMA" ] && [ "$body" = "ok v${VERSI_LAMA}" ]; } \
            || { [ -z "$VERSI_LAMA" ] && healthz_panel_valid "$body"; }; then
            echo "[INFO] Rollback berhasil, panel lama jalan lagi (${body})." >&2
        else
            gagal_langkah="${gagal_langkah} healthz-panel-lama"
            echo "[GAGAL] Rollback terpasang tapi panel lama belum menjawab healthz identitas. Cek: journalctl -u roodyzain-panel -n 50" >&2
        fi
    else
        echo "[INFO] Instalasi baru dibatalkan (belum ada panel lama)." >&2
    fi
    ROLLBACK_SELESAI=1
    if [ -n "$gagal_langkah" ]; then
        cleanup
        echo "[GAGAL] Rollback SEBAGIAN gagal, langkah bermasalah:${gagal_langkah}. Backup TIDAK dihapus: ${BACKUP_DIR} (lihat PULIH-MANUAL.txt di dalamnya)${OLD_DIR:+ dan folder lama ${OLD_DIR}}." >&2
    else
        # Rollback tuntas: backup + staging boleh dibuang.
        [ -n "$BACKUP_DIR" ] && rm -rf "$BACKUP_DIR" 2>/dev/null
        BACKUP_DIR=""; ENV_BACKUP=""; UNIT_BACKUP=""
        cleanup
    fi
    exit "$kode"
}

# Verifikasi panel baru: healthz identitas persis versi baru DAN,
# bila systemctl memberi MainPID nyata, proses itu benar panel di
# APP_DIR (baru, bukan proses lama) dan pemilik socket portnya.
# Healthz "ok vX" dari aplikasi peniru di port yang sama tidak
# lagi cukup untuk menyatakan sukses + menghapus panel lama.
verifikasi_panel_baru() {
    local body pid_main pid_ss
    body="$(healthz_body)"
    [ "$body" = "ok v${VERSI_BARU}" ] || return 1
    pid_main="$(main_pid_panel)"
    case "$pid_main" in
        ''|*[!0-9]*)
            # systemctl tanpa data (mock tes): hanya terima bila
            # tidak ada pendengar nyata tak dikenal di port —
            # healthz dari pendengar asing tidak membuktikan
            # panel baru yang menjawab.
            if ada_pendengar_port && [ -z "$(pid_pendengar_port)" ]; then
                return 1
            fi
            return 0 ;;
        0) return 1 ;;            # service tidak jalan: healthz palsu
    esac
    proses_panel_kita "$pid_main" || return 1
    if [ -n "$PID_LAMA" ] && [ "$PID_LAMA" != "0" ] \
        && [ "$pid_main" = "$PID_LAMA" ]; then
        return 1  # proses lama belum terganti
    fi
    pid_ss="$(pid_pendengar_port)"
    if [ -n "$pid_ss" ] && [ "$pid_ss" != "$pid_main" ]; then
        return 1  # socket port milik proses lain
    fi
    return 0
}

# Tukar app: renameat2(RENAME_EXCHANGE) bila tersedia = staging
# <-> app lama bertukar atomik, tidak ada jendela folder kosong/
# campuran; panel lama lalu dipindah dari staging ke OLD_DIR.
# Tanpa syscall itu: mv lama->OLD, mv staging->app (lock +
# rollback trap menutup jendelanya sejauh mungkin).
# Folder tujuan env/data/unit disiapkan SEBELUM swap; sesudah
# SWAP_DIMULAI=1 setiap kegagalan/sinyal = rollback.
mkdir -p "$ENV_DIR" "$DATA_EFEKTIF" "$(dirname "$UNIT_FILE")"
chmod 700 "$ENV_DIR" "$DATA_EFEKTIF"
SWAP_DIMULAI=1
TUKAR_ATOMIK=0
if [ "$ADA_APP_LAMA" = "1" ] && RZ_STAGE="$STAGE" RZ_APP="$APP_DIR" python3 -c '
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
# renameat2: x86_64=316, RENAME_EXCHANGE=2, AT_FDCWD=-100
r = libc.syscall(316, -100, os.environb[b"RZ_STAGE"],
                 -100, os.environb[b"RZ_APP"], 2)
sys.exit(0 if r == 0 else 1)
' 2>/dev/null; then
    APP_LAMA_DIPINDAH=1
    APP_BARU_TERPASANG=1
    mv "$STAGE" "$OLD_DIR" \
        || rollback "Panel baru terpasang tapi folder lama gagal diamankan ke ${OLD_DIR}"
    STAGE=""
    TUKAR_ATOMIK=1
fi
if [ "$TUKAR_ATOMIK" = "0" ]; then
    if [ "$ADA_APP_LAMA" = "1" ]; then
        mv "$APP_DIR" "$OLD_DIR" || rollback "Gagal memindahkan panel lama"
        APP_LAMA_DIPINDAH=1
    fi
    if ! mv "$STAGE" "$APP_DIR"; then
        rollback "Gagal memasang panel baru dari staging"
    fi
    APP_BARU_TERPASANG=1
    STAGE=""
fi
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

systemctl_mutasi daemon-reload >/dev/null 2>&1 || rollback "daemon-reload gagal"
# enable gagal = gagal (dulu diabaikan, panel tidak jalan sesudah reboot).
systemctl_mutasi enable roodyzain-panel >/dev/null 2>&1 \
    || rollback "systemctl enable roodyzain-panel gagal"
systemctl_mutasi reset-failed roodyzain-panel >/dev/null 2>&1 || true
systemctl_mutasi restart roodyzain-panel >/dev/null 2>&1 \
    || rollback "Service panel gagal restart. Cek: journalctl -u roodyzain-panel -n 50"

# Verifikasi healthz identitas + proses yang benar-benar jalan.
# Tunggu sampai 120 detik selama unit active/activating (panel
# lambat di VPS kecil bukan alasan rollback); berhenti cepat
# bila unit failed.
OK=0
_MULAI=$SECONDS
_STATE=""
while [ $((SECONDS - _MULAI)) -lt 120 ]; do
    if verifikasi_panel_baru; then
        OK=1; break
    fi
    _STATE="$(systemctl_baca is-active roodyzain-panel 2>/dev/null || true)"
    [ "$_STATE" = "failed" ] && break
    sleep 2
done
[ "$OK" = "1" ] || rollback "Panel baru tidak terverifikasi dalam 120 detik (healthz ok v${VERSI_BARU} + proses panel, state unit: ${_STATE:-tidak diketahui}). Cek: journalctl -u roodyzain-panel -n 50"
# Soak: healthz kedua sesudah 5 detik, sebelum backup dihapus —
# panel yang hidup sesaat lalu mati tidak dinyatakan sukses.
sleep 5
verifikasi_panel_baru \
    || rollback "Panel baru lolos healthz awal tapi gagal soak 5 detik. Cek: journalctl -u roodyzain-panel -n 50"
_ENABLED="$(systemctl_baca is-enabled roodyzain-panel 2>/dev/null || true)"
case "$_ENABLED" in
    enabled|enabled-runtime|'') ;;
    *) rollback "Panel baru jalan tapi systemctl is-enabled=${_ENABLED} (tidak akan jalan sesudah reboot)." ;;
esac
# Sukses terverifikasi: sinyal sesudah ini tidak rollback lagi.
# INT/TERM diabaikan sampai banner (termasuk password generate)
# tampil dan backup selesai diurus, supaya password tidak hilang
# di antara SELESAI dan banner.
SELESAI=1
trap '' INT TERM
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
        IP_VPS="$(curl -4 -fsS --connect-timeout 5 --max-time 10 \
            --noproxy '*' https://ipinfo.io/ip 2>/dev/null 9>&- || true)"
        IP_VPS="$(printf '%s' "$IP_VPS" | tr -d ' \n\r')"
        if ! valid_ipv4 "$IP_VPS"; then
            IP_VPS=""
            for _ip in $(hostname -I 2>/dev/null); do
                if valid_ipv4 "$_ip"; then IP_VPS="$_ip"; break; fi
            done
        fi
        valid_ipv4 "$IP_VPS" || IP_VPS="<IP-VPS>"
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
# Hanya password buatan otomatis yang ditampilkan, sekali ini
# saja (user HP tidak punya cara lain mengetahuinya). Password
# ketikan sendiri/argumen tidak dicetak ulang di banner/log.
if [ "$PASSWORD_DIGENERATE" = "1" ]; then
    echo "  Password panel: ${PASSWORD_BARU}"
    echo "  (dibuat otomatis — hanya ditampilkan SEKALI ini, catat sekarang)"
elif [ -n "$HASH_BARU" ]; then
    echo "  Password panel: yang Anda tentukan sendiri (tidak ditampilkan ulang)"
else
    echo "  Password panel: tetap yang lama"
fi
echo "  Lalu tekan Start Installation di panel untuk memasang"
echo "  HAProxy + Nginx + Xray + SlowDNS (fokus panel, tanpa menu terminal)."
echo "════════════════════════════════════════════════════════════"

# Banner sudah tampil; baru backup diurus.
if [ "$BACKUP_PERSISTEN" = "1" ]; then
    # Downgrade yang diizinkan: backup lama disimpan persisten.
    SIMPAN="${APP_PARENT}/roodyzain-panel-backup-v${VERSI_LAMA:-lama}-$(date '+%Y%m%d%H%M%S' 2>/dev/null)-$$"
    if [ -n "$OLD_DIR" ] && [ -d "$OLD_DIR" ]; then
        mv "$OLD_DIR" "${BACKUP_DIR}/app-lama" 2>/dev/null \
            || info "Folder panel lama tetap di ${OLD_DIR} (gagal dipindah ke backup)."
    fi
    if mv "$BACKUP_DIR" "$SIMPAN" 2>/dev/null; then
        info "Backup panel lama (downgrade) disimpan persisten di ${SIMPAN} — hapus manual bila sudah yakin."
    else
        info "Backup panel lama disimpan persisten di ${BACKUP_DIR} — hapus manual bila sudah yakin."
    fi
    BACKUP_DIR=""; ENV_BACKUP=""; UNIT_BACKUP=""
else
    if [ -n "$OLD_DIR" ] && [ -d "$OLD_DIR" ]; then
        rm -rf "$OLD_DIR" \
            || info "Panel baru jalan, tapi folder panel lama ${OLD_DIR} gagal dihapus (hapus manual)."
    fi
    [ -n "$BACKUP_DIR" ] && rm -rf "$BACKUP_DIR" 2>/dev/null
    BACKUP_DIR=""; ENV_BACKUP=""; UNIT_BACKUP=""
fi
trap 'trap_sinyal SIGINT 130' INT
trap 'trap_sinyal SIGTERM 143' TERM
