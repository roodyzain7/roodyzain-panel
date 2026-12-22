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
# dipertahankan (fresh: dibuatkan zain+6hex). Argumen pertama juga
# mengganti, untuk install otomatis.
# Mode bootstrap: panel membuka 0.0.0.0:3000 supaya bisa diakses
# http://IP:3000/panel/ sebelum bahan terinstall. Sesudah Start
# Installation berhasil, routing HAProxy /panel/ dipasang dan bind
# panel dikembalikan ke 127.0.0.1 (port 3000 tertutup dari luar).
# OS didukung: Ubuntu 20.04, Ubuntu 22.04, Debian 12 saja.
set -e
export DEBIAN_FRONTEND=noninteractive

REPO_RAW="https://raw.githubusercontent.com/roodyzain7/roodyzain-panel/main"
APP_DIR="/opt/roodyzain-panel"
ENV_DIR="/etc/roodyzain-panel"
ENV_FILE="${ENV_DIR}/panel.env"
DATA_DIR="/var/lib/roodyzain-panel"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd || echo /tmp)"

gagal() { echo "[GAGAL] $*" >&2; exit 1; }
info()  { echo "[INFO] $*"; }

[ "$(id -u)" -eq 0 ] || gagal "Jalankan sebagai root."
# Arsitektur dicek paling awal: binary bahan (Xray/SlowDNS) x86-64,
# di ARM panel jangan terpasang dulu baru bahan menolak belakangan.
case "$(uname -m)" in
    x86_64|amd64) info "Arsitektur $(uname -m) didukung." ;;
    *) gagal "Arsitektur $(uname -m) belum didukung. Butuh VPS x86_64." ;;
esac
[ -f /etc/os-release ] || gagal "OS tidak dikenali."
# shellcheck disable=SC1091
. /etc/os-release
case "${ID:-}-${VERSION_ID:-}" in
    ubuntu-20.04|ubuntu-22.04|debian-12) info "OS ${ID} ${VERSION_ID} didukung." ;;
    *) gagal "OS ${ID:-?} ${VERSION_ID:-?} belum didukung. Pakai Ubuntu 20.04/22.04 atau Debian 12." ;;
esac

# Paket wajib panel saja (timeout anti-macet, non-interaktif).
if ! command -v python3 >/dev/null 2>&1 || ! command -v curl >/dev/null 2>&1; then
    info "Memasang python3 + curl..."
    timeout 600 apt-get update -qq || gagal "apt-get update gagal."
    timeout 600 apt-get install -y -qq python3 curl ca-certificates \
        || gagal "apt-get install python3/curl gagal."
fi
command -v python3 >/dev/null 2>&1 || gagal "python3 tidak tersedia."

mkdir -p "$APP_DIR" "$ENV_DIR" "$DATA_DIR"
chmod 700 "$ENV_DIR"

# Ambil file panel: dari folder script ini bila lengkap (install lokal),
# selain itu unduh dari repo GitHub dengan timeout.
for f in panel.py rzstate.py apply-panel-routing.py roodyzain-panel.service VERSION; do
    if [ -f "${SCRIPT_DIR}/${f}" ]; then
        cp "${SCRIPT_DIR}/${f}" "${APP_DIR}/${f}"
    else
        curl -fsSL --max-time 60 "${REPO_RAW}/${f}" -o "${APP_DIR}/${f}.tmp" \
            || gagal "Gagal mengunduh ${f} dari repo."
        mv "${APP_DIR}/${f}.tmp" "${APP_DIR}/${f}"
    fi
done
python3 -m py_compile "${APP_DIR}/panel.py" "${APP_DIR}/rzstate.py" \
    "${APP_DIR}/apply-panel-routing.py" || gagal "File panel tidak valid."

# Password panel: selalu ditanyakan, walau panel lama sudah ada.
# Tulis sendiri = mengganti; kosong = lama dipertahankan, fresh =
# dibuatkan otomatis. Argumen pertama = mengganti tanpa ditanya.
PASSWORD_BARU="${1:-}"
ADA_LAMA=0
if [ -f "$ENV_FILE" ] && grep -q '^RZ_PANEL_PASSWORD_HASH=' "$ENV_FILE"; then
    ADA_LAMA=1
fi
if [ -z "$PASSWORD_BARU" ] && [ -t 0 ]; then
    echo ""
    if [ "$ADA_LAMA" = "1" ]; then
        read -r -p "Password panel (tulis sendiri untuk mengganti, kosong = pakai yang lama): " PASSWORD_BARU || PASSWORD_BARU=""
    else
        read -r -p "Password panel (tulis sendiri, kosong = dibuatkan otomatis): " PASSWORD_BARU || PASSWORD_BARU=""
    fi
fi
if [ -z "$PASSWORD_BARU" ] && [ "$ADA_LAMA" = "1" ]; then
    info "Password panel lama dipertahankan."
else
    if [ -z "$PASSWORD_BARU" ]; then
        PASSWORD_BARU="zain$(head -c 3 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    fi
    HASH="$(RZ_PW="$PASSWORD_BARU" python3 -c '
import hashlib, os, secrets
salt = secrets.token_bytes(16)
h = hashlib.pbkdf2_hmac("sha256", os.environ["RZ_PW"].encode(), salt, 200000)
print("pbkdf2$200000$%s$%s" % (salt.hex(), h.hex()))
')"
    umask 077
    if [ "$ADA_LAMA" = "1" ]; then
        # Ganti hash saja; secret/bind/port/data lama dipertahankan
        # supaya sesi & setting panel tidak ikut kereset.
        ENV_TMP="$(mktemp "${ENV_DIR}/.panel.env.XXXXXX")"
        grep -v '^RZ_PANEL_PASSWORD_HASH=' "$ENV_FILE" > "$ENV_TMP" || true
        echo "RZ_PANEL_PASSWORD_HASH=${HASH}" >> "$ENV_TMP"
        chmod 600 "$ENV_TMP"
        mv "$ENV_TMP" "$ENV_FILE"
        info "Password panel diganti sesuai tulisan ketua."
    else
        SECRET="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
        cat > "$ENV_FILE" <<EOF
RZ_PANEL_PASSWORD_HASH=${HASH}
RZ_PANEL_SECRET=${SECRET}
RZ_PANEL_BIND=0.0.0.0
RZ_PANEL_PORT=3000
RZ_PANEL_DATA=${DATA_DIR}
EOF
        chmod 600 "$ENV_FILE"
    fi
fi
# Pastikan bind/port/data ada di env lama juga.
grep -q '^RZ_PANEL_BIND=' "$ENV_FILE" || echo "RZ_PANEL_BIND=0.0.0.0" >> "$ENV_FILE"
grep -q '^RZ_PANEL_PORT=' "$ENV_FILE" || echo "RZ_PANEL_PORT=3000" >> "$ENV_FILE"
grep -q '^RZ_PANEL_DATA=' "$ENV_FILE" || echo "RZ_PANEL_DATA=${DATA_DIR}" >> "$ENV_FILE"

cp "${APP_DIR}/roodyzain-panel.service" /etc/systemd/system/roodyzain-panel.service
systemctl daemon-reload
systemctl enable roodyzain-panel >/dev/null 2>&1 || true
systemctl restart roodyzain-panel

# Verifikasi panel benar-benar bangun (HTTP 200), bukan asal selesai.
OK=0
for _ in $(seq 1 15); do
    if curl -fsS --max-time 3 http://127.0.0.1:3000/panel/healthz >/dev/null 2>&1; then
        OK=1; break
    fi
    sleep 2
done
[ "$OK" = "1" ] || gagal "Panel tidak bangun. Cek: journalctl -u roodyzain-panel -n 50"

IP_VPS="$(curl -fsS --max-time 10 https://ipinfo.io/ip 2>/dev/null || hostname -I | awk '{print $1}')"
echo ""
echo "════════════════════════════════════════════════════════════"
echo "  ROODYZAIN Mode Panel terpasang"
echo "  Buka   : http://${IP_VPS}:3000/panel/"
if [ -n "$PASSWORD_BARU" ]; then
    echo "  Password panel: ${PASSWORD_BARU}"
fi
echo "  Lalu tekan Start Installation di panel untuk memasang"
echo "  HAProxy + Nginx + Xray + SlowDNS (fokus panel, tanpa menu terminal)."
echo ""
echo "  PERINGATAN port 3000: bila halaman tidak terbuka, port 3000"
echo "  ketutup firewall cloud. Buka TCP 3000 di security group"
echo "  provider (dan 'ufw allow 3000/tcp' bila ufw aktif)."
echo "  Sesudah instalasi bahan selesai panel pindah ke"
echo "  https://<domain>/panel/ dan port 3000 ditutup otomatis."
echo "════════════════════════════════════════════════════════════"
