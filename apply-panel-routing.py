#!/usr/bin/env python3
"""Pasang routing HAProxy /panel/ -> panel 127.0.0.1:3000 (idempoten).

Dipanggil sesudah Start Installation berhasil (dan boleh dijalankan
ulang manual). Backup config dulu, validasi `haproxy -c` bila ada,
rollback bila tidak valid, reload HAProxy, lalu kembalikan bind panel
ke 127.0.0.1 (mode bootstrap 0.0.0.0:3000 ditutup) + restart panel
terpisah supaya respons installer tidak putus di tengah.
"""
import os
import re
import shutil
import subprocess
import sys
import time

CFG = os.environ.get("RZ_HAPROXY_CFG", "/etc/haproxy/haproxy.cfg")
NGINX_CFG = os.environ.get("RZ_NGINX_CFG", "/etc/nginx/conf.d/xray.conf")
ENV_FILE = os.environ.get("RZ_PANEL_ENV", "/etc/roodyzain-panel/panel.env")
PORT = os.environ.get("RZ_PANEL_PORT", "3000")

ACL = "    acl is_panel path_beg /panel\n"
USE = "    use_backend panel_backend if is_panel\n"
BACKEND = ("\nbackend panel_backend\n"
           "    mode http\n"
           "    server rz_panel 127.0.0.1:%s check\n" % PORT)


def apply_nginx_panel():
    """HTTPS: HAProxy mode tcp menerima ssl_hello sebelum path HTTP
    terbaca, jadi acl path /panel tidak kena dan trafik jatuh ke
    nginx 18080 (404). Pasang location /panel/ di server 18080."""
    if not os.path.isfile(NGINX_CFG):
        print("Config nginx tidak ditemukan: %s — routing panel "
              "tidak terpasang, panel bisa 404." % NGINX_CFG)
        return 1
    text = open(NGINX_CFG).read()
    marker = "    location / {\n        return 404;\n    }"
    grpc_marker = "    location /vmess-grpc {"
    if marker not in text and grpc_marker not in text:
        print("Penanda nginx tidak ditemukan — routing panel tidak "
              "terpasang, panel bisa 404.")
        return 1
    loc = ("    location /panel/ {\n"
           "        proxy_http_version 1.1;\n"
           "        proxy_pass http://127.0.0.1:%s;\n"
           "        proxy_set_header Host $host;\n"
           "        proxy_set_header X-Real-IP $remote_addr;\n"
           "        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n"
           "        proxy_set_header X-Forwarded-Proto https;\n"
           "        client_max_body_size 16m;\n"
           "    }\n\n" % PORT)
    # Browser negosiasi ALPN h2 -> HAProxy melempar ke nginx gRPC 1013,
    # HTTP/1.1 -> nginx 18080. Panel harus ada di semua server nginx:
    # buang blok lama lalu pasang ulang di tiap penanda (idempoten).
    stripped = re.sub(r"(?ms)^    location /panel/ \{.*?^    \}\n\n?",
                      "", text)
    # Tiap server nginx (18080/1010/1013) punya penanda 404 sendiri.
    new = stripped.replace(marker, loc + marker)
    if new == text:
        print("Routing nginx /panel/ sudah ada.")
        return 0
    backup = NGINX_CFG + ".bak-panel-" + time.strftime("%Y%m%d-%H%M%S")
    shutil.copy2(NGINX_CFG, backup)
    with open(NGINX_CFG, "w") as f:
        f.write(new)
    if shutil.which("nginx"):
        r = subprocess.run(["nginx", "-t"], timeout=30,
                           capture_output=True, text=True)
        if r.returncode != 0:
            shutil.copy2(backup, NGINX_CFG)
            print("Config nginx tidak valid, rollback:\n"
                  + (r.stdout + r.stderr))
            return 1
        subprocess.run(["systemctl", "reload", "nginx"],
                       timeout=30, capture_output=True)
    print("Routing nginx /panel/ terpasang (backup: %s)." % backup)
    return 0


def main():
    if not os.path.isfile(CFG):
        print("haproxy.cfg tidak ditemukan: %s — routing panel "
              "tidak terpasang, panel bisa 404." % CFG)
        return 1
    text = open(CFG).read()
    if "panel_backend" in text:
        print("Routing /panel/ sudah ada.")
    else:
        if "default_backend" not in text:
            print("default_backend tidak ditemukan — routing panel "
                  "tidak terpasang, panel bisa 404.")
            return 1
        backup = CFG + ".bak-panel-" + time.strftime("%Y%m%d-%H%M%S")
        shutil.copy2(CFG, backup)
        # acl + use_backend tepat sebelum default_backend (di frontend).
        new = re.sub(r"(?m)^(\s*default_backend\b.*)$",
                     ACL + USE + r"\1", text, count=1)
        new = new.rstrip("\n") + "\n" + BACKEND
        with open(CFG, "w") as f:
            f.write(new)
        if shutil.which("haproxy"):
            r = subprocess.run(["haproxy", "-c", "-f", CFG],
                               timeout=30, capture_output=True, text=True)
            if r.returncode != 0:
                shutil.copy2(backup, CFG)
                print("Config HAProxy tidak valid, rollback:\n"
                      + (r.stdout + r.stderr))
                return 1
        subprocess.run(["systemctl", "reload", "haproxy"],
                       timeout=30, capture_output=True)
        print("Routing /panel/ terpasang (backup: %s)." % backup)
    rc = apply_nginx_panel()
    if rc:
        return rc
    # Tutup bootstrap: panel hanya di 127.0.0.1 di belakang HAProxy.
    if os.path.isfile(ENV_FILE):
        env = open(ENV_FILE).read()
        if "RZ_PANEL_BIND=0.0.0.0" in env:
            with open(ENV_FILE, "w") as f:
                f.write(env.replace("RZ_PANEL_BIND=0.0.0.0",
                                    "RZ_PANEL_BIND=127.0.0.1"))
            print("Bind panel dikembalikan ke 127.0.0.1, restart panel...")
            subprocess.Popen(
                ["bash", "-c",
                 "sleep 2; systemctl restart roodyzain-panel"],
                start_new_session=True,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return 0


if __name__ == "__main__":
    sys.exit(main())
