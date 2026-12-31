#!/usr/bin/env python3
"""Tes mock panel ROODYZAIN: state contoh + HTTP lokal + installer dry-run.
Jalankan: python3 tests/test_panel.py  (tidak menyentuh VPS/sistem)."""
import base64
import hashlib as _hl
import http.cookiejar
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from rzstate import RzState, StateError  # noqa: E402

FAILS = []


def check(name, cond):
    print(("OK  " if cond else "GAGAL ") + name)
    if not cond:
        FAILS.append(name)


def make_state(tmp):
    os.makedirs(tmp, exist_ok=True)
    inbounds = []
    for proto in ("vless", "vmess", "trojan", "ss"):
        for suffix in (("ws", "ws-proxy", "ws-slowdns", "grpc", "slowdns", "dnstt",
                        "dnstt-alias", "httpupgrade", "xhttp")
                       if proto == "vless" else
                       ("ws", "ws-proxy", "grpc") if proto == "ss" else
                       ("ws", "ws-proxy", "ws-slowdns", "grpc", "slowdns",
                        "httpupgrade", "xhttp")):
            inbounds.append(
                '{"tag":"%s-%s","port":10000,"protocol":"%s",'
                '"settings":{%s"clients":[\n  // __RZ_CLIENTS__\n]}}'
                % (proto, suffix,
                   "shadowsocks" if proto == "ss" else proto,
                   '"domain":"dnstt.id.contoh.web.id",'
                   if (proto, suffix) == ("vless", "dnstt") else
                   '"domain":"dnstt-alias.id.contoh.web.id",'
                   if (proto, suffix) == ("vless", "dnstt-alias")
                   else ""))
    with open(os.path.join(tmp, "config.json"), "w") as f:
        f.write('{"inbounds":[\n' + ",\n".join(inbounds) + "\n]}\n")
    open(os.path.join(tmp, "domain"), "w").write("id.contoh.web.id\n")
    open(os.path.join(tmp, "dnstt-domain"), "w").write(
        "dnstt.id.contoh.web.id\n")
    open(os.path.join(tmp, "dnstt-alias-domain"), "w").write(
        "dnstt-alias.id.contoh.web.id\n")
    open(os.path.join(tmp, "slowdns-x1ft-domain"), "w").write(
        "x1ft-id.contoh.web.id\n")
    open(os.path.join(tmp, "slowdns-1ftunnel.pub"), "w").write("a" * 64 + "\n")
    open(os.path.join(tmp, "slowdns-domain"), "w").write(
        "slow.id.contoh.web.id\n")
    open(os.path.join(tmp, "slowdns-hc.pub"), "w").write("b" * 64 + "\n")
    open(os.path.join(tmp, "slowdns-surya-domain"), "w").write(
        "surya.id.contoh.web.id\n")
    open(os.path.join(tmp, "slowdns-surya.pub"), "w").write("c" * 64 + "\n")
    open(os.path.join(tmp, "server-ip"), "w").write("203.0.113.10\n")
    # Unit loopback lengkap: forward HC :5301 + DNSTT :5353 +
    # Surya :5302 di unit binary kita, unit loopback + binary
    # /bin/true ada.
    systemd = os.path.join(tmp, "systemd")
    os.makedirs(systemd, exist_ok=True)
    open(os.path.join(systemd, "slowdns-1ftunnel.service"), "w").write(
        "[Service]\nExecStart=/bin/true -hc-domain slow.id.contoh.web.id "
        "-hc-forward 127.0.0.1:5301 -xray-domain x1ft-id.contoh.web.id "
        "-dnstt-domain dnstt.id.contoh.web.id "
        "-dnstt-forward 127.0.0.1:5353 "
        "-dnstt-domain dnstt-alias.id.contoh.web.id "
        "-dnstt-forward 127.0.0.1:5354 "
        "-dnstt-forward x ns1ft-id.contoh.web.id 127.0.0.1:2222 "
        "-dnstt-domain surya.id.contoh.web.id "
        "-dnstt-forward 127.0.0.1:5302 "
        "-max-domain ns-max.id.contoh.web.id "
        "-max-privkey-file " + os.path.join(tmp, "max.key") + " "
        "-max-upstream 127.0.0.1:443\n")
    open(os.path.join(tmp, "max.pub"), "w").write("d" * 64 + "\n")
    for nama, dom_loop in (
            ("slowdns-hc-loopback.service", "slow.id.contoh.web.id"),
            ("slowdns-surya-loopback.service",
             "surya.id.contoh.web.id")):
        open(os.path.join(systemd, nama), "w").write(
            "[Service]\nExecStart=/bin/true server.key "
            + dom_loop + " 127.0.0.1:2222\n")
    os.environ["RZ_SYSTEMD_DIR"] = systemd
    return RzState(tmp, mock=True)


def tulis_bahan_bagus(repo, panel_mod, tags=None):
    """Repo bahan mock lengkap penanda yang dikenal panel
    (preflight v1.3.22): semua tag inbound satu template +
    routing/SlowDNS/UDPGW/env. Mutasi sesudahnya untuk tes tolak."""
    tags = panel_mod.KNOWN_INBOUND_TAGS if tags is None else tags
    # Bundel core dummy: pin SHA panel diarahkan ke dummy khusus
    # tes mock (produksi pin d88491a1...; tes audit 1.3.34
    # memulihkan pin asli dan membuktikan penolakan).
    panel_mod.SHA_CORE_XRAY = _hl.sha256(
        b"dummy-xray-dnstt").hexdigest()
    inb = []
    for tag in tags:
        ekstra = (',"port":%d,"streamSettings":{"network":"dnstt",'
                  '"dnsttSettings":{"domain":"dnstt.invalid"}}'
                  % (5353 if tag == "vless-dnstt" else 5354)
                  if tag in ("vless-dnstt", "vless-dnstt-alias")
                  else "")
        inb.append('{"tag":"%s"%s,"settings":{"clients":[\n'
                   '  // __RZ_CLIENTS__\n]}}' % (tag, ekstra))
    open(os.path.join(repo, "config.json"), "w").write(
        '{"inbounds":[' + ",".join(inb) + "]}")
    # Penanda WAJIB di kode/heredoc nyata, bukan komentar:
    # preflight audit menolak penanda komentar (tidak membuktikan
    # bahan mengenal env/flag itu) + routing default tanpa
    # penjaga RZ_MODE_PANEL/--keep-bootstrap.
    open(os.path.join(repo, "setup.sh"), "w").write(
        "#!/bin/bash\n"
        "cat <<'EOF'\n"
        "    default_backend xray_backend\n"
        "    location / {\n        return 404;\n    }\n"
        "EOF\n"
        "slowdns-1ftunnel -hc-domain slow.contoh -xray-domain "
        "x1ft-contoh -dnstt-domain dnstt.contoh "
        "-max-domain ns-max.contoh "
        "-max-privkey-file /root/slowdns-1ftunnel/max.key "
        "-max-upstream 127.0.0.1:443 "
        "-dnstt-forward 127.0.0.1:5353 "
        "-dnstt-forward 127.0.0.1:5354 "
        "-dnstt-forward x ns1ft-contoh 127.0.0.1:2222\n"
        "forward 127.0.0.1:5302\n"
        "slowdns-hc-loopback slowdns-surya-loopback "
        "slowdns-surya.b64.part \"$RZ_SURYA_DOMAIN\"\n"
        "badvpn-udpgw badvpn-$port.service \"$RZ_INSTALL_BADVPN\" "
        "\"$RZ_DOMAIN\" \"$RZ_DOMAIN_DNSTT\" "
        "\"$RZ_DOMAIN_DNSTT_ALIAS\" --background-run\n"
        "if [ \"${RZ_MODE_PANEL:-}\" = \"1\" ]; then\n"
        "  python3 apply-panel-routing.py --keep-bootstrap\n"
        "fi\n"
        + "".join("SHA_%s=%s\n" % (i, _hl.sha256(
            ("dummy-" + rel).encode()).hexdigest())
            for i, rel in enumerate((
                "xray-dnstt", "dnstt-server", "slowdns",
                "slowdns-surya", "slowdns-roodyzain"))))
    # Bundel binary dummy: part00 base64 isi dummy-<nama>, SHA-nya
    # dicatat di setup.sh mock di atas (preflight v1.3.29).
    import base64 as _b64
    for rel in ("fodder/xray/xray-dnstt",
                "fodder/slowdns-1ftunnel/dnstt-server",
                "fodder/slowdns-1ftunnel/slowdns",
                "fodder/slowdns-1ftunnel/slowdns-surya",
                "fodder/slowdns-1ftunnel/slowdns-roodyzain"):
        path = os.path.join(repo, rel + ".b64.part00")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        open(path, "wb").write(_b64.b64encode(
            ("dummy-" + os.path.basename(rel)).encode()))


def test_state():
    tmp = tempfile.mkdtemp(prefix="rz-panel-state-")
    st = make_state(tmp)
    acc = st.create_account("vless", "pembeli01", 30, 2)
    cfg = open(os.path.join(tmp, "config.json")).read()
    check("vless sinkron semua inbound+mirror+alias (9x)",
          cfg.count(acc["id"]) == 9)
    check("marker config tetap ada", cfg.count("// __RZ_CLIENTS__") == 26)
    # Config tertimpa template (Start Installation ulang): akun DB
    # hilang dari config, sync harus menyisipkan ulang.
    cfg_path = os.path.join(tmp, "config.json")
    open(cfg_path, "w").write(cfg.replace(acc["id"], "0" * 36))
    _rep = st.sync_accounts_to_config()
    check("sync akun hilang dari config (laporan lengkap)",
          _rep["synced"] == 1 and _rep["complete"]
          and _rep["xray_active"]
          and open(cfg_path).read().count(acc["id"]) == 9
          and st.sync_accounts_to_config()["synced"] == 0)
    check("limitip.db tertulis", st.limit_ip_get("pembeli01") == 2)
    secs = dict(st.output_sections(acc))
    check("output WS tampil", "◇ VLESS WS TLS" in secs)
    check("output 1FTunnel tampil", "◇ SlowDNS 1FTunnel" in secs)
    check("output DNSTT DeemXray CAA tampil",
          "◇ DNSTT DeemXray" in secs and "qtype=CAA" in secs["◇ DNSTT DeemXray"])
    check("output HC tampil VLESS type NULL",
          "◇ SlowDNS HC" in secs and "Type       : NULL" in secs["◇ SlowDNS HC"]
          and "slow.id.contoh.web.id" in secs["◇ SlowDNS HC"])
    check("output Surya tampil VLESS Automatic",
          "◇ SlowDNS Surya" in secs
          and "surya.id.contoh.web.id" in secs["◇ SlowDNS Surya"]
          and "Automatic" in secs["◇ SlowDNS Surya"]
          and "type=tcp" in secs["◇ SlowDNS Surya"]
          and "-surya" in secs["◇ SlowDNS Surya"])
    vm = st.create_account("vmess", "ikhsan", 30, None)
    check("vmess limit default 2", st.limit_ip_get("ikhsan") == 2)
    check("output vmess tanpa DNSTT",
          not any("DNSTT" in t for t, _ in st.output_sections(vm)))
    vm_secs = dict(st.output_sections(vm))
    _surya_link = vm_secs.get("◇ SlowDNS Surya", "").split("vmess://")[-1].strip()
    _surya_cfg = json.loads(base64.b64decode(_surya_link)) if _surya_link else {}
    check("output Surya tampil VMess WS 80 /vmess",
          "◇ SlowDNS Surya" in vm_secs
          and "surya.id.contoh.web.id" in vm_secs["◇ SlowDNS Surya"]
          and _surya_cfg.get("ps") == "ikhsan-surya"
          and _surya_cfg.get("port") == "80"
          and _surya_cfg.get("net") == "ws"
          and _surya_cfg.get("path") == "/vmess"
          and _surya_cfg.get("tls") == "")
    _hc_link = vm_secs.get("◇ SlowDNS HC", "").split("vmess://")[-1].strip()
    _hc_cfg = json.loads(base64.b64decode(_hc_link)) if _hc_link else {}
    check("output HC tampil VMess WS 80 /vmess",
          "◇ SlowDNS HC" in vm_secs
          and "slow.id.contoh.web.id" in vm_secs["◇ SlowDNS HC"]
          and _hc_cfg.get("ps") == "ikhsan-slowdns"
          and _hc_cfg.get("port") == "80"
          and _hc_cfg.get("net") == "ws"
          and _hc_cfg.get("path") == "/vmess"
          and _hc_cfg.get("tls") == "")
    tr = st.create_account("trojan", "aku", 7, 0)
    check("trojan password UUID",
          re.match(r"^[0-9a-f-]{36}$", tr["id"]) is not None)
    check("trojan limit bebas", st.limit_ip_get("aku") == 0)
    tr_secs = dict(st.output_sections(tr))
    check("output HC tampil Trojan WS 80 /trojan",
          "◇ SlowDNS HC" in tr_secs
          and "slow.id.contoh.web.id" in tr_secs["◇ SlowDNS HC"]
          and ("trojan://%s@id.contoh.web.id:80?security=none&type=ws"
               "&host=id.contoh.web.id&path=%%2Ftrojan#aku-slowdns"
               % tr["id"]) in tr_secs["◇ SlowDNS HC"])
    check("output Surya tampil Trojan WS 80 /trojan",
          "◇ SlowDNS Surya" in tr_secs
          and "surya.id.contoh.web.id" in tr_secs["◇ SlowDNS Surya"]
          and ("trojan://%s@id.contoh.web.id:80?security=none&type=ws"
               "&host=id.contoh.web.id&path=%%2Ftrojan#aku-surya"
               % tr["id"]) in tr_secs["◇ SlowDNS Surya"])
    ssh = st.create_account("ssh", "ssh01", 30, 1, password="rahasia1")
    check("ssh tersimpan", ssh["id"] == "rahasia1")
    ssh_secs = dict(st.output_sections(ssh))
    check("output SSH UDPGW tampil",
          "◇ SSH UDPGW" in ssh_secs
          and "7100-7600" in ssh_secs["◇ SSH UDPGW"])
    check("output Surya tampil SSH",
          any(t == "◇ SlowDNS Surya" for t, _ in st.output_sections(ssh)))
    check("output HC tampil SSH",
          any(t == "◇ SlowDNS HC" for t, _ in st.output_sections(ssh)))
    try:
        st.create_account("vless", "pembeli01", 30, 2)
        check("duplikat ditolak", False)
    except StateError:
        check("duplikat ditolak", True)
    ss = st.create_account("shadowsocks", "ss01", 30, 2)
    cfg = open(os.path.join(tmp, "config.json")).read()
    check("shadowsocks sinkron ss-ws+mirror+grpc (3x)",
          cfg.count(ss["id"]) == 3)
    check("output shadowsocks tampil",
          any("Shadowsocks" in t for t, _ in st.output_sections(ss)))
    hy_cfg = os.path.join(tmp, "hy2.yaml")
    open(hy_cfg, "w").write("listen: :443\nauth:\n  type: userpass\n"
                            "  userpass: {}\n")
    os.environ["RZ_HYSTERIA_CONFIG"] = hy_cfg
    hy = st.create_account("hysteria2", "hy01", 30, None)
    check("hysteria2 masuk config+DB",
          "hy01" in open(hy_cfg).read()
          and st.get_account("hysteria2", "hy01") is not None)
    check("output hysteria2 tampil",
          any("Hysteria2" in t for t, _ in st.output_sections(hy)))
    st.delete_account("hysteria2", "hy01")
    check("hysteria2 terhapus config",
          "hy01" not in open(hy_cfg).read())
    trial = st.create_trial()
    check("trial 1 hari limit 3",
          trial["user"].startswith("trial")
          and st.limit_ip_get(trial["user"]) == 3)
    st.quota_set("pembeli01", 50)
    check("kuota tersimpan", st.quota_list().get("pembeli01") == 50)
    st.limit_ip_set_default(5)
    check("limit default tersimpan", st.limit_ip_default() == 5)
    st.limit_ip_set_default(2)
    renewed = st.renew_account("vless", "pembeli01", 30)
    check("renew menambah exp", renewed["exp"] > acc["exp"])
    st.delete_account("vless", "pembeli01")
    cfg = open(os.path.join(tmp, "config.json")).read()
    check("hapus bersih dari config", acc["id"] not in cfg)
    check("hapus bersih dari DB", st.get_account("vless", "pembeli01") is None)
    # Online + IP/device dari access log: status hijau hanya
    # aktivitas <=10 detik, riwayat limitip 10 menit buat device.
    now = time.strftime("%Y/%m/%d %H:%M:%S")
    old = time.strftime("%Y/%m/%d %H:%M:%S", time.localtime(time.time() - 3600))
    log = os.path.join(tmp, "access.log")
    open(log, "w").write(
        "%s.1 from tcp:203.0.113.7:1111 accepted tcp:1.1.1.1:443 "
        "[trojan-ws >> direct] email: aku\n"
        "%s.2 from 203.0.113.8:2222 accepted tcp:1.1.1.1:443 email: aku\n"
        "%s.3 from tcp:203.0.113.7:3333 accepted tcp:1.1.1.1:443 "
        "email: aku\n"
        "%s.4 from tcp:127.0.0.1:4444 accepted tcp:1.1.1.1:443 "
        "email: ikhsan\n"
        "%s.5 from tcp:104.16.1.1:5555 accepted tcp:1.1.1.1:443 "
        "email: ssh01\n"
        "%s.6 from tcp:203.0.113.9:6666 accepted tcp:1.1.1.1:443 "
        "email: lama\n" % (now, now, now, now, now, old))
    os.environ["RZ_ACCESS_LOG"] = log
    on = st.online_ips()
    check("online hitung IP unik publik (2 IP)",
          on.get("trojan:aku") == {"203.0.113.7", "203.0.113.8"})
    check("online via SlowDNS/DNSTT terhitung 1 sesi/device",
          on.get("vmess:ikhsan") == {"sesi-slowdns"}
          and on.get("xray:ssh01") == set())
    det = st.online_detail()
    check("online_detail count sesi+IP",
          det["trojan:aku"]["count"] == 2
          and det["vmess:ikhsan"]["count"] == 1)
    # Regresi: SSH bernama sama tidak ikut online dari log Xray.
    st.create_account("ssh", "aku", 30, 2, password="rahasia2")
    check("SSH nama sama tidak ikut online log Xray",
          "ssh:aku" not in st.online_detail()
          and "trojan:aku" in st.online_detail())
    os.environ["RZ_WHO_OUTPUT"] = "aku pts/0 2026-12-23 05:24 (203.0.113.50)\nroot pts/1 2026-12-23 05:24 (203.0.113.51)\n"
    det_ssh = st.online_detail()
    check("SSH online hanya dari sesi login who",
          det_ssh.get("ssh:aku", {}).get("count") == 1
          and "ssh:root" not in det_ssh)
    del os.environ["RZ_WHO_OUTPUT"]
    st.block_user("aku")
    check("block tercatat", "aku" in st.locked_users())
    st.unblock_user("aku")
    check("unblock bersih", "aku" not in st.locked_users())
    check("di luar jendela tidak online", "xray:lama" not in on)
    check("online_users kunci proto:user",
          st.online_users() == {"trojan:aku", "vmess:ikhsan",
                                "xray:ssh01"})
    # Situs Dikunjungi dari access log yang sama (accepted saja,
    # domain/subdomain saja — IP tujuan tidak dihitung/ditampilkan).
    with open(log, "a") as f:
        f.write("%s.7 from tcp:203.0.113.7:7777 accepted "
                "tcp:www.google.com:443 email: aku\n"
                "%s.8 from tcp:203.0.113.7:8888 accepted "
                "tcp:www.google.com:443 email: aku\n"
                "%s.9 from tcp:203.0.113.8:9999 accepted "
                "udp:8.8.8.8:53 email: ikhsan\n"
                "%s.10 from tcp:203.0.113.7:1010 rejected "
                "tcp:jahat.example:443 email: aku\n"
                "%s.11 from tcp:203.0.113.8:1111 accepted "
                "tcp:graph.facebook.com:443 email: ikhsan\n"
                "%s.12 from tcp:203.0.113.7:1212 accepted "
                "tcp:[2001:db8::1]:443 email: aku\n"
                "%s.13 from tcp:203.0.113.7:1313 accepted "
                "tcp:WWW.Google.COM.:443 email: aku\n"
                "%s.14 from tcp:203.0.113.8:1414 accepted "
                "tcp:57.144.186.128:443 email: ikhsan\n"
                % (now, now, now, now, now, now, now, now))
    situs = st.sites_visited()
    check("situs domain saja total + teratas semua akun",
          situs["total"] == 4
          and situs["top"] == [("www.google.com", 3),
                               ("graph.facebook.com", 1)]
          and all(d not in ("1.1.1.1", "8.8.8.8", "57.144.186.128",
                            "jahat.example")
                  for d, _ in situs["top"]))
    situs_aku = st.sites_visited("aku")
    check("situs per akun + koneksi per akun domain saja",
          situs_aku["total"] == 3
          and dict(situs_aku["per_user"]) == {"aku": 3, "ikhsan": 1})
    # Mode pesawat: 1 HP ganti IP/sesi DNSTT berurutan = 1 device,
    # bukan 4. Dua identitas aktif tumpang tindih lama = 2 device.
    def ts_ago(sec):
        return time.strftime("%Y/%m/%d %H:%M:%S",
                             time.localtime(time.time() - sec))
    log_asli = open(log).read()
    with open(log, "w") as f:
        for i, sec in enumerate((480, 360, 240, 5)):
            f.write("%s.1 from tcp:203.0.113.%d:1111 accepted "
                    "tcp:1.1.1.1:443 email: pesawat\n" % (ts_ago(sec), 20 + i))
            f.write("%s.1 from tcp:127.0.0.1:%d accepted "
                    "tcp:1.1.1.1:443 [vless-dnstt >> direct] "
                    "email: pesawat2\n" % (ts_ago(sec), 5000 + i))
        f.write("%s.1 from tcp:203.0.113.30:1111 accepted "
                "tcp:1.1.1.1:443 email: bersama\n" % ts_ago(300))
        f.write("%s.1 from tcp:203.0.113.31:1111 accepted "
                "tcp:1.1.1.1:443 email: bersama\n" % ts_ago(290))
        f.write("%s.1 from tcp:203.0.113.30:1111 accepted "
                "tcp:1.1.1.1:443 email: bersama\n" % ts_ago(5))
        f.write("%s.1 from tcp:203.0.113.31:1111 accepted "
                "tcp:1.1.1.1:443 email: bersama\n" % ts_ago(2))
        # Baru dimatikan: aktivitas terakhir 20 detik lalu harus
        # sudah offline/abu-abu, yang 5 detik lalu masih online.
        f.write("%s.1 from tcp:203.0.113.40:1111 accepted "
                "tcp:1.1.1.1:443 email: mati\n" % ts_ago(20))
        f.write("%s.1 from tcp:203.0.113.41:1111 accepted "
                "tcp:1.1.1.1:443 email: segar\n" % ts_ago(5))
        # Pola persis noob 23 Des 2026: 1 HP reconnect DNSTT 3x
        # berurutan dalam 5 detik (sesi terakhir panjang) = 1
        # device, bukan 3 — dulu limitip mengunci palsu akun ini.
        for port, secs in ((57024, (480, 479)), (46523, (478, 476)),
                           (52827, (473, 5))):
            for sec in secs:
                f.write("%s.1 from tcp:127.0.0.1:%d accepted "
                        "tcp:1.1.1.1:443 [vless-dnstt >> direct] "
                        "email: reconnect3\n" % (ts_ago(sec), port))
        # Pola noob 23 Des 2026 11:29 WIB: 1 HP aplikasi membuka
        # 4 sesi SlowDNS paralel (mulai beda detik, tumpang tindih
        # >60 detik) = tetap 1 device, bukan 4. Port sumber sesi
        # internal tidak bisa membedakan sesi paralel 1 HP dari
        # HP lain, jadi semua sesi digabung 1 identitas.
        for port, start in ((53042, 80), (53046, 79), (57850, 76),
                            (37762, 66)):
            for sec in (start, 5):
                f.write("%s.1 from tcp:127.0.0.1:%d accepted "
                        "tcp:1.1.1.1:443 email: paralel4\n"
                        % (ts_ago(sec), port))
        # 3 sesi bersamaan lama pun 1 identitas sesi = 1 device.
        for port in (61001, 61002, 61003):
            for sec in (300, 5):
                f.write("%s.1 from tcp:127.0.0.1:%d accepted "
                        "tcp:1.1.1.1:443 [vless-dnstt >> direct] "
                        "email: bersama3\n" % (ts_ago(sec), port))
    det2 = st.online_detail()
    check("dimatikan 20 detik lalu sudah offline (cepat abu-abu)",
          "xray:mati" not in det2 and "xray:segar" in det2)
    check("mode pesawat 4 IP berurutan = 1 device",
          det2["xray:pesawat"]["count"] == 1)
    check("reconnect DNSTT 4 sesi berurutan = 1 device",
          det2["vless:pesawat2"]["count"] == 1)
    check("2 device aktif bersamaan = 2 device",
          det2["xray:bersama"]["count"] == 2)
    check("3 sesi DNSTT berurutan 5 detik = 1 device (bukan block)",
          det2["vless:reconnect3"]["count"] == 1)
    check("3 sesi bersamaan lama = 1 identitas sesi",
          det2["vless:bersama3"]["count"] == 1)
    check("1 HP 4 sesi SlowDNS paralel = 1 device (bukan 4)",
          det2["xray:paralel4"]["count"] == 1)
    open(log, "w").write(log_asli)
    # XHTTP terbaru (type=xhttp mode=auto host) + HTTPUpgrade/gRPC
    # output VLESS/VMess/Trojan sama terminal, sinkron inbound xhttp.
    st.create_account("vless", "xhttp01", 30, 2)
    for proto, user in (("vless", "xhttp01"), ("vmess", "ikhsan"),
                        ("trojan", "aku")):
        secs = dict(st.output_sections(st.get_account(proto, user)))
        check("output %s XHTTP TLS+non-TLS tampil" % proto,
              any("XHTTP TLS" in t for t in secs)
              and any("XHTTP non-TLS" in t for t in secs))
    vless_secs = dict(st.output_sections(
        st.get_account("vless", "xhttp01")))
    check("link XHTTP vless mode=auto host path",
          "type=xhttp&host=id.contoh.web.id&mode=auto"
          "&path=%2Fvless-xhttp" in vless_secs["◇ VLESS XHTTP TLS"])
    return tmp


def test_http(state_dir):
    data = tempfile.mkdtemp(prefix="rz-panel-data-")
    env = dict(os.environ, RZ_XRAY_DIR=state_dir,
               RZ_XRAY_CONFIG=os.path.join(state_dir, "config.json"),
               RZ_PANEL_MOCK="1", RZ_PANEL_DRY_RUN="1",
               RZ_PANEL_PASSWORD="tes123", RZ_PANEL_BIND="127.0.0.1",
               RZ_PANEL_PORT="39117", RZ_PANEL_DATA=data)
    proc = subprocess.Popen([sys.executable, os.path.join(ROOT, "panel.py")],
                            env=env, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    base = "http://127.0.0.1:39117/panel"
    try:
        for _ in range(50):
            try:
                urllib.request.urlopen(base + "/healthz", timeout=2)
                break
            except Exception:
                time.sleep(0.2)
        cj = http.cookiejar.CookieJar()
        opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(cj))

        def req(path, data=None):
            r = urllib.request.Request(
                base + path,
                data=urllib.parse.urlencode(data).encode() if data else None)
            with opener.open(r, timeout=5) as resp:
                return resp.read().decode()

        check("healthz berisi versi",
              req("/healthz").strip() == "ok v" + open(
                  os.path.join(ROOT, "VERSION")).read().strip())
        check("login page tampil", "Masuk panel" in req("/login"))
        dash = req("/login", {"password": "tes123"})
        check("login + dashboard", "Dashboard" in dash and "Akun aktif" in dash)
        buat = req("/buat")
        csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', buat).group(1)
        out = req("/buat", {"csrf": csrf, "proto": "vless",
                            "user": "web01", "days": "30", "limit_ip": "2"})
        check("buat akun via panel + output ◇",
              "Output Akun" in out and "◇ VLESS WS TLS" in out
              and "Salin" in out)
        check("akun web01 masuk state",
              RzState(state_dir, mock=True).get_account("vless", "web01")
              is not None)
        inst = req("/installer")
        check("instalasi cukup domain utama, tanpa field nameserver",
              'name="domain"' in inst
              and 'name="domain_dnstt"' not in inst
              and "Domain DNSTT DeemXray" not in inst
              and "Edit Nameserver" in inst)
        csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', inst).group(1)
        req("/installer/start", {"csrf": csrf, "domain": "id.contoh.web.id",
                                 "install_password": "apa-saja"})
        log = ""
        for _ in range(50):
            d = json.loads(req("/installer/log?offset=0"))
            log = d["log"]
            if not d["running"]:
                break
            time.sleep(0.2)
        check("installer dry-run selesai + log streaming",
              "✅ INSTALASI SELESAI (dry-run)" in log
              and "=" * 52 in log)
        check("banner besar INSTALASI SELESAI di halaman installer",
              'id="banner"' in inst
              and "✅ INSTALASI SELESAI" in inst
              and "❌ INSTALASI GAGAL" in inst)
        akun = req("/akun")
        check("akun online titik hijau + jumlah IP/device",
              'on-dot' in akun
              and "● Online • 2 IP/device" in akun
              and 'off-dot' in akun and "○ Offline" in akun)
        # Badge Block hanya akun Xray: SSH nama sama tidak ikut.
        RzState(state_dir, mock=True).block_user("aku")
        akun_block = req("/akun")
        check("badge Block hanya Xray, SSH nama sama bersih",
              akun_block.count("⛔ Block") == 1
              and "SSH • exp" in akun_block)
        RzState(state_dir, mock=True).unblock_user("aku")
        sis = req("/sistem")
        check("info server lengkap dashboard+sistem",
              all(x in dash for x in ("Info Server", "OS", "CPU", "RAM",
                  "Disk", "City", "ISP", "IP", "Domain", "Uptime",
                  "Traffic bulan ini", "RX ", "TX ", "info-row", "info-bar"))
              and "Info Server" in sis and "Traffic hari ini" in sis)
        check("halaman akun/slowdns/sistem/pengaturan",
              all(x in req(p) for p, x in
                  [("/akun", "web01"), ("/slowdns", "1FTunnel"),
                   ("/sistem", "Sistem"), ("/pengaturan", "Backup")]))
        feat = req("/features")
        check("halaman features lengkap",
              all(x in feat for x in
                  ("Limit IP", "Kuota", "Guard", "WARP", "Backup",
                   "Ganti Domain", "Restart Service", "Update",
                   "Trial 1 hari")))
        slow = req("/slowdns")
        check("edit nameserver + record NS tampil",
              all(x in slow for x in ("Edit Nameserver", "Nameserver HC",
                  "1FTunnel Xray", "1FTunnel SSH", "DNSTT DeemXray",
                  "Nameserver Surya Tunnel", 'name="surya"',
                  "Record DNS yang harus dipasang", "NS slow.id.contoh.web.id",
                  "NS surya.id.contoh.web.id")))
        csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', slow).group(1)
        req("/slowdns/nameserver", {"csrf": csrf,
            "hc": "slow2.id.contoh.web.id", "x1ft": "x1ft2.id.contoh.web.id",
            "ns1ft": "ns1ft2.id.contoh.web.id",
            "dnstt": "dnstt2.id.contoh.web.id",
            "surya": "surya2.id.contoh.web.id"})
        st2 = RzState(state_dir, mock=True)
        sd = st2.slowdns_info()
        check("nameserver tersimpan + output ikut berubah",
              sd["hc_domain"] == "slow2.id.contoh.web.id"
              and sd["x1ft_domain"] == "x1ft2.id.contoh.web.id"
              and sd["ns1ft_domain"] == "ns1ft2.id.contoh.web.id"
              and sd["dnstt_domain"] == "dnstt2.id.contoh.web.id"
              and sd["surya_domain"] == "surya2.id.contoh.web.id"
              and "dnstt2.id.contoh.web.id" in str(
                  st2.output_sections(st2.get_account("vless", "web01")))
              and "surya2.id.contoh.web.id" in str(
                  st2.output_sections(st2.get_account("vless", "web01")))
              and "surya2.id.contoh.web.id" in open(os.path.join(
                  os.environ["RZ_SYSTEMD_DIR"],
                  "slowdns-surya-loopback.service")).read()
              and open(os.path.join(
                  state_dir, "slowdns-surya-domain")).read().strip()
              == "surya2.id.contoh.web.id")
        peng = req("/pengaturan")
        check("pengaturan telegram+tema+update otomatis",
              all(x in peng for x in ("Notifikasi Telegram", "Tema Warna",
                  "Cek Update Otomatis", "Log server")))
        csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', peng).group(1)
        req("/pengaturan/telegram", {"csrf": csrf,
            "token": "123456:ABC-xyz", "chat_id": "999", "enabled": "on"})
        tg = RzState(state_dir, mock=True).telegram_info()
        check("telegram tersimpan token termasking",
              tg["enabled"] and tg["chat_id"] == "999"
              and tg["token_masked"] == "****...-xyz")
        check("tes telegram mock", "terkirim" in req(
            "/pengaturan/telegram-test", {"csrf": csrf}))
        req("/pengaturan/tema", {"csrf": csrf, "theme": "gold"})
        check("tema tersimpan + css berubah",
              RzState(state_dir, mock=True).theme_get() == "gold"
              and "--accent:#facc15" in req("/pengaturan"))
        check("log server tampil", "Log Server" in req("/log?src=xray"))
        situs = req("/situs")
        check("halaman situs dikunjungi total+per akun",
              all(x in situs for x in ("Situs Dikunjungi",
                  "15 situs teratas (semua akun)", "www.google.com",
                  "Koneksi per akun", "aku"))
              and "1.1.1.1" not in situs
              and "8.8.8.8" not in situs)
        check("halaman situs per akun",
              "15 situs teratas — aku" in req("/situs?user=aku"))
        check("features ada situs dikunjungi",
              "Situs Dikunjungi" in feat)
        check("domain kedua di features", "Domain Kedua" in feat)
        open(os.path.join(state_dir, "domain2"), "w").write(
            "id2.contoh.web.id\n")
        check("output domain kedua tampil",
              "Domain Kedua" in str(st2.output_sections(
                  st2.get_account("vless", "web01"))))
        check("auto-refresh online akun+dashboard",
              "auto-refresh tiap 5 detik" in akun
              and "refreshOnline" in akun
              and "online-count" in dash and "/panel/online.json" in dash)
        oj = json.loads(req("/online.json"))
        check("endpoint online.json", "online" in oj and "locked" in oj)
        check("backup telegram manual mock",
              "Backup terkirim ke Telegram" in req(
                  "/pengaturan/backup-telegram", {"csrf": csrf}))
        check("buat akun ada shadowsocks+hysteria2",
              "Shadowsocks" in buat and "Hysteria2" in buat)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def test_hapus_menu():
    import tempfile
    sys.path.insert(0, os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))))
    import panel as panel_mod
    root = tempfile.mkdtemp()
    os.makedirs(os.path.join(root, "usr/bin"))
    os.makedirs(os.path.join(root, "root"))
    for nama in ("menu", "menuvless", "features", "limitip", "fix"):
        open(os.path.join(root, "usr/bin", nama), "w").write("x")
    open(os.path.join(root, "root/.bashrc"), "w").write(
        "export A=1\nmenu\n")
    panel_mod.hapus_menu_terminal(root)
    check("udpgw status mock 7100-7600",
          [port for port, _ in panel_mod.udpgw_status()] ==
          [7100, 7200, 7300, 7400, 7500, 7600] and "UDPGW" in panel_mod.udpgw_row())
    src = open(os.path.join(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))), "panel.py")).read()
    check("installer nyalakan UDPGW + aksi Fix ada",
          '"RZ_INSTALL_BADVPN": "1"' in src and 'act == "fix"' in src
          and '"/panel/features/fix"' in src)
    import io as _io, tarfile as _tf
    from datetime import date as _date, timedelta as _td
    stt = panel_mod.STATE
    old_dir, old_mock = stt.dir, stt.mock
    tmpd = tempfile.mkdtemp()
    os.makedirs(os.path.join(tmpd, "vless"))
    exp = (_date.today() + _td(days=2)).isoformat()
    open(os.path.join(tmpd, "vless/.vless.db"), "w").write(
        "### mauhabis %s uuid-1\n### aman %s uuid-2\n"
        % (exp, (_date.today() + _td(days=30)).isoformat()))
    open(os.path.join(tmpd, "telegram.conf"), "w").write(
        'TG_BOT_TOKEN="123456:rahasia"\nTG_CHAT_ID="999"\nTG_ENABLED="1"\n')
    stt.dir, stt.mock = tmpd, True
    panel_mod.DATA_DIR = tempfile.mkdtemp()
    panel_mod.SCHED_STATE_PATH = os.path.join(
        panel_mod.DATA_DIR, "scheduled.json")
    try:
        soon = panel_mod.akun_mau_expired()
        names = _tf.open(fileobj=_io.BytesIO(
            panel_mod.backup_bytes()), mode="r:gz").getnames()
        first = panel_mod.run_scheduled()
        second = panel_mod.run_scheduled()
        check("notifikasi expired <=3 hari + backup mingguan + dedup",
              [a["user"] for a in soon] == ["mauhabis"]
              and first == ["expired:1", "backup"] and second == [])
        check("backup telegram tanpa token",
              not any(n.endswith("telegram.conf") for n in names)
              and any(n.endswith(".vless.db") for n in names))
    finally:
        stt.dir, stt.mock = old_dir, old_mock
    from datetime import date as _d2
    _today = _d2.today()
    _vn = {"interfaces": [{"name": "eth0", "traffic": {
        "total": {"rx": 3000, "tx": 1000},
        "month": [{"date": {"year": _today.year, "month": _today.month},
                   "rx": 1048576, "tx": 524288}],
        "day": [{"date": {"year": _today.year, "month": _today.month,
                          "day": _today.day},
                 "rx": 2048, "tx": 1024}]}}]}
    _tr = panel_mod.traffic_vnstat(_vn)
    check("traffic vnstat bulan/hari RX TX",
          _tr["month_rx"] == "1.00 MiB" and _tr["month_tx"] == "512.00 KiB"
          and _tr["day_total"] == "3.00 KiB")
    _ram = panel_mod.ram_from_meminfo(
        "MemTotal:        2014140 kB\nMemFree:          101528 kB\n"
        "MemAvailable:    1393000 kB\nBuffers:           44208 kB\n"
        "Cached:           900000 kB\n")
    _ram_lama = panel_mod.ram_from_meminfo(
        "MemTotal:        2014140 kB\nMemFree:          101528 kB\n"
        "Buffers:           44208 kB\nCached:           900000 kB\n")
    check("RAM pakai MemAvailable, cache tidak dihitung terpakai",
          _ram == (2014140 - 1393000, 2014140)
          and _ram_lama == (2014140 - 101528 - 44208 - 900000, 2014140))
    check("menu terminal terhapus, pendukung tetap",
          not os.path.exists(os.path.join(root, "usr/bin/menu"))
          and not os.path.exists(os.path.join(root, "usr/bin/features"))
          and os.path.exists(os.path.join(root, "usr/bin/limitip"))
          and os.path.exists(os.path.join(root, "usr/bin/fix"))
          and "menu" not in open(os.path.join(
              root, "root/.bashrc")).read().split())



def test_audit_fresh():
    """Audit instalasi fresh 23 Des 2026: cek awal + routing jujur."""
    os.environ["RZ_PANEL_MOCK"] = "1"
    import panel as panel_mod
    logs = []
    # Domain cocok IP VPS: lolos.
    panel_mod.cek_siap_install(
        "id.contoh.web.id", logs.append, ip_publik="203.0.113.10",
        record=({"203.0.113.10"}, False), bebas_disk=5_000_000_000,
        ns_record={"dnstt.id.contoh.web.id": {"id.contoh.web.id"},
                   "slow.id.contoh.web.id": {"id.contoh.web.id"}})
    check("cek awal domain cocok lolos",
          any("mengarah ke IP VPS ini" in x for x in logs))
    # Record A kosong: berhenti di awal.
    try:
        panel_mod.cek_siap_install(
            "id.contoh.web.id", logs.append, ip_publik="203.0.113.10",
            record=(set(), False), bebas_disk=5_000_000_000,
            ns_record={})
        kosong_gagal = False
    except StateError:
        kosong_gagal = True
    check("cek awal record A kosong berhenti", kosong_gagal)
    # Disk penuh: berhenti di awal.
    try:
        panel_mod.cek_siap_install(
            "id.contoh.web.id", logs.append, ip_publik="203.0.113.10",
            record=({"203.0.113.10"}, False), bebas_disk=500_000_000,
            ns_record={})
        disk_gagal = False
    except StateError:
        disk_gagal = True
    check("cek awal disk penuh berhenti", disk_gagal)
    # IP beda: peringatan saja, tidak memblokir (NAT/multi-IP).
    logs.clear()
    panel_mod.cek_siap_install(
        "id.contoh.web.id", logs.append, ip_publik="203.0.113.10",
        record=({"198.51.100.7"}, True), bebas_disk=5_000_000_000,
        ns_record={})
    check("cek awal IP beda + AAAA hanya peringatan",
          any("PERHATIAN" in x and "198.51.100.7" in x for x in logs)
          and any("AAAA" in x for x in logs))
    # Routing: config tidak ada = gagal jujur (rc 1), bukan sukses.
    env = dict(os.environ,
               RZ_HAPROXY_CFG="/tmp/rz-tidak-ada-haproxy.cfg",
               RZ_NGINX_CFG="/tmp/rz-tidak-ada-nginx.conf",
               RZ_PANEL_ENV="/tmp/rz-tidak-ada-panel.env")
    r = subprocess.run(
        [sys.executable, os.path.join(ROOT, "apply-panel-routing.py")],
        env=env, capture_output=True, text=True)
    check("routing config hilang gagal jujur rc=1", r.returncode == 1)



def test_audit_panel():
    """Audit panel v1.3.10: 18 temuan, tes mock."""
    import io as _io
    import tarfile as _tf
    os.environ["RZ_PANEL_MOCK"] = "1"
    import panel as panel_mod
    from rzstate import valid_domain

    check("domain IP literal ditolak",
          not valid_domain("203.0.113.10")
          and not valid_domain("1.2.3.4")
          and valid_domain("id.contoh.web.id"))

    # Sinkron per inbound: id hilang di SATU inbound saja terdeteksi
    # (substring global lama akan bilang lengkap).
    tmp = tempfile.mkdtemp(prefix="rz-sync-")
    st = make_state(tmp)
    a = st.create_account("vless", "satu", 30, 2)
    b = st.create_account("vmess", "dua", 30, 2)
    cfgp = os.path.join(tmp, "config.json")
    cfg = open(cfgp).read()
    open(cfgp, "w").write(cfg.replace(a["id"], "0" * 36, 1))
    rep = st.sync_accounts_to_config()
    check("sync cek per inbound, bukan substring global",
          rep["synced"] == 1 and rep["complete"]
          and open(cfgp).read().count(a["id"]) == 9)
    # Satu akun gagal tidak menghentikan sisanya: marker vless-ws
    # dihapus, kedua id dihapus dari config.
    cfg = open(cfgp).read().replace(a["id"], "0" * 36) \
        .replace(b["id"], "1" * 36)
    cfg = cfg.replace("// __RZ_CLIENTS__", "// marker-hilang", 1)
    open(cfgp, "w").write(cfg)
    rep = st.sync_accounts_to_config()
    check("sync satu akun gagal, sisanya jalan, status belum lengkap",
          not rep["complete"] and rep["synced"] >= 1
          and any("vless/satu" in f for f in rep["failed"])
          and open(cfgp).read().count(b["id"]) > 0)
    # Marker dibatasi inbound sama: _add_one tidak nyasar ke inbound
    # berikutnya.
    try:
        st._add_one(open(cfgp).read(), "vless-ws",
                    st.client_json("vless", "x", "uuid-x"))
        marker_bound = False
    except StateError:
        marker_bound = True
    check("marker dibatasi inbound sama", marker_bound)

    # Blok marker auto-menu .bashrc dihapus utuh.
    root = tempfile.mkdtemp()
    os.makedirs(os.path.join(root, "root"))
    open(os.path.join(root, "root/.bashrc"), "w").write(
        "export A=1\n# >>> ROODYZAIN auto-menu >>>\n"
        "if [ -t 0 ]; then\n  menu\nfi\n"
        "# <<< ROODYZAIN auto-menu <<<\nexport B=2\n")
    panel_mod.hapus_menu_terminal(root)
    bashrc = open(os.path.join(root, "root/.bashrc")).read()
    check("blok marker auto-menu terhapus utuh, isi user tetap",
          "auto-menu" not in bashrc and "menu" not in bashrc
          and "export A=1" in bashrc and "export B=2" in bashrc)

    # UDPGW: skema unit sama bahan terminal badvpn-<port>; template
    # lama badvpn-udpgw@<port> dimatikan dulu (berebut port), gagal
    # = template dinyalakan lagi, sukses = template dibuang.
    import subprocess as _sp
    udir = tempfile.mkdtemp()
    binary = os.path.join(udir, "badvpn-udpgw")
    open(binary, "w").write("#!/bin/sh\n")
    os.chmod(binary, 0o755)
    unit = os.path.join(udir, "badvpn-udpgw@.service")
    open(unit, "w").write("template lama")
    calls = []

    def runner(args, timeout=30):
        calls.append(" ".join(args))
        return _sp.CompletedProcess(args, 0, "", "")

    ok, msg = panel_mod.pastikan_udpgw(
        binary_candidates=("/tidak-ada/badvpn-udpgw", binary),
        unit_path=unit, runner=runner,
        status_fn=lambda: [(p, "active") for p in panel_mod.UDPGW_PORTS])
    unit7100 = os.path.join(udir, "badvpn-7100.service")
    check("udpgw skema bahan badvpn-<port>, template lama dibuang",
          ok and binary in open(unit7100).read()
          and "127.0.0.1:7100" in open(unit7100).read()
          and not os.path.exists(unit)
          and calls.index("systemctl disable --now badvpn-udpgw@7100")
          < calls.index("systemctl restart badvpn-7100")
          and not any("restart badvpn-udpgw@" in c for c in calls))
    calls.clear()
    open(unit, "w").write("template lama")
    ok, msg = panel_mod.pastikan_udpgw(
        binary_candidates=(binary,), unit_path=unit, runner=runner,
        status_fn=lambda: [(7100, "active")] + [
            (p, "inactive") for p in panel_mod.UDPGW_PORTS[1:]])
    check("udpgw sebagian = belum lengkap, template rollback nyala",
          not ok and "BELUM LENGKAP" in msg
          and os.path.exists(unit)
          and "systemctl enable --now badvpn-udpgw@7600" in calls)

    # Cek siap: disk /tmp <2GB berhenti, NS kosong jadi catatan.
    logs = []
    try:
        panel_mod.cek_siap_install(
            "id.contoh.web.id", logs.append, ip_publik="203.0.113.10",
            record=({"203.0.113.10"}, False),
            bebas_disk={"/": 5_000_000_000, "/tmp": 1_000_000_000,
                        "/var": 5_000_000_000}, ns_record={})
        disk_tmp_gagal = False
    except StateError:
        disk_tmp_gagal = True
    catatan = panel_mod.cek_siap_install(
        "id.contoh.web.id", logs.append, ip_publik="203.0.113.10",
        record=({"203.0.113.10"}, False), bebas_disk=5_000_000_000,
        domain_dnstt="dnstt.id.contoh.web.id",
        ns_record={"dnstt.id.contoh.web.id": set(),
                   "slow.id.contoh.web.id": None,
                   "x1ft-id.contoh.web.id": {"id.contoh.web.id"},
                   "ns1ft-id.contoh.web.id": {"id.contoh.web.id"},
                   "ns-max.id.contoh.web.id": {"id.contoh.web.id"}})
    check("disk 2GB cek /, /tmp, /var + NS jadi catatan bukan gagal",
          disk_tmp_gagal and len(catatan) == 2
          and any("CATATAN" in x and "NS" in x for x in logs))

    # Ekstrak tar aman: link/device/../ukuran ditolak.
    def buat_tar(members):
        buf = _io.BytesIO()
        with _tf.open(fileobj=buf, mode="w:gz") as tf:
            for name, data, tipe, link in members:
                ti = _tf.TarInfo(name)
                ti.type = tipe
                ti.linkname = link
                ti.size = len(data)
                tf.addfile(ti, _io.BytesIO(data))
        path = os.path.join(tempfile.mkdtemp(), "x.tar.gz")
        open(path, "wb").write(buf.getvalue())
        return path

    def ditolak(path, **kw):
        try:
            panel_mod.ekstrak_tar_aman(path, tempfile.mkdtemp(), **kw)
            return False
        except StateError:
            return True

    check("tar symlink/hardlink/device/../absolut ditolak",
          ditolak(buat_tar([("link", b"", _tf.SYMTYPE, "/etc/passwd")]))
          and ditolak(buat_tar([("link", b"", _tf.LNKTYPE, "a")]))
          and ditolak(buat_tar([("dev", b"", _tf.CHRTYPE, "")]))
          and ditolak(buat_tar([("../jahat", b"x", _tf.REGTYPE, "")]))
          and ditolak(buat_tar([("/etc/jahat", b"x", _tf.REGTYPE, "")])))
    check("tar batas ukuran ditolak",
          ditolak(buat_tar([("besar", b"x" * 100, _tf.REGTYPE, "")]),
                  max_total=50))
    dest = tempfile.mkdtemp()
    panel_mod.ekstrak_tar_aman(
        buat_tar([("a/b.txt", b"halo", _tf.REGTYPE, "")]), dest)
    check("tar normal terekstrak",
          open(os.path.join(dest, "a/b.txt")).read() == "halo")

    # Preflight bahan: marker di inbound lain tidak menutupi.
    repo = tempfile.mkdtemp()
    tulis_bahan_bagus(repo, panel_mod)
    check("preflight bahan bagus lolos",
          panel_mod.preflight_bahan(repo) == [])
    # Regresi bahan asli: script migrasi memuat literal marker +
    # rujukan '"tag": "vmess-grpc"' sebagai teks kode (tanpa marker
    # sesudahnya) — bukan template, tidak boleh menolak bahan.
    open(os.path.join(repo, "rz-migrate-ws-proxy"), "w").write(
        '// __RZ_CLIENTS__\nif \'"tag": "vmess-grpc"\' in ln:\n')
    check("preflight script bermarker/tag literal tidak menolak",
          panel_mod.preflight_bahan(repo) == [])
    open(os.path.join(repo, "config.json"), "w").write(
        open(os.path.join(repo, "config.json")).read()
        .replace("// __RZ_CLIENTS__", "// hilang", 1))
    masalah = panel_mod.preflight_bahan(repo)
    check("preflight marker inbound sama + penanda routing",
          any("vless-ws" in m for m in masalah))

    # Backup/restore satu format + format lama xray-state.
    old_data = panel_mod.DATA_DIR
    panel_mod.DATA_DIR = tempfile.mkdtemp()
    old_state_dir = panel_mod.STATE.dir
    panel_mod.STATE.dir = make_state(tempfile.mkdtemp()).dir
    try:
        names = _tf.open(fileobj=_io.BytesIO(panel_mod.backup_bytes()),
                         mode="r:gz").getnames()
        check("backup panel format etc/xray",
              any(n.startswith("etc/xray/") for n in names)
              and not any(n.startswith("xray-state") for n in names))
        bk = os.path.join(tempfile.mkdtemp(), "roodyzain-backup-x.tar.gz")
        open(bk, "wb").write(panel_mod.backup_bytes())
        root2 = tempfile.mkdtemp()
        out = panel_mod.restore_backup_file(
            bk, root=root2, routing=False,
            sync_fn=lambda: {"synced": 0, "complete": True,
                             "failed": [], "xray_active": True})
        check("restore format panel + verifikasi sinkron",
              "terverifikasi" in out and os.path.isdir(
                  os.path.join(root2, "etc/xray")))
        lama = buat_tar([("xray-state/domain", b"id.contoh.web.id\n",
                          _tf.REGTYPE, "")])
        root3 = tempfile.mkdtemp()
        panel_mod.restore_backup_file(
            lama, root=root3, routing=False,
            sync_fn=lambda: {"synced": 0, "complete": True,
                             "failed": [], "xray_active": True})
        check("restore format lama xray-state dipetakan",
              open(os.path.join(root3, "etc/xray/domain")).read()
              .strip() == "id.contoh.web.id")
        try:
            panel_mod.restore_backup_file(
                bk, root=tempfile.mkdtemp(), routing=False,
                sync_fn=lambda: {"synced": 0, "complete": False,
                                 "failed": ["vless/x: gagal"],
                                 "xray_active": False})
            restore_belum = False
        except StateError as e:
            restore_belum = "BELUM LENGKAP" in str(e)
        check("restore sinkron gagal = belum lengkap jujur",
              restore_belum)

        # Marker bahan + state installer persisten.
        panel_mod.tulis_marker_bahan("belum_lengkap", "id.contoh.web.id")
        belum = panel_mod.bahan_terinstall()
        panel_mod.tulis_marker_bahan("sukses", "id.contoh.web.id")
        check("marker bahan hanya sukses/catatan yang terinstall",
              belum is False and panel_mod.bahan_terinstall() is True)
        inst = panel_mod.Installer()
        inst.domain = "id.contoh.web.id"
        inst._persist("sukses", False)
        inst2 = panel_mod.Installer()
        check("result installer persisten sesudah restart panel",
              inst2.result == "sukses")
    finally:
        panel_mod.DATA_DIR = old_data
        panel_mod.STATE.dir = old_state_dir

    # Satu lock pemeliharaan + tolak mutasi saat instalasi.
    panel_mod.maint_acquire("instalasi bahan")
    try:
        try:
            panel_mod.JOB.start("Uji", lambda: "x")
            job_ditolak = False
        except StateError:
            job_ditolak = True
    finally:
        panel_mod.maint_release()
    panel_mod.INSTALLER.running = True
    try:
        try:
            panel_mod.tolak_saat_instalasi("Buat akun")
            mutasi_ditolak = False
        except StateError:
            mutasi_ditolak = True
    finally:
        panel_mod.INSTALLER.running = False
    check("lock pemeliharaan: JOB + mutasi ditolak saat instalasi",
          job_ditolak and mutasi_ditolak)

    # subprocess: encoding replace + timeout bunuh process group.
    r = panel_mod.run_pg([sys.executable, "-c",
                          "import sys; sys.stdout.buffer.write(b'\\xff')"],
                         timeout=10)
    pidfile = os.path.join(tempfile.mkdtemp(), "pid")
    try:
        panel_mod.run_pg(["bash", "-c",
                          "sleep 30 & echo $! > %s; wait" % pidfile],
                         timeout=1)
        timeout_ok = False
    except subprocess.TimeoutExpired:
        timeout_ok = True
    time.sleep(0.3)
    anak = int(open(pidfile).read())
    try:
        os.kill(anak, 0)
        anak_hidup = True
    except OSError:
        anak_hidup = False
    check("subprocess utf-8 replace + timeout bunuh process group",
          "\ufffd" in r.stdout and timeout_ok and not anak_hidup)

    # Routing: reload selalu + rc dicek + healthz sebelum tutup
    # bind + parse env per baris (duplikat bind dibersihkan).
    import http.server
    import threading as _th

    class _H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"ok v" + open(os.path.join(
                ROOT, "VERSION"), "rb").read().strip()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), _H)
    _th.Thread(target=srv.serve_forever, daemon=True).start()
    rdir = tempfile.mkdtemp()
    fakebin = os.path.join(rdir, "bin")
    os.makedirs(fakebin)
    fake_log = os.path.join(rdir, "systemctl.log")
    open(os.path.join(fakebin, "systemctl"), "w").write(
        "#!/bin/sh\necho \"$@\" >> \"$FAKE_LOG\"\n"
        "if [ \"$FAKE_FAIL\" = \"$2\" ] && [ \"$1\" = reload ]; "
        "then exit 1; fi\n"
        "if [ \"$FAKE_FAIL\" = \"$2\" ] && [ \"$1\" = restart ]; "
        "then exit 1; fi\nexit 0\n")
    for nama in ("nginx", "haproxy"):
        open(os.path.join(fakebin, nama), "w").write("#!/bin/sh\nexit 0\n")
    for nama in ("systemctl", "nginx", "haproxy"):
        os.chmod(os.path.join(fakebin, nama), 0o755)
    hap = os.path.join(rdir, "haproxy.cfg")
    open(hap, "w").write(
        "frontend https\n    bind *:443\n"
        "    default_backend xray_backend\n\n"
        "backend xray_backend\n    server x 127.0.0.1:18080\n")
    ng = os.path.join(rdir, "xray.conf")
    open(ng, "w").write(
        "server {\n    listen 18080;\n"
        "    location / {\n        return 404;\n    }\n}\n")
    envf = os.path.join(rdir, "panel.env")
    open(envf, "w").write(
        "RZ_PANEL_BIND=0.0.0.0\nRZ_PANEL_PORT=39199\n"
        "RZ_PANEL_BIND=\"0.0.0.0\"\nRZ_PANEL_SECRET=abc\n")
    renv = dict(os.environ, PATH=fakebin + ":" + os.environ["PATH"],
                RZ_HAPROXY_CFG=hap, RZ_NGINX_CFG=ng,
                RZ_PANEL_ENV=envf, FAKE_LOG=fake_log, FAKE_FAIL="",
                RZ_PANEL_HEALTHZ_URL="http://127.0.0.1:%d/panel/healthz"
                % srv.server_port)
    renv.pop("RZ_PANEL_PORT", None)
    r1 = subprocess.run([sys.executable, os.path.join(
        ROOT, "apply-panel-routing.py"), "--no-restart"],
        env=renv, capture_output=True, text=True)
    env_isi = open(envf).read()
    log1 = open(fake_log).read()
    r2 = subprocess.run([sys.executable, os.path.join(
        ROOT, "apply-panel-routing.py"), "--no-restart"],
        env=renv, capture_output=True, text=True)
    log2 = open(fake_log).read()
    check("routing terpasang, bind ditutup per baris, port env dipakai",
          r1.returncode == 0 and env_isi.count("RZ_PANEL_BIND=") == 1
          and "RZ_PANEL_BIND=127.0.0.1" in env_isi
          and "127.0.0.1:39199" in open(ng).read()
          and "127.0.0.1:39199" in open(hap).read())
    check("routing selalu reload walau config tidak berubah",
          r2.returncode == 0
          and log2.count("reload nginx") == log1.count("reload nginx") + 1
          and log2.count("reload haproxy")
          == log1.count("reload haproxy") + 1)
    # Reload gagal: rc 1 dan bind tidak ditutup.
    open(envf, "w").write("RZ_PANEL_BIND=0.0.0.0\nRZ_PANEL_PORT=39199\n")
    renv["FAKE_FAIL"] = "nginx"
    r3 = subprocess.run([sys.executable, os.path.join(
        ROOT, "apply-panel-routing.py"), "--no-restart"],
        env=renv, capture_output=True, text=True)
    check("reload nginx gagal = routing gagal, bootstrap tetap terbuka",
          r3.returncode == 1
          and "RZ_PANEL_BIND=0.0.0.0" in open(envf).read())
    # Healthz gagal: bind tidak ditutup.
    renv["FAKE_FAIL"] = ""
    renv["RZ_PANEL_HEALTHZ_URL"] = "http://127.0.0.1:1/panel/healthz"
    r4 = subprocess.run([sys.executable, os.path.join(
        ROOT, "apply-panel-routing.py"), "--no-restart"],
        env=renv, capture_output=True, text=True)
    check("healthz gagal = bind bootstrap tidak ditutup",
          r4.returncode == 1
          and "RZ_PANEL_BIND=0.0.0.0" in open(envf).read())
    srv.shutdown()

    # install-panel.sh: staging/rollback/port sebelum mutasi/dll.
    sh = open(os.path.join(ROOT, "install-panel.sh")).read()
    check("install-panel staging+atomik+rollback+healthz versi",
          ".roodyzain-panel-stage" in sh and "rollback()" in sh
          and 'ok v${VERSI_BARU}' in sh
          and sh.index("\ncek_port\n")
          < sh.index('mktemp -d "${APP_PARENT}'))
    check("install-panel enable gagal=gagal, password 24 hex, disk 2GB",
          "systemctl_mutasi enable roodyzain-panel" in sh
          and '|| rollback "systemctl enable roodyzain-panel gagal"' in sh
          and '>"$LOG_APT" 2>&1' in sh
          and "Menyiapkan paket panel" in sh
          and "head -c 12 /dev/urandom" in sh
          and "2097152" in sh and "installer-state.json" in sh)
    # Ketikan password panel di terminal DITAMPILKAN, tidak
    # disamarkan (permintaan pemilik 28 Des 2026): echo dipaksa
    # nyala, tidak ada stty -echo / read -s di installer.
    check("install-panel ketikan password tampil (echo nyala)",
          "stty echo" in sh and "stty -echo" not in sh
          and "read -r -s" not in sh and "read -s" not in sh)
    src = open(os.path.join(ROOT, "panel.py")).read()
    check("installer gagal pulihkan DB+sinkron, routing terakhir",
          "UDPGW dan " in src and "--keep-bootstrap" in src
          and src.rindex("sync_accounts_to_config()")
          < src.index("Memasang routing panel /panel/..."))



def test_audit_fresh2():
    """Audit fresh install lanjutan: flock yatim, snapshot akun,
    sinkron SSH/Hysteria2/expired, routing HTTPS, install-panel."""
    import fcntl as _fcntl
    import io as _io
    import tarfile as _tf
    os.environ["RZ_PANEL_MOCK"] = "1"
    import panel as panel_mod
    src = open(os.path.join(ROOT, "panel.py")).read()
    sh = open(os.path.join(ROOT, "install-panel.sh")).read()

    # Banner JS: hasil "gagal (...)" tidak boleh tampil hijau sukses.
    check("banner gagal routing/restart tampil gagal, bukan sukses",
          "hasil.indexOf('gagal')===0" in src and "d.final" in src
          and "d.result==='gagal'" not in src)
    # Marker bahan hanya disentuh sesudah snapshot, tepat sebelum
    # setup jalan (password/domain salah tidak menghapus sukses lama).
    check("marker berjalan sesudah snapshot, sebelum setup",
          src.index("_snapshot_akun()")
          < src.index('tulis_marker_bahan("berjalan", domain)')
          < src.index('"flock", "-n"'))
    check("setup EOF menggantung dibatasi deadline",
          "proc.wait(timeout=max(1, deadline - time.time()))" in src)
    check("unduhan bahan ada deadline keseluruhan",
          "deadline = time.time() + 600" in src)

    # Flock bahan yatim (panel restart, setup masih jalan).
    lock_path = os.path.join(tempfile.mkdtemp(), "install.lock")
    old_lock, old_dry = panel_mod.INSTALL_LOCK, panel_mod.DRY_RUN
    panel_mod.INSTALL_LOCK, panel_mod.DRY_RUN = lock_path, False
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o644)
    _fcntl.flock(fd, _fcntl.LOCK_EX | _fcntl.LOCK_NB)
    try:
        yatim = panel_mod.bahan_masih_berjalan()
        try:
            panel_mod.tolak_saat_instalasi("Buat akun")
            tolak = False
        except StateError:
            tolak = True
        try:
            panel_mod.JOB.start("Uji yatim", lambda: "x")
            job_tolak = False
        except StateError:
            job_tolak = True
    finally:
        _fcntl.flock(fd, _fcntl.LOCK_UN)
        os.close(fd)
        panel_mod.INSTALL_LOCK, panel_mod.DRY_RUN = old_lock, old_dry
    check("flock bahan yatim: mutasi + JOB ditolak",
          yatim and tolak and job_tolak)

    # Snapshot + pulihkan DB/limitip yang hilang ditimpa setup.
    tmp = tempfile.mkdtemp(prefix="rz-snap-")
    st = make_state(tmp)
    acc = st.create_account("vless", "snap01", 30, 3)
    st.quota_set("snap01", 10)
    old_state, old_data = panel_mod.STATE, panel_mod.DATA_DIR
    old_backup_dir = os.environ.get("RZ_BACKUP_DIR")
    panel_mod.STATE, panel_mod.DATA_DIR = st, tmp
    os.environ["RZ_BACKUP_DIR"] = tmp
    try:
        inst = panel_mod.Installer()
        akun, limitip, kuota = inst._snapshot_akun()
        snap_file = [f for f in os.listdir(tmp)
                     if "sebelum-install" in f]
        # Simulasi setup menimpa DB + limitip + kuota.
        os.remove(st.db_file("vless"))
        os.remove(os.path.join(tmp, "limitip.db"))
        os.remove(os.path.join(tmp, "quota.db"))
        masalah = inst._pulihkan_db_hilang(akun, limitip, kuota)
        pulih = (st.get_account("vless", "snap01") is not None
                 and st.get_account("vless", "snap01")["id"] == acc["id"]
                 and st.limit_ip_get("snap01") == 3
                 and st.quota_list().get("snap01") == 10)
    finally:
        panel_mod.STATE, panel_mod.DATA_DIR = old_state, old_data
        if old_backup_dir is None:
            os.environ.pop("RZ_BACKUP_DIR", None)
        else:
            os.environ["RZ_BACKUP_DIR"] = old_backup_dir
    check("snapshot sebelum install + DB hilang dipulihkan",
          bool(snap_file) and not masalah and pulih)

    # Sinkron: expired tidak dihidupkan, Hysteria2 disisipkan ulang.
    tmp2 = tempfile.mkdtemp(prefix="rz-sync2-")
    st2 = make_state(tmp2)
    st2._db_add("vless", "expired01", "2020-01-01", "uuid-expired-01")
    st2._db_add("hysteria2", "hy02", "2999-01-01", "passhy02")
    hy_cfg = os.path.join(tmp2, "hy2.yaml")
    open(hy_cfg, "w").write("listen: :443\nauth:\n  type: userpass\n"
                            "  userpass: {}\n")
    old_hy = os.environ.get("RZ_HYSTERIA_CONFIG")
    os.environ["RZ_HYSTERIA_CONFIG"] = hy_cfg
    try:
        rep = st2.sync_accounts_to_config()
        hy_ok = "hy02" in open(hy_cfg).read()
        # Config hy2 hilang + ada akun hy2 = belum lengkap jujur.
        os.remove(hy_cfg)
        rep2 = st2.sync_accounts_to_config()
    finally:
        if old_hy is None:
            os.environ.pop("RZ_HYSTERIA_CONFIG", None)
        else:
            os.environ["RZ_HYSTERIA_CONFIG"] = old_hy
    cfg2 = open(os.path.join(tmp2, "config.json")).read()
    check("sync expired dilewati, hysteria2 disinkron",
          rep["skipped_expired"] == 1 and rep["complete"] and hy_ok
          and "uuid-expired-01" not in cfg2)
    check("sync config hysteria2 hilang = belum lengkap",
          not rep2["complete"]
          and any("hysteria2/hy02" in f for f in rep2["failed"]))
    # SSH nama user sistem tidak disentuh sinkron.
    _mock_env = os.environ.pop("RZ_PANEL_MOCK", None)
    try:
        st3 = RzState(tempfile.mkdtemp(), mock=False)
    finally:
        if _mock_env is not None:
            os.environ["RZ_PANEL_MOCK"] = _mock_env
    try:
        st3._sync_ssh_account({"user": "root", "exp": "2999-01-01",
                               "id": "x"})
        root_ditolak = False
    except StateError:
        root_ditolak = True
    check("sync SSH root ditolak, user sistem tidak disentuh",
          root_ditolak)

    # Restore tar tanpa state akun ditolak sebelum mutasi.
    tar_path = os.path.join(tempfile.mkdtemp(), "acak.tar.gz")
    with _tf.open(tar_path, "w:gz") as tf:
        data = b"halo"
        info = _tf.TarInfo("etc/passwd")
        info.size = len(data)
        tf.addfile(info, _io.BytesIO(data))
    try:
        panel_mod.restore_backup_file(
            tar_path, root=tempfile.mkdtemp(), routing=False,
            sync_fn=lambda: {"synced": 0, "complete": True,
                             "failed": [], "xray_active": True})
        restore_ditolak = False
    except StateError as e:
        restore_ditolak = "tidak berisi state akun" in str(e)
    check("restore tar tanpa state akun ditolak + snapshot restore ada",
          restore_ditolak and "sebelum-restore" in src)

    # Form Content-Length negatif/rusak tidak menggantung.
    h = object.__new__(panel_mod.Handler)
    h.headers = {"Content-Length": "-1"}
    h.rfile = _io.BytesIO(b"")
    form_neg = h.form()
    h.headers = {"Content-Length": "abc"}
    check("form content-length negatif/rusak aman",
          form_neg == {} and h.form() == {})

    # Preflight: penanda di file binary tidak dihitung.
    repo = tempfile.mkdtemp()
    tulis_bahan_bagus(repo, panel_mod)
    setup_isi = open(os.path.join(repo, "setup.sh")).read()
    open(os.path.join(repo, "setup.sh"), "w").write(
        setup_isi.replace("default_backend", "backend_lain"))
    open(os.path.join(repo, "bahan.bin"), "wb").write(
        b"\x00default_backend\x00")
    masalah_bin = panel_mod.preflight_bahan(repo)
    open(os.path.join(repo, "haproxy.cfg"), "w").write(
        "default_backend xray_backend\n")
    check("preflight penanda binary tidak dihitung, teks lolos",
          any("HAProxy" in m for m in masalah_bin)
          and panel_mod.preflight_bahan(repo) == [])

    # Routing HTTPS gagal = bootstrap tidak ditutup; lolos = ditutup.
    import http.server
    import threading as _th

    class _H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"ok v" + open(os.path.join(
                ROOT, "VERSION"), "rb").read().strip()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), _H)
    _th.Thread(target=srv.serve_forever, daemon=True).start()
    rdir = tempfile.mkdtemp()
    fakebin = os.path.join(rdir, "bin")
    os.makedirs(fakebin)
    for nama in ("systemctl", "nginx", "haproxy"):
        open(os.path.join(fakebin, nama), "w").write("#!/bin/sh\nexit 0\n")
        os.chmod(os.path.join(fakebin, nama), 0o755)
    hap = os.path.join(rdir, "haproxy.cfg")
    open(hap, "w").write("frontend https\n    bind *:443\n"
                         "    default_backend xray_backend\n\n"
                         "backend xray_backend\n"
                         "    server x 127.0.0.1:18080\n")
    ng = os.path.join(rdir, "xray.conf")
    open(ng, "w").write("server {\n    listen 18080;\n"
                        "    location / {\n        return 404;\n"
                        "    }\n}\n")
    envf = os.path.join(rdir, "panel.env")
    open(envf, "w").write("RZ_PANEL_BIND=0.0.0.0\nRZ_PANEL_PORT=39198\n")
    healthz = "http://127.0.0.1:%d/panel/healthz" % srv.server_port
    renv = dict(os.environ, PATH=fakebin + ":" + os.environ["PATH"],
                RZ_HAPROXY_CFG=hap, RZ_NGINX_CFG=ng, RZ_PANEL_ENV=envf,
                RZ_PANEL_HEALTHZ_URL=healthz,
                RZ_PANEL_HTTPS_HEALTHZ_URL="http://127.0.0.1:1/panel/healthz",
                RZ_XRAY_DOMAIN_FILE=os.path.join(rdir, "tidak-ada"))
    renv.pop("RZ_PANEL_PORT", None)
    renv.pop("RZ_PANEL_SKIP_HTTPS_CHECK", None)
    r1 = subprocess.run([sys.executable, os.path.join(
        ROOT, "apply-panel-routing.py"), "--no-restart"],
        env=renv, capture_output=True, text=True)
    bind_tetap = "RZ_PANEL_BIND=0.0.0.0" in open(envf).read()
    renv["RZ_PANEL_HTTPS_HEALTHZ_URL"] = healthz
    r2 = subprocess.run([sys.executable, os.path.join(
        ROOT, "apply-panel-routing.py"), "--no-restart"],
        env=renv, capture_output=True, text=True)
    srv.shutdown()
    check("routing HTTPS gagal bootstrap terbuka, lolos ditutup",
          r1.returncode == 1 and bind_tetap and r2.returncode == 0
          and "RZ_PANEL_BIND=127.0.0.1" in open(envf).read())

    # install-panel.sh: flock, env kanonik, hash valid, file lokal.
    check("install-panel flock anti dobel + bahan flock",
          "ambil_lock" in sh and "install-panel lain sedang berjalan" in sh
          and "roodyzain-panel-install.lock" in sh)
    check("install-panel env kanonik + dry-run dibuang + hash valid",
          "KANONIK" in sh and "RZ_PANEL_DRY_RUN" in sh
          and "HASH_LAMA" in sh and "pbkdf2" in sh)
    check("install-panel file lokal lengkap + /tmp diabaikan",
          "PAKAI_LOKAL" in sh and 'SCRIPT_DIR" != "/tmp"' in sh)
    check("install-panel bind IPv6/IP asing ditolak jelas",
          "EADDRNOTAVAIL" in sh and "IPv6" in sh)


def test_audit_fresh3():
    """Audit fresh/reinstall v1.3.19: loopback gating, lock dua
    arah, routing env/HTTPS wajib, watchdog, install-panel jalan
    beneran di sandbox tmp (mock systemctl/curl, stdin tertutup)."""
    import fcntl as _fcntl
    import hashlib as _hl
    import importlib.util as _ilu
    import io as _io
    import tarfile as _tf
    os.environ["RZ_PANEL_MOCK"] = "1"
    import panel as panel_mod
    src = open(os.path.join(ROOT, "panel.py")).read()
    sh = open(os.path.join(ROOT, "install-panel.sh")).read()

    # Output HC/Surya hanya bila rantai loopback lengkap.
    tmp = tempfile.mkdtemp(prefix="rz-loopback-")
    st = make_state(tmp)
    acc = st.create_account("vless", "loop01", 30, 2)
    secs = dict(st.output_sections(acc))
    systemd = os.path.join(tmp, "systemd")
    os.remove(os.path.join(systemd, "slowdns-hc-loopback.service"))
    secs2 = dict(st.output_sections(acc))
    unit1ft = os.path.join(systemd, "slowdns-1ftunnel.service")
    isi = open(unit1ft).read().replace(
        "-dnstt-domain surya.id.contoh.web.id "
        "-dnstt-forward 127.0.0.1:5302", "")
    open(unit1ft, "w").write(isi)
    secs3 = dict(st.output_sections(acc))
    check("output HC/Surya tampil hanya bila loopback lengkap",
          "◇ SlowDNS HC" in secs and "◇ SlowDNS Surya" in secs
          and "◇ SlowDNS HC" not in secs2
          and "◇ SlowDNS Surya" in secs2
          and "◇ SlowDNS Surya" not in secs3)
    # Unit ada tapi binary loopback hilang = tidak tampil.
    st_b = make_state(tempfile.mkdtemp(prefix="rz-loopback-b-"))
    acc_b = st_b.create_account("trojan", "loop02", 30, 2)
    hc_unit = os.path.join(os.environ["RZ_SYSTEMD_DIR"],
                           "slowdns-hc-loopback.service")
    open(hc_unit, "w").write(
        "[Service]\nExecStart=/tidak-ada/binary-hc server.key "
        "slow.id.contoh.web.id 127.0.0.1:2222\n")
    check("loopback unit tanpa binary: output HC tidak tampil",
          "◇ SlowDNS HC" not in dict(st_b.output_sections(acc_b)))

    # Edit nameserver: flag unit hilang = gagal sebelum mutasi.
    st_c = make_state(tempfile.mkdtemp(prefix="rz-ns-"))
    unit_c = os.path.join(os.environ["RZ_SYSTEMD_DIR"],
                          "slowdns-1ftunnel.service")
    open(unit_c, "w").write(
        "[Service]\nExecStart=/bin/true -xray-domain "
        "x1ft-id.contoh.web.id\n")
    try:
        st_c.set_nameservers("slow9.id.contoh.web.id", "", "", "")
        ns_ditolak = False
    except StateError:
        ns_ditolak = True
    check("edit nameserver flag hilang ditolak, state tidak berubah",
          ns_ditolak
          and st_c._read("slowdns-domain") == "slow.id.contoh.web.id"
          and "slowdns-hc-loopback" in open(
              os.path.join(ROOT, "rzstate.py")).read())

    # Edit nameserver Surya: pasangan forward :5302 urutan flag
    # terbalik + beda baris continuation, unit loopback + file
    # state ikut, pasangan DNSTT :5353 tidak tertukar.
    st_s = make_state(tempfile.mkdtemp(prefix="rz-ns-surya-"))
    unit_s = os.path.join(os.environ["RZ_SYSTEMD_DIR"],
                          "slowdns-1ftunnel.service")
    # rzstate sekarang mewajibkan pasangan domain->forward
    # urutan baku; tes edit Surya memakai unit baku make_state.
    isi_s = open(unit_s).read()
    st_s.set_nameservers("", "", "", "", "surya9.id.contoh.web.id")
    unit_s_isi = open(unit_s).read()
    loop_s_isi = open(os.path.join(
        os.environ["RZ_SYSTEMD_DIR"],
        "slowdns-surya-loopback.service")).read()
    check("edit nameserver Surya: front :5302 + loopback + state",
          st_s.slowdns_info()["surya_domain"]
          == "surya9.id.contoh.web.id"
          and st_s.slowdns_info()["dnstt_domain"]
          == "dnstt.id.contoh.web.id"
          and "-dnstt-domain surya9.id.contoh.web.id" in unit_s_isi
          and "surya9.id.contoh.web.id" in loop_s_isi
          and st_s._read("slowdns-surya-domain")
          == "surya9.id.contoh.web.id")
    # Loopback Surya hilang: ganti nameserver Surya ditolak
    # sebelum mutasi (bukan sukses palsu output mati).
    os.remove(os.path.join(os.environ["RZ_SYSTEMD_DIR"],
                           "slowdns-surya-loopback.service"))
    try:
        st_s.set_nameservers("", "", "", "",
                             "surya10.id.contoh.web.id")
        surya_ditolak = False
    except StateError:
        surya_ditolak = True
    check("edit Surya tanpa loopback ditolak, state tidak berubah",
          surya_ditolak
          and st_s._read("slowdns-surya-domain")
          == "surya9.id.contoh.web.id"
          and "surya10" not in open(unit_s).read())
    # Instalasi cukup domain: DNSTT fresh turunan domain,
    # custom hasil Edit Nameserver dipertahankan saat reinstall,
    # turunan domain lama yang ditinggalkan tidak dipertahankan.
    check("domain DNSTT instalasi: utama dnstt-, alias dnstt., custom dijaga",
          panel_mod.domain_dnstt_instalasi("id.contoh.web.id")
          == "dnstt-id.contoh.web.id"
          and panel_mod.domain_dnstt_alias_instalasi(
              "id.contoh.web.id") == "dnstt.id.contoh.web.id"
          and panel_mod.domain_dnstt_instalasi(
              "id.contoh.web.id", "id.contoh.web.id",
              "dnstt9.contoh.web.id") == "dnstt9.contoh.web.id"
          and panel_mod.domain_dnstt_instalasi(
              "baru.contoh.web.id", "id.contoh.web.id",
              "dnstt.id.contoh.web.id")
          == "dnstt-baru.contoh.web.id"
          and panel_mod.domain_dnstt_instalasi(
              "id.contoh.web.id", "id.contoh.web.id",
              "surya.id.contoh.web.id")
          == "dnstt-id.contoh.web.id"
          # Gaya lama dnstt.<domain> jadi alias, bukan utama.
          and panel_mod.domain_dnstt_instalasi(
              "id.contoh.web.id", "id.contoh.web.id",
              "dnstt.id.contoh.web.id")
          == "dnstt-id.contoh.web.id")

    # NS aktual: salah target/belum ada = catatan; loopback
    # HC/Surya absen = belum lengkap (dibundel, fresh wajib ada).
    logs = []
    sd = {"hc_domain": "slow.id.contoh.web.id", "hc_pubkey": "b" * 64,
          "hc_loopback": False, "hc_ready": False,
          "x1ft_domain": "x1ft-id.contoh.web.id",
          "x1ft_ready": True,
          "ns1ft_domain": "ns1ft-id.contoh.web.id",
          "dnstt_domain": "dnstt.id.contoh.web.id",
          "dnstt_ready": True,
          "surya_domain": "surya.id.contoh.web.id",
          "surya_pubkey": "c" * 64, "surya_loopback": False,
          "surya_ready": False}
    catatan, belum = panel_mod.cek_ns_aktual(
        "id.contoh.web.id", logs.append, sd=sd,
        ns_record={"slow.id.contoh.web.id": {"lain.contoh.web.id"},
                   "x1ft-id.contoh.web.id": {"id.contoh.web.id"},
                   "ns1ft-id.contoh.web.id": set(),
                   "dnstt.id.contoh.web.id": None})
    check("cek NS aktual salah target/belum ada/loopback belum",
          len(catatan) >= 3
          and any("menunjuk ke lain" in c for c in catatan)
          and any("loopback SlowDNS HC" in c for c in belum)
          and any("loopback SlowDNS Surya" in c for c in belum))
    catatan2 = panel_mod.cek_siap_install(
        "id.contoh.web.id", logs.append, ip_publik="203.0.113.10",
        record=({"203.0.113.10"}, False), bebas_disk=5_000_000_000,
        ns_record={"dnstt.id.contoh.web.id": {"lain.contoh.web.id"},
                   "slow.id.contoh.web.id": {"id.contoh.web.id"}})
    check("cek awal NS salah target jadi catatan",
          any("menunjuk ke lain" in c for c in catatan2))

    # Hash password: iterasi raksasa ditolak, hash sah lolos.
    salt = bytes.fromhex("11" * 16)
    good = "pbkdf2$200000$%s$%s" % (
        salt.hex(),
        _hl.pbkdf2_hmac("sha256", b"rahasia", salt, 200000).hex())
    old_hash = os.environ.get("RZ_PANEL_PASSWORD_HASH")
    try:
        os.environ["RZ_PANEL_PASSWORD_HASH"] = good
        ok_good = panel_mod.check_password("rahasia")
        os.environ["RZ_PANEL_PASSWORD_HASH"] = \
            "pbkdf2$999999999$%s$%s" % (salt.hex(), "0" * 64)
        ok_huge = panel_mod.check_password("rahasia")
    finally:
        if old_hash is None:
            os.environ.pop("RZ_PANEL_PASSWORD_HASH", None)
        else:
            os.environ["RZ_PANEL_PASSWORD_HASH"] = old_hash
    check("hash password iterasi raksasa tidak menggantung login",
          ok_good and not ok_huge)

    # Installer: state running basi pid sama, log cap, offset reset.
    old_data = panel_mod.DATA_DIR
    panel_mod.DATA_DIR = tempfile.mkdtemp()
    try:
        with open(os.path.join(panel_mod.DATA_DIR,
                               "installer-state.json"), "w") as f:
            json.dump({"running": True, "result": "sukses",
                       "domain": "id.contoh.web.id",
                       "pid": os.getpid()}, f)
        inst = panel_mod.Installer()
        basi = inst.result.startswith("gagal") \
            and inst.final_result == inst.result
        open(inst.log_path, "w").write("halo\n")
        data1, off1 = inst.read_log(999999)
        data2, _ = inst.read_log(-5)
        inst._log_bytes = 9 * 1024 * 1024
        inst.log("baris setup berikutnya")
        inst._penutup("✅ INSTALASI SELESAI")
        isi_log = open(inst.log_path).read()
        check("state installer basi pid sama + offset log reset",
              basi and data1 == "halo\n" and data2 == "halo\n")
        check("log instalasi dibatasi, banner penutup tetap ada",
              "LOG DIPOTONG" in isi_log
              and "INSTALASI SELESAI" in isi_log)
        wd = panel_mod.jadwal_restart_panel(jalankan=False)
        wd_ok = subprocess.run(["bash", "-n", wd]).returncode == 0 \
            and "RZ_PANEL_BIND=0.0.0.0" in open(wd).read()
        check("watchdog restart panel bash valid + buka bootstrap",
              wd_ok)
    finally:
        panel_mod.DATA_DIR = old_data

    # Lock install-panel terminal: mutasi + JOB ditolak panel.
    lock_path = os.path.join(tempfile.mkdtemp(), "install-panel.lock")
    old_lock, old_dry = panel_mod.INSTALL_PANEL_LOCK, panel_mod.DRY_RUN
    panel_mod.INSTALL_PANEL_LOCK, panel_mod.DRY_RUN = lock_path, False
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o644)
    _fcntl.flock(fd, _fcntl.LOCK_EX | _fcntl.LOCK_NB)
    try:
        try:
            panel_mod.tolak_saat_instalasi("Buat akun")
            tolak = False
        except StateError:
            tolak = True
        try:
            panel_mod.JOB.start("Uji install-panel", lambda: "x")
            job_tolak = False
        except StateError:
            job_tolak = True
    finally:
        _fcntl.flock(fd, _fcntl.LOCK_UN)
        os.close(fd)
        panel_mod.INSTALL_PANEL_LOCK, panel_mod.DRY_RUN = \
            old_lock, old_dry
    check("lock install-panel: mutasi + JOB panel ditolak",
          tolak and job_tolak
          and "roodyzain-panel-maint.lock" in sh
          and '"-E", "99"' in src)

    # Routing: env hilang gagal, HTTPS wajib tidak bisa dilewati.
    spec = _ilu.spec_from_file_location(
        "apply_routing", os.path.join(ROOT, "apply-panel-routing.py"))
    routing = _ilu.module_from_spec(spec)
    spec.loader.exec_module(routing)
    routing.apply_haproxy_panel = lambda port: 0
    routing.apply_nginx_panel = lambda port: 0
    routing.healthz_ok = lambda port: True
    https_asli = routing.https_healthz_ok
    routing.https_healthz_ok = lambda: True
    routing.ENV_FILE = os.path.join(tempfile.mkdtemp(), "tidak-ada.env")
    env_hilang_rc = routing.main(["--no-restart"])
    routing.https_healthz_ok = https_asli
    os.environ["RZ_PANEL_REQUIRE_HTTPS_CHECK"] = "1"
    os.environ["RZ_XRAY_DOMAIN_FILE"] = os.path.join(
        tempfile.mkdtemp(), "tidak-ada-domain")
    os.environ.pop("RZ_PANEL_HTTPS_HEALTHZ_URL", None)
    os.environ.pop("RZ_PANEL_SKIP_HTTPS_CHECK", None)
    try:
        https_wajib = routing.https_healthz_ok()
    finally:
        os.environ.pop("RZ_PANEL_REQUIRE_HTTPS_CHECK", None)
        os.environ.pop("RZ_XRAY_DOMAIN_FILE", None)
    check("routing env hilang gagal + HTTPS wajib tidak dilewati",
          env_hilang_rc == 1 and https_wajib is False)

    # Backup melewati fifo/symlink/log (tidak menggantung).
    st_d = make_state(tempfile.mkdtemp(prefix="rz-backup-"))
    old_state = panel_mod.STATE
    panel_mod.STATE = st_d
    try:
        os.mkfifo(os.path.join(st_d.dir, "pipa"))
        os.symlink("/etc/passwd", os.path.join(st_d.dir, "tautan"))
        open(os.path.join(st_d.dir, "access.log"), "w").write("x" * 100)
        open(os.path.join(st_d.dir, "server.key"), "w").write("kunci")
        names = _tf.open(fileobj=_io.BytesIO(panel_mod.backup_bytes()),
                         mode="r:gz").getnames()
        names_tg = _tf.open(
            fileobj=_io.BytesIO(
                panel_mod.backup_bytes(sertakan_kunci=False)),
            mode="r:gz").getnames()
    finally:
        panel_mod.STATE = old_state
    check("backup lewati fifo/symlink/log",
          not any(n.endswith(("pipa", "tautan", "access.log"))
                  for n in names)
          and any(n.endswith("server.key") for n in names)
          and not any(n.endswith("server.key") for n in names_tg))
    os.environ["RZ_PANEL_SECRET"] = "rahasia-panel"
    try:
        env_sub = panel_mod._env_tanpa_secret()
    finally:
        os.environ.pop("RZ_PANEL_SECRET", None)
    check("env subprocess tanpa secret panel",
          "RZ_PANEL_SECRET" not in env_sub)

    # Restart banyak: satu gagal, sisanya tetap dicoba.
    dicoba = []
    old_run_cmd = panel_mod.run_cmd

    def fake_run_cmd(args, timeout=120, **kw):
        dicoba.append(args[-1])
        if args[-1] == "nginx":
            raise StateError("nginx gagal")
        return "ok"

    panel_mod.run_cmd = fake_run_cmd
    try:
        try:
            panel_mod.restart_banyak(["xray", "nginx", "haproxy"])
            restart_gagal = False
        except StateError:
            restart_gagal = True
    finally:
        panel_mod.run_cmd = old_run_cmd
    check("restart banyak semua dicoba walau satu gagal",
          restart_gagal
          and dicoba == ["xray", "nginx", "haproxy"])

    check("update panel ikut unit systemd + substitusi path",
          '"roodyzain-panel.service"' in src
          and panel_mod.isi_unit_panel(
              "ExecStart=/usr/bin/python3 /opt/roodyzain-panel/panel.py\n"
              "EnvironmentFile=/etc/roodyzain-panel/panel.env\n",
              "/tmp/app", "/tmp/etc")
          == "ExecStart=/usr/bin/python3 /tmp/app/panel.py\n"
             "EnvironmentFile=/tmp/etc/panel.env\n")

    # install-panel.sh dijalankan beneran di sandbox tmp:
    # systemctl/curl mock, stdin tertutup (EOF), hash lama rusak.
    sb = tempfile.mkdtemp(prefix="rz-install-panel-")
    fakebin = os.path.join(sb, "bin")
    os.makedirs(fakebin)
    versi = open(os.path.join(ROOT, "VERSION")).read().strip()
    open(os.path.join(fakebin, "systemctl"), "w").write(
        "#!/bin/sh\necho \"$@\" >> \"$FAKE_LOG\"\n"
        "[ \"$1\" = is-active ] && exit 3\nexit 0\n")
    open(os.path.join(fakebin, "curl"), "w").write(
        "#!/bin/sh\nfor a in \"$@\"; do case \"$a\" in "
        "*healthz*) echo \"ok v%s\"; exit 0;; "
        "*ipinfo*) echo 203.0.113.10; exit 0;; esac; done\nexit 1\n"
        % versi)
    # df mock: /tmp mesin tes bisa tmpfs kecil, disk VPS asli besar.
    open(os.path.join(fakebin, "df"), "w").write(
        "#!/bin/sh\necho 'Filesystem 1024-blocks Used Available "
        "Capacity Mounted on'\necho 'overlay 999999999 1 "
        "999999999 1% /'\n")
    for nama in ("systemctl", "curl", "df"):
        os.chmod(os.path.join(fakebin, nama), 0o755)
    os_release = os.path.join(sb, "os-release")
    open(os_release, "w").write('ID=debian\nVERSION_ID="12"\n')
    app_dir = os.path.join(sb, "app")
    env_dir = os.path.join(sb, "etc")
    data_dir = os.path.join(sb, "data")
    unit_file = os.path.join(sb, "systemd", "roodyzain-panel.service")
    os.makedirs(env_dir)
    env_file = os.path.join(env_dir, "panel.env")

    def seed_env(port=39197, hash_lama="pbkdf2$1$a$b", data=None):
        open(env_file, "w").write(
            "RZ_PANEL_BIND=127.0.0.1\nRZ_PANEL_PORT=%d\n"
            "RZ_PANEL_DATA=%s\nRZ_PANEL_PASSWORD_HASH=%s\n"
            % (port, data or data_dir, hash_lama))

    def jalan_install():
        env = dict(os.environ,
                   PATH=fakebin + ":" + os.environ["PATH"],
                   FAKE_LOG=os.path.join(sb, "systemctl.log"),
                   RZ_PANEL_OS_RELEASE=os_release,
                   RZ_PANEL_APP_DIR=app_dir,
                   RZ_PANEL_ENV_DIR=env_dir,
                   RZ_PANEL_DATA_DIR=data_dir,
                   RZ_PANEL_UNIT_FILE=unit_file,
                   RZ_PANEL_INSTALL_LOCK=os.path.join(sb, "ip.lock"),
                   RZ_INSTALL_LOCK=os.path.join(sb, "bahan.lock"),
                   RZ_PANEL_MAINT_LOCK=os.path.join(sb, "maint.lock"))
        return subprocess.run(
            ["bash", os.path.join(ROOT, "install-panel.sh")],
            env=env, stdin=subprocess.DEVNULL, capture_output=True,
            text=True, timeout=120)

    seed_env()
    r1 = jalan_install()
    env_isi = open(env_file).read() if os.path.isfile(env_file) else ""
    m_hash = re.search(r"RZ_PANEL_PASSWORD_HASH=(\S+)", env_isi)
    hash_baru = m_hash.group(1) if m_hash else ""
    unit_isi = open(unit_file).read() if os.path.isfile(unit_file) else ""
    check("install-panel sandbox fresh/reinstall hash rusak diganti",
          r1.returncode == 0
          and re.search(r"Password panel: zain[0-9a-f]{24}",
                        r1.stdout)
          and re.fullmatch(
              r"pbkdf2\$200000\$[0-9a-f]{32}\$[0-9a-f]{64}", hash_baru)
          and os.path.isfile(os.path.join(app_dir, "panel.py"))
          and app_dir in unit_isi and env_dir in unit_isi
          and "enable roodyzain-panel" in open(
              os.path.join(sb, "systemctl.log")).read()
          and "restart roodyzain-panel" in open(
              os.path.join(sb, "systemctl.log")).read())
    r2 = jalan_install()
    check("install-panel reinstall stdin tertutup password lama utuh",
          r2.returncode == 0
          and "Password panel lama dipertahankan" in r2.stdout
          and "Password panel: zain" not in r2.stdout
          and hash_baru in open(env_file).read())
    seed_env(port=443, hash_lama=hash_baru)
    r3 = jalan_install()
    seed_env(data="relatif/data", hash_lama=hash_baru)
    r4 = jalan_install()
    seed_env(hash_lama=hash_baru)
    maint_path = os.path.join(sb, "maint.lock")
    fd = os.open(maint_path, os.O_CREAT | os.O_RDWR, 0o644)
    _fcntl.flock(fd, _fcntl.LOCK_EX | _fcntl.LOCK_NB)
    try:
        r5 = jalan_install()
    finally:
        _fcntl.flock(fd, _fcntl.LOCK_UN)
        os.close(fd)
    check("install-panel port bentrok/path relatif/maint ditolak",
          r3.returncode != 0 and "bentrok" in r3.stderr + r3.stdout
          and r4.returncode != 0
          and "absolut" in r4.stderr + r4.stdout
          and r5.returncode != 0
          and "pemeliharaan" in r5.stderr + r5.stdout)


def test_audit_fresh4():
    """Audit fresh/reinstall v1.3.21: lock mutasi, watchdog PID,
    env kanonik, tarball snapshot, catatan NS basi, verifikasi
    domain/service pasca-setup."""
    import importlib.util as _ilu
    import tarfile as _tf
    os.environ["RZ_PANEL_MOCK"] = "1"
    import panel as panel_mod
    src = open(os.path.join(ROOT, "panel.py")).read()
    sh = open(os.path.join(ROOT, "install-panel.sh")).read()

    # Mutasi ditolak saat JOB/maint jalan; dari dalam JOB sendiri
    # (restore/update) tidak menolak dirinya.
    panel_mod.maint_acquire("Restore uji")
    try:
        try:
            panel_mod.tolak_saat_instalasi("Buat akun")
            mutasi_tolak = False
        except StateError:
            mutasi_tolak = True
        try:
            panel_mod.tolak_saat_instalasi("Restore", dari_job=True)
            dari_job_lolos = True
        except StateError:
            dari_job_lolos = False
        try:
            with panel_mod.maint_guard("Buat akun"):
                guard_tolak = False
        except StateError:
            guard_tolak = True
    finally:
        panel_mod.maint_release()
    with panel_mod.maint_guard("Buat akun"):
        guard_owner = panel_mod._MAINT_OWNER[0]
    check("lock mutasi: JOB jalan mutasi ditolak, guard pegang lock",
          mutasi_tolak and dari_job_lolos and guard_tolak
          and guard_owner == "Buat akun"
          and panel_mod._MAINT_OWNER[0] == ""
          and 'with maint_guard("Buat akun")' in src
          and 'maint_guard("Unduh backup")' in src)

    # Catatan NS awal basi disaring hasil cek aktual.
    catatan = panel_mod.saring_catatan_ns_awal(
        ["record NS slow.id.contoh.web.id belum ada",
         "record NS dnstt.id.contoh.web.id belum ada",
         "catatan lain"],
        ["slow.id.contoh.web.id", "x1ft-id.contoh.web.id"])
    check("catatan NS awal disaring nameserver yang dicek ulang",
          catatan == ["record NS dnstt.id.contoh.web.id belum ada",
                      "catatan lain"])

    # Service berunit tapi mati = belum lengkap; tanpa unit = ok.
    udir = tempfile.mkdtemp()
    open(os.path.join(udir, "dropbear.service"), "w").write("[Unit]\n")
    masalah_svc = panel_mod.cek_service_unit_ada(
        unit_dirs=(udir,),
        status_fn=lambda svc: "inactive")
    check("dropbear berunit mati belum lengkap, hysteria2 tanpa unit ok",
          masalah_svc == ["dropbear tidak active: inactive"]
          and "cek_service_unit_ada()" in src
          and "domain terpasang" in src
          and "domain DNSTT terpasang" in src)

    check("cek OS bahan sebelum unduh",
          panel_mod._os_didukung('ID=debian\nVERSION_ID="12"\n')
          and panel_mod._os_didukung("ID=ubuntu\nVERSION_ID=22.04\n")
          and not panel_mod._os_didukung(
              "ID=ubuntu\nVERSION_ID=24.04\n")
          and "surya.\" + domain" in src)

    # Preflight: inbound tersebar antar file + setup rusak.
    repo = tempfile.mkdtemp()
    tulis_bahan_bagus(repo, panel_mod)
    os.remove(os.path.join(repo, "config.json"))
    semua_tag = panel_mod.KNOWN_INBOUND_TAGS
    for nama, tags in (("a.json", semua_tag[:13]),
                       ("b.json", semua_tag[13:])):
        open(os.path.join(repo, nama), "w").write(
            '{"inbounds":[%s]}' % ",".join(
                '{"tag":"%s","settings":{"clients":[\n'
                "// __RZ_CLIENTS__\n]}}" % t for t in tags))
    masalah_split = panel_mod.preflight_bahan(repo)
    with open(os.path.join(repo, "setup.sh"), "a") as f:
        f.write("if [ ; then\n")
    masalah_setup = panel_mod.preflight_bahan(repo)
    check("preflight inti satu template + bash -n setup.sh",
          any("satu template" in m for m in masalah_split)
          and any("bash -n" in m for m in masalah_setup))

    # Routing HTTPS wajib: URL healthz tes tidak bisa melewati.
    spec = _ilu.spec_from_file_location(
        "apply_routing4", os.path.join(ROOT, "apply-panel-routing.py"))
    routing = _ilu.module_from_spec(spec)
    spec.loader.exec_module(routing)
    os.environ["RZ_PANEL_REQUIRE_HTTPS_CHECK"] = "1"
    os.environ["RZ_PANEL_HTTPS_HEALTHZ_URL"] = \
        "http://127.0.0.1:1/panel/healthz"
    os.environ["RZ_XRAY_DOMAIN_FILE"] = os.path.join(
        tempfile.mkdtemp(), "tidak-ada-domain")
    try:
        https_bypass = routing.https_healthz_ok()
    finally:
        for kunci in ("RZ_PANEL_REQUIRE_HTTPS_CHECK",
                      "RZ_PANEL_HTTPS_HEALTHZ_URL",
                      "RZ_XRAY_DOMAIN_FILE"):
            os.environ.pop(kunci, None)
    check("routing HTTPS wajib abaikan URL healthz tes",
          https_bypass is False
          and "RZ_PANEL_HTTPS_HEALTHZ_URL" in src)

    # Watchdog restart wajib MainPID berubah.
    old_data = panel_mod.DATA_DIR
    panel_mod.DATA_DIR = tempfile.mkdtemp()
    try:
        wd = panel_mod.jadwal_restart_panel(jalankan=False)
        wd_isi = open(wd).read()
    finally:
        panel_mod.DATA_DIR = old_data
    check("watchdog restart wajib PID berubah",
          "MainPID" in wd_isi and "pid_lama" in wd_isi
          and subprocess.run(["bash", "-n", wd]).returncode == 0
          and "pid_lama" in open(os.path.join(
              ROOT, "apply-panel-routing.py")).read())

    # Sinkron SSH: shell login biasa bukan akun panel.
    check("sinkron SSH shell login biasa ditolak",
          RzState._ssh_shell_akun("/usr/sbin/nologin")
          and RzState._ssh_shell_akun("/bin/false")
          and not RzState._ssh_shell_akun("/bin/bash"))

    # Marker legacy: routing ada tapi service inti mati = belum.
    tmp = tempfile.mkdtemp(prefix="rz-legacy-")
    st_legacy = make_state(tmp)
    hap = os.path.join(tmp, "haproxy.cfg")
    open(hap, "w").write("backend panel_backend\n")
    old_state, old_data = panel_mod.STATE, panel_mod.DATA_DIR
    old_status = panel_mod.service_status
    old_live = (panel_mod._port_tcp_listen,
                panel_mod._https_panel_menjawab,
                panel_mod.cek_service_unit_ada,
                panel_mod._sertifikat_kedaluwarsa,
                panel_mod.menu_terminal_masih_ada)
    old_hap_env = os.environ.get("RZ_HAPROXY_CFG")
    panel_mod.STATE, panel_mod.DATA_DIR = st_legacy, tmp
    panel_mod._port_tcp_listen = lambda port: True
    panel_mod._https_panel_menjawab = lambda domain: True
    panel_mod.cek_service_unit_ada = lambda *a, **k: []
    panel_mod._sertifikat_kedaluwarsa = lambda: False
    panel_mod.menu_terminal_masih_ada = lambda root="/": []
    os.environ["RZ_HAPROXY_CFG"] = hap
    try:
        panel_mod.service_status = lambda svc: "inactive"
        legacy_mati = panel_mod.bahan_terinstall()
        panel_mod._reset_cache_bahan_live()
        panel_mod.service_status = lambda svc: "active"
        legacy_hidup = panel_mod.bahan_terinstall()
        # GET murni: marker legacy tidak ditulis bahan_terinstall;
        # pemulihan marker hanya jalur terkunci perbaiki_*.
        legacy_marker_belum = not os.path.isfile(
            panel_mod._marker_path())
        panel_mod.perbaiki_marker_bahan(paksa=True)
        legacy_marker = json.load(
            open(panel_mod._marker_path())).get("status")
    finally:
        panel_mod.STATE, panel_mod.DATA_DIR = old_state, old_data
        panel_mod.service_status = old_status
        (panel_mod._port_tcp_listen,
         panel_mod._https_panel_menjawab,
         panel_mod.cek_service_unit_ada,
         panel_mod._sertifikat_kedaluwarsa,
         panel_mod.menu_terminal_masih_ada) = old_live
        if old_hap_env is None:
            os.environ.pop("RZ_HAPROXY_CFG", None)
        else:
            os.environ["RZ_HAPROXY_CFG"] = old_hap_env
    check("marker legacy wajib service inti active",
          legacy_mati is False and legacy_hidup is True
          and legacy_marker_belum and legacy_marker == "catatan")

    # Marker belum_lengkap basi (182 v1.3.19): bahan sudah lengkap
    # live = badge pulih tanpa install ulang; UDPGW mati = tetap
    # belum. Template UDPGW lama dibersihkan hanya bila unit
    # bahan aktif semua.
    tmp2 = tempfile.mkdtemp(prefix="rz-heal-")
    st_heal = make_state(tmp2)
    hap2 = os.path.join(tmp2, "haproxy.cfg")
    open(hap2, "w").write("backend panel_backend\n")
    tpl = os.path.join(tmp2, "badvpn-udpgw@.service")
    open(tpl, "w").write("template lama")
    old_state, old_data = panel_mod.STATE, panel_mod.DATA_DIR
    old_status = panel_mod.service_status
    old_menu = panel_mod.menu_terminal_masih_ada
    old_live = (panel_mod._port_tcp_listen,
                panel_mod._https_panel_menjawab,
                panel_mod.cek_service_unit_ada,
                panel_mod._sertifikat_kedaluwarsa)
    old_hap_env = os.environ.get("RZ_HAPROXY_CFG")
    panel_mod.STATE, panel_mod.DATA_DIR = st_heal, tmp2
    panel_mod.menu_terminal_masih_ada = lambda root="/": []
    panel_mod._port_tcp_listen = lambda port: True
    panel_mod._https_panel_menjawab = lambda domain: True
    panel_mod.cek_service_unit_ada = lambda *a, **k: []
    panel_mod._sertifikat_kedaluwarsa = lambda: False
    os.environ["RZ_HAPROXY_CFG"] = hap2
    try:
        panel_mod.tulis_marker_bahan("belum_lengkap",
                                     "id.contoh.web.id")
        panel_mod.service_status = (
            lambda svc: "inactive" if svc.startswith("badvpn-")
            else "active")
        heal_mati = panel_mod.bahan_terinstall()
        panel_mod._reset_cache_bahan_live()
        panel_mod.service_status = lambda svc: "active"
        heal_hidup = panel_mod.bahan_terinstall()
        panel_mod.perbaiki_marker_bahan(paksa=True)
        marker = json.load(open(panel_mod._marker_path()))
        import subprocess as _sp2
        calls = []
        bersih = panel_mod.bersihkan_template_udpgw_lama(
            unit_path=tpl,
            runner=lambda a, timeout=30: (
                calls.append(" ".join(a)),
                _sp2.CompletedProcess(a, 0, "", ""))[1],
            status_fn=lambda: [(p, "active")
                               for p in panel_mod.UDPGW_PORTS])
        open(tpl, "w").write("template lama")
        tidak_bersih = panel_mod.bersihkan_template_udpgw_lama(
            unit_path=tpl,
            runner=lambda a, timeout=30: _sp2.CompletedProcess(
                a, 0, "", ""),
            status_fn=lambda: [(7100, "inactive")] + [
                (p, "active") for p in panel_mod.UDPGW_PORTS[1:]])
    finally:
        panel_mod.STATE, panel_mod.DATA_DIR = old_state, old_data
        panel_mod.service_status = old_status
        panel_mod.menu_terminal_masih_ada = old_menu
        (panel_mod._port_tcp_listen,
         panel_mod._https_panel_menjawab,
         panel_mod.cek_service_unit_ada,
         panel_mod._sertifikat_kedaluwarsa) = old_live
        if old_hap_env is None:
            os.environ.pop("RZ_HAPROXY_CFG", None)
        else:
            os.environ["RZ_HAPROXY_CFG"] = old_hap_env
    check("marker belum_lengkap basi pulih bila bahan lengkap live",
          heal_mati is False and heal_hidup is True
          and marker.get("status") == "catatan")
    # Parse jawaban NS authoritative: delegasi di Authority,
    # owner zone induk tidak tertukar (cek NS rekursif mengikuti
    # delegasi ke VPS SlowDNS -> NXDOMAIN -> catatan palsu).
    def _nama_dns(n):
        return b"".join(bytes([len(x)]) + x.encode()
                        for x in n.split(".")) + b"\x00"
    _q = _nama_dns("slow.do.roodyzain.web.id") + b"\x00\x02\x00\x01"
    _rr = (b"\xc0\x0c\x00\x02\x00\x01\x00\x00\x01\x2c\x00\x05"
           b"\x02do\xc0\x14")
    _rr_induk = (_nama_dns("roodyzain.web.id")
                 + b"\x00\x02\x00\x01\x00\x00\x01\x2c\x00\x04"
                 b"\x03dee\xc0\x14")
    _pkt = (b"\x12\x34\x85\x00\x00\x01\x00\x00\x00\x02\x00\x00"
            + _q + _rr + _rr_induk)
    check("parse NS authoritative owner persis, induk tidak tertukar",
          panel_mod._parse_ns_jawaban(
              _pkt, "slow.do.roodyzain.web.id")
          == {"do.roodyzain.web.id"})
    check("template UDPGW lama dibuang hanya unit bahan aktif semua",
          bersih and tidak_bersih is False and os.path.exists(tpl)
          and "systemctl disable --now badvpn-udpgw@7100" in calls)

    check("form installer prefill domain + petunjuk pindah HTTPS",
          "domain_awal" in src and "sudah pindah ke https://" in src
          and "UDP 53" in src)

    # install-panel.sh jalur unduh tarball di sandbox: script di
    # /tmp (jalur satu baris), curl mock menyajikan tarball repo,
    # env lama berisi override tes yang harus dibuang.
    sb = tempfile.mkdtemp(prefix="rz-install-tarball-")
    fakebin = os.path.join(sb, "bin")
    os.makedirs(fakebin)
    versi = open(os.path.join(ROOT, "VERSION")).read().strip()
    tarball = os.path.join(sb, "panel.tar.gz")
    with _tf.open(tarball, "w:gz") as tf:
        for nama in ("panel.py", "rzstate.py", "apply-panel-routing.py",
                     "install-panel.sh", "roodyzain-panel.service",
                     "VERSION"):
            tf.add(os.path.join(ROOT, nama),
                   arcname="roodyzain-panel-main/" + nama)
    open(os.path.join(fakebin, "systemctl"), "w").write(
        "#!/bin/sh\n[ \"$1\" = is-active ] && exit 3\nexit 0\n")
    open(os.path.join(fakebin, "curl"), "w").write(
        "#!/bin/sh\ndest=\"\"; url=\"\"\n"
        "while [ $# -gt 0 ]; do case \"$1\" in "
        "-o) dest=\"$2\"; shift 2;; "
        "http*) url=\"$1\"; shift;; *) shift;; esac; done\n"
        "case \"$url\" in *healthz*) echo \"ok v%s\";; "
        "*ipinfo*) echo 203.0.113.10;; "
        "*tar.gz) cp \"$FAKE_TARBALL\" \"$dest\";; "
        "*) exit 1;; esac\n" % versi)
    open(os.path.join(fakebin, "df"), "w").write(
        "#!/bin/sh\necho 'Filesystem 1024-blocks Used Available "
        "Capacity Mounted on'\necho 'overlay 999999999 1 "
        "999999999 1% /'\n")
    for nama in ("systemctl", "curl", "df"):
        os.chmod(os.path.join(fakebin, nama), 0o755)
    os_release = os.path.join(sb, "os-release")
    open(os_release, "w").write('ID=debian\nVERSION_ID="12"\n')
    app_dir = os.path.join(sb, "app")
    env_dir = os.path.join(sb, "etc")
    data_dir = os.path.join(sb, "data")
    unit_file = os.path.join(sb, "systemd", "roodyzain-panel.service")
    os.makedirs(env_dir)
    env_file = os.path.join(env_dir, "panel.env")
    open(env_file, "w").write(
        "RZ_PANEL_BIND=127.0.0.1\nRZ_PANEL_PORT=39196\n"
        "RZ_PANEL_DATA=%s\nRZ_PANEL_PASSWORD_HASH=pbkdf2$1$a$b\n"
        "RZ_PANEL_HTTPS_HEALTHZ_URL=http://127.0.0.1:1/palsu\n"
        "RZ_PANEL_SKIP_HTTPS_CHECK=1\n"
        "RZ_PANEL_MAINT_LOCK=/tmp/lock-palsu\n"
        "RZ_PANEL_DRY_RUN=1\n" % data_dir)
    script_tmp = "/tmp/rz-install-panel-uji.sh"
    with open(os.path.join(ROOT, "install-panel.sh")) as f:
        isi_script = f.read()
    with open(script_tmp, "w") as f:
        f.write(isi_script)
    env = dict(os.environ,
               PATH=fakebin + ":" + os.environ["PATH"],
               FAKE_TARBALL=tarball,
               RZ_PANEL_OS_RELEASE=os_release,
               RZ_PANEL_APP_DIR=app_dir,
               RZ_PANEL_ENV_DIR=env_dir,
               RZ_PANEL_DATA_DIR=data_dir,
               RZ_PANEL_UNIT_FILE=unit_file,
               RZ_PANEL_INSTALL_LOCK=os.path.join(sb, "ip.lock"),
               RZ_INSTALL_LOCK=os.path.join(sb, "bahan.lock"),
               RZ_PANEL_MAINT_LOCK=os.path.join(sb, "maint.lock"))
    env.pop("RZ_PANEL_LOCAL", None)
    r = subprocess.run(["bash", script_tmp], env=env,
                       stdin=subprocess.DEVNULL, capture_output=True,
                       text=True, timeout=120)
    env_isi = open(env_file).read() if os.path.isfile(env_file) else ""
    env_spasi = dict(env, RZ_PANEL_APP_DIR=os.path.join(sb, "app spasi"))
    r_spasi = subprocess.run(["bash", script_tmp], env=env_spasi,
                             stdin=subprocess.DEVNULL,
                             capture_output=True, text=True, timeout=120)
    try:
        os.remove(script_tmp)
    except OSError:
        pass
    check("install-panel unduh tarball snapshot + env kanonik bersih",
          r.returncode == 0
          and os.path.isfile(os.path.join(app_dir, "panel.py"))
          and "RZ_PANEL_HTTPS_HEALTHZ_URL" not in env_isi
          and "RZ_PANEL_SKIP_HTTPS_CHECK" not in env_isi
          and "lock-palsu" not in env_isi
          and "RZ_PANEL_DRY_RUN" not in env_isi
          and ("RZ_PANEL_ENV=" + env_file) in env_isi
          and ("RZ_PANEL_UNIT_FILE=" + unit_file) in env_isi
          and "python3-yaml" in sh and "REPO_TARBALL" in sh)
    check("install-panel path spasi ditolak sebelum mutasi",
          r_spasi.returncode != 0
          and "spasi" in r_spasi.stderr + r_spasi.stdout)


def test_audit_silang():
    """Audit silang panel v1.3.22: update script vs menu, port
    bahan, lock bahan terminal, restore +x/daemon/sysctl/restart,
    restart semua, flock DB, preflight penanda, NS x1ft/ns1ft."""
    import fcntl as _fcntl
    import io as _io
    import tarfile as _tf
    import threading as _th
    os.environ["RZ_PANEL_MOCK"] = "1"
    import panel as panel_mod
    src = open(os.path.join(ROOT, "panel.py")).read()
    sh = open(os.path.join(ROOT, "install-panel.sh")).read()
    check("versi panel 1.3.35 konsisten",
          panel_mod.VERSION == "1.3.35"
          and open(os.path.join(ROOT, "VERSION")).read().strip()
          == "1.3.35"
          and 'VERSI_SCRIPT="1.3.35"' in sh)

    # 1. Update script menghidupkan menu -> dihapus lagi+verifikasi.
    root = tempfile.mkdtemp()
    os.makedirs(os.path.join(root, "usr/bin"))
    os.makedirs(os.path.join(root, "root"))

    def selfupdate_palsu():
        for nama in panel_mod.MENU_TERMINAL:
            open(os.path.join(root, "usr/bin", nama), "w").write("x")
        open(os.path.join(root, "usr/bin/limitip"), "w").write("x")
        return "selfupdate ok"

    out = panel_mod.update_script_job(
        "update", runner=selfupdate_palsu,
        hapus_fn=lambda: panel_mod.hapus_menu_terminal(root),
        root=root)
    menu_bersih = not panel_mod.menu_terminal_masih_ada(root)
    try:
        panel_mod.update_script_job(
            "update", runner=selfupdate_palsu,
            hapus_fn=lambda: [], root=root)
        menu_gagal_jujur = False
    except StateError as e:
        menu_gagal_jujur = "masih ada" in str(e)
    check("update script: menu dihapus lagi + verifikasi jujur",
          menu_bersih and "terverifikasi bersih" in out
          and os.path.exists(os.path.join(root, "usr/bin/limitip"))
          and menu_gagal_jujur
          and "update_script_job(mode)" in src)

    # 2. Daftar port tolak sama panel.py + install-panel.sh.
    port_harap = (set((53, 80, 109, 143, 222, 443, 444, 1010, 1013,
                       2082, 2086, 2095, 2222, 2223, 8080, 8443,
                       18080))
                  | set(range(10001, 10016))
                  | set(range(10085, 10093))
                  | set(range(10101, 10105))
                  | set(range(7100, 7601)))
    m_pat = re.search(r"^\s{4}(53\|80\|.*)\)$", sh, re.M)
    pola = m_pat.group(1) if m_pat else ""
    uji_port = sorted(port_harap) + [3000, 7099, 7601, 10000,
                                     10016, 10084, 10093, 10100,
                                     10105]
    skrip = ("for p in %s; do case \"$p\" in %s) echo \"$p tolak\";; "
             "*) echo \"$p bebas\";; esac; done"
             % (" ".join(str(p) for p in uji_port), pola))
    hasil_port = subprocess.run(["bash", "-c", skrip],
                                capture_output=True, text=True)
    tolak_sh = {int(x.split()[0]) for x in hasil_port.stdout.splitlines()
                if x.endswith("tolak")}
    check("port tolak bahan lengkap sama panel + install-panel",
          set(panel_mod.PORT_BAHAN_TOLAK) == port_harap
          and tolak_sh == port_harap
          and panel_mod.port_bahan_bentrok(8443)
          and panel_mod.port_bahan_bentrok(7350)
          and not panel_mod.port_bahan_bentrok(3000))

    # 3. Lock bahan terminal dihormati panel + install-panel,
    # tanpa panel memegangnya (setup anak mengambil sendiri).
    lockdir = tempfile.mkdtemp()
    bahan_lock = os.path.join(lockdir, "roodyzain-install.lock")
    lama = (panel_mod.INSTALL_LOCK, panel_mod.BAHAN_LOCK,
            panel_mod.INSTALL_PANEL_LOCK, panel_mod.MAINT_LOCK,
            panel_mod.DRY_RUN, panel_mod.DATA_DIR)
    panel_mod.INSTALL_LOCK = os.path.join(lockdir, "panel-install.lock")
    panel_mod.BAHAN_LOCK = bahan_lock
    panel_mod.INSTALL_PANEL_LOCK = os.path.join(lockdir, "ip.lock")
    panel_mod.MAINT_LOCK = os.path.join(lockdir, "maint.lock")
    panel_mod.DRY_RUN = False
    panel_mod.DATA_DIR = lockdir
    fd = os.open(bahan_lock, os.O_CREAT | os.O_RDWR, 0o644)
    _fcntl.flock(fd, _fcntl.LOCK_EX | _fcntl.LOCK_NB)
    try:
        bahan_terlihat = panel_mod.bahan_masih_berjalan()
        try:
            panel_mod.JOB.start("Uji lock terminal", lambda: "x")
            job_tolak = False
        except StateError:
            job_tolak = True
        try:
            panel_mod.Installer().start(
                "id.contoh.web.id", "password")
            start_tolak = False
        except StateError:
            start_tolak = True
        owner_bersih = panel_mod._MAINT_OWNER[0] == ""
        # JOB yang sudah terlanjur start: cek terakhir di _run.
        jalan = []
        job = panel_mod.Job()
        job.log_path = os.path.join(lockdir, "features.log")
        open(job.log_path, "w").write("Uji\n")
        job._run(lambda: jalan.append(1))
        job_run_tolak = not jalan and "dibatalkan" in job.read()
    finally:
        _fcntl.flock(fd, _fcntl.LOCK_UN)
        os.close(fd)
        (panel_mod.INSTALL_LOCK, panel_mod.BAHAN_LOCK,
         panel_mod.INSTALL_PANEL_LOCK, panel_mod.MAINT_LOCK,
         panel_mod.DRY_RUN, panel_mod.DATA_DIR) = lama
    check("lock bahan terminal: JOB/Start ditolak, tidak dipegang panel",
          bahan_terlihat and job_tolak and start_tolak
          and owner_bersih and job_run_tolak
          and "/var/lock/roodyzain-install.lock" in src
          and "/var/lock/roodyzain-install.lock" in sh
          and '${RZ_BAHAN_LOCK:-/var/lock/roodyzain-install.lock}' in sh
          and '"RZ_BAHAN_LOCK", "/var/lock/roodyzain-install.lock"' in src
          and '"flock", "-n", "-o", "-E", "99", INSTALL_LOCK' in src)

    # 12. Cek NS awal ikut x1ft-/ns1ft-.
    logs = []
    catatan = panel_mod.cek_siap_install(
        "id.contoh.web.id", logs.append, ip_publik="203.0.113.10",
        record=({"203.0.113.10"}, False), bebas_disk=5_000_000_000,
        ns_record={"dnstt.id.contoh.web.id": {"id.contoh.web.id"},
                   "slow.id.contoh.web.id": {"id.contoh.web.id"},
                   "x1ft-id.contoh.web.id": set(),
                   "ns1ft-id.contoh.web.id": {"lain.contoh.web.id"}})
    check("cek NS awal tambah x1ft-/ns1ft-",
          any("x1ft-id.contoh.web.id" in c for c in catatan)
          and any("ns1ft-id.contoh.web.id" in c for c in catatan))

    # 9. Preflight menolak bahan tanpa penanda yang dikenal.
    def masalah_sesudah(ubah):
        repo = tempfile.mkdtemp()
        tulis_bahan_bagus(repo, panel_mod)
        ubah(repo)
        return panel_mod.preflight_bahan(repo)

    def ganti(repo, nama, lama_s, baru_s):
        p = os.path.join(repo, nama)
        open(p, "w").write(open(p).read().replace(lama_s, baru_s))

    m_tag = masalah_sesudah(lambda r: ganti(
        r, "config.json", '"trojan-xhttp"', '"trojan-lain"'))
    m_flag = masalah_sesudah(lambda r: ganti(
        r, "setup.sh", "-hc-domain", "-hc-lain"))
    m_udpgw = masalah_sesudah(lambda r: ganti(
        r, "setup.sh", "badvpn-$port.service", "udpgw.service"))
    m_nginx = masalah_sesudah(lambda r: ganti(
        r, "setup.sh", "        return 404;", "        return 403;"))
    m_env = masalah_sesudah(lambda r: ganti(
        r, "setup.sh", "RZ_DOMAIN_DNSTT", "RZ_DNSTT_LAIN"))
    check("preflight tolak tag/flag/skema/marker/env bahan hilang",
          any("trojan-xhttp" in x for x in m_tag)
          and any("-hc-domain" in x for x in m_flag)
          and any("badvpn-<port>" in x for x in m_udpgw)
          and any("Nginx" in x for x in m_nginx)
          and any("RZ_DOMAIN_DNSTT" in x for x in m_env))
    # ws-proxy disisipkan script migrasi bahan (bukan template)
    # diterima; tanpa template maupun script ditolak.
    repo_ws = tempfile.mkdtemp()
    tulis_bahan_bagus(repo_ws, panel_mod, tags=[
        t for t in panel_mod.KNOWN_INBOUND_TAGS
        if not t.endswith("-ws-proxy")])
    m_ws_tanpa = panel_mod.preflight_bahan(repo_ws)
    open(os.path.join(repo_ws, "rz-migrate-ws-proxy"), "w").write(
        'sisipkan "vless-ws-proxy" "vmess-ws-proxy" '
        '"trojan-ws-proxy" "ss-ws-proxy"\n')
    check("preflight ws-proxy via script migrasi diterima",
          any("ws-proxy" in x for x in m_ws_tanpa)
          and panel_mod.preflight_bahan(repo_ws) == [])

    # 7. Restart semua: sslh/HC/Surya + opsional berunit saja.
    udir = tempfile.mkdtemp()
    for svc in ("xray", "haproxy", "nginx", "slowdns-1ftunnel",
                "slowdns-hc-loopback", "slowdns-surya-loopback",
                "sslh", "ws-stunnel", "udp-custom", "openvpn",
                "fail2ban", "cron", "badvpn-7100"):
        open(os.path.join(udir, svc + ".service"), "w").write("[Unit]\n")
    daftar = panel_mod.daftar_service_semua(unit_dirs=(udir,))
    check("restart semua lengkap sslh/HC/Surya/opsional berunit",
          daftar == ["xray", "haproxy", "nginx", "slowdns-1ftunnel",
                     "slowdns-hc-loopback", "slowdns-surya-loopback",
                     "sslh", "ws-stunnel", "udp-custom", "openvpn",
                     "fail2ban", "cron", "badvpn-7100"]
          and panel_mod.daftar_service_semua(
              unit_dirs=(tempfile.mkdtemp(),),
              fallback_inti=False) == []
          and "daftar_service_semua()" in src)

    # 6. Restore terminal: +x acme.sh/script kembali, data tetap
    # 640, menu tidak hidup, daemon-reload+sysctl+restart berunit.
    def buat_backup_terminal():
        buf = _io.BytesIO()
        with _tf.open(fileobj=buf, mode="w:gz") as tf:
            for nama, data, mode in (
                    ("etc/xray/domain", b"id.contoh.web.id\n", 0o644),
                    ("etc/xray/config.json", b"{}\n", 0o755),
                    ("root/.acme.sh/acme.sh", b"#!/bin/sh\n", 0o755),
                    ("root/.acme.sh/data.txt", b"x\n", 0o755),
                    ("usr/bin/menu", b"x\n", 0o755),
                    ("usr/local/bin/fix", b"#!/bin/sh\n", 0o755),
                    ("etc/systemd/system/xray.service",
                     b"[Unit]\n", 0o644),
                    ("etc/systemd/system/sslh.service",
                     b"[Unit]\n", 0o644),
                    ("etc/systemd/system/slowdns-hc-loopback.service",
                     b"[Unit]\n", 0o644)):
                ti = _tf.TarInfo(nama)
                ti.size = len(data)
                ti.mode = mode
                tf.addfile(ti, _io.BytesIO(data))
        path = os.path.join(tempfile.mkdtemp(),
                            "roodyzain-backup-terminal.tar.gz")
        open(path, "wb").write(buf.getvalue())
        return path

    bk = buat_backup_terminal()
    root_r = tempfile.mkdtemp()
    panggilan = []

    def runner_ok(args, timeout=60):
        panggilan.append(" ".join(args))
        return subprocess.CompletedProcess(args, 0, "", "")

    out_r = panel_mod.restore_backup_file(
        bk, root=root_r, routing=False,
        sync_fn=lambda: {"synced": 0, "complete": True,
                         "failed": [], "xray_active": True},
        runner=runner_ok,
        unit_dirs=(os.path.join(root_r, "etc/systemd/system"),))
    mode_acme = os.stat(os.path.join(
        root_r, "root/.acme.sh/acme.sh")).st_mode & 0o777
    mode_data = os.stat(os.path.join(
        root_r, "root/.acme.sh/data.txt")).st_mode & 0o777
    mode_cfg = os.stat(os.path.join(
        root_r, "etc/xray/config.json")).st_mode & 0o777
    mode_fix = os.stat(os.path.join(
        root_r, "usr/local/bin/fix")).st_mode & 0o777
    check("restore +x acme.sh/script, daemon/sysctl/restart berunit",
          mode_acme & 0o111 and mode_fix & 0o111
          and not mode_cfg & 0o111 and mode_data == 0o640
          and not os.path.exists(os.path.join(root_r, "usr/bin/menu"))
          and panggilan == ["systemctl daemon-reload",
                            "sysctl --system",
                            "systemctl restart xray",
                            "systemctl restart slowdns-hc-loopback",
                            "systemctl restart sslh"]
          and "daemon-reload: ok" in out_r)

    def runner_sysctl_gagal(args, timeout=60):
        rc = 1 if args[0] == "sysctl" else 0
        return subprocess.CompletedProcess(args, rc, "", "gagal")

    try:
        panel_mod.restore_backup_file(
            bk, root=tempfile.mkdtemp(), routing=False,
            sync_fn=lambda: {"synced": 0, "complete": True,
                             "failed": [], "xray_active": True},
            runner=runner_sysctl_gagal,
            unit_dirs=(tempfile.mkdtemp(),))
        sysctl_jujur = False
    except StateError as e:
        sysctl_jujur = "BELUM LENGKAP" in str(e) \
            and "sysctl --system" in str(e)
    check("restore sysctl gagal = belum lengkap jujur", sysctl_jujur)

    # 8. Flock DB akun sama terminal: DB/limitip/quota menunggu.
    tmp_db = tempfile.mkdtemp()
    st_db = make_state(tmp_db)
    lock_db = os.path.join(tmp_db, ".rz-db.lock")
    fd_db = os.open(lock_db, os.O_CREAT | os.O_RDWR, 0o644)
    _fcntl.flock(fd_db, _fcntl.LOCK_EX | _fcntl.LOCK_NB)
    selesai = []
    utas = [_th.Thread(target=lambda: (
        st_db._db_add("vless", "lock01", "2999-01-01", "uuid-lock"),
        selesai.append("db"))),
        _th.Thread(target=lambda: (
            st_db.limit_ip_set("lock01", 3), selesai.append("limit"))),
        _th.Thread(target=lambda: (
            st_db.quota_set("lock01", 10), selesai.append("quota")))]
    try:
        for t in utas:
            t.start()
        time.sleep(0.4)
        tertahan = selesai == []
    finally:
        _fcntl.flock(fd_db, _fcntl.LOCK_UN)
        os.close(fd_db)
    for t in utas:
        t.join(timeout=5)
    rzsrc = open(os.path.join(ROOT, "rzstate.py")).read()
    check("flock .rz-db.lock DB/limitip/quota panel",
          tertahan and sorted(selesai) == ["db", "limit", "quota"]
          and st_db.get_account("vless", "lock01") is not None
          and st_db.limit_ip_get("lock01") == 3
          and st_db.quota_list().get("lock01") == 10
          and rzsrc.count("with self._db_locked():") >= 6)


def test_dnstt_gate():
    """Gerbang DNSTT DeemXray v1.3.23: dnstt_domain hanya terisi
    bila pasangan -dnstt-domain/-dnstt-forward :5353 ada di unit
    DAN inbound vless-dnstt ada di config Xray. Fallback file
    dnstt-domain saja / forward tanpa inbound tidak menampilkan
    output VLESS maupun domain di halaman SlowDNS."""
    tmp = tempfile.mkdtemp(prefix="rz-dnstt-gate-")
    st = make_state(tmp)
    unit = os.path.join(tmp, "systemd", "slowdns-1ftunnel.service")
    cfg_path = os.path.join(tmp, "config.json")
    cfg_asli = open(cfg_path).read()
    acc = {"proto": "vless", "user": "gate01",
           "id": "11111111-2222-3333-4444-555555555555",
           "exp": "2027-01-01"}
    awal = ("[Service]\nExecStart=/bin/true "
            "-hc-domain slow.id.contoh.web.id "
            "-hc-forward 127.0.0.1:5301 "
            "-xray-domain x1ft-id.contoh.web.id ")
    ssh = "-dnstt-forward x ns1ft-id.contoh.web.id 127.0.0.1:2222 "
    dnstt_pair = ("-dnstt-domain dnstt.id.contoh.web.id "
                  "-dnstt-forward 127.0.0.1:5353 ")
    surya_pair = ("-dnstt-domain surya.id.contoh.web.id "
                  "-dnstt-forward 127.0.0.1:5302")

    def tulis_unit(isi):
        open(unit, "w").write(awal + isi + "\n")

    def seksi_dnstt():
        return dict(st.output_sections(acc)).get("◇ DNSTT DeemXray", "")

    # 1. DNSTT dulu, Surya sesudah + inbound ada: tampil, domain
    # tidak tertukar Surya, format link tetap CAA/MTU 1200.
    tulis_unit(dnstt_pair + ssh + surya_pair)
    sd = st.slowdns_info()
    isi = seksi_dnstt()
    check("DNSTT tampil: pasangan :5353 + inbound ada (DNSTT dulu)",
          sd["dnstt_domain"] == "dnstt.id.contoh.web.id"
          and sd["surya_domain"] == "surya.id.contoh.web.id"
          and "domain=dnstt.id.contoh.web.id" in isi
          and "qtype=CAA" in isi and "MTU      : 1200" in isi)
    # 2. Surya dulu, DNSTT sesudah: tetap tidak tertukar.
    tulis_unit(surya_pair + " " + ssh + dnstt_pair)
    sd = st.slowdns_info()
    check("DNSTT tampil: Surya dulu, DNSTT sesudah tidak tertukar",
          sd["dnstt_domain"] == "dnstt.id.contoh.web.id"
          and sd["surya_domain"] == "surya.id.contoh.web.id"
          and "domain=dnstt.id.contoh.web.id" in seksi_dnstt())
    # 3. Urutan flag dalam pasangan dibalik (forward dulu):
    # pasangan tetap benar, tidak silang ke pasangan sebelah.
    tulis_unit("-dnstt-forward 127.0.0.1:5353 "
               "-dnstt-domain dnstt.id.contoh.web.id "
               "-dnstt-forward 127.0.0.1:5302 "
               "-dnstt-domain surya.id.contoh.web.id " + ssh)
    sd = st.slowdns_info()
    check("DNSTT tampil: flag forward dulu dalam pasangan",
          sd["dnstt_domain"] == "dnstt.id.contoh.web.id"
          and sd["surya_domain"] == "surya.id.contoh.web.id")
    # 4. Forward :5353 ada tapi inbound vless-dnstt hilang
    # (kasus 233: 5353 tidak listen): kosong + tanpa seksi.
    tulis_unit(dnstt_pair + ssh + surya_pair)
    open(cfg_path, "w").write(
        cfg_asli.replace('"tag":"vless-dnstt"',
                         '"tag":"vless-dnstt-hilang"'))
    sd = st.slowdns_info()
    check("DNSTT sembunyi: inbound vless-dnstt hilang",
          sd["dnstt_domain"] == "" and not seksi_dnstt())
    # Halaman SlowDNS ikut gerbang: jelaskan belum lengkap,
    # domain basi tidak ditampilkan sebagai DNSTT/NS.
    os.environ["RZ_PANEL_MOCK"] = "1"
    import panel as panel_mod
    state_lama = panel_mod.STATE
    panel_mod.STATE = st
    try:
        halaman = []
        palsu = object.__new__(panel_mod.Handler)
        palsu.send_html = lambda body, **kw: halaman.append(body)
        panel_mod.Handler.slowdns_page(palsu)
    finally:
        panel_mod.STATE = state_lama
    check("halaman SlowDNS ikut gerbang DNSTT",
          halaman and "output DNSTT tidak ditampilkan" in halaman[0]
          and "NS dnstt.id.contoh.web.id" not in halaman[0])
    # Inbound kembali: tampil lagi.
    open(cfg_path, "w").write(cfg_asli)
    check("DNSTT tampil lagi sesudah inbound kembali",
          st.slowdns_info()["dnstt_domain"]
          == "dnstt.id.contoh.web.id" and bool(seksi_dnstt()))
    # 5. Fallback file saja: file dnstt-domain + inbound ada,
    # tapi unit tanpa pasangan :5353 (hanya Surya + pola SSH
    # lama): tidak tampil.
    tulis_unit("-dnstt-domain dnstt.id.contoh.web.id " + ssh
               + surya_pair)
    sd = st.slowdns_info()
    check("DNSTT sembunyi: file/domain tanpa forward :5353",
          os.path.isfile(os.path.join(tmp, "dnstt-domain"))
          and sd["dnstt_domain"] == "" and not seksi_dnstt()
          and sd["surya_domain"] == "surya.id.contoh.web.id")
    tulis_unit(ssh + surya_pair)
    check("DNSTT sembunyi: fallback file dnstt-domain saja",
          st.slowdns_info()["dnstt_domain"] == ""
          and not seksi_dnstt())




def test_maxdns():
    """MaxDNS Shadowsocks v1.3.30: output link persis + gerbang
    rantai lengkap, absen != BELUM LENGKAP retroaktif, edit
    nameserver MaxDNS, halaman SlowDNS, preflight penanda."""
    os.environ["RZ_PANEL_MOCK"] = "1"
    import panel as panel_mod
    import rzstate as rz_mod
    tmp = tempfile.mkdtemp(prefix="rz-maxdns-")
    st = make_state(tmp)
    ss = st.create_account("shadowsocks", "maxss01", 30, 2)
    unit = os.path.join(os.environ["RZ_SYSTEMD_DIR"],
                        "slowdns-1ftunnel.service")
    unit_asli = open(unit).read()
    sd = st.slowdns_info()
    secs = dict(st.output_sections(ss))
    link = ("maxdns://%s@id.contoh.web.id:53"
            "?domain=ns-max.id.contoh.web.id&mode=max"
            "&resolver=auto&proto=shadowsocks&password=%s"
            "&method=aes-128-gcm&addr=id.contoh.web.id&port=443"
            "&sni=id.contoh.web.id&path=%%2Fss-ws&net=ws&tls=1"
            "#maxss" % ("d" * 64, ss["id"]))
    check("keypair MaxDNS tidak merusak gerbang 1FTunnel",
          sd["x1ft_ready"] and sd["ns1ft_ready"])
    check("MaxDNS tampil: rantai lengkap, link persis format",
          sd["max_ready"] and sd["max_domain"]
          == "ns-max.id.contoh.web.id"
          and secs.get("◇ MaxDNS Shadowsocks") == link)
    vl = st.create_account("vless", "maxvl01", 30, 2)
    check("MaxDNS hanya Shadowsocks",
          not any("MaxDNS" in t for t, _ in st.output_sections(vl)))
    # Gerbang live panel ikut max_ready.
    state_lama = panel_mod.STATE
    panel_mod.STATE = st
    try:
        tampil, sembunyi = panel_mod.saring_output_live(
            st.output_sections(ss))
    finally:
        panel_mod.STATE = state_lama
    check("MaxDNS lolos gerbang output live mock",
          any("MaxDNS" in t for t, _ in tampil)
          and not any("MaxDNS" in t for t in sembunyi))
    # Halaman SlowDNS: nameserver + pubkey utuh + record NS.
    panel_mod.STATE = st
    try:
        halaman = []
        palsu = object.__new__(panel_mod.Handler)
        palsu.send_html = lambda body, **kw: halaman.append(body)
        panel_mod.Handler.slowdns_page(palsu, sid="tes-sid")
    finally:
        panel_mod.STATE = state_lama
    check("halaman SlowDNS MaxDNS ns+pubkey+record NS+edit",
          halaman and "ns-max.id.contoh.web.id" in halaman[0]
          and "d" * 64 in halaman[0]
          and "NS ns-max.id.contoh.web.id" in halaman[0]
          and 'name="maxdns"' in halaman[0])
    # max.pub hilang: tidak ready, output sembunyi.
    os.remove(os.path.join(tmp, "max.pub"))
    check("MaxDNS sembunyi: max.pub tidak terbaca",
          not st.slowdns_info()["max_ready"]
          and not any("MaxDNS" in t
                      for t, _ in st.output_sections(ss)))
    open(os.path.join(tmp, "max.pub"), "w").write("d" * 64 + "\n")
    # Pubkey bukan 64 hex: link tidak valid, sembunyi.
    open(os.path.join(tmp, "max.pub"), "w").write("bukan-hex\n")
    check("MaxDNS sembunyi: max.pub bukan 64 hex",
          not st.slowdns_info()["max_ready"]
          and not any("MaxDNS" in t
                      for t, _ in st.output_sections(ss)))
    open(os.path.join(tmp, "max.pub"), "w").write("d" * 64 + "\n")
    # Method bukan aes-128-gcm: sembunyi.
    method_lama = rz_mod.SS_METHOD
    rz_mod.SS_METHOD = "aes-256-gcm"
    try:
        tanpa_method = not any(
            "MaxDNS" in t for t, _ in st.output_sections(ss))
    finally:
        rz_mod.SS_METHOD = method_lama
    check("MaxDNS sembunyi: method bukan aes-128-gcm",
          tanpa_method and st.slowdns_info()["max_ready"])
    # Upstream salah: flag ada tapi rantai putus = BELUM LENGKAP.
    open(unit, "w").write(unit_asli.replace(
        "-max-upstream 127.0.0.1:443", "-max-upstream 127.0.0.1:80"))
    sd_putus = st.slowdns_info()
    _cat, belum_putus = panel_mod.cek_ns_aktual(
        "id.contoh.web.id", lambda *a: None, sd=sd_putus,
        ns_record={})
    check("MaxDNS flag ada upstream salah = belum lengkap",
          not sd_putus["max_ready"]
          and any("MaxDNS" in b for b in belum_putus)
          and not any("MaxDNS" in t
                      for t, _ in st.output_sections(ss)))
    # Edit nameserver MaxDNS: flag unit + state + output berubah.
    open(unit, "w").write(unit_asli)
    st.set_nameservers("", "", "", "", "",
                       "ns-max2.id.contoh.web.id")
    secs2 = dict(st.output_sections(ss))
    check("edit nameserver MaxDNS mengubah unit+output",
          "-max-domain ns-max2.id.contoh.web.id" in open(unit).read()
          and st._read("slowdns-max-domain")
          == "ns-max2.id.contoh.web.id"
          and "domain=ns-max2.id.contoh.web.id"
          in secs2.get("◇ MaxDNS Shadowsocks", ""))
    # Bahan lama tanpa flag MaxDNS: output sembunyi, TIDAK belum
    # lengkap retroaktif, edit ditolak sebelum mutasi.
    tanpa_max = re.sub(r" -max-domain \S+ -max-privkey-file \S+"
                       r" -max-upstream \S+", "", open(unit).read())
    open(unit, "w").write(tanpa_max)
    if os.path.isfile(os.path.join(tmp, "slowdns-max-domain")):
        os.remove(os.path.join(tmp, "slowdns-max-domain"))
    sd_lama = st.slowdns_info()
    _cat2, belum_lama = panel_mod.cek_ns_aktual(
        "id.contoh.web.id", lambda *a: None, sd=sd_lama,
        ns_record={})
    try:
        st.set_nameservers("", "", "", "", "",
                           "ns-max9.id.contoh.web.id")
        edit_tolak = False
    except StateError:
        edit_tolak = True
    check("MaxDNS absen bahan lama: sembunyi, bukan belum lengkap, "
          "edit ditolak tanpa mutasi",
          sd_lama["max_domain"] == "" and not sd_lama["max_ready"]
          and not any("MaxDNS" in b for b in belum_lama)
          and not any("MaxDNS" in t
                      for t, _ in st.output_sections(ss))
          and edit_tolak
          and st._read("slowdns-max-domain") == ""
          and "ns-max9" not in open(unit).read())
    # Preflight bahan: penanda -max-* wajib (bahan baru).
    repo = tempfile.mkdtemp()
    tulis_bahan_bagus(repo, panel_mod)
    lolos = panel_mod.preflight_bahan(repo) == []
    p_setup = os.path.join(repo, "setup.sh")
    open(p_setup, "w").write(open(p_setup).read().replace(
        "-max-domain ns-max.contoh ", ""))
    masalah = panel_mod.preflight_bahan(repo)
    check("preflight bahan wajib penanda MaxDNS",
          lolos and any("MaxDNS" in m for m in masalah))


def test_integrasi_audit():
    """Regresi integrasi audit instalasi ulang v1.3.27: kontrak
    routing panel<->setup, marker berjalan, watchdog pending,
    sinkron locked/expired/fan-out, gerbang *_ready, edit
    nameserver tanpa front/loopback, NS custom aktual, routing
    HAProxy/Nginx indentasi bebas + frontend target."""
    os.environ["RZ_PANEL_MOCK"] = "1"
    import panel as panel_mod

    # Preflight kontrak routing: default/restart tanpa penjaga
    # ditolak, komentar penjaga tidak cukup, --keep-bootstrap
    # diterima.
    def preflight_variant(ubah):
        repo = tempfile.mkdtemp()
        tulis_bahan_bagus(repo, panel_mod)
        p = os.path.join(repo, "setup.sh")
        isi = open(p).read()
        penjaga = ('if [ "${RZ_MODE_PANEL:-}" = "1" ]; then\n'
                   '  python3 apply-panel-routing.py '
                   '--keep-bootstrap\nfi\n')
        assert penjaga in isi
        open(p, "w").write(isi.replace(penjaga, ubah))
        return panel_mod.preflight_bahan(repo)

    m_default = preflight_variant(
        "python3 apply-panel-routing.py\n")
    m_komentar = preflight_variant(
        "# RZ_MODE_PANEL=1 penjaga\n"
        "python3 apply-panel-routing.py\n")
    m_keep = preflight_variant(
        "python3 apply-panel-routing.py --keep-bootstrap\n")
    m_restart = preflight_variant(
        "systemctl restart roodyzain-panel\n")
    check("preflight routing default/restart tanpa penjaga ditolak",
          any("RZ_MODE_PANEL" in x for x in m_default)
          and any("RZ_MODE_PANEL" in x for x in m_komentar)
          and any("RZ_MODE_PANEL" in x for x in m_restart)
          and m_keep == [])

    # Marker berjalan pulih hanya lewat jalur terkunci; marker
    # gagal + bahan tidak lengkap tetap jujur gagal.
    tmp = tempfile.mkdtemp(prefix="rz-marker-jalan-")
    st_m = make_state(tmp)
    hap = os.path.join(tmp, "haproxy.cfg")
    open(hap, "w").write("backend panel_backend\n")
    lama = (panel_mod.STATE, panel_mod.DATA_DIR,
            panel_mod.service_status, panel_mod._port_tcp_listen,
            panel_mod._https_panel_menjawab,
            panel_mod.cek_service_unit_ada,
            panel_mod._sertifikat_kedaluwarsa,
            panel_mod.menu_terminal_masih_ada,
            os.environ.get("RZ_HAPROXY_CFG"))
    panel_mod.STATE, panel_mod.DATA_DIR = st_m, tmp
    panel_mod._port_tcp_listen = lambda port: True
    panel_mod._https_panel_menjawab = lambda domain: True
    panel_mod.cek_service_unit_ada = lambda *a, **k: []
    panel_mod._sertifikat_kedaluwarsa = lambda: False
    panel_mod.menu_terminal_masih_ada = lambda root="/": []
    os.environ["RZ_HAPROXY_CFG"] = hap
    try:
        panel_mod.service_status = lambda svc: "active"
        panel_mod.tulis_marker_bahan("berjalan", "id.contoh.web.id")
        jalan_hidup = panel_mod.bahan_terinstall()
        marker_sebelum = json.load(
            open(panel_mod._marker_path()))["status"]
        panel_mod.perbaiki_marker_bahan(paksa=True)
        marker_sesudah = json.load(
            open(panel_mod._marker_path()))["status"]
        panel_mod.service_status = lambda svc: "inactive"
        panel_mod.tulis_marker_bahan("gagal", "id.contoh.web.id")
        gagal_mati = panel_mod.bahan_terinstall()
        panel_mod.perbaiki_marker_bahan(paksa=True)
        marker_gagal = json.load(
            open(panel_mod._marker_path()))["status"]
    finally:
        (panel_mod.STATE, panel_mod.DATA_DIR,
         panel_mod.service_status, panel_mod._port_tcp_listen,
         panel_mod._https_panel_menjawab,
         panel_mod.cek_service_unit_ada,
         panel_mod._sertifikat_kedaluwarsa,
         panel_mod.menu_terminal_masih_ada, hap_env) = lama
        if hap_env is None:
            os.environ.pop("RZ_HAPROXY_CFG", None)
        else:
            os.environ["RZ_HAPROXY_CFG"] = hap_env
    check("marker berjalan pulih terkunci, gagal tetap jujur",
          jalan_hidup is True and marker_sebelum == "berjalan"
          and marker_sesudah == "catatan"
          and gagal_mati is False and marker_gagal == "gagal")

    # Watchdog pending menolak mutasi + JOB.
    old_data, old_dry = panel_mod.DATA_DIR, panel_mod.DRY_RUN
    panel_mod.DATA_DIR = tempfile.mkdtemp()
    panel_mod.DRY_RUN = True
    try:
        panel_mod.tandai_watchdog_pending("uji")
        pending = panel_mod.watchdog_masih_pending()
        try:
            panel_mod.tolak_saat_instalasi("Buat akun")
            mutasi_tolak = False
        except StateError:
            mutasi_tolak = True
        try:
            panel_mod.JOB.start("Uji watchdog", lambda: "x")
            job_tolak = False
        except StateError:
            job_tolak = True
        os.remove(panel_mod._watchdog_pending_path("uji"))
        try:
            panel_mod.tolak_saat_instalasi("Buat akun")
            sesudah_bebas = True
        except StateError:
            sesudah_bebas = False
    finally:
        panel_mod.DATA_DIR, panel_mod.DRY_RUN = old_data, old_dry
    check("watchdog pending menolak mutasi + JOB",
          pending and mutasi_tolak and job_tolak and sesudah_bebas)

    # Sinkron locked/expired dibuang + fan-out hilang incomplete.
    st = make_state(tempfile.mkdtemp(prefix="rz-sync-lock-"))
    aktif = st.create_account("vless", "aktif01", 30, 2)
    kunci = st.create_account("vless", "kunci01", 30, 2)
    exp = st.create_account("vless", "exp01", 30, 2)
    st.block_user("kunci01")
    st._db_set_exp("vless", "exp01", "2020-01-01")
    rep = st.sync_accounts_to_config()
    cfg = open(os.path.join(st.dir, "config.json")).read()
    baris = "\n".join(panel_mod._baris_laporan_sinkron(rep))
    check("sinkron locked/expired tidak dihidupkan + dibuang",
          rep["skipped_locked"] == 1 and rep["removed_locked"] == 1
          and rep["skipped_expired"] == 1
          and rep["removed_expired"] == 1 and rep["complete"]
          and kunci["id"] not in cfg and exp["id"] not in cfg
          and cfg.count(aktif["id"]) == 9
          and "terkunci" in baris and "expired" in baris)
    open(os.path.join(st.dir, "config.json"), "w").write(
        cfg.replace('"tag":"vless-grpc"', '"tag":"vless-grpc-x"'))
    rep2 = st.sync_accounts_to_config()
    check("sinkron fan-out inbound hilang = incomplete",
          not rep2["complete"] and rep2["incomplete"]
          and any(isinstance(x, dict)
                  and x.get("inbound") == "vless-grpc"
                  for x in rep2["incomplete"]))

    # Output *_ready: loopback binary hilang = HC tidak tampil;
    # ns1ft tidak ditebak dari x1ft.
    st2 = make_state(tempfile.mkdtemp(prefix="rz-ready-"))
    acc = st2.create_account("vless", "ready01", 30, 2)
    sd_ok = st2.slowdns_info()
    hc_unit = os.path.join(os.environ["RZ_SYSTEMD_DIR"],
                           "slowdns-hc-loopback.service")
    open(hc_unit, "w").write(
        "[Service]\nExecStart=/tidak-ada/binary-hc server.key "
        "slow.id.contoh.web.id 127.0.0.1:2222\n")
    sd_rusak = st2.slowdns_info()
    judul = [t for t, _ in st2.output_sections(acc)]
    check("output HC digerbang hc_ready",
          sd_ok["hc_ready"] and not sd_rusak["hc_ready"]
          and "◇ SlowDNS HC" not in judul)
    front = os.path.join(os.environ["RZ_SYSTEMD_DIR"],
                         "slowdns-1ftunnel.service")
    isi_front = open(front).read().replace(
        "-dnstt-forward x ns1ft-id.contoh.web.id "
        "127.0.0.1:2222 ", "")
    open(front, "w").write(isi_front)
    ns_state = os.path.join(st2.dir, "slowdns-ns1ft-domain")
    if os.path.isfile(ns_state):
        os.remove(ns_state)
    check("ns1ft aktual tidak ditebak dari x1ft",
          st2.slowdns_info()["ns1ft_domain_actual"] == "")

    # Edit nameserver tanpa front / HC tanpa loopback ditolak
    # sebelum mutasi.
    st3 = make_state(tempfile.mkdtemp(prefix="rz-ns-front-"))
    os.remove(os.path.join(os.environ["RZ_SYSTEMD_DIR"],
                           "slowdns-1ftunnel.service"))
    try:
        st3.set_nameservers("slow9.id.contoh.web.id", "", "", "")
        front_tolak = False
    except StateError:
        front_tolak = True
    st4 = make_state(tempfile.mkdtemp(prefix="rz-ns-hc-"))
    os.remove(os.path.join(os.environ["RZ_SYSTEMD_DIR"],
                           "slowdns-hc-loopback.service"))
    try:
        st4.set_nameservers("slow9.id.contoh.web.id", "", "", "")
        hc_tolak = False
    except StateError:
        hc_tolak = True
    check("edit nameserver tanpa front/loopback HC ditolak",
          front_tolak and hc_tolak
          and st3._read("slowdns-domain") == "slow.id.contoh.web.id"
          and st4._read("slowdns-domain") == "slow.id.contoh.web.id")

    # NS custom aktual yang dicek, bukan turunan domain.
    sd_custom = {
        "hc_domain_actual": "hc.custom.contoh.id",
        "hc_pubkey": "b" * 64, "hc_loopback": False,
        "hc_ready": False,
        "x1ft_domain_actual": "x1.custom.contoh.id",
        "x1ft_ready": True,
        "ns1ft_domain_actual": "ns1.custom.contoh.id",
        "dnstt_domain_actual": "dn.custom.contoh.id",
        "dnstt_ready": True,
        "surya_domain_actual": "su.custom.contoh.id",
        "surya_pubkey": "c" * 64, "surya_loopback": False,
        "surya_ready": False}
    logs = []
    catatan, belum = panel_mod.cek_ns_aktual(
        "id.contoh.web.id", logs.append, sd=sd_custom,
        ns_record={"hc.custom.contoh.id": set(),
                   "x1.custom.contoh.id": {"id.contoh.web.id"},
                   "ns1.custom.contoh.id": {"id.contoh.web.id"},
                   "dn.custom.contoh.id": {"id.contoh.web.id"}})
    old_state = panel_mod.STATE
    panel_mod.STATE = st4
    try:
        catatan_awal = panel_mod.cek_siap_install(
            "id.contoh.web.id", logs.append,
            ip_publik="203.0.113.10",
            record=({"203.0.113.10"}, False),
            bebas_disk=5_000_000_000, sd=sd_custom,
            ns_record={"hc.custom.contoh.id": set(),
                       "x1.custom.contoh.id": {"id.contoh.web.id"},
                       "ns1.custom.contoh.id": {"id.contoh.web.id"},
                       "dn.custom.contoh.id": {"id.contoh.web.id"}})
    finally:
        panel_mod.STATE = old_state
    check("cek NS nameserver custom aktual",
          any("loopback SlowDNS HC" in c for c in belum)
          and any("hc.custom.contoh.id" in c for c in catatan)
          and any("hc.custom.contoh.id" in c
                  for c in catatan_awal)
          and not any("slow.id.contoh.web.id" in c
                      for c in catatan + catatan_awal))

    # Routing mock: frontend target, indentasi bebas, komentar
    # tidak dihitung, proxy_pass benar, idempoten, typo argumen.
    rdir = tempfile.mkdtemp(prefix="rz-routing-")
    fakebin = os.path.join(rdir, "bin")
    os.makedirs(fakebin)
    for nama in ("systemctl", "nginx", "haproxy"):
        p = os.path.join(fakebin, nama)
        open(p, "w").write("#!/bin/sh\nexit 0\n")
        os.chmod(p, 0o755)
    hap = os.path.join(rdir, "haproxy.cfg")
    ng = os.path.join(rdir, "xray.conf")
    envf = os.path.join(rdir, "panel.env")
    open(hap, "w").write(
        "# default_backend komentar\n"
        "frontend lain\n    bind *:8080\n"
        "    default_backend backend_lain\n"
        "frontend rz_frontend\n    bind *:443\n"
        "        default_backend nginx_backend\n"
        "backend backend_lain\n    server a 127.0.0.1:1\n"
        "backend nginx_backend\n    server b 127.0.0.1:18080\n"
        "# acl is_panel path_beg /panel\n"
        "backend panel_backend\n    server lama 127.0.0.1:9999\n")
    open(ng, "w").write(
        "server {\n  listen 18080;\n"
        "  # location /panel/ { proxy_pass "
        "http://127.0.0.1:9999; }\n"
        "        location /panel/ {\n"
        "            proxy_pass http://127.0.0.1:9999;\n"
        "        }\n"
        "  location / {\n      return 404;\n  }\n}\n"
        "server {\n\tlisten 1010;\n"
        "\tlocation / { return 404; }\n}\n")
    open(envf, "w").write("RZ_PANEL_BIND=0.0.0.0\n"
                          "RZ_PANEL_PORT=3000\n")
    renv = dict(os.environ,
                PATH=fakebin + ":" + os.environ["PATH"],
                RZ_HAPROXY_CFG=hap, RZ_NGINX_CFG=ng,
                RZ_PANEL_ENV=envf)
    renv.pop("RZ_PANEL_PORT", None)
    routing_py = os.path.join(ROOT, "apply-panel-routing.py")
    r1 = subprocess.run([sys.executable, routing_py,
                         "--keep-bootstrap"],
                        env=renv, capture_output=True, text=True)
    hap1, ng1 = open(hap).read(), open(ng).read()
    r2 = subprocess.run([sys.executable, routing_py,
                         "--keep-bootstrap"],
                        env=renv, capture_output=True, text=True)
    r3 = subprocess.run([sys.executable, routing_py,
                         "--keep-bootstap"],
                        env=renv, capture_output=True, text=True)
    check("routing frontend target + indentasi + idempoten",
          r1.returncode == 0 and r2.returncode == 0
          and open(hap).read() == hap1 and open(ng).read() == ng1
          and hap1.index("frontend rz_frontend")
          < hap1.index("\n        acl is_panel")
          and "server rz_panel 127.0.0.1:3000" in hap1
          and ng1.count("proxy_pass http://127.0.0.1:3000;") == 2
          and "RZ_PANEL_BIND=0.0.0.0" in open(envf).read()
          and r3.returncode == 2)

    # KillMode unit + kontrak env panel<->setup.
    unit = open(os.path.join(ROOT, "roodyzain-panel.service")).read()
    sh = open(os.path.join(ROOT, "install-panel.sh")).read()
    src = open(os.path.join(ROOT, "panel.py")).read()
    setup_terminal = os.path.join(
        os.path.dirname(ROOT), "roodyzain-vpn", "setup.sh")
    kontrak_setup = True
    if os.path.isfile(setup_terminal):
        isi_setup = open(setup_terminal).read()
        kontrak_setup = (
            'RZ_MODE_PANEL:-}" = "1"' in isi_setup
            and "RZ_PANEL_ROUTING_AKHIR" in isi_setup
            and "apply-panel-routing.py --keep-bootstrap"
            in isi_setup
            and "systemctl restart roodyzain-panel"
            not in isi_setup)
    check("KillMode=process + kontrak RZ_MODE_PANEL",
          "KillMode=process" in unit
          and "KillMode=process" in sh
          and panel_mod.isi_unit_panel(
              "[Service]\nKillMode=control-group\n"
              "ExecStart=/opt/roodyzain-panel/panel.py\n",
              "/tmp/app", "/tmp/etc").count("KillMode=process")
          == 1
          and 'kunci == "RZ_PANEL_ROUTING_AKHIR"' in src
          and kontrak_setup)


def test_audit_128():
    """Regresi audit v1.3.28: flock -o/run_pg cucu, watchdog
    token/spawn, cookie loopback, preflight per file, routing
    header/exact/flock/exception, cache live, login rate-limit,
    prune aktif, marker/log bool, A mismatch, reconcile."""
    import importlib.util as _ilu
    os.environ["RZ_PANEL_MOCK"] = "1"
    import panel as panel_mod
    src = open(os.path.join(ROOT, "panel.py")).read()
    rsrc = open(os.path.join(ROOT, "apply-panel-routing.py")).read()
    spec = _ilu.spec_from_file_location(
        "apply_routing128",
        os.path.join(ROOT, "apply-panel-routing.py"))
    routing = _ilu.module_from_spec(spec)
    spec.loader.exec_module(routing)

    # run_pg: cucu setsid memegang pipe, anak exit -> timeout
    # tetap, tidak menunggu EOF cucu (sleep 6).
    mulai = time.time()
    try:
        panel_mod.run_pg(
            [sys.executable, "-c",
             "import subprocess,sys; "
             "subprocess.Popen([sys.executable,'-c',"
             "'import time; time.sleep(6)'], "
             "start_new_session=True); print('hi', flush=True)"],
            timeout=1)
        cucu_timeout = False
    except subprocess.TimeoutExpired:
        cucu_timeout = True
    check("flock setup -o + run_pg tidak tunggu EOF cucu",
          '"flock", "-n", "-o", "-E", "99"' in src
          and "keluar_pada" in src and cucu_timeout
          and time.time() - mulai < 4)

    # Pending per jenis/token + script watchdog unik/timeout.
    old_data = panel_mod.DATA_DIR
    panel_mod.DATA_DIR = tempfile.mkdtemp(prefix="rz-wd128-")
    try:
        tok_r = panel_mod.tandai_watchdog_pending("restart-panel")
        tok_u = panel_mod.tandai_watchdog_pending("update-panel")
        salah = panel_mod.hapus_watchdog_pending(
            "restart-panel", "token-salah")
        benar = panel_mod.hapus_watchdog_pending(
            "restart-panel", tok_r)
        masih = panel_mod.watchdog_masih_pending()
        wd1 = panel_mod.jadwal_restart_panel(jalankan=False)
        wd2 = panel_mod.jadwal_restart_panel(jalankan=False)
        isi_wd = open(wd1).read()
        wd_ok = (tok_r and tok_u and tok_r != tok_u
                 and not salah and benar and masih
                 and wd1 != wd2
                 and subprocess.run(["bash", "-n", wd1]).returncode == 0
                 and "timeout 120 systemctl restart" in isi_wd
                 and "ambil_maint" in isi_wd
                 and "hapus_pending" in isi_wd
                 and "watchdog.log" in isi_wd
                 and "rm -f" not in isi_wd.split("ambil_maint")[0]
                 .split("perpanjang_pending")[0])
    finally:
        panel_mod.DATA_DIR = old_data
    check("watchdog pending per jenis/token + script unik",
          wd_ok)
    check("watchdog spawn dicek + update rollback saat spawn gagal",
          "_spawn_watchdog" in src
          and "exited dini" in src
          and "fallback" in src
          and "Watchdog rollback update gagal dijalankan" in src
          and "apply-panel-routing.py" in src
          and "--no-restart" in src
          and "rollback update gagal, " in src
          and src.index("jadwal_restart_panel()")
          < src.index("maint_release()", src.index(
              "Pending + spawn watchdog SEBELUM maint dilepas")))

    # Cookie Secure hanya https + loopback.
    def handler(ip, proto):
        h = object.__new__(panel_mod.Handler)
        h.client_address = (ip, 12345)
        h.headers = {"X-Forwarded-Proto": proto}
        return h
    check("cookie Secure hanya proto https + client loopback",
          handler("203.0.113.9", "https")._cookie_secure() == ""
          and handler("127.0.0.1", "https")._cookie_secure()
          == "; Secure"
          and handler("127.0.0.1", "http")._cookie_secure() == ""
          and handler("::1", "https")._cookie_secure()
          == "; Secure")

    # Preflight per file: penjaga di file lain tidak cukup;
    # restart dengan penjaga di file sama diterima.
    def variant128(ubah, file_lain=""):
        repo = tempfile.mkdtemp()
        tulis_bahan_bagus(repo, panel_mod)
        pth = os.path.join(repo, "setup.sh")
        isi = open(pth).read()
        penjaga = ('if [ "${RZ_MODE_PANEL:-}" = "1" ]; then\n'
                   '  python3 apply-panel-routing.py '
                   '--keep-bootstrap\nfi\n')
        open(pth, "w").write(isi.replace(penjaga, ubah))
        if file_lain:
            open(os.path.join(repo, "lain.sh"), "w").write(file_lain)
        return panel_mod.preflight_bahan(repo)
    m_lain = variant128(
        "python3 apply-panel-routing.py\n"
        "systemctl restart roodyzain-panel\n",
        file_lain='[ "${RZ_MODE_PANEL:-}" = "1" ]\n')
    m_sama = variant128(
        'if [ "${RZ_MODE_PANEL:-}" != "1" ]; then\n'
        "  systemctl restart roodyzain-panel\nfi\n")
    check("preflight kontrak routing penjaga per file",
          any("file yang sama" in x for x in m_lain)
          and m_sama == [])

    # Routing mock: header HAProxy ssl_fc/src, nginx exact 301
    # + header, idempoten.
    rdir = tempfile.mkdtemp(prefix="rz-routing128-")
    fakebin = os.path.join(rdir, "bin")
    os.makedirs(fakebin)
    for nama in ("systemctl", "nginx", "haproxy"):
        pth = os.path.join(fakebin, nama)
        open(pth, "w").write("#!/bin/sh\nexit 0\n")
        os.chmod(pth, 0o755)
    hap = os.path.join(rdir, "haproxy.cfg")
    ng = os.path.join(rdir, "xray.conf")
    envf = os.path.join(rdir, "panel.env")
    open(hap, "w").write(
        "frontend rz_frontend\n    bind *:443\n"
        "    http-request set-header X-Forwarded-Proto palsu\n"
        "    default_backend nginx_backend\n"
        "backend nginx_backend\n    server b 127.0.0.1:18080\n")
    open(ng, "w").write(
        "server {\n  listen 18080;\n"
        "  location = /panel { return 302 /salah/; }\n"
        "  location / {\n      return 404;\n  }\n}\n")
    open(envf, "w").write("RZ_PANEL_BIND=0.0.0.0\n"
                          "RZ_PANEL_PORT=3000\n")
    renv = dict(os.environ,
                PATH=fakebin + ":" + os.environ["PATH"],
                RZ_HAPROXY_CFG=hap, RZ_NGINX_CFG=ng,
                RZ_PANEL_ENV=envf,
                RZ_PANEL_ROUTING_LOCK=os.path.join(rdir, "r.lock"))
    renv.pop("RZ_PANEL_PORT", None)
    routing_py = os.path.join(ROOT, "apply-panel-routing.py")
    r1 = subprocess.run([sys.executable, routing_py,
                         "--keep-bootstrap"],
                        env=renv, capture_output=True, text=True)
    hap1, ng1 = open(hap).read(), open(ng).read()
    r2 = subprocess.run([sys.executable, routing_py,
                         "--keep-bootstrap"],
                        env=renv, capture_output=True, text=True)
    check("routing header ssl_fc/src + nginx =/panel 301 idempoten",
          r1.returncode == 0 and r2.returncode == 0
          and open(hap).read() == hap1 and open(ng).read() == ng1
          and "X-Forwarded-Proto https if { ssl_fc }" in hap1
          and "X-Forwarded-Proto http if !{ ssl_fc }" in hap1
          and "X-Real-IP %[src]" in hap1 and "palsu" not in hap1
          and ng1.count("location = /panel {") == 1
          and "return 301 /panel/;" in ng1
          and "X-Forwarded-Proto https;" in ng1
          and "X-Real-IP $remote_addr;" in ng1)
    check("timeout routing 300 + flock routing sendiri",
          src.count("timeout=300") >= 2
          and "_ambil_lock_routing" in rsrc
          and "LOCK_EX" in rsrc and "_rollback_copy" in rsrc)

    # Exception apply_* tetap rollback snapshot.
    routing.CFG, routing.NGINX_CFG = hap, ng
    routing.ENV_FILE = envf
    os.environ["RZ_PANEL_ROUTING_LOCK"] = os.path.join(
        rdir, "r2.lock")
    hap_asli, ng_asli = open(hap).read(), open(ng).read()
    def apply_nginx_rusak(port):
        open(ng, "w").write("rusak\n")
        return 0
    def apply_hap_boom(port):
        raise RuntimeError("boom")
    routing.apply_haproxy_panel = apply_hap_boom
    routing.apply_nginx_panel = apply_nginx_rusak
    try:
        rc_exc = routing.main(["--keep-bootstrap"])
    finally:
        os.environ.pop("RZ_PANEL_ROUTING_LOCK", None)
    check("routing exception apply tetap rollback snapshot",
          rc_exc == 1 and open(ng).read() == ng_asli
          and open(hap).read() == hap_asli)

    # Record A mismatch terdeteksi sederhana.
    ipfile = os.path.join(rdir, "server-ip")
    open(ipfile, "w").write("203.0.113.10\n")
    os.environ["RZ_XRAY_SERVER_IP_FILE"] = ipfile
    asli_gh = routing.socket.gethostbyname_ex
    try:
        routing.socket.gethostbyname_ex = (
            lambda d: (d, [], ["198.51.100.7"]))
        mismatch = routing._record_a_mismatch("id.contoh.web.id")
        routing.socket.gethostbyname_ex = (
            lambda d: (d, [], ["203.0.113.10"]))
        cocok = routing._record_a_mismatch("id.contoh.web.id")
    finally:
        routing.socket.gethostbyname_ex = asli_gh
        os.environ.pop("RZ_XRAY_SERVER_IP_FILE", None)
    check("record A mismatch terdeteksi, cocok tidak",
          mismatch is True and cocok is False
          and "record A" in rsrc and "TIDAK " in rsrc)

    # Cache live 45 detik + skip saat JOB + login tanpa cek.
    old_data, old_cek = panel_mod.DATA_DIR, \
        panel_mod._bahan_lengkap_live_cek
    panel_mod.DATA_DIR = tempfile.mkdtemp(prefix="rz-cache128-")
    hitung = []
    panel_mod._bahan_lengkap_live_cek = (
        lambda: hitung.append(1) or True)
    try:
        panel_mod.tulis_marker_bahan("belum_lengkap",
                                     "id.contoh.web.id")
        a = panel_mod._bahan_lengkap_live()
        b = panel_mod._bahan_lengkap_live()
        cache_ok = a and b and len(hitung) == 1
        panel_mod.JOB.running = True
        try:
            skip = panel_mod.bahan_terinstall()
            heal_waktu = panel_mod._HEAL_TERAKHIR["waktu"]
            panel_mod.perbaiki_marker_bahan(paksa=True)
            throttle_ok = (panel_mod._HEAL_TERAKHIR["waktu"]
                           == heal_waktu)
        finally:
            panel_mod.JOB.running = False
    finally:
        panel_mod.DATA_DIR = old_data
        panel_mod._bahan_lengkap_live_cek = old_cek
        panel_mod._reset_cache_bahan_live()
    check("cache bahan live + skip JOB/login + throttle heal",
          cache_ok and skip is False and throttle_ok
          and len(hitung) == 1
          and "tanpa_cek_bahan=True" in src)

    # Marker/persist bool + Installer.log tidak melempar.
    berkas = os.path.join(tempfile.mkdtemp(), "berkas")
    open(berkas, "w").write("x")
    old_data = panel_mod.DATA_DIR
    panel_mod.DATA_DIR = berkas
    try:
        marker_gagal = panel_mod.tulis_marker_bahan(
            "belum_lengkap", "id.contoh.web.id")
        inst = object.__new__(panel_mod.Installer)
        inst.domain = "id.contoh.web.id"
        persist_gagal = inst._persist("gagal", False)
        inst.log_path = os.path.join(berkas, "installer.log")
        inst._log_bytes, inst._log_penuh = 0, False
        inst.log("halo")  # tidak boleh melempar
        log_ok = True
    finally:
        panel_mod.DATA_DIR = old_data
    check("marker/persist bool + log installer aman OSError",
          marker_gagal is False and persist_gagal is False
          and log_ok and "marker bahan gagal ditulis" in src)

    # Login: percobaan tercatat sebelum PBKDF2.
    terlihat = []
    asli_check = panel_mod.check_password
    panel_mod.check_password = lambda pw: (
        terlihat.append(len(panel_mod.LOGIN_FAILS.get(
            "203.0.113.9", []))) or False)
    panel_mod.LOGIN_FAILS.pop("203.0.113.9", None)
    try:
        h = handler("203.0.113.9", "http")
        h.headers = {}
        h.login_page = lambda error="": error
        hasil_login = h.login_submit({"password": "salah"})
    finally:
        panel_mod.check_password = asli_check
        panel_mod.LOGIN_FAILS.pop("203.0.113.9", None)
    check("rate-limit login catat sebelum PBKDF2 + semaphore 2",
          terlihat == [1] and hasil_login == "Password salah."
          and "BoundedSemaphore(2)" in src)

    # Prune backup kecualikan aktif walau terlama.
    bdir = tempfile.mkdtemp(prefix="rz-prune128-")
    old_backup = os.environ.get("RZ_BACKUP_DIR")
    os.environ["RZ_BACKUP_DIR"] = bdir
    try:
        for nama in ("roodyzain-backup-sebelum-install-20200101"
                     "-000000.tar.gz",
                     "roodyzain-backup-sebelum-install-20260101"
                     "-000000.tar.gz",
                     "roodyzain-backup-sebelum-install-20260102"
                     "-000000.tar.gz",
                     "roodyzain-backup-sebelum-install-20260103"
                     "-000000.tar.gz"):
            open(os.path.join(bdir, nama), "w").write("x")
        aktif = os.path.join(
            bdir, "roodyzain-backup-sebelum-install-20200101"
                  "-000000.tar.gz")
        panel_mod._prune_snapshot(
            "roodyzain-backup-sebelum-install-", aktif=aktif)
        sisa = sorted(os.listdir(bdir))
    finally:
        if old_backup is None:
            os.environ.pop("RZ_BACKUP_DIR", None)
        else:
            os.environ["RZ_BACKUP_DIR"] = old_backup
    check("prune backup kecualikan backup aktif",
          os.path.basename(aktif) in sisa and len(sisa) == 3)

    check("setup rc!=0 pulihkan DB+sinkron sebelum routing",
          "[BELUM LENGKAP] Sinkron akun sesudah" in src
          and src.index("Pulihkan DB sesudah")
          < src.index('self._routing(keep_bootstrap=True)'))
    check("DNSTT actual + reconcile marker berjalan",
          'dnstt_domain_actual' in src
          and "def reconcile_marker_berjalan" in src
          and "reconcile_marker_berjalan," in src)


def test_audit_132():
    """Regresi v1.3.32: race marker/bootstrap, watchdog spawn,
    banner revalidasi, restore keypair, flag komentar, renew
    trial, downgrade update."""
    import io as _io
    import tarfile as _tf
    os.environ["RZ_PANEL_MOCK"] = "1"
    import panel as panel_mod
    src = open(os.path.join(ROOT, "panel.py")).read()
    routing_src = open(os.path.join(
        ROOT, "apply-panel-routing.py")).read()
    check("heal marker routing+restart, spawn gagal belum_lengkap",
          "_routing_no_restart()" in src
          and "heal marker: spawn watchdog restart gagal" in src
          and "gagal dijalankan — panel " in src
          and "Watchdog restart panel exited dini" in routing_src)
    check("spawn watchdog exited dini = False, jalan = True",
          panel_mod._spawn_watchdog(
              ["bash", "-c", "exit 1"], "uji") is False
          and panel_mod._spawn_watchdog(
              ["bash", "-c", "sleep 1"], "uji") is True)
    baris = ["BELUM AKTIF — pasang belakangan:",
             "  ✗ Routing panel (/panel/)",
             "      cara", "  ✗ Record NS SlowDNS/DNSTT",
             "  ✗ SlowDNS HC (loopback 127.0.0.1:5301)",
             "  ✗ WARP belum aktif lagi",
             "  Port yang dipakai:"]
    nama = panel_mod._nama_belum_setup(baris)
    sisa = panel_mod._revalidasi_belum_setup(
        nama, {"hc_ready": True}, routing_ok=True)
    check("banner setup direvalidasi, yang tidak terbukti tetap",
          nama == ["Routing panel (/panel/)",
                   "Record NS SlowDNS/DNSTT",
                   "SlowDNS HC (loopback 127.0.0.1:5301)",
                   "WARP belum aktif lagi"]
          and sisa == ["WARP belum aktif lagi"])
    check("versi tuple format + downgrade ditolak di update",
          panel_mod._versi_tuple("1.3.32") == (1, 3, 32)
          and panel_mod._versi_tuple("v1.3") is None
          and "Downgrade panel ditolak" in src
          and "_tukar_dir(_real_dir, staging)" in src)
    # Flag hanya ExecStart, komentar tidak dihitung.
    tmp = tempfile.mkdtemp(prefix="rz-132-")
    st = make_state(tmp)
    unit = os.path.join(tmp, "systemd", "slowdns-1ftunnel.service")
    isi = open(unit).read()
    open(unit, "w").write(
        "# -xray-domain jahat.contoh.web.id -hc-forward 127.0.0.1:9999\n"
        + isi.replace("-hc-forward 127.0.0.1:5301", ""))
    sd = st.slowdns_info()
    check("flag komentar unit tidak membuat ready",
          sd["x1ft_domain"] == "x1ft-id.contoh.web.id"
          and not sd["hc_ready"] and sd["ns1ft_ready"])
    # Renew trial: epoch lama dibuang.
    st.create_account("vless", "trialrenew", 1, 0)
    os.makedirs(os.path.join(tmp, "vless"), exist_ok=True)
    open(os.path.join(tmp, "vless", ".trial.db"), "w").write(
        "### trialrenew 1000000000 x\n")
    st.renew_account("vless", "trialrenew", 30)
    check("renew trial buang epoch lama",
          "trialrenew" not in open(
              os.path.join(tmp, "vless", ".trial.db")).read())
    # Backup keypair + telegram tanpa private key.
    kdir = tempfile.mkdtemp(prefix="rz-keypair-")
    for nama_f in ("server.key", "server.pub", "max.key", "max.pub"):
        open(os.path.join(kdir, nama_f), "w").write("dummy-" + nama_f)
    os.environ["RZ_PANEL_KEYPAIR_DIRS"] = kdir
    try:
        data = panel_mod.backup_bytes()
        data_tg = panel_mod.backup_bytes(sertakan_kunci=False)
    finally:
        os.environ.pop("RZ_PANEL_KEYPAIR_DIRS", None)
    with _tf.open(fileobj=_io.BytesIO(data)) as tf:
        anggota = {m.name: m for m in tf.getmembers()}
    with _tf.open(fileobj=_io.BytesIO(data_tg)) as tf:
        anggota_tg = [m.name for m in tf.getmembers()]
    arc = kdir.lstrip("/") + "/server.key"
    check("backup ikut keypair 600, telegram tanpa .key",
          arc in anggota and anggota[arc].mode == 0o600
          and not any(n.endswith(".key") for n in anggota_tg))
    # Restore keypair 600 + DB sisa merge dibersihkan.
    root = tempfile.mkdtemp(prefix="rz-restore132-")
    os.makedirs(os.path.join(root, "etc/xray/vless"))
    open(os.path.join(root, "etc/xray/vless/.vless.db"),
         "w").write("### terhapus 2099-01-01 x\n")
    tar_path = os.path.join(root, "backup.tar.gz")
    with _tf.open(tar_path, "w:gz") as tf:
        for nama_f, isi_f in (
                ("etc/xray/domain", "id.contoh.web.id\n"),
                ("root/slowdns-1ftunnel/server.key", "dummy-key"),
                ("root/slowdns-1ftunnel/server.pub", "a" * 64)):
            ti = _tf.TarInfo(nama_f)
            b = isi_f.encode()
            ti.size = len(b)
            ti.mode = 0o644
            tf.addfile(ti, _io.BytesIO(b))
    out = panel_mod.restore_backup_file(
        tar_path, root=root, routing=False,
        sync_fn=lambda: {"complete": True, "xray_active": True})
    key_path = os.path.join(
        root, "root/slowdns-1ftunnel/server.key")
    check("restore keypair 600 + DB terhapus tidak hidup lagi",
          os.path.isfile(key_path)
          and (os.stat(key_path).st_mode & 0o777) == 0o600
          and not os.path.exists(
              os.path.join(root, "etc/xray/vless/.vless.db"))
          and "keypair SlowDNS" in out)


def test_audit_134():
    """Audit instalasi ulang v1.3.34: pin SHA core, client yatim
    restore parsial, banner domain2 basi, alias DNSTT standar,
    Edit Nameserver ExecStart saja + alias tidak ditimpa,
    backup Telegram restore tidak BELUM LENGKAP."""
    import io as _io
    import tarfile as _tf
    os.environ["RZ_PANEL_MOCK"] = "1"
    import panel as panel_mod
    src = open(os.path.join(ROOT, "panel.py")).read()
    sh = open(os.path.join(ROOT, "install-panel.sh")).read()

    # Pin core asli + preflight menolak bundel core dummy walau
    # SHA 64-hex-nya tertulis di bahan.
    pin_asli = ("d88491a13c49aa8a9c661c7232bc90de01777568"
                "4d0f32ef56822a9a5c02c778")
    repo = tempfile.mkdtemp(prefix="rz-bahan134-")
    tulis_bahan_bagus(repo, panel_mod)
    check("preflight bahan bagus lolos (pin dummy tes)",
          panel_mod.preflight_bahan(repo) == [])
    panel_mod.SHA_CORE_XRAY = pin_asli
    masalah = panel_mod.preflight_bahan(repo)
    check("preflight pin core d88491a1 menolak core lain",
          any("core Xray" in m and "d88491a1" in m
              for m in masalah))
    # vmess-dnstt generik ditolak, gantinya alias VLESS.
    panel_mod.SHA_CORE_XRAY = _hl.sha256(
        b"dummy-xray-dnstt").hexdigest()
    cfg_bahan = open(os.path.join(repo, "config.json")).read()
    open(os.path.join(repo, "config.json"), "w").write(
        cfg_bahan.replace(
            '"inbounds":[',
            '"inbounds":[{"tag":"vmess-dnstt","settings":'
            '{"clients":[\n  // __RZ_CLIENTS__\n]}},', 1))
    masalah = panel_mod.preflight_bahan(repo)
    check("preflight tolak vmess-dnstt generik",
          any("vmess-dnstt" in m for m in masalah))
    panel_mod.SHA_CORE_XRAY = pin_asli

    # Verifikasi core terpasang dari unit xray.service.
    tmp = tempfile.mkdtemp(prefix="rz-core134-")
    binary = os.path.join(tmp, "xray.bin")
    open(binary, "wb").write(b"core-dummy")
    open(os.path.join(tmp, "xray.service"), "w").write(
        "[Service]\nExecStart=%s run -c /etc/xray/config.json\n"
        % binary)
    sha_dummy = _hl.sha256(b"core-dummy").hexdigest()
    check("core terpasang terverifikasi SHA ExecStart",
          panel_mod._masalah_core_terpasang(
              unit_dirs=(tmp,), sha_wajib=sha_dummy) == ""
          and "bukan core sendiri 26.12.22" in panel_mod._masalah_core_terpasang(
              unit_dirs=(tmp,))
          and "tidak ditemukan" in panel_mod._masalah_core_terpasang(
              unit_dirs=(os.path.join(tmp, "kosong"),)))

    # Client yatim (restore parsial tanpa config.json): akun
    # terhapus tidak ada di DB, client-nya wajib dibuang sinkron.
    tmp2 = tempfile.mkdtemp(prefix="rz-yatim134-")
    st = make_state(tmp2)
    acc = st.create_account("vless", "aktif01", 30, 2)
    cfg_path = os.path.join(tmp2, "config.json")
    cfg = open(cfg_path).read()
    yatim = "11111111-2222-3333-4444-555555555555"
    cfg = cfg.replace(
        '"tag":"vless-ws","port":10000,"protocol":"vless",'
        '"settings":{"clients":[',
        '"tag":"vless-ws","port":10000,"protocol":"vless",'
        '"settings":{"clients":[{"id":"%s","email":"terhapus"},'
        % yatim, 1)
    open(cfg_path, "w").write(cfg)
    rep = st.sync_accounts_to_config()
    cfg2 = open(cfg_path).read()
    check("sinkron buang client yatim, akun aktif utuh+alias",
          rep["complete"] and rep["removed_orphan"] >= 1
          and yatim not in cfg2
          and cfg2.count(acc["id"]) == 9)
    sd = st.slowdns_info()
    secs = dict(st.output_sections(acc))
    check("alias DNSTT ready + output dua domain",
          sd.get("dnstt_alias_ready")
          and "domain=dnstt.id.contoh.web.id" in secs.get(
              "◇ DNSTT DeemXray", "")
          and "domain=dnstt-alias.id.contoh.web.id" in secs.get(
              "◇ DNSTT DeemXray", ""))

    # Edit Nameserver: flag di komentar tidak terganti, alias
    # :5354 tidak ditimpa.
    unit_front = os.path.join(
        os.environ["RZ_SYSTEMD_DIR"], "slowdns-1ftunnel.service")
    isi_unit = open(unit_front).read()
    open(unit_front, "w").write(
        "# contoh -hc-domain komentar.contoh.web.id\n" + isi_unit)
    st.set_nameservers("slow9.id.contoh.web.id", "", "", "")
    isi_baru = open(unit_front).read()
    check("edit nameserver ExecStart saja, alias utuh",
          "-hc-domain komentar.contoh.web.id" in isi_baru
          and "-hc-domain slow9.id.contoh.web.id" in isi_baru
          and "dnstt-alias.id.contoh.web.id" in isi_baru
          and "127.0.0.1:5354" in isi_baru)

    # Banner domain2 basi: domain2 tidak ada = bukan belum
    # lengkap; domain2 ada tanpa sertifikat cocok = tetap.
    state_lama = panel_mod.STATE
    try:
        panel_mod.STATE = RzState(tmp2, mock=True)
        sisa_kosong = panel_mod._revalidasi_belum_setup(
            ["domain kedua belum aktif"], {})
        open(os.path.join(tmp2, "domain2"), "w").write(
            "id2.contoh.web.id\n")
        sisa_ada = panel_mod._revalidasi_belum_setup(
            ["domain kedua belum aktif"], {})
    finally:
        panel_mod.STATE = state_lama
    check("banner domain2 basi disaring, domain2 nyata tetap",
          sisa_kosong == [] and sisa_ada == [
              "domain kedua belum aktif"])

    # Backup Telegram tanpa .key/.pub; restore-nya tidak selalu
    # BELUM LENGKAP keypair tak berpasangan.
    data_tg = panel_mod.backup_bytes(sertakan_kunci=False)
    with _tf.open(fileobj=_io.BytesIO(data_tg)) as tf:
        nama_tg = [m.name for m in tf.getmembers()]
    root = tempfile.mkdtemp(prefix="rz-restore134-")
    tar_path = os.path.join(root, "telegram.tar.gz")
    with _tf.open(tar_path, "w:gz") as tf:
        ti = _tf.TarInfo("etc/xray/domain")
        b = b"id.contoh.web.id\n"
        ti.size = len(b)
        tf.addfile(ti, _io.BytesIO(b))
    out = panel_mod.restore_backup_file(
        tar_path, root=root, routing=False,
        sync_fn=lambda: {"complete": True, "xray_active": True})
    check("backup telegram tanpa keypair, restore catatan jujur",
          not any(n.endswith((".key", ".pub")) for n in nama_tg)
          and "tidak membawa keypair" in out)

    # Restore: DB shadowsocks sisa (shadowsocks/.shadowsocks.db +
    # .trial.db, nama persis rzstate) dibersihkan bila tidak ada
    # di backup; yang ada di backup dipertahankan. Dulu proto
    # "ss" membersihkan ss/.ss.db yang tidak pernah ada.
    root_ss = tempfile.mkdtemp(prefix="rz-restore-ss-")
    os.makedirs(os.path.join(root_ss, "etc/xray/shadowsocks"))
    for _db in (".shadowsocks.db", ".trial.db"):
        open(os.path.join(root_ss, "etc/xray/shadowsocks", _db),
             "w").write("### terhapus 2099-01-01 x\n")
    tar_ss = os.path.join(root_ss, "backup.tar.gz")
    with _tf.open(tar_ss, "w:gz") as tf:
        ti = _tf.TarInfo("etc/xray/domain")
        b = b"id.contoh.web.id\n"
        ti.size = len(b)
        tf.addfile(ti, _io.BytesIO(b))
    panel_mod.restore_backup_file(
        tar_ss, root=root_ss, routing=False,
        sync_fn=lambda: {"complete": True, "xray_active": True})
    ss_basi_hilang = not any(
        os.path.exists(os.path.join(
            root_ss, "etc/xray/shadowsocks", _db))
        for _db in (".shadowsocks.db", ".trial.db"))
    tar_ss2 = os.path.join(root_ss, "backup2.tar.gz")
    with _tf.open(tar_ss2, "w:gz") as tf:
        for _nama, _isi in (
                ("etc/xray/domain", "id.contoh.web.id\n"),
                ("etc/xray/shadowsocks/.shadowsocks.db",
                 "### aktif01 2099-01-01 x\n")):
            ti = _tf.TarInfo(_nama)
            b = _isi.encode()
            ti.size = len(b)
            tf.addfile(ti, _io.BytesIO(b))
    panel_mod.restore_backup_file(
        tar_ss2, root=root_ss, routing=False,
        sync_fn=lambda: {"complete": True, "xray_active": True})
    check("restore DB shadowsocks sisa dibersihkan, backup utuh",
          ss_basi_hilang
          and "aktif01" in open(os.path.join(
              root_ss, "etc/xray/shadowsocks/.shadowsocks.db")).read())

    check("update/install cek VERSI_SCRIPT + swap symlink atomik",
          "VERSI_SCRIPT" in src and "VERSI_SCRIPT_STAGING" in sh
          and "os.path.realpath(BASE_DIR)" in src
          and "head -c 12 /dev/urandom" in sh)



if __name__ == "__main__":
    state_dir = test_state()
    test_http(state_dir)
    test_dnstt_gate()
    test_maxdns()
    test_hapus_menu()
    test_audit_fresh()
    test_audit_panel()
    test_audit_fresh2()
    test_audit_fresh3()
    test_audit_fresh4()
    test_audit_silang()
    test_integrasi_audit()
    test_audit_128()
    test_audit_132()
    test_audit_134()
    print("\n%d gagal" % len(FAILS))
    sys.exit(1 if FAILS else 0)
