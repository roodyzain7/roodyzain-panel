#!/usr/bin/env python3
"""Tes mock panel ROODYZAIN: state contoh + HTTP lokal + installer dry-run.
Jalankan: python3 tests/test_panel.py  (tidak menyentuh VPS/sistem)."""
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
                        "httpupgrade", "xhttp") if proto == "vless" else
                       ("ws", "ws-proxy", "grpc") if proto == "ss" else
                       ("ws", "ws-proxy", "ws-slowdns", "grpc", "slowdns",
                        "httpupgrade", "xhttp")):
            inbounds.append(
                '{"tag":"%s-%s","port":10000,"protocol":"%s",'
                '"settings":{"clients":[\n  // __RZ_CLIENTS__\n]}}'
                % (proto, suffix,
                   "shadowsocks" if proto == "ss" else proto))
    with open(os.path.join(tmp, "config.json"), "w") as f:
        f.write('{"inbounds":[\n' + ",\n".join(inbounds) + "\n]}\n")
    open(os.path.join(tmp, "domain"), "w").write("id.contoh.web.id\n")
    open(os.path.join(tmp, "dnstt-domain"), "w").write(
        "dnstt.id.contoh.web.id\n")
    open(os.path.join(tmp, "slowdns-x1ft-domain"), "w").write(
        "x1ft-id.contoh.web.id\n")
    open(os.path.join(tmp, "slowdns-1ftunnel.pub"), "w").write("a" * 64 + "\n")
    open(os.path.join(tmp, "slowdns-domain"), "w").write(
        "slow.id.contoh.web.id\n")
    open(os.path.join(tmp, "slowdns-hc.pub"), "w").write("b" * 64 + "\n")
    open(os.path.join(tmp, "server-ip"), "w").write("203.0.113.10\n")
    return RzState(tmp, mock=True)


def test_state():
    tmp = tempfile.mkdtemp(prefix="rz-panel-state-")
    st = make_state(tmp)
    acc = st.create_account("vless", "pembeli01", 30, 2)
    cfg = open(os.path.join(tmp, "config.json")).read()
    check("vless sinkron semua inbound+mirror (8x)",
          cfg.count(acc["id"]) == 8)
    check("marker config tetap ada", cfg.count("// __RZ_CLIENTS__") == 25)
    # Config tertimpa template (Start Installation ulang): akun DB
    # hilang dari config, sync harus menyisipkan ulang.
    cfg_path = os.path.join(tmp, "config.json")
    open(cfg_path, "w").write(cfg.replace(acc["id"], "0" * 36))
    check("sync akun hilang dari config",
          st.sync_accounts_to_config() == 1
          and open(cfg_path).read().count(acc["id"]) == 8
          and st.sync_accounts_to_config() == 0)
    check("limitip.db tertulis", st.limit_ip_get("pembeli01") == 2)
    secs = dict(st.output_sections(acc))
    check("output WS tampil", "◇ VLESS WS TLS" in secs)
    check("output 1FTunnel tampil", "◇ SlowDNS 1FTunnel" in secs)
    check("output DNSTT DeemXray CAA tampil",
          "◇ DNSTT DeemXray" in secs and "qtype=CAA" in secs["◇ DNSTT DeemXray"])
    check("output HC tampil VLESS type NULL",
          "◇ SlowDNS HC" in secs and "Type       : NULL" in secs["◇ SlowDNS HC"]
          and "slow.id.contoh.web.id" in secs["◇ SlowDNS HC"])
    vm = st.create_account("vmess", "ikhsan", 30, None)
    check("vmess limit default 2", st.limit_ip_get("ikhsan") == 2)
    check("output vmess tanpa DNSTT",
          not any("DNSTT" in t for t, _ in st.output_sections(vm)))
    check("output vmess/trojan tanpa HC",
          not any("HC" in t for t, _ in st.output_sections(vm)))
    tr = st.create_account("trojan", "aku", 7, 0)
    check("trojan password UUID",
          re.match(r"^[0-9a-f-]{36}$", tr["id"]) is not None)
    check("trojan limit bebas", st.limit_ip_get("aku") == 0)
    ssh = st.create_account("ssh", "ssh01", 30, 1, password="rahasia1")
    check("ssh tersimpan", ssh["id"] == "rahasia1")
    ssh_secs = dict(st.output_sections(ssh))
    check("output SSH UDPGW tampil",
          "◇ SSH UDPGW" in ssh_secs
          and "7100-7600" in ssh_secs["◇ SSH UDPGW"])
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
    # Situs Dikunjungi dari access log yang sama (accepted saja).
    with open(log, "a") as f:
        f.write("%s.7 from tcp:203.0.113.7:7777 accepted "
                "tcp:www.google.com:443 email: aku\n"
                "%s.8 from tcp:203.0.113.7:8888 accepted "
                "tcp:www.google.com:443 email: aku\n"
                "%s.9 from tcp:203.0.113.8:9999 accepted "
                "udp:8.8.8.8:53 email: ikhsan\n"
                "%s.10 from tcp:203.0.113.7:1010 rejected "
                "tcp:jahat.example:443 email: aku\n"
                % (now, now, now, now))
    situs = st.sites_visited()
    check("situs total + teratas semua akun",
          situs["total"] == 9
          and situs["top"][0] == ("1.1.1.1", 6)
          and ("www.google.com", 2) in situs["top"]
          and all(d != "jahat.example" for d, _ in situs["top"]))
    situs_aku = st.sites_visited("aku")
    check("situs per akun + koneksi per akun",
          situs_aku["total"] == 5
          and dict(situs_aku["per_user"])["aku"] == 5
          and dict(situs_aku["per_user"])["ikhsan"] == 2)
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
        csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', inst).group(1)
        req("/installer/start", {"csrf": csrf, "domain": "id.contoh.web.id",
                                 "domain_dnstt": "",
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
                  "Record DNS yang harus dipasang", "NS slow.id.contoh.web.id")))
        csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', slow).group(1)
        req("/slowdns/nameserver", {"csrf": csrf,
            "hc": "slow2.id.contoh.web.id", "x1ft": "x1ft2.id.contoh.web.id",
            "ns1ft": "ns1ft2.id.contoh.web.id",
            "dnstt": "dnstt2.id.contoh.web.id"})
        st2 = RzState(state_dir, mock=True)
        sd = st2.slowdns_info()
        check("nameserver tersimpan + output ikut berubah",
              sd["hc_domain"] == "slow2.id.contoh.web.id"
              and sd["x1ft_domain"] == "x1ft2.id.contoh.web.id"
              and sd["ns1ft_domain"] == "ns1ft2.id.contoh.web.id"
              and sd["dnstt_domain"] == "dnstt2.id.contoh.web.id"
              and "dnstt2.id.contoh.web.id" in str(
                  st2.output_sections(st2.get_account("vless", "web01"))))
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
                  "Koneksi per akun", "aku")))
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
          'RZ_INSTALL_BADVPN="1"' in src and 'act == "fix"' in src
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
        record=({"203.0.113.10"}, False), bebas_disk=5_000_000_000)
    check("cek awal domain cocok lolos",
          any("mengarah ke IP VPS ini" in x for x in logs))
    # Record A kosong: berhenti di awal.
    try:
        panel_mod.cek_siap_install(
            "id.contoh.web.id", logs.append, ip_publik="203.0.113.10",
            record=(set(), False), bebas_disk=5_000_000_000)
        kosong_gagal = False
    except StateError:
        kosong_gagal = True
    check("cek awal record A kosong berhenti", kosong_gagal)
    # Disk penuh: berhenti di awal.
    try:
        panel_mod.cek_siap_install(
            "id.contoh.web.id", logs.append, ip_publik="203.0.113.10",
            record=({"203.0.113.10"}, False), bebas_disk=500_000_000)
        disk_gagal = False
    except StateError:
        disk_gagal = True
    check("cek awal disk penuh berhenti", disk_gagal)
    # IP beda: peringatan saja, tidak memblokir (NAT/multi-IP).
    logs.clear()
    panel_mod.cek_siap_install(
        "id.contoh.web.id", logs.append, ip_publik="203.0.113.10",
        record=({"198.51.100.7"}, True), bebas_disk=5_000_000_000)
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


if __name__ == "__main__":
    state_dir = test_state()
    test_http(state_dir)
    test_hapus_menu()
    test_audit_fresh()
    print("\n%d gagal" % len(FAILS))
    sys.exit(1 if FAILS else 0)
