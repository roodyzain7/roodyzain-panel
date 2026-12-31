# ROODYZAIN Mode Panel

Panel web kelola akun di atas bahan **ROODYZAIN** sendiri — repo terpisah
dari `roodyzain-vpn` (mode terminal) supaya update-nya tidak saling ganggu.
Versi panel fokus panel saja: sesudah Start Installation, menu
terminal yang ikut terpasang bahan dihapus panel (script pendukung
non-menu tetap). Repo `roodyzain-vpn` tidak diubah.

Ringan untuk VPS 1 CPU / 1 GB: Python stdlib + PyYAML (config Hysteria2), tanpa database,
tanpa framework.

## Install (satu perintah)

Di VPS fresh (root):

```bash
curl -fsSL https://raw.githubusercontent.com/roodyzain7/roodyzain-panel/main/install-panel.sh -o /tmp/install-panel.sh && bash /tmp/install-panel.sh
```

Yang terpasang baru panelnya. Buka `http://IP-VPS:3000/panel/`, login
password panel yang ditampilkan installer, lalu tekan
**Start Installation** — HAProxy, Nginx, Xray, SlowDNS, dan UDPGW (badvpn 7100-7600) dipasang dari
panel (log jalan langsung), tidak perlu install lewat terminal semua.
Cukup isi domain utama dan password instalasi ROODYZAIN — nameserver
SlowDNS/DNSTT/Surya diatur sesudah instalasi di menu SlowDNS >
Edit Nameserver (fresh: DNSTT turunan `dnstt.<domain>`, reinstall
mempertahankan nameserver DNSTT custom yang sudah diedit).

Sesudah instalasi bahan selesai, panel pindah ke
`https://<domain>/panel/` (di belakang HAProxy, bind `127.0.0.1`) dan
port 3000 ditutup otomatis dari luar.

> Port 3000 tidak terbuka? Itu firewall cloud — buka TCP 3000 di
> security group provider (dan `ufw allow 3000/tcp` bila ufw aktif).

## Menu panel

- **Dashboard** — akun aktif, online sekarang (aktivitas ≤10 detik,
  sesudah VPN dimatikan titik cepat abu-abu), trafik, expired ≤ 3 hari,
  status Xray/HAProxy/Nginx/SlowDNS/UDPGW.
- **Buat Akun** — VLESS / VMess / Trojan / Shadowsocks / Hysteria2 / SSH.
  Urutan sama menu terminal: User → Masa aktif → Limit IP (0 = Bebas,
  kosong = default). Trojan passwordnya UUID, Shadowsocks acak.
  Client disinkron ke semua inbound protokolnya (WS, gRPC, SlowDNS,
  HTTPUpgrade, XHTTP + mirror WS). **Trial 1 hari** sekali klik
  (VLESS, limit IP 3).
- **Akun** — daftar, expired, online, perpanjang, hapus.
- **Output Akun** — format ◇, tiap link tombol **Salin** sekali ketuk:
  WS TLS/non-TLS, gRPC, HTTPUpgrade, XHTTP terbaru (type=xhttp
  mode=auto, TLS/non-TLS), SlowDNS HC (VLESS/VMess/Trojan/SSH, type NULL, hanya bila rantai loopback HC lengkap: forward :5301 + unit + binary;
  VMess/Trojan WS non-TLS port 80 path /vmess|/trojan lewat sslh `--http`
  ke HAProxy 80, VLESS TCP 443), SlowDNS Surya (VLESS/VMess/Trojan/SSH,
  type Automatic, hanya bila rantai loopback Surya lengkap: forward :5302 + unit + binary; VMess/Trojan WS 80 lewat
  sniff-http), 1FTunnel,
  DNSTT DeemXray (VLESS saja, type DNS CAA, hanya bila pasangan
  forward `:5353` di unit SlowDNS + inbound `vless-dnstt` di config
  Xray lengkap), MaxDNS Shadowsocks (link `maxdns://…#maxss`, hanya
  bila flag `-max-domain` + `-max-privkey-file` + `-max-upstream
  127.0.0.1:443` di unit `slowdns-1ftunnel` + file `max.pub` 64 hex
  terbaca/cocok + method `aes-128-gcm`), SSH UDPGW 7100-7600.
  Tanpa DNSTT VMess/Trojan,
  tanpa QR.
- **SlowDNS** — status HC/Surya/1FTunnel/DNSTT/MaxDNS, nameserver,
  public key (MaxDNS ditampilkan utuh), akun online, trial 1 hari,
  **edit nameserver** (HC, 1FTunnel Xray, 1FTunnel SSH, DNSTT
  DeemXray, Surya Tunnel, MaxDNS) + daftar record NS yang harus
  dipasang di DNS (termasuk `ns-max.<domain>` → `<domain>` bila
  MaxDNS terpasang); output akun ikut berubah sesudah simpan.
- **Situs Dikunjungi** — domain/subdomain saja yang dikunjungi akun
  dari access log Xray (tujuan IP tidak ditampilkan/dihitung):
  15 situs teratas total + per akun, koneksi per akun
  (padanan menu terminal Features [14] `sitestat`).
- **Features** — Limit IP (default/user/auto-lock), Kuota, Guard,
  Cloudflare WARP, Backup/Restore, Domain Kedua, Ganti Domain +
  sertifikat, UDPGW (status + restart), **Fix** (perbaiki service
  yang mati / cek saja), Restart Service, Update Script + Update Panel.
  Pekerjaan lama jalan di latar dengan log di halaman Features.
- **Sistem** — load CPU, RAM, disk, uptime, trafik, status service.
- **Log Server** — 100 baris terakhir journal Xray/HAProxy/Nginx/
  SlowDNS/Panel + access log Xray.
- **Pengaturan** — domain, notifikasi Telegram (token bot pemilik,
  mode 600, tidak ditampilkan utuh; akun/trial baru terkirim),
  tema warna (10 tema, sama menu terminal), cek update otomatis
  tiap 6 jam (hanya memberi tahu di Dashboard), backup database
  akun (unduh `.tar.gz`), installer bahan, keluar.

## Batas

- OS didukung hanya **Ubuntu 20.04, Ubuntu 22.04, Debian 12**
  (sama bahan ROODYZAIN).
- Login panel password saja (tanpa username), sesi 7 hari.
- Ganti domain penuh termasuk sertifikat dari menu Features panel
  (domain baru harus sudah mengarah ke VPS).
- Output DNSTT DeemXray tampil hanya bila pasangan
  `-dnstt-domain`/`-dnstt-forward ...:5353` ada di unit
  `slowdns-1ftunnel` DAN inbound `vless-dnstt` ada di config Xray;
  file `/etc/xray/dnstt-domain` saja (sisa reinstall/domain basi)
  atau forward tanpa inbound (5353 tidak listen) tidak cukup —
  halaman SlowDNS menjelaskan DNSTT belum lengkap, bukan
  menampilkan domain basi. 1FTunnel tampil bila nameserver + public
  key bahan terbaca.
- Output MaxDNS Shadowsocks tampil hanya bila rantai lengkap:
  flag `-max-domain`/`-max-privkey-file`/`-max-upstream
  127.0.0.1:443` di unit `slowdns-1ftunnel`, `max.pub` pasangan
  privkey terbaca 64 hex, method `aes-128-gcm`, front + Xray
  active. Instalasi lama tanpa flag MaxDNS tidak dinyatakan
  BELUM LENGKAP retroaktif dan outputnya disembunyikan jujur;
  Start Installation baru mewajibkan penanda `-max-*` di bahan
  (preflight) + `max_ready` sesudah setup, flag ada tapi rantai
  putus = BELUM LENGKAP pola DNSTT.
- Start Installation mengunduh bahan dari repo `roodyzain-vpn` dan
  menjalankan installer-nya mode non-interaktif dengan flock anti dobel
  dan timeout 60 menit. Password instalasi diverifikasi terhadap hash
  pemilik di `setup.sh` bahan — panel tidak menyimpannya.

## Isi repo

| File | Guna |
|---|---|
| `install-panel.sh` | Install panel satu perintah + verifikasi HTTP 200 |
| `panel.py` | Server panel (stdlib, bind `127.0.0.1:3000` / bootstrap `0.0.0.0:3000`) |
| `rzstate.py` | Baca/tulis state akun ROODYZAIN (marker `// __RZ_CLIENTS__`, insert tekstual, lock + atomik) |
| `apply-panel-routing.py` | Routing HAProxy `/panel/` + tutup bootstrap port 3000 |
| `roodyzain-panel.service` | Unit systemd |
| `tests/test_panel.py` | Tes mock lokal (state contoh + HTTP + installer dry-run) |

## Tes lokal (mock, tanpa VPS)

```bash
python3 tests/test_panel.py
```

- v1.2.9: status online auto-refresh 5 detik (Akun + Dashboard), backup otomatis ke Telegram tiap 7 hari + tombol kirim sekarang, notifikasi Telegram akun expired ≤3 hari (sekali per akun). Semua selama notifikasi Telegram nyala.

- v1.3.0: Info Server di Dashboard + Sistem (OS, CPU, RAM, disk, city, ISP, IP, domain, uptime, traffic bulan/hari RX/TX dari vnstat).

- v1.3.3: RAM Info Server dihitung dari MemAvailable (cache/buffer tidak dihitung terpakai).

- v1.3.4: status online per protokol — akun SSH tidak ikut online saat akun VLESS bernama sama dipakai (SSH hanya dari sesi login).

- v1.3.5: badge Block hanya tampil di akun Xray (SSH/Hysteria2 bernama sama tidak ikut Block); hitungan limitip jadi device bersamaan sama panel — reconnect DNSTT/mode pesawat berurutan tidak lagi mengunci palsu 1 HP.

- v1.3.6: inbound WS khusus SlowDNS (`*-ws-slowdns` 10090–10092, tanpa PROXY protocol) permanen di bahan + sinkron akun panel/terminal; route SlowDNS 1FTunnel ke inbound itu (aplikasi 0.7.26 connect binary kita).

- v1.3.10: audit panel — routing+restart panel paling akhir sesudah result/banner persisten; state instalasi + marker bahan selesai persisten (marker hanya sesudah sukses penuh routing+healthz); routing selalu reload + cek rc nginx/haproxy + healthz sebelum tutup bootstrap; installer gagal tidak menutup bootstrap dan melewati UDPGW/menu/sinkron; sinkron akun per inbound, satu akun gagal tidak menghentikan sisanya, xray diverifikasi active, gagal = belum lengkap; satu lock pemeliharaan (instalasi menolak JOB Features + mutasi akun + update/restart panel); blok marker auto-menu .bashrc dihapus utuh; install-panel staging + tukar atomik + rollback healthz versi, cek port sebelum mutasi, bind/port efektif dari env, enable gagal = gagal, password otomatis 16 hex; preflight tarball bahan (tag+marker per inbound, penanda routing) sebelum setup; UDPGW gagal = belum lengkap, unit lama hanya dimatikan sesudah unit baru aktif, binary dicari /usr/bin + /usr/sbin; backup/restore panel satu format (etc/xray), restore lalu routing+sinkron+verifikasi; cek NS SlowDNS/DNSTT jadi catatan, domain IP literal ditolak; disk 2 GB di /, /tmp, /var; ekstrak tar menolak link/device + batas ukuran + retry tar korup; parse env bind per baris; subprocess utf-8 errors=replace, timeout membunuh process group.
- v1.3.14: banner SlowDNS dikembalikan ke semula (output + nama profil tanpa banner).
- v1.3.15: link SlowDNS HC VLESS dibetulkan ke TCP 443 (mux raw), sebelumnya WS 80 tidak connect.
- v1.3.35: restore membersihkan DB Shadowsocks sisa dengan nama persis rzstate (`shadowsocks/.shadowsocks.db` + `.trial.db`; dulu `ss/.ss.db` yang tidak pernah ada, akun SS terhapus bisa hidup lagi sesudah restore merge); label core dibetulkan jadi core sendiri 26.12.22 pin `d88491a1…` (bukan xray.bin 26.11.9).
- v1.3.34: audit instalasi ulang panel — preflight bundel core di-pin persis SHA core sendiri 26.12.22 `d88491a1…` (SHA 64-hex lain di bahan tidak lagi membuktikan core benar) dan core terpasang diverifikasi ulang dari `ExecStart` unit `xray.service` sesudah Start Installation (salah = BELUM LENGKAP); sinkron akun membuang client yatim yang tidak ada di DB (restore backup parsial tanpa `config.json` tidak lagi membiarkan akun terhapus tetap connect); alias DNSTT jadi standar template dua domain — utama `dnstt-<domain>` :5353 + alias `dnstt.<domain>` :5354 (`vless-dnstt-alias`, akun VLESS baru ikut sinkron, output menampilkan keduanya, `vmess-dnstt` generik ditolak preflight, Edit Nameserver hanya mengganti pasangan :5353 dan tidak menimpa alias; bahan wajib menyediakan template/forward :5354 + env `RZ_DOMAIN_DNSTT_ALIAS`); banner `domain kedua` basi disaring bila domain2 sudah tidak ada; backup Telegram tanpa `.key`/`.pub` sehingga restore-nya tidak selalu BELUM LENGKAP keypair; Edit Nameserver flag hanya di `ExecStart` (komentar unit tidak terganti); update panel + `install-panel.sh` mengecek konsistensi `VERSI_SCRIPT`, swap update `BASE_DIR` symlink atomik lewat direktori nyata, password generate `zain`+24 hex.
- v1.3.33: output akun ALPN per transport disamakan terminal (rzlib) — WS/HTTPUpgrade `alpn=http/1.1`, gRPC `alpn=h2`, XHTTP `alpn=h2,http/1.1` di link VLESS/VMess/Trojan TLS (VMess JSON ikut `sni` + `alpn`; domain2 WS `alpn=http/1.1`), supaya custom payload DeemXray memilih transport yang benar. Bahan terminal ikut tambalan payload nginx/HAProxy dan bundel core dikembalikan ke xray.bin 26.11.9 DeemXray (core custom 26.12.22 merusak custom payload, rollback 30 Des 2026).
- v1.3.32: heal marker bahan lengkap kini routing `--no-restart` + restart watchdog (bootstrap 0.0.0.0:3000 tidak nyangkut terbuka selamanya sesudah race marker `berjalan`), spawn watchdog gagal di Installer/JOB/reconcile/routing default = belum lengkap/bind dipulihkan, bukan sukses palsu; daftar BELUM AKTIF setup direvalidasi terhadap keadaan akhir (routing/NS/ready sesudah sinkron) sebelum masuk banner; backup panel ikut keypair SlowDNS HC/Surya/1FTunnel/MaxDNS (mode 600, backup Telegram tetap tanpa private key), restore memvalidasi pasangan keypair + membersihkan DB sisa merge; flag SlowDNS hanya dibaca dari ExecStart (komentar unit tidak dihitung), ns1ft ikut gerbang ready; update panel menolak downgrade/format versi rusak + swap satu set tukar direktori atomik; renew akun trial membuang epoch trial lama.
- v1.3.31: restore backup membersihkan state basi MaxDNS (`slowdns-max-domain`/`slowdns-max.pub`) bila tidak ada di backup, pola Surya/HC; keypair MaxDNS tidak ikut backup panel (restore ke fresh membuat keypair baru, pubkey berubah, output mengikuti pubkey baru); preflight bundel membuang whitespace sebelum decode base64 per part (batas part di tengah quantum tidak lagi gagal padding, bundel core Xray 15 part).
- v1.3.30: MaxDNS Shadowsocks SlowDNS — output akun Shadowsocks ditambah link `maxdns://<pubkey64hex>@<domain>:53?domain=ns-max.<domain>&mode=max&resolver=auto&proto=shadowsocks&password=<password SS>&method=aes-128-gcm&addr=<domain>&port=443&sni=<domain>&path=%2Fss-ws&net=ws&tls=1#maxss` hanya bila rantai lengkap (flag `-max-domain`/`-max-privkey-file`/`-max-upstream 127.0.0.1:443` di unit `slowdns-1ftunnel` + `max.pub` terbaca/cocok + method `aes-128-gcm` + front/Xray active); halaman SlowDNS menampilkan nameserver + public key MaxDNS + record NS `ns-max.<domain>` → `<domain>`, Edit Nameserver ikut MaxDNS (validasi flag sebelum mutasi + rollback pola existing, bahan lama tanpa flag ditolak jujur); preflight bahan mewajibkan penanda `-max-*`, instalasi baru wajib `max_ready`, instalasi lama tanpa MaxDNS tidak BELUM LENGKAP retroaktif. SHA bundel gabungan tidak di-hardcode panel: preflight mencocokkan SHA rakitan bundel dengan konstanta SHA di bahan, jadi binary baru cukup dibundel + konstanta SHA-nya di bahan terminal.
- v1.3.29: HC + Surya + DNSTT fresh lengkap — binary Surya loopback dibundel bahan `roodyzain-vpn` (base64 berpotongan + SHA-256, unit `slowdns-surya-loopback`, domain fresh `surya.<domain>`, pasangan/keypair lama di-preserve); preflight bahan mewajibkan bundel/unit HC+Surya + `RZ_SURYA_DOMAIN`; instalasi dinyatakan lengkap hanya bila `hc_ready` + `surya_ready` + `dnstt_ready` semua terbukti (loopback absen = BELUM LENGKAP, bukan catatan). Ketikan password panel di terminal `install-panel.sh` ditampilkan (echo nyala), tidak disamarkan.
- v1.3.28: audit lanjutan panel — flock setup `-o` + loop baca setup cek exit/drain 2 detik + `run_pg` tidak menunggu EOF cucu; watchdog pending per jenis+token (script unik, `systemctl` timeout 120, flock gagal log `watchdog.log` + pending diperpanjang/retry, spawn dicek poll + fallback tanpa scope, update spawn gagal rollback swap saat itu), pending+spawn sebelum maint dilepas Installer/JOB; rollback update healthz versi lama lalu routing `--no-restart` + restart sekali lagi, bind dibuka hanya bila rollback gagal; cookie Secure hanya proto https dari proxy loopback, HAProxy set `X-Forwarded-Proto` sesuai `ssl_fc` + `X-Real-IP %[src]`, Nginx `location = /panel` 301 `/panel/` + header diverifikasi; preflight kontrak routing per file (penjaga `RZ_MODE_PANEL` wajib di file yang sama); timeout routing 300 detik, routing flock eksklusif sendiri + exception `apply_*` tetap rollback snapshot + copy rollback dijaga; cache cek bahan live 45 detik, cek live dilewati saat Installer/JOB jalan dan di halaman login, throttle heal hanya sesudah cek jalan; log installer tidak melempar OSError, marker/persist return bool dan gagalnya masuk banner belum lengkap; rate-limit login mencatat percobaan sebelum PBKDF2 + maks 2 verifikasi bersamaan; prune backup mengecualikan backup aktif; setup rc!=0 memulihkan DB hilang + sinkron sebelum routing keep-bootstrap; nameserver DNSTT memakai `dnstt_domain_actual`; reconcile marker `berjalan` sesudah panel restart (tunggu bahan bebas, hapus menu, routing, marker jujur); bootstrap tidak ditutup bila HTTPS DNS biasa gagal dan record A terbukti mismatch.
- v1.3.27: audit instalasi ulang panel + bahan — kontrak mode panel eksplisit: panel memanggil `setup.sh` bahan dengan `RZ_MODE_PANEL=1` + `RZ_PANEL_ROUTING_AKHIR=panel`, setup hanya memasang routing `--keep-bootstrap` dan tidak merestart panel/menutup bootstrap di tengah Start Installation (routing akhir + restart tanggung jawab panel); preflight menolak bahan yang memanggil routing default/restart panel tanpa penjaga `RZ_MODE_PANEL` di kode (penanda di komentar tidak dihitung). Marker `berjalan`/`belum_lengkap`/`gagal` divalidasi live (`*_ready` SlowDNS, UDPGW listen, HTTPS panel) dan hanya dipulihkan lewat jalur terkunci, render GET murni baca. Watchdog restart pending menolak mutasi/JOB baru. Sinkron akun: locked/expired tidak dihidupkan dan client-nya dibuang dari config (`removed_locked`/`removed_expired` tampil di log installer/restore), fan-out inbound hilang = `incomplete`. Output SlowDNS digerbang `*_ready`, nameserver yang dicek/ditampilkan yang aktual custom (`*_domain_actual`, ns1ft tidak ditebak), edit nameserver tanpa unit front/loopback ditolak sebelum mutasi + verifikasi `*_ready` sesudah simpan dengan rollback. Routing HAProxy ACL hanya ke frontend target (`rz_frontend`/`nginx_backend`), strip `location /panel/` Nginx indentasi bebas + komentar tidak dihitung + `proxy_pass` diverifikasi, argumen routing typo ditolak, dua file routing rollback bersama bila satu gagal. Unit panel `KillMode=process` (template + install-panel + update panel) supaya restart panel tidak membunuh setup bahan anak. Downgrade panel ditolak `install-panel.sh` kecuali `RZ_PANEL_ALLOW_DOWNGRADE=1`.
- v1.3.26: Situs Dikunjungi hanya menampilkan domain/subdomain — tujuan IP (v4/v6, mis. 8.8.8.8, 57.144.x.x) tidak ditampilkan dan tidak ikut total/teratas/koneksi per akun; domain huruf besar/titik akhir dinormalisasi.
- v1.3.25: marker instalasi `belum_lengkap`/`gagal` basi tidak lagi mengunci badge "Belum install bahan" selamanya — panel memvalidasi ulang bahan live (config+domain+routing+service inti+UDPGW semua aktif+menu terminal bersih+state SlowDNS/DNSTT) saat start/dashboard, lengkap = marker pulih `catatan` tanpa install ulang, belum lengkap tetap jujur belum; template UDPGW lama `badvpn-udpgw@<port>` yang masih enabled berebut port 7100-7600 dengan unit bahan `badvpn-<port>` dimatikan+dibuang otomatis bila unit bahan aktif semua (belum aktif semua = template tidak disentuh); cek record NS tanya authoritative zone langsung (UDP 53, owner record disaring persis) — resolver rekursif mengikuti delegasi ke VPS SlowDNS yang menjawab NXDOMAIN sehingga NS yang sudah ada dibilang belum ada; DoH dua sumber hanya cadangan/cari NS zone.
- v1.3.24: Start Installation cukup domain utama (+password instalasi), field domain DNSTT dihapus — nameserver diatur sesudah instalasi di Edit Nameserver; DNSTT fresh turunan `dnstt.<domain>`, reinstall mempertahankan nameserver DNSTT custom hasil edit (turunan domain lama yang ditinggalkan tidak dipertahankan). Edit Nameserver ditambah **Surya Tunnel**: mengganti domain pasangan forward `:5302` di unit `slowdns-1ftunnel` (urutan flag bebas) + domain unit `slowdns-surya-loopback` + file state, backup unit, restart front/HC/Surya loopback/Xray terverifikasi; loopback Surya belum terpasang = ditolak sebelum mutasi, bukan sukses palsu.
- v1.3.23: gerbang DNSTT DeemXray — `dnstt_domain` hanya terisi bila pasangan `-dnstt-domain`/`-dnstt-forward ...:5353` ada di unit `slowdns-1ftunnel` (urutan pasangan DNSTT/Surya bebas, tidak tertukar Surya `:5302`) DAN inbound `vless-dnstt` ada di config Xray; fallback file `dnstt-domain` saja tidak lagi menampilkan output/halaman SlowDNS jalur mati (forward ada tapi inbound hilang = 5353 tidak listen), halaman SlowDNS menjelaskan belum lengkap. Format link DNSTT tetap (qtype=CAA, MTU 1200).
- v1.3.22: audit silang sisi panel — Update script menghapus lagi 8 menu terminal yang dihidupkan selfupdate + verifikasi bersih (restore backup terminal juga); daftar port tolak panel disamakan port TCP bahan lengkap (53,80,109,143,222,443,444,1010,1013,2082,2086,2095,2222,2223,8080,8443,10001-10015,10085-10092,10101-10104,18080,7100-7600) di panel + install-panel; lock bahan terminal `/var/lock/roodyzain-install.lock` dicek panel/install-panel sebelum Start Installation/JOB/mutasi (hanya dicek sesaat, tidak dipegang panel supaya setup anak tidak deadlock; lock panel dipegang sampai routing selesai, gagal flock = ditolak jujur); restore backup mengembalikan +x path eksekusi (`.acme.sh/*.sh`, script, bin/sbin/cron) lalu daemon-reload + `sysctl --system` + restart service terkait yang unitnya ada, gagal = belum lengkap; Restart Semua melengkapi sslh/HC/Surya loopback/ws-stunnel/udp-custom/openvpn/fail2ban/cron/UDPGW bila unitnya ada (binary HC/Surya tetap tidak dibundel); DB akun/limitip/quota panel flock `/etc/xray/.rz-db.lock` sama terminal; preflight bahan mewajibkan semua tag yang dipakai panel (WS/ws-proxy/ws-slowdns/gRPC/SlowDNS/DNSTT/HTTPUpgrade/XHTTP, ws-proxy boleh dari script migrasi), marker routing persis, flag unit SlowDNS, skema UDPGW `badvpn-<port>`, env/argumen bahan — bahan tanpa penanda dikenal ditolak di awal (tanpa pin commit, SHA-256 tarball dicatat di log); cek NS awal ikut `x1ft-<domain>` + `ns1ft-<domain>`.
- v1.3.21: audit ulang instalasi fresh/reinstall — mutasi akun/state memegang lock pemeliharaan (install-panel/JOB restore-update tidak bisa mulai di tengah mutasi, dan sebaliknya; backup unduh/Telegram + jadwal ikut lock), watchdog restart panel wajib MainPID berubah (healthz proses lama tidak membuktikan bootstrap tertutup), env panel kanonik path env/unit efektif + override tes healthz/skip-HTTPS/lock custom dibuang (routing HTTPS wajib tidak bisa dilewati URL healthz tes), unduhan install-panel satu tarball snapshot (tidak campur versi/cache raw) + PyYAML dijamin terpasang + path spasi ditolak, catatan NS cek-awal disaring hasil aktual (record dipasang selama instalasi tidak lagi dilaporkan belum ada), domain/DNSTT terpasang diverifikasi cocok permintaan + Dropbear/Hysteria2 berunit tapi mati = belum lengkap, domain DNSTT bentrok surya/x1ft/ns1ft ditolak, OS/arsitektur dicek sebelum unduh, preflight inbound inti utuh satu template + `bash -n setup.sh`, marker legacy wajib service inti active, sinkron SSH menolak user login biasa, fsync tulis atomik/snapshot/marker, form installer prefill domain terpasang + petunjuk pindah HTTPS bila log berhenti menjawab.
- v1.3.20: UDPGW panel disamakan skema bahan terminal `badvpn-<port>` (sebelumnya template lama `badvpn-udpgw@<port>` berebut port 7100-7600 dengan unit bahan, instalasi dinyatakan BELUM LENGKAP 0/6 padahal UDPGW jalan; template lama dimatikan dulu, gagal rollback dinyalakan lagi, sukses dibuang) + status/restart UDPGW membaca skema bahan; cek record NS membaca bagian Authority jawaban DNS (delegasi NS tidak lagi dibilang belum ada padahal sudah ada).
- v1.3.19: audit ulang instalasi fresh/reinstall — output HC/Surya hanya tampil bila rantai loopback lengkap (forward + unit + binary), edit nameserver me-restart hc-loopback + validasi flag + cek rc, UDPGW enable+restart eksplisit, cek NS nameserver aktual + target sesudah setup, lock pemeliharaan file (install-panel vs JOB/instalasi saling menolak), flock bahan konflik rc 99 tanpa routing/marker menimpa, folder kerja unduhan unik + dibersihkan + deadline unduh total 15 menit, log instalasi dibatasi 8 MB, banner hanya dari result final, routing env hilang/HTTPS wajib gagal jujur + watchdog restart (healthz gagal bootstrap dibuka lagi), update panel ikut memasang unit systemd, backup melewati fifo/symlink/log, install-panel rollback pasca-swap, hash lama ketat, path/port bentrok bahan ditolak di awal.
- v1.3.18: output SlowDNS HC untuk VMess/Trojan (WS non-TLS port 80 path /vmess|/trojan lewat sslh `--http 127.0.0.1:80` ke HAProxy 80; VLESS tetap TCP 443, SSH tetap) + output SlowDNS Surya untuk Trojan (WS 80 /trojan lewat sniff-http).
- v1.3.17: output SlowDNS Surya untuk VMess (WS non-TLS port 80 path /vmess lewat sniff-http binary Surya; VLESS tetap TCP 443).
- v1.3.16: output SlowDNS Surya (Surya Tunnel, VLESS/SSH, type Automatic, verifikasi SuryaVPN nyalakan) tampil bila binary Surya loopback terpasang; halaman SlowDNS menampilkan status + nameserver Surya. Binary Surya tidak dibundel.
- v1.3.11: audit ulang instalasi fresh — install-panel flock anti dobel + tolak saat bahan masih jalan (flock yatim sesudah panel restart), env kanonik nilai efektif terakhir (duplikat bind/port/hash tidak lagi beda dari banner/healthz), hash lama kosong/rusak tidak dipertahankan, file lokal basi di /tmp tidak ikut terpasang, bind IPv6/IP asing ditolak jelas, tipe path dicek sebelum mutasi; Start Installation snapshot akun sebelum setup + DB/limitip/kuota hilang digabung balik, sinkron SSH/Hysteria2 (expired tidak dihidupkan, user sistem tidak disentuh), SlowDNS mati = belum lengkap, marker sukses lama tidak terhapus password/domain salah, banner gagal routing tidak tampil sukses, setup menggantung sesudah EOF dibatasi deadline, unduhan/preflight tidak menghabiskan RAM; routing verifikasi HTTPS domain+sertifikat sebelum bootstrap ditutup; restore snapshot dulu + tar tanpa state akun ditolak.
- v1.3.9: sesudah Start Installation, akun lama di DB panel disinkron ulang ke config Xray (config tertimpa template tidak lagi membuat akun lama ditolak Xray / SlowDNS tidak connect).
- v1.3.8: hitungan device — sesi SlowDNS/DNSTT paralel dari 1 HP (port sumber beda-beda) digabung 1 identitas, tidak lagi terbaca 4 IP/device; IP publik tetap dihitung per device bersamaan.
- v1.3.7: audit instalasi fresh — cek awal domain (record A kosong = berhenti sebelum apt) + disk, unduh bahan retry 3x, routing panel gagal jujur (tidak lagi bilang sukses padahal dilewati), install-panel cek systemd/disk/port 3000 + apt lock-timeout + curl retry. Bahan: apt lock-timeout, Xray/acme.sh retry + cadangan tarball, apache2/lighttpd/caddy bawaan provider dimatikan, sertifikat lama wajib cocok domain, OpenVPN + iptables best-effort (tidak menggagalkan total).
