# THETHINK CHART

Halaman analisis trading + kode server Android VPS-nya dalam satu repo,
supaya server HP bisa dipasang ulang dari repo ini.

- Halaman (GitHub Pages): https://mhmdanilhakim.github.io/thethink-chart/
- Data berasal dari server di HP Android pemilik (Termux, port 8090),
  dijangkau lewat tunnel; alamat tunnel terkini ada di `server.json`
  (hanya alamat publik, tanpa kunci).
- Alamat lama cadangan: https://mhmdanilhakim.github.io/musetalk-bridge/demo-trading/

Alat baca pasar dan analisis mandiri. Bukan sinyal, bukan janji
profit, bukan izin entry. Trading berisiko kehilangan modal.
Tidak ada endpoint order/transfer; Jual/Beli di halaman hanya paper lokal.

## Isi repo
- `index.html` — halaman produk (Daftar Pantau, Chart, Jelajahi,
  Komunitas, Profil, tab Analisis).
- `server.json` — alamat tunnel server HP terkini.
- `server-exness.py` — server perantara: login/daftar, sesi,
  rate-limit, kunci Exness tiap pengguna terenkripsi AES-GCM dan
  tidak pernah ditampilkan lagi, WebSocket tick per pengguna,
  candle, kalender, penyimpanan per pengguna terisolasi.
- `uji-negatif.py` — uji negatif/keamanan server.
- `buka-tunnel.sh` — penjaga tunnel localhost.run di HP
  (sambung ulang otomatis; berhenti hanya bila berkas
  `tunnel-berhenti` dibuat atas perintah pemilik).
- `terbitkan-alamat-server.py` — menerbitkan `index.html` +
  `server.json` alamat tunnel terkini ke repo ini.
- `.gitignore` — rahasia dan data pengguna tidak pernah masuk repo.

## Pasang ulang server di Termux (Android)
```sh
pkg update && pkg install -y python openssh curl git
pip install cryptography
git clone https://github.com/MhmdAnilHakim/thethink-chart.git ~/server-perantara
cd ~/server-perantara
chmod +x buka-tunnel.sh
python3 server-exness.py   # jalan di 127.0.0.1:8090
```
Di sesi Termux lain, buka tunnel:
```sh
cd ~/server-perantara && ./buka-tunnel.sh
```
Alamat tunnel tertulis di `tunnel-corvus.url`. Terbitkan alamat itu
ke `server.json` repo ini (dari mesin yang punya akses GitHub pemilik)
dengan `terbitkan-alamat-server.py`, lalu halaman GitHub Pages
menemukan server HP sendiri tanpa pengguna menempel alamat.

Kunci Exness tiap pengguna dimasukkan pengguna sendiri lewat halaman
sesudah login, tersimpan terenkripsi di HP (`.rahasia-server`,
`akun.json`, `data-pengguna/` — semuanya diabaikan git dan tidak
pernah diterbitkan). Pakai kunci read-only; jangan pakai izin
trading/transfer.

## Batas jujur
VIX/AAPL/TSLA/NFLX data belum tersedia; berita kalender ekonomi
publik; Pine/Copilot subset rule-based; email/webhook alert belum
ada pengirim; alamat tunnel gratis bisa berubah saat penyedia
memutus, halaman mengambil alamat terbaru dari `server.json`.

## Aplikasi Android (PWA + APK)
- PWA: buka https://mhmdanilhakim.github.io/thethink-chart/ di Chrome
  Android, tekan tombol "Pasang aplikasi THETHINK CHART" di halaman
  masuk (atau menu Chrome ⋮ → "Instal aplikasi"/"Tambahkan ke layar
  utama"). Ikon THETHINK CHART muncul di layar utama, terbuka layar
  penuh. Login dulu tetap berlaku; data dari server HP lewat alamat
  tetap Funnel di `server.json`. Service worker (`sw.js`) hanya
  meng-cache tampilan, tidak pernah data/API.
- APK pembungkus WebView: sumber di `app-android/`; APK memuat
  https://thethink-chart.finch-ghoul.ts.net/ langsung (satu asal,
  cookie sesi jalan). Tidak ada kunci di dalam APK.
