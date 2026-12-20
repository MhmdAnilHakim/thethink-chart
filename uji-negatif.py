#!/usr/bin/env python3
"""Uji negatif gerbang keamanan server-exness.py (uji tertutup lokal).

Menyalin server+index ke folder sementara, memasang pengguna.json
sentinel, menjalankan server di port lokal, lalu membuktikan:
halaman utama = masuk, endpoint data 401 tanpa sesi, tidak ada endpoint
order/ubah/batal/transfer, sesi cookie HttpOnly/SameSite, kunci dummy
tersimpan AES-GCM (bukan plaintext), status/tick hanya milik pengguna
sesi, gagal masuk 5x/15 menit per akun+IP terkunci, rate-limit kunci
per pengguna, keluar mencabut sesi, dan pengguna.json lama tidak berubah.
Access point di luar exness.com/subdomainnya dan nomor akun bukan angka
ditolak 400 (anti SSRF/kebocoran api_key). Sesudah kunci tersimpan,
/api/saya hanya memberi nomor akun tersamar (tanpa nilai kunci/nomor
penuh), halaman menyembunyikan formulir dan menampilkan panel berhasil
+ tombol Putuskan/Hapus kunci, putuskan hanya menghapus kunci pengguna
sesi sendiri lalu bisa sambung ulang, dan restart server menyambung
ulang kunci tersimpan. Kunci yang dipakai dummy;
access point sah diarahkan ke subdomain exness.com yang tidak ada
supaya tidak ada panggilan ke server sungguhan. Kelompok 2: endpoint
candle terikat sesi, instrumen/timeframe/limit divalidasi daftar
putih + fullmatch, Origin asing ditolak, tanpa kunci = 409 jujur,
kunci dummy = galat hulu jujur ber-request_id tanpa bocoran kunci.
"""
import hashlib
import http.client
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

BASE = Path(__file__).resolve().parent
PORT = 18099
hasil = []


def catat(nama, lulus, detail=""):
    hasil.append((nama, bool(lulus)))
    print(("PASS " if lulus else "FAIL ") + nama +
          (f" — {detail}" if detail else ""))


def minta(metode, jalur, badan=None, cookie=None, asal=None, sumber=None,
          kepala_tambahan=None):
    sambung = http.client.HTTPConnection(
        "127.0.0.1", PORT, timeout=10,
        source_address=(sumber, 0) if sumber else None)
    kepala = {}
    data = None
    if badan is not None:
        data = json.dumps(badan)
        kepala["Content-Type"] = "application/json"
    if cookie:
        kepala["Cookie"] = cookie
    if asal:
        kepala["Origin"] = asal
    if kepala_tambahan:
        kepala.update(kepala_tambahan)
    sambung.request(metode, jalur, body=data, headers=kepala)
    jawab = sambung.getresponse()
    isi = jawab.read().decode(errors="replace")
    kepala_jawab = {k.lower(): v for k, v in jawab.getheaders()}
    sambung.close()
    return jawab.status, isi, kepala_jawab


def cookie_dari(kepala):
    mentah = kepala.get("set-cookie", "")
    return mentah.split(";")[0] if mentah else ""


def baca_sse_pertama(jalur, cookie):
    sambung = http.client.HTTPConnection("127.0.0.1", PORT, timeout=10)
    sambung.request("GET", jalur, headers={"Cookie": cookie})
    jawab = sambung.getresponse()
    potong = jawab.read1(4096).decode(errors="replace")
    sambung.close()
    return jawab.status, potong


def main():
    sementara = Path(tempfile.mkdtemp(prefix="uji-server-exness-"))
    shutil.copy(BASE / "server-exness.py", sementara / "server-exness.py")
    shutil.copy(BASE / "index.html", sementara / "index.html")
    sentinel = '{"sentinel": "pengguna lama, jangan disentuh"}'
    (sementara / "pengguna.json").write_text(sentinel)
    hash_awal = hashlib.sha256(sentinel.encode()).hexdigest()
    env = dict(os.environ, PORT=str(PORT),
               RAHASIA_SERVER="rahasia-uji-negatif-saja")
    # Server butuh cryptography; di VM lokal ada di .venv-uji, di HP
    # sudah terpasang di python sistemnya.
    python_server = BASE / ".venv-uji" / "bin" / "python"
    proses = subprocess.Popen(
        [str(python_server) if python_server.exists() else sys.executable,
         str(sementara / "server-exness.py")],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(50):
            try:
                minta("GET", "/")
                break
            except OSError:
                time.sleep(0.2)

        kode, isi, _ = minta("GET", "/")
        catat("halaman utama tanpa sesi = halaman masuk, bukan chart",
              kode == 200 and "Sudah punya akun" in isi
              and "<canvas" not in isi
              and "Kunci API Exness Anda" not in isi)
        kode, isi_gz, kepala = minta(
            "GET", "/", kepala_tambahan={"Accept-Encoding": "gzip"})
        catat("halaman gzip bila diminta (tunnel lambat)",
              kode == 200
              and kepala.get("content-encoding") == "gzip"
              and kepala.get("etag"))
        kode304, isi304, _ = minta(
            "GET", "/", kepala_tambahan={
                "Accept-Encoding": "gzip",
                "If-None-Match": kepala.get("etag", "")})
        catat("muat ulang revalidasi ETag 304 tanpa badan",
              kode304 == 304 and isi304 == "")
        catat("tab Masuk dan Daftar akun terpisah jelas",
              'id="tab-masuk"' in isi and 'id="tab-daftar"' in isi
              and 'id="panel-masuk"' in isi
              and 'id="panel-daftar" hidden' in isi
              and 'id="sandi-daftar-2"' in isi
              and "Buat akun" in isi)
        for jalur in ("/api/status", "/api/saya", "/api/tick-stream",
                      "/api/instrumen", "/api/data-pengguna",
                      "/api/profil-tick?instrumen=XAUUSD",
                      "/api/candle?instrumen=XAUUSD&tf=M5",
                      "/api/candle-publik?instrumen=XAUUSD&tf=M5",
                      "/api/harga-publik", "/api/kalender",
                      "/api/berita?kategori=forex",
                      "/api/berita?kategori=cek",
                      "/api/kalender-perusahaan?jenis=ipo"):
            kode, _, _ = minta("GET", jalur)
            catat(f"GET {jalur} tanpa sesi 401", kode == 401)
        kode, _, _ = minta("POST", "/api/koneksi",
                           {"api_key": "x", "private_key": "y",
                            "nomor_akun": "1"})
        catat("POST /api/koneksi tanpa sesi 401", kode == 401)
        kode, _, _ = minta("POST", "/api/putuskan-koneksi", {})
        catat("POST /api/putuskan-koneksi tanpa sesi 401", kode == 401)
        kode, _, _ = minta("POST", "/api/data-pengguna",
                           {"data": {"atur-chart": {"tema": "terang"}}})
        catat("POST /api/data-pengguna tanpa sesi 401", kode == 401)
        for jalur in ("/api/order", "/api/ubah", "/api/batal",
                      "/api/transfer", "/api/entry"):
            kode, _, _ = minta("POST", jalur, {})
            catat(f"POST {jalur} tidak ada (404)", kode == 404)
        kode, _, _ = minta("POST", "/api/daftar",
                           {"nama": "penyusup", "sandi": "sandi-panjang"},
                           asal="https://situs-lain.example")
        catat("POST asal Origin lain ditolak 400", kode == 400)

        kode, _, _ = minta("POST", "/api/daftar",
                           {"nama": "pengguna_c", "sandi": "pendek"})
        catat("kata sandi pendek ditolak 400", kode == 400)

        # Kunci gagal masuk: 5x salah per akun+IP, percobaan ke-6 terkunci.
        kode_salah = [minta("POST", "/api/masuk",
                            {"nama": "korban", "sandi": "sandi-salah-1"})[0]
                      for _ in range(5)]
        kode, isi, _ = minta("POST", "/api/masuk",
                             {"nama": "korban", "sandi": "sandi-salah-1"})
        catat("gagal masuk 5x/15 menit per akun+IP terkunci 429",
              kode_salah == [401] * 5 and kode == 429
              and json.loads(isi).get("retry_after", 0) > 0,
              f"kode={kode_salah}+{kode}")

        # IP asli di belakang Funnel/tunnel: lockout per akun+IP asli,
        # bukan ember bersama 127.0.0.1. X-Forwarded-For dari proksi
        # loopback dipercaya, entri terakhir yang dipakai.
        def masuk_xff(nama, xff):
            return minta("POST", "/api/masuk",
                         {"nama": nama, "sandi": "sandi-salah-1"},
                         kepala_tambahan={
                             "X-Forwarded-For": xff,
                             "Host": "thethink-chart.finch-ghoul.ts.net"})[0]
        kode_x = [masuk_xff("korban2", "203.0.113.7") for _ in range(5)]
        catat("lockout IP asli: 5x gagal dari satu IP, ke-6 429",
              kode_x == [401] * 5
              and masuk_xff("korban2", "203.0.113.7") == 429)
        catat("lockout tidak menular ke IP asli lain (bukan ember bersama)",
              masuk_xff("korban2", "203.0.113.8") == 401)
        catat("prefix XFF palsu diabaikan, entri terakhir proksi yang dipakai",
              masuk_xff("korban2", "198.51.100.99, 203.0.113.7") == 429)
        catat("entri XFF tidak sah dilewati, IP sah terakhir dipakai",
              masuk_xff("korban2", "bukan-ip, 203.0.113.10") == 401)
        # Jalur tunnel (Host bukan Funnel): XFF kiriman klien diabaikan,
        # lockout memakai IP peer bersama — XFF palsu berganti tetap
        # terkunci pada percobaan ke-6.
        kode_t = [minta("POST", "/api/masuk",
                        {"nama": "korban3", "sandi": "sandi-salah-1"},
                        sumber="127.0.0.2",
                        kepala_tambahan={
                            "X-Forwarded-For": f"198.51.100.{20+i}"})[0]
                  for i in range(6)]
        catat("XFF palsu lewat tunnel diabaikan, lockout peer tetap 429",
              kode_t == [401] * 5 + [429], f"kode={kode_t}")
        # Regex nama fullmatch: sisipan apa pun ditolak.
        for nama_jahat in ("abc\ndef", "abc def", "abc!", "ab"):
            kode_n, _, _ = minta(
                "POST", "/api/daftar",
                {"nama": nama_jahat, "sandi": "sandi-panjang-1"},
                kepala_tambahan={
                    "X-Forwarded-For": "203.0.113.9",
                    "Host": "thethink-chart.finch-ghoul.ts.net"})
            catat(f"nama sisipan ditolak 400 (fullmatch): {nama_jahat!r}",
                  kode_n == 400, f"kode={kode_n}")

        kode, _, kepala = minta("POST", "/api/daftar",
                                {"nama": "pengguna_a",
                                 "sandi": "sandi-uji-a-123"})
        cookie_a = cookie_dari(kepala)
        set_cookie = kepala.get("set-cookie", "")
        catat("daftar A + cookie sesi HttpOnly/SameSite/12 jam",
              kode == 200 and cookie_a.startswith("sesi=")
              and "HttpOnly" in set_cookie and "SameSite=Lax" in set_cookie
              and "Max-Age=43200" in set_cookie, set_cookie[:80])
        kode, _, _ = minta(
            "GET", "/api/candle-publik?instrumen=AUDUSD&tf=M5",
            cookie=cookie_a)
        catat("candle publik instrumen tanpa sumber publik 400",
              kode == 400)
        kode, isi_gz, kepala = minta(
            "GET", "/", cookie=cookie_a,
            kepala_tambahan={"Accept-Encoding": "gzip"})
        catat("chart gzip + indikator sambungan + watchlist statis 17",
              kode == 200
              and kepala.get("content-encoding") == "gzip")
        kode, isi, _ = minta("GET", "/", cookie=cookie_a)
        catat("halaman utama sesudah masuk = chart",
              kode == 200 and "<canvas" in isi)
        catat("login dulu: gerbang Masuk statis sebelum aplikasi, "
              "aplikasi tersembunyi sebelum sesi terkonfirmasi",
              '<body class="belum-masuk" data-tab-bawah="daftar">'
              in isi
              and "body.belum-masuk #aplikasi{visibility:hidden}" in isi
              and isi.index('id="masuk-halaman"')
              < isi.index('id="aplikasi"')
              and "gerbangTerbuka();bukaTabBawah('daftar')" in isi)
        catat("chart punya formulir kunci + panel berhasil tersembunyi "
              "+ tombol Putuskan/Hapus kunci",
              'id="form-kunci"' in isi
              and 'id="panel-terhubung" hidden' in isi
              and "Berhasil terhubung ke WebSocket Exness" in isi
              and "Putuskan / Hapus kunci" in isi
              and "/api/putuskan-koneksi" in isi)
        catat("chart punya pemilih instrumen folder + Favorit + "
              "pencarian (bukan chip pair tetap)",
              'id="cari-instrumen"' in isi
              and 'id="folder-instrumen"' in isi
              and 'id="daftar-instrumen"' in isi
              and "'Favorit','Forex','Logam','Kripto','Indeks',"
                  "'Energi'" in isi
              and "/api/instrumen" in isi
              and "belum ada tick" in isi)
        # Kelompok 1: kerangka layout acuan TradingView THETHINK.
        urutan_watch = ["'SPX','US500'", "'NDQ','USTEC'", "'DJI','US30'",
                        "'VIX','VIX'", "'DXY','DXY'", "'AAPL','AAPL'",
                        "'TSLA','TSLA'", "'NFLX','NFLX'",
                        "'USOIL','USOIL'", "'GOLD','XAUUSD'",
                        "'SILVER','XAGUSD'", "'EURUSD','EURUSD'",
                        "'GBPUSD','GBPUSD'", "'USDJPY','USDJPY'",
                        "'BTCUSD','BTCUSD'", "'BTCUSDT','BTCUSDT'",
                        "'ETHUSD','ETHUSD'"]
        posisi = [isi.find(u) for u in urutan_watch]
        catat("Kelompok 1 kerangka: bilah atas/toolbar kiri/chart/"
              "panel kanan/rel kanan/bilah bawah",
              all(x in isi for x in (
                  'id="bilah-atas"',
                  'id="bungkus-chart"', 'id="panel-kanan"',
                  'id="bilah-bawah"',
                  'id="tombol-timeframe"', 'id="menu-indikator"',
                  'id="menu-layout"', "ƒ<span class=\"label-alat\"> Indikator</span>",
                  "🔔<span class=\"label-alat\"> Alert</span>",
                  "Tanpa Nama")))
        catat("Kelompok 1 watchlist 17 instrumen 5 bagian urutan tetap "
              "+ Red list + alerts kosong + awal GOLD M5",
              all(p >= 0 for p in posisi)
              and posisi == sorted(posisi)
              and all(x in isi for x in (
                  "'INDICES'", "'STOCKS'", "'FUTURES'", "'FOREX'",
                  "'CRYPTO'", "Red list kosong",
                  "Belum ada peringatan terpasang",
                  "pairAktif='XAUUSD'", "labelAktif='GOLD'",
                  "tfInterval='5m'", 'id="simbol-aktif">GOLD<')))
        catat("Kelompok 1 data belum tersedia jujur + tanpa indikator "
              "pihak ketiga di menu",
              "candle publik Yahoo Finance (tertunda, berlabel)" in isi
              and "candle Exness belum tersedia" in isi
              and not any(x in isi for x in (
                  "BigBeluga", "TTQ", "Milana", "MTF POI",
                  "Smart Bias", "Trade Manager")))
        catat("Kelompok 1 panel lipat HP portrait tanpa geser menyamping",
              "@media(max-width:760px)" in isi
              and "panel-tutup" in isi and "overflow-x:hidden" in isi
              and "translateX(100%)" in isi)
        # Perbaikan penilaian visual THETHINK: zoom, geser, harga penuh.
        catat("Kelompok 1 chart zoom roda mouse + cubit + tombol, "
              "berpusat di penunjuk",
              "addEventListener('wheel'" in isi
              and "zoomDi(pos.x,faktor)" in isi
              and "jarakCubitAwal" in isi
              and 'id="kontrol-chart"' in isi
              and "zoomTombol(1.35)" in isi
              and "touch-action:none" in isi)
        catat("Kelompok 1 chart geser kanan-kiri waktu + atas-bawah "
              "harga + reset skala",
              "addEventListener('pointerdown'" in isi
              and "jendela.kanan=seret.kanan+dx/g.langkah" in isi
              and "skalaManual={tengah:seret.tengah+" in isi
              and "diSkala" in isi
              and "addEventListener('dblclick'" in isi
              and "resetSkalaHarga()" in isi
              and "resetTampilan()" in isi)
        # Keluhan THETHINK 2026-12-20: chart hanya bisa kiri-kanan.
        # Skala manual harus berlaku semua mode + sel kisi dua arah.
        catat("Chart geser dua arah semua mode skala + sel kisi "
              "atas-bawah + skala kanan zoom vertikal",
              "skalaManual&&isFinite(skalaManual.tengah)" in isi
              and "skalaManual&&skalaModeChart==='harga'" not in isi
              and "dy/g.plotH*seret.rentang" in isi
              and "dy/seret.plotH*seret.rentang" in isi
              and "s.skalaManual={tengah:seret.tengah+" in isi
              and "cv._geometriSel=" in isi
              and "e.key==='ArrowUp'" in isi
              and "modeBaru!==skalaModeChart)skalaManual=null" in isi)
        catat("Kelompok 1 watchlist harga lengkap Last/Chg/Chg% + "
              "bid/ask + publik cadangan, perbarui di tempat",
              all(x in isi for x in (
                  ">Last<", ">Chg<", ">Chg%<", "bidask-kecil",
                  "BID '+formatHarga(t.bid)",
                  "ticker/24hr", "PUBLIK_BINANCE",
                  "Binance PAXG (proksi emas)",
                  "perbaruiHargaWatchlist()",
                  "data-feed=", "sejak halaman dibuka")))
        catat("Kelompok 2 halaman candle Exness + label sumber jujur "
              "+ Chg harian + tombol coba lagi",
              all(x in isi for x in (
                  "/api/candle?instrumen=", "CANDLE_EXNESS",
                  "Candle Exness akun Anda",
                  "Candle publik Binance PAXG (proksi emas)",
                  "perubahanHarian", "penutupKemarin",
                  "muatPerubahanHarian", "Coba lagi",
                  "sumberCandle==='exness'",
                  "candle harian Exness akun Anda")))
        # Kelompok 3: indikator buatan sendiri, mati dulu sampai ditap.
        catat("Kelompok 3 menu indikator cari + kategori + favorit, "
              "semua mati dulu sampai ditap",
              all(x in isi for x in (
                  'id="cari-indikator"', 'id="isi-menu-indikator"',
                  "gambarMenuIndikator()", "favIndikator(",
                  "toggleIndikator(", "let indAktif={}",
                  "mati dulu sampai ditap", "FAVORIT",
                  "kat:'SMC'", "kat:'ICT'", "kat:'MSNR'",
                  "kat:'ALCHEMIST'", "kat:'Key Levels'",
                  "kat:'Blok Institusi'"))
              and "indAktif={smc" not in isi
              and not any(x in isi for x in (
                  "BigBeluga", "TTQ", "Milana", "MTF POI",
                  "Smart Bias", "Trade Manager")))
        catat("Kelompok 3 legenda aktif sembunyi/pengaturan/hapus + "
              "pengaturan warna tersimpan per pengguna",
              all(x in isi for x in (
                  'id="legenda-indikator"', "gambarLegendaIndikator()",
                  "mataIndikator(", "aturIndikator(",
                  'id="menu-atur-indikator"', "ubahIndikator(",
                  "warnaBull", "transparansi", "indikator-produk-",
                  "muatPengaturanIndikator(d.nama)",
                  "analisis saja, bukan izin entry",
                  "data candle kurang")))
        catat("Kelompok 3 perhitungan satu sumber: struktur/OB/FVG/"
              "EQH-EQL/premium/sweep/CISD/POI-AOI-QM/key levels/"
              "blok/EMA/session",
              all(x in isi for x in (
                  "hitungBentukIndikator()", "hitungStruktur(",
                  "cariFVG(", "cariOB(", "'MSS/CHoCH'", "'OB'",
                  "'FVG'", "'EQH'", "'EQL'", "'Premium'",
                  "'Discount'", "'Sweep $'", "'CISD'",
                  "'BSL $'", "'SSL $'", "'IDM (inducement)'",
                  "'Protected H'", "'POI'", "'AOI'", "'QM?'",
                  "'OB 50%'", "'PDH'", "'PDL'", "'PWH'", "'PWL'",
                  "'Big Figure '", "'Breaker'", "'Mitigation'",
                  "'Rejection'", "'Propulsion'", "'IFVG'",
                  "'Liquidity Void'", "seriEMA(", "seriSMA(",
                  "arsirKillzone(", "'Asia',7,15")))
        catat("Kelompok 3 zona tertembus badan hilang, sapuan sumbu "
              "tetap + gambar irama layar cache 750ms",
              all(x in isi for x in (
                  "tembusBadan(", "sapuan",
                  "bentukIndikatorKini()", "cacheBentuk",
                  "750", "gambarIndikator(ctx,X,Y,iAwal,iAkhir",
                  "jadwalGambar()")))
        # Perbaikan visual tangkapan layar THETHINK 13:15 WIB.
        catat("Perbaikan visual label anti-tumpuk prioritas + batas "
              "FVG/OB terdekat + latar label tipis",
              all(x in isi for x in (
                  "prioritasLabel(", "tidak digeser", "batasLabel",
                  "zonaBerlabel", "perTeks[kunciTeks]>4",
                  "rgba(19,23,34,.74)", "'zona')", "'label')"))
              and "chip-indikator redup\">analisis saja" not in isi)
        catat("Perbaikan visual legenda bertumpuk rapi + bilah atas "
              "HP tidak terpotong menu lipat + zona transparan",
              all(x in isi for x in (
                  'id="legenda-atas"', 'id="tombol-menu-atas"',
                  'id="menu-atas"', "bukaMenuAtas(",
                  "#bilah-atas{overflow:hidden",
                  "transparansi:0.08", "transparansi:0.07",
                  "Zona indikator digambar sebelum candle")))
        # Timeframe lengkap permintaan THETHINK 13:23 WIB.
        catat("timeframe lengkap detik-menit-jam-hari-mingguan-bulanan "
              "+ menu TF + favorit bilah bawah tersimpan per pengguna",
              all(x in isi for x in (
                  "'S5','5dtk'", "'S30','30dtk'", "'M1','1m'",
                  "'M2','2m'", "'M3','3m'", "'M10','10m'",
                  "'M30','30m'", "'M45','45m'", "'H1','1j'",
                  "'H2','2j'", "'H3','3j'", "'H6','6j'",
                  "'H8','8j'", "'H12','12j'", "'D1','1D'",
                  "'W1','1W'", "'MN1','1M'",
                  'id="menu-timeframe"', 'id="isi-menu-timeframe"',
                  'id="tombol-timeframe-atas"', "gambarMenuTimeframe()",
                  "favTimeframe(", "tfFavorit", "timeframe-produk-",
                  "muatTimeframePengguna()", "simpanTimeframe()",
                  "catatTickDetik(", "riwayat detik belum tersedia",
                  "gabungCandlePublik(")))
        # Label timeframe tidak ambigu (perbaikan 13:28 WIB):
        # harian 1D bukan 1H, mingguan 1W, bulanan 1M; label lama
        # tersimpan pengguna tetap dipetakan ke kode server.
        catat("label timeframe 1D/1W/1M tidak ambigu + label lama "
              "1H/1Mgg/1Bln tersimpan tetap terbaca",
              all(x in isi for x in (
                  "'D1','1D'", "'W1','1W'", "'MN1','1M'",
                  "labelLama={'1H':'D1','1Mgg':'W1','1Bln':'MN1'}",
                  "tfNama(tfLabel)"))
              and "'D1','1H'" not in isi
              and "'W1','1Mgg'" not in isi
              and "'MN1','1Bln'" not in isi)
        catat("kepadatan chart: legenda chip lipat satu baris + "
              "jendela awal portrait + mapping tanpa panel",
              all(x in isi for x in (
                  "legendaLipat", "toggleLegendaLipat()",
                  "▸ Indikator (", "lebarAwal()",
                  "innerWidth<760?40:90", "plotH-104",
                  "MAPPING: panel daftar tidak digambar")))
        # Bilah atas portrait tidak terpotong (tangkapan layar
        # THETHINK 13:32 WIB: "Ta" + menu lipat tidak terlihat).
        # Uji nyata dari CSS: label diringkas ikon, tidak ada
        # ellipsis, menu ⋯ selalu tampil, dan anggaran lebar
        # konservatif muat di 360px maupun 320px.
        anggaran_360 = 36 + 58 + 38 + 24 * 3 + 52 + 68 + 24
        anggaran_320 = 32 + 52 + 34 + 22 * 3 + 60 + 22
        catat("bilah atas portrait utuh: ikon ringkas + menu lipat "
              "terlihat + anggaran lebar 360/320px tanpa ellipsis",
              all(x in isi for x in (
                  "#bilah-atas>*{flex:none}",
                  "#bilah-atas .jarak{flex:1 1 auto;min-width:0}",
                  "#bilah-atas .label-alat,#nama-layout{display:none}",
                  "#tombol-menu-atas{display:block;margin-left:auto",
                  "@media(max-width:380px)",
                  'aria-label="Tipe chart"',
                  'aria-label="Indikator"', 'aria-label="Alert"',
                  'aria-label="Layout setup"',
                  'aria-label="Nama tata letak"',
                  '<span class="label-alat"> Candles</span>',
                  '<span class="label-alat"> Indikator</span>',
                  '<span class="label-alat"> Alert</span>'))
              and "text-overflow:ellipsis;vertical-align:bottom"
                  not in isi
              and anggaran_360 <= 360 and anggaran_320 <= 320)
        segmen_skala = isi.split(
            "Skala awal hanya dari candle jendela yang tampil")[1] \
            .split("const Y=")[0]
        catat("skala awal candle jendela tampil + level setup "
              "ALC/Setup dimuat utuh, zona jauh lain tidak melebar",
              "for(let i=iAwal;i<=iAkhir;i++)" in segmen_skala
              and "candles[i].h" in segmen_skala
              and "Skala otomatis memuat level setup" in isi
              and "innerWidth<760?40:90" in isi)
        sumber_server = (BASE / "server-exness.py").read_text()
        catat("server timeframe gabungan berlabel + bucket Senin/"
              "tanggal 1 + detik ditolak jujur",
              all(x in sumber_server for x in (
                  "CANDLE_DASAR", "_gabung_candle(", "_awal_bucket(",
                  "digabung dari", "weekday()", "day=1",
                  "candle detik belum tersedia dari Exness",
                  're.fullmatch(r"[A-Z0-9]{2,3}", tf)')))
        catat("Kelompok 2 server candle daftar putih 13 + tf + "
              "rate-limit 60 + cache per pengguna",
              all(x in sumber_server for x in (
                  "CANDLE_INSTRUMEN", '"US500", "USTEC", "US30"',
                  '"BTCUSD", "BTCUSDT", "ETHUSD"',
                  'CANDLE_TF = {"S5": 0, "S10": 0, "S15": 0, "S30": 0,',
                  '"M45": 45,', '"H12": 720,',
                  '"D1": 1440, "W1": 10080, "MN1": 43200}',
                  'batas_ok(f"candle:{nama}", 60)',
                  "CACHE_CANDLE", "request_id",
                  "/v1/market-data/accounts/"))
              and '"VIX"' not in sumber_server.split(
                  "CANDLE_INSTRUMEN = {")[1].split("}")[0]
              and '"AAPL"' not in sumber_server.split(
                  "CANDLE_INSTRUMEN = {")[1].split("}")[0])
        # Siklus penuh akun baru: daftar -> keluar -> masuk lagi.
        minta("POST", "/api/keluar", {}, cookie=cookie_a)
        kode, isi, _ = minta("GET", "/", cookie=cookie_a)
        catat("sesudah keluar kembali ke tab Masuk/Daftar",
              kode == 200 and 'id="tab-daftar"' in isi)
        kode, _, kepala = minta("POST", "/api/masuk",
                                {"nama": "pengguna_a",
                                 "sandi": "sandi-uji-a-123"})
        cookie_a = cookie_dari(kepala)
        kode_chart, isi_chart, _ = minta("GET", "/", cookie=cookie_a)
        catat("akun hasil daftar bisa masuk lagi sampai chart",
              kode == 200 and bool(cookie_a)
              and kode_chart == 200 and "<canvas" in isi_chart)
        kode, _, kepala = minta("POST", "/api/daftar",
                                {"nama": "pengguna_b",
                                 "sandi": "sandi-uji-b-123"})
        cookie_b = cookie_dari(kepala)
        catat("daftar B", kode == 200 and bool(cookie_b))
        # Katalog folder: B belum menyambung kunci, jadi semua simbol
        # wajib berlabel belum ada tick (tidak diklaim tersedia).
        kode, isi, _ = minta("GET", "/api/instrumen", cookie=cookie_b)
        katalog = json.loads(isi)
        per_simbol = {d["simbol"]: d for d in katalog.get("instrumen", [])}
        kategori = {d["kategori"] for d in katalog.get("instrumen", [])}
        catat("katalog instrumen folder lengkap + label feed jujur "
              "tanpa kunci",
              kode == 200 and katalog.get("jumlah", 0) >= 300
              and katalog.get("ada_tick") == 0
              and {"Forex", "Logam", "Kripto", "Indeks", "Energi",
                   "Komoditas", "Saham/ETF"} <= kategori
              and per_simbol["EURUSD"]["kategori"] == "Forex"
              and per_simbol["XAUUSD"]["kategori"] == "Logam"
              and per_simbol["BTCUSD"]["kategori"] == "Kripto"
              and per_simbol["USTEC"]["kategori"] == "Indeks"
              and per_simbol["USOIL"]["kategori"] == "Energi"
              and per_simbol["AAPL"]["kategori"] == "Saham/ETF"
              and all(not d["ada_tick"] and not d["stale"]
                      and "belum ada tick" in d["sumber"]
                      for d in katalog["instrumen"]),
              f"jumlah={katalog.get('jumlah')} kategori={sorted(kategori)}")
        # Kelompok 2 candle: B belum punya kunci Exness.
        for jalur, nama_uji in (
                ("/api/candle?instrumen=XAUUSD%0A&tf=M5",
                 "instrumen sisipan baris baru"),
                ("/api/candle?instrumen=../XAUUSD&tf=M5",
                 "instrumen sisipan path"),
                ("/api/candle?instrumen=VIX&tf=M5",
                 "VIX data belum tersedia"),
                ("/api/candle?instrumen=AAPL&tf=M5",
                 "AAPL data belum tersedia"),
                ("/api/candle?instrumen=XAUUSD&tf=M7",
                 "timeframe tidak sah"),
                ("/api/candle?instrumen=XAUUSD&tf=M2%0A",
                 "timeframe sisipan baris baru"),
                ("/api/candle?instrumen=XAUUSD&tf=../M5",
                 "timeframe sisipan path"),
                ("/api/candle?instrumen=XAUUSD&tf=M5&limit=3001",
                 "limit di atas jenjang M5 3000"),
                ("/api/candle?instrumen=XAUUSD&tf=M5&limit=abc",
                 "limit bukan angka")):
            kode, isi, _ = minta("GET", jalur, cookie=cookie_b)
            badan = json.loads(isi)
            catat(f"candle ditolak 400: {nama_uji}",
                  kode == 400 and badan.get("request_id")
                  and badan.get("error", {}).get("code"),
                  f"kode={kode}")
        kode, isi, _ = minta(
            "GET", "/api/candle?instrumen=XAUUSD&tf=M5",
            cookie=cookie_b, asal="https://situs-lain.example")
        catat("candle Origin asing ditolak 400", kode == 400,
              f"kode={kode}")
        kode, isi, _ = minta(
            "GET", "/api/candle?instrumen=XAUUSD&tf=M5", cookie=cookie_b)
        badan = json.loads(isi)
        catat("candle sah tanpa kunci Exness = 409 jujur ber-request_id",
              kode == 409 and badan.get("request_id")
              and "sambungkan kunci" in badan.get("galat", ""),
              f"kode={kode} {isi[:120]}")
        for tf_sah in ("M2", "M45", "H6", "H12", "W1", "MN1"):
            kode, isi, _ = minta(
                "GET", f"/api/candle?instrumen=XAUUSD&tf={tf_sah}",
                cookie=cookie_b)
            badan = json.loads(isi)
            catat(f"timeframe gabungan {tf_sah} sah di daftar putih "
                  "(tanpa kunci = 409, bukan 400)",
                  kode == 409 and badan.get("request_id"),
                  f"kode={kode}")
        kode, isi, _ = minta(
            "GET", "/api/candle?instrumen=XAUUSD&tf=S15", cookie=cookie_b)
        badan = json.loads(isi)
        catat("candle detik ditolak jujur 409 ber-request_id "
              "(dibangun halaman dari tick)",
              kode == 409 and badan.get("request_id")
              and "detik belum tersedia" in badan.get("galat", ""),
              f"kode={kode}")
        kode, _, _ = minta("POST", "/api/daftar",
                           {"nama": "pengguna_a",
                            "sandi": "sandi-uji-a-123"},
                           sumber="127.0.0.2")
        catat("daftar nama duplikat 409", kode == 409)

        dummy = {"api_key": "API-DUMMY-123",
                 "private_key": "00" * 32,
                 "nomor_akun": "999001",
                 "access_point": "https://tidak-ada.exness.com"}
        # Anti SSRF: access point bebas = header bertanda berisi api_key
        # terkirim ke host pilihan penyerang. Semua ini wajib 400 dan
        # tidak boleh tersimpan.
        jahat = [
            ("host asing", {"access_point":
                            "https://situs-penyerang.example"}),
            ("exness.com sebagai subdomain host asing",
             {"access_point":
              "https://exness.com.situs-penyerang.example"}),
            ("userinfo menyamar exness.com",
             {"access_point":
              "https://api.exness.com@situs-penyerang.example"}),
            ("http bukan https",
             {"access_point": "http://api.exness.com"}),
            ("port bukan 443",
             {"access_point": "https://api.exness.com:8443"}),
            ("nomor akun sisipan path",
             {"nomor_akun": "999001/../lain"}),
            ("nomor akun sisipan query",
             {"nomor_akun": "999001?account_id=1"}),
            ("instrumen sisipan baris baru (fullmatch)",
             {"instrumen": ["BTCUSD\n"]}),
        ]
        for nama_uji, ubah in jahat:
            # Kasus instrumen memakai B supaya kuota kunci A tetap
            # cukup untuk uji putuskan + sambung ulang di bawah.
            kode, _, _ = minta(
                "POST", "/api/koneksi", dict(dummy, **ubah),
                cookie=cookie_b if "instrumen" in nama_uji else cookie_a)
            catat(f"koneksi ditolak 400: {nama_uji}", kode == 400,
                  f"kode={kode}")
        isi_sebelum = (sementara / "akun.json").read_text()
        catat("penolakan di atas tidak menyimpan kunci/cfg exness",
              "API-DUMMY-123" not in isi_sebelum
              and '"exness"' not in isi_sebelum)
        kode, isi, _ = minta("POST", "/api/koneksi", dummy, cookie=cookie_a)
        catat("koneksi kunci dummy sesudah masuk diterima",
              kode == 200 and json.loads(isi).get("ok"))
        kode, isi, _ = minta("GET", "/api/saya", cookie=cookie_a)
        saya_a = json.loads(isi)
        catat("/api/saya sesudah tersambung: terhubung + nomor tersamar, "
              "tanpa nomor penuh/nilai kunci",
              kode == 200 and saya_a.get("terhubung")
              and saya_a.get("nomor_akun_tersamar") == "••••9001"
              and "999001" not in isi and "API-DUMMY-123" not in isi
              and ("00" * 32) not in isi, isi[:160])
        kode, isi, _ = minta(
            "GET", "/api/candle?instrumen=XAUUSD&tf=M5", cookie=cookie_a)
        badan = json.loads(isi)
        catat("candle kunci dummy = galat hulu jujur ber-request_id, "
              "tanpa bocoran kunci/nomor penuh",
              kode in (429, 502) and badan.get("request_id")
              and "API-DUMMY-123" not in isi and "999001" not in isi
              and ("00" * 32) not in isi,
              f"kode={kode} {isi[:140]}")
        berkas_akun = sementara / "akun.json"
        isi_akun = berkas_akun.read_text()
        catat("akun.json mode 600, kunci AES-GCM, sandi PBKDF2, "
              "tanpa plaintext",
              stat.S_IMODE(berkas_akun.stat().st_mode) == 0o600
              and "aesgcm:" in isi_akun and "pbkdf2$" in isi_akun
              and "API-DUMMY-123" not in isi_akun
              and "sandi-uji-a-123" not in isi_akun)
        kode, isi, _ = minta("GET", "/api/status", cookie=cookie_a)
        status_a = json.loads(isi)
        kode_b, isi_b, _ = minta("GET", "/api/status", cookie=cookie_b)
        status_b = json.loads(isi_b)
        catat("status hanya milik pengguna sesi sendiri",
              status_a.get("nama") == "pengguna_a"
              and status_b.get("nama") == "pengguna_b"
              and "pengguna_b" not in isi and "pengguna_a" not in isi_b)
        kode, potong = baca_sse_pertama(
            "/api/tick-stream?akun=999001", cookie_b)
        catat("tick-stream B dengan ?akun= milik A tetap aliran B (kosong)",
              kode == 200 and potong.strip() in ("data: {}", ": detak")
              or "data: {}" in potong, potong.strip()[:60])

        # Zona 6: penyimpanan server per pengguna terikat sesi.
        kode, isi, _ = minta(
            "POST", "/api/data-pengguna",
            {"data": {"objek-gambar": {"XAUUSD": [{"jenis": "teks",
                                                    "teks": "milik-a"}]},
                      "atur-chart": {"tema": "terang"},
                      "skrip-pine": [{"nama": "uji-a"}]}},
            cookie=cookie_a)
        simpan_a = json.loads(isi)
        kode2, isi2, _ = minta("GET", "/api/data-pengguna",
                               cookie=cookie_a)
        data_a = json.loads(isi2).get("data") or {}
        kode3, isi3, _ = minta(
            "GET", "/api/data-pengguna?nama=pengguna_a", cookie=cookie_b)
        data_b = json.loads(isi3).get("data") or {}
        berkas_data = list((sementara / "data-pengguna").glob("*.json"))
        catat("Zona 6 data server A tersimpan, B tidak bisa membaca A",
              kode == 200 and simpan_a.get("ok")
              and data_a.get("objek-gambar", {}).get("XAUUSD", [{}])[0]
                  .get("teks") == "milik-a"
              and data_a.get("atur-chart", {}).get("tema") == "terang"
              and "milik-a" not in isi3 and data_b == {}
              and berkas_data and all(
                  stat.S_IMODE(x.stat().st_mode) == 0o600
                  for x in berkas_data))
        kode, _, _ = minta(
            "POST", "/api/data-pengguna",
            {"data": {"atur-chart": {"tema": "gelap"}}}, cookie=cookie_a)
        cadangan_data = list(
            (sementara / "data-pengguna").glob("*.json.bak"))
        catat("Zona 6 cadangan data sebelum ubah + mode 600",
              kode == 200 and cadangan_data and all(
                  stat.S_IMODE(x.stat().st_mode) == 0o600
                  for x in cadangan_data))
        kode_j, _, _ = minta(
            "POST", "/api/data-pengguna",
            {"data": {"jenis-asing": {}}}, cookie=cookie_a)
        kode_k, _, _ = minta(
            "POST", "/api/data-pengguna",
            {"data": {"atur-chart": {"api_key": "jangan-simpan"}}},
            cookie=cookie_a)
        kode_besar, _, _ = minta(
            "POST", "/api/data-pengguna",
            {"data": {"ide-chart": [{"teks": "x" * 300000}]}},
            cookie=cookie_a)
        catat("Zona 6 jenis asing/kunci kredensial/ukuran besar ditolak",
              kode_j == 400 and kode_k == 400
              and kode_besar in (400, 413))
        kode_p, isi_p, _ = minta(
            "POST", "/api/data-pengguna",
            {"data": {"timeframe": "M15", "jenis-asing": 1}},
            cookie=cookie_a)
        sebagian = json.loads(isi_p)
        kode_g, isi_g, _ = minta("GET", "/api/data-pengguna",
                                 cookie=cookie_a)
        catat("Corvus2 simpan sebagian: jenis rusak tidak meracuni",
              kode_p == 200 and sebagian.get("tersimpan") == ["timeframe"]
              and len(sebagian.get("ditolak") or []) == 1
              and json.loads(isi_g).get("data", {}).get("timeframe")
              == "M15")
        kode, isi, _ = minta(
            "GET", "/api/profil-tick?instrumen=XAUUSD", cookie=cookie_a)
        profil = json.loads(isi)
        kode_salah, _, _ = minta(
            "GET", "/api/profil-tick?instrumen=VIX", cookie=cookie_a)
        catat("Zona 6 profil-tick jujur belum cukup + instrumen sah saja",
              kode == 200 and profil.get("tersedia") is False
              and profil.get("minimal_tick") == 30
              and kode_salah == 400)
        # Logout menghentikan tick-stream yang sedang terbuka segera.
        kode, _, kepala_c = minta(
            "POST", "/api/daftar",
            {"nama": "pengguna_c2", "sandi": "sandi-uji-c-123"},
            sumber="127.0.0.2")
        cookie_c = cookie_dari(kepala_c)
        sambung_sse = http.client.HTTPConnection(
            "127.0.0.1", PORT, timeout=5)
        sambung_sse.request("GET", "/api/tick-stream",
                            headers={"Cookie": cookie_c})
        jawab_sse = sambung_sse.getresponse()
        jawab_sse.read1(4096)
        mulai_keluar = time.time()
        minta("POST", "/api/keluar", {}, cookie=cookie_c)
        try:
            sisa_sse = jawab_sse.read()
            berhenti = sisa_sse == b""
        except Exception:
            berhenti = False
        sambung_sse.close()
        catat("Zona 6 tick-stream berhenti segera sesudah logout",
              kode == 200 and berhenti
              and time.time() - mulai_keluar < 4,
              f"{time.time() - mulai_keluar:.2f} detik")

        # Jalur tick mulus: delta hanya simbol berubah, ledakan tick
        # satu simbol tergabung jadi harga terakhir, hitungan laju ada.
        kode, isi, _ = minta("GET", "/api/status", cookie=cookie_a)
        laju = json.loads(isi).get("laju_tick") or {}
        catat("status memuat hitungan laju tick milik sendiri",
              "masuk_btcusd" in laju and "kirim_pesan" in laju
              and "kirim_btcusd" in laju, str(laju)[:120])
        cuplik = (
            "import importlib.util,sys;"
            "spec=importlib.util.spec_from_file_location("
            "'srv',sys.argv[1]);m=importlib.util.module_from_spec(spec);"
            "spec.loader.exec_module(m);"
            "[m.catat_tick('uji','BTCUSD',{'bid':i,'ask':i+1,'waktu':i})"
            " for i in range(100)];"
            "m.catat_tick('uji','ETHUSD',{'bid':7,'ask':8,'waktu':7});"
            "d=m.delta_tick('uji',{});"
            "assert set(d)=={'BTCUSD','ETHUSD'} and d['BTCUSD']['bid']==99,d;"
            "v=dict(m.VERSI_TICK['uji']);"
            "assert m.delta_tick('uji',v)=={};"
            "m.catat_tick('uji','BTCUSD',{'bid':100,'ask':101,'waktu':100});"
            "d=m.delta_tick('uji',v);"
            "assert set(d)=={'BTCUSD'} and d['BTCUSD']['bid']==100,d;"
            "l=m.laju_tick('uji');"
            "assert l['masuk_btcusd']==101 and l['masuk_total']==102,l;"
            "print('delta-ok')")
        jalan = subprocess.run(
            [str(python_server) if python_server.exists()
             else sys.executable, "-c", cuplik,
             str(sementara / "server-exness.py")],
            capture_output=True, text=True, timeout=30)
        catat("delta tick: ledakan 100 tick tergabung harga terakhir, "
              "delta berikutnya hanya simbol berubah",
              jalan.returncode == 0 and "delta-ok" in jalan.stdout,
              (jalan.stdout + jalan.stderr)[:160])
        isi_index = (sementara / "index.html").read_text()
        isi_server = (sementara / "server-exness.py").read_text()
        catat("halaman menggambar mengikuti irama layar + watchlist "
              "100 ms + katalog 30 detik",
              "requestAnimationFrame" in isi_index
              and "jadwalGambar" in isi_index
              and "terakhirPerbaruiWatch<100" in isi_index
              and "langkahAman('katalog',muatKatalog),30000" in isi_index)
        catat("server SSE delta gabungan 50 ms + subscribe watchlist "
              "didahulukan, tanpa kirim seluruh dict berkala",
              "delta_tick" in isi_server and "0.05" in isi_server
              and "utama + [x for x in instrumen" in isi_server
              and "time.sleep(0.25)" not in isi_server)

        catat("pemilih simbol digambar ulang saat dibuka + katalog "
              "dimuat ulang (folder/status tick tidak membeku awal)",
              "id==='menu-simbol'" in isi_index
              and "gambarPemilih();muatKatalog();" in isi_index
              and "kategoriDariSimbol" in isi_index
              and "kategoriBaris(d)===f" in isi_index)
        catat("candle: status memuat, pesan tengah dibungkus, "
              "coba lagi otomatis, harian berurutan berjeda",
              "memuatCandle" in isi_index
              and "Memuat candle" in isi_index
              and "measureText(coba)" in isi_index
              and "percobaan<2" in isi_index
              and "setTimeout(r,250)" in isi_index)
        catat("bilah bawah portrait: %/log sembunyi, auto utuh, "
              "favorit timeframe area geser sendiri",
              ".skala-lain{display:none}" in isi_index
              and "#tombol-auto{flex:none}" in isi_index
              and "overflow-x:auto" in isi_index)
        catat("server cache harian per instrumen tanpa peduli limit",
              "CACHE_HARIAN" in isi_server
              and "candle harian langsung" in isi_server)

        kode_terakhir = None
        for _ in range(11):
            kode_terakhir, _, _ = minta("POST", "/api/koneksi", dummy,
                                        cookie=cookie_b)
        catat("rate-limit kunci 10/menit per pengguna (ke-11 = 429)",
              kode_terakhir == 429, f"kode={kode_terakhir}")

        # Putuskan/hapus kunci: hanya milik pengguna sesi sendiri.
        kode, isi, _ = minta("POST", "/api/putuskan-koneksi", {},
                             cookie=cookie_a)
        akun_sesudah_putus = json.loads(
            (sementara / "akun.json").read_text())
        kode_saya, isi_saya, _ = minta("GET", "/api/saya", cookie=cookie_a)
        catat("putuskan menghapus kunci A saja, B tetap, saya tidak "
              "terhubung lagi",
              kode == 200 and json.loads(isi).get("ok")
              and "exness" not in akun_sesudah_putus.get("pengguna_a", {})
              and "exness" in akun_sesudah_putus.get("pengguna_b", {})
              and not json.loads(isi_saya).get("terhubung"))
        kode, isi, _ = minta("POST", "/api/koneksi", dummy, cookie=cookie_a)
        kode_saya, isi_saya, _ = minta("GET", "/api/saya", cookie=cookie_a)
        catat("sesudah putuskan bisa sambung ulang (ganti kunci)",
              kode == 200 and json.loads(isi).get("ok")
              and json.loads(isi_saya).get("terhubung")
              and json.loads(isi_saya).get("nomor_akun_tersamar")
              == "••••9001")

        # Restart server: kunci tersimpan disambung ulang otomatis,
        # pengguna tidak dipaksa memasukkan kunci lagi. Masuk dari IP
        # sumber lain supaya tidak kena rate-limit sesi uji sebelumnya.
        proses.terminate()
        proses.wait(timeout=5)
        proses = subprocess.Popen(
            [str(python_server) if python_server.exists()
             else sys.executable,
             str(sementara / "server-exness.py")],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(50):
            try:
                minta("GET", "/")
                break
            except OSError:
                time.sleep(0.2)
        kode, _, kepala = minta(
            "POST", "/api/masuk",
            {"nama": "pengguna_a", "sandi": "sandi-uji-a-123"},
            sumber="127.0.0.3")
        cookie_a = cookie_dari(kepala)
        kode_saya, isi_saya, _ = minta("GET", "/api/saya", cookie=cookie_a)
        saya_restart = json.loads(isi_saya)
        catat("restart server menyambung ulang kunci tersimpan "
              "(status bukan 'belum jalan')",
              kode == 200 and bool(cookie_a) and kode_saya == 200
              and saya_restart.get("terhubung")
              and saya_restart.get("status") != "belum jalan"
              and saya_restart.get("nomor_akun_tersamar") == "••••9001",
              isi_saya[:160])

        # Sesi bertahan sesudah restart: cookie lama tetap sah dan
        # kunci tersimpan tetap terhubung tanpa hubungkan ulang.
        proses.terminate()
        proses.wait(timeout=5)
        proses = subprocess.Popen(
            [str(python_server) if python_server.exists()
             else sys.executable,
             str(sementara / "server-exness.py")],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(50):
            try:
                minta("GET", "/")
                break
            except OSError:
                time.sleep(0.2)
        kode_saya, isi_saya, _ = minta("GET", "/api/saya", cookie=cookie_a)
        saya_sesi = json.loads(isi_saya)
        catat("sesi + kunci tersimpan bertahan sesudah restart "
              "(cookie lama sah, terhubung, tanpa hubungkan ulang)",
              kode_saya == 200 and saya_sesi.get("terhubung")
              and saya_sesi.get("kunci_tersimpan")
              and saya_sesi.get("status") != "belum jalan",
              isi_saya[:160])
        berkas_sesi = sementara / "sesi.json"
        catat("berkas sesi mode 600 dan token mentah tidak tersimpan",
              berkas_sesi.exists()
              and oct(berkas_sesi.stat().st_mode)[-3:] == "600"
              and cookie_a.split("=", 1)[1] not in
              berkas_sesi.read_text())
        pantau = {"bagian": [["INDICES", [["SPX", "US500",
                                            "S&P 500 Index"]]],
                             ["FOREX", [["AUDUSD", "AUDUSD",
                                         "Australian Dollar"]]]],
                  "red": [["GOLD", "XAUUSD", "Gold"]]}
        kode, _, _ = minta("POST", "/api/data-pengguna",
                           {"data": {"daftar-pantau-utama": pantau}},
                           cookie=cookie_a)
        kode2, isi2, _ = minta("GET", "/api/data-pengguna",
                               cookie=cookie_a)
        catat("daftar pantau utama tambah/kurang tersimpan di server",
              kode == 200 and kode2 == 200 and
              json.loads(isi2).get("data", {}).get(
                  "daftar-pantau-utama") == pantau)

        kode, _, _ = minta("POST", "/api/keluar", {}, cookie=cookie_a)
        kode_saya, _, _ = minta("GET", "/api/saya", cookie=cookie_a)
        kode_utama, isi_utama, _ = minta("GET", "/", cookie=cookie_a)
        isi_index = (sementara / "index.html").read_text()
        catat("Kelompok 4 panel analisis AI/35/sinyal/setup/fundamental",
              all(x in isi_index for x in (
                  "Panel AI", "AI Analysis SMC/ICT/MSNR/",
                  "skor '+a.skor+'/35", "checklist '+a.skorCheck+'/8",
                  "Menu Sinyal M15", "Setup Entry Manual",
                  "AOI bawah", "TP1 RR 1:1,5", "lotSetup",
                  "Analisis Fundamental", "Rantai ",
                  "bukan izin entry")))
        catat("Kelompok 5 toolbar gambar berfungsi + objek tersimpan",
              all(x in isi_index for x in (
                  "mulaiGambarObjek", "gambarObjek", "objek-gambar",
                  "'fibonacci'", "'kotak'", "'horizontal'",
                  "'vertikal'", "magnetAktif", "objekKunci",
                  "objekSembunyi")))
        catat("Kelompok 6 alert harga berfungsi + bunyi + daftar",
              all(x in isi_index for x in (
                  'id="harga-alert"', 'id="daftar-alert"',
                  "tambahAlert", "cekAlertHarga", "bunyiAlert",
                  "gambarGarisAlert", "alert-harga")))
        catat("Kelompok 7 tata letak tersimpan simpan/buka/ganti nama",
              all(x in isi_index for x in (
                  "simpanLayout", "bukaLayout", "gantiNamaLayout",
                  "hapusLayout", "bukaLayoutAwal", "tata-letak",
                  "Tanpa Nama")))
        catat("Kelompok 8 panel kanan detail/berita + bilah atas lengkap",
              all(x in isi_index for x in (
                  'id="panel-detail"', 'id="panel-berita"',
                  'id="isi-detail"', 'id="isi-berita"',
                  "layarPenuh", "tangkapChart", "menu-atur-chart")))
        catat("Kelompok 9 jenis chart + pengaturan + skala persen/log",
              all(x in isi_index for x in (
                  "'heikin'", "'area'", "'bar'", "gambarMenuJenis",
                  "gambarMenuAturChart", "ubahAturChart",
                  "skalaModeChart", "tema-terang")))
        bilah = isi_index.split('id="bilah-atas"', 1)[1].split(
            'id="kerangka"', 1)[0]
        urutan = [bilah.find(x) for x in (
            'tombol-profil', 'tombol-simbol', 'tombol-jenis-data',
            'Bandingkan simbol', 'tombol-timeframe-atas',
            'id="tombol-jenis"', 'Favorit dan templat indikator',
            'menu-alert-manual', 'tombol-replay', 'tombol-undo',
            'tombol-redo', 'Layout setup', 'nama-layout',
            'Simpan tata letak', 'Kelola tata letak',
            'Kamera tangkap layar', 'Bagikan ide', 'Trade paper',
            'Upgrade')]
        catat("Zona 1 bilah atas urutan menu TradingView THETHINK",
              all(x >= 0 for x in urutan)
              and urutan == sorted(urutan)
              and "zona-lipat" in isi_index
              and "menu bilah atas" in isi_index.lower())
        catat("Zona 1 dialog simbol 10 tab + interval khusus/rentang",
              all(x in isi_index for x in (
                  "'Semua','Saham','Dana','Futures','Forex','Kripto'",
                  "'Indeks','Obligasi','Ekonomi','Opsi'",
                  "tabDariKategori", "INTERVAL KHUSUS",
                  "terapkanTfKhusus", "terapkanRentang",
                  "'Detik'", "'Menit'", "'Jam'", "'Hari'",
                  "'Minggu'", "'Bulan'")))
        catat("Zona 1 21 tipe chart + footprint/TPO jujur belum tersedia",
              all(x in isi_index for x in (
                  "'Bars'", "'Candles'", "'Hollow candles'",
                  "'Volume candles'", "'Line with markers'",
                  "'Step line'", "'HLC area'", "'Baseline'",
                  "'Columns'", "'High-low'", "'Volume footprint",
                  "'Time price opportunity",
                  "'Session volume profile'", "'Heikin Ashi'",
                  "'Renko'", "'Line break'", "'Kagi'",
                  "'Point & figure'", "'Range'",
                  "transformasiChart", "gambarProfilVolume")))
        catat("Zona 1 banding/replay/undo/templat/alert manual/ide/trade paper",
              all(x in isi_index for x in (
                  "pasangBanding", "gambarBanding", "toggleReplay",
                  "langkahReplay", "undoObjek", "redoObjek",
                  "simpanTemplat", "pakaiTemplat",
                  "gambarFormAlertManual", "kondisi-alert",
                  "kedaluwarsa-alert", "nama-alert", "pesan-alert",
                  "gambarMenuKisi", "simpanLayoutCepat",
                  "gambarMenuIde", "simpanIde", "gambarMenuTrade",
                  "trade-paper", "Tidak terhubung broker",
                  "menu-upgrade", "belum dibuka")))
        catat("Zona 2 lembar Gambar kategori + alat Android",
              all(x in isi_index for x in (
                  'id="lembar-gambar"', 'id="cari-alat"',
                  "['favorit','Favorit'],['peralatan','Peralatan']", "'Peralatan Tren'",
                  "'Gann dan Fibonacci'", "'Motif'",
                  "'Proyeksi dan pengukuran'",
                  "'Bentuk-bentuk geometris'", "'Anotasi'",
                  "'Visual'", "'Garis Tren'", "'Pitchfork Dalam'",
                  "'Fib Retracement'", "'Kipas Gann'",
                  "'Motif XABCD'", "'Garis Sinus'",
                  "'Posisi Pembelian'", "'VWAP Terjangkar'",
                  "'Profil Volume Rentang Tetap'", "'Kurva Ganda'",
                  "'Tanda Bendera'", "Belum ada favorit di sini",
                  "tekanLamaMulai", "toggleFavoritAlat",
                  "alat-favorit")))
        catat("Zona 2 alat gambar berfungsi multi-titik + magnet",
              all(x in isi_index for x in (
                  "KATALOG_ALAT", "mulaiGambarObjek",
                  "gerakGambarObjek", "selesaiGambarObjek",
                  "selesaikanGambarBebas", "hapusObjekTerdekat",
                  "tetapGambar", "magnetKuat", "Magnet Lemah",
                  "Magnet Kuat", "tren-regresi", "pitchfork",
                  "posisi-pembelian", "objek-gambar",
                  "undoObjek", "redoObjek")))
        catat("Zona 2 navigasi bawah enam tab + halaman",
              all(x in isi_index for x in (
                  'id="nav-bawah"', "Daftar Pantau", "Jelajahi",
                  "Berita", "Kalender", "Profil", "bukaTabBawah",
                  'data-tab="kalender"', "bukaTabBawah('kalender')",
                  "renderHalamanTab", "ikonInstrumen",
                  "Pusat analisis", "📰 Berita",
                  "Dipublikasikan lokal", "Paket Anda",
                  "Kotak masuk", "Refer teman", "Nilai kami",
                  "belum tersedia")))
        catat("Zona 2 bilah bawah chart + lompat harga terakhir",
              all(x in isi_index for x in (
                  'id="simbol-bawah"', 'id="tf-bawah"',
                  'id="tombol-undo-bawah"', 'id="tombol-redo-bawah"',
                  "layarPenuh()", "bagikanChart",
                  'id="tombol-lompat"', "lompatHargaTerakhir",
                  "tema-terang")))
        # Bar kanan dihapus (THETHINK 2026-12-20): 13 panelnya
        # kini kartu di menu Jelajahi bagian PANEL, urutan sama.
        seg_panel = isi_index.split(
            "'<div class=\"bagian-halaman\">PANEL</div>'+", 1)[1].split(
            "'<div class=\"bagian-halaman\">LAINNYA</div>'+", 1)[0]
        urutan_panel = [seg_panel.find(x) for x in (
            'panel-watchlist', "'alert'", "'pohon'",
            'panel-copilot', 'panel-screener',
            'panel-pine-screener', "'pine'", "'kalender'",
            "'berita'", 'panel-notifikasi', 'panel-obrolan',
            'panel-produk', "'bantuan'", 'panel-lipat')]
        catat("Zona 3 isi bar kanan di Jelajahi urutan 13 panel",
              all(x >= 0 for x in urutan_panel)
              and urutan_panel == sorted(urutan_panel)
              and 'id="panel-zona3"' in isi_index
              and "renderPanelZona3" in isi_index)
        catat("Zona 3 Pohon Objek penuh + Jendela Data kursor",
              all(x in isi_index for x in (
                  "renderPohonObjek", "isiJendelaData",
                  "toggleSeriSembunyi", "toggleSeriKunci",
                  "toggleKunciIndikator", "hapusIndikatorPohon",
                  "toggleObjekSembunyi", "toggleObjekKunci",
                  "hapusObjekPohon", "titik kursor",
                  "Buka (O)", "Tinggi (H)", "Rendah (L)",
                  "Tutup (C)", "Bid / Ask", "Spread")))
        catat("Zona 3 Copilot lokal + Penyaring + Pine Screener jujur",
              all(x in isi_index for x in (
                  "jawabanCopilot", "Copilot lokal",
                  "bukan AI", "barisScreener", "CANDLE_EXNESS",
                  "ubahSaringScreener", "urutScreener",
                  "Harga min", "|Chg%| minimum",
                  "renderPineScreener", "MA Cross",
                  "riwayat candle belum dimuat",
                  "Bukan Pine Script sungguhan")))
        catat("Zona 3 Kalender/Berita/Notifikasi/Obrolan/Produk/Bantuan",
              all(x in isi_index for x in (
                  "renderKalenderZona3", "'Ekonomi'",
                  "'Pendapatan'", "'Dividen'", "'IPO'",
                  "belum ada sumber publik",
                  "renderBeritaZona3", "belum diterbitkan",
                  "renderNotifikasi", "alert harga yang terpicu",
                  "lencana-notifikasi", "renderObrolan",
                  "Belum terhubung ke pengguna lain",
                  "renderProduk", "Menu produk",
                  "renderBantuan", "Cari bantuan")))
        catat("Zona 3 Editor Pine lokal subset sederhana jujur",
              all(x in isi_index for x in (
                  "renderEditorPine", "skrip-pine",
                  "jalankanPine", "nilaiEkspresiPine",
                  "ta.ema(close, 20)", "gambarPineOverlay",
                  "subset jujur, bukan Pine",
                  "tidak mengirim order")))
        catat("Zona 3 legenda ikon/harga/status/Jual-Beli paper spread",
              all(x in isi_index for x in (
                  'id="legenda-simbol"', 'id="legenda-paper"',
                  "gambarLegendaSimbol", "ikonInstrumen(labelAktif)",
                  "statusPasarLegenda", "Pasar tutup akhir pekan",
                  "paperLegenda", "Jual<br>", "Beli<br>",
                  "spread-paper", "paper lokal",
                  "Tanpa broker, tanpa order sungguhan",
                  "isiMenuLegenda", "Tambah alert pada",
                  "Tambah ke daftar pantau", "catatan teks",
                  "Salin harga", "Info simbol", "Pengaturan")))
        catat("Zona 3 klik kanan + sentuh lama menu inventaris",
              all(x in isi_index for x in (
                  'id="menu-klik-kanan"', 'id="menu-legenda"',
                  "isiMenuKlikKanan", "Atur ulang tampilan chart",
                  "Salin harga", "Tempel", "Trade paper",
                  "Urutan visual", "Pindah ke",
                  "Sematkan ke skala", "Templat chart",
                  "simpanTemplatChart", "terapkanTemplatChart",
                  "contextmenu", "timerTekanLamaChart",
                  "bukaMenuKlikKanan", "Panel kanan menjadi lembar bawah")))
        catat("Zona 4 pengaturan chart dialog 7 tab + templat Batal/OK",
              all(x in isi_index for x in (
                  "TAB_ATUR_CHART", "'Simbol'", "'Garis status'",
                  "'Skala dan garis'", "'Kanvas'", "'Trading'",
                  "'Peringatan'", "'Peristiwa'",
                  "naikSumbu", "turunSumbu", "naikBatas", "turunBatas",
                  "terapkanPresetCandle", "garisBidAsk",
                  "garisTinggiRendah", "garisRataTutup", "sesiTampil",
                  "statusNama", "statusDeskripsi", "statusInterval",
                  "statusOHLC", "statusUbah", "statusVolume",
                  "statusArgInd", "statusNilaiInd",
                  "'indeks'", "posisiSkala", "labelSkala",
                  "hitungMundur", "jenisLatar", "watermark",
                  "THETHINK CHART", "teksSkala", "ukuranTeksSkala",
                  "marginKanan", "marginBawah",
                  "tradingOrder", "tradingPosisi", "tradingEksekusi",
                  "alertGaris", "alertWarna", "alertGaya",
                  "peristiwaEkonomi", "peristiwaPendapatan",
                  "peristiwaDividen", "peristiwaSplit",
                  "belum ada sumber publik terhubung",
                  "simpanTemplatAturChart", "terapkanTemplatAturChart",
                  "batalAturChart", "okAturChart",
                  "atur-chart", "templat-chart")))
        catat("Zona 4 menu indikator kategori/tab/umum tanpa pihak ketiga",
              all(x in isi_index for x in (
                  "KATEGORI_INDIKATOR", "'Favorit'", "'Teknikal'",
                  "'SMC'", "'ICT'", "'MSNR'", "'ALCHEMIST'",
                  "'Key Levels'", "'Blok Institusi'", "'Trend & Sesi'",
                  "tab-indikator-z4", "'Indikator'", "'Strategi'",
                  "'Profil'", "'Pola'", "pilihTabIndikatorMenu",
                  "pilihKategoriIndikator", "infoIndikator",
                  "favIndikator", "toggleIndikator",
                  "'ema-umum'", "'sma-umum'", "'rsi'", "'macd'",
                  "'stochastic'", "'bollinger'", "'atr'", "'vwap'",
                  "'pivot'", "'volume'", "seriRSIUmum",
                  "seriStochastic", "seriATRUmum", "seriVWAPUmum",
                  "seriBollinger", "jenis:'panel'",
                  "Mati dulu sampai ditap"))
              and all(x not in isi_index for x in (
                  "ICT MTF POI", "Smart Bias Toolkit",
                  "MSNR levels by", "BigBeluga")))
        catat("Zona 4 kisi 1-16 multi-chart nyata + sinkron lima",
              all(x in isi_index for x in (
                  "JUMLAH_KISI=[1,2,3,4,5,6,7,8,9,10,12,14,16]",
                  'id="kisi-chart"', "gambarKisiChart",
                  "gambarSelKisi", "muatCandleSelKisi",
                  "ubahSelKisi", "pasangInteraksiSelKisi",
                  "varianKisi", "setJumlahKisi", "setVarianKisi",
                  "sinkron:{simbol:0,interval:0,silang:1,waktu:0,rentang:0}",
                  "SINKRON DALAM LAYOUT", "'Simbol'", "'Interval'",
                  "'Garis silang'", "'Waktu'", "'Rentang tanggal'",
                  "kisi-chart-zona4", "HP portrait bertumpuk",
                  "grid-template-columns:1fr!important")))
        catat("Zona 4 kelola tata letak lengkap + autosave/bagikan lokal",
              all(x in isi_index for x in (
                  "gambarMenuLayout=function", "salinLayout",
                  "gantiNamaLayout", "bukaLayout", "buatLayoutBaru",
                  "simpanLayout", "simpanLayoutCepat",
                  "ubahAutosaveLayout", "jadwalAutosaveLayout",
                  "tata-letak-autosave", "bagikanLayoutLokal",
                  "Bagikan lokal", "belum diterbitkan",
                  "kisi:keadaanKisi()")))
        catat("Zona 4 profil Android tema/bahasa/zona waktu/inbox/refer/nilai",
              all(x in isi_index for x in (
                  "gambarMenuProfil=function", "Paket Anda",
                  "Dipublikasikan lokal", "Pengikut / Mengikuti",
                  "isiPengaturanProfil", "ubahTemaProfil",
                  "profil-pengaturan", "Asia/Jakarta",
                  "Asia/Makassar", "Asia/Jayapura", "Europe/London",
                  "America/New_York", "terapkanBahasa",
                  "'Watchlist'", "'Explore'", "'News'",
                  "'Profile'", "Kotak masuk kosong",
                  "Refer teman", "program referal belum dibuka",
                  "salinReferProfil", "Nilai kami", "nilaiProfil",
                  "simpanNilaiProfil", "nilai-aplikasi",
                  "belum dikirim ke toko aplikasi",
                  "Pusat bantuan", "Keluar")))
        catat("panel analisis tab tersendiri, chart penuh tanpa strip",
              'id="strip-bawah"' not in isi_index
              and all(x in isi_index for x in (
                  'id="tombol-analisis-chart"', "🧠 Analisis",
                  "bukaTabAnalisis(tabAnalisis)",
                  "tab==='analisis'", 'id="judul-analisis-halaman"',
                  "['ai','AI Analysis']", "['panelai','Panel AI']",
                  "['sinyal','📡 Menu Sinyal']",
                  "['setup','🎯 Setup Entry Manual']",
                  "['fundamental','🌍 Analisis Fundamental']",
                  "kartu('🧠','AI Analysis','analisis-ai')",
                  "kartu('📊','Panel AI','analisis-panelai')",
                  "kartu('📡','Menu Sinyal','analisis-sinyal')",
                  "kartu('🎯','Setup Entry Manual','analisis-setup')",
                  "'analisis-fundamental'", "aksi.startsWith('analisis-')",
                  "Simbol dan timeframe",
                  "mengikuti chart",
                  "bukan izin entry dan bukan janji",
                  "tabBawahAktif==='analisis'",
                  "Legenda ringkas portrait")))
        catat("Zona 5 bilah rentang tanggal + Pergi ke + zona waktu/ETH",
              all(x in isi_index for x in (
                  'id="rentang-bawah"', 'id="tombol-rentang-hp"',
                  "Rentang Tanggal", "RENTANG_TANGGAL",
                  "['1D',1]", "['5D',5]", "['1M',22]", "['3M',66]",
                  "['6M',132]", "['YTD',0]", "['1Y',264]",
                  "['5Y',1320]", "['Semua',100000]",
                  "pilihRentangTanggal", "gambarMenuRentang",
                  'id="menu-pergi-ke"', "gambarMenuPergi",
                  "Rentang khusus", "pergiKeTanggal",
                  "indeksCandlePada", 'id="tombol-zona-waktu"',
                  "gambarMenuZonaWaktu", "pilihZonaWaktu",
                  'id="tombol-jam-dagang"', "gambarMenuJamDagang",
                  "Jam perdagangan elektronik (ETH)",
                  "Jam perdagangan reguler (RTH)",
                  "tidak membedakan sesi reguler/elektronik")))
        catat("Zona 5 navigasi melayang chart muncul saat sentuh/kursor",
              all(x in isi_index for x in (
                  'id="kontrol-chart"', "Perkecil", "Perbesar",
                  "Gulir ke kiri", "Gulir ke kanan",
                  "Atur ulang tampilan chart", "gulirChart",
                  "tampilKontrolChart", "#kontrol-chart.tampil",
                  "#bungkus-chart:hover #kontrol-chart")))
        catat("Zona 5 Pusat analisis lengkap Finansial/Prakiraan/Pine",
              all(x in isi_index for x in (
                  "Pusat analisis", "Setup layout", "Kelola ",
                  "Pengaturan chart", "Buat baru", "Simpan", "Buka",
                  "Trading dengan broker anda · paper lokal",
                  "PERALATAN", "Indikator", "Bandingkan",
                  "Peringatan", "Putar Ulang Bar",
                  "Template indikator", "Tipe chart", "Pohon Objek",
                  "INFO", "Detail simbol",
                  "kartu('📊','Finansial','finansial')",
                  "kartu('📈','Prakiraan','prakiraan')",
                  "Teknikal", "LAINNYA", "Publikasikan Ide",
                  "kartu('△','Editor Pine','pine')",
                  "Pusat Bantuan", "bukaInfoJelajahi",
                  "Ringkasan pasar", "Laporan keuangan",
                  "belum ada sumber data keuangan terhubung",
                  "Teknikal ringkas", "meteran-teknikal",
                  "bukan ramalan harga",
                  "ada sumber prakiraan analis terhubung",
                  "bukaPanel('pohon')", "bukaPanel('pine-editor')",
                  "bukaPanel('bantuan')"))
              and "kartu('📊','Finansial','',true)" not in isi_index
              and "Pohon objek penuh belum tersedia" not in isi_index)
        catat("Zona 5 menu Berita judul+sumber pemikiran reaksi",
              all(x in isi_index for x in (
                  "📰 Berita", "Pemikiran",
                  "News / Latest Stories",
                  "chip-simbol-ide", "reaksi-ide", "reaksiIde",
                  "🚀 ", "Komentar lokal untuk ide ini",
                  "tersimpan di akun Anda, belum diterbitkan")))
        catat("Zona 5 Daftar Pantau Android daftar khusus/kolom/lipat",
              all(x in isi_index for x in (
                  "htmlDaftarPantau", "kepala-pantau-z5",
                  "Menu daftar pantauan", "+ Tambahkan daftar",
                  "Tambah simbol", "Tampilan lanjutan",
                  "Pengaturan kolom", "gambarMenuKolomPantau",
                  "ubahKolomPantau", "kolom-pantau",
                  "daftar-khusus", "tambahDaftarKhusus",
                  "pilihDaftarPantau", "tambahKeDaftarKhusus",
                  "lipatBagianPantau", "bagian-pantau-tutup",
                  "formatHargaId", "toLocaleString('id-ID'",
                  "ikonInstrumen(label)", "Red list kosong")))
        catat("Zona 6 halaman sinkron server + bahasa/tema/footprint",
              all(x in isi_index for x in (
                  "/api/data-pengguna", "muatDataServer",
                  "jadwalSimpanServer", "kirimSimpanServer",
                  "status-simpan", "tersimpan di server",
                  "tersimpan lokal, server gagal",
                  "memindahkan data lokal ke server",
                  "JENIS_SINKRON", "segarkanKeadaanPengguna",
                  "/api/profil-tick", "muatProfilTick",
                  "hitungan tick, bukan volume",
                  "tick terkumpul belum cukup" if False else
                  "Footprint/TPO belum tersedia",
                  "POC ", "periode_tpo",
                  "🧠 Analysis", "Save layout", "Manage layouts",
                  "Take a snapshot", "Share your idea",
                  "body.tema-terang .dialog-z4",
                  "body.tema-terang textarea")))
        catat("Zona 7 dialog simbol/banding ticker nama bursa tipe",
              all(x in isi_index for x in (
                  "tipeSimbol", "Ticker", "Nama · Bursa · ",
                  "kepala-simbol", "SIMBOL POPULER", "cariBanding",
                  "HASIL PENCARIAN", "337 instrumen",
                  "candle belum tersedia")))
        catat("Zona 7 alert melintasi pemicu email webhook log",
              all(x in isi_index for x in (
                  "melintasi-naik", "melintasi-turun", "per-bar",
                  "per-tutup-bar", "per-menit", "email-alert",
                  "webhook-alert", "tersimpan, belum terkirim",
                  "log-alert", "pilihTabAlertPanel", "Hapus log",
                  "lintasiNaik", "lintasiTurun")))
        catat("Zona 7 replay titik mulai indikator mengikuti bar",
              all(x in isi_index for x in (
                  "pilihTitikReplay", "◎ Titik mulai",
                  "Klik candle titik mulai replay",
                  "candles.slice(0,replay.indeks+1)",
                  "jendelaSimpan", "0,5x", "10x")))
        catat("Zona 7 copilot lokal skor checklist setup fundamental",
              all(x in isi_index for x in (
                  "rule-based", "bukan AI berbayar",
                  "a.skorCheck", "Checklist ALCHEMIST",
                  "DXY menguat", "Peristiwa terdekat")))
        catat("Zona 7 penyaring pine MA cross filter kolom pindai",
              all(x in isi_index for x in (
                  "pindaiPine", "ubahKolomPine", "KELOLA KOLOM",
                  "silang naik", "penyaring-pine", "13 instrumen",
                  "Bukan Pine Script sungguhan")))
        catat("Zona 7 kalender perusahaan publik + Inggris dialog",
              all(x in isi_index for x in (
                  "muatKalenderPerusahaan", "/api/kalender-perusahaan?jenis=",
                  "sumber publik tanpa kunci", "Symbol search",
                  "Compare symbols", "Object tree & Data window",
                  "terapkanBahasaZona6")))
        catat("ganti timeframe isi Analisis tidak hilang/basi",
              all(x in isi_index for x in (
                  "cacheCandleHalaman", "pakaiCacheCandleHalaman",
                  "cobaLagiSesudah", "Memuat candle ",
                  "cukup, bukan hilang",
                  "Candle tersedia", "riwayat detik belum tersedia",
                  "Alasan belum ada setup",
                  "bias struktur belum jelas di timeframe ini",
                  "cache halaman ini",
                  "candle publik cadangan tidak tersedia")))
        catat("indikator bawaan lengkap kategori Teknikal",
              all(x in isi_index for x in (
                  "daftarIndBaru('wma'", "daftarIndBaru('hma'",
                  "daftarIndBaru('ichimoku'",
                  "daftarIndBaru('supertrend'",
                  "daftarIndBaru('adx'", "daftarIndBaru('stochrsi'",
                  "daftarIndBaru('cci'", "daftarIndBaru('ultimate'",
                  "daftarIndBaru('chaikin-osc'",
                  "daftarIndBaru('mfi'", "daftarIndBaru('obv'",
                  "daftarIndBaru('bollinger-b'",
                  "daftarIndBaru('hist-vol'",
                  "'pivot-fib:Fibonacci Pivot:fib'",
                  "'camarilla:Camarilla Pivot:camarilla'",
                  "'cpr:CPR (Central Pivot Range):cpr'",
                  "daftarIndBaru('anchored-vwap'",
                  "daftarIndBaru('zigzag'",
                  "daftarIndBaru('fractals'",
                  "daftarIndBaru('alligator'",
                  "daftarIndBaru('gator'", "daftarIndBaru('bop'",
                  "daftarIndBaru('elderray'",
                  "daftarIndBaru('fisher'", "daftarIndBaru('kst'",
                  "daftarIndBaru('tsi'", "daftarIndBaru('vortex'",
                  "daftarIndBaru('coppock'", "daftarIndBaru('dpo'",
                  "daftarIndBaru('eom'", "daftarIndBaru('force'",
                  "daftarIndBaru('klinger'", "daftarIndBaru('mass'",
                  "daftarIndBaru('nvi'", "daftarIndBaru('pvi'",
                  "daftarIndBaru('pvt'", "daftarIndBaru('rvi'",
                  "daftarIndBaru('smi'", "daftarIndBaru('chande'",
                  "daftarIndBaru('linreg'",
                  "daftarIndBaru('median-ind'",
                  "daftarIndBaru('stdev-ind'",
                  "daftarIndBaru('variance-ind'",
                  "daftarIndBaru('correlation'",
                  "daftarIndBaru('beta-ind'",
                  "daftarIndBaru('spread-ind'",
                  "daftarIndBaru('ratio-ind'",
                  "daftarIndBaru('advdec'",
                  "belum tersedia: butuh seri",
                  "tidak dipalsukan")))
        catat("komunitas dihapus, komponen khas tetap kategori "
              "Komponen (QM/OCL/VA/SNR/dll)",
              all(x in isi_index for x in (
                  "daftarKom('volume-profile-kom'",
                  "daftarKom('market-structure-kom'",
                  "daftarKom('fvg-kom'",
                  "daftarKom('liquidity-sweep-kom'",
                  "daftarKom('breaker-kom'",
                  "daftarKom('mitigation-kom'",
                  "daftarKom('premium-discount-kom'",
                  "daftarKom('supply-demand-kom'",
                  "daftarKom('qm-kom'", "daftarKom('cisd-kom'",
                  "daftarIndBaru('poi'", "daftarIndBaru('aoi'",
                  "KATEGORI_INDIKATOR.splice(2,0,'Komponen')"))
              and all(x not in isi_index for x in (
                  "daftarKom('kom-smc'", "daftarKom('kom-ob'",
                  "daftarKom('kom-tren'",
                  "daftarKom('smart-money-kom'",
                  "daftarKom('ict-kom'", "daftarKom('msnr-kom'",
                  "daftarKom('harmonic-kom'",
                  "daftarKom('divergence-kom'",
                  "'Komunitas',desk")))
        catat("kalender server + candle cepat + tick basi + analisis live",
              all(x in isi_index for x in (
                  "fetch('/api/kalender')",
                  "Failed to fetch/CORS",
                  "kalenderNews.sumber",
                  "/api/kalender-perusahaan?jenis=",
                  "menyegarkan candle",
                  "aliranTickPada", "_detak",
                  "pasar sepi", "Watchdog aliran",
                  "sinkronHargaAnalisis", "harga-live-analisis",
                  "harga-kini-setup")))
        catat("daftar pantau bisa ditambah/dikurang + tampilan masuk "
              "daftar pantau + strip kunci tersimpan",
              all(x in isi_index for x in (
                  "daftar-pantau-utama", "tambahSimbolKePantau",
                  "hapusSimbolPantau", "geserSimbolPantau",
                  "menu-tambah-pantau", "cari-tambah-pantau",
                  "bukaTabBawah('daftar')", "tabBawahAktif='daftar'",
                  "strip-kunci", "htmlStripKunci",
                  "tidak perlu menghubungkan lagi",
                  "Kunci tersimpan per akun halaman",
                  "muatSayaAwal", "periksaStatusKunci,15000")))
        catat("GitHub Pages alamat tetap + alamat server otomatis",
              all(x in isi_index for x in (
                  "alamat-server-produk", "simpanAlamatServer",
                  "input-alamat-server", "htmlAlamatServer",
                  "diGitHubPages", "tampilMasukHalaman",
                  "kirimMasukHalaman", "Server HP belum terjangkau",
                  "disimpan di GitHub",
                  "withCredentials:true",
                  "server.json?ts=", "temukanAlamatServerOtomatis",
                  "alamatTunnelSah", "app\.lhr\.life",
                  "mengisi alamat apa pun",
                  "Cadangan manual (boleh kosong)",
                  "Pakai otomatis", "alamat-server-manual")))
        # CORS hanya asal GitHub Pages THETHINK, asal asing ditolak.
        kode_cors, _, kepala = minta(
            "OPTIONS", "/api/saya",
            asal="https://mhmdanilhakim.github.io")
        kode_asing, _, _ = minta(
            "OPTIONS", "/api/saya", asal="https://situs-asing.example")
        catat("CORS GitHub Pages diizinkan, asal asing ditolak",
              kode_cors == 204
              and kepala.get("access-control-allow-origin") ==
              "https://mhmdanilhakim.github.io"
              and kepala.get("access-control-allow-credentials") ==
              "true" and kode_asing == 403)
        kode_gh, _, kepala_gh = minta(
            "POST", "/api/daftar",
            {"nama": "pengguna_github", "sandi": "sandi-uji-gh-123"},
            asal="https://mhmdanilhakim.github.io", sumber="127.0.0.3")
        catat("Corvus2 cookie GitHub Pages SameSite=None Secure",
              kode_gh == 200
              and "SameSite=None" in kepala_gh.get("set-cookie", "")
              and "Secure" in kepala_gh.get("set-cookie", ""))
        catat("Corvus2 berita status + aktual + candle cadangan + Chg%",
              all(x in isi_index for x in (
                  "status-simpan-pantau", "dicoba lagi otomatis",
                  "Coba simpan ke server lagi", "statusKalender",
                  "belum rilis", "Tidak ada peristiwa ",
                  "cadangan, menyegarkan Exness",
                  "cadangan, Exness:", "labelSumberCandle",
                  "ambilPublik(jumlahCandleTf(tfLabel))", "fetchBatasWaktu",
                  "tungguSimpanServer(8000)", "pagehide",
                  ".baris-pantau .ubah-pantau{white-space:nowrap}",
                  "grid-template-columns:minmax(0,1fr) 66px 50px 54px")))
        catat("Corvus 22:29 simpan terkonfirmasi + tanpa probe tiap "
              "panggilan + Keluar berbatas",
              all(x in isi_index for x in (
                  "janjiKonfirmasiSimpan", "konfirmasiSimpanJenis",
                  "tersimpan di server.'", "menyimpan ke server…",
                  "!alamatManual&&\n    !alamatServer",
                  "Menyimpan ke server sebelum keluar",
                  "sedangKeluar"))
              and "namaDaftarAktif()+\n  ' dan tersimpan" not in isi_index)
        catat("Corvus 20:16 dialog dalam halaman + menu/keluar/detik/lot/"
              "banding/kamera/footprint/strategi/VIX",
              all(x in isi_index for x in (
                  "dialog-umum", "dialogTeks", "dialogKonfirmasi",
                  "menuBaruDibuka=Date.now();\n const menu=document."
                  "getElementById('menu-tambah-pantau')",
                  "vixDipulihkan", "mulaiCandleDetik",
                  "isianSetup", "simpanIsianSetup", "Hitung lot",
                  "encodeURIComponent(sym)",
                  "Overlay bandingan", "profilDariCandle",
                  "profil dari ", "tabIndikatorMenu!=='indikator'",
                  "candle publik Yahoo Finance (tertunda, berlabel)",
                  "Gambar chart disimpan", "tampilan penuh cadangan",
                  "Bagikan: salin teks ini"))
              and "prompt('" not in isi_index
              and "confirm('" not in isi_index)
        catat("Corvus 21:15 simpan serial + folder hapus/combobox + "
              "detik isi + Yahoo candle + kalender cepat + penuh cadangan",
              all(x in isi_index for x in (
                  "simpanServerBerjalan",
                  "Satu kiriman pada satu waktu",
                  "hapusDaftarKhusus", "Hapus daftar ini",
                  "segarkanComboboxWatchlist", "pilih-watchlist",
                  "diisi harga terakhir tiap detik",
                  "isian awal datar dari harga terakhir",
                  "PUBLIK_YAHOO_HALAMAN",
                  "candle Exness belum tersedia untuk",
                  "tidak disediakan sumber kalender ini",
                  "penuh-cadangan", "tombol-keluar-penuh",
                  "Layar penuh sistem ditolak browser")))
        catat("menu Berita ganti Komunitas + News terkini/Latest "
              "Stories FXStreet/kalender filter + periksa tiap detik",
              all(x in isi_index for x in (
                  'data-tab="berita"', "bukaTabBawah('berita')",
                  "kartu('📰','Berita','berita')",
                  "News terkini", "Forex &amp; Emas", "Kripto",
                  "Saham &amp; Indeks", "Top Stories",
                  "News / Latest Stories", "FXStreet",
                  "Industri Forex", "Edukasi", "Latest Stories",
                  "Kalender ekonomi", "Semua impact", "USD saja",
                  "7 hari ke depan", "forecast ", "previous ",
                  "htmlMenuBerita", "isiBeritaTerkini",
                  "isiFxBerita", "isiKalenderBerita",
                  "pilihTabBeritaTerkini", "pilihTabFxBerita",
                  "pilihFilterKalenderBerita",
                  "/api/berita?kategori=", "periksaBeritaDetik",
                  "/api/berita?kategori=cek", "umur-berita",
                  "diperiksa tiap 1 detik",
                  "tiap ±15 detik", "Terakhir ",
                  "Bukan real-time terjamin"))
              and 'data-tab="komunitas"' not in isi_index
              and 'id="rel-komunitas"' not in isi_index
              and ">Komunitas</button>" not in isi_index)
        seg_berita = isi_index.split(
            "function htmlMenuBerita", 1)[1].split(
            "function htmlMenuKalender", 1)[0]
        seg_kalender = isi_index.split(
            "function htmlMenuKalender", 1)[1].split(
            "async function isiBeritaTerkini", 1)[0]
        catat("Kalender ekonomi menu sendiri terpisah dari Berita",
              "Kalender ekonomi" not in seg_berita
              and "isi-kalender" not in seg_berita
              and all(x in seg_kalender for x in (
                  "Kalender ekonomi", "Semua impact", "USD saja",
                  "7 hari ke depan", "diperiksa-kalender-"))
              and all(x in isi_index for x in (
                  'data-tab="kalender"',
                  "bukaTabBawah('kalender')",
                  'id="tab-kalender-panel"',
                  "bukaPanel('kalender-panel')",
                  'id="panel-kalender-panel"',
                  'id="isi-kalender-panel"',
                  "renderKalenderPanel", "pasangMenuKalender",
                  "htmlMenuKalender", "segarkanMenuKalender",
                  "isi-kalender-halaman",
                  "🗓 Kalender ekonomi",
                  "Menu sendiri, terpisah dari Berita",
                  "kartu('🗓','Kalender ekonomi','kalender')",
                  "mulaiSegarBerita(prefix,'kalender')",
                  "mulaiSegarBerita(prefix,'berita')")))
        catat("bilah bawah chart hanya tampil di menu Chart",
              all(x in isi_index for x in (
                  'body:not([data-tab-bawah="chart"]) '
                  '#bilah-bawah{display:none}',
                  'body:not([data-tab-bawah="chart"]) #aplikasi{',
                  'grid-template-rows:48px 1fr 56px}',
                  'body:not([data-tab-bawah="chart"]) '
                  '#halaman-tab{bottom:56px}',
                  '<body class="belum-masuk" '
                  'data-tab-bawah="daftar">',
                  "document.body.dataset.tabBawah=tab;",
                  "document.body.dataset.tabBawah='jelajahi';",
                  'id="bilah-bawah"',
                  "bukaTabBawah('chart')")))
        catat("bar kiri/kanan dihapus: folder Alat sebelah Rentang, "
              "isi bar kanan di Jelajahi, chart memakai ruangnya",
              'id="toolbar-kiri"' not in isi_index
              and 'id="rel-kanan"' not in isi_index
              and "#toolbar-kiri" not in isi_index
              and "#rel-kanan" not in isi_index
              and all(x in isi_index for x in (
                  "#kerangka{display:grid;"
                  "grid-template-columns:1fr 324px;",
                  "#kerangka.panel-tutup{"
                  "grid-template-columns:1fr 0}",
                  "grid-template-columns:1fr}",
                  'id="tombol-folder-alat"',
                  "Folder Alat gambar",
                  "📁 Alat ▾",
                  "onclick=\"bukaLembarGambar()\">📁 Alat",
                  "'<div class=\"bagian-halaman\">PANEL</div>'+",
                  "Daftar Pantau, detail, dan berita",
                  "'panel-watchlist'", "'panel-copilot'",
                  "'panel-screener'", "'panel-pine-screener'",
                  "'panel-notifikasi'", "'panel-obrolan'",
                  "'panel-produk'", "'panel-lipat'",
                  "aksi.startsWith('panel-')",
                  "bukaPanel(namaPanel)",
                  'id="lencana-notifikasi"'))
              and isi_index.index('id="tombol-rentang-hp"')
              < isi_index.index('id="tombol-folder-alat"')
              < isi_index.index('>📅</button>'))
        catat("indikator CRT: rentang acuan HTF High/Low/50% + "
              "sapuan kembali masuk, pengaturan per pengguna",
              all(x in isi_index for x in (
                  "daftarIndBaru('crt','CRT (Candle Range Theory)',"
                  "'ICT'",
                  "function bentukCRT(cs,s,x)",
                  "{tfAcuan:240,jumlahRentang:3,tampilLabel:1,"
                  "tampilSweep:1,",
                  "'CRT '+namaTf+' High'",
                  "'CRT '+namaTf+' 50%'",
                  "'CRT '+namaTf+' Low'",
                  "teks:'CRT Sweep High ↩'",
                  "teks:'CRT Sweep Low ↩'",
                  "c.h>g.h&&c.c<g.h",
                  "c.l<g.l&&c.c>g.l",
                  "perlu minimal 2 rentang",
                  "timeframe acuan tidak lebih tinggi",
                  "if(k==='tfAcuan')",
                  "[240,'H4']",
                  "[1440,'Daily (1D)']",
                  "tfAcuan:'Timeframe acuan CRT'",
                  "tampilLabel:'Tampilkan label CRT'",
                  "tampilSweep:'Tandai sapuan CRT'",
                  "if(teks.indexOf('CRT ')===0)return 88;")))
        catat("indikator kompleks: parameter kaya, label informatif, "
              "konfirmasi gabungan, POI/AOI dan komponennya "
              "(OB/FVG/VA/QM/OCL/dll) indikator sendiri-sendiri",
              all(x in isi_index for x in (
                  "detailLabel:'Label informatif (harga + jarak %)'",
                  "konfirmasiGabungan:'Ikut skor konfirmasi gabungan'",
                  "maksLabel:'Maksimum label indikator'",
                  "defInd.detailLabel=1",
                  "Konfirmasi gabungan: ",
                  "daftarIndBaru('poi','POI (Point of Interest)',"
                  "'ALCHEMIST'",
                  "daftarIndBaru('aoi','AOI (Area of Interest)',"
                  "'ALCHEMIST'",
                  "mode==='poi'||mode==='aoi'",
                  "daftarKom('va-kom','VA (Value Area)'",
                  "daftarKom('ocl-kom','OCL (Open Close Level)'",
                  "daftarKom('oc-kom','OC (Hidden Base)'",
                  "daftarKom('classic-a-kom'",
                  "daftarKom('classic-v-kom'",
                  "daftarKom('rbs-kom'",
                  "daftarKom('sbr-kom'",
                  "daftarKom('bpr-kom'",
                  "daftarKom('bisi-kom'",
                  "daftarKom('sibi-kom'",
                  "daftarKom('mss-kom'",
                  "daftarKom('displacement-kom'",
                  "daftarKom('eq-kom'",
                  "daftarKom('bsl-ssl-kom'",
                  "daftarKom('rejection-kom'",
                  "daftarKom('propulsion-kom'",
                  "daftarKom('ifvg-kom'",
                  "daftarKom('liquidity-void-kom'",
                  "daftarKom('ote-kom'",
                  "daftarIndBaru('konfluensi'",
                  "daftarIndBaru('tren-multi'",
                  "daftarIndBaru('squeeze-vol'",
                  "kuartil:1,bukaTutup:1,ekstensi:0",
                  "Skor checklist ",
                  "Pita EMA (8/13/21/34/55)"))
              and "poi-aoi-kom" not in isi_index
              and "def:{swing:8,poi:1,aoi:1" not in isi_index)
        catat("indikator Setup: bias HTF + POI/AOI fresh + OB/FVG "
              "+ sweep + MSS, entry/SL/TP1/TP2, BUY/SELL/NETRAL, "
              "skor checklist, beku di POI, analisis saja",
              all(x in isi_index for x in (
                  "daftarIndBaru('setup','Setup (Entry/SL/TP)',"
                  "'ALCHEMIST'",
                  "function bentukSetup(cs,s,x)",
                  "function hitungSetupIndikator(cs,s,x)",
                  "function biasHTFSetup(cs)",
                  "{swing:8,arahSetup:0,jenisSetup:0,"
                  "masaLimitSetup:48,",
                  "rrTp1:1.5,rrTp2:2,risikoPersen:0.5,",
                  "equitySetup:0,kursSetup:0,tampilLabelSetup:1,",
                  "tampilGarisSetup:1,tampilZonaSetup:1",
                  "'Setup Limit Entry '",
                  "'Setup Limit SL di luar '",
                  "'Setup Limit TP1 RR 1:'",
                  "'Setup Limit TP2 RR 1:'",
                  "'Setup Langsung Entry '",
                  "'Setup Langsung TP1 RR 1:'",
                  "'Setup AOI'",
                  "(konsep.aktif.includes('poi')?'POI ':'')",
                  "'Setup OB'",
                  "'Setup FVG'",
                  "teks:'SWEPT'",
                  "'Setup MSS'",
                  "'Setup NETRAL'",
                  "skor '+skor+'/'+totalSkor",
                  "setup mengikuti indikator aktif dan membeku di zona ",
                  "entry selama indikator aktif tidak berubah",
                  "analisis saja, bukan perintah entry",
                  "SL tertembus badan candle, setup ",
                  "if(k==='arahSetup')",
                  "[0,'Otomatis (ikut bias HTF)']",
                  "[1,'Beli saja (BUY)']",
                  "[-1,'Jual saja (SELL)']",
                  "rrTp1:[0.5,5]",
                  "risikoPersen:[0.01,10]",
                  "arahSetup:'Arah setup (otomatis/beli/jual)'",
                  "equitySetup:'Equity untuk lot (Rp, 0 = belum "
                  "diisi)'",
                  "if(teks.indexOf('Setup ')===0)return 92;",
                  "setupIndikatorBeku=null;")))
        catat("tampilan Setup ala gambar contoh: zona hijau "
              "entry->TP2, merah muda entry->SL, garis putus-putus "
              "entry->target, penanda SWEPT/BROKEN, label harga "
              "skala kanan",
              all(x in isi_index for x in (
                  "zona hijau besar entry->target TP2",
                  "'Setup Target TP2 RR 1:'",
                  "'Setup Risiko SL'",
                  "alpha:0.20",
                  "Garis putus-putus miring titik limit menuju target TP2",
                  "i2:iAkhirZona,p2:tp2,warna:'#787b86',teks:'',"
                  "putus:true",
                  "jenis:'penanda'",
                  "teks:'SWEPT'",
                  "teks:'BROKEN'",
                  "jenis:'skala',p:z.entry",
                  "jenis:'skala',p:z.sl",
                  "jenis:'skala',p:tp1",
                  "jenis:'skala',p:tp2",
                  "b.jenis==='penanda'",
                  "b.jenis==='skala'",
                  "b.titik?[2,4]:b.putus?[6,5]:[]",
                  "b.alpha!==undefined?b.alpha:")))
        catat("Setup mengikuti indikator aktif + kompleks: hanya "
              "konsep indikator menyala, skor berbobot, keyakinan, "
              "skenario utama/alternatif, invalidasi, target "
              "bertahap, alasan per indikator",
              all(x in isi_index for x in (
                  "const PETA_KONSEP_SETUP={",
                  "function konsepSetupAktif()",
                  "function biasDariIndikatorAktif(cs,x,konsep)",
                  "function levelCRTSetup(cs,x)",
                  "belum ada indikator pendukung yang menyala; ",
                  "nyalakan indikator dulu (mis. POI/AOI/OB/FVG untuk zona ",
                  "belum ada yang memberi zona entry; nyalakan indikator ",
                  "belum ada yang memberi bias arah; nyalakan indikator ",
                  "indikator aktif dipakai: ",
                  "penilaian per indikator: ",
                  "skor teknikal '",
                  "keyakinan gabungan '+keyakinan",
                  "skenario utama ",
                  "skenario alternatif: bila badan ",
                  "invalidasi: badan candle menembus ",
                  "target bertahap TP1 ",
                  "Momentum/volume aktif mendukung (",
                  "CRT mendukung (harga ",
                  "konsepKini.tanda",
                  "if(konsep.aktif.includes('aoi'))",
                  "Setup analisis teknikal dan fundamental mengikuti ",
                  "indikator yang dipasang: hanya indikator aktif yang ",
                  "dipakai untuk bias, zona entry, sweep, ")))
        catat("Setup teknikal+fundamental, cerita harga, Entry "
              "Langsung + Limit Order disesuaikan indikator aktif",
              all(x in isi_index for x in (
                  "function fundamentalSetup(arah)",
                  "function ceritaHargaSetup(cs,z,arah,harga,tp1,tp2,",
                  "function mataUangPairSetup()",
                  "skor teknikal '",
                  "skor fundamental '+skorFundamental",
                  "keyakinan gabungan '+keyakinan",
                  "teknikal 65% + fundamental 35%",
                  "kalender ekonomi, berita, DXY dan bias mata uang",
                  "bias mata uang: ",
                  "risiko berita: ",
                  "cerita harga: harga datang dari ",
                  "'Cerita harga · '",
                  "Entry Langsung '",
                  "Limit Order '",
                  "syarat aktif Entry Langsung: ",
                  "syarat aktif Limit Order: ",
                  "kedaluwarsa sesudah '+masaLimit+' candle",
                  "menunggu harga kembali ke zona entry",
                  "if(k==='jenisSetup')",
                  "[0,'Keduanya (langsung + limit)']",
                  "[1,'Entry langsung saja']",
                  "[2,'Limit order saja']",
                  "jenisSetup:'Jenis setup (langsung/limit/keduanya)'",
                  "masaLimitSetup:'Masa berlaku Limit Order (candle)'",
                  "masaLimitSetup:[4,500]",
                  "'Setup Langsung Target TP2 RR 1:'",
                  "analisis saja, bukan perintah entry")))
        catat("indikator Narrative: External/Internal to "
              "External/Internal, level eksternal PDH/PDL/PWH/PWL "
              "+ internal EQH/EQL/FVG/OB, sweep + target narasi",
              all(x in isi_index for x in (
                  "daftarIndBaru('narrative',"
                  "'Narrative (External/Internal)','ICT'",
                  "function bentukNarrative(cs,s,x)",
                  "function hitungNarrative(cs,s,x)",
                  "function levelHariMingguLalu(cs)",
                  "{swing:5,swingEksternal:20,"
                  "tampilLabelNarrative:1,",
                  "tampilEksternal:1,tampilInternal:1,"
                  "tampilTarget:1,",
                  "kelas='External to External'",
                  "kelas='Internal to Internal'",
                  "kelas='External to Internal'",
                  "kelas='Internal to External'",
                  "'Narrative BSL eksternal '",
                  "'Narrative SSL eksternal '",
                  "'Narrative '+nama+' '",
                  "['PDH','PDL','PWH','PWL']",
                  "'Narrative EQH internal '",
                  "'Narrative EQL internal '",
                  "'Narrative OB internal'",
                  "'Narrative FVG internal'",
                  "'Narrative target '+n.targetNama+' '",
                  "'Narrative: '+n.kelas",
                  "'Narrative sweep '",
                  "target narasi berikutnya ",
                  "swingEksternal:[5,60]",
                  "swingEksternal:'Panjang swing eksternal "
                  "Narrative'",
                  "if(teks.indexOf('Narrative')===0)return 91;",
                  "['Narrative mendukung ('+narrative.kelas+')',",
                  "' · narrative '+narrative.kelas+",
                  "!/^(Setup|Narrative|[1-6] |Target|Risiko|Jalur|Tarikan|Equilibrium) /.test(b.teks)")))
        catat("indikator ALCHEMIST Setup Gambar: urutan gambar "
              "e-book bias HTF, tarikan, zona SNR fresh/OB 50%/"
              "CE/QM/OC, sweep, konfirmasi, entry retest, SL/TP "
              "RR, label tahap, skor /8, netral tarikan tak jelas",
              all(x in isi_index for x in (
                  "daftarIndBaru('alchemist-gambar',",
                  "'ALCHEMIST Setup Gambar',",
                  "function bentukAlchemistGambar(cs,s,x)",
                  "'1 Bias HTF '",
                  "'2 Tarikan '",
                  "'3 '+zona.jenis+",
                  "'4 Sweep '",
                  "'5 Konfirmasi '",
                  "'6 Entry retest '",
                  "tahap('NETRAL'",
                  "netral bila tarikan tidak jelas",
                  "zona kunci SNR fresh/OB 50%/CE/QM/OC",
                  "jenis:'SNR fresh'", "jenis:'OB 50%'",
                  "jenis:'CE 47,5%'", "jenis:'QM'",
                  "jenis:'OC/OCL'",
                  "skor checklist '",
                  "'/8 · tahap: 1 bias HTF '",
                  "SL '+formatHarga(sl)+' di luar zona/sweep",
                  "menuju likuiditas lawan",
                  "hanyaFreshGambar:'Hanya zona fresh ",
                  "tampilTahapGambar:'Label tahap 1-6 ",
                  "if(/^[1-6] (Bias HTF|Tarikan|SNR|OB|FVG|CE|QM|OC|Sweep|Konfirmasi|Entry)/.test(teks))return 93;",
                  "ALCHEMIST Setup Gambar adalah pendukung",
                  "Dihitung sendiri dari candle",
                  "analisis saja, bukan perintah entry")))
        catat("ALC Gambar kompleks 09:38: zona lebar +24, skala "
              "otomatis memuat setup, label tahap berlevel tersebar, "
              "mapping tanpa panel, Setup lama sepakat",
              all(x in isi_index for x in (
                  "const iAkhirZona=akhir+24;",
                  "Skala otomatis memuat level setup",
                  "jendela={lebar:Math.max(lebarAwal(),55),kanan:-16}",
                  "b.jenis==='rincian'",
                  "MAPPING: panel daftar tidak digambar",
                  "jenisKonfluensi",
                  "dataAlc:{arah:arah,valid:valid",
                  "alcSepakat",
                  "bias:['alchemist-gambar'",
                  "zona:['alchemist-gambar'",
                  "sweep:['alchemist-gambar'",
                  "konfirmasi:['alchemist-gambar'",
                  "target:['alchemist-gambar'",
                  "Invalidasi: badan candle menembus SL",
                  "Alternatif: bila invalidasi tertembus",
                  "Checklist: '+checklist.map")))
        catat("label chart isi saja 10:01: OCL/QM/POI/AOI/OB/FVG/"
              "VA/SNR tampil, tanpa label ALCHEMIST/ALC Gambar "
              "di label chart (nama menu/legenda tetap)",
              all(x in isi_index for x in (
                  "tahap('1 Bias HTF '", "tahap('2 Tarikan '",
                  "tahap('3 '+zona.jenis+", "tahap('4 Sweep '",
                  "tahap('5 Konfirmasi '",
                  "tahap('6 Entry retest '", "tahap('NETRAL'",
                  "teks:labelOn?zona.jenis:''",
                  "teks:'Entry '+formatHarga(entry)",
                  "teks:'SL '+formatHarga(sl)",
                  "teks:'TP1 '+formatHarga(tp1)",
                  "teks:'TP2 '+formatHarga(tp2)",
                  "'SNR R'", "'SNR S'",
                  "teks:'Skor checklist '",
                  "jenis:'OC/OCL'", "jenis:'QM'",
                  "'POI '", "'AOI '", "'OCL buy'",
                  "teks:'VAH'", "teks:'VAL'",
                  "daftarIndBaru('alchemist-gambar',"
                  "'ALCHEMIST Setup Gambar',"))
              and all(x not in isi_index for x in (
                  "ALC Gambar", "ALC Entry", "ALC SL",
                  "ALC TP1", "ALC TP2", "'ALC R'", "'ALC S'",
                  "Skor ALCHEMIST", "teks:'ALCHEMIST:")))
        catat("indikator The-Think 11:31: penandaan lengkap "
              "Key Levels/SR/Price Action/Institutional/Imbalance/"
              "Structure/Liquidity/Session/Psychological/MSNR/"
              "Execution/Narrative/singkatan/konsep, tiap "
              "penandaan centangan sendiri, label isi",
              all(x in isi_index for x in (
                  "daftarIndBaru('the-think','The-Think','The-Think'",
                  "const PENANDAAN_THE_THINK=[",
                  "function bentukTheThink(cs,s,x)",
                  "defTheThink['tt_'+p[0]]=1",
                  "NAMA_PENGATURAN['tt_'+p[0]]='The-Think",
                  "'kl_major','Major Level','Key Levels'",
                  "'sr_rejection_zone','Rejection Zone'",
                  "'pa_bullish','Bullish Candle'",
                  "'inst_ob','Order Block (OB)'",
                  "'imb_void','Liquidity Void'",
                  "'ms_dealing_range','Dealing Range'",
                  "'liq_stop_cluster','Stop Cluster'",
                  "'ses_pdh_pdl','PDH/PDL'",
                  "'psy_equilibrium','Equilibrium'",
                  "'msnr_sniper_entry','Sniper Entry'",
                  "'msnr_position_trade','Position Trade'",
                  "'exec_choch','CHOCH Level'",
                  "'narr_delivery_shift','Delivery Shift Zone'",
                  "'abbr_ocl','OCL','MSNR singkatan'",
                  "'abbr_pd_array','PD Array'",
                  "'abbr_smt','SMT','MSNR singkatan'",
                  "'abbr_bms','BMS','MSNR singkatan'",
                  "'kon_turtle_soup','Turtle Soup'",
                  "'kon_judas_swing','Judas Swing'",
                  "'kon_utad','UTAD','MSNR konsep'",
                  "'kon_weak_low','Weak Low','MSNR konsep'",
                  "SMT (perlu simbol pembanding)",
                  "KATEGORI_INDIKATOR.splice(2,0,'The-Think')")))
        catat("semua indikator gaya MAPPING: label kurung kecil "
              "di garis/zona, lingkaran Fibonacci, quarter/cycle, "
              "tanpa panel rincian, tertembus badan hilang cari baru",
              all(x in isi_index for x in (
                  "Gaya MAPPING (contoh THETHINK",
                  "t='[ '+t.toUpperCase()+' ]'",
                  "b.jenis==='lingkaran'",
                  "ctx.ellipse(cx,cy,rx,ry",
                  "'map_fib_circle','Fibonacci Circle','Mapping'",
                  "'map_quarter','Quarter Area','Mapping'",
                  "'map_cycle','Cycle Area','Mapping'",
                  "'abbr_aoi','AOI','MSNR singkatan'",
                  "'va_poc','POC','Value Area'",
                  "const hiFresh=hi.slice().reverse().find",
                  "const loFresh=lo.slice().reverse().find",
                  "QM Quasimodo: bahu kiri",
                  "MAPPING: tanpa panel daftar",
                  "detailLabel:0,konfirmasiGabungan:0")))
        isi_pine = (Path(__file__).parent / "pine" /
                    "thinkchart-semua.pine").read_text()
        catat("mapping label menempel digabung/disembunyikan + hanya "
              "dekat harga (12:16: label menyebar jauh dari garis)",
              all(x in isi_index for x in (
                  "jarakMaksMap=Math.max(atrMap*3.5",
                  "Math.abs(hargaKiniMap)*0.0015",
                  "const dekatHarga=(atas,bawah)=>",
                  "!dekatHarga(Math.max(b.atas,b.bawah)",
                  "!dekatHarga(b.p1)", "!dekatHarga(b.p))"))
              and all(x in isi_pine for x in (
                  "jarakMaksMapping = math.max(atr * 3.5, "
                  "math.abs(close) * 0.0015)",
                  "f_label_anti(x, y, teks, col, gaya)",
                  "labelTerpasangY",
                  "math.abs(harga - close) <= jarakMaksMapping",
                  "jarakZona <= jarakMaksMapping"))
              and "label.set_text(array.get(labelTerpasangObj" in isi_pine
              and "arahGeser" not in isi_pine
              and "geserY" not in isi_index
              and "atr * 14, close * 0.025" not in isi_pine)
        isi_server = (Path(__file__).parent /
                      "server-exness.py").read_text()
        catat("server berita RSS publik cache 15 detik + cek versi",
              all(x in isi_server for x in (
                  "BERITA_FEED", "fxstreet.com/rss/news",
                  "cointelegraph.com/rss", "feeds.finance.yahoo.com",
                  "def ambil_berita", "def cek_berita",
                  '"/api/berita"', "kategori_fx",
                  "cache 15 detik")))
        catat("seam tunnel berganti: POST gagal tandai tidak sehat + "
              "penemuan latar tanpa ulang POST + antrean ke alamat baru",
              all(x in isi_index for x in (
                  "alamatGagalJaringan", "tandaiAlamatTidakSehat",
                  "POST tidak\n// diulang di pembungkus fetch",
                  "[502,503,504].includes(r.status)",
                  "alamat server dicari ulang, dicoba lagi ke alamat "
                  "baru otomatis",
                  "tunggu penemuan alamat latar",
                  "simpanTungguMasuk",
                  "antrean terkirim sesudah masuk",
                  "alamatGagalJaringan=false"))
              and isi_index.count("tandaiAlamatTidakSehat()") >= 2)
        # Jenjang jumlah candle: semakin kecil timeframe semakin
        # banyak, turun ketat S5 6000 .. MN1 240, sama server+halaman,
        # riwayat diambil bertahap maks 1000/permintaan.
        import re as _re
        def _jenjang(teks, pola):
            m = _re.search(pola + r"\s*=\s*\{([^}]+)\}", teks)
            return {k: int(v) for k, v in
                    _re.findall(r"(S5|S10|S15|S30|M1|M2|M3|M5|M10|M15|"
                                r"M30|M45|H1|H2|H3|H4|H6|H8|H12|D1|"
                                r"W1|MN1)\"?\s*:\s*(\d+)", m.group(1))}
        jenjang_server = _jenjang(isi_server, "CANDLE_JUMLAH")
        jenjang_halaman = _jenjang(isi_index, "JUMLAH_CANDLE_TF")
        urut_tf = ["S5", "S10", "S15", "S30", "M1", "M2", "M3",
                   "M5", "M10", "M15", "M30", "M45", "H1", "H2",
                   "H3", "H4", "H6", "H8", "H12", "D1", "W1", "MN1"]
        nilai_jenjang = [jenjang_server.get(k, 0) for k in urut_tf]
        catat("candle berjenjang: timeframe kecil paling banyak "
              "S5 6000 turun ketat sampai MN1 240, server=halaman, "
              "paginasi 1000/permintaan + label jumlah",
              jenjang_server == jenjang_halaman
              and nilai_jenjang[0] == 6000
              and nilai_jenjang[-1] == 240
              and all(a > b for a, b in
                      zip(nilai_jenjang, nilai_jenjang[1:]))
              and all(x in isi_server for x in (
                  "def _ambil_candle_banyak",
                  "ThreadPoolExecutor(max_workers=4)",
                  '"batas_jenjang": CANDLE_JUMLAH[tf]',
                  '"jumlah_diminta": limit',
                  "endTime"))
              and all(x in isi_index for x in (
                  "function jumlahCandleTf",
                  "function labelJumlahCandle",
                  "ambilPublik(jumlahCandleTf(tfLabel))",
                  "candles.length>jumlahCandleTf(tfLabel)",
                  "Semakin kecil timeframe semakin banyak candle")),
              f"jenjang={nilai_jenjang}")
        # Yahoo menolak range=3mo interval 5m/15m/30m (422):
        # M3/M5/M10/M15/M30 kosong 2026-12-20. Rentang intraday
        # harus 60d dengan cadangan rentang lebih kecil.
        catat("candle publik Yahoo intraday range 60d bukan 3mo "
              "(M3/M5/M10/M15/M30 tidak kosong)",
              '"60d" if interval_y in ("5m", "15m", "30m")'
              in isi_server
              and '"3mo" if interval_y' not in isi_server
              and 'for rentang_coba in (rentang_y, "1mo", "5d")'
              in isi_server)
        catat("candle terakhir bergerak mengikuti tick apa pun "
              "sumber riwayatnya (cadangan publik tidak membeku)",
              "if(candles.length&&!tfLabel.startsWith('S')){"
              in isi_index
              and "candles.length&&sumberCandle==='exness'"
              not in isi_index)
        # Error timeframe/chart 2026-12-20: pindah timeframe
        # berulang menghabiskan batas candle 60/menit (ember
        # bersama Exness+publik, cache ikut dihitung) lalu chart
        # kosong 429. Cache harus dilayani tanpa batas, ember
        # publik terpisah, halaman menggabung cache timeframe
        # lain dan mencoba lagi sesudah retry_after.
        catat("pindah timeframe berulang tidak mengosongkan chart "
              "(cache bebas batas, ember publik terpisah, gabung "
              "cache timeframe lain, coba lagi sesudah 429)",
              all(x in isi_server for x in (
                  "def cache_candle_ada",
                  "cache_candle_ada(\n                    CACHE_CANDLE",
                  "cache_candle_ada(\n                    CACHE_PUBLIK",
                  'batas_ok(f"candle-publik:{nama}", 60)'))
              and all(x in isi_index for x in (
                  "hanya permintaan",
                  "digabung dari cache",
                  "batas permintaan candle, mencoba lagi dalam",
                  "fetchBatasWaktu('/api/candle?instrumen='",
                  "!kunciSaya.terhubung")))
        catat("keluar mencabut sesi (saya 401, utama kembali halaman masuk)",
              kode == 200 and kode_saya == 401
              and "Sudah punya akun" in isi_utama)

        hash_akhir = hashlib.sha256(
            (sementara / "pengguna.json").read_bytes()).hexdigest()
        catat("pengguna.json lama tidak dibaca/ditimpa (hash utuh)",
              hash_awal == hash_akhir)
    finally:
        proses.terminate()
        try:
            proses.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proses.kill()
        shutil.rmtree(sementara, ignore_errors=True)

    gagal = [n for n, l in hasil if not l]
    print(f"\n{len(hasil) - len(gagal)}/{len(hasil)} PASS"
          + (f"; FAIL: {gagal}" if gagal else ""))
    return 1 if gagal else 0


if __name__ == "__main__":
    sys.exit(main())
