#!/usr/bin/env python3
"""Server perantara Exness multi-pengguna (uji tertutup).

Halaman utama adalah halaman masuk; chart hanya tampil sesudah masuk.
Pengguna mendaftar dengan nama + kata sandi (hash PBKDF2), masuk untuk
mendapat sesi cookie, lalu memasukkan API Key + Private Key + nomor akun
+ access point Exness mereka sendiri. Kunci tersimpan terenkripsi AES-GCM
di akun.json, terikat ke pengguna sesi; tick/status hanya milik pengguna
itu. Tidak ada endpoint order/ubah/batal/transfer di server ini.

Berkas lama pengguna.json (kunci demo THETHINK) TIDAK dibaca, tidak
dimuat saat menyala, dan tidak ditimpa kode ini. Kunci demo baru hanya
dimasukkan THETHINK sendiri sesudah gerbang keamanan PASS.

Sesudah kunci tersimpan, formulir kunci disembunyikan halaman: yang
tampil status sambungan + nomor akun tersamar + tombol Putuskan/Hapus
kunci; nilai kunci tidak pernah dikirim kembali ke halaman. Sambungan
tersimpan di akun.json disambung ulang saat server menyala supaya
restart tidak memaksa pengguna memasukkan kunci lagi.

Kelompok 2: GET /api/candle terikat sesi mengambil candle riwayat
Exness memakai kunci tersimpan pengguna sesi itu sendiri (baca saja,
tanda tangan EXN sama seperti worker tick) untuk 13 instrumen
watchlist terpetakan dan timeframe lengkap (M1-M45, H1-H12, D1,
W1, MN1; yang tidak disediakan Exness langsung digabung dari candle
dasar dan dilabeli apa adanya; detik dibangun halaman dari tick),
rate-limit
60/menit/pengguna, cache singkat per pengguna+instrumen+timeframe.
VIX/AAPL/TSLA/NFLX tetap data belum tersedia, tanpa proksi.

Kelompok 1: halaman chart adalah kerangka layout + tema gelap persis
acuan TradingView THETHINK (bilah atas, toolbar gambar kiri, chart
skala harga kanan + waktu bawah, panel kanan watchlist 17 instrumen
5 bagian + Red list kosong + alerts kosong, awal GOLD M5, panel lipat
di HP portrait). VIX/AAPL/TSLA/NFLX ditandai data belum tersedia;
indikator pihak ketiga tidak dibangun dan tidak masuk menu.

Pemilih instrumen halaman chart adalah folder kategori seperti
dashboard HP (Favorit/Forex/Logam/Kripto/Indeks/Energi/Komoditas/
Saham-ETF) + pencarian, dari katalog 337 simbol; /api/instrumen
memberi label sumber/stale jujur per simbol dari tick pengguna sesi.

Izin kunci: baca saja. Butuh pustaka cryptography untuk Ed25519.
"""
import base64
import datetime
import urllib.error
import collections
import concurrent.futures
import email.utils
import html as html_mod
import xml.etree.ElementTree as ET
import gzip
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import socket
import ssl
import struct
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

BASE = Path(__file__).resolve().parent
BERKAS_AKUN = BASE / "akun.json"
DIR_DATA_PENGGUNA = BASE / "data-pengguna"  # Zona 6, per pengguna sesi
# Halaman tetap di GitHub Pages menghubungi server HP ini lewat
# alamat tunnel; hanya asal GitHub Pages THETHINK yang diizinkan
# lintas situs dengan kredensial. Kunci tidak pernah ada di GitHub.
ASAL_DIIZINKAN = {"https://mhmdanilhakim.github.io"}
RAHASIA = os.environ.get("RAHASIA_SERVER", "")
BERKAS_RAHASIA = BASE / ".rahasia-server"
if not RAHASIA:
    if BERKAS_RAHASIA.exists():
        RAHASIA = BERKAS_RAHASIA.read_text().strip()
    else:
        RAHASIA = base64.b64encode(os.urandom(32)).decode()
        BERKAS_RAHASIA.write_text(RAHASIA)
        BERKAS_RAHASIA.chmod(0o600)

tick_pengguna = {}    # nama pengguna -> {instrumen: {bid, ask, waktu}}
status_pengguna = {}  # nama pengguna -> teks status
PEKERJA = {}          # nama pengguna -> threading.Event berhenti
KUNCI_DATA = threading.Lock()
# Jalur tick mulus: pekerja WebSocket menandai versi per simbol dan
# membangunkan aliran SSE seketika; SSE hanya mengirim simbol yang
# berubah (delta), digabung dalam jendela maks 50 ms supaya harga
# terakhir tidak hilang tetapi halaman tidak dibanjiri. Sebelumnya
# SSE memeriksa tiap 250 ms dan mengirim SELURUH dict tick
# (137+ instrumen) tiap ada perubahan: maks 4 pesan/detik berpayload
# besar, itulah patah-patahnya.
KONDISI_TICK = {}     # nama -> threading.Condition
VERSI_TICK = {}       # nama -> {instrumen: versi int}
RIWAYAT_TICK = {}     # nama -> {simbol: deque tick untuk footprint/TPO}
HITUNG_TICK = {}      # nama -> {"masuk": {simbol: n}, "kirim_pesan": n,
                      #          "kirim_btcusd": n, "sejak": epoch}
KUNCI_KONDISI = threading.Lock()


def kondisi_tick(nama):
    with KUNCI_KONDISI:
        return KONDISI_TICK.setdefault(nama, threading.Condition())


def catat_tick(nama, simbol, tick):
    """Simpan tick terbaru satu simbol + bangunkan aliran SSE-nya."""
    kond = kondisi_tick(nama)
    with kond:
        tick_pengguna.setdefault(nama, {})[simbol] = tick
        versi = VERSI_TICK.setdefault(nama, {})
        versi[simbol] = versi.get(simbol, 0) + 1
        hitung = HITUNG_TICK.setdefault(
            nama, {"masuk": {}, "kirim_pesan": 0, "kirim_btcusd": 0,
                   "sejak": time.time()})
        hitung["masuk"][simbol] = hitung["masuk"].get(simbol, 0) + 1
        # Zona 6: kumpulkan tick sesi pengguna ini untuk footprint/TPO.
        # Hanya bid/ask/waktu yang memang diterima; tanpa volume dari
        # feed, hitungan tick dipakai dan dilabeli apa adanya di API.
        try:
            bid = float(tick.get("bid"))
            ask = float(tick.get("ask") or bid)
            waktu = float(tick.get("waktu") or time.time())
            if waktu > 10_000_000_000:  # milidetik -> detik
                waktu /= 1000.0
            antre = RIWAYAT_TICK.setdefault(nama, {}).setdefault(
                simbol, collections.deque(maxlen=20000))
            antre.append((waktu, bid, ask))
        except (TypeError, ValueError):
            pass
        kond.notify_all()


def delta_tick(nama, versi_terkirim):
    """Tick simbol yang versinya lebih baru dari yang sudah terkirim
    ke satu klien SSE. Pemanggil memegang kunci kondisi_tick(nama)."""
    versi = VERSI_TICK.get(nama, {})
    tick = tick_pengguna.get(nama, {})
    return {sim: tick[sim] for sim, v in versi.items()
            if v > versi_terkirim.get(sim, 0) and sim in tick}

SESI_UMUR = 12 * 3600      # token sesi berlaku 12 jam
SESI_IDLE = 1800           # idle maks 30 menit
GAGAL_MAKS = 5             # gagal masuk per pasangan akun+IP
GAGAL_JENDELA = 900        # dalam 15 menit, lalu terkunci
NAMA_OK = re.compile(r"[A-Za-z0-9_.-]{3,32}")  # dipakai fullmatch
NOMOR_AKUN_OK = re.compile(r"[0-9]{1,20}")  # dipakai fullmatch
INSTRUMEN_OK = re.compile(r"[A-Z0-9_]{1,20}")  # dipakai fullmatch
# 13 instrumen watchlist terpetakan ke feed Exness (Kelompok 2).
# VIX tidak ada di katalog; AAPL/TSLA/NFLX belum ada tick/candle yang
# terbukti di akun ini, jadi ketiganya tetap data belum tersedia.
CANDLE_INSTRUMEN = {
    "US500", "USTEC", "US30", "DXY", "USOIL", "XAUUSD", "XAGUSD",
    "EURUSD", "GBPUSD", "USDJPY", "BTCUSD", "BTCUSDT", "ETHUSD",
}
# Timeframe lengkap ala TradingView/MT5. Nilai = menit per candle
# (W1/MN1 kalender, bukan menit tetap). Detik (S5-S30) tidak punya
# riwayat candle di Exness: endpoint menolaknya jujur dan halaman
# membangunnya dari tick yang diterima sejak halaman dibuka.
CANDLE_TF = {"S5": 0, "S10": 0, "S15": 0, "S30": 0,
             "M1": 1, "M2": 2, "M3": 3, "M5": 5, "M10": 10,
             "M15": 15, "M30": 30, "M45": 45,
             "H1": 60, "H2": 120, "H3": 180, "H4": 240,
             "H6": 360, "H8": 480, "H12": 720,
             "D1": 1440, "W1": 10080, "MN1": 43200}
# Timeframe yang terbukti disediakan Exness langsung; sisanya
# digabung dari candle dasar ini dan dilabeli apa adanya.
CANDLE_DASAR = {"M2": "M1", "M3": "M1", "M10": "M5", "M30": "M15",
                "M45": "M15", "H2": "H1", "H3": "H1", "H6": "H1",
                "H8": "H4", "H12": "H4", "W1": "D1", "MN1": "D1"}
# Keputusan THETHINK 2026-12-20: semakin kecil timeframe semakin
# banyak candle, berjenjang turun ketat sampai MN1 paling sedikit.
# Detik dibangun halaman dari tick (batas tampungnya di halaman);
# angka server ini batas jenjang yang sama untuk label/validasi.
# Riwayat Exness diambil bertahap maks 1000 candle per permintaan.
CANDLE_JUMLAH = {
    "S5": 6000, "S10": 5500, "S15": 5000, "S30": 4500,
    "M1": 4000, "M2": 3600, "M3": 3300, "M5": 3000,
    "M10": 2700, "M15": 2400, "M30": 2100, "M45": 1900,
    "H1": 1700, "H2": 1500, "H3": 1350, "H4": 1200,
    "H6": 1050, "H8": 900, "H12": 750,
    "D1": 600, "W1": 400, "MN1": 240}
CANDLE_CACHE_TTL = {tf: min(300, max(15, menit // 2))
                    for tf, menit in CANDLE_TF.items()}
CACHE_CANDLE = {}       # (nama, instrumen, tf, limit) -> (waktu, hasil)
CACHE_HARIAN = {}       # (nama, instrumen) -> (waktu, candles, dari_h4)
AP_PENGGUNA = {}        # nama -> (waktu, access point hasil discovery)
KUNCI_CANDLE = threading.Lock()
# Candle/harga publik cadangan diambil server (bukan browser pengguna,
# yang bisa ditolak 451/diblokir): hanya simbol berlabel publik ini,
# XAUUSD memakai PAXG sebagai proksi emas berlabel apa adanya.
PUBLIK_BINANCE = {"BTCUSD": "BTCUSDT", "BTCUSDT": "BTCUSDT",
                  "ETHUSD": "ETHUSDT", "XAUUSD": "PAXGUSDT",
                  "SOLUSD": "SOLUSDT", "XRPUSD": "XRPUSDT"}
PUBLIK_INTERVAL = {"M1": "1m", "M2": "1m", "M3": "3m", "M5": "5m",
                   "M10": "5m", "M15": "15m", "M30": "30m",
                   "M45": "15m", "H1": "1h", "H2": "2h", "H3": "1h",
                   "H4": "4h", "H6": "6h", "H8": "8h", "H12": "12h",
                   "D1": "1d", "W1": "1w", "MN1": "1M"}
# Harga publik Yahoo Finance untuk indeks/forex/komoditas watchlist
# bila tick Exness akun pengguna belum ada; berlabel sumber apa adanya.
# VIX/AAPL/TSLA/NFLX: harga publik Yahoo Finance apa adanya
# (indeks/saham aslinya, tertunda, berlabel sumber), bukan proksi
# instrumen lain; candle Exness-nya tetap belum diklaim tersedia.
PUBLIK_YAHOO = {"US500": "^GSPC", "USTEC": "^NDX", "US30": "^DJI",
                "VIX": "^VIX", "AAPL": "AAPL", "TSLA": "TSLA",
                "NFLX": "NFLX",
                "DXY": "DX-Y.NYB", "USOIL": "CL=F", "XAGUSD": "SI=F",
                "EURUSD": "EURUSD=X", "GBPUSD": "GBPUSD=X",
                "USDJPY": "JPY=X",
                # Cadangan bila Binance tidak terjangkau dari server;
                # hanya dipakai bila harga Binance simbol itu kosong.
                "XAUUSD": "GC=F", "BTCUSD": "BTC-USD",
                "BTCUSDT": "BTC-USD", "ETHUSD": "ETH-USD",
                "SOLUSD": "SOL-USD", "XRPUSD": "XRP-USD",
                "USDIDR": "USDIDR=X"}
CACHE_PUBLIK = {}       # (instrumen, tf) -> (waktu, hasil)
CACHE_HARGA_PUBLIK = [0, None]
CACHE_KALENDER = [0, None]       # kalender ekonomi publik via server
CACHE_KALENDER_PERUSAHAAN = {}   # jenis -> (waktu, hasil)
CACHE_BERITA = {}               # kategori -> (waktu, hasil RSS publik)
SEGARKAN_CANDLE = set()          # kunci candle sedang disegarkan

# Katalog instrumen halaman produk: daftar instrumen akun Exness yang
# terbaca dari cache HP (337 simbol, 2026-12-17), sama seperti folder
# dashboard HP. Ini katalog pilihan, bukan janji semua simbol tersedia
# di setiap akun: ketersediaan feed per pengguna ditentukan tick yang
# benar-benar diterima WebSocket akunnya (ada_tick/umur/stale di
# /api/instrumen), dan label sumbernya ditulis apa adanya.
KATALOG_INSTRUMEN = [
    "AAPL", "ABBV", "ABT", "ADBE", "ADP", "AMC", "AMD", "AMGN", "AMT",
    "AMZN", "ANT", "ATVI", "AUDCAD", "AUDCHF", "AUDCZK", "AUDDKK",
    "AUDHUF", "AUDJPY", "AUDMXN", "AUDNOK", "AUDNZD", "AUDPLN",
    "AUDSEK", "AUDSGD", "AUDTRY", "AUDUSD", "AUDZAR", "AUS200", "AVGO",
    "BA", "BABA", "BAC", "BB", "BBBY", "BCHUSD", "BEKE", "BIDU", "BIIB",
    "BILI", "BMY", "BRQS", "BTCAUD", "BTCCNH", "BTCJPY", "BTCTHB",
    "BTCUSD", "BTCUSDT", "BTCXAG", "BTCXAU", "BTCZAR", "BWPUSD", "BYND",
    "C", "CADCHF", "CADCZK", "CADJPY", "CADMXN", "CADNOK", "CADPLN",
    "CADTRY", "CAN", "CHFDKK", "CHFHUF", "CHFJPY", "CHFMXN", "CHFNOK",
    "CHFPLN", "CHFSEK", "CHFSGD", "CHFTRY", "CHFZAR", "CHTR", "CMCSA",
    "CME", "COST", "CSCO", "CSX", "CVS", "CZKPLN", "DE30", "DKKCZK",
    "DKKHUF", "DKKJPY", "DKKPLN", "DKKSGD", "DKKZAR", "DXY", "EA",
    "EBAY", "EDU", "EQIX", "ETHBTC", "ETHUSD", "EURAUD", "EURCAD",
    "EURCHF", "EURCZK", "EURDKK", "EURGBP", "EURHKD", "EURHUF",
    "EURJPY", "EURMXN", "EURNOK", "EURNZD", "EURPLN", "EURSEK",
    "EURSGD", "EURTRY", "EURUSD", "EURZAR", "F", "FB", "FR40", "FTNT",
    "FUTU", "GBPAUD", "GBPCAD", "GBPCHF", "GBPCZK", "GBPDKK", "GBPHUF",
    "GBPILS", "GBPJPY", "GBPMXN", "GBPNOK", "GBPNZD", "GBPPLN",
    "GBPSEK", "GBPSGD", "GBPTRY", "GBPUSD", "GBPZAR", "GILD", "GOOGL",
    "HD", "HK50", "HKDJPY", "HRTBT", "HUFJPY", "IBM", "IN50", "INTC",
    "INTU", "IQ", "ISRG", "JD", "JNJ", "JP225", "JPM", "KO", "LI",
    "LIN", "LLY", "LMT", "LTCUSD", "MA", "MBTUSD", "MCD", "MDLZ",
    "META", "MMM", "MO", "MRK", "MS", "MSFT", "MXNJPY", "NFLX", "NIO",
    "NKE", "NOKDKK", "NOKJPY", "NOKSEK", "NTES", "NVDA", "NZDCAD",
    "NZDCHF", "NZDCZK", "NZDDKK", "NZDHUF", "NZDJPY", "NZDMXN",
    "NZDNOK", "NZDPLN", "NZDSEK", "NZDSGD", "NZDTRY", "NZDUSD",
    "NZDZAR", "ORCL", "PDD", "PEP", "PFE", "PG", "PLNDKK", "PLNHUF",
    "PLNJPY", "PLNSEK", "PM", "PYPL", "REGN", "RLX", "SBUX", "SEKDKK",
    "SEKJPY", "SEKPLN", "SGDHKD", "SGDJPY", "SPCX", "STOXX50", "T",
    "TAL", "TETUSD", "TIGR", "TME", "TMO", "TMUS", "TRYDKK", "TRYJPY",
    "TRYZAR", "TSLA", "TSM", "UK100", "UKOIL", "UNH", "UPS", "US30",
    "US30_x10", "US500", "US500_x100", "USDAED", "USDAMD", "USDAOA",
    "USDARS", "USDAZN", "USDBDT", "USDBGN", "USDBHD", "USDBND",
    "USDBOB", "USDBRL", "USDCAD", "USDCHF", "USDCLP", "USDCNH",
    "USDCNY", "USDCOP", "USDCZK", "USDDKK", "USDDZD", "USDEGP",
    "USDGEL", "USDGHS", "USDGTQ", "USDHKD", "USDHNL", "USDHRK",
    "USDHUF", "USDIDR", "USDILS", "USDINR", "USDIQD", "USDISK",
    "USDJOD", "USDJPY", "USDKES", "USDKGS", "USDKRW", "USDKWD",
    "USDKZT", "USDLBP", "USDLKR", "USDMAD", "USDMXN", "USDMYR",
    "USDMZN", "USDNGN", "USDNOK", "USDNPR", "USDOMR", "USDPHP",
    "USDPKR", "USDPLN", "USDQAR", "USDRON", "USDRUB", "USDRUR",
    "USDSAR", "USDSEK", "USDSGD", "USDSYP", "USDTHB", "USDTJS",
    "USDTMT", "USDTND", "USDTRY", "USDTWD", "USDUAH", "USDUGX",
    "USDUZS", "USDVND", "USDVUV", "USDXOF", "USDZAR", "USOIL", "USTEC",
    "USTEC_x100", "V", "VIPS", "VRTX", "VZ", "WFC", "WMT", "XAGAUD",
    "XAGEUR", "XAGGBP", "XAGJPY", "XAGUSD", "XALUSD", "XAUAUD",
    "XAUEUR", "XAUGBP", "XAUUSD", "XAUUSD247", "XCUUSD", "XNGUSD",
    "XNIUSD", "XOM", "XPBUSD", "XPDUSD", "XPEV", "XPTUSD", "XRPUSD",
    "XZNUSD", "YUMC", "ZARJPY", "ZTO",
]
_MATA_UANG = {
    "USD", "EUR", "GBP", "JPY", "AUD", "NZD", "CAD", "CHF", "CNY",
    "CNH", "HKD", "SGD", "SEK", "NOK", "DKK", "PLN", "CZK", "HUF",
    "TRY", "ZAR", "MXN", "ILS", "KRW", "INR", "IDR", "THB", "MYR",
    "PHP", "TWD", "VND", "RUB", "RUR", "BRL", "CLP", "COP", "PEN",
    "ARS", "AED", "SAR", "QAR", "KWD", "BHD", "OMR", "JOD", "LBP",
    "EGP", "NGN", "KES", "GHS", "MAD", "TND", "DZD", "LYD", "IQD",
    "IRR", "PKR", "BDT", "LKR", "NPR", "MMK", "KHR", "LAK", "BND",
    "FJD", "PGK", "ISK", "HRK", "RON", "BGN", "RSD", "MKD", "ALL",
    "BAM", "MDL", "UAH", "BYN", "GEL", "AMD", "AZN", "KZT", "UZS",
    "TJS", "TMT", "KGS", "AFN", "MNT", "BWP", "ZMW", "MZN", "AOA",
    "XOF", "XAF", "UGX", "TZS", "ETB", "RWF", "MUR", "SCR", "KMF",
    "DJF", "ERN", "SOS", "SDG", "SSP", "MRU", "CVE", "STN", "GMD",
    "SLL", "LRD", "GNQ", "SZL", "LSL", "NAD", "ZWL", "MWK", "BIF",
    "CDF", "GYD", "SRD", "TTD", "BBD", "BMD", "BSD", "BZD", "XCD",
    "AWG", "ANG", "JMD", "HTG", "DOP", "CUP", "KYD", "FKP", "SHP",
    "GGP", "IMP", "JEP", "GTQ", "HNL", "NIO", "CRC", "PAB", "UYU",
    "PYG", "BOB", "SBD", "TOP", "VUV", "WST", "MGA", "GNF", "XPF",
    "SYP", "YER", "LBP",
}


def kategori_instrumen(sym):
    """Folder pemilih instrumen, sama seperti dashboard HP; Energi
    dipisah dari Komoditas, sisanya Saham/ETF (data katalog tidak
    membedakan saham dan ETF, jadi labelnya digabung apa adanya)."""
    if sym.startswith(("XAU", "XAG", "XPT", "XPD")):
        return "Logam"
    if sym in ("USOIL", "UKOIL", "XNGUSD"):
        return "Energi"
    if sym in ("XALUSD", "XCUUSD", "XNIUSD", "XZNUSD", "XPBUSD"):
        return "Komoditas"
    if sym in ("AUS200", "DE30", "FR40", "HK50", "IN50", "JP225",
               "STOXX50", "UK100", "US30", "US30_x10", "US500",
               "US500_x100", "USTEC", "USTEC_x100", "DXY"):
        return "Indeks"
    if sym.startswith(("BTC", "ETH", "LTC", "BCH", "XRP", "MBT",
                       "TET")):
        return "Kripto"
    if len(sym) == 6 and sym[:3] in _MATA_UANG and \
            sym[3:] in _MATA_UANG:
        return "Forex"
    return "Saham/ETF"


def umur_tick_detik(waktu):
    """Umur tick dalam detik dari timestamp Exness (detik/milidetik
    epoch) atau waktu terima lokal; None bila tidak terbaca."""
    try:
        nilai = float(waktu)
    except (TypeError, ValueError):
        return None
    if nilai > 1e11:  # milidetik epoch
        nilai /= 1000.0
    if nilai <= 0:
        return None
    return max(0.0, time.time() - nilai)


def access_point_sah(url):
    """Access point hanya https://exness.com atau subdomainnya.

    Header bertanda memuat api_key, jadi host tujuan tidak boleh pilihan
    pengguna/discovery bebas: di luar exness.com = SSRF + kebocoran
    api_key. Tanpa userinfo, query, fragment, dan port selain 443."""
    if not isinstance(url, str):
        return False
    u = urllib.parse.urlparse(url.strip())
    try:
        port = u.port
    except ValueError:
        return False
    host = (u.hostname or "").lower()
    return (u.scheme == "https"
            and (host == "exness.com" or host.endswith(".exness.com"))
            and not u.username and not u.password
            and port in (None, 443)
            and not u.query and not u.fragment)


class _TanpaRedirect(urllib.request.HTTPRedirectHandler):
    """Discovery tidak boleh mengalihkan header bertanda ke host lain."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def enkripsi(teks):
    """AES-GCM dengan rahasia server di luar kode. Format: aesgcm:nonce:ct."""
    aes = AESGCM(hashlib.sha256(RAHASIA.encode()).digest())
    nonce = os.urandom(12)
    ct = aes.encrypt(nonce, teks.encode(), None)
    return "aesgcm:" + base64.b64encode(nonce).decode() + ":" + \
        base64.b64encode(ct).decode()


def dekripsi(teks):
    if not teks.startswith("aesgcm:"):
        raise ValueError("format kunci lama tidak diterima, masukkan ulang kunci")
    _, nonce_b64, ct_b64 = teks.split(":", 2)
    aes = AESGCM(hashlib.sha256(RAHASIA.encode()).digest())
    return aes.decrypt(base64.b64decode(nonce_b64),
                       base64.b64decode(ct_b64), None).decode()


def hash_sandi(sandi):
    garam = os.urandom(16)
    hasil = hashlib.pbkdf2_hmac("sha256", sandi.encode(), garam, 200000)
    return "pbkdf2$200000$" + base64.b64encode(garam).decode() + "$" + \
        base64.b64encode(hasil).decode()


def sandi_cocok(sandi, tersimpan):
    try:
        _, iterasi, garam_b64, hasil_b64 = tersimpan.split("$", 3)
        hasil = hashlib.pbkdf2_hmac(
            "sha256", sandi.encode(), base64.b64decode(garam_b64),
            int(iterasi))
        return hmac.compare_digest(
            hasil, base64.b64decode(hasil_b64))
    except Exception:
        return False


def muat():
    """Akun pengguna produk (akun.json). pengguna.json lama tidak dibaca."""
    if not BERKAS_AKUN.exists():
        return {}
    try:
        return json.loads(BERKAS_AKUN.read_text())
    except Exception:
        return {}


def simpan(d):
    sementara = BERKAS_AKUN.with_suffix(".json.sementara")
    sementara.write_text(json.dumps(d))
    sementara.chmod(0o600)
    sementara.replace(BERKAS_AKUN)
    BERKAS_AKUN.chmod(0o600)


# ---------- Zona 6: penyimpanan per pengguna terikat sesi ----------
JENIS_DATA_PENGGUNA = {
    "objek-gambar", "alert-harga", "tata-letak", "tata-letak-autosave",
    "alat-favorit", "indikator", "timeframe", "favorit",
    "favorit-instrumen", "legenda-lipat", "daftar-khusus",
    "daftar-aktif", "kolom-pantau", "bagian-pantau-tutup",
    "daftar-pantau-utama", "alamat-server",
    "atur-chart", "templat-chart", "templat-indikator", "kisi-layout",
    "kisi-chart-zona4", "skrip-pine", "ide-chart", "reaksi-ide",
    "nilai-aplikasi", "refer-profil", "profil-pengaturan",
    "trade-paper", "copilot-lokal", "obrolan-lokal",
    "notifikasi-dibaca", "jam-dagang", "log-alert",
    "penyaring-pine",
}
KUNCI_DATA_PENGGUNA = threading.Lock()
UKURAN_JENIS_MAKS = 262144
UKURAN_TOTAL_MAKS = 1048576
KUNCI_TERLARANG = ("api_key", "apikey", "private_key", "privatekey",
                  "password", "kata_sandi", "sandi", "token", "secret",
                  "rahasia", "cookie")


def berkas_data_pengguna(nama):
    # Nama berkas dari hash nama: tidak ada jalur dari masukan pengguna.
    sidik = hashlib.sha256(str(nama).encode()).hexdigest()
    return DIR_DATA_PENGGUNA / f"{sidik}.json"


def _nilai_aman(nilai, kedalaman=0, hitung=None):
    """Skema JSON terbatas: kedalaman/node/string dibatasi dan kunci
    kredensial ditolak supaya data halaman tidak jadi tempat kunci."""
    if hitung is None:
        hitung = [0]
    hitung[0] += 1
    if hitung[0] > 20000 or kedalaman > 12:
        return False
    if nilai is None or isinstance(nilai, (bool, int, float)):
        return not isinstance(nilai, float) or nilai == nilai
    if isinstance(nilai, str):
        return len(nilai) <= 65536
    if isinstance(nilai, list):
        return len(nilai) <= 5000 and all(
            _nilai_aman(x, kedalaman + 1, hitung) for x in nilai)
    if isinstance(nilai, dict):
        if len(nilai) > 2000:
            return False
        for k, v in nilai.items():
            if not isinstance(k, str) or len(k) > 200:
                return False
            rendah = k.lower().replace("-", "_")
            if any(x in rendah for x in KUNCI_TERLARANG):
                return False
            if not _nilai_aman(v, kedalaman + 1, hitung):
                return False
        return True
    return False


def muat_data_pengguna(nama):
    berkas = berkas_data_pengguna(nama)
    if not berkas.exists():
        return {}
    try:
        isi = json.loads(berkas.read_text())
        data = isi.get("data") if isinstance(isi, dict) else None
        return {k: v for k, v in data.items()
                if k in JENIS_DATA_PENGGUNA} if isinstance(data, dict) else {}
    except Exception:
        return {}


def simpan_data_pengguna(nama, perubahan):
    """Tulis sebagian jenis; cadangan .bak sebelum ubah, mode 600."""
    with KUNCI_DATA_PENGGUNA:
        data = muat_data_pengguna(nama)
        data.update(perubahan)
        if len(json.dumps(data).encode()) > UKURAN_TOTAL_MAKS:
            raise ValueError("data pengguna melebihi batas total")
        DIR_DATA_PENGGUNA.mkdir(mode=0o700, exist_ok=True)
        try:
            DIR_DATA_PENGGUNA.chmod(0o700)
        except OSError:
            pass
        berkas = berkas_data_pengguna(nama)
        if berkas.exists():
            cadangan = berkas.with_suffix(".json.bak")
            cadangan.write_bytes(berkas.read_bytes())
            cadangan.chmod(0o600)
        sementara = berkas.with_suffix(".json.sementara")
        sementara.write_text(json.dumps(
            {"versi": 1, "diperbarui": int(time.time()), "data": data}))
        sementara.chmod(0o600)
        sementara.replace(berkas)
        berkas.chmod(0o600)
        return data


def profil_tick_pengguna(nama, instrumen):
    """Footprint/TPO dari tick terkumpul sesi pengguna sendiri.

    Feed tick Exness di sini tidak membawa volume, jadi yang dihitung
    adalah jumlah tick per tingkat harga (bukan volume kontrak) dan
    labelnya ditulis jujur. Kurang dari 30 tick = belum tersedia."""
    antre = list((RIWAYAT_TICK.get(nama) or {}).get(instrumen) or [])
    if len(antre) < 30:
        return {"tersedia": False, "instrumen": instrumen,
                "jumlah_tick": len(antre), "minimal_tick": 30,
                "pesan": "tick terkumpul belum cukup sejak terhubung"}
    harga = [(b + a) / 2 for _, b, a in antre]
    rendah, tinggi = min(harga), max(harga)
    rentang = max(tinggi - rendah, abs(tinggi) * 0.0001, 1e-9)
    langkah = rentang / 24
    tingkat = {}
    for waktu, bid, ask in antre:
        tengah = (bid + ask) / 2
        kunci = int((tengah - rendah) / langkah)
        baris = tingkat.setdefault(kunci, {"tick": 0, "naik": 0,
                                           "turun": 0, "periode": set()})
        baris["tick"] += 1
        # Arah tick terhadap tengah: ask-side vs bid-side pendekatan.
        if ask - tengah <= tengah - bid:
            baris["naik"] += 1
        else:
            baris["turun"] += 1
        baris["periode"].add(int(waktu // 1800))  # periode TPO 30 menit
    hasil = []
    for kunci in sorted(tingkat, reverse=True):
        b = tingkat[kunci]
        hasil.append({
            "harga": rendah + (kunci + 0.5) * langkah,
            "tick": b["tick"], "tick_naik": b["naik"],
            "tick_turun": b["turun"], "periode_tpo": len(b["periode"])})
    poc = max(hasil, key=lambda x: x["tick"])
    # Delta tick per menit: arah tick terhadap tengah tick
    # sebelumnya (hitungan tick, bukan volume kontrak).
    per_menit = {}
    tengah_lalu = None
    for waktu, bid, ask in antre:
        tengah = (bid + ask) / 2
        if tengah_lalu is not None and tengah != tengah_lalu:
            kunci_m = int(waktu // 60) * 60000
            per_menit[kunci_m] = per_menit.get(kunci_m, 0) + \
                (1 if tengah > tengah_lalu else -1)
        tengah_lalu = tengah
    seri_delta = []
    jalan = 0
    for kunci_m in sorted(per_menit):
        jalan += per_menit[kunci_m]
        seri_delta.append({"t": kunci_m, "delta": per_menit[kunci_m],
                           "kumulatif": jalan})
    return {"tersedia": True, "instrumen": instrumen,
            "jumlah_tick": len(antre), "sejak": antre[0][0],
            "sampai": antre[-1][0], "poc": poc["harga"],
            "tingkat": hasil, "seri_delta": seri_delta,
            "sumber": "tick WebSocket Exness akun Anda sejak server "
                      "terhubung; hitungan tick, bukan volume kontrak"}


def b64url(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def header_bertanda(api_key, private_key, metode, path):
    """Header tanda tangan Ed25519 skema Exness (EXN-*), sama seperti
    executor yang sudah terbukti jalan di HP."""
    ts = int(time.time() * 1000)
    payload = json.dumps(
        {"api_key": api_key, "idempotency_key": "", "timestamp": ts,
         "sign_version": 1, "method": metode, "path": path,
         "body_hash": b64url(hashlib.sha256(b"").digest())},
        separators=(",", ":")).encode()
    teks = private_key.strip()
    try:
        mentah = bytes.fromhex(teks)
    except ValueError:
        mentah = base64.b64decode(teks)
    tanda = Ed25519PrivateKey.from_private_bytes(mentah[:32]).sign(payload)
    return {
        "EXN-API-KEY": api_key,
        "EXN-IDEMPOTENCY-KEY": "",
        "EXN-TIMESTAMP": str(ts),
        "EXN-SIGN-VERSION": "1",
        "EXN-DATA": b64url(payload),
        "EXN-SIGN": b64url(tanda),
        "User-Agent": "dashboard-trading-perantara/0.1",
    }


class WS:
    def __init__(self, sock):
        self.sock = sock
        self.buf = b""

    def _baca(self, n):
        while len(self.buf) < n:
            potong = self.sock.recv(65536)
            if not potong:
                raise ConnectionError("koneksi tertutup")
            self.buf += potong
        hasil, self.buf = self.buf[:n], self.buf[n:]
        return hasil

    def kirim(self, opcode, data):
        mask = os.urandom(4)
        kepala = bytearray([0x80 | opcode])
        if len(data) < 126:
            kepala.append(0x80 | len(data))
        elif len(data) < 65536:
            kepala.append(0x80 | 126)
            kepala += struct.pack(">H", len(data))
        else:
            kepala.append(0x80 | 127)
            kepala += struct.pack(">Q", len(data))
        kepala += mask
        tersamar = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
        self.sock.sendall(bytes(kepala) + tersamar)

    def kirim_teks(self, teks):
        self.kirim(1, teks.encode())

    def terima(self):
        """Satu pesan utuh: frame terfragmentasi digabung, ping
        dibalas pong, close dilaporkan dengan kode/alasannya."""
        potongan = []
        opcode_pesan = None
        while True:
            b1, b2 = self._baca(2)
            fin = b1 & 0x80
            opcode = b1 & 0x0F
            panjang = b2 & 0x7F
            if panjang == 126:
                panjang = struct.unpack(">H", self._baca(2))[0]
            elif panjang == 127:
                panjang = struct.unpack(">Q", self._baca(8))[0]
            if b2 & 0x80:
                mask = self._baca(4)
                data = bytes(b ^ mask[i % 4]
                             for i, b in enumerate(self._baca(panjang)))
            else:
                data = self._baca(panjang)
            if opcode == 9:  # ping -> pong, payload sama
                self.kirim(10, data)
                continue
            if opcode == 10:  # pong
                continue
            if opcode == 8:  # close
                kode = struct.unpack(">H", data[:2])[0] \
                    if len(data) >= 2 else 0
                alasan = data[2:].decode(errors="replace")[:120]
                raise ConnectionError(
                    f"ditutup server kode={kode} {alasan}".strip())
            if opcode in (1, 2):
                opcode_pesan = opcode
                potongan = [data]
            elif opcode == 0:
                potongan.append(data)
            if fin and opcode_pesan is not None:
                return opcode_pesan, b"".join(potongan)

def set_status(nama, teks):
    """Status pekerja + catat ke log server (tanpa kunci/nomor akun)
    supaya sambungan putus terlihat penyebabnya, bukan diam."""
    if status_pengguna.get(nama) != teks:
        status_pengguna[nama] = teks
        print(f"status ws {nama}: {teks[:160]}", flush=True)


def pekerja_ws(nama, cfg, berhenti):
    """Sambung WebSocket Exness milik satu pengguna dan rekam tick-nya.
    Tick/status dikunci per nama pengguna sesi, bukan nomor akun."""
    nomor_akun = str(cfg["nomor_akun"])
    ap = cfg["access_point"]
    # Pertahanan berlapis: cfg lama/asing tidak boleh mengirim header
    # bertanda (memuat api_key) ke host di luar exness.com, dan nomor
    # akun disisipkan ke path/query jadi hanya angka.
    if not NOMOR_AKUN_OK.fullmatch(nomor_akun):
        set_status(nama, "nomor akun tidak sah (hanya angka)")
        return
    if not access_point_sah(ap):
        set_status(nama, "access point ditolak (bukan exness.com)")
        return
    try:
        api_key = dekripsi(cfg["api_key"])
        private_key = dekripsi(cfg["private_key"])
    except Exception as e:
        set_status(nama, f"kunci tidak terbaca: {e}")
        return
    # Access point sebenarnya ditemukan lewat gateway, per akun.
    # Discovery diulang sesudah sambungan gagal: kegagalan sesaat saat
    # server menyala tidak boleh membuat pekerja selamanya menembak
    # gateway yang salah.
    ap_awal = ap
    perlu_discovery = True

    def discovery():
        nonlocal ap, perlu_discovery
        ap = ap_awal
        for percobaan in range(3):
            if berhenti.is_set():
                return False
            try:
                jalur = f"/v1/trading/access-point?account_id={nomor_akun}"
                req = urllib.request.Request(
                    ap.rstrip("/") + jalur, method="GET")
                for k, v in header_bertanda(
                        api_key, private_key, "GET", jalur).items():
                    req.add_header(k, v)
                pembuka = urllib.request.build_opener(_TanpaRedirect)
                with pembuka.open(req, timeout=5) as r:
                    hasil = json.loads(r.read())
                ditemukan = (hasil.get("access_point")
                             or hasil.get("accessPoint") or "")
                if access_point_sah(ditemukan):
                    ap = ditemukan
                    AP_PENGGUNA[nama] = (time.time(), ap)
                    perlu_discovery = False
                    return True
                if ditemukan:
                    # Hasil discovery pun wajib exness.com/subdomainnya.
                    set_status(
                        nama,
                        "discovery ditolak: access point bukan exness.com")
                    return False
            except Exception as e:
                set_status(nama, f"discovery gagal: {e}")
                berhenti.wait(3)
        return False

    # Subscribe seluruh katalog (per potongan 20) supaya pemilih folder
    # menampilkan feed yang benar-benar tersedia di akun pengguna;
    # simbol yang tidak ada tick-nya dilabeli belum ada tick/basi.
    instrumen = cfg.get("instrumen") or KATALOG_INSTRUMEN
    while not berhenti.is_set():
        if perlu_discovery:
            discovery()
            if berhenti.is_set():
                return
        try:
            path = f"/v1/server-events/accounts/{nomor_akun}/ws/ticks"
            u = urllib.parse.urlparse(ap)
            host = u.hostname
            port = u.port or (443 if u.scheme == "https" else 80)
            raw = socket.create_connection((host, port), timeout=15)
            raw.settimeout(30)
            if u.scheme == "https":
                raw = ssl.create_default_context().wrap_socket(
                    raw, server_hostname=host)
            headers = header_bertanda(api_key, private_key, "GET", path)
            kunci_ws = base64.b64encode(os.urandom(16)).decode()
            req = [f"GET {path} HTTP/1.1", f"Host: {host}",
                   "Upgrade: websocket", "Connection: Upgrade",
                   f"Sec-WebSocket-Key: {kunci_ws}",
                   "Sec-WebSocket-Version: 13",
                   "Sec-WebSocket-Protocol: exness-ws-protocol"]
            req += [f"{k}: {v}" for k, v in headers.items()]
            raw.sendall(("\r\n".join(req) + "\r\n\r\n").encode())
            resp = b""
            while b"\r\n\r\n" not in resp:
                potong = raw.recv(4096)
                if not potong:
                    raise ConnectionError("handshake tertutup")
                resp += potong
            kepala, sisa = resp.split(b"\r\n\r\n", 1)
            if b"101" not in kepala.split(b"\r\n")[0]:
                raise ConnectionError(
                    f"handshake gagal: {kepala.splitlines()[0]!r} {sisa[:200]!r}")
            ws = WS(raw)
            ws.buf = sisa
            set_status(nama, "tersambung")
            tick_pengguna.setdefault(nama, {})
            # 13 instrumen watchlist disubscribe paling dulu supaya
            # harga utama mengalir seketika; katalog penuh 337 simbol
            # menyusul per potongan 20 berjeda 1,1 detik (jeda yang
            # sudah terbukti aman dari batas Exness), jadi tanpa
            # prioritas ini harga watchlist bisa menunggu belasan
            # detik di belakang antrean subscribe.
            utama = [x for x in ("US500", "USTEC", "US30", "DXY",
                                 "USOIL", "XAUUSD", "XAGUSD", "EURUSD",
                                 "GBPUSD", "USDJPY", "BTCUSD",
                                 "BTCUSDT", "ETHUSD")
                     if x in instrumen]
            # Subscribe katalog penuh 337 simbol membuat Exness
            # menutup sambungan kode 1008 (terbukti di log HP
            # 2026-12-19: tersambung lalu ditutup server berulang,
            # nol tick masuk) karena katalog memuat simbol yang
            # tidak trade-enabled di akun. Yang disubscribe hanya
            # 13 instrumen watchlist yang terbukti ada tick-nya;
            # simbol folder lain jujur "belum ada tick" sampai daftar
            # trade-enabled per akun diambil dari API Exness.
            # Daftar eksplisit pilihan pengguna tetap dihormati.
            if set(instrumen) == set(KATALOG_INSTRUMEN):
                urutan = utama
            else:
                urutan = utama + [x for x in instrumen
                                  if x not in utama]

            def kirim_subscribe(i):
                ws.kirim_teks(json.dumps({
                    "id": f"ticks-{i // 20 + 1}",
                    "subscribe": {"event": "ticks",
                                  "instruments": urutan[i:i + 20],
                                  "send-last-ticks-on-subscribe": True}}))

            # Potongan pertama (watchlist) dikirim, lalu tick dibaca
            # di utas terpisah SAMBIL sisa katalog disubscribe: harga
            # utama mengalir seketika, tidak menunggu belasan detik
            # antrean subscribe selesai baru dibaca dari soket.
            kirim_subscribe(0)
            galat_baca = []

            def pembaca():
                try:
                    while not berhenti.is_set():
                        opcode, data = ws.terima()
                        if opcode == 9:  # ping
                            continue
                        if opcode != 1:
                            continue
                        pesan = json.loads(data)
                        for ev in pesan.get("events", [pesan]):
                            nama_instrumen = (ev.get("instrument")
                                              or ev.get("symbol"))
                            if nama_instrumen and "bid" in ev:
                                catat_tick(nama, nama_instrumen, {
                                    "bid": ev["bid"],
                                    "ask": ev.get("ask"),
                                    "waktu": ev.get("timestamp")
                                    or time.time()})
                except Exception as e:
                    galat_baca.append(e)

            utas_baca = threading.Thread(target=pembaca, daemon=True)
            utas_baca.start()
            for i in range(20, len(urutan), 20):
                if galat_baca or berhenti.is_set():
                    break
                time.sleep(1.1)
                kirim_subscribe(i)
            utas_baca.join()
            if galat_baca:
                raise galat_baca[0]
        except Exception as e:
            if berhenti.is_set():
                return
            set_status(nama, f"putus: {e}")
            perlu_discovery = True
            # Kena batas permintaan: jeda panjang, jangan memperparah.
            berhenti.wait(120 if "429" in str(e) else 15)


class GalatCandle(Exception):
    def __init__(self, pesan, kode_http=502, kode="stale_source",
                 retry_after=None):
        super().__init__(pesan)
        self.kode_http = kode_http
        self.kode = kode
        self.retry_after = retry_after


def waktu_candle_ms(nilai):
    """Waktu buka candle Exness (ISO UTC atau epoch) -> epoch ms."""
    if isinstance(nilai, (int, float)):
        return int(nilai if nilai > 1e11 else nilai * 1000)
    teks = str(nilai or "").strip()
    if not teks:
        return None
    try:
        angka = float(teks)
        return int(angka if angka > 1e11 else angka * 1000)
    except ValueError:
        pass
    try:
        dt = datetime.datetime.fromisoformat(
            teks.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return int(dt.timestamp() * 1000)
    except ValueError:
        return None


def _get_bertanda(api_key, private_key, ap, jalur, timeout=8):
    """GET bertanda EXN ke access point exness.com, tanpa redirect."""
    if not access_point_sah(ap):
        raise GalatCandle("access point ditolak (bukan exness.com)")
    req = urllib.request.Request(ap.rstrip("/") + jalur, method="GET")
    for k, v in header_bertanda(api_key, private_key, "GET",
                                jalur).items():
        req.add_header(k, v)
    pembuka = urllib.request.build_opener(_TanpaRedirect)
    try:
        with pembuka.open(req, timeout=20) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        if e.code == 429:
            raise GalatCandle(
                "Exness membatasi permintaan (429), coba lagi nanti",
                429, "rate_limited", 120)
        raise GalatCandle(f"Exness menolak permintaan candle "
                          f"(HTTP {e.code})")
    except Exception as e:
        raise GalatCandle(f"candle Exness tidak terjangkau: {e}")


def _access_point_pengguna(nama, cfg, api_key, private_key):
    """Access point per akun: cache discovery worker, atau discovery
    sekali lalu di-cache; gagal discovery = pakai access point cfg
    yang sudah tervalidasi exness.com (perilaku worker tick)."""
    tersimpan = AP_PENGGUNA.get(nama)
    if tersimpan and time.time() - tersimpan[0] < \
            (tersimpan[2] if len(tersimpan) > 2 else 3600):
        return tersimpan[1]
    ap = cfg["access_point"]
    try:
        jalur = f"/v1/trading/access-point?account_id={cfg['nomor_akun']}"
        hasil = _get_bertanda(api_key, private_key, ap, jalur, timeout=5)
        ditemukan = hasil.get("access_point") or \
            hasil.get("accessPoint") or ""
        if access_point_sah(ditemukan):
            AP_PENGGUNA[nama] = (time.time(), ditemukan)
            return ditemukan
    except GalatCandle:
        pass
    # Discovery gagal hanya di-cache 60 detik: access point cfg bisa
    # salah host dan candle 404 berulang bila di-cache sejam.
    AP_PENGGUNA[nama] = (time.time(), ap, 60)
    return ap


def _ambil_candle_mentah(api_key, private_key, ap, nomor_akun,
                         instrumen, tf, limit, sebelum_ms=None):
    if sebelum_ms:
        sekarang = datetime.datetime.fromtimestamp(
            sebelum_ms / 1000, datetime.timezone.utc)
    else:
        sekarang = datetime.datetime.now(datetime.timezone.utc)
    sekarang = sekarang.replace(microsecond=0)
    query = urllib.parse.urlencode({
        "instrument": instrumen, "price_type": "both",
        "timeframe": tf,
        "from": sekarang.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "count": -limit})
    jalur = f"/v1/market-data/accounts/{nomor_akun}/candles?{query}"
    data = _get_bertanda(api_key, private_key, ap, jalur)
    hasil = []
    for c in data.get("candles", []) if isinstance(data, dict) else []:
        bid = c.get("bid") or {}
        t = waktu_candle_ms(c.get("time"))
        if t is None or "close" not in bid:
            continue
        try:
            hasil.append({
                "t": t, "o": float(bid["open"]),
                "h": float(bid["high"]), "l": float(bid["low"]),
                "c": float(bid["close"]),
                "v": float(c.get("volume") or 0)})
        except (TypeError, ValueError, KeyError):
            continue
    hasil.sort(key=lambda c: c["t"])
    return hasil


def _ambil_candle_banyak(api_key, private_key, ap, nomor_akun,
                         instrumen, tf, jumlah):
    """Riwayat lebih panjang dari batas 1000/permintaan Exness.

    Jendela waktu diperkirakan dari durasi timeframe lalu diambil
    paralel terbatas (maks 4) dan digabung tanpa duplikat; bila
    celah pasar membuat hasil masih kurang, lanjutkan berurutan
    dari candle tertua. Cache pemanggil menahan beban berulang."""
    jumlah = max(1, int(jumlah))
    if jumlah <= 1000:
        return _ambil_candle_mentah(
            api_key, private_key, ap, nomor_akun, instrumen, tf,
            jumlah)[-jumlah:]
    potongan = (jumlah + 999) // 1000
    langkah_ms = max(1, CANDLE_TF[tf]) * 60000
    kini_ms = int(time.time() * 1000)
    def ambil_potongan(i):
        sebelum = None if i == 0 else kini_ms - i * 1000 * langkah_ms
        return _ambil_candle_mentah(
            api_key, private_key, ap, nomor_akun, instrumen, tf,
            min(1000, jumlah - i * 1000), sebelum)
    per_waktu = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as kolam:
        for daftar in kolam.map(ambil_potongan, range(potongan)):
            for c in daftar:
                per_waktu[c["t"]] = c
    # Celah akhir pekan/libur: jendela perkiraan bisa tumpang tindih
    # dan hasil unik kurang dari target. Kejar dari yang tertua,
    # terbatas, berhenti bila tidak ada candle baru (riwayat habis).
    for _ in range(potongan + 2):
        if len(per_waktu) >= jumlah or not per_waktu:
            break
        tertua = min(per_waktu)
        daftar = _ambil_candle_mentah(
            api_key, private_key, ap, nomor_akun, instrumen, tf,
            min(1000, jumlah - len(per_waktu) + 1), tertua)
        baru = [c for c in daftar if c["t"] not in per_waktu]
        if not baru:
            break
        for c in baru:
            per_waktu[c["t"]] = c
    return [per_waktu[t] for t in sorted(per_waktu)][-jumlah:]


def _gabung_harian(candles_h4):
    """Candle harian digabung dari H4 per tanggal UTC, apa adanya."""
    per_hari = {}
    for c in candles_h4:
        hari = datetime.datetime.fromtimestamp(
            c["t"] / 1000, datetime.timezone.utc).date()
        awal = int(datetime.datetime(
            hari.year, hari.month, hari.day,
            tzinfo=datetime.timezone.utc).timestamp() * 1000)
        if awal not in per_hari:
            per_hari[awal] = dict(c, t=awal)
        else:
            g = per_hari[awal]
            g["h"] = max(g["h"], c["h"])
            g["l"] = min(g["l"], c["l"])
            g["c"] = c["c"]
            g["v"] += c["v"]
    return [per_hari[k] for k in sorted(per_hari)]


def _awal_bucket(t_ms, tf):
    """Awal bucket candle hasil gabungan (UTC): intraday sejajar
    epoch, W1 mulai Senin, MN1 mulai tanggal 1."""
    if tf in ("W1", "MN1", "D1"):
        dt = datetime.datetime.fromtimestamp(
            t_ms / 1000, datetime.timezone.utc)
        if tf == "MN1":
            awal = dt.replace(day=1, hour=0, minute=0, second=0,
                              microsecond=0)
        elif tf == "W1":
            senin = dt.date() - datetime.timedelta(days=dt.weekday())
            awal = datetime.datetime(
                senin.year, senin.month, senin.day,
                tzinfo=datetime.timezone.utc)
        else:
            awal = dt.replace(hour=0, minute=0, second=0,
                              microsecond=0)
        return int(awal.timestamp() * 1000)
    langkah = CANDLE_TF[tf] * 60000
    return t_ms // langkah * langkah


def _gabung_candle(candles, tf):
    """Gabung candle dasar jadi timeframe lebih besar, apa adanya:
    open pertama, high/low ekstrem, close terakhir, volume jumlah."""
    per = {}
    for c in candles:
        awal = _awal_bucket(c["t"], tf)
        if awal not in per:
            per[awal] = dict(c, t=awal)
        else:
            g = per[awal]
            g["h"] = max(g["h"], c["h"])
            g["l"] = min(g["l"], c["l"])
            g["c"] = c["c"]
            g["v"] += c["v"]
    return [per[k] for k in sorted(per)]


def ambil_candle_pengguna(nama, instrumen, tf, limit):
    """Candle Exness milik pengguna sesi sendiri. Kunci didekripsi
    hanya di server dan tidak pernah keluar ke halaman."""
    limit = max(1, min(int(limit), CANDLE_JUMLAH[tf]))
    kunci_cache = (nama, instrumen, tf, limit)
    with KUNCI_CANDLE:
        tersimpan = CACHE_CANDLE.get(kunci_cache)
        if tersimpan and time.time() - tersimpan[0] < \
                CANDLE_CACHE_TTL[tf]:
            return tersimpan[1], True
        if tersimpan and time.time() - tersimpan[0] < 1800 and \
                kunci_cache not in SEGARKAN_CANDLE:
            # Cache basi tapi masih layak: kembalikan seketika dan
            # segarkan di latar, jangan blokir halaman menunggu
            # Exness. Label cache tetap jujur di respons.
            SEGARKAN_CANDLE.add(kunci_cache)
            def segarkan():
                try:
                    with KUNCI_CANDLE:
                        CACHE_CANDLE.pop(kunci_cache, None)
                    ambil_candle_pengguna(nama, instrumen, tf, limit)
                except Exception:
                    pass
                finally:
                    with KUNCI_CANDLE:
                        SEGARKAN_CANDLE.discard(kunci_cache)
            threading.Thread(target=segarkan, daemon=True).start()
            return tersimpan[1], True
    with KUNCI_DATA:
        cfg = (muat().get(nama) or {}).get("exness") or {}
    if not cfg.get("api_key") or not cfg.get("private_key"):
        raise GalatCandle(
            "sambungkan kunci Exness dulu untuk candle akun Anda",
            409, "not_connected")
    if not NOMOR_AKUN_OK.fullmatch(str(cfg.get("nomor_akun", ""))):
        raise GalatCandle("nomor akun tersimpan tidak sah")
    if not access_point_sah(cfg.get("access_point", "")):
        raise GalatCandle("access point ditolak (bukan exness.com)")
    try:
        api_key = dekripsi(cfg["api_key"])
        private_key = dekripsi(cfg["private_key"])
    except Exception:
        raise GalatCandle("kunci tersimpan tidak terbaca, "
                          "masukkan ulang kunci")
    ap = _access_point_pengguna(nama, cfg, api_key, private_key)
    sumber = "Candle Exness akun Anda"

    def ambil_harian(jumlah):
        """Candle harian: langsung, atau gabungan H4 bila kosong.
        Di-cache per instrumen tanpa peduli limit, supaya permintaan
        kecil (perubahan harian limit=3) dan chart (limit=1000)
        tidak sama-sama memukul Exness dan berebut batas."""
        kunci_h = (nama, instrumen)
        with KUNCI_CANDLE:
            tersimpan_h = CACHE_HARIAN.get(kunci_h)
            if tersimpan_h and time.time() - tersimpan_h[0] < 300 and \
                    (len(tersimpan_h[1]) >= jumlah or
                     (len(tersimpan_h) > 3 and
                      tersimpan_h[3] >= jumlah)):
                return tersimpan_h[1][-jumlah:], tersimpan_h[2]
        ambil = max(jumlah, 100)
        try:
            harian = _ambil_candle_banyak(
                api_key, private_key, ap, cfg["nomor_akun"],
                instrumen, "D1", ambil)
            if harian:
                with KUNCI_CANDLE:
                    CACHE_HARIAN[kunci_h] = (
                        time.time(), harian, False, ambil)
                return harian[-jumlah:], False
        except GalatCandle as e:
            print(f"candle harian langsung {instrumen} gagal: {e}",
                  flush=True)
        gabung = _gabung_harian(_ambil_candle_banyak(
            api_key, private_key, ap, cfg["nomor_akun"],
            instrumen, "H4", ambil * 6))
        with KUNCI_CANDLE:
            CACHE_HARIAN[kunci_h] = (time.time(), gabung, True, ambil)
        return gabung[-jumlah:], True

    if tf in CANDLE_DASAR:
        # Timeframe gabungan: candle dasar diambil bertahap
        # secukupnya untuk target jenjang, lalu digabung apa adanya.
        dasar = CANDLE_DASAR[tf]
        # W1/MN1 kalender: seminggu 7 hari, sebulan sampai 31 hari.
        rasio = {"W1": 7, "MN1": 31}.get(
            tf, max(1, CANDLE_TF[tf] // CANDLE_TF[dasar]))
        if dasar == "D1":
            mentah, dari_h4 = ambil_harian(limit * rasio + rasio)
            asal = "H4" if dari_h4 else "D1"
        else:
            mentah = _ambil_candle_banyak(
                api_key, private_key, ap, cfg["nomor_akun"],
                instrumen, dasar, limit * rasio + rasio)
            asal = dasar
        candles = _gabung_candle(mentah, tf)[-limit:]
        sumber = (f"Candle Exness akun Anda "
                  f"({tf} digabung dari {asal})")
    elif tf == "D1":
        candles, dari_h4 = ambil_harian(limit)
        if dari_h4:
            sumber = "Candle Exness akun Anda (harian digabung dari H4)"
    else:
        candles = _ambil_candle_banyak(
            api_key, private_key, ap, cfg["nomor_akun"],
            instrumen, tf, limit)
    if not candles:
        raise GalatCandle(
            f"belum ada candle {instrumen} {tf} dari Exness akun Anda")
    hasil = {"instrumen": instrumen, "tf": tf, "sumber": sumber,
             "jumlah": len(candles), "jumlah_diminta": limit,
             "batas_jenjang": CANDLE_JUMLAH[tf],
             "candles": candles}
    with KUNCI_CANDLE:
        CACHE_CANDLE[kunci_cache] = (time.time(), hasil)
    return hasil, False


def nomor_tersamar(nomor_akun):
    """Nomor akun untuk ditampilkan: hanya 4 digit terakhir yang terlihat."""
    teks = str(nomor_akun or "")
    if len(teks) <= 4:
        return "••••" if teks else ""
    return "••••" + teks[-4:]


def mulai_pekerja(nama, cfg):
    lama = PEKERJA.get(nama)
    if lama:
        lama.set()
    berhenti = threading.Event()
    PEKERJA[nama] = berhenti
    status_pengguna[nama] = "menyambung"
    threading.Thread(target=pekerja_ws, args=(nama, cfg, berhenti),
                     daemon=True).start()


def sambung_ulang_tersimpan():
    """Sambung ulang WebSocket pengguna yang kuncinya sudah tersimpan
    terenkripsi di akun.json, supaya restart server/HP tidak memutus
    sambungan yang sudah dibuat pengguna. pengguna.json lama tetap
    tidak dibaca. Validasi access point/nomor akun tetap di pekerja."""
    for nama, data in muat().items():
        cfg = (data or {}).get("exness") if isinstance(data, dict) else None
        if isinstance(cfg, dict) and cfg.get("api_key") and \
                cfg.get("private_key") and cfg.get("nomor_akun"):
            mulai_pekerja(nama, cfg)


def pastikan_pekerja(nama):
    """Kunci tersimpan akun ini wajib tersambung sendiri: dipanggil
    saat masuk dan saat halaman memeriksa status, bukan hanya saat
    server menyala. Pengguna tidak perlu menghubungkan kunci lagi
    sesudah login selama kuncinya belum diputuskan/dihapus."""
    if nama in PEKERJA:
        return True
    with KUNCI_DATA:
        cfg = (muat().get(nama) or {}).get("exness") or {}
    if cfg.get("api_key") and cfg.get("private_key") and \
            cfg.get("nomor_akun"):
        mulai_pekerja(nama, cfg)
        return True
    return False


_jejak = collections.defaultdict(list)
# Sesi disimpan hash tokennya di berkas mode 600 supaya restart
# server/HP tidak memaksa masuk lagi; token mentah tidak pernah
# ditulis. Kedaluwarsa 12 jam + idle 30 menit tetap berlaku.
BERKAS_SESI = BASE / "sesi.json"
KUNCI_SESI = threading.Lock()
SESI = {}  # hash token -> [nama pengguna, kedaluwarsa, terakhir_aktif]


def _hash_token(token):
    return hashlib.sha256(str(token).encode()).hexdigest()


def simpan_sesi():
    with KUNCI_SESI:
        kini = time.time()
        bersih = {k: v for k, v in SESI.items()
                  if v[1] > kini and kini - v[2] <= SESI_IDLE}
        SESI.clear()
        SESI.update(bersih)
        sementara = BERKAS_SESI.with_suffix(".json.sementara")
        sementara.write_text(json.dumps(SESI))
        sementara.chmod(0o600)
        sementara.replace(BERKAS_SESI)
        BERKAS_SESI.chmod(0o600)


def muat_sesi():
    try:
        data = json.loads(BERKAS_SESI.read_text())
    except Exception:
        return
    if not isinstance(data, dict):
        return
    kini = time.time()
    for k, v in data.items():
        if isinstance(v, list) and len(v) == 3 and \
                isinstance(v[0], str) and v[1] > kini and \
                kini - v[2] <= SESI_IDLE:
            SESI[k] = v
GAGAL_MASUK = collections.defaultdict(list)


def batas_ok(kunci_batas, maks, jendela=60):
    sekarang = time.time()
    daftar = [t for t in _jejak[kunci_batas] if sekarang - t < jendela]
    _jejak[kunci_batas] = daftar
    if len(daftar) >= maks:
        return False
    daftar.append(sekarang)
    return True


def cache_candle_ada(cache, kunci):
    """Cache candle masih layak tampil (<30 menit): melayaninya
    tidak memukul hulu, jadi tidak dihitung ke batas permintaan.
    Tanpa ini pindah timeframe bolak-balik menghabiskan batas
    60/menit lalu chart kosong 429 padahal datanya ada di cache."""
    with KUNCI_CANDLE:
        simpan = cache.get(kunci)
    return bool(simpan and time.time() - simpan[0] < 1800)


def token_cookie(penangan):
    for bagian in penangan.headers.get("Cookie", "").split(";"):
        bagian = bagian.strip()
        if bagian.startswith("sesi="):
            return bagian[5:]
    return ""


def sesi_valid(penangan):
    """Nama pengguna sesi yang sah, atau None. Sesi 12 jam, idle 30 menit."""
    token = token_cookie(penangan)
    if not token:
        return None
    kunci = _hash_token(token)
    data = SESI.get(kunci)
    if not data:
        return None
    nama, kedaluwarsa, aktif = data
    sekarang = time.time()
    if sekarang > kedaluwarsa or sekarang - aktif > SESI_IDLE:
        SESI.pop(kunci, None)
        simpan_sesi()
        return None
    if sekarang - aktif > 60:
        data[2] = sekarang
        simpan_sesi()
    else:
        data[2] = sekarang
    return nama


def gagal_terkunci(kunci):
    """Detik tersisa terkunci gagal masuk akun+IP, atau 0 bila bebas."""
    sekarang = time.time()
    daftar = [t for t in GAGAL_MASUK[kunci]
              if sekarang - t < GAGAL_JENDELA]
    GAGAL_MASUK[kunci] = daftar
    if len(daftar) >= GAGAL_MAKS:
        return max(1, int(GAGAL_JENDELA - (sekarang - daftar[0])))
    return 0


BERKAS_PWA = {
    "/manifest.webmanifest": ("manifest.webmanifest",
                              "application/manifest+json; charset=utf-8"),
    "/sw.js": ("sw.js", "application/javascript; charset=utf-8"),
    "/ikon/ikon-192.png": ("ikon/ikon-192.png", "image/png"),
    "/ikon/ikon-512.png": ("ikon/ikon-512.png", "image/png"),
    "/ikon/ikon-maskable-512.png": ("ikon/ikon-maskable-512.png",
                                    "image/png"),
    "/ikon/apple-touch-icon.png": ("ikon/apple-touch-icon.png",
                                   "image/png"),
}
HALAMAN_MASUK = """<!doctype html><html lang="id"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Masuk — THETHINK CHART</title>
<meta name="theme-color" content="#131722">
<link rel="manifest" href="manifest.webmanifest">
<link rel="icon" type="image/png" sizes="192x192" href="ikon/ikon-192.png">
<link rel="apple-touch-icon" href="ikon/apple-touch-icon.png">
<style>
*{box-sizing:border-box}body{font-family:-apple-system,sans-serif;background:#131722;
color:#d1d4dc;margin:0;display:flex;min-height:100vh;align-items:center;
justify-content:center;padding:16px}
.kartu{background:#1e222d;border:1px solid #2a2e39;border-radius:10px;
padding:22px;width:100%;max-width:380px}
.logo{font-weight:800;color:#fff;font-size:20px}.logo span{color:#2962ff}
.sub{color:#787b86;font-size:13px;line-height:1.5}
input{background:#131722;color:#d1d4dc;border:1px solid #363c4e;border-radius:6px;
padding:12px;width:100%;margin:6px 0}
button{background:#2962ff;color:#fff;border:0;border-radius:6px;padding:12px;
width:100%;cursor:pointer;font-size:15px;margin-top:8px}
button:disabled{opacity:.55;cursor:wait}
.tab{display:flex;gap:0;margin:16px 0 10px;border:1px solid #363c4e;
border-radius:8px;overflow:hidden}
.tab button{margin:0;border-radius:0;background:#131722;color:#787b86;
font-weight:700}
.tab button.aktif{background:#2962ff;color:#fff}
label{display:block;font-size:13px;color:#d1d4dc;margin-top:10px}
.petunjuk{font-size:12px;color:#787b86;margin:2px 0 4px;line-height:1.45}
.pesan{color:#f23645;font-size:13px;min-height:18px;line-height:1.45}
.pesan.sukses{color:#26a69a}
[hidden]{display:none!important}
</style></head><body>
<div class="kartu">
  <div class="logo">THETHINK<span>·</span>CHART</div>
  <p class="sub">Akun di sini adalah akun halaman ini; kunci API Exness
  dimasukkan sesudah masuk dan tersimpan terenkripsi di server, izin
  hanya baca.</p>
  <div class="tab" role="tablist">
    <button id="tab-masuk" class="aktif" onclick="tampil('masuk')">Masuk</button>
    <button id="tab-daftar" onclick="tampil('daftar')">Daftar akun</button>
  </div>

  <section id="panel-masuk">
    <p class="sub">Sudah punya akun? Masuk di sini untuk melihat chart.</p>
    <label for="nama-masuk">Nama pengguna</label>
    <input id="nama-masuk" placeholder="Contoh: thethink" autocomplete="username">
    <label for="sandi-masuk">Kata sandi</label>
    <input id="sandi-masuk" type="password" placeholder="Kata sandi akunmu"
           autocomplete="current-password">
    <p class="pesan" id="pesan-masuk"></p>
    <button id="tombol-masuk" onclick="kirim('masuk')">Masuk</button>
    <p class="sub">Belum punya akun? Ketuk tab <b>Daftar akun</b> di atas.</p>
  </section>

  <section id="panel-daftar" hidden>
    <p class="sub">Belum punya akun? Buat akun baru di sini; sesudah
    berhasil kamu langsung masuk.</p>
    <label for="nama-daftar">Nama pengguna baru</label>
    <input id="nama-daftar" placeholder="Contoh: thethink" autocomplete="username">
    <p class="petunjuk">3–32 karakter: huruf, angka, titik, garis bawah,
    atau tanda hubung. Tanpa spasi.</p>
    <label for="sandi-daftar">Kata sandi baru</label>
    <input id="sandi-daftar" type="password"
           placeholder="Minimal 8 karakter" autocomplete="new-password">
    <label for="sandi-daftar-2">Ulangi kata sandi</label>
    <input id="sandi-daftar-2" type="password"
           placeholder="Ketik ulang kata sandi yang sama"
           autocomplete="new-password">
    <p class="pesan" id="pesan-daftar"></p>
    <button id="tombol-daftar" onclick="kirim('daftar')">Buat akun &amp; masuk</button>
    <p class="sub">Sudah punya akun? Ketuk tab <b>Masuk</b> di atas.</p>
  </section>

  <p class="sub">Alat analisis dan belajar membaca pasar, bukan sinyal dan
  bukan janji profit. Trading berisiko kehilangan modal.</p>
</div>
<script>
let panelAktif='masuk';
function tampil(panel){
  panelAktif=panel;
  for(const p of ['masuk','daftar']){
    document.getElementById('panel-'+p).hidden=(p!==panel);
    document.getElementById('tab-'+p).classList.toggle('aktif',p===panel);
  }
  document.getElementById('nama-'+panel).focus();
}
function galat(panel,teks){
  const el=document.getElementById('pesan-'+panel);
  el.className='pesan';el.textContent=teks;
}
async function kirim(panel){
  const nama=document.getElementById('nama-'+panel).value.trim();
  const sandi=document.getElementById('sandi-'+panel).value;
  if(!/^[A-Za-z0-9_.-]{3,32}$/.test(nama)){
    galat(panel,'Nama harus 3–32 karakter: huruf, angka, titik, garis '+
      'bawah, atau tanda hubung, tanpa spasi.');return;}
  if(sandi.length<8){
    galat(panel,'Kata sandi minimal 8 karakter.');return;}
  if(panel==='daftar'&&
     sandi!==document.getElementById('sandi-daftar-2').value){
    galat(panel,'Ulangi kata sandi tidak sama dengan kata sandi baru.');
    return;}
  const tombol=document.getElementById('tombol-'+panel);
  tombol.disabled=true;
  const el=document.getElementById('pesan-'+panel);
  el.className='pesan sukses';
  el.textContent=(panel==='daftar'?'Membuat akun…':'Memeriksa…');
  try{
    const r=await fetch('/api/'+panel,{method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({nama:nama,sandi:sandi})});
    const d=await r.json().catch(()=>({}));
    if(d.ok){
      el.textContent=(panel==='daftar'?'Akun berhasil dibuat, masuk…'
                                     :'Berhasil, masuk…');
      location.reload();return;}
    galat(panel,d.galat||('Gagal ('+r.status+'), coba lagi.'));
  }catch(e){
    galat(panel,'Tidak bisa menghubungi server. Periksa sambungan '+
      'lalu coba lagi.');
  }finally{tombol.disabled=false;}
}
for(const p of ['masuk','daftar']){
  document.getElementById('panel-'+p).addEventListener('keydown',e=>{
    if(e.key==='Enter')kirim(p);});
}
</script></body></html>"""


def laju_tick(nama):
    """Hitungan tick masuk WebSocket vs terkirim SSE milik pengguna
    sesi sendiri (bukti laju, tanpa nilai kunci/nomor akun)."""
    with kondisi_tick(nama):
        hitung = HITUNG_TICK.get(nama) or {}
        masuk = dict(hitung.get("masuk") or {})
        return {"sejak": hitung.get("sejak"),
                "masuk_total": sum(masuk.values()),
                "masuk_btcusd": masuk.get("BTCUSD", 0),
                "kirim_pesan": hitung.get("kirim_pesan", 0),
                "kirim_btcusd": hitung.get("kirim_btcusd", 0)}


def _ambil_json_publik(url):
    req = urllib.request.Request(
        url, headers={"User-Agent": "THETHINK-CHART/1.0"})
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.loads(r.read())


def ambil_kalender_ekonomi():
    """Kalender ekonomi publik lewat server (browser pengguna bisa
    kena Failed to fetch/CORS). Sumber berlabel, cache 15 detik;
    gagal = galat jujur, bukan data palsu."""
    kini = time.time()
    if CACHE_KALENDER[1] and kini - CACHE_KALENDER[0] < 15:
        return CACHE_KALENDER[1], True
    data = _ambil_json_publik(
        "https://nfs.faireconomy.media/ff_calendar_thisweek.json")
    if not isinstance(data, list):
        raise ValueError("kalender publik bukan daftar")
    def _waktu(e):
        try:
            return datetime.datetime.fromisoformat(
                str(e.get("date", "")).replace("Z", "+00:00")).timestamp()
        except Exception:
            return 0
    terurut = sorted((e for e in data if isinstance(e, dict)),
                     key=_waktu)
    berikut = next((e for e in terurut if _waktu(e) > kini), None)
    aktual_ada = sum(1 for e in terurut
                     if str(e.get("actual") or "").strip())
    hasil = {"events": terurut, "aktual_tersedia": aktual_ada,
             "sumber": "Kalender ekonomi publik Faireconomy "
                       "(minggu ini) lewat server; sumber ini "
                       "tidak menyediakan kolom Aktual",
             "diambil": int(kini), "jumlah": len(terurut),
             "berikutnya": ({"title": berikut.get("title", ""),
                             "country": berikut.get("country", ""),
                             "date": berikut.get("date", "")}
                            if berikut else None),
             "status": ("ada peristiwa terjadwal berikutnya"
                        if berikut else
                        "tidak ada peristiwa berikutnya dalam "
                        "jendela minggu ini (akhir pekan/libur "
                        "kalender bisa kosong)") }
    CACHE_KALENDER[0] = kini
    CACHE_KALENDER[1] = hasil
    return hasil, False



SEGARKAN_KALENDER_PERUSAHAAN = set()


def _pindai_kalender_perusahaan(jenis):
    """Pindai Nasdaq 8 tanggal PARALEL (dulu berurutan: dividen
    >15 detik). IPO mencoba jalur ipos lalu ipo (404 di satu jalur
    tidak menjatuhkan tanggal/jalur lain)."""
    jalur_coba = {"pendapatan": ["earnings"], "dividen": ["dividends"],
                  "ipo": ["ipos", "ipo"]}[jenis]
    tanggal_daftar = [
        (datetime.datetime.now(datetime.timezone.utc)
         + datetime.timedelta(days=g)).strftime("%Y-%m-%d")
        for g in range(8)]
    per_tanggal = {}
    galat = []

    def ambil(tanggal):
        for jalur in jalur_coba:
            try:
                req = urllib.request.Request(
                    "https://api.nasdaq.com/api/calendar/" + jalur +
                    "?date=" + tanggal,
                    headers={"User-Agent": "Mozilla/5.0 THETHINK-CHART/1.0",
                             "Accept": "application/json"})
                with urllib.request.urlopen(req, timeout=4) as r:
                    data = json.loads(r.read())
                rows = ((data or {}).get("data") or {}).get("rows") or []
                per_tanggal[tanggal] = rows
                return
            except urllib.error.HTTPError as e:
                galat.append(str(e)[:120])
                if e.code != 404:
                    break
                # 404 di jalur pertama (ipos): coba jalur ipo.
            except Exception as e:
                galat.append(str(e)[:120])
                break
        per_tanggal[tanggal] = []

    utas = [threading.Thread(target=ambil, args=(t,))
            for t in tanggal_daftar]
    for t in utas:
        t.start()
    for t in utas:
        t.join(timeout=6)
    hasil = {"baris": [], "sumber": "", "alasan": ""}
    for tanggal in tanggal_daftar:
        for x in per_tanggal.get(tanggal) or []:
            if not isinstance(x, dict):
                continue
            simbol = str(x.get("symbol") or x.get("ticker") or "-")
            if simbol == "-":
                continue
            rincian = " · ".join(
                f"{k}: {x[k]}" for k in x
                if k not in ("symbol", "ticker", "companyName",
                             "name") and x[k] not in (None, ""))[:240]
            hasil["baris"].append({
                "simbol": simbol,
                "nama": str(x.get("companyName") or x.get("name") or ""),
                "rincian": (tanggal + (" · " + rincian if rincian
                                       else ""))})
        if hasil["baris"]:
            hasil["sumber"] = ("Nasdaq calendar publik lewat server (" +
                               tanggal + ")")
            break
    if not hasil["baris"]:
        hasil["alasan"] = (
            "sumber publik tanpa kunci (Nasdaq calendar) tidak bisa "
            "diakses dari server (" + (galat[-1] if galat else "-") +
            "); belum ada sumber lain yang terhubung, data tidak "
            "dipalsukan."
            if galat else
            "sumber publik Nasdaq tidak memberi baris " + jenis +
            " dalam 7 hari ke depan (akhir pekan/libur bisa kosong).")
    return hasil


def ambil_kalender_perusahaan(jenis):
    """Kalender pendapatan/dividen/IPO Nasdaq publik lewat server.
    Cache 30 menit; cache basi disajikan seketika sambil disegarkan
    di latar (stale-while-revalidate), bukan menunggu >15 detik."""
    kini = time.time()
    simpan = CACHE_KALENDER_PERUSAHAAN.get(jenis)
    if simpan and kini - simpan[0] < 1800:
        return simpan[1], True
    if simpan:
        if jenis not in SEGARKAN_KALENDER_PERUSAHAAN:
            SEGARKAN_KALENDER_PERUSAHAAN.add(jenis)

            def segarkan():
                try:
                    CACHE_KALENDER_PERUSAHAAN[jenis] = (
                        time.time(), _pindai_kalender_perusahaan(jenis))
                finally:
                    SEGARKAN_KALENDER_PERUSAHAAN.discard(jenis)
            threading.Thread(target=segarkan, daemon=True).start()
        return simpan[1], True
    hasil = _pindai_kalender_perusahaan(jenis)
    CACHE_KALENDER_PERUSAHAAN[jenis] = (kini, hasil)
    return hasil, False



# Berita publik RSS lewat server (browser bisa kena CORS): judul,
# sumber, umur, tautan ke sumbernya. Berlabel apa adanya; tidak
# diklaim real-time dan bukan umpan TradingView.
BERITA_FEED = {
    "forex": ("https://www.fxstreet.com/rss/news", "FXStreet",
              "fxstreet.com"),
    "fxstreet": ("https://www.fxstreet.com/rss/news", "FXStreet",
                 "fxstreet.com"),
    "kripto": ("https://cointelegraph.com/rss", "Cointelegraph",
               "cointelegraph.com"),
    "saham": ("https://feeds.finance.yahoo.com/rss/2.0/headline"
              "?s=%5EGSPC&region=US&lang=en-US",
              "Yahoo Finance", "finance.yahoo.com"),
}


def _kategori_fxstreet(teks):
    """Kategori perkiraan dari kata kunci judul/ringkasan RSS.

    RSS FXStreet tidak memberi kategori tab dashboard lama, jadi
    label ini perkiraan kata kunci, bukan kategori resmi sumber."""
    t = teks.lower()
    if any(k in t for k in ("how to", "what is", "guide",
                            "explained", "tutorial", "beginner",
                            "learn ", "education")):
        return "edukasi"
    if any(k in t for k in ("broker", "platform", "regulat",
                            "licen", "partnership", "appoint",
                            "acquisition", "prop firm", "industry",
                            "launches", "launch ")):
        return "industri"
    if any(k in t for k in ("technical analysis", "price analysis",
                            "price forecast", "support and resistance",
                            "trendline", "moving average", "rsi",
                            "macd", "chart pattern", "forecast:")):
        return "teknikal"
    return "fundamental"


def _teks_rss(el, nama):
    anak = el.find(nama)
    return (anak.text or "").strip() if anak is not None else ""


def ambil_berita(kategori):
    """Judul berita RSS publik per kategori, cache 15 detik
    (secepat yang sopan ke sumber RSS; halaman memeriksa server
    tiap 1 detik dan judul baru tampil seketika sesudah cache
    server segar).

    Gagal ambil + ada cache lama = cache lama berlabel basi;
    tanpa cache = galat jujur, bukan judul palsu."""
    url, sumber, domain = BERITA_FEED[kategori]
    kini = time.time()
    simpan = CACHE_BERITA.get(kategori)
    if simpan and kini - simpan[0] < 15:
        return simpan[1], True
    try:
        req = urllib.request.Request(
            url, headers={"User-Agent": "Mozilla/5.0 THETHINK-CHART/1.0",
                          "Accept": "application/rss+xml, text/xml"})
        with urllib.request.urlopen(req, timeout=12) as r:
            mentah = r.read(2_000_000)
        akar = ET.fromstring(mentah)
    except Exception:
        if simpan:
            hasil = dict(simpan[1])
            hasil["basi"] = True
            return hasil, True
        raise
    berita = []
    for item in akar.findall(".//item")[:30]:
        judul = html_mod.unescape(_teks_rss(item, "title"))[:300]
        tautan = _teks_rss(item, "link")
        if not judul or not tautan.startswith("https://"):
            continue
        ringkas = re.sub(r"<[^>]+>", " ",
                         html_mod.unescape(
                             _teks_rss(item, "description")))
        ringkas = re.sub(r"\s+", " ", ringkas).strip()[:240]
        try:
            waktu = int(email.utils.parsedate_to_datetime(
                _teks_rss(item, "pubDate")).timestamp())
        except Exception:
            waktu = 0
        berita.append({
            "judul": judul, "tautan": tautan, "waktu": waktu,
            "ringkas": ringkas, "sumber": sumber, "domain": domain,
            "kategori_fx": _kategori_fxstreet(judul + " " + ringkas)})
    if not berita:
        if simpan:
            hasil = dict(simpan[1])
            hasil["basi"] = True
            return hasil, True
        raise ValueError("RSS publik kosong")
    hasil = {"kategori": kategori, "sumber": sumber, "domain": domain,
             "diambil": int(kini), "basi": False, "berita": berita}
    CACHE_BERITA[kategori] = (kini, hasil)
    return hasil, False



def cek_berita():
    """Versi ringan untuk pemeriksaan halaman tiap 1 detik.

    Memicu ambil RSS/kalender hanya bila cache server lewat 15
    detik (sopan ke sumber); balasan kecil: versi per kategori +
    waktu ambil. Halaman mengambil judul penuh hanya bila versi
    berubah, jadi judul baru tampil <=1 detik sesudah server
    menerimanya tanpa membanjiri sumber atau tunnel."""
    versi = {}
    for kategori in ("forex", "kripto", "saham"):
        try:
            hasil, _ = ambil_berita(kategori)
            atas = hasil["berita"][0] if hasil["berita"] else {}
            versi[kategori] = {
                "diambil": hasil["diambil"],
                "atas": atas.get("judul", "")[:120],
                "jumlah": len(hasil["berita"])}
        except Exception as e:
            versi[kategori] = {"galat": str(e)[:120]}
    try:
        kal, _ = ambil_kalender_ekonomi()
        versi["kalender"] = {"diambil": kal["diambil"],
                             "jumlah": kal["jumlah"]}
    except Exception as e:
        versi["kalender"] = {"galat": str(e)[:120]}
    return {"versi": versi, "server_time": int(time.time()),
            "catatan": "halaman memeriksa tiap 1 detik; sumber RSS "
                       "dan kalender diambil server tiap +-15 detik"}


def ambil_candle_publik(instrumen, tf, limit=1000):
    """Candle publik Binance lewat server, cache per timeframe.

    Cadangan berlabel bila kunci Exness belum tersambung/gagal;
    browser pengguna tidak lagi menembak Binance langsung (bisa
    ditolak 451 di wilayah pengguna). XAUUSD = PAXG proksi emas.
    """
    limit = max(1, min(int(limit), CANDLE_JUMLAH[tf]))
    kunci = (instrumen, tf, limit)
    kini = time.time()
    with KUNCI_CANDLE:
        simpan = CACHE_PUBLIK.get(kunci)
        if simpan and kini - simpan[0] < CANDLE_CACHE_TTL[tf]:
            return simpan[1], True
        if simpan and kini - simpan[0] < 1800 and \
                kunci not in SEGARKAN_CANDLE:
            # Cache basi layak tampil seketika; segarkan di latar
            # supaya muat candle jenjang besar tidak menunggu lagi.
            SEGARKAN_CANDLE.add(kunci)
            def segarkan_publik():
                try:
                    with KUNCI_CANDLE:
                        CACHE_PUBLIK.pop(kunci, None)
                    ambil_candle_publik(instrumen, tf, limit)
                except Exception:
                    pass
                finally:
                    with KUNCI_CANDLE:
                        SEGARKAN_CANDLE.discard(kunci)
            threading.Thread(target=segarkan_publik,
                             daemon=True).start()
            return simpan[1], True
    candles = []
    sumber = ""
    if instrumen in PUBLIK_BINANCE:
        try:
            simbol = PUBLIK_BINANCE[instrumen]
            interval = PUBLIK_INTERVAL[tf]
            menit_dasar = {"1m": 1, "3m": 3, "5m": 5, "15m": 15,
                           "30m": 30, "1h": 60, "2h": 120,
                           "4h": 240, "6h": 360, "8h": 480,
                           "12h": 720, "1d": 1440, "1w": 10080,
                           "1M": 43200}[interval]
            rasio_publik = max(1, CANDLE_TF[tf] // menit_dasar)
            target_dasar = limit * rasio_publik + rasio_publik
            # Binance maks 1000/permintaan: jendela endTime
            # diperkirakan lalu diambil paralel terbatas (maks 4)
            # supaya target jenjang besar tidak lambat berurutan.
            per_waktu = {}
            potongan = (target_dasar + 999) // 1000
            kini_ms = int(time.time() * 1000)
            def ambil_potongan(i):
                ambil = min(1000, target_dasar - i * 1000)
                alamat = ("https://api.binance.com/api/v3/klines?symbol=" +
                          simbol + "&interval=" + interval +
                          "&limit=" + str(ambil))
                if i:
                    alamat += "&endTime=" + str(
                        kini_ms - i * 1000 * menit_dasar * 60000)
                data = _ambil_json_publik(alamat)
                return data if isinstance(data, list) else []
            with concurrent.futures.ThreadPoolExecutor(
                    max_workers=4) as kolam:
                for data in kolam.map(ambil_potongan, range(potongan)):
                    for c in data:
                        t = int(c[0])
                        per_waktu[t] = {
                            "t": t, "o": float(c[1]),
                            "h": float(c[2]), "l": float(c[3]),
                            "c": float(c[4]), "v": float(c[5])}
            # Celah pasar: kejar kekurangan dari candle tertua,
            # terbatas, berhenti bila riwayat habis.
            for _ in range(potongan + 2):
                if len(per_waktu) >= target_dasar or not per_waktu:
                    break
                ambil = min(1000, target_dasar - len(per_waktu) + 1)
                data = _ambil_json_publik(
                    "https://api.binance.com/api/v3/klines?symbol=" +
                    simbol + "&interval=" + interval +
                    "&limit=" + str(ambil) +
                    "&endTime=" + str(min(per_waktu) - 1))
                if not isinstance(data, list) or not data:
                    break
                baru = 0
                for c in data:
                    t = int(c[0])
                    if t not in per_waktu:
                        baru += 1
                    per_waktu[t] = {"t": t, "o": float(c[1]),
                                    "h": float(c[2]), "l": float(c[3]),
                                    "c": float(c[4]), "v": float(c[5])}
                if not baru:
                    break
            if per_waktu:
                mentah = [per_waktu[t] for t in sorted(per_waktu)]
                candles = (_gabung_candle(mentah, tf)
                           if rasio_publik > 1 else mentah)[-limit:]
                sumber = ("Candle publik Binance PAXG (proksi emas)"
                          if instrumen == "XAUUSD"
                          else "Candle publik Binance")
        except Exception:
            candles = []
    if not candles and instrumen in PUBLIK_YAHOO:
        # Binance tidak terjangkau dari server (mis. 451): candle
        # Yahoo Finance publik apa adanya, berlabel sumber.
        interval_y = {"M1": "1m", "M2": "2m", "M3": "5m", "M5": "5m",
                      "M10": "15m", "M15": "15m", "M30": "30m",
                      "M45": "60m", "H1": "60m", "H2": "60m",
                      "H3": "60m", "H4": "60m", "H6": "1d", "H8": "1d",
                      "H12": "1d", "D1": "1d", "W1": "1wk",
                      "MN1": "1mo"}.get(tf, "5m")
        # Yahoo menolak range=3mo untuk interval 5m/15m/30m
        # (HTTP 422, terbukti 2026-12-20: M3/M5/M10/M15/M30 kosong);
        # batas intraday Yahoo 60 hari. Bila rentang utama ditolak,
        # coba rentang lebih kecil supaya chart tidak kosong.
        rentang_y = ("5d" if interval_y in ("1m", "2m") else
                     "60d" if interval_y in ("5m", "15m", "30m") else
                     "2y" if interval_y == "60m" else "10y")
        data = None
        galat_y = None
        for rentang_coba in (rentang_y, "1mo", "5d"):
            try:
                data = _ambil_json_publik(
                    "https://query1.finance.yahoo.com/v8/finance/chart/" +
                    urllib.parse.quote(PUBLIK_YAHOO[instrumen],
                                       safe="") +
                    "?range=" + rentang_coba +
                    "&interval=" + interval_y)
                if (data.get("chart") or {}).get("result"):
                    break
                data = None
            except Exception as e:
                galat_y = e
                data = None
        if data is None:
            raise galat_y or ValueError("candle Yahoo kosong")
        hasil_y = data["chart"]["result"][0]
        cap = hasil_y.get("timestamp") or []
        kutip = hasil_y["indicators"]["quote"][0]
        for i, t in enumerate(cap):
            o, h, l, c = (kutip["open"][i], kutip["high"][i],
                          kutip["low"][i], kutip["close"][i])
            if None in (o, h, l, c):
                continue
            v = (kutip.get("volume") or [0] * len(cap))[i] or 0
            candles.append({"t": int(t) * 1000, "o": float(o),
                            "h": float(h), "l": float(l),
                            "c": float(c), "v": float(v)})
        # Interval Yahoo tidak selalu sama dengan timeframe diminta:
        # gabung ke timeframe tujuan bila dasarnya lebih kecil;
        # bila dasarnya lebih besar jumlah apa adanya (label sumber
        # dan jumlah di respons tetap jujur).
        menit_y = {"1m": 1, "2m": 2, "5m": 5, "15m": 15,
                   "30m": 30, "60m": 60, "1d": 1440,
                   "1wk": 10080, "1mo": 43200}[interval_y]
        if menit_y < CANDLE_TF[tf]:
            candles = _gabung_candle(candles, tf)
        candles = candles[-limit:]
        sumber = ("Candle publik Yahoo Finance tertunda "
                  "(futures emas GC=F)" if instrumen == "XAUUSD" else
                  "Candle publik Yahoo Finance (tertunda)")
    if not candles:
        raise ValueError("candle publik kosong")
    hasil = {"candles": candles, "instrumen": instrumen, "tf": tf,
             "jumlah": len(candles), "jumlah_diminta": limit,
             "batas_jenjang": CANDLE_JUMLAH[tf],
             "sumber": sumber}
    with KUNCI_CANDLE:
        CACHE_PUBLIK[kunci] = (time.time(), hasil)
    return hasil, False


def ambil_harga_publik():
    """Ticker 24 jam publik lewat server, cache 30 detik."""
    kini = time.time()
    if CACHE_HARGA_PUBLIK[1] and kini - CACHE_HARGA_PUBLIK[0] < 60:
        return CACHE_HARGA_PUBLIK[1]
    hasil = {}
    try:
        simbol = sorted(set(PUBLIK_BINANCE.values()))
        data = _ambil_json_publik(
            "https://api.binance.com/api/v3/ticker/24hr?symbols=" +
            urllib.parse.quote(json.dumps(simbol,
                                           separators=(",", ":"))))
        per = {t.get("symbol"): t for t in data
               if isinstance(t, dict)}
    except Exception:
        # Binance gagal tidak menjatuhkan Yahoo, dan sebaliknya.
        per = {}
    for sym, binance in PUBLIK_BINANCE.items():
        t = per.get(binance)
        if t:
            hasil[sym] = {"harga": float(t["lastPrice"]),
                          "chg": float(t["priceChange"]),
                          "chgPersen": float(t["priceChangePercent"]),
                          "sumber": ("Binance PAXG (proksi emas)"
                                     if sym == "XAUUSD"
                                     else "Binance publik")}
    # Isi simbol watchlist lain dari Yahoo Finance publik; gagal per
    # simbol = simbol itu tetap strip jujur, bukan data palsu.
    def ambil_yahoo(sym, kode):
        try:
            data = _ambil_json_publik(
                "https://query1.finance.yahoo.com/v8/finance/chart/" +
                urllib.parse.quote(kode, safe="") +
                "?range=5d&interval=1d")
            meta = data["chart"]["result"][0]["meta"]
            harga = float(meta["regularMarketPrice"])
            persen = float(meta.get("regularMarketChangePercent") or 0)
            hasil[sym] = {"harga": harga,
                          "chg": harga * persen / (100 + persen)
                          if persen != -100 else 0,
                          "chgPersen": persen,
                          "sumber": ("Yahoo Finance publik "
                                     "(futures emas GC=F)"
                                     if sym == "XAUUSD" else
                                     "Yahoo Finance publik")}
        except Exception:
            pass
    utas = [threading.Thread(target=ambil_yahoo, args=(sym, kode))
            for sym, kode in PUBLIK_YAHOO.items() if sym not in hasil]
    for t in utas:
        t.start()
    for t in utas:
        t.join(timeout=20)
    if not hasil:
        raise ValueError("harga publik kosong dari semua sumber")
    CACHE_HARGA_PUBLIK[0] = kini
    CACHE_HARGA_PUBLIK[1] = hasil
    return hasil


class Penangan(BaseHTTPRequestHandler):
    def asal_dizinkan(self):
        asal = self.headers.get("Origin", "")
        return asal if asal in ASAL_DIIZINKAN else ""

    def kepala_cors(self):
        asal = self.asal_dizinkan()
        if asal:
            self.send_header("Access-Control-Allow-Origin", asal)
            self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Vary", "Origin")

    def do_OPTIONS(self):
        if not self.asal_dizinkan():
            self.kirim_json({"galat": "asal tidak diizinkan"}, 403)
            return
        self.send_response(204)
        self.kepala_cors()
        self.send_header("Access-Control-Allow-Methods",
                         "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Max-Age", "600")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _tulis_berpotong(self, data):
        # Potongan kecil + flush: tunnel lambat (localhost.run dari
        # HP) mengalir lebih baik daripada satu tulisan raksasa.
        for i in range(0, len(data), 16384):
            self.wfile.write(data[i:i + 16384])
            self.wfile.flush()

    def _gzip_bila_diminta(self, data):
        # Halaman 441 KB tanpa gzip butuh ~150 detik lewat tunnel
        # HP; skrip di akhir body sehingga selama itu semua menu
        # mati dan watchlist kosong. Gzip memangkasnya ~3,6x.
        if len(data) > 1024 and "gzip" in self.headers.get(
                "Accept-Encoding", ""):
            return gzip.compress(data, 6), True
        return data, False

    def kirim_json(self, objek, kode=200, cookie=None):
        data = json.dumps(objek, separators=(",", ":")).encode()
        data, gz = self._gzip_bila_diminta(data)
        self.send_response(kode)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        if gz:
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Vary", "Accept-Encoding")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.kepala_cors()
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self._tulis_berpotong(data)

    def kirim_html(self, teks, kode=200):
        data = teks.encode() if isinstance(teks, str) else teks
        # ETag + revalidasi: muat ulang cukup 304 kecil lewat
        # tunnel, bukan mengunduh ulang seluruh halaman. Isi
        # berbeda (masuk vs chart) ETag-nya berbeda, jadi cache
        # tidak bisa menampilkan chart sesudah keluar.
        etag = '"' + hashlib.sha256(data).hexdigest()[:24] + '"'
        if self.headers.get("If-None-Match", "") == etag:
            self.send_response(304)
            self.send_header("ETag", etag)
            self.send_header(
                "Cache-Control", "private, max-age=0, must-revalidate")
            self.end_headers()
            return
        data, gz = self._gzip_bila_diminta(data)
        self.send_response(kode)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        if gz:
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Vary", "Accept-Encoding")
        self.send_header("ETag", etag)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Cache-Control", "private, max-age=0, must-revalidate")
        self.kepala_cors()
        self.end_headers()
        self._tulis_berpotong(data)

    def cookie_sesi(self, token, umur=SESI_UMUR):
        # Lewat tunnel https cookie harus SameSite=None;Secure supaya
        # halaman GitHub Pages bisa memakai sesi yang sama; lokal
        # http tetap Lax. CORS + cek Origin membatasi asal yang sah.
        asal = self.headers.get("Origin", "")
        host = self.headers.get("Host", "")
        if self.headers.get("X-Forwarded-Proto", "").lower() == "https" \
                or asal in ASAL_DIIZINKAN \
                or asal.startswith("https://") \
                or host.endswith(".lhr.life") \
                or host == "thethink-chart.finch-ghoul.ts.net":
            return (f"sesi={token}; Path=/; Max-Age={umur}; "
                    f"HttpOnly; SameSite=None; Secure")
        return (f"sesi={token}; Path=/; Max-Age={umur}; "
                f"HttpOnly; SameSite=Lax")

    def ip_klien(self):
        """IP klien asli untuk rate-limit/lockout per akun+IP.

        Server hanya mendengar di 127.0.0.1; yang menghubungi langsung
        adalah proksi lokal tepercaya (Tailscale Funnel / tunnel).
        Funnel MENGGANTI X-Forwarded-For dengan IP publik klien, tunnel
        menambahkan IP klien di ujung daftar — jadi entri sah TERAKHIR
        yang dipakai, bukan entri pertama yang bisa dipalsukan klien.
        Header hanya dipercaya bila peer langsung loopback; peer lain
        (tidak ada jalur publik langsung) memakai alamat peer apa adanya.
        Tanpa ini semua pengguna berbagi satu ember 127.0.0.1 dan satu
        penyerang bisa mengunci masuk semua orang."""
        peer = self.client_address[0]
        try:
            if not ipaddress.ip_address(peer).is_loopback:
                return peer
        except ValueError:
            return peer
        # Hanya Funnel yang mengganti X-Forwarded-For dengan IP asli;
        # tunnel gratis meneruskan header kiriman klien apa adanya
        # (terbukti uji 2026-12-19: XFF palsu berganti lolos lockout),
        # jadi XFF hanya dipercaya pada Host Funnel — alamat itu hanya
        # bisa sampai ke sini lewat Funnel sendiri atau loopback lokal,
        # bukan lewat tunnel yang merutekan menurut Host-nya sendiri.
        # Jalur tunnel memakai IP peer bersama: lockout tetap per akun,
        # rate-limit IP bersama adalah cadangan jujur jalur itu.
        if self.headers.get("Host", "") != \
                "thethink-chart.finch-ghoul.ts.net":
            return peer
        diteruskan = self.headers.get("X-Forwarded-For", "")
        for calon in reversed([b.strip() for b in diteruskan.split(",")]):
            try:
                return str(ipaddress.ip_address(calon))
            except ValueError:
                continue
        return peer

    def baca_json(self, maks=65536):
        """Badan JSON POST, atau None bila bukan JSON / terlalu besar."""
        if "application/json" not in self.headers.get("Content-Type", ""):
            return None
        asal = self.headers.get("Origin", "")
        if asal and asal not in ASAL_DIIZINKAN and \
                urllib.parse.urlparse(asal).netloc != \
                self.headers.get("Host", ""):
            return None
        panjang = int(self.headers.get("Content-Length", 0) or 0)
        if panjang <= 0 or panjang > maks:
            return None
        try:
            hasil = json.loads(self.rfile.read(panjang))
            return hasil if isinstance(hasil, dict) else None
        except Exception:
            return None

    def do_GET(self):
        ip = self.ip_klien()
        if not batas_ok(f"ip:{ip}", 300):
            self.kirim_json({"galat": "terlalu banyak permintaan",
                             "retry_after": 60}, 429)
            return
        jalur = urllib.parse.urlparse(self.path).path
        if jalur in ("/", "/index.html"):
            # Halaman utama = halaman masuk; chart hanya sesudah masuk.
            if sesi_valid(self):
                self.kirim_html((BASE / "index.html").read_bytes())
            else:
                self.kirim_html(HALAMAN_MASUK)
        elif jalur in BERKAS_PWA:
            # Berkas tampilan PWA saja (manifest/sw/ikon), daftar
            # putih persis; tidak ada berkas lain yang bisa diambil.
            nama, jenis = BERKAS_PWA[jalur]
            berkas = BASE / nama
            if not berkas.exists():
                self.kirim_json({"galat": "tidak ada"}, 404)
                return
            data = berkas.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", jenis)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "public, max-age=3600")
            self.end_headers()
            self._tulis_berpotong(data)
        elif jalur == "/api/saya":
            nama = sesi_valid(self)
            if not nama:
                self.kirim_json({"galat": "masuk dulu"}, 401)
                return
            pastikan_pekerja(nama)
            with KUNCI_DATA:
                cfg = (muat().get(nama) or {}).get("exness") or {}
            # Hanya nomor tersamar yang keluar; nilai kunci tidak pernah
            # dikirim kembali ke halaman.
            self.kirim_json({"nama": nama,
                             "terhubung": bool(cfg),
                             "kunci_tersimpan": bool(cfg),
                             "tersambung": status_pengguna.get(nama)
                             == "tersambung",
                             "nomor_akun_tersamar": nomor_tersamar(
                                 cfg.get("nomor_akun")),
                             "status": status_pengguna.get(
                                 nama, "belum jalan")})
        elif jalur == "/api/instrumen":
            nama = sesi_valid(self)
            if not nama:
                self.kirim_json({"galat": "masuk dulu"}, 401)
                return
            if not batas_ok(f"instrumen:{nama}", 120):
                self.kirim_json({"galat": "terlalu banyak permintaan",
                                 "retry_after": 60}, 429)
                return
            # Katalog folder + keadaan feed pengguna sesi sendiri.
            # Tick pengguna lain tidak pernah ikut; simbol tanpa tick
            # dilabeli apa adanya, bukan dianggap tersedia.
            with KUNCI_DATA:
                cfg = (muat().get(nama) or {}).get("exness") or {}
            tick = tick_pengguna.get(nama, {})
            daftar = []
            for sym in KATALOG_INSTRUMEN:
                t = tick.get(sym)
                umur = umur_tick_detik(t.get("waktu")) if t else None
                daftar.append({
                    "simbol": sym,
                    "kategori": kategori_instrumen(sym),
                    "ada_tick": bool(t),
                    "bid": t.get("bid") if t else None,
                    "ask": t.get("ask") if t else None,
                    "umur_detik": round(umur, 1)
                    if umur is not None else None,
                    "stale": bool(t) and umur is not None and umur > 15,
                    "sumber": "WebSocket Exness akun Anda" if t
                    else "belum ada tick dari feed akun Anda",
                })
            self.kirim_json({
                "nama": nama,
                "terhubung": bool(cfg),
                "tersambung": status_pengguna.get(nama) == "tersambung",
                "status": status_pengguna.get(nama, "belum jalan"),
                "sumber_katalog": "katalog instrumen Exness "
                                  "(337 simbol); ketersediaan feed "
                                  "per simbol dari tick akun Anda",
                "jumlah": len(daftar),
                "ada_tick": sum(1 for d in daftar if d["ada_tick"]),
                "instrumen": daftar,
            })
        elif jalur == "/api/candle":
            # Candle riwayat Exness akun pengguna sesi sendiri.
            request_id = secrets.token_hex(8)
            def galat_candle(pesan, kode_http, kode="invalid_param",
                             retry_after=None):
                badan = {"error": {"code": kode, "message": pesan},
                         "galat": pesan, "request_id": request_id,
                         "server_time": int(time.time())}
                if retry_after:
                    badan["error"]["retry_after"] = retry_after
                    badan["retry_after"] = retry_after
                self.kirim_json(badan, kode_http)
            asal = self.headers.get("Origin", "")
            if asal and asal not in ASAL_DIIZINKAN and \
                    urllib.parse.urlparse(asal).netloc != \
                    self.headers.get("Host", ""):
                galat_candle("asal Origin lain ditolak", 400, "forbidden")
                return
            nama = sesi_valid(self)
            if not nama:
                galat_candle("masuk dulu", 401, "unauthorized")
                return
            q = urllib.parse.parse_qs(
                urllib.parse.urlparse(self.path).query)
            instrumen = (q.get("instrumen") or [""])[0]
            tf = (q.get("tf") or [""])[0]
            limit_teks = (q.get("limit") or [str(CANDLE_JUMLAH.get(tf, 1000))])[0]
            if not INSTRUMEN_OK.fullmatch(instrumen) or \
                    instrumen not in CANDLE_INSTRUMEN:
                galat_candle(
                    "instrumen tidak sah atau data belum tersedia",
                    400)
                return
            if not re.fullmatch(r"[A-Z0-9]{2,3}", tf) or \
                    tf not in CANDLE_TF:
                galat_candle(
                    "timeframe tidak sah (S5-S30/M1-M45/H1-H12/"
                    "D1/W1/MN1)", 400)
                return
            if tf.startswith("S"):
                galat_candle(
                    "candle detik belum tersedia dari Exness; "
                    "halaman membangunnya dari tick sejak dibuka",
                    409, "not_available")
                return
            if not re.fullmatch(r"[0-9]{1,5}", limit_teks) or \
                    not 1 <= int(limit_teks) <= CANDLE_JUMLAH[tf]:
                galat_candle(
                    f"limit harus 1-{CANDLE_JUMLAH[tf]} untuk {tf}",
                    400)
                return
            if not cache_candle_ada(
                    CACHE_CANDLE,
                    (nama, instrumen, tf, int(limit_teks))) and \
                    not batas_ok(f"candle:{nama}", 60):
                galat_candle("terlalu banyak permintaan candle",
                             429, "rate_limited", 60)
                return
            try:
                hasil, dari_cache = ambil_candle_pengguna(
                    nama, instrumen, tf, int(limit_teks))
            except GalatCandle as e:
                galat_candle(str(e), e.kode_http, e.kode, e.retry_after)
                return
            self.kirim_json(dict(
                hasil, ok=True, cache=dari_cache,
                request_id=request_id,
                server_time=int(time.time())))
        elif jalur == "/api/candle-publik":
            # Cadangan publik berlabel lewat server, terikat sesi.
            nama = sesi_valid(self)
            if not nama:
                self.kirim_json({"galat": "masuk dulu"}, 401)
                return
            q = urllib.parse.parse_qs(
                urllib.parse.urlparse(self.path).query)
            instrumen = (q.get("instrumen") or [""])[0]
            tf = (q.get("tf") or [""])[0]
            limit_teks = (q.get("limit") or [str(CANDLE_JUMLAH.get(tf, 1000))])[0]
            if (instrumen not in PUBLIK_BINANCE and
                    instrumen not in PUBLIK_YAHOO) or \
                    tf not in PUBLIK_INTERVAL or \
                    not re.fullmatch(r"[0-9]{1,5}", limit_teks) or \
                    not 1 <= int(limit_teks) <= CANDLE_JUMLAH[tf]:
                self.kirim_json(
                    {"galat": "candle publik belum tersedia untuk "
                              "instrumen/timeframe ini"}, 400)
                return
            # Ember publik terpisah dari candle Exness: halaman
            # menembak keduanya paralel tiap pindah timeframe,
            # ember bersama membuat batas habis dua kali lebih
            # cepat lalu chart kosong 429.
            if not cache_candle_ada(
                    CACHE_PUBLIK,
                    (instrumen, tf, int(limit_teks))) and \
                    not batas_ok(f"candle-publik:{nama}", 60):
                self.kirim_json(
                    {"galat": "terlalu banyak permintaan candle",
                     "retry_after": 60}, 429)
                return
            try:
                hasil, dari_cache = ambil_candle_publik(
                    instrumen, tf, int(limit_teks))
            except Exception:
                self.kirim_json(
                    {"galat": "candle publik cadangan tidak "
                              "terjangkau dari server",
                     "retry_after": 60}, 502)
                return
            self.kirim_json(dict(hasil, ok=True, cache=dari_cache))
        elif jalur == "/api/harga-publik":
            nama = sesi_valid(self)
            if not nama:
                self.kirim_json({"galat": "masuk dulu"}, 401)
                return
            if not batas_ok(f"harga-publik:{nama}", 60):
                self.kirim_json(
                    {"galat": "terlalu banyak permintaan",
                     "retry_after": 60}, 429)
                return
            try:
                self.kirim_json(
                    {"ok": True, "harga": ambil_harga_publik()})
            except Exception:
                self.kirim_json(
                    {"galat": "harga publik tidak terjangkau",
                     "retry_after": 60}, 502)
        elif jalur == "/api/kalender":
            # Kalender ekonomi lewat server terikat sesi, berlabel
            # sumber; browser tidak lagi fetch langsung (Failed to
            # fetch/CORS di uji Corvus).
            nama = sesi_valid(self)
            if not nama:
                self.kirim_json({"galat": "masuk dulu"}, 401)
                return
            if not batas_ok(f"kalender:{nama}", 60):
                self.kirim_json(
                    {"galat": "terlalu banyak permintaan",
                     "retry_after": 60}, 429)
                return
            try:
                hasil, dari_cache = ambil_kalender_ekonomi()
            except Exception as e:
                self.kirim_json(
                    {"galat": "kalender ekonomi publik tidak "
                              "terjangkau dari server: " +
                              str(e)[:120],
                     "retry_after": 60}, 502)
                return
            self.kirim_json(dict(hasil, ok=True, cache=dari_cache))
        elif jalur == "/api/berita":
            # Berita RSS publik lewat server terikat sesi, berlabel
            # sumber; judul saja + tautan ke sumbernya.
            nama = sesi_valid(self)
            if not nama:
                self.kirim_json({"galat": "masuk dulu"}, 401)
                return
            if not batas_ok(f"berita:{nama}", 240):
                self.kirim_json(
                    {"galat": "terlalu banyak permintaan berita",
                     "retry_after": 60}, 429)
                return
            q = urllib.parse.parse_qs(
                urllib.parse.urlparse(self.path).query)
            kategori = (q.get("kategori") or ["forex"])[0]
            if kategori == "cek":
                self.kirim_json(dict(cek_berita(), ok=True))
                return
            if kategori not in BERITA_FEED:
                self.kirim_json(
                    {"galat": "kategori berita tidak sah"}, 400)
                return
            try:
                hasil, dari_cache = ambil_berita(kategori)
            except Exception as e:
                self.kirim_json(
                    {"galat": "berita publik tidak terjangkau "
                              "dari server: " + str(e)[:120],
                     "retry_after": 60}, 502)
                return
            self.kirim_json(dict(hasil, ok=True, cache=dari_cache))
        elif jalur == "/api/kalender-perusahaan":
            nama = sesi_valid(self)
            if not nama:
                self.kirim_json({"galat": "masuk dulu"}, 401)
                return
            if not batas_ok(f"kalender:{nama}", 60):
                self.kirim_json(
                    {"galat": "terlalu banyak permintaan",
                     "retry_after": 60}, 429)
                return
            q = urllib.parse.parse_qs(
                urllib.parse.urlparse(self.path).query)
            jenis = (q.get("jenis") or [""])[0]
            if jenis not in ("pendapatan", "dividen", "ipo"):
                self.kirim_json(
                    {"galat": "jenis kalender tidak sah"}, 400)
                return
            hasil, dari_cache = ambil_kalender_perusahaan(jenis)
            self.kirim_json(dict(hasil, ok=True, cache=dari_cache))
        elif jalur == "/api/data-pengguna":
            nama = sesi_valid(self)
            if not nama:
                self.kirim_json({"galat": "masuk dulu"}, 401)
                return
            if not batas_ok(f"data-pengguna:{nama}", 120):
                self.kirim_json({"galat": "terlalu banyak permintaan",
                                 "retry_after": 60}, 429)
                return
            # Hanya data pengguna sesi ini; nama pengguna lain di
            # alamat/badan tidak pernah dipakai memilih berkas.
            self.kirim_json({"ok": True, "nama": nama,
                             "data": muat_data_pengguna(nama)})
        elif jalur == "/api/profil-tick":
            nama = sesi_valid(self)
            if not nama:
                self.kirim_json({"galat": "masuk dulu"}, 401)
                return
            if not batas_ok(f"profil-tick:{nama}", 60):
                self.kirim_json({"galat": "terlalu banyak permintaan",
                                 "retry_after": 60}, 429)
                return
            q = urllib.parse.parse_qs(
                urllib.parse.urlparse(self.path).query)
            instrumen = (q.get("instrumen") or [""])[0]
            if not INSTRUMEN_OK.fullmatch(instrumen) or \
                    instrumen not in CANDLE_INSTRUMEN:
                self.kirim_json(
                    {"galat": "instrumen tidak sah atau belum tersedia"},
                    400)
                return
            self.kirim_json(dict(profil_tick_pengguna(nama, instrumen),
                                 ok=True))
        elif jalur == "/api/tick-stream":
            nama = sesi_valid(self)
            if not nama:
                self.kirim_json({"galat": "masuk dulu"}, 401)
                return
            if not batas_ok(f"tick:{nama}", 120):
                self.kirim_json({"galat": "terlalu banyak permintaan",
                                 "retry_after": 60}, 429)
                return
            # Aliran tick terikat sesi; nomor akun di alamat diabaikan,
            # jadi tidak ada jalur membaca tick pengguna lain.
            # Snapshot awal sekali, sesudahnya hanya delta simbol yang
            # berubah, dibangunkan seketika oleh pekerja WebSocket dan
            # digabung maks 50 ms (harga terakhir per simbol tidak
            # pernah hilang). Detak 10 detik menjaga sambungan; sesi
            # yang keluar/kedaluwarsa menghentikan aliran ini juga.
            token = token_cookie(self)
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.kepala_cors()
            self.end_headers()
            kond = kondisi_tick(nama)
            try:
                with kond:
                    snapshot = dict(tick_pengguna.get(nama, {}))
                    versi_terkirim = dict(VERSI_TICK.get(nama, {}))
                self.wfile.write(
                    f"data: {json.dumps(snapshot)}\n\n".encode())
                self.wfile.flush()
                kirim_terakhir = time.monotonic()
                while True:
                    with kond:
                        batas = time.monotonic() + 10
                        delta = delta_tick(nama, versi_terkirim)
                        while not delta:
                            sisa = batas - time.monotonic()
                            if sisa <= 0:
                                break
                            # Logout membangunkan kondisi ini; sesi
                            # hilang/kedaluwarsa berhenti seketika,
                            # bukan menunggu detak 10 detik.
                            ds = SESI.get(_hash_token(token))
                            if not ds or ds[0] != nama or \
                                    time.time() > ds[1]:
                                break
                            kond.wait(min(sisa, 1))
                            delta = delta_tick(nama, versi_terkirim)
                        if delta:
                            # Gabungkan ledakan tick dalam jendela
                            # 50 ms sejak kiriman terakhir.
                            jeda = 0.05 - (time.monotonic()
                                           - kirim_terakhir)
                            if jeda > 0:
                                kond.wait(jeda)
                                delta = delta_tick(nama, versi_terkirim)
                            versi_terkirim = dict(
                                VERSI_TICK.get(nama, {}))
                    # Sesi keluar/kedaluwarsa = aliran berhenti.
                    data_sesi = SESI.get(_hash_token(token))
                    if not data_sesi or data_sesi[0] != nama or \
                            time.time() > data_sesi[1] or \
                            time.time() - data_sesi[2] > SESI_IDLE:
                        SESI.pop(_hash_token(token), None)
                        simpan_sesi()
                        break
                    # Aliran aktif adalah aktivitas sesi yang sah.
                    data_sesi[2] = time.time()
                    if delta:
                        self.wfile.write(
                            f"data: {json.dumps(delta)}\n\n".encode())
                        self.wfile.flush()
                        kirim_terakhir = time.monotonic()
                        with kond:
                            hitung = HITUNG_TICK.setdefault(
                                nama, {"masuk": {}, "kirim_pesan": 0,
                                       "kirim_btcusd": 0,
                                       "sejak": time.time()})
                            hitung["kirim_pesan"] += 1
                            if "BTCUSD" in delta:
                                hitung["kirim_btcusd"] += 1
                    else:
                        self.wfile.write(b'data: {"_detak":1}\n\n')
                        self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError):
                pass
        elif jalur == "/api/status":
            nama = sesi_valid(self)
            if not nama:
                self.kirim_json({"galat": "masuk dulu"}, 401)
                return
            if not batas_ok(f"status:{nama}", 120):
                self.kirim_json({"galat": "terlalu banyak permintaan",
                                 "retry_after": 60}, 429)
                return
            # Hanya status pengguna sesi sendiri, bukan semua pengguna.
            pastikan_pekerja(nama)
            with KUNCI_DATA:
                cfg = (muat().get(nama) or {}).get("exness") or {}
            self.kirim_json({"nama": nama,
                             "terhubung": bool(cfg),
                             "tersambung": status_pengguna.get(nama)
                             == "tersambung",
                             "nomor_akun_tersamar": nomor_tersamar(
                                 cfg.get("nomor_akun")),
                             "status": status_pengguna.get(
                                 nama, "belum jalan"),
                             "instrumen_ada_tick": len(
                                 tick_pengguna.get(nama, {})),
                             "laju_tick": laju_tick(nama)})
        else:
            self.kirim_json({"galat": "tidak ditemukan"}, 404)

    def buat_sesi(self, nama):
        token = secrets.token_urlsafe(32)
        sekarang = time.time()
        SESI[_hash_token(token)] = [nama, sekarang + SESI_UMUR, sekarang]
        simpan_sesi()
        return self.cookie_sesi(token)

    def do_POST(self):
        ip = self.ip_klien()
        if not batas_ok(f"ip:{ip}", 300):
            self.kirim_json({"galat": "terlalu banyak permintaan",
                             "retry_after": 60}, 429)
            return
        jalur = urllib.parse.urlparse(self.path).path
        if jalur not in ("/api/daftar", "/api/masuk", "/api/keluar",
                         "/api/koneksi", "/api/putuskan-koneksi",
                         "/api/data-pengguna"):
            # Tidak ada endpoint order/ubah/batal/transfer di server ini.
            self.kirim_json({"galat": "tidak ditemukan"}, 404)
            return
        badan = self.baca_json(
            maks=UKURAN_TOTAL_MAKS if jalur == "/api/data-pengguna"
            else 65536)
        if badan is None:
            self.kirim_json({"galat": "badan JSON tidak sah"}, 400)
            return

        if jalur == "/api/data-pengguna":
            nama = sesi_valid(self)
            if not nama:
                self.kirim_json({"galat": "masuk dulu"}, 401)
                return
            if not batas_ok(f"simpan-data:{nama}", 120):
                self.kirim_json({"galat": "terlalu banyak permintaan",
                                 "retry_after": 60}, 429)
                return
            perubahan = badan.get("data")
            if not isinstance(perubahan, dict) and \
                    isinstance(badan.get("jenis"), str):
                perubahan = {badan["jenis"]: badan.get("nilai")}
            if not isinstance(perubahan, dict) or not perubahan or \
                    len(perubahan) > len(JENIS_DATA_PENGGUNA):
                self.kirim_json({"galat": "data tidak sah"}, 400)
                return
            sah, ditolak = {}, []
            for jenis, nilai in perubahan.items():
                if jenis not in JENIS_DATA_PENGGUNA:
                    ditolak.append({"jenis": str(jenis)[:80],
                                    "alasan": "jenis tidak dikenal"})
                elif len(json.dumps(nilai).encode()) > \
                        UKURAN_JENIS_MAKS:
                    ditolak.append({"jenis": jenis,
                                    "alasan": "melebihi batas ukuran"})
                elif not _nilai_aman(nilai):
                    ditolak.append({"jenis": jenis,
                                    "alasan": "nilai tidak sah"})
                else:
                    sah[jenis] = nilai
            if not sah:
                self.kirim_json(
                    {"ok": False, "galat": "semua jenis ditolak",
                     "ditolak": ditolak}, 400)
                return
            try:
                simpan_data_pengguna(nama, sah)
            except ValueError as e:
                self.kirim_json({"ok": False, "galat": str(e),
                                 "ditolak": ditolak}, 413)
                return
            self.kirim_json({"ok": True, "tersimpan": sorted(sah),
                             "ditolak": ditolak,
                             "diperbarui": int(time.time())})
            return

        if jalur == "/api/keluar":
            token_keluar = token_cookie(self)
            data_keluar = SESI.pop(_hash_token(token_keluar), None)
            simpan_sesi()
            if data_keluar:
                # Bangunkan SSE pengguna ini seketika; aliran memeriksa
                # sesi dan berhenti, tidak menunggu detak 10 detik.
                kond = kondisi_tick(data_keluar[0])
                with kond:
                    kond.notify_all()
            self.kirim_json({"ok": True},
                            cookie=self.cookie_sesi("", umur=0))
            return

        if jalur in ("/api/daftar", "/api/masuk"):
            if not batas_ok(f"sesi:{ip}", 10):
                self.kirim_json({"galat": "terlalu banyak permintaan",
                                 "retry_after": 60}, 429)
                return
            nama = str(badan.get("nama", "")).strip()
            sandi = str(badan.get("sandi", ""))
            if not NAMA_OK.fullmatch(nama):
                self.kirim_json(
                    {"galat": "nama harus 3-32 karakter (huruf, angka, "
                              "titik, garis bawah, tanda hubung), "
                              "tanpa spasi"}, 400)
                return
            if len(sandi) < 8:
                self.kirim_json(
                    {"galat": "kata sandi minimal 8 karakter"}, 400)
                return
            if jalur == "/api/daftar":
                with KUNCI_DATA:
                    akun = muat()
                    if nama in akun:
                        self.kirim_json(
                            {"galat": "nama sudah dipakai, silakan masuk"},
                            409)
                        return
                    akun[nama] = {"sandi": hash_sandi(sandi)}
                    simpan(akun)
                pastikan_pekerja(nama)
                self.kirim_json({"ok": True}, cookie=self.buat_sesi(nama))
                return
            kunci_gagal = f"{nama}|{ip}"
            terkunci = gagal_terkunci(kunci_gagal)
            if terkunci:
                self.kirim_json(
                    {"galat": "terlalu banyak gagal masuk, coba lagi nanti",
                     "retry_after": terkunci}, 429)
                return
            with KUNCI_DATA:
                tersimpan = (muat().get(nama) or {}).get("sandi", "")
            if not tersimpan or not sandi_cocok(sandi, tersimpan):
                GAGAL_MASUK[kunci_gagal].append(time.time())
                self.kirim_json(
                    {"galat": "nama atau kata sandi salah"}, 401)
                return
            GAGAL_MASUK.pop(kunci_gagal, None)
            pastikan_pekerja(nama)
            self.kirim_json({"ok": True}, cookie=self.buat_sesi(nama))
            return

        if jalur == "/api/putuskan-koneksi":
            # Putuskan WebSocket + hapus kunci tersimpan milik pengguna
            # sesi sendiri, supaya bisa ganti kunci. Kunci pengguna lain
            # dan pengguna.json lama tidak disentuh.
            nama = sesi_valid(self)
            if not nama:
                self.kirim_json({"galat": "masuk dulu"}, 401)
                return
            if not batas_ok(f"kunci:{nama}", 10):
                self.kirim_json({"galat": "terlalu banyak permintaan",
                                 "retry_after": 60}, 429)
                return
            berhenti = PEKERJA.pop(nama, None)
            if berhenti:
                berhenti.set()
            tick_pengguna.pop(nama, None)
            AP_PENGGUNA.pop(nama, None)
            with KUNCI_CANDLE:
                for k in [k for k in CACHE_CANDLE if k[0] == nama]:
                    del CACHE_CANDLE[k]
                for k in [k for k in CACHE_HARIAN if k[0] == nama]:
                    del CACHE_HARIAN[k]
            status_pengguna[nama] = "diputuskan"
            with KUNCI_DATA:
                akun = muat()
                if nama in akun and "exness" in akun[nama]:
                    del akun[nama]["exness"]
                    simpan(akun)
            self.kirim_json({"ok": True, "terhubung": False,
                             "pesan": "Sambungan diputuskan dan kunci "
                                      "dihapus dari server."})
            return

        # /api/koneksi: hanya sesudah masuk, kunci terikat pengguna sesi.
        nama = sesi_valid(self)
        if not nama:
            self.kirim_json({"galat": "masuk dulu"}, 401)
            return
        if not batas_ok(f"kunci:{nama}", 10):
            self.kirim_json({"galat": "terlalu banyak permintaan",
                             "retry_after": 60}, 429)
            return
        wajib = ["api_key", "private_key", "nomor_akun"]
        if any(not str(badan.get(k, "")).strip() for k in wajib):
            self.kirim_json({"galat": "api_key, private_key, dan "
                                      "nomor_akun wajib"}, 400)
            return
        nomor_akun = str(badan["nomor_akun"]).strip()
        if not NOMOR_AKUN_OK.fullmatch(nomor_akun):
            self.kirim_json(
                {"galat": "nomor_akun hanya boleh angka"}, 400)
            return
        access_point = str(
            badan.get("access_point") or "https://api.exness.com").strip()
        if not access_point_sah(access_point):
            self.kirim_json(
                {"galat": "access_point hanya https://exness.com "
                          "atau subdomainnya"}, 400)
            return
        instrumen = badan.get("instrumen")
        if instrumen is not None:
            if not isinstance(instrumen, list) or len(instrumen) > 400 or \
                    any(not isinstance(i, str) or
                        not re.fullmatch(r"[A-Za-z0-9_.-]{1,20}", i)
                        for i in instrumen):
                self.kirim_json({"galat": "daftar instrumen tidak sah"}, 400)
                return
        cfg = {
            "nomor_akun": nomor_akun,
            "api_key": enkripsi(str(badan["api_key"]).strip()),
            "private_key": enkripsi(str(badan["private_key"]).strip()),
            "access_point": access_point,
            "instrumen": instrumen,
        }
        with KUNCI_DATA:
            akun = muat()
            if nama not in akun:
                self.kirim_json({"galat": "masuk dulu"}, 401)
                return
            akun[nama]["exness"] = cfg
            simpan(akun)
        mulai_pekerja(nama, cfg)
        self.kirim_json({"ok": True, "terhubung": True,
                         "nomor_akun_tersamar": nomor_tersamar(nomor_akun),
                         "status": status_pengguna.get(nama, "menyambung"),
                         "pesan": "Koneksi tersimpan terenkripsi, server "
                                  "menyambung WebSocket Exness Anda."})

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8090"))
    # pengguna.json lama tidak dimuat saat menyala. Kunci yang sudah
    # tersimpan terenkripsi di akun.json disambung ulang supaya restart
    # tidak memaksa pengguna memasukkan kunci lagi.
    muat_sesi()
    sambung_ulang_tersimpan()

    def pencatat_laju():
        # Bukti laju tick di log server tiap 30 detik bila berubah:
        # tick masuk dari WebSocket Exness vs pesan delta terkirim
        # ke halaman. Tanpa kunci/nomor akun.
        terakhir = {}
        while True:
            time.sleep(30)
            for nama in list(HITUNG_TICK):
                laju = laju_tick(nama)
                kunci = (laju["masuk_total"], laju["kirim_pesan"])
                if terakhir.get(nama) != kunci:
                    terakhir[nama] = kunci
                    print(f"laju tick {nama}: masuk total="
                          f"{laju['masuk_total']} BTCUSD="
                          f"{laju['masuk_btcusd']} kirim pesan="
                          f"{laju['kirim_pesan']} BTCUSD="
                          f"{laju['kirim_btcusd']}", flush=True)

    threading.Thread(target=pencatat_laju, daemon=True).start()
    print(f"Server perantara Exness di http://127.0.0.1:{port}",
          flush=True)
    ThreadingHTTPServer(("127.0.0.1", port), Penangan).serve_forever()
