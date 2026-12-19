#!/usr/bin/env python3
"""Terbitkan halaman + alamat tunnel terkini ke GitHub Pages.

Hanya alamat tunnel publik yang diterbitkan (server.json); tidak ada
kunci/sandi/token di berkas terbit. Kredensial GitHub lewat surrogate
connector custom.github, tidak pernah ditulis di sini.
"""
import base64
import json
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, "/opt/muse/skills/custom-connector-setup/bin")
from dynamic_credentials import add_surrogate_to_request, read_json_response

API = "https://api.github.com"
PROVIDER = "custom.github"
HOSTS = ["api.github.com"]
# Kedua repo Pages harus selalu memuat alamat yang sama; repo lama
# musetalk-bridge adalah cadangan hidup, bukan arsip basi.
TUJUAN = [
    ("MhmdAnilHakim/thethink-chart", "",
     "https://mhmdanilhakim.github.io/thethink-chart/"),
    ("MhmdAnilHakim/musetalk-bridge", "demo-trading",
     "https://mhmdanilhakim.github.io/musetalk-bridge/demo-trading/"),
]
POLA = re.compile(r"^https://([a-z0-9]+\.app\.lhr\.life|thethink-chart\.finch-ghoul\.ts\.net)$")
FUNNEL = "https://thethink-chart.finch-ghoul.ts.net"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):
        raise RuntimeError("redirect refused")


opener = urllib.request.build_opener(NoRedirect())


def req(method, path, data=None):
    r = urllib.request.Request(
        API + path, method=method,
        data=json.dumps(data).encode() if data is not None else None)
    r.add_header("Accept", "application/vnd.github+json")
    r.add_header("X-GitHub-Api-Version", "2022-11-28")
    if data is not None:
        r.add_header("Content-Type", "application/json")
    add_surrogate_to_request(r, PROVIDER, allowed_hosts=HOSTS)
    with opener.open(r, timeout=60) as resp:
        return read_json_response(resp)


def put_berkas(repo, folder, nama, isi, pesan):
    path = f"/repos/{repo}/contents/{(folder + '/' if folder else '')}{nama}"
    try:
        cur = req("GET", path)
        sha = cur.get("sha")
    except Exception:
        sha = None
    body = {"message": pesan,
            "content": base64.b64encode(isi).decode()}
    if sha:
        body["sha"] = sha
    hasil = req("PUT", path, body)
    return {"berkas": nama,
            "commit": (hasil.get("commit") or {}).get("sha"),
            "size": (hasil.get("content") or {}).get("size")}


def alamat_tunnel_hp():
    helper = Path.home() / "workspace/vps-hp/ssh-hp.sh"
    # Alamat tetap Funnel diutamakan. Kesehatan Funnel diverifikasi
    # lewat SSH (funnel on + server lokal 401) karena jalur keluar
    # VM Muninn tidak bisa menembus *.ts.net, sedangkan dari luar
    # alamat itu menjawab. Tunnel gratis tetap cadangan hidup.
    periksa = (
        "H=/data/data/com.termux/files/home/server-perantara; "
        "proot-distro login --user aid_u0_a466 debian -- "
        "$H/tailscale-bin/tailscale "
        "--socket=$H/tailscale-state/tailscaled.sock funnel status "
        "2>/dev/null | grep -c 'thethink-chart.finch-ghoul.ts.net'; "
        "curl -s -o /dev/null -w '%{http_code}' --max-time 10 "
        "http://127.0.0.1:8090/api/status; echo; "
        "cat ~/server-perantara/tunnel-corvus.url")
    keluar = subprocess.run([str(helper), periksa],
                            capture_output=True, text=True, timeout=90)
    baris = [b.strip() for b in keluar.stdout.strip().splitlines()
             if b.strip()]
    tunnel = baris[-1] if baris else ""
    if len(baris) >= 3 and baris[-3] != "0" and baris[-2] in ("200", "401"):
        return FUNNEL
    if not POLA.match(tunnel):
        raise SystemExit(f"alamat tunnel HP tidak sah: {tunnel!r}")
    return tunnel


def main():
    alamat = alamat_tunnel_hp()
    server_json = json.dumps({
        "alamat": alamat,
        "diperbarui": datetime.now(timezone.utc).isoformat(),
        "catatan": "Alamat publik tetap server HP THETHINK CHART. "
                   "Hanya alamat; kunci tidak disimpan di GitHub.",
    }, ensure_ascii=False, indent=1).encode() + b"\n"
    # Jangan terbitkan alamat mati/basi: server produk harus menjawab
    # 401 (belum masuk) atau 200 dari luar sebelum diumumkan.
    sehat = alamat == FUNNEL
    for percobaan in range(0 if sehat else 6):
        try:
            req_sehat = urllib.request.Request(
                alamat + "/api/status",
                headers={"User-Agent": "Mozilla/5.0",
                         "Origin": "https://mhmdanilhakim.github.io"})
            try:
                with urllib.request.urlopen(req_sehat, timeout=30) as r:
                    sehat = r.status in (200, 401)
            except urllib.error.HTTPError as e:
                sehat = e.code in (200, 401)
        except Exception:
            sehat = False
        if sehat:
            break
        time.sleep(5)
    if not sehat:
        raise SystemExit(f"alamat tunnel belum sehat, tidak diterbitkan: {alamat}")
    lokal = Path.home() / "workspace/demo-publik"
    (lokal / "server.json").write_bytes(server_json)
    indeks = (lokal / "index.html").read_bytes()
    hasil = []
    for repo, folder, basis in TUJUAN:
        hasil.append(put_berkas(
            repo, folder, "server.json", server_json,
            "THETHINK CHART: alamat tunnel server HP terkini"))
        hasil.append(put_berkas(
            repo, folder, "index.html", indeks,
            "THETHINK CHART: alamat server HP otomatis + probe sehat"))
        # PWA: manifest, service worker, ikon (tampilan saja, tanpa kunci)
        for nama in ("manifest.webmanifest", "sw.js",
                     "ikon/ikon-192.png", "ikon/ikon-512.png",
                     "ikon/ikon-maskable-512.png",
                     "ikon/apple-touch-icon.png"):
            berkas = lokal / nama
            if berkas.exists():
                hasil.append(put_berkas(
                    repo, folder, nama, berkas.read_bytes(),
                    "THETHINK CHART: aplikasi PWA bisa dipasang"))
    # Verifikasi kedua Pages benar-benar menyajikan yang baru.
    terbit_semua = {}
    for repo, folder, basis in TUJUAN:
        for percobaan in range(18):
            try:
                with urllib.request.urlopen(
                        basis + "server.json?ts=" + str(int(time.time())),
                        timeout=30) as r:
                    terbit = json.loads(r.read().decode())
                if terbit.get("alamat") == alamat:
                    break
            except Exception:
                pass
            time.sleep(5)
        else:
            raise SystemExit(f"server.json terbit belum terbaca di {basis}")
        with urllib.request.urlopen(basis + "?ts=" + str(int(time.time())),
                                    timeout=60) as r:
            halaman = r.read().decode("utf-8", "replace")
        if "probeAlamatServer" not in halaman:
            raise SystemExit(f"halaman {basis} belum memuat probe sehat")
        terbit_semua[basis] = {
            "server_json": terbit,
            "index_bytes": len(halaman.encode()),
        }
    print(json.dumps({"alamat": alamat, "sehat": True, "hasil": hasil,
                      "pages": terbit_semua},
                     ensure_ascii=False))


if __name__ == "__main__":
    main()
