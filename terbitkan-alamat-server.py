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
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, "/opt/muse/skills/custom-connector-setup/bin")
from dynamic_credentials import add_surrogate_to_request, read_json_response

API = "https://api.github.com"
PROVIDER = "custom.github"
HOSTS = ["api.github.com"]
REPO = "MhmdAnilHakim/thethink-chart"
FOLDER = ""  # akar repo thethink-chart; repo lama musetalk-bridge cadangan, tidak diubah
POLA = re.compile(r"^https://[a-z0-9]+\.app\.lhr\.life$")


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


def put_berkas(nama, isi, pesan):
    path = f"/repos/{REPO}/contents/{(FOLDER + '/' if FOLDER else '')}{nama}"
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
    keluar = subprocess.run(
        [str(helper), "cat ~/server-perantara/tunnel-corvus.url"],
        capture_output=True, text=True, timeout=60)
    alamat = keluar.stdout.strip().splitlines()[-1].strip() \
        if keluar.stdout.strip() else ""
    if not POLA.match(alamat):
        raise SystemExit(f"alamat tunnel HP tidak sah: {alamat!r}")
    return alamat


def main():
    alamat = alamat_tunnel_hp()
    server_json = json.dumps({
        "alamat": alamat,
        "diperbarui": datetime.now(timezone.utc).isoformat(),
        "catatan": "Alamat tunnel publik server HP THETHINK CHART. "
                   "Hanya alamat; kunci tidak disimpan di GitHub.",
    }, ensure_ascii=False, indent=1).encode() + b"\n"
    lokal = Path.home() / "workspace/demo-publik"
    (lokal / "server.json").write_bytes(server_json)
    hasil = [
        put_berkas("server.json", server_json,
                   "THETHINK CHART: alamat tunnel server HP terkini"),
        put_berkas("index.html", (lokal / "index.html").read_bytes(),
                   "THETHINK CHART: alamat server HP otomatis"),
    ]
    # Verifikasi Pages benar-benar menyajikan yang baru.
    basis = "https://mhmdanilhakim.github.io/thethink-chart/"
    for percobaan in range(12):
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
        raise SystemExit("server.json terbit belum terbaca di Pages")
    with urllib.request.urlopen(basis + "?ts=" + str(int(time.time())),
                                timeout=60) as r:
        halaman = r.read().decode("utf-8", "replace")
    if "temukanAlamatServerOtomatis" not in halaman:
        raise SystemExit("halaman Pages belum memuat penemuan otomatis")
    print(json.dumps({"alamat": alamat, "hasil": hasil,
                      "pages_server_json": terbit,
                      "pages_index_bytes": len(halaman.encode())},
                     ensure_ascii=False))


if __name__ == "__main__":
    main()
