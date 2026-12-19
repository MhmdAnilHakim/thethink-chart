#!/data/data/com.termux/files/usr/bin/bash
# Penjaga tunnel: sambung ulang otomatis bila ssh mati ATAU alamat
# tunnel menjawab "No tunnel here" (localhost.run memutus diam-diam).
# Hanya berhenti bila tunnel-berhenti dibuat atas perintah THETHINK.
cd ~/server-perantara || exit 1
while [ ! -f tunnel-berhenti ]; do
  ssh -o StrictHostKeyChecking=no -o ServerAliveInterval=20 \
      -o ServerAliveCountMax=3 -o ExitOnForwardFailure=yes \
      -R 80:127.0.0.1:8090 nokey@localhost.run > tunnel-ssh.log 2>&1 &
  pid=$!
  echo $pid > tunnel.pid
  url=""
  for i in $(seq 1 30); do
    url=$(grep -oE 'https://[a-z0-9]+\.app\.lhr\.life' tunnel-ssh.log | head -1)
    if [ -n "$url" ]; then echo "$url" > tunnel-corvus.url; break; fi
    kill -0 $pid 2>/dev/null || break
    sleep 2
  done
  gagal=0
  while kill -0 $pid 2>/dev/null && [ ! -f tunnel-berhenti ]; do
    sleep 20
    if [ -n "$url" ]; then
      kode=$(curl -s -o /dev/null -w '%{http_code}' --max-time 15 "$url/api/status" 2>/dev/null)
      if [ "$kode" = "401" ]; then gagal=0; else gagal=$((gagal+1)); fi
      if [ "$gagal" -ge 3 ]; then kill $pid 2>/dev/null; break; fi
    fi
  done
  wait $pid 2>/dev/null
  sleep 3
done
