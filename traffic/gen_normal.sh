#!/usr/bin/env bash
# Trafik normal: h1,h2 -> h3 (Iperf3): transfer TCP berukuran acak 1 KB-1 MB,
# unduhan kontinu singkat, dan koneksi singkat berulang (pola browsing).
# Pemakaian: ./traffic/gen_normal.sh [durasi_detik=600]
set -euo pipefail
source "$(dirname "$0")/_lib.sh"

DURATION="${1:-600}"
deadline=$(( $(date +%s) + DURATION ))
echo "[*] Trafik normal selama ${DURATION}s -> ${TARGET_IP}"
hexec h3 iperf3 -s -D -p 5201 >/dev/null 2>&1 || true
trap 'hexec h3 pkill iperf3 >/dev/null 2>&1 || true' EXIT

while [ "$(date +%s)" -lt "$deadline" ]; do
  client=$(shuf -e h1 h2 -n 1)
  case $(shuf -i 1-10 -n 1) in
    1|2) # unduhan kontinu singkat
      hexec "$client" iperf3 -c "$TARGET_IP" -t "$(shuf -i 3-10 -n 1)" >/dev/null 2>&1 || true ;;
    3|4|5) # koneksi singkat berulang (browsing)
      for _ in $(seq 1 "$(shuf -i 2-6 -n 1)"); do
        hexec "$client" iperf3 -c "$TARGET_IP" -n "$(shuf -i 1024-20480 -n 1)" >/dev/null 2>&1 || true
        sleep 0.2
      done ;;
    *) # transfer acak 1 KB - 1 MB
      hexec "$client" iperf3 -c "$TARGET_IP" -n "$(shuf -i 1024-1048576 -n 1)" >/dev/null 2>&1 || true ;;
  esac
  sleep "$(awk 'BEGIN{srand(); printf "%.2f", 0.2+rand()*1.8}')"
done
echo "[+] Trafik normal selesai."
