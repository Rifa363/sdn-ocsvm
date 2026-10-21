#!/usr/bin/env bash
# Port Scanning sekuensial dari h4 ke h3 mulai port 1 sebanyak SCAN_COUNT port
# (bawaan 200, sesuai Tabel 4.6). Interval: SCAN_INTERVAL (bawaan u10000 = 10 ms).
# Pemakaian: SESSION_ID=<id> ./traffic/gen_portscan.sh [durasi_maks=60]
set -euo pipefail
source "$(dirname "$0")/_lib.sh"
run_attack port_scan "${1:-60}" h4 hping3 -S -p ++1 -c "${SCAN_COUNT:-200}" -i "${SCAN_INTERVAL:-u10000}" "$TARGET_IP"
