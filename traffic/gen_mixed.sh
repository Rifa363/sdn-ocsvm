#!/usr/bin/env bash
# Skenario campuran dalam SATU sesi: trafik normal berjalan terus, tiga serangan
# bergantian dengan jeda. Pemakaian: SESSION_ID=<id> ./traffic/gen_mixed.sh [durasi_tiap_serangan=45]
set -euo pipefail
source "$(dirname "$0")/_lib.sh"
require_session
ATTACK="${1:-45}"; PAUSE=20
TOTAL=$(( 3 * (ATTACK + PAUSE) + PAUSE ))
"$(dirname "$0")/gen_normal.sh" "$TOTAL" &
NORMAL_PID=$!
sleep "$PAUSE"
"$(dirname "$0")/gen_icmp_flood.sh" "$ATTACK"; sleep "$PAUSE"
"$(dirname "$0")/gen_syn_flood.sh"  "$ATTACK"; sleep "$PAUSE"
"$(dirname "$0")/gen_portscan.sh"   "$ATTACK"
wait "$NORMAL_PID" || true
echo "[+] Skenario campuran selesai (sesi ${SESSION_ID})."
