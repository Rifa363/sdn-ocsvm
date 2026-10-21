#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# collect_all.sh - orkestrasi pengumpulan dataset (README Bagian 3 / M4)
#
# Menjalankan fase a (latih), b (validasi), dan c (uji) persis seperti uraian
# README, tetapi dengan pengelolaan proses collector yang rapi: ditulis ulang
# mulus (SIGINT) dan dirangkum pada akhirnya.
#
# PRA-SYARAT (terminal terpisah):
#   1. make up                       # Loki / Alloy / Grafana
#   2. bin/onos-service start  lalu  make onos-setup
#   3. make topo                     # biarkan CLI Mininet terbuka
#   4. make sudo-trust               # sekali saja, agar sudo mnexec tak diminta password
#
# Pemakaian:
#   ./tools/collect_all.sh train     # fase a: trafik normal -> 8000 baris
#   ./tools/collect_all.sh val       # fase b: campuran berlabel otomatis
#   ./tools/collect_all.sh test      # fase c: 5 sesi uji
#   ./tools/collect_all.sh all       # a -> b -> c
#   ./tools/collect_all.sh check     # pra-pemeriksaan saja
#   ./tools/collect_all.sh summary   # ringkasan dataset + jendela serangan
#
# Durasi/row dapat dioverride lewat lingkungan, mis. TRAIN_ROWS=12000.
# Jangan jalankan serangan saat fase `train` (kontaminasi data latih).
# -----------------------------------------------------------------------------
set -uo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

PY=".venv/bin/python"
DATASET="${SDN_DATASET:-data/sdn_flow_dataset.csv}"
WINDOWS="${SDN_WINDOWS:-data/attack_windows.csv}"

# --- Parameter fase (README Bagian 3) --------------------------------------- #
TRAIN_SESSION="${TRAIN_SESSION:-train-01}"
TRAIN_ROWS="${TRAIN_ROWS:-8000}"
TRAIN_DUR="${TRAIN_DUR:-3600}"

VAL_SESSION="${VAL_SESSION:-val-01}"
VAL_DUR="${VAL_DUR:-400}"
MIX_ATK="${MIX_ATK:-45}"            # durasi tiap serangan pada skenario campuran

TEST_NORMAL_DUR="${TEST_NORMAL_DUR:-300}"
TEST_ATK_COLLECT="${TEST_ATK_COLLECT:-180}"   # panjang sesi uji per skenario
TEST_ATK_DELAY="${TEST_ATK_DELAY:-30}"        # jeda sebelum serangan dimulai
TEST_ATK_LEN="${TEST_ATK_LEN:-60}"            # durasi serangan
TEST_MIXED_DUR="${TEST_MIXED_DUR:-400}"

log()  { printf '%s\n' "$*"; }
warn() { printf '[!] %s\n' "$*" >&2; }
die()  { printf '[!] %s\n' "$*" >&2; exit 1; }

COLL_PID=""
CLEANED=0
on_exit() {
  [ "$CLEANED" -eq 1 ] && return 0
  CLEANED=1
  if [ -n "$COLL_PID" ] && kill -0 "$COLL_PID" 2>/dev/null; then
    warn "Menghentikan collector (pid $COLL_PID) ..."
    kill -INT "$COLL_PID" 2>/dev/null
    sleep 2
    kill -TERM "$COLL_PID" 2>/dev/null
    wait "$COLL_PID" 2>/dev/null
  fi
}
trap on_exit EXIT
trap 'exit 130' INT      # pembersihan dijalankan lewat trap EXIT
trap 'exit 143' TERM

# --------------------------------------------------------------------------- #
# Pra-pemeriksaan
# --------------------------------------------------------------------------- #
check() {
  local ok=0
  say() { printf '    [%s] %s\n' "$1" "$2"; [ "$1" = OK ] || ok=1; }

  [ -f config/config.yaml ] && say OK "repo root: $ROOT_DIR" || say XX "config/config.yaml tidak ada"
  [ -x "$PY" ]              && say OK "virtualenv: $PY" || say XX ".venv belum dibuat (make venv)"

  if curl -s -o /dev/null -m 5 -u "${ONOS_USER:-onos}:${ONOS_PASSWORD:-rocks}" \
       "${ONOS_URL:-http://localhost:8181}/onos/v1/devices"; then
    say OK "ONOS REST hidup"
  else
    say XX "ONOS REST mati (bin/onos-service start lalu make onos-setup)"
  fi

  if pgrep -f 'mininet:h1$' >/dev/null 2>&1; then
    say OK "Mininet berjalan (host h1 terdeteksi)"
  else
    say XX "Mininet belum jalan -> jalankan 'make topo' di terminal lain"
  fi

  local probe_pid=$$
  if sudo -n mnexec -a "$probe_pid" true >/dev/null 2>&1; then
    say OK "sudo mnexec tanpa password"
  else
    say XX "sudo mnexec butuh password -> jalankan 'make sudo-trust' (sekali)"
  fi

  if pgrep -f 'gen_normal.sh|gen_mixed.sh|gen_icmp_flood|gen_syn_flood|gen_portscan' >/dev/null 2>&1; then
    say XX "skrip trafik lain masih berjalan - hentikan dulu"
  else
    say OK "tidak ada skrip trafik yang berjalan"
  fi

  return $ok
}

# --------------------------------------------------------------------------- #
# Siklus collector
# --------------------------------------------------------------------------- #
start_collector() { # <session_id> <label> [argumen tambahan ml.collect_dataset ...]
  local sid="$1" label="$2"; shift 2
  log "[*] Collector ${sid} (label=${label}) dimulai ..."
  "$PY" -m ml.collect_dataset --session-id "$sid" --label "$label" "$@" &
  COLL_PID=$!
  sleep 1
  kill -0 "$COLL_PID" 2>/dev/null || { COLL_PID=""; die "Collector ${sid} gagal start (cek .venv & konfigurasi)."; }
}

stop_collector() { # beri waktu flush, lalu akhiri dengan SIGINT (ditangani collector)
  [ -n "$COLL_PID" ] || return 0
  sleep 3                      # tangkap sisa flow yang baru berubah
  if kill -0 "$COLL_PID" 2>/dev/null; then
    kill -INT "$COLL_PID" 2>/dev/null
    for _ in $(seq 1 30); do
      kill -0 "$COLL_PID" 2>/dev/null || break
      sleep 1
    done
    kill -TERM "$COLL_PID" 2>/dev/null
  fi
  wait "$COLL_PID" 2>/dev/null
  COLL_PID=""
  log "[+] Collector selesai."
}

wait_traffic() { # <pid> [deskripsi]
  local pid="$1" desc="${2:-generator}"
  if ! wait "$pid"; then
    warn "${desc} keluar dengan status tidak nol (mungkin dihentikan dini)."
  fi
}

# --------------------------------------------------------------------------- #
# Fase a - latih: HANYA trafik normal
# --------------------------------------------------------------------------- #
phase_train() {
  log ""
  log "================ FASE A: LATIH (${TRAIN_SESSION}) ================"
  log "Target ${TRAIN_ROWS} baris normal selama maks ${TRAIN_DUR}s."
  log "PASTIKAN TIDAK ADA SERANGAN pada fase ini."
  start_collector "$TRAIN_SESSION" normal --max-rows "$TRAIN_ROWS" --duration "$TRAIN_DUR"
  ./traffic/gen_normal.sh "$TRAIN_DUR" & local traffic=$!
  wait_traffic "$traffic" "gen_normal.sh"
  stop_collector
}

# --------------------------------------------------------------------------- #
# Fase b - validasi: campuran, label otomatis dari data/attack_windows.csv
# --------------------------------------------------------------------------- #
phase_val() {
  log ""
  log "================ FASE B: VALIDASI (${VAL_SESSION}) ================"
  start_collector "$VAL_SESSION" auto --duration "$VAL_DUR"
  SESSION_ID="$VAL_SESSION" ./traffic/gen_mixed.sh "$MIX_ATK"; local rc=$?
  [ $rc -ne 0 ] && warn "gen_mixed.sh status ${rc}."
  stop_collector
}

# --------------------------------------------------------------------------- #
# Fase c - uji: satu sesi per skenario
# --------------------------------------------------------------------------- #
phase_test_normal() {
  local sid="test-normal-01"
  log ""
  log "================ FASE C: UJI ${sid} ================"
  start_collector "$sid" normal --duration "$TEST_NORMAL_DUR"
  ./traffic/gen_normal.sh "$TEST_NORMAL_DUR" & local traffic=$!
  wait_traffic "$traffic" "gen_normal.sh"
  stop_collector
}

phase_test_atk() { # <nama_skenario> <skrip_serangan>
  local name="$1" script="$2" sid="test-${1}-01"
  log ""
  log "================ FASE C: UJI ${sid} (${name}) ================"
  start_collector "$sid" auto --duration "$TEST_ATK_COLLECT"
  ./traffic/gen_normal.sh "$TEST_ATK_COLLECT" & local normal_pid=$!
  sleep "$TEST_ATK_DELAY"
  if SESSION_ID="$sid" "./traffic/${script}.sh" "$TEST_ATK_LEN"; then
    log "[+] Serangan ${name} selesai."
  else
    warn "Serangan ${name} status tidak nol."
  fi
  wait_traffic "$normal_pid" "gen_normal.sh"
  stop_collector
}

phase_test_mixed() {
  local sid="test-mixed-01"
  log ""
  log "================ FASE C: UJI ${sid} ================"
  start_collector "$sid" auto --duration "$TEST_MIXED_DUR"
  SESSION_ID="$sid" ./traffic/gen_mixed.sh "$MIX_ATK"; local rc=$?
  [ $rc -ne 0 ] && warn "gen_mixed.sh status ${rc}."
  stop_collector
}

# --------------------------------------------------------------------------- #
# Ringkasan
# --------------------------------------------------------------------------- #
summary() {
  log ""
  log "================ RINGKASAN DATASET ================"
  "$PY" - "$DATASET" "$WINDOWS" <<'PY'
import csv, sys, collections, pathlib
dataset, windows = sys.argv[1], sys.argv[2]

if not pathlib.Path(dataset).exists():
    print(f"[!] Belum ada dataset di {dataset}")
    raise SystemExit(0)

per = collections.defaultdict(collections.Counter)
total = 0
with open(dataset, newline="", encoding="utf-8") as fh:
    for r in csv.DictReader(fh):
        per[r["session_id"]][r["label"]] += 1
        total += 1

def role(sid):
    return next((k for k in ("train", "val", "test") if sid.startswith(k)), "?")

print(f"Dataset : {dataset}  ({total} baris)")
print(f"{'session_id':<22} {'peran':<6} {'normal':>8} {'anomaly':>8} {'total':>8}")
for sid in sorted(per):
    c = per[sid]
    print(f"{sid:<22} {role(sid):<6} {c['normal']:>8} {c['anomaly']:>8} {sum(c.values()):>8}")

agg = collections.Counter()
for c in per.values():
    agg.update(c)
print(f"{'TOTAL':<22} {'':<6} {agg['normal']:>8} {agg['anomaly']:>8} {total:>8}")

tr = [s for s in per if s.startswith("train")]
va = [s for s in per if s.startswith("val")]
te = [s for s in per if s.startswith("test")]
print()
print(f"Sesi latih  : {len(tr)} | validasi: {len(va)} | uji: {len(te)}")
bad = [s for s in tr if per[s]["anomaly"]]
if bad:
    print(f"[!] Fase latih terkontaminasi anomali pada: {bad}")
if not (tr and va and te):
    print("[!] Fase train/val/test belum lengkap -> make train akan ditolak.")

if pathlib.Path(windows).exists():
    rows = list(csv.DictReader(open(windows, newline="", encoding="utf-8")))
    print(f"\nJendela serangan ({windows}): {len(rows)} baris")
    for r in rows:
        print(f"  {r['session_id']:<22} {r['scenario']:<14} "
              f"{float(r['end_ts']) - float(r['start_ts']):.1f}s")
else:
    print(f"\n[!] Belum ada {windows}")
PY
}

# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #
PHASE="${1:-}"
case "$PHASE" in
  check)
    log "=== Pra-pemeriksaan ==="
    check || die "Pra-pemeriksaan belum lengkap."
    log "[+] Semua prasyarat terpenuhi."
    ;;
  summary)
    summary
    ;;
  train|val|test|all)
    log "=== Pra-pemeriksaan ==="
    check || die "Pra-pemeriksaan gagal. Perbaiki dulu (lihat pesan [!] di atas)."
    log "[+] Prasyarat lengkap."
    case "$PHASE" in
      train) phase_train ;;
      val)   phase_val ;;
      test)  phase_test_normal; phase_test_atk icmp gen_icmp_flood; \
             phase_test_atk syn gen_syn_flood; phase_test_atk scan gen_portscan; \
             phase_test_mixed ;;
      all)   phase_train; phase_val; phase_test_normal; \
             phase_test_atk icmp gen_icmp_flood; phase_test_atk syn gen_syn_flood; \
             phase_test_atk scan gen_portscan; phase_test_mixed ;;
    esac
    summary
    log "[+] Fase '${PHASE}' selesai. Langkah berikutnya: make train"
    ;;
  *)
    sed -n '3,23p' "$0" | sed 's/^# \{0,1\}//'
    exit 1
    ;;
esac
