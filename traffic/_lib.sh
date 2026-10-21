#!/usr/bin/env bash
# Fungsi bersama untuk skrip trafik. Di-source oleh skrip lain.
# Prasyarat: Mininet sedang berjalan (host h1..h4 ada) dan `mnexec` terpasang.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WINDOWS_CSV="${WINDOWS_CSV:-${ROOT_DIR}/data/attack_windows.csv}"
TARGET_IP="${TARGET_IP:-10.0.0.3}"

require_session() {
  [ -n "${SESSION_ID:-}" ] || { echo "Set SESSION_ID dulu, mis.: SESSION_ID=test-icmp-01 $0" >&2; exit 1; }
}

# hexec <host> <perintah...> : jalankan perintah di namespace host Mininet
hexec() {
  local host="$1"; shift
  local pid
  pid="$(pgrep -f "mininet:${host}\$" | head -n1 || true)"
  [ -n "$pid" ] || { echo "Host ${host} tidak ditemukan. Mininet berjalan?" >&2; return 1; }
  sudo mnexec -a "$pid" "$@"
}

now() { date +%s.%N; }

# Interpreteur Python untuk operasi berkas (venv bila ada, kalau tidak python3)
PY_BIN="${PY_BIN:-${ROOT_DIR}/.venv/bin/python}"
[ -x "$PY_BIN" ] || PY_BIN="$(command -v python3 || true)"

# log_window <skenario> <start_ts> <end_ts> : tambahkan baris ke attack_windows.csv
log_window() {
  mkdir -p "$(dirname "$WINDOWS_CSV")"
  [ -s "$WINDOWS_CSV" ] || echo "session_id,scenario,start_ts,end_ts" > "$WINDOWS_CSV"
  echo "${SESSION_ID},$1,$2,$3" >> "$WINDOWS_CSV"
}

# log_window_open <skenario> <start_ts> <durasi_detik>
# Daftarkan jendela SEBELUM serangan berjalan, dengan end sementara
# start + durasi. Collector yang poll di tengah serangan harus sudah melihat
# jendela ini: flow port-scan berumur pendek (1 paket) dan tidak pernah ditulis
# ulang, sehingga bila jendela baru muncul setelah serangan selesai, barisnya
# terlanjur berlabel `normal`.
log_window_open() {
  [ -n "$PY_BIN" ] || { echo "[!] log_window_open: python3 tidak ada" >&2; return 1; }
  mkdir -p "$(dirname "$WINDOWS_CSV")"
  [ -s "$WINDOWS_CSV" ] || echo "session_id,scenario,start_ts,end_ts" > "$WINDOWS_CSV"
  # end sementara = start + durasi (timestamp absolut, bukan durasi mentah)
  "$PY_BIN" - "$WINDOWS_CSV" "$SESSION_ID" "$1" "$2" "$3" <<'PY'
import csv, sys

path, sid, scn, start, dur = sys.argv[1:6]
end = f"{float(start) + float(dur):.6f}"
with open(path, "a", newline="", encoding="utf-8") as fh:
    csv.writer(fh).writerow([sid, scn, start, end])
PY
}

# log_window_close <skenario> <start_ts> <end_ts>
# Perbarui end_ts baris jendela tersebut dengan waktu sebenarnya (dipanggil
# setelah serangan). End sementara tadi bisa melebihi durasi nyata.
log_window_close() {
  [ -n "$PY_BIN" ] || { echo "[!] log_window_close: python3 tidak ada" >&2; return 1; }
  "$PY_BIN" - "$WINDOWS_CSV" "$SESSION_ID" "$1" "$2" "$3" <<'PY'
import csv, sys

path, sid, scn, start, end = sys.argv[1:6]
with open(path, newline="", encoding="utf-8") as fh:
    rows = list(csv.reader(fh))
hit = 0
for r in rows:
    if len(r) == 4 and r[0] == sid and r[1] == scn and r[2] == start:
        r[3] = end
        hit += 1
with open(path, "w", newline="", encoding="utf-8") as fh:
    csv.writer(fh).writerows(rows)
if not hit:
    sys.stderr.write(f"[!] jendela {sid}/{scn}@{start} tidak ditemukan untuk diperbarui\n")
PY
}

# run_attack <skenario> <durasi_detik> <host> <perintah...>
run_attack() {
  require_session
  local scenario="$1" duration="$2" host="$3"; shift 3
  echo "[*] ${scenario}: ${duration}s dari ${host} (sesi ${SESSION_ID})"
  local start end; start="$(now)"
  log_window_open "$scenario" "$start" "$duration"
  hexec "$host" timeout "$duration" "$@" > /dev/null 2>&1 || true
  end="$(now)"
  log_window_close "$scenario" "$start" "$end"
  echo "[+] ${scenario} selesai, jendela tercatat di ${WINDOWS_CSV}"
}
