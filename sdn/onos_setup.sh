#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# onos_setup.sh - menyiapkan control plane ONOS untuk purwarupa (Bagian IV.2)
#
# Tugas skrip ini:
#   1. menunggu REST API ONOS siap;
#   2. mengaktifkan aplikasi yang dibutuhkan pipeline deteksi:
#        org.onosproject.openflow     -> menerima koneksi OpenFlow 1.3 (s1, s2)
#        org.onosproject.proxyarp     -> menjawab ARP agar host bisa saling
#                                        menemukan (tanpa ini `pingall` gagal)
#        org.onosproject.fwd          -> reactive forwarding, sumber flow rule
#        org.onosproject.lldpprovider -> penemuan link antar switch
#        org.onosproject.hostprovider -> registrasi lokasi host
#   3. menyetel ReactiveForwarding agar flow rule MEMETAKAN port TCP/UDP
#      (matchTcpUdpPorts=true) - prasyarat fitur src_port/dst_port (AC-2);
#   4. menyetel flowTimeout (memengaruhi kolom duration_sec, README bag. 7);
#   5. memverifikasi hasilnya.
#
# Semua langkah idempotent; jalankan ulang setiap ONOS dinyalakan.
#
# Pemakaian:
#   ./sdn/onos_setup.sh
#   FLOW_TIMEOUT=30 ./sdn/onos_setup.sh
#   ONOS_URL=http://localhost:8181 ONOS_USER=onos ONOS_PASSWORD=rocks ./sdn/onos_setup.sh
# -----------------------------------------------------------------------------
set -euo pipefail

ONOS_URL="${ONOS_URL:-http://localhost:8181}"
ONOS_USER="${ONOS_USER:-onos}"
ONOS_PASSWORD="${ONOS_PASSWORD:-rocks}"
FLOW_TIMEOUT="${FLOW_TIMEOUT:-10}"
WAIT_S="${ONOS_WAIT_S:-180}"

APPS=(
  org.onosproject.openflow
  org.onosproject.proxyarp
  org.onosproject.fwd
  org.onosproject.lldpprovider
  org.onosproject.hostprovider
)

CFG_PID="org.onosproject.fwd.ReactiveForwarding"
AUTH=(-u "${ONOS_USER}:${ONOS_PASSWORD}")

log()  { printf '%s\n' "$*"; }
die()  { printf '[!] %s\n' "$*" >&2; exit 1; }

api() {
  # api <METHOD> <path> [json-body] -> body di stdout, HTTP code di echo stderr-scope
  local method="$1" path="$2" body="${3:-}"
  local args=("${AUTH[@]}" -sS -m 15 -X "$method" -o /dev/stdout -w '\n%{http_code}' "$ONOS_URL$path")
  if [ -n "$body" ]; then
    args+=(-H 'Content-Type: application/json' -d "$body")
  fi
  curl "${args[@]}" 2>/dev/null
}

# Ambil kode HTTP dari hasil api(): dipisah newline terakhir.
http_code() { printf '%s' "$1" | tail -n1; }
http_body() { printf '%s' "$1" | sed '$d'; }

# --------------------------------------------------------------------------- #
# 1. Tunggu ONOS
# --------------------------------------------------------------------------- #
log "[*] Menunggu REST API ONOS di ${ONOS_URL} (maks ${WAIT_S}s) ..."
deadline=$(( $(date +%s) + WAIT_S ))
until resp=$(api GET /onos/v1/applications) && [ "$(http_code "$resp")" = "200" ]; do
  [ "$(date +%s)" -ge "$deadline" ] && die "ONOS tidak siap dalam ${WAIT_S}s. Jalankan 'bin/onos-service start' dulu."
  sleep 2
done
log "[+] ONOS siap."

# --------------------------------------------------------------------------- #
# 2. Aktifkan aplikasi
# --------------------------------------------------------------------------- #
for app in "${APPS[@]}"; do
  state=$(http_body "$(api GET "/onos/v1/applications/${app}")" | sed -n 's/.*"state"[[:space:]]*:[[:space:]]*"\([A-Z]*\)".*/\1/p')
  if [ "$state" = "ACTIVE" ]; then
    log "[+] ${app} sudah ACTIVE."
    continue
  fi
  log "[*] Mengaktifkan ${app} (status: ${state:-UNKNOWN}) ..."
  code=$(http_code "$(api POST "/onos/v1/applications/${app}/active" '{}')")
  if [ "$code" != "200" ]; then
    die "Gagal mengaktifkan ${app} (HTTP ${code})."
  fi
  # Tunggu bundle benar-benar aktif
  for _ in $(seq 1 30); do
    state=$(http_body "$(api GET "/onos/v1/applications/${app}")" | sed -n 's/.*"state"[[:space:]]*:[[:space:]]*"\([A-Z]*\)".*/\1/p')
    [ "$state" = "ACTIVE" ] && break
    sleep 1
  done
  [ "$state" = "ACTIVE" ] || die "${app} gagal mencapai ACTIVE (terakhir: ${state})."
  log "[+] ${app} ACTIVE."
done

# --------------------------------------------------------------------------- #
# 3-4. Konfigurasi ReactiveForwarding
# --------------------------------------------------------------------------- #
# matchTcpUdpPorts=true -> kolom src_port/dst_port ikut dipetakan pada flow rule.
# Tanpa ini kedua kolom selalu 0 (selain flow ICMP) dan fitur OC-SVM kehilangan
# 2 dari 5 dimensinya.
payload=$(printf '{"matchTcpUdpPorts":"true","matchIpv4Address":"true","flowTimeout":"%s"}' "$FLOW_TIMEOUT")
code=$(http_code "$(api POST "/onos/v1/configuration/${CFG_PID}" "$payload")")
[ "$code" = "200" ] || die "Gagal menyetel konfigurasi ${CFG_PID} (HTTP ${code})."
log "[+] Konfigurasi ${CFG_PID} ditulis (flowTimeout=${FLOW_TIMEOUT})."

# --------------------------------------------------------------------------- #
# 5. Verifikasi
# --------------------------------------------------------------------------- #
cfg=$(http_body "$(api GET "/onos/v1/configuration/${CFG_PID}")")
get() { printf '%s' "$cfg" | tr ',' '\n' | sed -n "s/.*\"$1\":\"\\([^\"]*\\)\".*/\\1/p" | head -n1; }

ok=0
check() { # check <deskripsi> <aktual> <diharapkan>
  if [ "$2" = "$3" ]; then log "    [+] $1 = $2"; else log "    [!] $1 = '${2}' (diharapkan '$3')"; ok=1; fi
}

log "[*] Verifikasi ${CFG_PID}:"
check "matchTcpUdpPorts" "$(get matchTcpUdpPorts)" "true"
check "matchIpv4Address" "$(get matchIpv4Address)" "true"
check "flowTimeout"      "$(get flowTimeout)"      "$FLOW_TIMEOUT"

log "[*] Status aplikasi:"
for app in "${APPS[@]}"; do
  state=$(http_body "$(api GET "/onos/v1/applications/${app}")" | sed -n 's/.*"state"[[:space:]]*:[[:space:]]*"\([A-Z]*\)".*/\1/p')
  printf '    [%s] %s\n' "$([ "$state" = "ACTIVE" ] && echo OK || echo XX)" "$app -> $state"
  [ "$state" = "ACTIVE" ] || ok=1
done

if [ "$ok" -ne 0 ]; then
  die "Verifikasi belum lengkap. Ulangi setelah ONOS selesai boot."
fi

log "[+] Control plane siap. Lanjutkan dengan 'make topo'."
