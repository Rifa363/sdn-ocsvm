#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# status.sh - diagnosa cepat "dashboard kosong" (ONOS & Grafana)
#
# Memeriksa rantai data dari ujung ke ujung dan menunjukkan titik yang putus:
#
#   ONOS REST -> Mininet -> ml.ml_onos -> Alloy -> Loki -> Grafana
#
# Tiap baris dicetak [OK] (berjalan/terisi) atau [XX] (mati/kosong), disertai
# perbaikan singkat. Exit 0 hanya bila SEMUA pemeriksaan lulus.
#
# Pemakaian:
#   ./tools/status.sh        # atau: make status
# -----------------------------------------------------------------------------
set -uo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

ONOS_URL="${ONOS_URL:-http://localhost:8181}"
ONOS_USER="${ONOS_USER:-onos}"
ONOS_PASSWORD="${ONOS_PASSWORD:-rocks}"
GRAFANA_URL="${GRAFANA_URL:-http://localhost:3000}"
LOKI_URL="${LOKI_URL:-http://localhost:3100}"
JOB="${SDN_JOB:-sdn_ocsvm}"

FAIL=0
ok()   { printf '    [OK] %s%s\n' "$1" "${2:+ -> $2}"; }
bad()  { printf '    [XX] %s%s\n' "$1" "${2:+ -> $2}"; FAIL=1; }
info() { printf '\n[*] %s\n' "$1"; }

http_code() { curl -s -o /dev/null -m 5 -w '%{http_code}' "$@" 2>/dev/null || echo 000; }

# --------------------------------------------------------------------------- #
info "Stack SIEM (Loki / Alloy / Grafana)"
up="$(docker compose ps --format '{{.Name}} {{.Status}}' 2>/dev/null | grep -c '^.* Up ')"
if [ "$up" -ge 3 ]; then
  ok "tiga container Up" "docker compose ps"
else
  bad "container SIEM tidak lengkap ($up/3)" "jalankan: make up"
fi

[ "$(http_code "$LOKI_URL/ready" )" = "200" ] && ok "Loki siap menerima query" \
  || bad "Loki tidak siap" "$LOKI_URL/ready"
[ "$(http_code "$GRAFANA_URL/api/health")" = "200" ] && ok "Grafana hidup" \
  || bad "Grafana tidak hidup" "make up"
# Port push Alloy (9999) dicek langsung karena tidak menjawab GET.
if timeout 2 bash -c ":</dev/tcp/127.0.0.1/9999" 2>/dev/null; then
  ok "Alloy menerima push (port 9999)"
else
  bad "Alloy port 9999 tertutup" "make up"
fi

# --------------------------------------------------------------------------- #
info "Control plane (ONOS)"
code="$(http_code -u "$ONOS_USER:$ONOS_PASSWORD" "$ONOS_URL/onos/v1/applications")"
if [ "$code" = "200" ]; then
  ok "ONOS REST hidup" "$ONOS_URL"
else
  bad "ONOS tidak merespons (HTTP $code)" \
      "cd onos && JAVA_OPTS='-Xms1g -Xmx3g' bin/onos-service start"
fi

if [ "$code" = "200" ]; then
  for app in org.onosproject.openflow org.onosproject.proxyarp org.onosproject.fwd \
             org.onosproject.lldpprovider org.onosproject.hostprovider; do
    st="$(curl -s -m 5 -u "$ONOS_USER:$ONOS_PASSWORD" "$ONOS_URL/onos/v1/applications/$app" \
          | sed -n 's/.*"state"[[:space:]]*:[[:space:]]*"\([A-Z]*\)".*/\1/p')"
    [ "$st" = "ACTIVE" ] && ok "aplikasi $app" || \
      bad "aplikasi $app = ${st:-TIDAK ADA}" "make onos-setup"
  done

  cfg="$(curl -s -m 5 -u "$ONOS_USER:$ONOS_PASSWORD" \
        "$ONOS_URL/onos/v1/configuration/org.onosproject.fwd.ReactiveForwarding")"
  if printf '%s' "$cfg" | grep -q '"matchTcpUdpPorts":"true"'; then
    ok "matchTcpUdpPorts = true (kolom src_port/dst_port terpetakan)"
  else
    bad "matchTcpUdpPorts bukan true" "make onos-setup"
  fi

  # grep -o | wc -l: JSON ONOS berupa satu baris, jadi hitung kemunculan, bukan baris.
  ndev="$(curl -s -m 5 -u "$ONOS_USER:$ONOS_PASSWORD" "$ONOS_URL/onos/v1/devices" | grep -o '"id"' | wc -l)"
  nhost="$(curl -s -m 5 -u "$ONOS_USER:$ONOS_PASSWORD" "$ONOS_URL/onos/v1/hosts" | grep -o '"id"' | wc -l)"
  nflow="$(curl -s -m 5 -u "$ONOS_USER:$ONOS_PASSWORD" "$ONOS_URL/onos/v1/flows" | grep -o '"appId"' | wc -l)"
  [ "$ndev" -ge 2 ] && ok "switch terdaftar" "$ndev/2" || \
    bad "switch terdaftar $ndev/2" "make topo (butuh Mininet + ONOS)"
  [ "$nhost" -ge 4 ] && ok "host terdeteksi" "$nhost/4" || \
    bad "host terdeteksi $nhost/4" "proxyarp aktif? -> make onos-setup"
  [ "$nflow" -ge 1 ] && ok "flow rule ada" "$nflow" || \
    bad "tidak ada flow rule" "butuh trafik: make topo lalu jalankan traffic/*.sh"
fi

# --------------------------------------------------------------------------- #
info "Data plane (Mininet)"
if pgrep -f 'mininet:h1$' >/dev/null 2>&1; then
  ok "host Mininet berjalan"
else
  bad "Mininet belum jalan" "make topo (biarkan CLI terbuka)"
fi

# --------------------------------------------------------------------------- #
info "Layanan deteksi (ml.ml_onos)"
if pgrep -f 'ml\.ml_onos' >/dev/null 2>&1; then
  ok "proses deteksi berjalan"
else
  bad "proses deteksi mati" "make detect"
fi

# --------------------------------------------------------------------------- #
info "Data terlihat di Loki / Grafana"
now="$(date +%s)"
lines="$(curl -s -m 8 --get --data-urlencode "query=sum(count_over_time({job=\"$JOB\"}[15m]))" \
         "$LOKI_URL/loki/api/v1/query" \
         | sed -n 's/.*"value":\[[^,]*,"\([0-9.]*\)"\].*/\1/p' | cut -d. -f1)"
if [ -n "${lines:-}" ] && [ "$lines" -gt 0 ]; then
  ok "entri job=$JOB dalam 15 menit terakhir" "$lines baris"
else
  bad "Loki tidak menerima data job=$JOB (15 menit terakhir kosong)" \
      "jalankan: make detect + traffic/*.sh (dan pastikan ONOS & Mininet di atas [OK])"
fi

ds="$(curl -s -m 5 -u admin:admin "$GRAFANA_URL/api/datasources/uid/loki/health" | grep -c OK)"
[ "$ds" -ge 1 ] && ok "datasource Loki di Grafana sehat" || \
  bad "datasource Loki bermasalah" "docker compose up -d --force-recreate grafana"

db="$(curl -s -m 5 -u admin:admin "$GRAFANA_URL/api/search?type=dash-db" | grep -c 'sdn-ocsvm')"
[ "$db" -ge 1 ] && ok "dashboard 'SDN OC-SVM' terprovision" \
  || bad "dashboard tidak ditemukan" "periksa grafana/provisioning/dashboards"

# --------------------------------------------------------------------------- #
echo
if [ "$FAIL" -eq 0 ]; then
  echo "[+] Seluruh pemeriksaan lulus. Dashboard ONOS & Grafana seharusnya menampilkan data."
else
  echo "[!] Ada pemeriksaan [XX] - perbaiki berurutan dari atas ke bawah (lihat PANDUAN.md §7)."
fi
exit "$FAIL"
