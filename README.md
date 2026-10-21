# Deteksi Anomali SDN berbasis One-Class SVM dan Grafana Loki Stack

> **Mulai dari sini:** [`PANDUAN.md`](PANDUAN.md) — runbook langkah-demi-langkah
> (menyalakan, verifikasi, pengumpulan data, evaluasi, troubleshooting).
> Dokumen ini adalah rujukan teknis lengkapnya.

Purwarupa skripsi: ONOS 2.7.0 + Mininet (control/data plane) -> `ml_onos.py`
(OC-SVM, security plane) -> Grafana Alloy -> Loki -> Grafana.

```
Mininet/OVS --OpenFlow:6653--> ONOS --REST :8181/onos/v1/flows--> ml_onos.py
                                                   |  Loki Push API
                                          Alloy :9999 -> Loki :3100 -> Grafana :3000
```

## 1. Prasyarat (Ubuntu 22.04)

```bash
sudo apt update
sudo apt install -y openjdk-11-jdk mininet openvswitch-switch iperf3 hping3 \
  python3-venv python3-pip curl jq docker.io docker-compose-v2
make venv                      # virtualenv + requirements.txt
```
ONOS 2.7.0 dipasang manual (tarball) dan dijalankan dengan `bin/onos-service start`.
Skrip Mininet memakai Python sistem (`python3-mininet`); skrip `ml/` memakai `.venv`.

`.venv` **wajib Python 3.9-3.12** (numpy 1.26 / pandas 2.1 / scikit-learn 1.4 tidak
punya wheel untuk versi lebih baru). `make venv` otomatis memilih `python3.12`;
bila tidak ada, tentukan sendiri: `make venv PYTHON=/usr/bin/python3.12`.

## 2. Menjalankan

| Terminal | Perintah |
| --- | --- |
| 1 SIEM | `make up` lalu buka Grafana `http://localhost:3000` (admin/admin) |
| 2 ONOS | `bin/onos-service start` (di folder ONOS), lalu `make onos-setup` |
| 3 Mininet | `make topo` -> di CLI: `pingall` |

Topologi (`sdn/topo_sdn.py`, OpenFlow 1.3 ke `tcp:127.0.0.1:6653`):

```
h1 10.0.0.1 ─┐
h2 10.0.0.2 ─┼── s1 ── s2 ── h3 10.0.0.3   (target, server iperf3)
h4 10.0.0.4 ─┘
```

`make onos-setup` **wajib dijalankan tiap ONOS dinyalakan**: skrip itu
mengaktifkan `org.onosproject.proxyarp` (tanpanya ARP tak terjawab sehingga
`pingall` gagal) dan menyetel `matchTcpUdpPorts=true` pada ReactiveForwarding
(prasyarat kolom `src_port`/`dst_port`).

Verifikasi lengkap tanpa CLI interaktif:

```bash
make topo-test     # exit 0 hanya bila SEMUA lulus:
                    # pingall putaran-2 0%, devices 2, link >=1, host 4,
                    # dan AC-2: flow rule memuat TCP_SRC/TCP_DST != 0
```

Verifikasi AC-2 (port harus terisi untuk trafik TCP):
```bash
mininet> h3 iperf3 -s -D
mininet> h1 iperf3 -c 10.0.0.3 -n 500K
curl -s -u onos:rocks localhost:8181/onos/v1/flows | jq '.flows[].selector.criteria[] | select(.type|test("TCP"))'
```

## 3. Fase pengumpulan data

Penamaan `session_id` menentukan peran sesi: awalan `train` (latih, hanya normal),
`val` (validasi, campuran), `test` (uji). Sesi latih, validasi, dan uji **harus berbeda**.

**Jalur otomatis** (disarankan; pra-pemeriksaan, orkestrasi, dan ringkasan dibuat skrip):

```bash
make sudo-trust     # sekali saja: izinkan `sudo mnexec` tanpa password
make collect-check  # pastikan ONOS, Mininet, dan sudo siap
make collect-train  # fase a  (bisa juga: collect-val | collect-test | collect)
make collect-summary
```

`make collect` menjalankan fase a -> b -> c penuh. Durasi dioverride lewat
lingkungan, mis. `TRAIN_ROWS=12000 TRAIN_DUR=5400 make collect-train`.
Bila prasyarat belum terpenuhi skrip berhenti lebih dulu dan menyebut apa yang
kurang. Ringkasan `collect-summary` juga memeriksa kontaminasi sesi latih.

<details><summary>Padanan manual (untuk referensi / pelaporan Bagian IV)</summary>

```bash
# (a) Latih: trafik normal saja, target ~8.000 baris
.venv/bin/python -m ml.collect_dataset --session-id train-01 --label normal --max-rows 8000 &
./traffic/gen_normal.sh 3600

# (b) Validasi: campuran, label otomatis dari data/attack_windows.csv
.venv/bin/python -m ml.collect_dataset --session-id val-01 --label auto --duration 400 &
SESSION_ID=val-01 ./traffic/gen_mixed.sh 45

# (c) Uji: satu sesi per skenario
.venv/bin/python -m ml.collect_dataset --session-id test-normal-01 --label normal --duration 300 &
./traffic/gen_normal.sh 300

for s in icmp:gen_icmp_flood syn:gen_syn_flood scan:gen_portscan; do
  .venv/bin/python -m ml.collect_dataset --session-id test-${s%%:*}-01 --label auto --duration 180 &
  ./traffic/gen_normal.sh 180 &
  sleep 30; SESSION_ID=test-${s%%:*}-01 ./traffic/${s##*:}.sh 60; wait
done

.venv/bin/python -m ml.collect_dataset --session-id test-mixed-01 --label auto --duration 400 &
SESSION_ID=test-mixed-01 ./traffic/gen_mixed.sh 45
```
</details>

Jangan menjalankan serangan saat mengumpulkan sesi `train` (kontaminasi data latih).

Aturan pelabelan otomatis: `anomaly` bila flow berada di dalam jendela serangan sesi yang sama
**dan** melibatkan penyerang (h4, baik sebagai sumber maupun tujuan balasan) atau alamat di luar
10.0.0.0/24 (hasil `--rand-source`). Trafik h1/h2 selama serangan tetap `normal`.

## 4. Pelatihan, evaluasi, deteksi

```bash
make train      # models/*.pkl, models/meta.json, reports/grid_search.csv
make evaluate   # reports/results.csv, latency.csv, confusion_*.png + ringkasan AC-4/AC-5
make detect     # ml_onos.py real-time -> Alloy -> Loki -> Grafana
# Demo: serang dari h4 (SESSION_ID bebas) dan amati panel "Status klasifikasi" di Grafana
SESSION_ID=demo ./traffic/gen_icmp_flood.sh 30
```
`python -m ml.ml_onos --dry-run` menjalankan inferensi tanpa push ke Alloy.

## 5. Konfigurasi

Semua parameter ada di `config/config.yaml` (URL ONOS, interval polling, grid nu/gamma, prefiks sesi,
ambang penerimaan). `evaluation.positive_class` memilih konvensi confusion matrix:
`anomaly` (konvensi keamanan, bawaan) atau `normal` (definisi Sub-bab 2.7.1 skripsi saat ini).
Tentukan satu konvensi dan samakan dengan teks Bab II.

## 6. Pengujian kode tanpa testbed

```bash
make test        # pytest: parsing flow, dedup, payload Loki, pelabelan, metrik
make synthetic   # dataset sintetis -> uji alur train/evaluate
.venv/bin/python -m ml.train --dataset data/synthetic.csv
```
**Data sintetis bukan data penelitian.** Angka pada Tabel 4.5, 4.8, dan 4.9 skripsi hanya boleh berasal
dari `reports/grid_search.csv` dan `reports/results.csv` hasil sesi nyata di testbed.

## 7. Catatan teknis

- `src_port`/`dst_port` hanya terisi jika `fwd` dikonfigurasi dengan `matchTcpUdpPorts=true` (dilakukan `sdn/onos_setup.sh`). Flow ICMP selalu berport 0.
- Statistik flow ONOS kumulatif; `ml_onos.py` dan kolektor hanya memproses flow yang jumlah paketnya berubah sejak polling sebelumnya (`FlowDeduper`).
- `flowTimeout` ONOS (bawaan 10 detik, ubah lewat `FLOW_TIMEOUT=... make onos-setup`) memengaruhi nilai `duration_sec` dan jumlah flow yang terlihat.
- Satu paket serangan `--rand-source` membuat banyak flow baru; pantau memori ONOS (`JAVA_OPTS=-Xms1g -Xmx3g`).
- Data latih harus memuat transfer **besar** (lihat sesi `train-02`: 2 klien × 800 Mbps, counter hingga ratusan ribu paket). Tanpanya OC-SVM menganggap flow iperf raksasa itu anomali — FPR sesi port_scan sempat 9,1% sebelum `train-02` dikumpulkan.
- `labeling.grace_s` di config = **30 detik** (bukan 10): counter flow ONOS terbaca terlambat hingga ±25 s saat burst, sehingga grace yang terlalu sempit membuat flow serangan salah berlabel `normal`. Alasan pengukuran lengkap di PANDUAN §5.
- Ekspor dari Loki via API dibatasi 5.000 entri per kueri; kolektor menulis CSV langsung sehingga tidak bergantung pada ekspor.
- Kredensial `onos/rocks` hanya untuk lab terisolasi. Override lewat `ONOS_USER`/`ONOS_PASSWORD`.
