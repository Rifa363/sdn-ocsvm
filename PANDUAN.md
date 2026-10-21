# PANDUAN OPERASIONAL

Purwarupa skripsi — **Penerapan Algoritma OC-SVM Berbasis SIEM untuk Deteksi
Anomali pada Arsitektur SDN**

Dokumen ini adalah *runbook* harian: urutan perintah, titik verifikasi, dan
troubleshooting. Rujukan teknis lengkap tetap di [`README.md`](README.md);
jangan menyalin angka dari keduanya bila bertentangan — **README menang**.

---

## 0. Aturan emas

```bash
cd ~/sdn-ocsvm     # SEMUA perintah `make` dijalankan dari ROOT repo ini
```

Folder `~/sdn-ocsvm/onos/` **tidak punya `Makefile`**. Bila Anda berada di sana,
`make` akan menjawab:

```
make: *** No rule to make target 'topo-test'.  Stop.
```

Cek cepat posisi: `make help` harus menampilkan daftar target.

### Peta direktori

| Path | Isi |
|---|---|
| `config/config.yaml` | seluruh parameter (URL, grid nu/gamma, ambang AC) |
| `sdn/topo_sdn.py` | topologi Mininet (2 switch, 4 host) |
| `sdn/onos_setup.sh` | aktifkan aplikasi + `matchTcpUdpPorts=true` |
| `ml/` | collect / train / evaluate / ml_onos |
| `traffic/` | generator trafik normal & 3 serangan |
| `tools/collect_all.sh` | orkestrasi pengumpulan data |
| `tools/status.sh` | `make status` — telusuri rantai data bila dashboard kosong |
| `data/`, `models/`, `reports/` | hasil — kosong di awal |
| `grafana/`, `loki/`, `alloy/` | konfigurasi stack SIEM |

### Topologi

```
h1 10.0.0.1 ─┐
h2 10.0.0.2 ─┼── s1 ── s2 ── h3 10.0.0.3   (target, server iperf3)
h4 10.0.0.4 ─┘                                h4 = penyerang
              └── OpenFlow 1.3 → tcp:127.0.0.1:6653 → ONOS
```

---

## 1. Peta port & kredensial

| Layanan | Port | Kredensial |
|---|---|---|
| Grafana | 3000 | `admin` / `admin` |
| Loki | 3100 | — |
| Alloy (Loki Push API) | 9999 | — |
| Alloy UI | 12345 | — |
| ONOS REST | 8181 | `onos` / `rocks` |
| ONOS Karaf SSH | 8101 | — |
| OpenFlow | 6653 | — |

Kredensial `onos/rocks` **hanya untuk lab terisolasi**.

---

## 2. Menyalakan sistem dari nol

> Setelah reboot / `make down`, ikuti urutan ini. Tiap langkah ada alasan —
> jangan dilewat.

### Langkah 1 — Stack SIEM

```bash
cd ~/sdn-ocsvm
make up
```

**Verifikasi:** `docker compose ps` → tiga container `Up`; `make logs` tidak
menunjukkan restart berulang.

### Langkah 2 — ONOS (control plane)

```bash
cd ~/sdn-ocsvm/onos
JAVA_OPTS="-Xms1g -Xmx3g" bin/onos-service start
```

Biarkan terminal ini terbuka (ONOS berjalan di foreground).

> **Bukan error** bila muncul:
> `There is a Root instance already running with name root and pid 9090`
> — artinya ONOS **sudah hidup**. Lanjut ke Langkah 3.

> **Kalau direktori `onos/` kosong** (mis. setelah clone repo): distro ONOS
> sengaja tidak di-version (ratusan MB, arsip unduhan). Unduh ONOS **2.7.0**
> (versi tercatat di `onos/VERSION`) dari arsip resmi Apache, lalu ekstrak ke
> `onos/`:
> ```bash
> cd ~/sdn-ocsvm
> curl -LO https://archive.apache.org/dist/onos/2.7.0/onos-2.7.0.tar.gz
> tar -xzf onos-2.7.0.tar.gz && mv onos-2.7.0/* onos/ && rm onos-2.7.0.tar.gz
> ```

### Langkah 3 — Konfigurasi control plane (**wajib tiap ONOS dinyalakan**)

```bash
cd ~/sdn-ocsvm
make onos-setup
```

Skrip ini dua hal krusial, keduanya **tidak terjadi otomatis**:

1. mengaktifkan `org.onosproject.proxyarp` — tanpanya ARP tak terjawab,
   `pingall` gagal total;
2. menyetel `matchTcpUdpPorts=true` — tanpanya kolom `src_port`/`dst_port`
   selalu `0`, dan OC-SVM kehilangan 2 dari 5 dimensinya.

**Verifikasi:** semua baris harus `[OK]` dan `matchTcpUdpPorts = true`.

Ulangi `make onos-setup` setiap kali ONOS restart.

### Langkah 4 — Izin sudo (sekali seumur instalasi)

```bash
make sudo-trust
```

Diminta password sudo **satu kali**. Ini memasang
`/etc/sudoers.d/mininet-mnexec` yang hanya mengizinkan `mnexec` tanpa password.

> **Kenapa perlu:** `traffic/*.sh` memanggil `sudo mnexec` ratusan kali per sesi.
> Timestamp sudo default cuma 5 menit, sedangkan sesi latih berjalan 1 jam —
> pengumpulan akan mati di tengah jalan tanpa pesan jelas.
>
> Batalkan dengan: `sudo rm /etc/sudoers.d/mininet-mnexec`

### Langkah 5 — Topologi data plane

```bash
make topo          # CLI Mininet interaktif — biarkan terbuka
```

Atau jalankan pemeriksaan kesehatan penuh (tanpa CLI):

```bash
make topo-test     # 4 pemeriksaan, exit 0 hanya bila SEMUA lulus
```

`make topo-test` memeriksa:

| # | Pemeriksaan | Syarat lulus |
|---|---|---|
| 1 | Konektivitas (pingall **2×**) | putaran ke-2 = **0% dropped** |
| 2 | Penemuan topology ONOS | devices ≥ 2, link ≥ 1, host ≥ 4 |
| 3 | **AC-2** pemetaan port (kirim trafik TCP nyata) | ada `TCP_SRC`/`TCP_DST` ≠ 0 |
| 4 | Ringkasan | — |

> **Putaran pertama wajar masih kehilangan paket** — ONOS baru memasang flow
> rule reaktif dan menyelesaikan penemuan ARP. Yang wajib bersih adalah putaran
> kedua. Hasil tiap pemeriksaan dicetak `[OK]`/`[XX]` sehingga penyebab
> kegagalan langsung terlihat, bukan sekadar persentase.

> `make topo-test` akan **mematikan** Mininet yang sedang berjalan di terminal
> lain. Jangan dijalankan saat sesi pengumpulan data aktif.

---

## 3. Verifikasi testbed sebelum data serius

Cara tercepat — satu perintah mengecek seluruh rantai data (stack SIEM, ONOS,
Mininet, layanan deteksi, dan isi Loki):

```bash
make status
```

Pemeriksaan testbed berikut menyangkut data plane secara langsung:

```bash
make topo-test
```

Contoh saat **lulus**:

```
*** [1/4] Konektivitas (pingall dua kali)
    [OK ] AC-1 pingall putaran ke-2 = 0% dropped - putaran-1 25% -> putaran-2 0%
*** [2/4] Penemuan topology ONOS
    [OK ] switch terdaftar di ONOS - 2/2
    [OK ] link s1<->s2 terdeteksi (butuh LLDP) - 1 link
    [OK ] host terdeteksi (butuh proxyarp) - 4/4 host
*** [3/4] AC-2: pemetaan port TCP/UDP pada flow rule
    [OK ] flow rule memuat port TCP/UDP ... TCP_SRC=40000, TCP_DST=5201

[+] SELURUH PEMERIKSAAN LULUS. Testbed siap mengumpulkan data.
```

Keluaran `[XX]` menunjuk langsung penyebabnya — cocokkan dengan §7 Troubleshooting.

### Verifikasi manual bila diperlukan

**AC-1 — konektivitas** (di CLI Mininet):

```
mininet> pingall
```
`*** Ping results: 0% dropped`

**AC-2 — kolom port terisi (kritis)**

```
mininet> h3 iperf3 -s -D
mininet> h1 iperf3 -c 10.0.0.3 -n 500K
```

Lalu dari terminal lain (repo root):

```bash
curl -s -u onos:rocks localhost:8181/onos/v1/flows \
  | jq '.flows[].selector.criteria[] | select(.type|test("TCP"))'
```

**Harus muncul** `TCP_SRC` dan `TCP_DST` dengan nilai port (mis. `40000`, `5201`).

Kalau hasilnya kosong → `make onos-setup` belum dijalankan setelah ONOS start.
Perhatikan: **flow ICMP memang selalu port 0** — hanya TCP/UDP yang terisi.

### AC-3 — pipeline SIEM

> Jalankan **setelah** Langkah 5 (pelatihan) — layanan ini memuat
> `models/ocsvm_sdn_model.pkl` saat start.

```bash
.venv/bin/python -m ml.ml_onos --dry-run --once
```

Harus mencetak `Siklus: N flow diklasifikasi` dan tidak ada traceback.
`--dry-run` tidak mengirim apa pun ke Alloy, aman dipakai untuk uji cepat.

---

## 4. Pengumpulan data

### Prasyarat

- [ ] Stack SIEM hidup
- [ ] ONOS hidup + `make onos-setup` (lihat `[OK]` semua)
- [ ] `make sudo-trust` sudah pernah dijalankan
- [ ] `make topo` berjalan di terminal lain (CLI terbuka)

### Cek kesiapan

```bash
make collect-check
```

Contoh saat **belum** siap:

```
    [OK] repo root: /home/rifa/sdn-ocsvm
    [OK] virtualenv: .venv/bin/python
    [OK] ONOS REST hidup
    [XX] Mininet belum jalan -> jalankan 'make topo' di terminal lain
    [XX] sudo mnexec butuh password -> jalankan 'make sudo-trust' (sekali)
    [OK] tidak ada skrip trafik yang berjalan
[!] Pra-pemeriksaan belum lengkap.
```

Skrip **berhenti dengan sendirinya** bila ada `[XX]` — tidak akan jalan setengah
jalan.

### Menjalankan

```bash
make collect-train     # Fase A: HANYA trafik normal,  target 8000 baris (~1 jam)
make collect-val       # Fase B: campuran, label otomatis (~7 menit)
make collect-test      # Fase C: 5 sesi uji            (~26 menit)
make collect           # A → B → C penuh               (~1,9 jam)
```

Pantau sewaktu-waktu:

```bash
make collect-summary
```

Output contoh:

```
session_id             peran    normal  anomaly    total
train-01               train      3000        0     3000
val-01                 val       1020      360     1380
test-icmp-01           test       320       60      380
...
Sesi latih  : 1 | validasi: 1 | uji: 5
```

`collect-summary` juga memeriksa **kontaminasi sesi latih** (muncul peringatan
`[!]` bila ada baris `anomaly` pada sesi `train`).

### Aturan yang tidak boleh dilanggar

1. **Sesi latih, validasi, dan uji harus berbeda** (`train-*`, `val-*`, `test-*`).
2. **Jangan jalankan serangan saat fase A.** Satu baris anomali di sesi latih
   merusak seluruh model OC-SVM (ini *unsupervised* — ia belajar bahwa anomali
   = normal).
3. Fase A hanya trafik normal h1/h2 → h3. Fase B dan C memakai `--label auto`,
   yang membaca `data/attack_windows.csv` yang ditulis skrip trafik.

### Sesuaikan durasi

Semua parameter bisa dioverride tanpa mengedit skrip:

```bash
TRAIN_ROWS=12000 TRAIN_DUR=5400 make collect-train
TEST_ATK_LEN=90 make collect-test
```

### Mengulang satu sesi

Data ditambahkan (append), jadi aman:

```bash
SESSION_ID=train-02 .venv/bin/python -m ml.collect_dataset \
  --session-id train-02 --label normal --max-rows 8000 &
./traffic/gen_normal.sh 3600
```

Sebaiknya pakai `./tools/collect_all.sh` dan ubah `TRAIN_SESSION=train-02`.

### Membersihkan data (hati-hati!)

```bash
mv data/sdn_flow_dataset.csv data/backup-$(date +%Y%m%d).csv
rm -f data/attack_windows.csv
```

---

## 5. Pelatihan & evaluasi

```bash
make train       # grid search nu × gamma pada data validasi
make evaluate     # metrik per skenario + confusion matrix + latensi
```

### Keluaran

| File | Isi |
|---|---|
| `reports/grid_search.csv` | 12 kombinasi nu × gamma, kolom `terbaik` |
| `reports/results.csv` | metrik per skenario (normal, icmp, syn, scan, mixed) |
| `reports/latency.csv` | latensi deteksi per jendela serangan |
| `reports/confusion_<skenario>.png` | confusion matrix per skenario |
| `models/ocsvm_sdn_model.pkl` | model terpilih |
| `models/scaler.pkl` | StandardScaler |
| `models/meta.json` | nu, gamma, jumlah sampel, versi library |

### Kriteria penerimaan (dicek otomatis)

Dari `config/config.yaml → evaluation.acceptance`:

| Kode | Ambang |
|---|---|
| AC-4 akurasi Mixed | ≥ 0.95 |
| AC-4 FPR semua skenario | ≤ 0.06 |
| AC-5 latensi maksimum | ≤ 15 detik |

`make evaluate` mencetak `[LULUS]` / `[GAGAL]` untuk tiap kriteria.

### Hasil pengukuran terakhir (21 Okt 2026, sesi nyata di testbed)

Model terpilih `nu=0.01`, `gamma=1` (dari 12 kombinasi grid; detail di
`reports/grid_search.csv`). Data latih 8.000 sampel diambil acak (seed 42)
dari pool 20.060 baris normal: `train-01` (16.044 baris, transfer kecil
1 KB–1 MB) **plus `train-02` (4.016 baris, transfer besar 2 × 800 Mbps dengan
counter hingga 642 ribu paket)**. Data validasi `val-01` (822) **+ `val-02`
(630, sesi campuran kedua)** = 1452 baris (1355 normal, 97 anomali).

| Skenario | n | tp | fp | fn | akurasi | precision | recall | FPR |
|---|---|---|---|---|---|---|---|---|
| normal | 1456 | 0 | 72 | 0 | 0.9505 | – | – | 0.0495 |
| icmp_flood | 885 | 10 | 31 | 0 | 0.9650 | 0.244 | 1.000 | 0.0354 |
| syn_flood | 208 | 0 | 0 | 0 | 1.0000 | – | – | 0.0000 |
| port_scan | 624 | 9 | 4 | 0 | 0.9936 | 0.692 | 1.000 | 0.0065 |
| mixed | 724 | 104 | 2 | 0 | 0.9972 | 0.981 | 1.000 | 0.0032 |

Status kriteria:

- **[LULUS] AC-4 akurasi Mixed = 0.9972** (≥ 0.95)
- **[LULUS] AC-4 FPR maksimum = 4.95%** (≤ 6%), terjadi pada sesi `normal`
- **[GAGAL] AC-5 latensi maksimum = 50.0 s** (≤ 15 s) — lihat catatan bawah

Latensi per jendela (`reports/latency.csv`): icmp tunggal 50.0 s, mixed icmp
24.7 s, scan tunggal 9.8 s, mixed scan 8.1 s, mixed syn 4.1 s; jendela
`syn_flood` pada `test-syn-01` tidak terdeteksi karena sesi itu tidak punya
baris anomaly sama sekali (lihat catatan batasan di bawah).

**Penting untuk narasi Bab IV:** dengan `val-01` saja (822 baris, 26 anomali)
grid memilih `gamma=0.1` dan akurasi Mixed hanya 0.9544 dengan 32 FN. Setelah
`val-02` menambah representasi ketiga serangan, grid memilih `gamma=1` → seluruh
104 baris anomali campuran terdeteksi (FN = 0). Keputusan hiperparameter yang
bergantung pada data validasi yang terlalu sempit adalah risiko nyata yang
layak didiskusikan.

**Mengapa latensi 50 s tidak bisa diturunkan tanpa mengorbankan FPR.** OC-SVM
baru menandai flow ICMP sebagai anomali setelah counternya melewati ±2,9 juta
paket — kurang lebih 50 detik flood pada testbed ini. Menurunkan ambang itu
berarti memperbesar FPR; ini batas yang wajar untuk deteksi berbasis
statistik trafik dan layak dikutip apa adanya di Bab IV.

**Batasan testbed: `test-syn-01` tidak punya baris anomaly.** SYN flood
`--rand-source` membuat ribuan flow baru sehingga REST ONOS lumpuh ±107 detik
saat badai berlangsung; flow-nya kedaluwarsa (`flowTimeout=10`) jauh sebelum
counter sempat terbaca. Jendela `syn_flood` pada sesi campuran tetap
terkumpul karena di situ SYN dibatasi 2000 paket, bukan `--flood` tak
berujung.

### Parameter yang ditentukan dari pengukuran (jangan dikembalikan sembarangan)

| Parameter | Nilai | Alasan pengukuran |
|---|---|---|
| `labeling.grace_s` | **30** (awalnya 10) | Counter flow ONOS terbaca terlambat hingga ±25 s saat burst; terukur +18,7 s pada `test-mixed-01`, sehingga flow serangan ber-counter kecil salah berlabel `normal`. Syarat `label_flow` (harus melibatkan penyerang/luar LAN) membuat trafik normal h1/h2 tidak tersentuh perubahan ini. |
| `onos.timeout_s` | **20** (awalnya 5) | Saat badai SYN, REST ONOS butuh >5 s per permintaan; collector dan `detect` sempat buta 140 detik dan kehilangan satu sesi penuh. |

Perubahan kedua parameter ini wajib disertai **relabel offline** dataset dan
`make evaluate` ulang, karena keduanya mengubah angka Bab IV.

### Konvensi confusion matrix

`config/config.yaml → evaluation.positive_class` menentukan konvensi:

- `anomaly` (bawaan) — kelas positif = anomali, konvensi keamanan
- `normal` — konvensi Sub-bab 2.7.1 skripsi

**Tentukan satu, lalu samakan dengan teks Bab II.** Mengubahnya mengubah angka
`precision`/`recall`/`f1`/`fpr` di laporan.

### Angka untuk Tabel 4.5 / 4.8 / 4.9

**Hanya** dari `reports/grid_search.csv` dan `reports/results.csv` hasil sesi
nyata di testbed. Angka dari `make synthetic` **dilarang** dipakai — itu data
buatan untuk menguji kode.

---

## 6. Deteksi real-time & demo

```bash
make detect                       # layanan inferensi → Alloy → Loki → Grafana
.venv/bin/python -m ml.ml_onos --dry-run    # tanpa push ke Alloy
.venv/bin/python -m ml.ml_onos --once       # satu siklus lalu keluar
```

**Demo (terminal lain):**

```bash
SESSION_ID=demo ./traffic/gen_icmp_flood.sh 30
```

Amati panel **"Status klasifikasi OC-SVM (NORMAL / ANOMALY)"** di
`http://localhost:3000` (folder **SDN OC-SVM**).

Kalau panel kosong: cek `make logs` dan pastikan `make detect` masih berjalan —
lalu baca catatan jendela waktu panel di 6.1 sebelum menyimpulkan deteksi gagal.

### 6.1 Mencoba / mengganti skenario serangan (langkah demi langkah)

Skenario bisa diganti **kapan saja tanpa restart apa pun** — cukup hentikan
generator lama, jalankan generator baru.

**Langkah 0 — pastikan seluruh pipeline hijau**

```bash
make status          # semua [OK]? terutama: ONOS, Mininet, deteksi, entri Loki
```

**Langkah 1 — bersihkan skenario sebelumnya (bila masih jalan)**

```bash
pkill -f 'traffic/gen_'      # hentikan semua generator trafik
```

**Langkah 2 — set variabel demo** (mencegah file jendela serangan riset
`data/attack_windows.csv` tercampur; lewati baris ini bila memang sedang
mengumpulkan data sungguhan)

```bash
export WINDOWS_CSV=/tmp/attack_windows_demo.csv
mkdir -p /tmp
```

**Langkah 3 — jalankan satu skenario** (terminal terpisah dari `make detect`)

| Skenario | Perintah | Perkiraan hasil deteksi* |
|---|---|---|
| Normal (latar) | `SESSION_ID=demo ./traffic/gen_normal.sh 120` | NORMAL |
| ICMP Flood | `SESSION_ID=demo ./traffic/gen_icmp_flood.sh 45` | **ANOMALY** terdeteksi |
| SYN Flood | `SESSION_ID=demo ./traffic/gen_syn_flood.sh 45` | sering tidak terdeteksi (lihat catatan) |
| Port Scan | `SESSION_ID=demo ./traffic/gen_portscan.sh 45` | tidak masuk OC-SVM; terlihat di panel **Port tujuan** (lihat catatan) |
| Campuran | `SESSION_ID=demo ./traffic/gen_mixed.sh 45` | normal → serangan → normal dalam satu sesi |

\* sesuai `reports/results.csv`: recall ICMP flood = 1.0, sedangkan SYN flood
tercatat TP = 0 — silakan dikutip apa adanya di Bab IV, jangan diganti.

**Catatan Port Scan.** Serangan pemindai port hanya mengirim **satu paket per
port**, jadi tiap flow yang dibuatnya hanya bernilai 1 paket. Panel
**"Port tujuan dengan koneksi terbanyak"** memang dibuat untuk ini: saat scan
berjalan, mistar waktu itu akan menampilkan puluhan port berbeda (mis. 1, 17,
27, 29, 37, 41) yang tidak muncul pada lalu lintas normal. Agar terlihat,
`FLOW_TIMEOUT` harus dinaikkan — lihat jebakan nomor 1 di bawah.

**Kenapa panel itu bisa kosong padahal deteksi jalan** (diuji 21 Okt 2026:
scan 200 port → `detect` menangkap **43 flow ANOMALY**, tetapi panel dengan
jendela lama `[1m]` tetap KOSONG). Dua sebab menumpuk:

1. **`detect` mengirim tiap flow hanya sekali.** `FlowDeduper` mendorong flow
   hanya saat counternya berubah; flow port scan 1-paket tak pernah berubah
   lagi setelah terbaca pertama kali, jadi ia terkirim tepat satu kali.
2. **Panel memakai jendela waktu berjalan.** Bawaan lama `[1m]` menghapus jejak
   data 60 detik setelah terkirim. Sejak 21 Okt 2026 jendelanya
   **`[15m]`** (diubah di `grafana/provisioning/dashboards/sdn-ocsvm.json`,
   lalu `POST /api/admin/provisioning/dashboards/reload`), sehingga jejak scan
   bertahan 15 menit.

Bila panel masih kosong, uji query-nya langsung ke Loki **sebelum** menyimpulkan
deteksi gagal:

```bash
curl -sG localhost:3100/loki/api/v1/query \
  --data-urlencode 'query=topk(10, sum by (dst_port) (count_over_time({job="sdn_ocsvm"} | json | __error__="" [15m])))'
```

Kalau query ini pun kosong, berarti memang **tidak ada flow scan yang terbaca
ONOS** → naikkan `FLOW_TIMEOUT` (jebakan nomor 1).

**Langkah 4 — pantau tiga sekaligus**

```bash
tail -f /tmp/opencode/detect.log        # atau log milikmu sendiri
make status                             # apakah entri Loki masih bertambah
```

Lalu buka `http://localhost:3000` → folder **SDN OC-SVM**, mistar waktu
*Last 15 minutes*. Panel **"Status klasifikasi"** harus berubah komposisi saat
serangan berjalan.

**Langkah 5 — verifikasi lewat query (tanpa buka Grafana)**

```bash
curl -s -G --data-urlencode 'query=sum by (status) (count_over_time({job="sdn_ocsvm"}[15m]))' \
  localhost:3100/loki/api/v1/query
```

**Langkah 6 — selesai, lanjut skenario berikutnya** (kembali ke Langkah 1)

#### Empat jebakan yang sering membuat hasil percobaan menyesatkan

1. **Jeda pembacaan counter ONOS: 3 detik untuk trafik biasa, sampai 24 detik
   untuk burst.** Pengukuran langsung pada testbed ini:

   | Situasi | Counter `packets` terbaca setelah |
   |---|---|
   | Trafik biasa (`ping`, `iperf3` satu aliran) | ≤3 detik |
   | Burst 200 flow sekaligus (port scan kecil) | ±24 detik |
   | Burst ±8000 flow (SYN flood / scan besar) | lebih lama lagi; ONOS sempat REST timeout |

   Karena `flowTimeout=10`, flow yang **hanya bernilai 1–2 paket lalu diam**
   kedaluwarsa sebelum counter-nya sempat terbaca — flow port scan persis
   begini, sehingga tidak pernah sampai ke Loki. Bila ingin mengamati scan di
   dashboard, naikkan timeout-nya (tanpa restart Mininet):

   ```bash
   FLOW_TIMEOUT=60 ./sdn/onos_setup.sh     # konfigurasi baru, flow lama tidak terpengaruh
   ```

   Dengan `flowTimeout=60`, port scan kecil (`SCAN_COUNT=50`) terbukti
   teramati: 31 flow masuk Loki dengan puluhan `dst_port` berbeda.
   **Kembalikan ke nilai awal setelah selesai** agar durasi flow tetap
   sebanding dengan data pelatihan (`duration_sec`): 

   ```bash
   FLOW_TIMEOUT=10 ./sdn/onos_setup.sh
   ```

2. **Flow control plane bukan trafik.** Flow permanen LLDP milik
   `org.onosproject.core` difilter otomatis (`ml/common.py: is_control_flow`).
   Bila Anda menemukan "semua ANOMALY" padahal jaringan diam, cek apakah filter
   ini masih ada.
3. **SYN Flood memakai `--rand-source`** sehingga membanjiri ONOS dengan ribuan
   flow baru. REST ONOS bisa melambat/memasang timeout sesaat (deteksi otomatis
   mencoba lagi). Jangan menjalankan SYN flood lebih dari ±60 detik, dan
   pantau memori: `JAVA_OPTS="-Xms1g -Xmx3g"`.
4. **Flow normal yang sangat besar bisa terbaca ANOMALY.** Ambangnya tipis —
   pada percobaan tercatat flow dengan 2.16 juta paket masih NORMAL, sedangkan
   2.31 juta paket sudah ANOMALY. Itu sifat OC-SVM (unsupervised), bukan galat
   konfigurasi.

---

## 7. Troubleshooting

### Dashboard ONOS / Grafana kosong padahal semua perintah sudah dijalankan

Rantai datanya panjang — tiap tahap bisa putus tanpa pesan error yang jelas:

```
ONOS REST -> Mininet -> ml.ml_onos -> Alloy:9999 -> Loki:3100 -> Grafana:3000
```

Satu perintah memeriksa seluruh rantai dan menandai titik yang putus:

```bash
make status
```

Contoh bila semuanya sehat:

```
    [OK] tiga container Up -> docker compose ps
    [OK] ONOS REST hidup -> http://localhost:8181
    [OK] matchTcpUdpPorts = true (kolom src_port/dst_port terpetakan)
    [OK] host terdeteksi -> 4/4
    [OK] host Mininet berjalan
    [OK] proses deteksi berjalan
    [OK] entri job=sdn_ocsvm dalam 15 menit terakhir -> 650 baris
[+] Seluruh pemeriksaan lulus.
```

Penyebab tersering, berurutan dari yang paling sering:

1. **ONOS, Mininet, atau `make detect` sudah tidak berjalan.** Ketiganya
   *foreground* dan hidup hanya selama terminal/tab-nya terbuka — setelah
   reboot harus dinyalakan ulang (§2 Langkah 1-5). `make status` langsung
   menunjuk mana yang mati.
2. **`make onos-setup` belum dijalankan setelah ONOS start** → tanpa
   `matchTcpUdpPorts=true` kolom port selalu 0 dan panel port scan kosong.
3. **Tidak ada trafik yang mengalir.** Deteksi hanya mengirim *flow baru*
   (deduplikasi), jadi saat jaringan diam panel memang berhenti. Nyalakan
   generator: `./traffic/gen_normal.sh 60` atau
   `SESSION_ID=demo ./traffic/gen_icmp_flood.sh 30`.
4. **Stack SIEM mati** → `docker compose ps` harus tiga container `Up`.

Bila `make status` seluruhnya `[OK]` tetapi panel tetap kosong, periksa waktu
tampilan Grafana (mistar waktu kanan atas, mis. *Last 15 minutes*) dan
`make logs` untuk galat push.

### `make: *** No rule to make target '...'`

Anda bukan di root repo. `cd ~/sdn-ocsvm`.

### `There is a Root instance already running ... pid 9090`

ONOS **sudah hidup**. Bukan error. Lanjut `make onos-setup`.

### `make onos-setup` → `Gagal mengaktifkan ...` / `ONOS tidak siap`

ONOS masih boot. Tunggu ~30 detik lalu ulangi. Bila tetap gagal:
`tail -f onos/apache-karaf-4.2.9/data/log/karaf.log`.

### `make topo-test` → `[XX]` pada pemeriksaan 1 (konektivitas)

Pertama: putaran ke-2 memang harus 0%. Bila putaran ke-2 masih ada loss:

1. `make onos-setup` belum dijalankan setelah ONOS start → `proxyarp` mati →
   ARP tak terjawab.
2. ONOS baru di-start tapi Langkah 3 dilewati.
3. Cek pemeriksaan 2 — bila `[XX] host terdeteksi (butuh proxyarp) - 0/4 host`,
   itu konfirmasi langsung: **`proxyarp` belum aktif**.

### `make topo-test` → `[XX]` pada pemeriksaan 2 (penemuan topology)

- **link `<1`** — LLDP belum selesai. Ulangi (biasanya cukup menunggu 5 detik);
  bila tetap, `make onos-setup` lalu `make topo-test` lagi.
- **host `<4`** — `proxyarp` belum aktif. Verifikasi:
  ```bash
  curl -s -u onos:rocks localhost:8181/onos/v1/applications \
    | jq '.applications[] | select(.name=="org.onosproject.proxyarp") | .state'
  ```
  harus `"ACTIVE"`.

### `make topo-test` → `[XX]` pada pemeriksaan 3 (AC-2)

Kolom `src_port`/`dst_port` tidak terpetakan:

1. `matchTcpUdpPorts` belum `true` → jalankan `make onos-setup`, ulangi.
2. Perhatikan: **flow ICMP memang selalu port 0** — hanya TCP/UDP yang terisi.
3. Pastikan `fwd` aktif:
   `curl -s -u onos:rocks localhost:8181/onos/v1/applications | jq
   '.applications[] | select(.name=="org.onosproject.fwd") | .state'` → `ACTIVE`

### `[XX] sudo mnexec butuh password`

```bash
make sudo-trust     # satu kali
```

### `[XX] Mininet belum jalan`

```bash
make topo           # di terminal lain, biarkan CLI terbuka
```

> **Waspada: topologi bisa bubar sendiri tanpa pesan error.** CLI Mininet
> membaca stdin. Bila stdin-nya proses berbatas waktu (mis.
> `sleep 7200 | sudo python3 sdn/topo_sdn.py`), saat proses itu habis CLI
> menerima EOF lalu membongkar seluruh host/switch di tengah sesi. Gejalanya
> khas: skrip serangan langsung "selesai" dalam 0,1 detik, `collect_dataset`
> menulis **0 baris**, dan ketiga jendela serangan tercatat berdurasi 0,1 detik.
>
> Untuk menjalankan topologi non-interaktif, pakai penyangga stdin yang tidak
> pernah berakhir dan jalankan pemeriksaan prasyarat **tanpa di-pipe**:
> ```bash
> tail -f /dev/null | sudo python3 sdn/topo_sdn.py     # tak pernah EOF
> ./tools/collect_all.sh check || exit 1               # jangan: check | tail
> ```

### `[XX] skrip trafik lain masih berjalan`

Sesi sebelumnya belum bersih:

```bash
pkill -f 'gen_normal.sh|gen_mixed.sh|gen_icmp_flood|gen_syn_flood|gen_portscan'
```

Lalu tutup CLI Mininet dan `make topo` ulang.

### `make collect-train` gagal di tengah jalan

Kolektor tetap menutup file dengan rapi (SIGINT). Cek isi dataset:

```bash
make collect-summary
```

Ulangi dengan `TRAIN_SESSION=train-02` bila sesi sebelumnya terkontaminasi.

### `make train` → `Tidak ada data latih normal`

Dataset belum ada atau belum ada sesi berawalan `train`. Jalankan Fase A.
Atau pakai `SDN_CONFIG` / `--dataset` bila menunjuk berkas lain.

### `make train` → `Data validasi harus memuat label normal DAN anomaly`

Fase B belum dijalankan, atau `data/attack_windows.csv` kosong (serangan tidak
pernah berjalan saat sesi `val`). Jalankan `make collect-val` ulang.

### Grafana panel kosong

```bash
docker compose ps          # ketiga container harus Up
curl -s localhost:3100/ready
curl -s -u admin:admin localhost:3000/api/datasources | jq '.[].name'
make detect                # pastikan masih berjalan dan tanpa error push
```

Bila seluruh pemeriksaan di atas `[OK]`, kemungkinan besar bukan pipeline yang
rusak melainkan **jendela waktu panel**. Tiap panel hanya menghitung log dalam
rentangnya sendiri:

| Panel | Jendela | Perilaku |
|---|---|---|
| Port tujuan (indikasi Port Scanning) | `[15m]` | jejak scan bertahan 15 menit (dulu `[1m]`, sering dikira "data hilang") |
| Status klasifikasi NORMAL/ANOMALY | `[10s]` | panel *live*: sengaja kosong begitu trafik berhenti |
| Flow per detik | `[10s]` | panel *live* |
| Distribusi byte_count | `[30s]` | panel *live* |

Uji langsung ke Loki dengan rentang yang sama sebelum menyimpulkan deteksi
gagal — langkah dan penjelasannya di "Catatan Port Scan" (bagian 6.1).
Perubahan pada `grafana/provisioning/dashboards/*.json` baru berlaku setelah
`curl -X POST -u admin:admin localhost:3000/api/admin/provisioning/dashboards/reload`

### ONOS memori membengkak saat `--rand-source`

Satu paket spoofed membuat banyak flow baru. Pantau
`JAVA_OPTS="-Xms1g -Xmx3g"`, dan jeda antar sesi uji.

---

## 8. Checklist akhir sebelum sidang

- [ ] `pytest` → **8 passed** (`make test`)
- [ ] `make status` → **seluruh pemeriksaan [OK]** (syarat dashboard ONOS & Grafana menampilkan data)
- [ ] `make topo-test` → **SELURUH PEMERIKSAAN LULUS** (ping putaran-2 0%, host 4/4, link ≥1, AC-2 port terisi)
- [ ] `make collect-check` → semua `[OK]`
- [ ] `data/sdn_flow_dataset.csv` terisi, `train`/`val`/`test` lengkap
- [ ] `make collect-summary` → tidak ada peringatan kontaminasi
- [ ] `make train` → `models/meta.json` terisi nu, gamma, jumlah sampel
- [ ] `make evaluate` → `[LULUS]` untuk AC-4 dan AC-5
- [ ] `reports/results.csv` dan `grid_search.csv` ada
- [ ] Demo `make detect` + serangan → panel Grafana menunjukkan ANOMALY
- [ ] Angka di Bab IV cocok persis dengan `reports/*.csv`
- [ ] Konvensi `positive_class` sama dengan teks Bab II

---

## 9. Perintah satu halaman

```bash
# --- menyalakan (sekali tiap reboot) ---
cd ~/sdn-ocsvm && make up
cd ~/sdn-ocsvm/onos && bin/onos-service start        # terminal 2, biarkan jalan
cd ~/sdn-ocsvm && make onos-setup                     # WAJIB tiap ONOS start
# make sudo-trust                                    # sekali saja (butuh 1 password)

# --- verifikasi (SEBELUM buka CLI) ---
make status           # rantai data ONOS -> Loki -> Grafana putus di mana?
make topo-test        # sekali saja. exit 0 = ping 0% + host 4/4 + AC-2 port terisi
make collect-check    # semua [OK]?

# --- sesi ---
make topo             # terminal 3: CLI interaktif, biarkan jalan

# --- data & model ---
make collect-train && make collect-val && make collect-test
make collect-summary
make train && make evaluate

# --- deteksi ---
make detect
SESSION_ID=demo ./traffic/gen_icmp_flood.sh 30       # amati Grafana :3000

# --- mematikan ---
cd ~/sdn-ocsvm && make down                           # stop stack SIEM
# Ctrl-C di terminal ONOS                             # stop ONOS
# ketik `exit` di CLI Mininet                         # stop topologi

# --- uji kode tanpa testbed ---
make test && make synthetic
```
