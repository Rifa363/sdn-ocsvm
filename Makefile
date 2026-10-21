PY      := .venv/bin/python
PIP     := .venv/bin/pip

# Dependensi di requirements.txt (numpy 1.26 / pandas 2.1 / scikit-learn 1.4)
# hanya tersedia wheel untuk Python 3.9-3.12. Python sistem yang lebih baru
# (mis. 3.14) dipaksa lewat eksplicit, dan versinya bisa dioverride:
#   make venv PYTHON=/usr/bin/python3.12
PYTHON  ?= $(shell command -v python3.12 || command -v python3.11 || command -v python3.10 || command -v python3)

# Batasi thread BLAS/OpenMP di target train & evaluate. OpenBLAS dibangun dengan
# USE_OPENMP=1; saat memori menipis (mis. ONOS Java + Mininet berjalan bersamaan),
# alokasi paralel bisa memicu segfault. Memaksa 1 thread menurunkan peluang crash
# tanpa mengubah hasil komputasi. Di mesin berdaya lebih, naikkan lewat env:
#   make train THREADS=2
THREADS ?= 1
THREAD_ENV := OMP_NUM_THREADS=$(THREADS) OPENBLAS_NUM_THREADS=$(THREADS) MKL_NUM_THREADS=$(THREADS)

.PHONY: help venv up down logs status onos-setup topo topo-test sudo-trust \
        collect collect-train collect-val collect-test collect-check collect-summary \
        train evaluate detect test synthetic clean

help:
	@echo "Panduan lengkap: baca PANDUAN.md"
	@echo "venv | up | down | status | onos-setup | topo | topo-test | sudo-trust"
	@echo "collect-train | collect-val | collect-test | collect | collect-check | collect-summary"
	@echo "train | evaluate | detect | test | synthetic"

venv:
	test -x "$(PYTHON)" || { echo "[!] Python 3.12 tidak ditemukan; jalankan: make venv PYTHON=<path>"; exit 1; }
	"$(PYTHON)" -m venv .venv && $(PIP) install -r requirements.txt

up:
	docker compose up -d

down:
	docker compose down

logs:
	docker compose logs -f --tail=50

# Diagnosa cepat: mana titik rantai data yang putus bila dashboard kosong
# (ONOS -> Mininet -> detect -> Alloy -> Loki -> Grafana)
status:
	./tools/status.sh

onos-setup:
	./sdn/onos_setup.sh

topo:
	sudo python3 sdn/topo_sdn.py

# Uji cepat tanpa CLI: pingall lalu keluar (butuh ONOS + make onos-setup)
topo-test:
	sudo python3 sdn/topo_sdn.py --test

# --- Pengumpulan data (butuh Mininet + SESSION_ID; lihat tools/collect_all.sh)
collect:
	./tools/collect_all.sh all
collect-train:
	./tools/collect_all.sh train
collect-val:
	./tools/collect_all.sh val
collect-test:
	./tools/collect_all.sh test
collect-check:
	./tools/collect_all.sh check
collect-summary:
	./tools/collect_all.sh summary

# Izinkan `sudo mnexec` tanpa password (sekali saja) agar sesi panjang
# tidak terhenti minta password di tengah jalan
sudo-trust:
	./tools/install_sudoers.sh

train:
	$(THREAD_ENV) $(PY) -m ml.train

evaluate:
	$(THREAD_ENV) $(PY) -m ml.evaluate

detect:
	$(PY) -m ml.ml_onos

test:
	.venv/bin/pytest -q

# Dataset sintetis HANYA untuk menguji pipeline (bukan data penelitian)
synthetic:
	$(PY) tools/make_synthetic_dataset.py --out data/synthetic.csv --windows data/synthetic_windows.csv

clean:
	rm -rf __pycache__ */__pycache__ .pytest_cache
