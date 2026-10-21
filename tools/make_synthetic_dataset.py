"""Pembangkit dataset SINTETIS untuk menguji pipeline (train/evaluate) tanpa testbed.

PERINGATAN: data ini BUKAN data penelitian. Jangan memakai angka hasilnya
pada Tabel 4.5 / 4.8 / 4.9 skripsi. Gunakan hanya untuk memverifikasi kode.

    python tools/make_synthetic_dataset.py --out data/synthetic.csv --windows data/synthetic_windows.csv
Lalu jalankan dengan konfigurasi yang menunjuk ke berkas tersebut, mis.:
    python -m ml.train --dataset data/synthetic.csv
"""
from __future__ import annotations

import argparse
import csv
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ml.common import DATASET_COLUMNS  # noqa: E402

TARGET, ATTACKER = "10.0.0.3", "10.0.0.4"


def normal_row(rng):
    pkts = max(1, int(rng.lognormvariate(4.5, 1.0)))
    return dict(duration_sec=rng.randint(0, 60), packet_count=pkts,
                byte_count=pkts * rng.randint(400, 1400),
                src_port=rng.randint(32768, 60999), dst_port=rng.choice([5201, 80, 443]),
                src_ip=rng.choice(["10.0.0.1", "10.0.0.2"]), dst_ip=TARGET)


def attack_row(kind, rng, i):
    if kind == "icmp_flood":
        p = rng.randint(20000, 120000)
        return dict(duration_sec=rng.randint(1, 8), packet_count=p, byte_count=p * 1042,
                    src_port=0, dst_port=0, src_ip=ATTACKER, dst_ip=TARGET)
    if kind == "syn_flood":
        p = rng.randint(5000, 60000)
        return dict(duration_sec=rng.randint(1, 8), packet_count=p, byte_count=p * 60,
                    src_port=rng.randint(1024, 65535), dst_port=80,
                    src_ip=".".join(str(rng.randint(1, 223)) for _ in range(4)), dst_ip=TARGET)
    p = rng.randint(1, 3)
    return dict(duration_sec=rng.randint(0, 1), packet_count=p, byte_count=p * rng.randint(54, 90),
                src_port=rng.randint(32768, 60999), dst_port=1 + i % 1024,
                src_ip=ATTACKER, dst_ip=TARGET)


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default="data/synthetic.csv")
    ap.add_argument("--windows", default="data/synthetic_windows.csv")
    ap.add_argument("--n-train", type=int, default=3000)
    ap.add_argument("--seed", type=int, default=7)
    a = ap.parse_args()
    rng = random.Random(a.seed)
    rows, windows, t = [], [], 1_700_000_000.0

    def emit(sid, scn, label, rec, ts):
        rows.append({"ts": f"{ts:.3f}", "session_id": sid, "scenario": scn, "label": label,
                     "device_id": "of:0000000000000001", "flow_id": str(len(rows)), **rec})

    for _ in range(a.n_train):
        t += 0.2
        emit("train-01", "normal", "normal", normal_row(rng), t)

    def session(sid, kinds, n_norm=300, n_att=60):
        nonlocal t
        for kind in kinds:
            start = t
            for i in range(n_norm // len(kinds)):
                t += 0.2
                emit(sid, "normal", "normal", normal_row(rng), t)
            a_start = t
            for i in range(n_att):
                t += 0.2
                emit(sid, kind, "anomaly", attack_row(kind, rng, i), t)
                if i % 3 == 0:
                    t += 0.1
                    emit(sid, "normal", "normal", normal_row(rng), t)
            windows.append({"session_id": sid, "scenario": kind, "start_ts": f"{a_start:.3f}",
                            "end_ts": f"{t:.3f}"})
        t += 30

    session("val-01", ["icmp_flood", "syn_flood", "port_scan"], 900, 120)
    for _ in range(400):
        t += 0.2
        emit("test-normal-01", "normal", "normal", normal_row(rng), t)
    session("test-icmp-01", ["icmp_flood"])
    session("test-syn-01", ["syn_flood"])
    session("test-scan-01", ["port_scan"])
    session("test-mixed-01", ["icmp_flood", "syn_flood", "port_scan"], 600, 50)

    for path, cols, data in ((a.out, DATASET_COLUMNS, rows),
                             (a.windows, ["session_id", "scenario", "start_ts", "end_ts"], windows)):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=cols)
            w.writeheader()
            w.writerows(data)
    print(f"{len(rows)} baris -> {a.out}; {len(windows)} jendela -> {a.windows}")


if __name__ == "__main__":
    main()
