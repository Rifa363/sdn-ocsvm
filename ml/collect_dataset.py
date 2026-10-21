"""Pengumpul dataset (M4): polling ONOS dan menulis baris CSV berlabel.

Contoh:
    python -m ml.collect_dataset --session-id train-01 --label normal --duration 3600
    python -m ml.collect_dataset --session-id test-icmp-01 --label auto --duration 180
Mode --label auto membaca data/attack_windows.csv (ditulis oleh skrip traffic/).
"""
from __future__ import annotations

import argparse
import csv
import signal
import threading
import time

from ml.common import (DATASET_COLUMNS, FlowDeduper, LABEL_ANOMALY, LABEL_NORMAL,
                       OnosClient, label_flow, load_config, load_windows, log,
                       resolve, setup_logging)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", default=None)
    ap.add_argument("--session-id", required=True,
                    help="Awali dengan train / val / test sesuai peran sesi")
    ap.add_argument("--label", choices=["auto", "normal", "anomaly"], default="auto")
    ap.add_argument("--duration", type=float, default=0, help="Detik; 0 = tanpa batas")
    ap.add_argument("--max-rows", type=int, default=0, help="0 = tanpa batas")
    ap.add_argument("--output", default=None)
    ap.add_argument("--log-level", default="INFO")
    args = ap.parse_args()

    setup_logging(args.log_level)
    cfg = load_config(args.config)
    out_path = resolve(args.output or cfg["paths"]["dataset"])
    out_path.parent.mkdir(parents=True, exist_ok=True)
    topo, interval = cfg["topology"], float(cfg["polling"]["interval_s"])

    client = OnosClient(cfg["onos"]["url"], cfg["onos"]["user"],
                        cfg["onos"]["password"], cfg["onos"]["timeout_s"])
    dedup = FlowDeduper()

    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())

    new_file = not out_path.exists() or out_path.stat().st_size == 0
    total, started = 0, time.time()
    with open(out_path, "a", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=DATASET_COLUMNS)
        if new_file:
            writer.writeheader()
        log.info("Sesi %s dimulai -> %s (interval %ss)", args.session_id, out_path, interval)
        while not stop.is_set():
            ts = time.time()
            try:
                flows = dedup.changed(client.fetch_parsed())
            except Exception as exc:  # noqa: BLE001
                log.warning("Gagal menarik flow ONOS: %s", exc)
                stop.wait(interval)
                continue
            windows = load_windows(cfg["paths"]["windows"]) if args.label == "auto" else []
            for f in flows:
                if args.label == "auto":
                    label, scenario = label_flow(
                        ts, args.session_id, f.src_ip, f.dst_ip, windows,
                        topo["attacker_ip"], topo["lan_prefix"],
                        float(cfg["labeling"]["grace_s"]))
                else:
                    label = args.label
                    scenario = "normal" if label == LABEL_NORMAL else "manual_anomaly"
                writer.writerow({
                    "ts": f"{ts:.3f}", "session_id": args.session_id,
                    "scenario": scenario, "label": label,
                    "device_id": f.device_id, "flow_id": f.flow_id,
                    "src_ip": f.src_ip, "dst_ip": f.dst_ip,
                    "duration_sec": f.duration_sec, "packet_count": f.packet_count,
                    "byte_count": f.byte_count, "src_port": f.src_port,
                    "dst_port": f.dst_port})
            fh.flush()
            total += len(flows)
            log.info("Poll: %d flow baru/berubah (total %d)", len(flows), total)
            if args.max_rows and total >= args.max_rows:
                break
            if args.duration and time.time() - started >= args.duration:
                break
            stop.wait(max(0.0, interval - (time.time() - ts)))
    log.info("Selesai. %d baris ditulis.", total)


if __name__ == "__main__":
    main()
