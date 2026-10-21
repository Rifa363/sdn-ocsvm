"""Layanan inferensi near real-time (M6): ONOS REST -> OC-SVM -> Alloy/Loki.

Menjalankan Diagram 3.2: polling /onos/v1/flows tiap N detik, ekstraksi lima
fitur, scaling + prediksi OC-SVM, lalu push hasil ke Grafana Alloy
(Loki Push API). Berjalan sebagai proses terpisah dari ONOS dan Mininet.

    python -m ml.ml_onos            # normal
    python -m ml.ml_onos --dry-run  # tanpa push ke Alloy
"""
from __future__ import annotations

import argparse
import signal
import threading
import time

import joblib
import numpy as np
import requests

from ml.common import (FlowDeduper, OnosClient, build_loki_payload, load_config, log,
                       push_to_loki, resolve, setup_logging)


def classify(model, scaler, flows) -> list[tuple]:
    """Mengembalikan [(flow, status, skor), ...]."""
    if not flows:
        return []
    x = scaler.transform(np.array([f.vector() for f in flows], dtype=float))
    pred, score = model.predict(x), model.decision_function(x)
    return [(f, "NORMAL" if p == 1 else "ANOMALY", float(s))
            for f, p, s in zip(flows, pred, score)]


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", default=None)
    ap.add_argument("--dry-run", action="store_true", help="Jangan kirim ke Alloy")
    ap.add_argument("--once", action="store_true", help="Satu siklus lalu keluar")
    ap.add_argument("--log-level", default="INFO")
    args = ap.parse_args()

    setup_logging(args.log_level)
    cfg = load_config(args.config)
    interval = float(cfg["polling"]["interval_s"])
    max_backoff = float(cfg["polling"]["max_backoff_s"])

    model = joblib.load(resolve(cfg["paths"]["model"]))
    scaler = joblib.load(resolve(cfg["paths"]["scaler"]))
    onos = OnosClient(cfg["onos"]["url"], cfg["onos"]["user"], cfg["onos"]["password"],
                      cfg["onos"]["timeout_s"])
    siem_session = requests.Session()
    dedup = FlowDeduper()

    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())

    log.info("Memulai deteksi real-time via REST API ONOS (interval %ss, dry-run=%s)",
             interval, args.dry_run)
    failures = 0
    while not stop.is_set():
        started = time.time()
        try:
            flows = dedup.changed(onos.fetch_parsed())
            failures = 0
        except Exception as exc:  # noqa: BLE001
            failures += 1
            wait = min(interval * 2 ** failures, max_backoff)
            log.error("Gagal menarik flow ONOS (%s). Coba lagi dalam %.0f dtk.", exc, wait)
            stop.wait(wait)
            continue

        results = classify(model, scaler, flows)
        entries = []
        for f, status, score in results:
            entries.append({
                "device_id": f.device_id, "status": status,
                "log": {"device_id": f.device_id, "duration_sec": f.duration_sec,
                        "packet_count": f.packet_count, "byte_count": f.byte_count,
                        "src_port": f.src_port, "dst_port": f.dst_port,
                        "status": status, "score": round(score, 4)}})
            if status == "ANOMALY":
                print(f"[!] ANOMALI TERDETEKSI pada {f.device_id} | "
                      f"Packets: {f.packet_count} | Bytes: {f.byte_count} | "
                      f"dst_port: {f.dst_port}", flush=True)

        if entries and not args.dry_run:
            try:
                push_to_loki(siem_session, cfg["siem"]["alloy_url"],
                             build_loki_payload(entries, cfg["siem"]["job"]),
                             cfg["siem"]["timeout_s"])
            except Exception as exc:  # noqa: BLE001
                log.warning("Gagal push ke Alloy (%s); siklus berikutnya dilanjutkan.", exc)

        n_anom = sum(1 for _, s, _ in results if s == "ANOMALY")
        log.info("Siklus: %d flow diklasifikasi, %d ANOMALY", len(results), n_anom)
        if args.once:
            break
        stop.wait(max(0.0, interval - (time.time() - started)))
    log.info("Layanan dihentikan.")


if __name__ == "__main__":
    main()
