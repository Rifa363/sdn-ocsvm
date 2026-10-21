"""Evaluator (M9): metrik per skenario, confusion matrix, dan latensi deteksi.

Sesi uji = session_id berawalan `test`. Skenario ditentukan dari
data/attack_windows.csv:
  - sesi tanpa jendela serangan      -> normal
  - sesi dengan satu jenis serangan  -> icmp_flood / syn_flood / port_scan
  - sesi dengan >1 jenis serangan    -> mixed
"""
from __future__ import annotations

import argparse
from collections import defaultdict

import joblib
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

from ml.common import (FEATURES, LABEL_NORMAL, compute_metrics, load_config,  # noqa: E402
                       load_windows, log, resolve, setup_logging)

ORDER = ["normal", "icmp_flood", "syn_flood", "port_scan", "mixed"]
TITLES = {"normal": "Trafik Normal Murni", "icmp_flood": "ICMP Flood",
          "syn_flood": "TCP SYN Flood", "port_scan": "Port Scanning",
          "mixed": "Trafik Campuran (Mixed)"}


def group_sessions(sessions, windows) -> dict[str, list[str]]:
    per_session = defaultdict(set)
    for w in windows:
        per_session[w.session_id].add(w.scenario)
    groups: dict[str, list[str]] = defaultdict(list)
    for sid in sessions:
        scn = per_session.get(sid, set())
        if not scn:
            groups["normal"].append(sid)
        elif len(scn) == 1:
            groups[next(iter(scn))].append(sid)
        else:
            groups["mixed"].append(sid)
    return groups


def plot_confusion(m: dict, title: str, path) -> None:
    cm = np.array([[m["normal_ok"], m["normal_as_anomaly"]],
                   [m["anomaly_as_normal"], m["anomaly_ok"]]])
    fig, ax = plt.subplots(figsize=(4.2, 3.6))
    ax.imshow(cm, cmap="Blues")
    ax.set_xticks([0, 1], ["Prediksi\nNormal", "Prediksi\nAnomali"])
    ax.set_yticks([0, 1], ["Aktual\nNormal", "Aktual\nAnomali"])
    for i in range(2):
        for j in range(2):
            ax.text(j, i, str(cm[i, j]), ha="center", va="center",
                    color="white" if cm[i, j] > cm.max() / 2 else "black", fontsize=13)
    ax.set_title(title, fontsize=11)
    fig.tight_layout()
    fig.savefig(path, dpi=200)
    plt.close(fig)


def detection_latency(test: pd.DataFrame, windows, pred: np.ndarray,
                      grace_s: float) -> pd.DataFrame:
    test = test.assign(pred=pred)
    rows = []
    for w in windows:
        sub = test[(test.session_id == w.session_id) & (test.ts >= w.start_ts)
                   & (test.ts <= w.end_ts + grace_s)
                   & (test.label != LABEL_NORMAL) & (test.pred == -1)]
        latency = float(sub.ts.min() - w.start_ts) if len(sub) else float("nan")
        rows.append({"session_id": w.session_id, "scenario": w.scenario,
                     "latency_s": latency, "terdeteksi": bool(len(sub))})
    return pd.DataFrame(rows)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--config", default=None)
    ap.add_argument("--dataset", default=None)
    ap.add_argument("--log-level", default="INFO")
    args = ap.parse_args()

    setup_logging(args.log_level)
    cfg = load_config(args.config)
    ev, positive = cfg["evaluation"], cfg["evaluation"]["positive_class"]
    reports = resolve(cfg["paths"]["reports"])
    reports.mkdir(parents=True, exist_ok=True)

    model = joblib.load(resolve(cfg["paths"]["model"]))
    scaler = joblib.load(resolve(cfg["paths"]["scaler"]))
    df = pd.read_csv(resolve(args.dataset or cfg["paths"]["dataset"]))
    test = df[df.session_id.str.startswith(ev["test_prefix"])].reset_index(drop=True)
    if test.empty:
        raise SystemExit(f"Tidak ada sesi uji (session_id berawalan '{ev['test_prefix']}').")

    pred = model.predict(scaler.transform(test[FEATURES].to_numpy(dtype=float)))
    y_true = np.where(test.label == LABEL_NORMAL, 1, -1)
    windows = [w for w in load_windows(cfg["paths"]["windows"])
               if w.session_id in set(test.session_id)]
    groups = group_sessions(test.session_id.unique(), windows)

    results = []
    for scn in [s for s in ORDER if s in groups] + [s for s in groups if s not in ORDER]:
        mask = test.session_id.isin(groups[scn]).to_numpy()
        m = compute_metrics(y_true[mask], pred[mask], positive)
        results.append({"scenario": scn, "sessions": ",".join(groups[scn]), **m})
        plot_confusion(m, TITLES.get(scn, scn), reports / f"confusion_{scn}.png")
        log.info("%-11s n=%-6d acc=%.4f prec=%.4f rec=%.4f f1=%.4f fpr=%.4f", scn, m["n"],
                 m["accuracy"], m["precision"], m["recall"], m["f1"], m["fpr"])
    res = pd.DataFrame(results)
    res.to_csv(reports / "results.csv", index=False)

    lat = detection_latency(test, windows, pred, float(cfg["labeling"]["grace_s"]))
    lat.to_csv(reports / "latency.csv", index=False)

    # Ringkasan kriteria penerimaan (AC-4, AC-5)
    acc = ev["acceptance"]
    mixed = res[res.scenario == "mixed"]
    checks = []
    if len(mixed):
        checks.append(("AC-4 akurasi Mixed >= %.0f%%" % (acc["mixed_accuracy_min"] * 100),
                       mixed.accuracy.iloc[0] >= acc["mixed_accuracy_min"]))
    checks.append(("AC-4 FPR <= %.0f%% di semua skenario" % (acc["fpr_max"] * 100),
                   bool((res.fpr.dropna() <= acc["fpr_max"]).all())))
    if len(lat):
        worst = lat.latency_s.max()
        checks.append((f"AC-5 latensi maks <= {acc['latency_max_s']} s (terukur: {worst:.1f} s)",
                       bool(lat.terdeteksi.all()) and worst <= acc["latency_max_s"]))
    for name, ok in checks:
        log.info("[%s] %s", "LULUS" if ok else "GAGAL", name)
    log.info("Keluaran: %s", reports)


if __name__ == "__main__":
    main()
