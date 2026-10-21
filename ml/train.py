"""Pelatihan OC-SVM + Grid Search (M5).

Model dilatih hanya dari trafik NORMAL (sesi berawalan `train`), lalu kombinasi
nu dan gamma dipilih pada data validasi campuran (sesi berawalan `val`).
GridSearchCV tidak dipakai karena OneClassSVM tidak memiliki skor supervised
bawaan; perulangan ParameterGrid dengan metrik sendiri dipakai sebagai gantinya.
"""
from __future__ import annotations

import argparse
import json
import platform
from datetime import datetime, timezone

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.model_selection import ParameterGrid
from sklearn.preprocessing import StandardScaler
from sklearn.svm import OneClassSVM

from ml.common import (FEATURES, LABEL_NORMAL, compute_metrics, load_config, log,
                       resolve, setup_logging)


def to_sklearn_labels(series: pd.Series) -> np.ndarray:
    return np.where(series == LABEL_NORMAL, 1, -1)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--config", default=None)
    ap.add_argument("--dataset", default=None)
    ap.add_argument("--log-level", default="INFO")
    args = ap.parse_args()

    setup_logging(args.log_level)
    cfg = load_config(args.config)
    tr = cfg["training"]
    positive = cfg["evaluation"]["positive_class"]
    df = pd.read_csv(resolve(args.dataset or cfg["paths"]["dataset"]))

    train = df[df.session_id.str.startswith(tr["train_prefix"]) & (df.label == LABEL_NORMAL)]
    val = df[df.session_id.str.startswith(tr["val_prefix"])]
    if train.empty:
        raise SystemExit(f"Tidak ada data latih normal (session_id berawalan '{tr['train_prefix']}').")
    if val.label.nunique() < 2:
        raise SystemExit("Data validasi harus memuat label normal DAN anomaly.")
    if len(train) > tr["max_train_samples"]:
        train = train.sample(tr["max_train_samples"], random_state=tr["seed"])
    log.info("Data latih: %d (normal) | validasi: %d (%s)", len(train), len(val),
             val.label.value_counts().to_dict())

    scaler = StandardScaler().fit(train[FEATURES].to_numpy(dtype=float))
    x_train = scaler.transform(train[FEATURES].to_numpy(dtype=float))
    x_val = scaler.transform(val[FEATURES].to_numpy(dtype=float))
    y_val = to_sklearn_labels(val.label)

    rows, best_model, best_key = [], None, None
    for params in ParameterGrid({"nu": tr["nu"], "gamma": tr["gamma"]}):
        model = OneClassSVM(kernel=tr["kernel"], nu=params["nu"], gamma=params["gamma"])
        model.fit(x_train)
        m = compute_metrics(y_val, model.predict(x_val), positive)
        rows.append({"nu": params["nu"], "gamma": params["gamma"], **{
            k: m[k] for k in ("accuracy", "fpr", "precision", "recall", "f1")}})
        log.info("nu=%-5s gamma=%-5s acc=%.4f fpr=%.4f recall=%.4f", params["nu"],
                 params["gamma"], m["accuracy"], m["fpr"], m["recall"])
        # Pilih akurasi tertinggi; seri dipecahkan oleh FPR terendah.
        key = (m["accuracy"], -m["fpr"])
        if best_key is None or key > best_key:
            best_key, best_model, best_params = key, model, params

    reports = resolve(cfg["paths"]["reports"])
    reports.mkdir(parents=True, exist_ok=True)
    grid = pd.DataFrame(rows).sort_values(["accuracy", "fpr"], ascending=[False, True])
    grid["terbaik"] = ""
    grid.loc[(grid.nu == best_params["nu"]) & (grid.gamma == best_params["gamma"]), "terbaik"] = "*"
    grid.to_csv(reports / "grid_search.csv", index=False)

    for path_key in ("model", "scaler", "meta"):
        resolve(cfg["paths"][path_key]).parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(best_model, resolve(cfg["paths"]["model"]))
    joblib.dump(scaler, resolve(cfg["paths"]["scaler"]))
    meta = {
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "kernel": tr["kernel"], "nu": best_params["nu"], "gamma": best_params["gamma"],
        "features": FEATURES, "n_train": int(len(train)), "n_val": int(len(val)),
        "positive_class": positive, "selection": "max accuracy, tie-break min FPR",
        "versions": {"python": platform.python_version(), "scikit-learn": sklearn.__version__,
                     "numpy": np.__version__, "pandas": pd.__version__},
    }
    with open(resolve(cfg["paths"]["meta"]), "w", encoding="utf-8") as fh:
        json.dump(meta, fh, indent=2)
    log.info("Terbaik: nu=%s gamma=%s | disimpan: model, scaler, meta, grid_search.csv",
             best_params["nu"], best_params["gamma"])


if __name__ == "__main__":
    main()
