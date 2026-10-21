"""Modul bersama untuk pengumpulan data, pelatihan, evaluasi, dan inferensi.

Definisi fitur SENGAJA dipusatkan di sini agar identik antara fase pelatihan
dan fase inferensi (FR-4.1). Jangan menduplikasi logika parsing di skrip lain.
"""
from __future__ import annotations

import csv
import json
import logging
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Optional

import numpy as np
import requests
import yaml

ROOT = Path(__file__).resolve().parents[1]

FEATURES = ["duration_sec", "packet_count", "byte_count", "src_port", "dst_port"]
LABEL_NORMAL = "normal"
LABEL_ANOMALY = "anomaly"
DATASET_COLUMNS = ["ts", "session_id", "scenario", "label", "device_id", "flow_id",
                   "src_ip", "dst_ip", *FEATURES]

log = logging.getLogger("sdn-ocsvm")


# --------------------------------------------------------------------------- #
# Konfigurasi dan utilitas umum
# --------------------------------------------------------------------------- #
def setup_logging(level: str = "INFO") -> None:
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )


def resolve(path: str | Path) -> Path:
    """Path relatif diinterpretasikan terhadap akar repositori."""
    p = Path(path)
    return p if p.is_absolute() else ROOT / p


def load_config(path: str | Path | None = None) -> dict:
    path = path or os.environ.get("SDN_CONFIG", "config/config.yaml")
    with open(resolve(path), encoding="utf-8") as fh:
        cfg = yaml.safe_load(fh)
    env = os.environ
    if env.get("ONOS_URL"):
        cfg["onos"]["url"] = env["ONOS_URL"]
    if env.get("ONOS_USER"):
        cfg["onos"]["user"] = env["ONOS_USER"]
    if env.get("ONOS_PASSWORD"):
        cfg["onos"]["password"] = env["ONOS_PASSWORD"]
    if env.get("ALLOY_URL"):
        cfg["siem"]["alloy_url"] = env["ALLOY_URL"]
    if env.get("POLL_INTERVAL"):
        cfg["polling"]["interval_s"] = float(env["POLL_INTERVAL"])
    if list(cfg.get("features", FEATURES)) != FEATURES:
        raise ValueError(f"Urutan fitur di config harus sama dengan {FEATURES}")
    return cfg


# --------------------------------------------------------------------------- #
# Parsing flow ONOS
# --------------------------------------------------------------------------- #
def extract_port(criteria: Optional[list], direction: str) -> int:
    """Ambil port TCP/UDP dari selector.criteria ONOS. direction: 'SRC' | 'DST'.

    Mengembalikan 0 bila tidak ada (mis. flow ICMP atau fwd belum dikonfigurasi
    dengan matchTcpUdpPorts=true).
    """
    wanted = (f"TCP_{direction}", f"UDP_{direction}")
    for c in criteria or []:
        if c.get("type") in wanted:
            return int(c.get("tcpPort") or c.get("udpPort") or 0)
    return 0


def extract_ip(criteria: Optional[list], direction: str) -> str:
    for c in criteria or []:
        if c.get("type") == f"IPV4_{direction}":
            return str(c.get("ip", "")).split("/")[0]
    return ""


@dataclass
class ParsedFlow:
    flow_id: str
    device_id: str
    state: str
    duration_sec: int
    packet_count: int
    byte_count: int
    src_port: int
    dst_port: int
    src_ip: str = ""
    dst_ip: str = ""

    @property
    def key(self) -> tuple[str, str]:
        return (self.device_id, self.flow_id)

    def vector(self) -> list[int]:
        return [self.duration_sec, self.packet_count, self.byte_count,
                self.src_port, self.dst_port]


def parse_flow(flow: dict) -> ParsedFlow:
    criteria = (flow.get("selector") or {}).get("criteria", [])
    return ParsedFlow(
        flow_id=str(flow.get("id", "")),
        device_id=str(flow.get("deviceId", "unknown")),
        state=str(flow.get("state", "")),
        duration_sec=int(flow.get("life", 0) or 0),
        packet_count=int(flow.get("packets", 0) or 0),
        byte_count=int(flow.get("bytes", 0) or 0),
        src_port=extract_port(criteria, "SRC"),
        dst_port=extract_port(criteria, "DST"),
        src_ip=extract_ip(criteria, "SRC"),
        dst_ip=extract_ip(criteria, "DST"),
    )


# Aplikasi control plane yang memasang flow permanen (punt LLDP / packet-in),
# bukan hasil pemetaan trafik data pengguna.
CONTROL_APPS = frozenset({"org.onosproject.core"})


def is_control_flow(raw: dict) -> bool:
    """True bila flow adalah aturan control plane, bukan trafik data.

    ONOS memasang flow permanen ber-`ETH_TYPE 0x88cc` (LLDP) lewat
    `org.onosproject.core`. Flow semacam ini tidak pernah kedaluwarsa, jadi
    `life`-nya terus membesar mengikuti uptime ONOS dan keluar dari rentang
    data latih — akibatnya selalu terbaca ANOMALY oleh model dan memenuhi
    panel status dengan alarm palsu yang tidak mewakili serangan apa pun.
    """
    return str(raw.get("appId", "")) in CONTROL_APPS or bool(raw.get("isPermanent"))


def select_flows(raw_flows: Iterable[dict]) -> list[ParsedFlow]:
    """FR-6.3: abaikan flow kosong, flow yang state-nya bukan ADDED, dan flow
    control plane (lihat `is_control_flow`)."""
    out = []
    for raw in raw_flows:
        if is_control_flow(raw):
            continue
        p = parse_flow(raw)
        if p.packet_count == 0 or p.state != "ADDED":
            continue
        out.append(p)
    return out


class OnosClient:
    def __init__(self, url: str, user: str, password: str, timeout: float = 5.0):
        self.url = url
        self.timeout = timeout
        self.session = requests.Session()
        self.session.auth = (user, password)

    def fetch_flows(self) -> list[dict]:
        resp = self.session.get(self.url, timeout=self.timeout)
        resp.raise_for_status()
        return resp.json().get("flows", [])

    def fetch_parsed(self) -> list[ParsedFlow]:
        return select_flows(self.fetch_flows())


class FlowDeduper:
    """FR-6.4: statistik ONOS kumulatif, jadi satu flow hanya diproses ulang
    bila jumlah paketnya berubah sejak polling sebelumnya."""

    def __init__(self) -> None:
        self._last: dict[tuple[str, str], int] = {}

    def changed(self, flows: list[ParsedFlow]) -> list[ParsedFlow]:
        fresh = []
        active = set()
        for f in flows:
            active.add(f.key)
            if self._last.get(f.key) != f.packet_count:
                fresh.append(f)
            self._last[f.key] = f.packet_count
        for k in [k for k in self._last if k not in active]:
            del self._last[k]
        return fresh


# --------------------------------------------------------------------------- #
# Loki Push API
# --------------------------------------------------------------------------- #
def build_loki_payload(entries: list[dict], job: str,
                       base_ns: Optional[int] = None) -> dict:
    """entries: [{'device_id':..., 'status':..., 'log': {...}}, ...]

    Label yang diindeks hanya job, device_id, status (kardinalitas rendah).
    Timestamp dibuat unik per entri (base_ns + indeks) agar urutan terjaga.
    """
    base = time.time_ns() if base_ns is None else base_ns
    streams: dict[tuple[str, str], list] = {}
    for i, e in enumerate(entries):
        key = (e["device_id"], e["status"])
        streams.setdefault(key, []).append(
            [str(base + i), json.dumps(e["log"], separators=(",", ":"))])
    return {"streams": [
        {"stream": {"job": job, "device_id": d, "status": s}, "values": v}
        for (d, s), v in streams.items()]}


def push_to_loki(session: requests.Session, url: str, payload: dict,
                 timeout: float = 3.0) -> None:
    resp = session.post(url, json=payload, timeout=timeout)
    resp.raise_for_status()


# --------------------------------------------------------------------------- #
# Pelabelan dataset berbasis jendela serangan
# --------------------------------------------------------------------------- #
@dataclass
class Window:
    session_id: str
    scenario: str
    start_ts: float
    end_ts: float


def load_windows(path: str | Path) -> list[Window]:
    p = resolve(path)
    if not p.exists():
        return []
    out = []
    with open(p, newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            out.append(Window(row["session_id"], row["scenario"],
                              float(row["start_ts"]), float(row["end_ts"])))
    return out


def label_flow(ts: float, session_id: str, src_ip: str, dst_ip: str,
               windows: list[Window], attacker_ip: str, lan_prefix: str,
               grace_s: float = 5.0) -> tuple[str, str]:
    """Anomali bila: dalam jendela serangan sesi yang sama DAN flow melibatkan
    penyerang (sumber atau tujuan) atau alamat di luar LAN (spoofed oleh
    --rand-source). Trafik h1/h2 selama jendela tetap berlabel normal."""
    for w in windows:
        if w.session_id != session_id:
            continue
        if not (w.start_ts <= ts <= w.end_ts + grace_s):
            continue
        outside = any(ip and not ip.startswith(lan_prefix) for ip in (src_ip, dst_ip))
        if attacker_ip in (src_ip, dst_ip) or outside:
            return LABEL_ANOMALY, w.scenario
    return LABEL_NORMAL, "normal"


# --------------------------------------------------------------------------- #
# Metrik evaluasi
# --------------------------------------------------------------------------- #
def _div(a: float, b: float) -> float:
    return a / b if b else float("nan")


def compute_metrics(y_true, y_pred, positive: str = LABEL_ANOMALY) -> dict:
    """y_true / y_pred memakai konvensi sklearn: +1 = normal, -1 = anomali.

    positive='anomaly' -> konvensi keamanan (anomali = kelas positif).
    positive='normal'  -> konvensi Sub-bab 2.7.1 skripsi (normal = positif).
    Selain itu dikembalikan sel confusion matrix bebas-konvensi:
    normal_ok, normal_as_anomaly, anomaly_ok, anomaly_as_normal.
    """
    yt, yp = np.asarray(y_true), np.asarray(y_pred)
    pos = -1 if positive == LABEL_ANOMALY else 1
    tp = int(((yt == pos) & (yp == pos)).sum())
    tn = int(((yt != pos) & (yp != pos)).sum())
    fp = int(((yt != pos) & (yp == pos)).sum())
    fn = int(((yt == pos) & (yp != pos)).sum())
    n = tp + tn + fp + fn
    precision, recall = _div(tp, tp + fp), _div(tp, tp + fn)
    f1 = _div(2 * precision * recall, precision + recall) \
        if not (np.isnan(precision) or np.isnan(recall)) else float("nan")
    return {
        "n": n, "tp": tp, "tn": tn, "fp": fp, "fn": fn,
        "accuracy": _div(tp + tn, n), "precision": precision, "recall": recall,
        "f1": f1, "fpr": _div(fp, fp + tn),
        "normal_ok": int(((yt == 1) & (yp == 1)).sum()),
        "normal_as_anomaly": int(((yt == 1) & (yp == -1)).sum()),
        "anomaly_ok": int(((yt == -1) & (yp == -1)).sum()),
        "anomaly_as_normal": int(((yt == -1) & (yp == 1)).sum()),
    }
