import json

import numpy as np

from ml.common import (FEATURES, FlowDeduper, Window, build_loki_payload, compute_metrics,
                       extract_ip, extract_port, label_flow, parse_flow, select_flows)

TCP_FLOW = {
    "id": "281474979999999", "deviceId": "of:0000000000000001", "state": "ADDED",
    "life": 12, "packets": 480, "bytes": 528000,
    "selector": {"criteria": [
        {"type": "IPV4_SRC", "ip": "10.0.0.1/32"}, {"type": "IPV4_DST", "ip": "10.0.0.3/32"},
        {"type": "TCP_SRC", "tcpPort": 40000}, {"type": "TCP_DST", "tcpPort": 5201}]},
}


def test_extract_port_tcp_udp_and_missing():
    crit = TCP_FLOW["selector"]["criteria"]
    assert extract_port(crit, "SRC") == 40000
    assert extract_port(crit, "DST") == 5201
    assert extract_port([{"type": "UDP_DST", "udpPort": 53}], "DST") == 53
    assert extract_port([{"type": "ETH_TYPE"}], "DST") == 0
    assert extract_port(None, "SRC") == 0
    assert extract_ip(crit, "SRC") == "10.0.0.1"


def test_parse_flow_vector_order_matches_features():
    p = parse_flow(TCP_FLOW)
    assert FEATURES == ["duration_sec", "packet_count", "byte_count", "src_port", "dst_port"]
    assert p.vector() == [12, 480, 528000, 40000, 5201]


def test_select_flows_filters_empty_and_not_added():
    empty = {**TCP_FLOW, "packets": 0}
    pending = {**TCP_FLOW, "state": "PENDING_ADD"}
    assert len(select_flows([TCP_FLOW, empty, pending])) == 1


def test_select_flows_skips_control_plane_flows():
    # Flow punt LLDP permanen (org.onosproject.core) bukan trafik data.
    lldp = {
        "id": "281478909873040", "deviceId": "of:0000000000000001", "state": "ADDED",
        "life": 4975, "packets": 2891, "bytes": 401849,
        "appId": "org.onosproject.core", "isPermanent": True,
        "selector": {"criteria": [{"type": "ETH_TYPE", "ethType": "0x88cc"}]},
    }
    permanent_lain = {**TCP_FLOW, "id": "281478909873041", "isPermanent": True}
    hasil = select_flows([TCP_FLOW, lldp, permanent_lain])
    assert len(hasil) == 1
    assert hasil[0].flow_id == TCP_FLOW["id"]


def test_deduper_only_returns_changed_flows():
    d = FlowDeduper()
    f1 = parse_flow(TCP_FLOW)
    assert len(d.changed([f1])) == 1
    assert len(d.changed([f1])) == 0
    f2 = parse_flow({**TCP_FLOW, "packets": 500})
    assert len(d.changed([f2])) == 1
    assert d.changed([]) == []
    assert len(d.changed([f2])) == 1  # sudah dipangkas, dianggap baru


def test_loki_payload_format():
    entries = [
        {"device_id": "of:1", "status": "NORMAL", "log": {"a": 1}},
        {"device_id": "of:1", "status": "ANOMALY", "log": {"a": 2}},
        {"device_id": "of:1", "status": "NORMAL", "log": {"a": 3}},
    ]
    payload = build_loki_payload(entries, "sdn_ocsvm", base_ns=1_000)
    streams = {s["stream"]["status"]: s for s in payload["streams"]}
    assert set(streams) == {"NORMAL", "ANOMALY"}
    assert streams["NORMAL"]["stream"] == {"job": "sdn_ocsvm", "device_id": "of:1", "status": "NORMAL"}
    ts = [v[0] for v in streams["NORMAL"]["values"]]
    assert ts == ["1000", "1002"] and all(t.isdigit() for t in ts)
    assert json.loads(streams["ANOMALY"]["values"][0][1]) == {"a": 2}


def test_label_flow_rules():
    w = [Window("s1", "icmp_flood", 100.0, 160.0)]
    kw = dict(windows=w, attacker_ip="10.0.0.4", lan_prefix="10.0.0.", grace_s=5)
    assert label_flow(120, "s1", "10.0.0.4", "10.0.0.3", **kw) == ("anomaly", "icmp_flood")
    assert label_flow(120, "s1", "10.0.0.3", "10.0.0.4", **kw)[0] == "anomaly"   # balasan
    assert label_flow(120, "s1", "8.8.4.4", "10.0.0.3", **kw)[0] == "anomaly"    # spoofed
    assert label_flow(120, "s1", "10.0.0.1", "10.0.0.3", **kw)[0] == "normal"    # h1 sah
    assert label_flow(120, "other", "10.0.0.4", "10.0.0.3", **kw)[0] == "normal"  # sesi lain
    assert label_flow(164, "s1", "10.0.0.4", "10.0.0.3", **kw)[0] == "anomaly"   # grace
    assert label_flow(170, "s1", "10.0.0.4", "10.0.0.3", **kw)[0] == "normal"


def test_compute_metrics_both_conventions():
    y_true = np.array([1, 1, 1, 1, -1, -1])
    y_pred = np.array([1, 1, 1, -1, -1, 1])
    m = compute_metrics(y_true, y_pred, "anomaly")
    assert (m["tp"], m["tn"], m["fp"], m["fn"]) == (1, 3, 1, 1)
    assert m["fpr"] == 0.25 and abs(m["accuracy"] - 4 / 6) < 1e-9
    m2 = compute_metrics(y_true, y_pred, "normal")
    assert (m2["tp"], m2["tn"], m2["fp"], m2["fn"]) == (3, 1, 1, 1)
