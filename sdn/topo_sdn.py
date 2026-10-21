#!/usr/bin/env python3
"""Topologi Mininet untuk purwarupa deteksi anomali SDN (Bab III).

Topologi (Diagram 3.1):

    h1 10.0.0.1 ─┐
    h2 10.0.0.2 ─┼── s1 ── s2 ── h3 10.0.0.3   (target, server iperf3)
    h4 10.0.0.4 ─┘     │
                        └── OpenFlow 1.3 -> tcp:127.0.0.1:6653 --> ONOS

s1 dan s2 adalah Open vSwitch sebagai data plane; keputusan forwarding diambil
ONOS (control plane) lewat aplikasi reactive forwarding. Keempat host memakai
alamat 10.0.0.0/24 sesuai `config/config.yaml` (`topology.lan_prefix`), sehingga
alamat yang diacak oleh `hping3 --rand-source` terbaca sebagai di luar LAN oleh
aturan pelabelan di `ml/common.py:label_flow`.

s1 menghimpun h1/h2 (pengguna sah) dan h4 (penyerang); s2 melayani h3. Dua
lompatan membuat trafik h4 -> h3 menghasilkan flow pada dua `device_id`
berbeda, sehingga panel Loki memperlihatkan lintas alur serangan.

Prasyarat: ONOS sudah hidup dan `make onos-setup` sudah dijalankan.

    make topo            # CLI interaktif
    make topo-test       # pemeriksaan kesehatan testbed (ping + host/link/flow + AC-2)
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import sys
import time
import urllib.error
import urllib.request
from functools import partial

from mininet.clean import cleanup
from mininet.cli import CLI
from mininet.link import TCLink
from mininet.log import info, output, setLogLevel, warn
from mininet.net import Mininet
from mininet.node import OVSSwitch, RemoteController

CONTROLLER_HOST = "127.0.0.1"
CONTROLLER_PORT = 6653
ONOS_BASE = "http://localhost:8181"
# Selaras dengan config/config.yaml -> onos. Dapat dioverride lewat lingkungan.
ONOS_USER = os.environ.get("ONOS_USER", "onos")
ONOS_PASSWORD = os.environ.get("ONOS_PASSWORD", "rocks")

# Waktu beri ONOS menyelesaikan handshake, LLDP, dan penemuan host/link sebelum
# uji dimulai. Tanpa jeda ini uji memperoleh hasil yang tidak deterministik.
SETTLE_S = 3.0

# Harus sinkron dengan config/config.yaml -> topology
HOST_IP = {"h1": "10.0.0.1", "h2": "10.0.0.2", "h3": "10.0.0.3", "h4": "10.0.0.4"}

HOSTS = list(HOST_IP)                 # h1..h4
SWITCHES = ["s1", "s2"]
LINKS = [("s1", "s2"), ("s1", "h1"), ("s1", "h2"), ("s1", "h4"), ("s2", "h3")]


# --------------------------------------------------------------------------- #
# Akses REST ONOS (berautentikasi - tanpa itu ONOS membalas 401)
# --------------------------------------------------------------------------- #
def _request(path: str, timeout: float = 5.0):
    token = base64.b64encode(f"{ONOS_USER}:{ONOS_PASSWORD}".encode()).decode()
    return urllib.request.Request(ONOS_BASE + path,
                                  headers={"Authorization": f"Basic {token}"})


def onos_get(path: str, timeout: float = 5.0):
    with urllib.request.urlopen(_request(path, timeout), timeout=timeout) as resp:
        return json.load(resp)


def onos_reachable(timeout_s: float = 2.0, attempts: int = 20) -> bool:
    """True bila REST API ONOS menjawab.

    Pakai autentikasi dasar: tanpa itu ONOS membalas 401 dan pemeriksaan ini
    akan salah menyimpulkan ONOS mati. 401 artinya ONOS HIDUP tetapi
    kredensial ditolak - tetap dianggap siap karena koneksi OpenFlow tidak
    memakai kredensial tersebut, tetapi pengguna diperingatkan agar
    `make onos-setup` tidak gagal nanti.
    """
    for attempt in range(attempts):
        try:
            onos_get("/onos/v1/devices", timeout_s)
            return True
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403):
                warn(f"[!] ONOS hidup tetapi menolak kredensial {ONOS_USER}:*** "
                     f"(HTTP {exc.code}). Periksa ONOS_USER/ONOS_PASSWORD.")
                return True
        except Exception:  # noqa: BLE001
            pass
        if attempt < attempts - 1:
            time.sleep(1.0)
    return False


# --------------------------------------------------------------------------- #
# Topologi
# --------------------------------------------------------------------------- #
def build_net() -> Mininet:
    # waitConnected=True: net.start() menahan eksekusi sampai s1 dan s2 benar-
    # benar menyelesaikan handshake OpenFlow dengan ONOS. Tanpa ini uji berjalan
    # di atas data plane yang setengah siap dan hasilnya tidak konsisten.
    switch = partial(OVSSwitch, protocols="OpenFlow13")
    net = Mininet(topo=None, controller=None, switch=switch, link=TCLink,
                   autoSetMacs=True, waitConnected=True)
    net.addController(RemoteController("c0", ip=CONTROLLER_HOST, port=CONTROLLER_PORT))
    for name in HOSTS:
        net.addHost(name, ip=f"{HOST_IP[name]}/24")
    for i, name in enumerate(SWITCHES, start=1):
        net.addSwitch(name, dpid=f"{i:016x}")
    for a, b in LINKS:
        net.addLink(a, b)
    return net


# --------------------------------------------------------------------------- #
# Pemeriksaan kesehatan (make topo-test)
# --------------------------------------------------------------------------- #
def _count(data: dict, key: str) -> int:
    v = data.get(key, [])
    return len(v) if isinstance(v, list) else 0


def health(net: Mininet) -> int:
    """AC-1 (konektivitas), penemuan topology ONOS, dan AC-2 (pemetaan port).

    Mengembalikan 0 bila semua pemeriksaan lulus.
    """
    failures: list[str] = []

    def verdict(ok: bool, label: str, detail: str = "") -> None:
        mark = "OK " if ok else "XX "
        output(f"    [{mark}] {label}{(' - ' + detail) if detail else ''}\n")
        if not ok:
            failures.append(label)

    output("\n*** [1/4] Konektivitas (pingall dua kali)\n")
    time.sleep(SETTLE_S)
    first = net.pingAll()
    time.sleep(2.0)
    second = net.pingAll()

    # Ping pertama wajar masih kehilangan paket: ONOS baru memasang flow rule
    # reaktif dan menyelesaikan penemuan ARP. Yang wajib bersih adalah putaran
    # kedua, saat cache ARP dan flow rule sudah terbentuk.
    verdict(second == 0, "AC-1 pingall putaran ke-2 = 0% dropped",
            f"putaran-1 {first:.0f}% -> putaran-2 {second:.0f}%")

    output("\n*** [2/4] Penemuan topology ONOS\n")
    try:
        devices = onos_get("/onos/v1/devices")
        links = onos_get("/onos/v1/links")
        hosts = onos_get("/onos/v1/hosts")
        flows = onos_get("/onos/v1/flows")
    except Exception as exc:  # noqa: BLE001
        verdict(False, "REST ONOS dapat dibaca", str(exc))
        return 1

    n_dev = _count(devices, "devices")
    n_link = _count(links, "links")
    n_host = _count(hosts, "hosts")
    verdict(n_dev >= 2, "switch terdaftar di ONOS", f"{n_dev}/2")
    verdict(n_link >= 1, "link s1<->s2 terdeteksi (butuh LLDP)",
            f"{n_link} link")
    verdict(n_host >= len(HOSTS), "host terdeteksi (butuh proxyarp)",
            f"{n_host}/{len(HOSTS)} host")

    output("\n*** [3/4] AC-2: pemetaan port TCP/UDP pada flow rule\n")
    # Kirim trafik TCP nyata; port hanya terpetakan bila matchTcpUdpPorts=true.
    h1, h3 = net.get("h1"), net.get("h3")
    h3.cmd("pkill iperf3")
    h3.cmd("iperf3 -s -D -p 5201")
    time.sleep(1.0)
    # iperf3 hanya menerima SATU syarat berhenti: -n ATAU -t. Menggabungkan
    # keduanya membuat perintah ditolak ("only one test end condition"), tidak
    # ada trafik TCP, dan AC-2 gagal palsu meski matchTcpUdpPorts=true.
    h1.cmd(f"iperf3 -c {h3.IP()} -n 128K")
    h3.cmd("pkill iperf3")
    time.sleep(2.0)

    flows = onos_get("/onos/v1/flows")
    tcp_ports = []
    for f in flows.get("flows", []):
        for c in (f.get("selector", {}).get("criteria") or []):
            if c.get("type", "").startswith(("TCP_", "UDP_")) and \
                    (c.get("tcpPort") or c.get("udpPort")):
                tcp_ports.append((c["type"], c.get("tcpPort") or c.get("udpPort")))
    verdict(bool(tcp_ports), "flow rule memuat port TCP/UDP (matchTcpUdpPorts=true)",
            ", ".join(f"{t}={p}" for t, p in tcp_ports[:6]) or "tidak ada")

    output("\n*** [4/4] Ringkasan\n")
    output(f"    devices={n_dev} links={n_link} hosts={n_host} "
           f"flows={_count(flows, 'flows')}\n")

    if failures:
        output(f"\n[!] GAGAL ({len(failures)}): " + "; ".join(failures) + "\n")
        output("    -> lihat bagian Troubleshooting di PANDUAN.md\n")
        return 1
    output("\n[+] SELURUH PEMERIKSAAN LULUS. Testbed siap mengumpulkan data.\n")
    return 0


# --------------------------------------------------------------------------- #
def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--skip-onos-check", action="store_true",
                    help="Lewati pemeriksaan REST ONOS (mis. uji offline)")
    ap.add_argument("--test", action="store_true",
                    help="Pemeriksaan kesehatan testbed lalu keluar (tanpa CLI)")
    args = ap.parse_args()

    if args.skip_onos_check:
        info("*** Pemeriksaan ONOS dilewati.\n")
    else:
        info(f"*** Menunggu REST ONOS di {ONOS_BASE} ...")
        if not onos_reachable():
            sys.exit("\n[!] ONOS belum siap. Jalankan `bin/onos-service start` "
                     "lalu `make onos-setup` sebelum `make topo`.")
        info(" OK\n")

    cleanup()  # buang switch/namespace sisa dari sesi sebelumnya

    net = build_net()
    rc = 0
    try:
        info(f"*** Menghidupkan jaringan (OpenFlow 1.3 -> {CONTROLLER_HOST}:{CONTROLLER_PORT})\n")
        net.start()   # menunggu seluruh switch terhubung (waitConnected=True)
        for sw in net.switches:
            ports = sw.vsctl("list-ports", sw.name).replace("\n", " ").strip()
            info(f"*** {sw.name} dpid={sw.dpid} port=[{ports}]\n")

        info(f"*** h1({HOST_IP['h1']}) h2({HOST_IP['h2']}) -> s1 <-> s2 -> "
             f"h3({HOST_IP['h3']}) | h4({HOST_IP['h4']}) = penyerang\n")

        if args.test:
            rc = health(net)
        else:
            info("*** Mininet CLI (ketik `exit` untuk berhenti)\n")
            CLI(net)
    finally:
        info("*** Menghentikan jaringan\n")
        net.stop()
        cleanup()
    return rc


if __name__ == "__main__":
    setLogLevel("info")
    sys.exit(main())
