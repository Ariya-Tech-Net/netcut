"""OS-level device discovery fallback.

Active ARP sweeps (``core.scan``) are unreliable on many Wi-Fi adapters and are
blocked entirely by AP client-isolation. This module discovers devices the way
the operating system does: a quick ping-sweep to populate the neighbor cache,
then a read of that cache (``arp -a``). Works without raw packet injection, so
it complements ``core.scan`` on networks where ARP sweeps come back empty.

Note: discovery working here does NOT imply cut/monitor will work — those still
require ARP injection and a network without client isolation.
"""

from __future__ import annotations

import ipaddress
import platform
import re
import socket
import subprocess
import threading
from typing import Optional

import psutil

from .core import Device, NetworkInfo, _vendor_lookup

_IS_WIN = platform.system() == "Windows"
_MAC_RE = re.compile(r"([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}")


def _ping(ip: str) -> None:
    if _IS_WIN:
        cmd = ["ping", "-n", "1", "-w", "500", ip]
    else:
        cmd = ["ping", "-c", "1", "-W", "1", ip]
    try:
        subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       timeout=2)
    except Exception:
        pass


def ping_sweep(cidr: str, workers: int = 64, limit: int = 1024) -> None:
    """Ping every host address in ``cidr`` to populate the OS neighbor cache."""
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return
    hosts = [str(h) for h in net.hosts()][:limit]
    sem = threading.Semaphore(workers)
    threads = []

    def task(ip):
        with sem:
            _ping(ip)

    for ip in hosts:
        t = threading.Thread(target=task, args=(ip,), daemon=True)
        t.start()
        threads.append(t)
    for t in threads:
        t.join(timeout=5)


def read_neighbor_cache() -> dict[str, str]:
    """Return {ip: mac} from the OS ARP/neighbor table."""
    out: dict[str, str] = {}
    try:
        res = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=10)
        text = res.stdout
    except Exception:
        return out
    for line in text.splitlines():
        ip_m = re.search(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b", line)
        mac_m = _MAC_RE.search(line)
        if ip_m and mac_m:
            ip = ip_m.group(1)
            mac = mac_m.group(0).replace("-", ":").lower()
            if mac in ("ff:ff:ff:ff:ff:ff",) or mac.startswith("01:00:5e"):
                continue  # broadcast / multicast
            out[ip] = mac
    return out


def list_interfaces() -> list[dict]:
    """List interfaces with an IPv4 address (friendly name, ip, netmask)."""
    out = []
    for name, addrs in psutil.net_if_addrs().items():
        for a in addrs:
            if a.family == socket.AF_INET and not a.address.startswith("127."):
                out.append({
                    "name": name,
                    "ip": a.address,
                    "netmask": a.netmask or "",
                    "link_local": a.address.startswith("169.254."),
                })
    # Real addresses first, then link-local; stable by name.
    out.sort(key=lambda i: (i["link_local"], i["name"]))
    return out


def os_scan(net: NetworkInfo, do_ping: bool = True) -> list[Device]:
    """Discover on-subnet devices via ping-sweep + OS neighbor cache."""
    if do_ping:
        ping_sweep(net.cidr)
    try:
        subnet = ipaddress.ip_network(net.cidr, strict=False)
    except ValueError:
        subnet = None

    devices: list[Device] = []
    for ip, mac in read_neighbor_cache().items():
        if subnet is not None:
            try:
                if ipaddress.ip_address(ip) not in subnet:
                    continue
            except ValueError:
                continue
        devices.append(Device(ip=ip, mac=mac, vendor=_vendor_lookup(mac)))
    return sorted(devices, key=lambda d: tuple(int(o) for o in d.ip.split(".")))
