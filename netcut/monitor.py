"""Per-device traffic monitoring.

Two modes:

* **active (MITM)** — ARP-poison the given targets *and* the gateway while
  OS IP-forwarding is enabled, so each target's packets flow through this host
  and can be counted. The targets stay online.
* **passive** — just sniff. On switched Wi-Fi this mostly sees broadcast and
  this host's own traffic, but it needs no poisoning.

Only traffic *metadata* is recorded (byte/packet counts, ports, DNS query
names). Packet payloads are never stored.
"""

from __future__ import annotations

import platform
import subprocess
import threading
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Optional

import logging

logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

from scapy.all import DNS, DNSQR, IP, TCP, UDP, sniff  # noqa: E402

from .core import Cutter, NetworkInfo


# --------------------------------------------------------------------------- #
# OS IP forwarding
# --------------------------------------------------------------------------- #


def set_ip_forwarding(enable: bool) -> bool:
    """Enable/disable OS IPv4 forwarding. Returns True on apparent success."""
    system = platform.system()
    try:
        if system == "Linux":
            with open("/proc/sys/net/ipv4/ip_forward", "w") as fh:
                fh.write("1\n" if enable else "0\n")
            return True
        if system == "Darwin":
            subprocess.run(
                ["sysctl", "-w", f"net.inet.ip.forwarding={1 if enable else 0}"],
                check=True,
                capture_output=True,
            )
            return True
        if system == "Windows":
            val = "enabled" if enable else "disabled"
            subprocess.run(
                ["netsh", "interface", "ipv4", "set", "global", f"forwarding={val}"],
                check=True,
                capture_output=True,
            )
            return True
    except Exception:
        return False
    return False


# --------------------------------------------------------------------------- #
# Stats
# --------------------------------------------------------------------------- #


def human_bytes(n: int) -> str:
    units = ["B", "KB", "MB", "GB", "TB"]
    f = float(n)
    for u in units:
        if f < 1024 or u == units[-1]:
            return f"{f:.1f} {u}" if u != "B" else f"{int(f)} B"
        f /= 1024
    return f"{f:.1f} TB"


@dataclass
class DeviceStat:
    ip: str
    mac: str = ""
    vendor: str = ""
    sent: int = 0  # bytes originating from the device
    recv: int = 0  # bytes destined to the device
    packets: int = 0
    ports: Counter = field(default_factory=Counter)
    domains: Counter = field(default_factory=Counter)
    first_seen: float = 0.0
    last_seen: float = 0.0

    @property
    def total(self) -> int:
        return self.sent + self.recv


class TrafficMonitor:
    """Sniffs and tallies per-device traffic for a set of target IPs."""

    def __init__(self, net: NetworkInfo, target_ips: list[str]):
        self.net = net
        self.targets = set(target_ips)
        self.stats: dict[str, DeviceStat] = {
            ip: DeviceStat(ip=ip) for ip in target_ips
        }
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def set_device_meta(self, ip: str, mac: str, vendor: str) -> None:
        with self._lock:
            if ip in self.stats:
                self.stats[ip].mac = mac
                self.stats[ip].vendor = vendor

    # -- packet handling ---------------------------------------------------- #

    def _handle(self, pkt) -> None:
        if IP not in pkt:
            return
        now = time.time()
        src, dst = pkt[IP].src, pkt[IP].dst
        size = len(pkt)

        with self._lock:
            for ip, is_src in ((src, True), (dst, False)):
                if ip not in self.stats:
                    continue
                st = self.stats[ip]
                if not st.first_seen:
                    st.first_seen = now
                st.last_seen = now
                st.packets += 1
                if is_src:
                    st.sent += size
                else:
                    st.recv += size

                # Port the device is talking to (the remote side's port).
                if TCP in pkt or UDP in pkt:
                    layer = pkt[TCP] if TCP in pkt else pkt[UDP]
                    remote_port = layer.dport if is_src else layer.sport
                    st.ports[remote_port] += 1

                # DNS query names the device looked up.
                if is_src and DNS in pkt and pkt[DNS].qr == 0 and DNSQR in pkt:
                    try:
                        name = pkt[DNSQR].qname.decode(errors="ignore").rstrip(".")
                        if name:
                            st.domains[name] += 1
                    except Exception:
                        pass

    # -- lifecycle ---------------------------------------------------------- #

    def _sniff_loop(self) -> None:
        bpf = " or ".join(f"host {ip}" for ip in self.targets) if self.targets else "ip"
        sniff(
            filter=bpf,
            iface=self.net.iface,
            prn=self._handle,
            store=False,
            stop_filter=lambda _p: self._stop.is_set(),
        )

    def start(self) -> None:
        self._stop.clear()
        self._thread = threading.Thread(target=self._sniff_loop, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=3)

    def snapshot(self) -> list[DeviceStat]:
        with self._lock:
            return [
                DeviceStat(
                    ip=s.ip,
                    mac=s.mac,
                    vendor=s.vendor,
                    sent=s.sent,
                    recv=s.recv,
                    packets=s.packets,
                    ports=Counter(s.ports),
                    domains=Counter(s.domains),
                    first_seen=s.first_seen,
                    last_seen=s.last_seen,
                )
                for s in self.stats.values()
            ]
