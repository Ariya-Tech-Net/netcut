"""Local web dashboard for netcut.

Serves a single-page UI plus a small JSON API backed by an :class:`Engine`
that wraps the core scan / cut / monitor operations. A ``demo`` mode provides
synthetic devices and traffic so the UI can be run and tested without Npcap or
administrator privileges.
"""

from __future__ import annotations

import json
import os
import random
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Optional

from . import store
from .monitor import human_bytes

STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")


def _friendly_iface(my_ip: Optional[str]) -> str:
    """Map an IP to its human-readable adapter name (e.g. 'Wi-Fi'), not the
    raw Npcap device path like ``\\Device\\NPF_{GUID}``."""
    if not my_ip:
        return ""
    try:
        import socket
        import psutil
        for name, addrs in psutil.net_if_addrs().items():
            for a in addrs:
                if a.family == socket.AF_INET and a.address == my_ip:
                    return name
    except Exception:
        pass
    return ""


def _is_admin() -> bool:
    try:
        from .core import is_elevated
        return is_elevated()
    except Exception:
        return False


# --------------------------------------------------------------------------- #
# Engine
# --------------------------------------------------------------------------- #


class Engine:
    """Stateful backend shared across HTTP requests (thread-safe)."""

    def __init__(self, demo: bool = False, iface: Optional[str] = None,
                 gateway: Optional[str] = None, cidr: Optional[str] = None):
        self.demo = demo
        self._lock = threading.RLock()
        self.error: Optional[str] = None

        # Live-operation objects (real mode only).
        self._cutter = None
        self._monitor = None
        self._net = None
        self._forwarding = False

        self.cut_ips: set[str] = set()       # manual, persistent cuts
        self.monitor_ips: set[str] = set()
        self._sched_cut: set[str] = set()    # cuts currently applied by a schedule
        self.schedules: list[dict[str, Any]] = []  # [{id, ip, start, end, enabled}]
        self.throttle: dict[str, int] = {}   # ip -> percent (0-100)
        self._sched_seq = 0

        # Device cache: ip -> {ip, mac, vendor, down, up, packets, domains, ports}
        self._devices: dict[str, dict[str, Any]] = {}
        # Rate sampling: ip -> {"down": Bps, "up": Bps}
        self._rates: dict[str, dict[str, float]] = {}
        self._last_sample: dict[str, tuple[int, int, float]] = {}

        # Persisted device book (MAC -> {name, first_seen, last_seen}).
        self._book = store.load_devices()
        self.new_macs: set[str] = set()

        self._stop = threading.Event()

        if demo:
            self._init_demo()
        else:
            self._init_real(iface, gateway, cidr)

        for worker in (self._sampler_loop, self._scheduler_loop, self._throttle_loop):
            threading.Thread(target=worker, daemon=True).start()

    # -- setup -------------------------------------------------------------- #

    def _init_real(self, iface, gateway, cidr) -> None:
        try:
            from .core import resolve_network
            self._net = resolve_network(iface=iface, gateway=gateway, cidr=cidr)
        except Exception as exc:  # pragma: no cover - env dependent
            self.error = str(exc)

    def _init_demo(self) -> None:
        self._net = type("Net", (), {})()
        self._net.iface = "Wi-Fi (demo)"
        self._net.my_ip = "10.99.179.105"
        self._net.my_mac = "aa:bb:cc:00:11:22"
        self._net.gateway_ip = "10.99.179.1"
        self._net.gateway_mac = "de:ad:be:ef:00:01"
        self._net.cidr = "10.99.179.0/24"
        demo_devs = [
            ("10.99.179.1", "de:ad:be:ef:00:01", "Netgear", "Router"),
            ("10.99.179.105", "aa:bb:cc:00:11:22", "Intel", "This host"),
            ("10.99.179.42", "3c:5a:b4:1f:22:08", "Apple", "iPhone"),
            ("10.99.179.57", "b8:27:eb:9a:14:ad", "Raspberry Pi", "pi-hole"),
            ("10.99.179.63", "f0:9f:c2:33:77:1c", "Ubiquiti", "Laptop"),
            ("10.99.179.88", "5c:cf:7f:aa:bb:cc", "Espressif", "Smart plug"),
        ]
        for ip, mac, vendor, label in demo_devs:
            self._devices[ip] = self._blank(ip, mac, vendor)
            store.note_seen(self._book, mac)
            if not self._book.get(mac.lower(), {}).get("name"):
                store.set_name(self._book, mac, label)
        store.save_devices(self._book)
        threading.Thread(target=self._demo_traffic, daemon=True).start()

    @staticmethod
    def _blank(ip: str, mac: str = "", vendor: str = "") -> dict[str, Any]:
        return {
            "ip": ip, "mac": mac, "vendor": vendor,
            "down": 0, "up": 0, "packets": 0, "domains": [], "ports": {},
        }

    def _demo_traffic(self) -> None:
        pools = ["netflix.com", "youtube.com", "github.com", "apple.com",
                 "cloudflare.com", "google.com", "spotify.com"]
        common_ports = [443, 443, 443, 80, 53, 123, 993, 8080]
        while not self._stop.is_set():
            with self._lock:
                for ip, d in self._devices.items():
                    if ip in (self._net.gateway_ip, self._net.my_ip):
                        continue
                    if self._is_cut(ip):
                        continue  # cut devices generate no traffic
                    scale = 1.0 - self.throttle.get(ip, 0) / 100.0
                    d["down"] += int(random.randint(2_000, 400_000) * scale)
                    d["up"] += int(random.randint(500, 60_000) * scale)
                    d["packets"] += max(1, int(random.randint(3, 120) * scale))
                    if random.random() < 0.25:
                        dom = random.choice(pools)
                        if dom not in d["domains"]:
                            d["domains"] = (d["domains"] + [dom])[-6:]
                    port = random.choice(common_ports)
                    d["ports"][str(port)] = d["ports"].get(str(port), 0) + 1
            self._stop.wait(1.0)

    # -- background workers ------------------------------------------------- #

    def _is_cut(self, ip: str) -> bool:
        return ip in self.cut_ips or ip in self._sched_cut

    def _sampler_loop(self) -> None:
        """Compute per-device byte/sec rates from cumulative counters."""
        while not self._stop.is_set():
            with self._lock:
                self._pull_monitor_stats()
                now = time.time()
                for ip, d in self._devices.items():
                    prev = self._last_sample.get(ip)
                    if prev:
                        dt = now - prev[2]
                        if dt > 0:
                            self._rates[ip] = {
                                "down": max(0, (d["down"] - prev[0]) / dt),
                                "up": max(0, (d["up"] - prev[1]) / dt),
                            }
                    self._last_sample[ip] = (d["down"], d["up"], now)
            self._stop.wait(1.0)

    def _scheduler_loop(self) -> None:
        """Apply time-window cut schedules (e.g. 23:00-07:00)."""
        while not self._stop.is_set():
            self._evaluate_schedules()
            self._stop.wait(15.0)

    def _throttle_loop(self) -> None:
        """Approximate bandwidth limiting by duty-cycling the cut (real mode).

        A device throttled at N% is poisoned for roughly N% of each tick, so on
        average ~N% of its traffic is dropped. (In demo mode the traffic
        generator scales volume directly instead.)
        """
        throttled_now: set[str] = set()
        while not self._stop.is_set():
            if not self.demo:
                with self._lock:
                    for ip, pct in list(self.throttle.items()):
                        if ip in self.cut_ips or ip in self._sched_cut:
                            continue
                        drop = (random.random() * 100) < pct
                        if drop and ip not in throttled_now:
                            throttled_now.add(ip)
                            self._throttle_apply(ip, True)
                        elif not drop and ip in throttled_now:
                            throttled_now.discard(ip)
                            self._throttle_apply(ip, False)
                    # Clear throttle for devices no longer throttled.
                    for ip in list(throttled_now):
                        if ip not in self.throttle:
                            throttled_now.discard(ip)
                            self._throttle_apply(ip, False)
            self._stop.wait(1.0)

    def _throttle_apply(self, ip: str, cut: bool) -> None:
        """Briefly poison/unpoison ``ip`` for throttling (real mode only)."""
        if self.demo:
            return
        try:
            from .core import Cutter, get_mac
            if cut:
                mac = self._devices.get(ip, {}).get("mac") or get_mac(ip, self._net)
                if not mac:
                    return
                if self._cutter is None:
                    self._cutter = Cutter(self._net)
                    self._cutter.start()
                self._cutter.add(ip, mac)
            elif self._cutter:
                self._cutter.remove(ip)
        except Exception:
            pass

    @staticmethod
    def _in_window(start: str, end: str, now: Optional[time.struct_time] = None) -> bool:
        t = now or time.localtime()
        cur = t.tm_hour * 60 + t.tm_min
        try:
            sh, sm = map(int, start.split(":"))
            eh, em = map(int, end.split(":"))
        except Exception:
            return False
        s, e = sh * 60 + sm, eh * 60 + em
        if s == e:
            return False
        return s <= cur < e if s < e else (cur >= s or cur < e)

    def _evaluate_schedules(self) -> None:
        with self._lock:
            want: set[str] = set()
            for rule in self.schedules:
                if rule.get("enabled") and self._in_window(rule["start"], rule["end"]):
                    want.add(rule["ip"])
            changed = (want - self._sched_cut) | (self._sched_cut - want)
            for ip in want - self._sched_cut:
                store.audit("schedule_cut", ip=ip)
            for ip in self._sched_cut - want:
                store.audit("schedule_restore", ip=ip)
            self._sched_cut = want
            for ip in changed:
                self._sync_cut(ip)

    # -- network info ------------------------------------------------------- #

    def network_info(self) -> dict[str, Any]:
        with self._lock:
            n = self._net
            if n is None:
                return {"error": self.error or "network not resolved"}
            info = {
                "iface": str(n.iface),
                "iface_friendly": self.demo and "Wi-Fi (demo)" or _friendly_iface(n.my_ip),
                "my_ip": n.my_ip, "my_mac": n.my_mac,
                "gateway_ip": n.gateway_ip, "cidr": n.cidr,
                "demo": self.demo, "error": self.error,
                "can_switch": not self.demo,
                "is_admin": True if self.demo else _is_admin(),
            }
            return info

    def interfaces(self) -> dict[str, Any]:
        from .discover import list_interfaces
        try:
            ifs = list_interfaces()
        except Exception as exc:
            return {"error": str(exc), "interfaces": []}
        cur_ip = getattr(self._net, "my_ip", None)
        for i in ifs:
            i["current"] = (i["ip"] == cur_ip)
        return {"interfaces": ifs, "demo": self.demo}

    def switch_iface(self, iface: str, gateway: Optional[str] = None,
                     cidr: Optional[str] = None) -> dict[str, Any]:
        if self.demo:
            return {"error": "interface switching is not available in demo mode"}
        from .core import resolve_network
        with self._lock:
            # Tear down any live operations on the OLD network (restores ARP).
            if self._monitor:
                self._monitor.stop(); self._monitor = None
            if self._cutter:
                self._cutter.stop(); self._cutter = None
            if self._forwarding:
                from .monitor import set_ip_forwarding
                set_ip_forwarding(False); self._forwarding = False
            try:
                new_net = resolve_network(iface=iface, gateway=gateway, cidr=cidr)
            except Exception as exc:
                return {"error": str(exc)}
            # Reset per-network state.
            self._net = new_net
            self.error = None
            self.cut_ips.clear(); self.monitor_ips.clear(); self._sched_cut.clear()
            self.throttle.clear(); self.schedules.clear()
            self._devices.clear(); self._rates.clear(); self._last_sample.clear()
            self.new_macs.clear()
            store.audit("switch_iface", iface=new_net.iface, cidr=new_net.cidr)
            return {"ok": True, "network": self.network_info()}

    # -- scan --------------------------------------------------------------- #

    def scan(self) -> dict[str, Any]:
        if self.demo:
            return {"devices": self._device_list()}
        try:
            from .core import scan as core_scan
            from .discover import os_scan
            # Merge active ARP sweep with OS-neighbor discovery (ping + arp -a),
            # so devices still appear on Wi-Fi where raw ARP sweeps are flaky.
            merged: dict[str, Any] = {}
            for dv in core_scan(self._net):
                merged[dv.ip] = dv
            for dv in os_scan(self._net):
                if dv.ip not in merged:
                    merged[dv.ip] = dv
            with self._lock:
                for dv in merged.values():
                    d = self._devices.setdefault(dv.ip, self._blank(dv.ip))
                    d["mac"], d["vendor"] = dv.mac, dv.vendor
                    if store.note_seen(self._book, dv.mac):
                        self.new_macs.add(dv.mac.lower())
                store.save_devices(self._book)
            return {"devices": self._device_list()}
        except Exception as exc:
            return {"error": str(exc), "devices": self._device_list()}

    def _pull_monitor_stats(self) -> None:
        """Copy live traffic monitor counters into the device cache (real mode)."""
        if self._monitor is None:
            return
        for st in self._monitor.snapshot():
            d = self._devices.setdefault(st.ip, self._blank(st.ip))
            d["down"], d["up"], d["packets"] = st.recv, st.sent, st.packets
            if st.mac:
                d["mac"] = st.mac
            if st.vendor:
                d["vendor"] = st.vendor
            d["domains"] = [dom for dom, _ in st.domains.most_common(6)]
            d["ports"] = {str(p): c for p, c in st.ports.most_common(8)}

    def _device_row(self, ip: str, d: dict[str, Any]) -> dict[str, Any]:
        mac = (d.get("mac") or "").lower()
        meta = self._book.get(mac, {})
        is_gw = ip == self._net.gateway_ip
        is_self = ip == self._net.my_ip
        rate = self._rates.get(ip, {"down": 0.0, "up": 0.0})
        row = dict(d)
        row.update({
            "name": meta.get("name", ""),
            "down_h": human_bytes(d["down"]),
            "up_h": human_bytes(d["up"]),
            "down_rate": rate["down"],
            "up_rate": rate["up"],
            "down_rate_h": human_bytes(int(rate["down"])) + "/s",
            "up_rate_h": human_bytes(int(rate["up"])) + "/s",
            "cut": self._is_cut(ip),
            "cut_manual": ip in self.cut_ips,
            "cut_scheduled": ip in self._sched_cut,
            "throttle": self.throttle.get(ip, 0),
            "monitoring": ip in self.monitor_ips,
            "is_gateway": is_gw,
            "is_self": is_self,
            "is_new": mac in self.new_macs and not (is_gw or is_self),
            "type": store.guess_type(d.get("vendor", ""), meta.get("name", ""), is_gw, is_self),
            "first_seen": meta.get("first_seen"),
            "last_seen": meta.get("last_seen"),
        })
        return row

    def _device_list(self) -> list[dict[str, Any]]:
        with self._lock:
            self._pull_monitor_stats()
            out = [self._device_row(ip, d) for ip, d in self._devices.items()]
            out.sort(key=lambda r: tuple(int(o) for o in r["ip"].split(".")))
            return out

    # -- cut ---------------------------------------------------------------- #

    def set_cut(self, ip: str, enabled: bool) -> dict[str, Any]:
        with self._lock:
            if ip in (self._net.gateway_ip, self._net.my_ip):
                return {"error": "refusing to cut the gateway or this host"}
            if enabled:
                self.cut_ips.add(ip)
            else:
                self.cut_ips.discard(ip)
            res = self._sync_cut(ip)
            if "error" not in res:
                store.audit("cut" if enabled else "restore", ip=ip, mode="manual")
            return res

    def _sync_cut(self, ip: str) -> dict[str, Any]:
        """Make the real ARP state match whether ``ip`` is effectively cut."""
        if self.demo:
            return {"ok": True}
        try:
            from .core import Cutter, get_mac, in_subnet
            if not in_subnet(ip, self._net):
                return {"error": f"{ip} is not on subnet {self._net.cidr}"}
            want = self._is_cut(ip)
            if want:
                if self._net.gateway_mac is None:
                    self._net.gateway_mac = get_mac(self._net.gateway_ip, self._net)
                if self._net.gateway_mac is None:
                    return {"error": "could not resolve gateway MAC"}
                mac = self._devices.get(ip, {}).get("mac") or get_mac(ip, self._net)
                if not mac:
                    return {"error": f"could not resolve MAC for {ip}"}
                if self._cutter is None:
                    self._cutter = Cutter(self._net)
                    self._cutter.start()
                self._cutter.add(ip, mac)
            else:
                if self._cutter and ip not in self.monitor_ips:
                    self._cutter.remove(ip)
                    if not self.cut_ips and not self._sched_cut and not self.monitor_ips:
                        self._cutter.stop()
                        self._cutter = None
            return {"ok": True}
        except Exception as exc:
            return {"error": str(exc)}

    # -- monitor ------------------------------------------------------------ #

    def set_monitor(self, ips: list[str], enabled: bool) -> dict[str, Any]:
        with self._lock:
            if self.demo:
                if enabled:
                    self.monitor_ips.update(ips)
                else:
                    self.monitor_ips.clear()
                return {"ok": True}
            try:
                return self._set_monitor_real(ips, enabled)
            except Exception as exc:
                return {"error": str(exc)}

    def _set_monitor_real(self, ips: list[str], enabled: bool) -> dict[str, Any]:
        from .core import Cutter, get_mac
        from .monitor import TrafficMonitor, set_ip_forwarding
        if enabled:
            if not ips:
                return {"error": "no targets given"}
            if self._net.gateway_mac is None:
                self._net.gateway_mac = get_mac(self._net.gateway_ip, self._net)
            self._forwarding = set_ip_forwarding(True)
            self._monitor = TrafficMonitor(self._net, ips)
            if self._cutter is None:
                self._cutter = Cutter(self._net)
                self._cutter.start()
            for ip in ips:
                mac = self._devices.get(ip, {}).get("mac") or get_mac(ip, self._net)
                if mac:
                    self._cutter.add(ip, mac)
                    self._monitor.set_device_meta(
                        ip, mac, self._devices.get(ip, {}).get("vendor", ""))
            self._monitor.start()
            self.monitor_ips.update(ips)
        else:
            if self._monitor:
                self._monitor.stop()
                self._monitor = None
            # Remove monitor-only targets from poisoning (keep explicit cuts).
            for ip in list(self.monitor_ips):
                if ip not in self.cut_ips and self._cutter:
                    self._cutter.remove(ip)
            self.monitor_ips.clear()
            if self._forwarding:
                set_ip_forwarding(False)
                self._forwarding = False
            if self._cutter and not self.cut_ips:
                self._cutter.stop()
                self._cutter = None
        return {"ok": True}

    # -- naming ------------------------------------------------------------- #

    def rename(self, ip: str, name: str) -> dict[str, Any]:
        with self._lock:
            mac = (self._devices.get(ip, {}).get("mac") or "").lower()
            if not mac:
                return {"error": f"unknown device {ip}"}
            store.set_name(self._book, mac, name.strip())
            store.save_devices(self._book)
            self.new_macs.discard(mac)
            store.audit("rename", ip=ip, mac=mac, name=name.strip())
            return {"ok": True}

    def acknowledge_new(self, ip: str) -> dict[str, Any]:
        with self._lock:
            mac = (self._devices.get(ip, {}).get("mac") or "").lower()
            self.new_macs.discard(mac)
            return {"ok": True}

    # -- throttle ----------------------------------------------------------- #

    def set_throttle(self, ip: str, percent: int) -> dict[str, Any]:
        with self._lock:
            if ip in (self._net.gateway_ip, self._net.my_ip):
                return {"error": "refusing to throttle the gateway or this host"}
            percent = max(0, min(100, int(percent)))
            if percent:
                self.throttle[ip] = percent
            else:
                self.throttle.pop(ip, None)
            store.audit("throttle", ip=ip, percent=percent)
            return {"ok": True, "percent": percent}

    # -- schedules ---------------------------------------------------------- #

    def add_schedule(self, ip: str, start: str, end: str) -> dict[str, Any]:
        with self._lock:
            if ip in (self._net.gateway_ip, self._net.my_ip):
                return {"error": "refusing to schedule the gateway or this host"}
            self._sched_seq += 1
            rule = {"id": self._sched_seq, "ip": ip, "start": start,
                    "end": end, "enabled": True}
            self.schedules.append(rule)
            store.audit("schedule_add", **rule)
            self._evaluate_schedules()
            return {"ok": True, "schedule": rule}

    def update_schedule(self, sid: int, enabled: bool) -> dict[str, Any]:
        with self._lock:
            for rule in self.schedules:
                if rule["id"] == sid:
                    rule["enabled"] = enabled
                    self._evaluate_schedules()
                    return {"ok": True}
            return {"error": "schedule not found"}

    def remove_schedule(self, sid: int) -> dict[str, Any]:
        with self._lock:
            self.schedules = [r for r in self.schedules if r["id"] != sid]
            store.audit("schedule_remove", id=sid)
            self._evaluate_schedules()
            return {"ok": True}

    # -- export / audit ----------------------------------------------------- #

    def export_csv(self) -> str:
        import csv
        import io
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["ip", "name", "mac", "vendor", "type", "status", "throttle_pct",
                    "down_bytes", "up_bytes", "down_bps", "up_bps", "packets", "domains"])
        for r in self._device_list():
            status = "cut" if r["cut"] else ("throttled" if r["throttle"] else "online")
            w.writerow([r["ip"], r["name"], r["mac"], r["vendor"], r["type"], status,
                        r["throttle"], r["down"], r["up"], int(r["down_rate"]),
                        int(r["up_rate"]), r["packets"], " ".join(r.get("domains", []))])
        return buf.getvalue()

    def state(self) -> dict[str, Any]:
        return {
            "network": self.network_info(),
            "devices": self._device_list(),
            "cut": sorted(self.cut_ips),
            "monitoring": sorted(self.monitor_ips),
            "schedules": list(self.schedules),
            "throttle": dict(self.throttle),
            "audit": store.read_audit(30),
        }

    def shutdown(self) -> None:
        self._stop.set()
        with self._lock:
            if self._monitor:
                self._monitor.stop()
            if self._cutter:
                self._cutter.stop()  # restores ARP tables
            if self._forwarding:
                from .monitor import set_ip_forwarding
                set_ip_forwarding(False)


# --------------------------------------------------------------------------- #
# HTTP handler
# --------------------------------------------------------------------------- #


def make_handler(engine: Engine):
    class Handler(BaseHTTPRequestHandler):
        server_version = "netcut/0.1"

        def log_message(self, *args):  # quiet
            pass

        def _json(self, obj, status=200):
            body = json.dumps(obj).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _file(self, path, ctype):
            try:
                with open(path, "rb") as fh:
                    body = fh.read()
            except FileNotFoundError:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self):
            length = int(self.headers.get("Content-Length", 0))
            if not length:
                return {}
            try:
                return json.loads(self.rfile.read(length) or b"{}")
            except Exception:
                return {}

        def _sse(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            try:
                while True:
                    payload = json.dumps(engine.state())
                    self.wfile.write(f"data: {payload}\n\n".encode())
                    self.wfile.flush()
                    time.sleep(1.0)
            except (BrokenPipeError, ConnectionResetError, OSError):
                return

        def _export(self, path):
            from urllib.parse import parse_qs, urlparse
            fmt = (parse_qs(urlparse(path).query).get("format", ["json"])[0]).lower()
            if fmt == "csv":
                body = engine.export_csv().encode()
                ctype, fname = "text/csv", "netcut-devices.csv"
            else:
                body = json.dumps(engine.state()["devices"], indent=2).encode()
                ctype, fname = "application/json", "netcut-devices.json"
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Disposition", f'attachment; filename="{fname}"')
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            route = self.path.split("?", 1)[0]
            if route in ("/", "/index.html"):
                return self._file(os.path.join(STATIC_DIR, "index.html"), "text/html; charset=utf-8")
            if route == "/api/network":
                return self._json(engine.network_info())
            if route == "/api/interfaces":
                return self._json(engine.interfaces())
            if route == "/api/scan":
                return self._json(engine.scan())
            if route == "/api/state":
                return self._json(engine.state())
            if route == "/api/events":
                return self._sse()
            if route == "/api/export":
                return self._export(self.path)
            self.send_error(404)

        def do_POST(self):
            data = self._read_json()
            route = self.path.split("?", 1)[0]
            if route == "/api/cut":
                if not data.get("ip"):
                    return self._json({"error": "ip required"}, 400)
                return self._json(engine.set_cut(data["ip"], bool(data.get("enabled"))))
            if route == "/api/monitor":
                ips = data.get("ips") or ([data["ip"]] if data.get("ip") else [])
                return self._json(engine.set_monitor(ips, bool(data.get("enabled"))))
            if route == "/api/switch-iface":
                if not data.get("iface"):
                    return self._json({"error": "iface required"}, 400)
                return self._json(engine.switch_iface(
                    data["iface"], data.get("gateway") or None, data.get("cidr") or None))
            if route == "/api/rename":
                return self._json(engine.rename(data.get("ip", ""), data.get("name", "")))
            if route == "/api/ack-new":
                return self._json(engine.acknowledge_new(data.get("ip", "")))
            if route == "/api/throttle":
                return self._json(engine.set_throttle(data.get("ip", ""), data.get("percent", 0)))
            if route == "/api/schedule":
                action = data.get("action")
                if action == "add":
                    return self._json(engine.add_schedule(
                        data.get("ip", ""), data.get("start", ""), data.get("end", "")))
                if action == "update":
                    return self._json(engine.update_schedule(
                        int(data.get("id", 0)), bool(data.get("enabled"))))
                if action == "remove":
                    return self._json(engine.remove_schedule(int(data.get("id", 0))))
                return self._json({"error": "unknown schedule action"}, 400)
            self.send_error(404)

    return Handler


def _run_tray(engine: "Engine", url: str, httpd) -> bool:
    """Run a system-tray icon (Open / Quit). Returns False if unavailable."""
    try:
        import pystray
        from PIL import Image, ImageDraw
    except Exception:
        return False
    import webbrowser
    img = Image.new("RGB", (64, 64), "#0d1117")
    d = ImageDraw.Draw(img)
    d.rectangle([14, 14, 50, 50], outline="#f5a623", width=5)
    d.line([14, 50, 50, 14], fill="#f05d5d", width=5)

    def on_open(icon, item):
        webbrowser.open(url)

    def on_quit(icon, item):
        httpd.shutdown()
        icon.stop()

    icon = pystray.Icon("netcut", img, "netcut — LAN dashboard", menu=pystray.Menu(
        pystray.MenuItem("Open dashboard", on_open, default=True),
        pystray.MenuItem("Quit", on_quit),
    ))
    icon.run()
    return True


def _run_window(engine: "Engine", url: str, httpd) -> bool:
    """Open the dashboard in a native desktop window (embedded WebView2 on
    Windows via pywebview) so no external browser is needed. Returns False if
    pywebview is not installed."""
    try:
        import webview  # pywebview
    except Exception:
        return False
    server_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    server_thread.start()
    try:
        webview.create_window("netcut — LAN dashboard", url, width=1200, height=820)
        webview.start()  # blocks until the window is closed
    finally:
        engine.shutdown()
        httpd.server_close()
    return True


def serve(engine: Engine, host: str = "127.0.0.1", port: int = 8777,
          open_browser: bool = True, tray: bool = False,
          window: bool = False) -> None:
    import atexit
    import threading
    import webbrowser

    atexit.register(engine.shutdown)  # restore ARP whatever kills the process
    url = f"http://{host}:{port}"
    httpd = ThreadingHTTPServer((host, port), make_handler(engine))
    print(f"\n  netcut dashboard → {url}"
          f"{'   [DEMO MODE]' if engine.demo else ''}")

    # Standalone-window mode: embedded native window, no external browser.
    if window:
        if _run_window(engine, url, httpd):
            return
        print("  (standalone window unavailable — install 'pywebview'. "
              "Opening in your browser instead.)")
        open_browser = True

    if open_browser:
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()

    if tray:
        server_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        server_thread.start()
        print("  Running in the system tray. Right-click the tray icon to quit.\n")
        if not _run_tray(engine, url, httpd):
            print("  (tray unavailable — install 'pystray' and 'Pillow'. "
                  "Falling back to Ctrl+C.)")
            try:
                server_thread.join()
            except KeyboardInterrupt:
                pass
        engine.shutdown()
        httpd.server_close()
        return

    # Foreground mode with signal-based shutdown.
    import signal
    for sig in (getattr(signal, "SIGINT", None), getattr(signal, "SIGTERM", None),
                getattr(signal, "SIGBREAK", None)):
        if sig is not None:
            try:
                signal.signal(sig, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
            except (ValueError, OSError):
                pass
    print("  Press Ctrl+C to stop.\n")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n  Shutting down...")
    finally:
        engine.shutdown()
        httpd.server_close()
