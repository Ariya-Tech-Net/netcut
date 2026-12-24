"""Command-line interface for netcut."""

from __future__ import annotations

import argparse
import ctypes
import os
import sys
import time

import psutil

from . import __version__
from .core import Cutter, NetworkInfo, get_mac, in_subnet, resolve_network, scan
from .monitor import TrafficMonitor, human_bytes, set_ip_forwarding

BANNER = r"""
  _ _  ___ _____ ___ _   _ _____
 | '_ \/ -_)_   _/ __| | | |_   _|   LAN device manager
 |_||_\___| |_| \___|\_,_| |_|     use only on networks you own
                                   open source · Ariya-Tech · ariya-tech.net
"""


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def _is_admin() -> bool:
    try:
        if os.name == "nt":
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        return os.geteuid() == 0
    except Exception:
        return False


def _enable_vt() -> None:
    """Enable ANSI escape handling on Windows consoles (no-op elsewhere)."""
    if os.name != "nt":
        return
    try:
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        kernel32.GetConsoleMode(handle, ctypes.byref(mode))
        kernel32.SetConsoleMode(handle, mode.value | 0x0004)  # ENABLE_VT
    except Exception:
        pass


def _require_admin() -> None:
    if _is_admin():
        return
    if os.name == "nt":
        # Npcap may be installed in unrestricted mode, which allows non-admin
        # capture. Warn and continue; raw ops will error clearly if blocked.
        print(
            "note: not running as Administrator. This works if Npcap was installed\n"
            "      without 'Restrict to Administrators'; otherwise re-run elevated.\n",
            file=sys.stderr,
        )
        return
    sys.exit(
        "error: raw network access requires root (sudo) privileges.\n"
        "  Re-run this command with sudo."
    )


def _resolve(args) -> NetworkInfo:
    try:
        return resolve_network(
            iface=getattr(args, "iface", None),
            gateway=getattr(args, "gateway", None),
            cidr=getattr(args, "cidr", None),
        )
    except RuntimeError as exc:
        sys.exit(f"error: {exc}")


def _print_net(net: NetworkInfo) -> None:
    print(f"  interface : {net.iface}")
    print(f"  host ip   : {net.my_ip}  ({net.my_mac})")
    print(f"  subnet    : {net.cidr}")
    print(f"  gateway   : {net.gateway_ip}")


# --------------------------------------------------------------------------- #
# Commands
# --------------------------------------------------------------------------- #


def cmd_ifaces(args) -> None:
    print("Available interfaces with IPv4 addresses:\n")
    for name, addrs in psutil.net_if_addrs().items():
        for a in addrs:
            if a.family.name == "AF_INET" and not a.address.startswith("127."):
                print(f"  {name:<28} {a.address}  /  {a.netmask}")


def cmd_scan(args) -> list:
    _require_admin()
    net = _resolve(args)
    print(BANNER)
    _print_net(net)
    print(f"\nScanning {net.cidr} ...\n")

    devices = scan(net, timeout=args.timeout)
    if not devices:
        print("  No devices answered. Try a longer --timeout or check --iface.")
        return []

    for i, d in enumerate(devices, 1):
        tag = ""
        if d.ip == net.gateway_ip:
            tag = "  <- gateway"
        elif d.ip == net.my_ip:
            tag = "  <- this host"
        print(f"  {i:>2}. {d}{tag}")
    print(f"\n  {len(devices)} device(s) found.")
    return devices


def cmd_cut(args) -> None:
    _require_admin()
    net = _resolve(args)
    print(BANNER)
    _print_net(net)

    # Resolve the gateway MAC up front — required for poisoning the return path.
    gw_mac = get_mac(net.gateway_ip, net)
    if not gw_mac:
        sys.exit(f"error: could not resolve gateway MAC for {net.gateway_ip}.")
    net.gateway_mac = gw_mac

    # Validate + resolve every requested target.
    resolved: list[tuple[str, str]] = []
    for ip in args.targets:
        if not in_subnet(ip, net):
            sys.exit(f"error: {ip} is not on your subnet {net.cidr}. Refusing.")
        if ip in (net.my_ip, net.gateway_ip):
            sys.exit(f"error: refusing to target {ip} (this host or the gateway).")
        mac = get_mac(ip, net)
        if not mac:
            print(f"  ! could not resolve MAC for {ip} — skipping.")
            continue
        resolved.append((ip, mac))

    if not resolved:
        sys.exit("error: no valid, reachable targets.")

    print("\nCutting internet access for:")
    for ip, mac in resolved:
        print(f"  - {ip}  ({mac})")
    print("\nPress Ctrl+C to stop and restore access.\n")

    cutter = Cutter(net, interval=args.interval)
    for ip, mac in resolved:
        cutter.add(ip, mac)

    try:
        with cutter:
            start = time.time()
            while True:
                elapsed = int(time.time() - start)
                print(f"\r  poisoning {len(resolved)} target(s)... {elapsed}s", end="", flush=True)
                time.sleep(1)
    except KeyboardInterrupt:
        print("\n\nRestoring ARP tables...")
    print("  Done. Access restored.")


def _render_monitor(stats, net: NetworkInfo, elapsed: int, mode: str) -> None:
    rows = sorted(stats, key=lambda s: s.total, reverse=True)
    print("\033[2J\033[H", end="")  # clear screen, home cursor
    print(BANNER)
    print(f"  mode: {mode}   iface: {net.iface}   elapsed: {elapsed}s   "
          "(Ctrl+C to stop)\n")
    header = f"  {'IP':<15} {'MAC':<18} {'DOWN':>10} {'UP':>10} {'PKTS':>8}  TOP DOMAINS"
    print(header)
    print("  " + "-" * (len(header) - 2))
    for s in rows:
        top = ", ".join(d for d, _ in s.domains.most_common(3))
        if len(top) > 40:
            top = top[:37] + "..."
        vendor = f" {s.vendor}" if s.vendor else ""
        print(
            f"  {s.ip:<15} {s.mac or '-':<18} "
            f"{human_bytes(s.recv):>10} {human_bytes(s.sent):>10} {s.packets:>8}  {top}"
        )
        if vendor.strip():
            print(f"      └ {vendor.strip()}")
    total_down = sum(s.recv for s in rows)
    total_up = sum(s.sent for s in rows)
    print(f"\n  totals: down {human_bytes(total_down)}  up {human_bytes(total_up)}")


def cmd_monitor(args) -> None:
    _require_admin()
    _enable_vt()
    net = _resolve(args)

    # Discover devices once to attach MAC/vendor metadata.
    print(BANNER)
    _print_net(net)
    print("\nDiscovering devices...")
    devices = scan(net, timeout=args.timeout)
    dev_by_ip = {d.ip: d for d in devices}

    active = bool(args.targets)
    if active:
        # MITM mode: validate targets, poison + forward so they stay online.
        gw_mac = get_mac(net.gateway_ip, net)
        if not gw_mac:
            sys.exit(f"error: could not resolve gateway MAC for {net.gateway_ip}.")
        net.gateway_mac = gw_mac

        target_ips: list[str] = []
        for ip in args.targets:
            if not in_subnet(ip, net):
                sys.exit(f"error: {ip} is not on your subnet {net.cidr}. Refusing.")
            if ip in (net.my_ip, net.gateway_ip):
                sys.exit(f"error: refusing to target {ip} (this host or gateway).")
            target_ips.append(ip)
        mode = "active MITM (forwarding ON — targets stay online)"
    else:
        # Passive mode: watch every discovered device, no poisoning.
        target_ips = [d.ip for d in devices if d.ip not in (net.gateway_ip,)]
        mode = "passive sniff (switched Wi-Fi shows limited traffic)"

    if not target_ips:
        sys.exit("error: no devices to monitor.")

    monitor = TrafficMonitor(net, target_ips)
    for ip in target_ips:
        d = dev_by_ip.get(ip)
        if d:
            monitor.set_device_meta(ip, d.mac, d.vendor)
        elif active:
            mac = get_mac(ip, net)
            if mac:
                monitor.set_device_meta(ip, mac, "")

    cutter = None
    forwarding_set = False
    try:
        if active:
            forwarding_set = set_ip_forwarding(True)
            if not forwarding_set:
                print(
                    "\n  ! Could not enable IP forwarding automatically.\n"
                    "    Targets may lose connectivity while monitored.\n"
                    "    On Windows this can need a reboot after enabling "
                    "IPEnableRouter; on Linux run as root.\n"
                )
                time.sleep(2)
            cutter = Cutter(net, interval=args.interval)
            for ip in target_ips:
                mac = monitor.stats[ip].mac or get_mac(ip, net)
                if mac:
                    cutter.add(ip, mac)
            cutter.start()

        monitor.start()
        start = time.time()
        while True:
            _render_monitor(monitor.snapshot(), net, int(time.time() - start), mode)
            time.sleep(args.refresh)
    except KeyboardInterrupt:
        print("\n\nStopping...")
    finally:
        monitor.stop()
        if cutter:
            cutter.stop()
        if forwarding_set:
            set_ip_forwarding(False)
        print("  Stopped. ARP tables restored, forwarding reset.")


def cmd_web(args) -> None:
    from .web import Engine, serve

    if not args.demo:
        _require_admin()
    engine = Engine(
        demo=args.demo,
        iface=getattr(args, "iface", None),
        gateway=getattr(args, "gateway", None),
        cidr=getattr(args, "cidr", None),
    )
    serve(engine, host=args.host, port=args.port,
          open_browser=not args.no_browser and not args.window,
          tray=args.tray, window=args.window)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="netcut",
        description="LAN device scanner and ARP-based access controller "
        "for networks you own or administer.",
    )
    p.add_argument("--version", action="version", version=f"netcut {__version__}")

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--iface", help="network interface to use (see `netcut ifaces`)")
    common.add_argument("--gateway", help="override the gateway IP")
    common.add_argument("--cidr", help="override the subnet, e.g. 192.168.1.0/24")

    sub = p.add_subparsers(dest="command", required=True)

    sp = sub.add_parser("ifaces", help="list network interfaces")
    sp.set_defaults(func=cmd_ifaces)

    sp = sub.add_parser("scan", parents=[common], help="discover devices on the subnet")
    sp.add_argument("--timeout", type=float, default=3.0, help="ARP scan timeout (s)")
    sp.set_defaults(func=cmd_scan)

    sp = sub.add_parser(
        "cut",
        parents=[common],
        help="block internet access for target IP(s) until Ctrl+C",
    )
    sp.add_argument("targets", nargs="+", help="target IP address(es) on your subnet")
    sp.add_argument("--interval", type=float, default=2.0, help="re-poison interval (s)")
    sp.set_defaults(func=cmd_cut)

    sp = sub.add_parser(
        "monitor",
        parents=[common],
        help="measure per-device traffic (active MITM, or passive with no IPs)",
    )
    sp.add_argument(
        "targets",
        nargs="*",
        help="target IP(s) for active MITM monitoring; omit for passive subnet watch",
    )
    sp.add_argument("--timeout", type=float, default=3.0, help="initial scan timeout (s)")
    sp.add_argument("--interval", type=float, default=2.0, help="re-poison interval (s)")
    sp.add_argument("--refresh", type=float, default=2.0, help="table refresh interval (s)")
    sp.set_defaults(func=cmd_monitor)

    sp = sub.add_parser(
        "web", parents=[common], help="launch the local web dashboard"
    )
    sp.add_argument("--port", type=int, default=8777, help="port (default 8777)")
    sp.add_argument("--host", default="127.0.0.1", help="bind host (default 127.0.0.1)")
    sp.add_argument(
        "--demo", action="store_true",
        help="run with simulated devices/traffic (no Npcap or admin needed)",
    )
    sp.add_argument("--no-browser", action="store_true", help="do not auto-open the browser")
    sp.add_argument("--window", action="store_true",
                    help="open in a standalone desktop window (needs pywebview; no external browser)")
    sp.add_argument("--tray", action="store_true", help="run in the system tray (needs pystray)")
    sp.set_defaults(func=cmd_web)

    return p


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
