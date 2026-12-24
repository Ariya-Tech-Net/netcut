"""Local persistence: device names/history, audit log, and device-type guessing.

State lives under ``~/.netcut/``:
  * ``devices.json`` — MAC -> {name, first_seen, last_seen}
  * ``audit.log``    — one JSON record per line of every cut/restore/etc.
"""

from __future__ import annotations

import json
import os
import threading
import time
from datetime import datetime
from typing import Any

CONFIG_DIR = os.path.join(os.path.expanduser("~"), ".netcut")
DEVICES_FILE = os.path.join(CONFIG_DIR, "devices.json")
AUDIT_FILE = os.path.join(CONFIG_DIR, "audit.log")

_lock = threading.RLock()


def _ensure() -> None:
    os.makedirs(CONFIG_DIR, exist_ok=True)


# --------------------------------------------------------------------------- #
# Device book (MAC -> metadata)
# --------------------------------------------------------------------------- #


def load_devices() -> dict[str, dict[str, Any]]:
    with _lock:
        try:
            with open(DEVICES_FILE, "r", encoding="utf-8") as fh:
                return json.load(fh)
        except Exception:
            return {}


def save_devices(book: dict[str, dict[str, Any]]) -> None:
    with _lock:
        _ensure()
        tmp = DEVICES_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(book, fh, indent=2)
        os.replace(tmp, DEVICES_FILE)


def note_seen(book: dict[str, dict[str, Any]], mac: str) -> bool:
    """Record a sighting. Returns True if this MAC was never seen before."""
    mac = (mac or "").lower()
    if not mac:
        return False
    now = time.time()
    is_new = mac not in book
    entry = book.setdefault(mac, {"name": "", "first_seen": now, "last_seen": now})
    entry["last_seen"] = now
    return is_new


def set_name(book: dict[str, dict[str, Any]], mac: str, name: str) -> None:
    mac = (mac or "").lower()
    entry = book.setdefault(mac, {"name": "", "first_seen": time.time(), "last_seen": time.time()})
    entry["name"] = name


# --------------------------------------------------------------------------- #
# Audit log
# --------------------------------------------------------------------------- #


def audit(action: str, **fields: Any) -> dict[str, Any]:
    _ensure()
    rec = {"ts": datetime.now().isoformat(timespec="seconds"), "action": action}
    rec.update(fields)
    with _lock:
        with open(AUDIT_FILE, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec) + "\n")
    return rec


def read_audit(limit: int = 200) -> list[dict[str, Any]]:
    try:
        with open(AUDIT_FILE, "r", encoding="utf-8") as fh:
            lines = fh.readlines()[-limit:]
        out = []
        for ln in lines:
            ln = ln.strip()
            if ln:
                try:
                    out.append(json.loads(ln))
                except Exception:
                    pass
        return list(reversed(out))
    except Exception:
        return []


# --------------------------------------------------------------------------- #
# Device-type guessing
# --------------------------------------------------------------------------- #

_VENDOR_HINTS = [
    (("apple",), "apple"),
    (("samsung", "xiaomi", "huawei", "oneplus", "oppo", "vivo", "google"), "phone"),
    (("raspberry",), "server"),
    (("espressif", "tuya", "sonoff", "shelly", "tp-link", "amazon", "nest",
      "ring", "wyze"), "iot"),
    (("intel", "dell", "lenovo", "asus", "hp", "micro-star", "gigabyte"), "computer"),
    (("netgear", "ubiquiti", "cisco", "mikrotik", "arris", "zyxel", "d-link",
      "aruba", "ruckus"), "network"),
    (("sony", "lg", "roku", "vizio", "hisense", "tcl"), "tv"),
]


def guess_type(vendor: str = "", name: str = "", is_gateway: bool = False,
               is_self: bool = False) -> str:
    if is_gateway:
        return "router"
    if is_self:
        return "computer"
    blob = f"{vendor} {name}".lower()
    for keys, kind in _VENDOR_HINTS:
        if any(k in blob for k in keys):
            return kind
    return "unknown"


TYPE_ICON = {
    "router": "🌐", "network": "🛰️", "computer": "💻", "apple": "",
    "phone": "📱", "iot": "🔌", "tv": "📺", "server": "🖥️", "unknown": "❔",
}
