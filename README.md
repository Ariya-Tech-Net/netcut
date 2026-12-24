# netcut

A cross-platform CLI **and web dashboard** for managing a LAN **you own or
administer** — discover devices, temporarily block a device's internet access,
and measure per-device traffic.

> **Source-available · non-commercial** — by **[Ariya-Tech](http://ariya-tech.net/)** ·
> <http://ariya-tech.net/>


> ⚠️ **Use only on your own network.** This tool uses ARP spoofing. Running it
> against devices or networks you don't own or aren't authorized to manage is
> likely illegal and is not supported.

## Features

| Command   | What it does |
|-----------|--------------|
| `ifaces`  | List network interfaces and their IPv4 addresses. |
| `scan`    | ARP-scan your subnet and list every device (IP, MAC, vendor). |
| `cut`     | Block internet access for one or more devices until you stop it; ARP tables are restored on exit. |
| `monitor` | Measure per-device traffic — bytes up/down, packets, ports, DNS lookups. |

## Requirements

- **Python 3.9+**
- **Administrator / root privileges** (raw packet access).
- **Npcap** on Windows — <https://npcap.com>.
  During install, tick **“Install Npcap in WinPcap API-compatible Mode.”**
  Without it Scapy prints `No libpcap provider available !` and `scan`/`cut`/
  `monitor` won't work. (Linux/macOS use libpcap, usually already present.)

## Install

```bash
pip install -r requirements.txt
```

## Usage

Run from an **Administrator** terminal (Windows) or with **sudo** (Linux/macOS).

```bash
# List interfaces (use this to find the right --iface for your Wi-Fi)
py -m netcut ifaces

# Scan your Wi-Fi subnet
py -m netcut scan --iface "Wi-Fi"

# Cut internet for two devices until Ctrl+C (then access is restored)
py -m netcut cut 10.99.179.42 10.99.179.57 --iface "Wi-Fi"

# Monitor traffic for specific devices (active MITM — they stay online)
py -m netcut monitor 10.99.179.42 --iface "Wi-Fi"

# Passive monitor of the whole subnet (no spoofing; limited on switched Wi-Fi)
py -m netcut monitor --iface "Wi-Fi"
```

On Linux/macOS replace `py` with `python3` and prefix with `sudo`.

### Handy flags
- `--iface` — interface to use (names come from `netcut ifaces`).
- `--gateway` / `--cidr` — override auto-detection if needed.
- `--interval` — how often (s) ARP caches are re-poisoned (default 2).
- `--refresh` — monitor table refresh rate (default 2s).

## How it works

- **scan** broadcasts ARP requests across the subnet and lists responders.
- **cut** poisons the target's ARP cache (gateway → this host's MAC) and the
  gateway's cache (target → this host's MAC). This host does **not** forward,
  so the target's traffic is dropped. On exit, correct ARP replies are sent to
  both sides to restore normal routing.
- **monitor** does the same poisoning but enables **OS IP forwarding**, so the
  target stays online while its packets pass through this host and are counted.
  Only metadata (sizes, ports, DNS query names) is recorded — never payloads.

## Safety & scope notes

- Targets are validated to be on your own subnet; the gateway and this host
  can't be targeted.
- `cut` and active `monitor` restore ARP tables and reset IP forwarding when
  they stop (including on Ctrl+C).
- Active monitoring routes other devices' traffic through this machine. If
  other people share your network, their traffic metadata is visible in this
  mode — only run it where that's appropriate.
