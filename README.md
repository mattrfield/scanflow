# scanflow

A beginner-friendly, colorful network scanner — nmap power, human-scale output.

![scanflow in action](docs/screenshot.svg)

---

## Why scanflow?

nmap is the gold standard for network scanning, but its raw output can be hard to interpret. scanflow wraps the same scanning techniques in a rich terminal UI with:

- **Animated scan stages** — Discovery → Port Scan → Service Detection → OS Fingerprint
- **Color-coded results** — open ports in green, filtered in yellow, closed in dim red
- **Risk badges** — `[CRITICAL]` / `[HIGH]` flags on dangerous open services (Redis, Docker API, MongoDB, Telnet, etc.)
- **Live progress bars** — watch ports resolve in real time
- **OS guessing** — TTL + TCP window size fingerprinting
- **Service version detection** — banner grabbing + protocol probing
- **Beginner explanations** — `--verbose` adds plain-English notes inline

---

## Feature parity with nmap

| nmap | scanflow | Description |
|------|----------|-------------|
| `-sS` | `--syn` / `-sS` | TCP SYN (stealth) scan — requires root |
| `-sT` | `--connect` / `-sT` | TCP Connect scan — no root needed |
| `-sU` | `--udp` / `-sU` | UDP scan — requires root |
| `-sn` | `--ping-only` / `-sn` | Host discovery only |
| `-sV` | `--version-detect` / `-sV` | Banner grab + service fingerprinting |
| `-O`  | `--os-detect` / `-O` | OS fingerprinting |
| `-A`  | `--aggressive` / `-A` | `-sV -O` combined |
| `-p 22,80-443` | `-p 22,80-443` | Port ranges |
| `-F`  | `-F` | Fast scan — top 100 ports |
| `--top-ports N` | `--top-ports N` | Top N most common ports |
| `-p-` | `-p-` | All 65535 ports |
| `-T0`…`-T5` | `-T 0`…`-T 5` | Timing templates |

---

## Installation

**Requirements:** Python 3.10+

```bash
git clone https://github.com/mattrfield/scanflow.git
cd scanflow
python3 -m venv .venv
.venv/bin/pip install -e .
```

For SYN scanning and OS detection, install [scapy](https://scapy.net/) (already in requirements):

```bash
.venv/bin/pip install scapy
```

---

## Usage

Run via the included launcher script (handles the virtualenv automatically):

```bash
# Basic scan — auto-selects connect or SYN based on privileges
./scanflow 192.168.1.1

# SYN scan a whole subnet (requires root)
sudo ./scanflow 192.168.1.0/24 -sS

# Specific ports with version detection
./scanflow 10.0.0.1 -p 22,80,443,8080 -sV

# Aggressive mode — version + OS + top 1000 ports
sudo ./scanflow 10.0.0.1 -A

# Verbose mode — adds plain-English explanations to every result
./scanflow 10.0.0.1 -A -v

# Fast scan — top 100 ports, verbose, save to results.txt
./scanflow 192.168.1.0/24 -F -v

# IP range + custom timing
sudo ./scanflow 10.0.0.1-20 -sS --top-ports 500 -T4
```

### All options

```
Usage: scanflow [OPTIONS] TARGETS...

TARGETS   IP, hostname, CIDR (192.168.1.0/24), or range (192.168.1.1-20).

Options:
  -sS, --syn             TCP SYN scan (stealth, requires root)
  -sT, --connect         TCP Connect scan (no root needed)
  -sU, --udp             UDP scan (requires root)
  -sn, --ping-only       Host discovery only — no port scan
  -p, --ports PORTS      Ports: 22,80 or 1-1024
  -F, --fast             Fast scan — top 100 ports
  --top-ports N          Scan top N ports (default 1000)
  -p-                    Scan all 65535 ports
  -sV, --version-detect  Probe open ports for service version
  -O,  --os-detect       Attempt OS fingerprinting
  -A,  --aggressive      Aggressive: -sV -O combined
  -T,  --timing 0-5      Timing template (0=paranoid … 5=insane, default 3)
  -v,  --verbose         Show explanations and extra detail
  --show-closed          Include closed ports in output
  --no-color             Disable colors
  -V,  --version         Show version and exit
  -h,  --help            Show help and exit
```

---

## Understanding timing templates

| Level | Name | Use case |
|-------|------|----------|
| `-T0` | Paranoid | IDS evasion — very slow |
| `-T1` | Sneaky | IDS evasion |
| `-T2` | Polite | Reduce bandwidth impact |
| `-T3` | Normal | Default — balanced |
| `-T4` | Aggressive | Fast — assumes reliable network |
| `-T5` | Insane | Fastest — may miss filtered ports |

---

## Understanding results

| Symbol | State | Meaning |
|--------|-------|---------|
| `●` green | open | A service is actively accepting connections |
| `◌` yellow | filtered | Packets blocked — likely a firewall |
| `○` dim | closed | Port reachable, no service listening |

**Risk levels** are shown for open ports:

| Badge | Services |
|-------|----------|
| `[CRITICAL]` | Redis (unauth), MongoDB (unauth), Memcached, Docker API (unauth) |
| `[HIGH]` | MySQL, PostgreSQL, Telnet, FTP, RDP, VNC, SMB, LDAP, Elasticsearch |
| `[MEDIUM]` | SSH, HTTP, SNMP, rsync, WinRM |
| `[LOW]` | HTTPS, SMTP/S, IMAP/S |

---

## How scans work (for beginners)

**TCP Connect scan** (`-sT`, no root needed): Opens a full TCP connection to each port. If it connects — port is open. If refused — closed. If it times out — filtered. This is the most reliable method but leaves connection logs.

**TCP SYN scan** (`-sS`, requires root): Sends only the first packet of a TCP handshake (SYN). If the target replies SYN/ACK — port is open, and scanflow immediately sends RST to close it without completing the connection. Faster and stealthier; often called a "half-open" scan.

**Host discovery**: Before scanning ports, scanflow checks whether each target is alive using ARP (for local network), ICMP ping, and TCP probes. This avoids wasting time on dead IPs.

**Service detection** (`-sV`): Connects to each open port, waits for a banner (the first thing many services send on connection), then sends protocol-specific probes to identify the service and version.

**OS fingerprinting** (`-O`): Analyses the IP TTL and TCP window size in responses. Different operating systems use different defaults — Linux uses TTL 64 and window 64240, Windows uses TTL 128 and window 8192, Cisco uses TTL 255.

---

## Project structure

```
scanflow/
├── scanflow           # Shell launcher — use this
├── scanflow.py        # CLI entry point (click)
├── scanners/
│   ├── host_discovery.py    # ARP + ICMP + TCP ping fallback
│   ├── port_scanner.py      # SYN (scapy) + connect + UDP
│   ├── service_detector.py  # Banner grabbing + protocol fingerprinting
│   └── os_detector.py       # TTL + TCP window fingerprinting
├── ui/
│   ├── banner.py            # ASCII art header
│   └── display.py           # All Rich output (tables, progress, colors)
└── utils/
    ├── network.py            # IP/CIDR/range/port parsing
    └── ports_db.py           # ~200 service entries + top-1000 port list
```

---

## Legal & ethical use

scanflow is intended for:
- Scanning **your own** networks and systems
- Authorized penetration testing engagements
- CTF competitions and security labs
- Learning and education

**Do not scan networks or systems you do not own or have explicit permission to test.** Unauthorized network scanning may be illegal in your jurisdiction.

---

## License

MIT
