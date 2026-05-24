"""Network utility functions — IP parsing, port range parsing, interface info."""

import ipaddress
import socket
import re
import os


def parse_targets(target_str: str) -> list[str]:
    """
    Parse a target string into a list of IP address strings.
    Supports: single IP, CIDR, dash-range (192.168.1.1-10), hostname.
    """
    targets = []
    parts = [t.strip() for t in target_str.split(",")]

    for part in parts:
        # CIDR notation
        if "/" in part:
            try:
                net = ipaddress.ip_network(part, strict=False)
                # Skip network and broadcast for /31 and below
                if net.prefixlen <= 30:
                    targets.extend(str(h) for h in net.hosts())
                else:
                    targets.extend(str(h) for h in net)
                continue
            except ValueError:
                pass

        # Dash range like 192.168.1.1-10 or 192.168.1.1-192.168.1.10
        if "-" in part:
            match = re.match(
                r"^(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(\d{1,3})-(\d{1,3})$", part
            )
            if match:
                prefix, start, end = match.group(1), int(match.group(2)), int(match.group(3))
                for i in range(start, end + 1):
                    targets.append(f"{prefix}{i}")
                continue

        # Try resolving as hostname or plain IP
        try:
            ipaddress.ip_address(part)
            targets.append(part)
        except ValueError:
            try:
                resolved = socket.gethostbyname(part)
                targets.append(resolved)
            except socket.gaierror:
                pass  # Skip unresolvable targets

    return list(dict.fromkeys(targets))  # Deduplicate, preserve order


def parse_ports(port_str: str) -> list[int]:
    """
    Parse a port specification string into a sorted list of ports.
    Supports: 80, 80,443, 1-1024, 80,443,8080-8090
    """
    ports = set()
    for part in port_str.split(","):
        part = part.strip()
        if "-" in part:
            start_s, end_s = part.split("-", 1)
            start, end = int(start_s.strip()), int(end_s.strip())
            for p in range(start, end + 1):
                if 1 <= p <= 65535:
                    ports.add(p)
        else:
            p = int(part)
            if 1 <= p <= 65535:
                ports.add(p)
    return sorted(ports)


def is_root() -> bool:
    return os.geteuid() == 0


def resolve_hostname(ip: str) -> str | None:
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror):
        return None


def get_local_networks() -> list[str]:
    """Return list of local network CIDRs (best-effort, no external deps)."""
    networks = []
    try:
        import subprocess
        result = subprocess.run(
            ["ifconfig"], capture_output=True, text=True, timeout=5
        )
        for line in result.stdout.splitlines():
            m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)\s+netmask\s+(0x[0-9a-f]+|\d+\.\d+\.\d+\.\d+)", line)
            if m:
                ip = m.group(1)
                mask_raw = m.group(2)
                if mask_raw.startswith("0x"):
                    mask_int = int(mask_raw, 16)
                    mask = socket.inet_ntoa(mask_int.to_bytes(4, "big"))
                else:
                    mask = mask_raw
                try:
                    net = ipaddress.IPv4Network(f"{ip}/{mask}", strict=False)
                    if not net.is_loopback:
                        networks.append(str(net))
                except ValueError:
                    pass
    except Exception:
        pass
    return networks


def is_local_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return addr.is_private
    except ValueError:
        return False
