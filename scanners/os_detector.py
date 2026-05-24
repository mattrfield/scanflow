"""OS fingerprinting via TTL analysis, TCP window size, and TCP option ordering."""

import socket
import time
from typing import Optional

from scanners.base import OSInfo

SCAPY_AVAILABLE = False
try:
    from scapy.all import IP, TCP, ICMP, sr1, conf
    conf.verb = 0
    SCAPY_AVAILABLE = True
except ImportError:
    pass

# TTL → OS family. Real-world TTL is initial_ttl minus hops.
TTL_MAP = [
    (255, 250, "Cisco IOS / Solaris",     "network"),
    (128, 125, "Windows",                  "windows"),
    (64,  60,  "Linux / macOS / FreeBSD", "unix"),
    (64,  58,  "Linux",                   "linux"),
    (255, 248, "Solaris / Cisco",         "network"),
]

# TCP window sizes seen in SYN/ACK responses (initial window size → OS hint)
WIN_MAP = {
    65535: ("BSD / macOS / older Windows", "unix"),
    29200: ("Linux 3.x+",                  "linux"),
    14600: ("Linux 2.x",                   "linux"),
    8192:  ("Windows 7 / Server 2008",     "windows"),
    16384: ("OpenBSD",                     "unix"),
    32768: ("Linux / FreeBSD",             "linux"),
    64240: ("Linux 4.x / 5.x",            "linux"),
    65280: ("macOS / iOS",                 "macos"),
    16460: ("Linux",                       "linux"),
    5840:  ("Linux (older)",               "linux"),
    2048:  ("Cisco",                       "network"),
    4096:  ("Cisco",                       "network"),
}


class OSDetector:
    def __init__(self, timeout: float = 2.0):
        self.timeout = timeout

    def detect(self, host: str, open_ports: list[int]) -> OSInfo:
        info = OSInfo()
        evidence: list[tuple[int, str, str, str]] = []  # (confidence, guess, type, reason)

        # ICMP TTL probe
        ttl_info = self._icmp_ttl_probe(host)
        if ttl_info:
            ttl, guess, os_type = ttl_info
            info.ttl = ttl
            confidence = 55 if ttl in (64, 128, 255) else 40
            evidence.append((confidence, guess, os_type, f"ICMP TTL={ttl}"))

        # TCP window probe on an open port
        if open_ports and SCAPY_AVAILABLE:
            win_info = self._tcp_window_probe(host, open_ports[0])
            if win_info:
                win, guess, os_type = win_info
                confidence = 70
                evidence.append((confidence, guess, os_type, f"TCP window={win}"))

        if not evidence:
            info.guess = "Unknown"
            info.confidence = 0
            return info

        # Weight evidence by confidence
        evidence.sort(reverse=True)
        total_confidence = sum(e[0] for e in evidence)
        score_map: dict[str, list] = {}
        for conf, guess, os_type, reason in evidence:
            key = os_type
            if key not in score_map:
                score_map[key] = [0, guess, os_type, []]
            score_map[key][0] += conf
            score_map[key][3].append(reason)

        best = max(score_map.values(), key=lambda x: x[0])
        info.guess = best[1]
        info.os_type = best[2]
        info.confidence = min(int(best[0] / total_confidence * 100), 95)
        info.details = best[3]

        return info

    def _icmp_ttl_probe(self, host: str) -> Optional[tuple[int, str, str]]:
        if SCAPY_AVAILABLE:
            try:
                pkt = IP(dst=host) / ICMP()
                reply = sr1(pkt, timeout=self.timeout, verbose=0)
                if reply and reply.haslayer(IP):
                    ttl = reply[IP].ttl
                    return (ttl, *self._ttl_to_os(ttl))
            except Exception:
                pass

        # subprocess ping fallback to get TTL
        try:
            import subprocess, re
            res = subprocess.run(
                ["ping", "-c", "1", "-t", "2", host],
                capture_output=True, text=True, timeout=4,
            )
            m = re.search(r"ttl=(\d+)", res.stdout, re.IGNORECASE)
            if m:
                ttl = int(m.group(1))
                return (ttl, *self._ttl_to_os(ttl))
        except Exception:
            pass
        return None

    def _tcp_window_probe(self, host: str, port: int) -> Optional[tuple[int, str, str]]:
        try:
            import random
            pkt = IP(dst=host) / TCP(
                dport=port, sport=random.randint(1025, 65534),
                flags="S", seq=random.randint(0, 2**32 - 1),
            )
            reply = sr1(pkt, timeout=self.timeout, verbose=0)
            if reply and reply.haslayer(TCP):
                flags = reply[TCP].flags
                if flags & 0x12:  # SYN-ACK
                    win = reply[TCP].window
                    # Send RST
                    from scapy.all import IP as _IP, TCP as _TCP, send
                    send(
                        _IP(dst=host) / _TCP(
                            dport=port, sport=pkt[TCP].sport,
                            flags="R", seq=reply[TCP].ack,
                        ),
                        verbose=0,
                    )
                    guess, os_type = self._window_to_os(win)
                    if guess:
                        return (win, guess, os_type)
        except Exception:
            pass
        return None

    @staticmethod
    def _ttl_to_os(ttl: int) -> tuple[str, str]:
        # Initial TTLs are 64, 128, or 255. Subtract hops (assume < 15)
        if ttl > 200:
            return "Cisco IOS / Solaris / Network device", "network"
        elif ttl > 100:
            return "Windows", "windows"
        elif ttl > 50:
            return "Linux / macOS / Unix", "unix"
        elif ttl > 30:
            return "Linux (multiple hops away)", "linux"
        return "Unknown", "unknown"

    @staticmethod
    def _window_to_os(win: int) -> tuple[Optional[str], str]:
        if win in WIN_MAP:
            return WIN_MAP[win]
        # Fuzzy match
        for w, (guess, os_type) in WIN_MAP.items():
            if abs(w - win) < 200:
                return guess, os_type
        return None, "unknown"
