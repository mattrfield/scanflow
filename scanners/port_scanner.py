"""Port scanner — TCP SYN (root), TCP connect, UDP."""

import socket
import time
import concurrent.futures
import random
from typing import Callable, Optional

from scanners.base import PortResult
from utils.ports_db import get_service_name

SCAPY_AVAILABLE = False
try:
    from scapy.all import IP, TCP, UDP, ICMP, sr1, sr, conf, RandShort
    conf.verb = 0
    SCAPY_AVAILABLE = True
except ImportError:
    pass

# Timing templates: (timeout, inter_packet_delay, max_workers)
TIMING_PROFILES = {
    0: (5.0, 0.5, 10),    # Paranoid
    1: (3.0, 0.15, 20),   # Sneaky
    2: (2.0, 0.08, 50),   # Polite
    3: (1.5, 0.03, 100),  # Normal
    4: (1.0, 0.01, 200),  # Aggressive
    5: (0.5, 0.0,  300),  # Insane
}


class PortScanner:
    def __init__(self, timing: int = 3):
        t = TIMING_PROFILES.get(timing, TIMING_PROFILES[3])
        self.timeout, self.inter_delay, self.max_workers = t

    def scan(
        self,
        host: str,
        ports: list[int],
        method: str = "connect",
        progress_cb: Optional[Callable[[PortResult], None]] = None,
    ) -> list[PortResult]:
        if method == "syn":
            return self._syn_scan(host, ports, progress_cb)
        elif method == "udp":
            return self._udp_scan(host, ports, progress_cb)
        else:
            return self._connect_scan(host, ports, progress_cb)

    # ── TCP Connect scan ─────────────────────────────────────────────────────

    def _connect_scan(
        self,
        host: str,
        ports: list[int],
        progress_cb: Optional[Callable],
    ) -> list[PortResult]:
        results = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers) as pool:
            futures = {pool.submit(self._probe_connect, host, p): p for p in ports}
            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                results.append(result)
                if progress_cb:
                    progress_cb(result)
        return sorted(results, key=lambda r: r.port)

    def _probe_connect(self, host: str, port: int) -> PortResult:
        service = get_service_name(port)
        try:
            t0 = time.monotonic()
            with socket.create_connection((host, port), timeout=self.timeout):
                return PortResult(
                    port=port,
                    protocol="tcp",
                    state="open",
                    service=service,
                    reason="connect succeeded",
                )
        except ConnectionRefusedError:
            return PortResult(
                port=port,
                protocol="tcp",
                state="closed",
                service=service,
                reason="connection refused",
            )
        except socket.timeout:
            return PortResult(
                port=port,
                protocol="tcp",
                state="filtered",
                service=service,
                reason="timeout",
            )
        except OSError:
            return PortResult(
                port=port,
                protocol="tcp",
                state="filtered",
                service=service,
                reason="network error",
            )

    # ── TCP SYN scan (raw sockets, requires root) ─────────────────────────────

    def _syn_scan(
        self,
        host: str,
        ports: list[int],
        progress_cb: Optional[Callable],
    ) -> list[PortResult]:
        if not SCAPY_AVAILABLE:
            return self._connect_scan(host, ports, progress_cb)

        results = []
        # Send all SYN packets in batches and collect responses
        batch_size = min(self.max_workers, 64)
        for i in range(0, len(ports), batch_size):
            batch = ports[i : i + batch_size]
            batch_results = self._syn_batch(host, batch)
            for r in batch_results:
                results.append(r)
                if progress_cb:
                    progress_cb(r)
            if self.inter_delay > 0:
                time.sleep(self.inter_delay)

        return sorted(results, key=lambda r: r.port)

    def _syn_batch(self, host: str, ports: list[int]) -> list[PortResult]:
        results = []
        responded = set()
        try:
            src_port = random.randint(1024, 65534)
            pkts = [
                IP(dst=host) / TCP(sport=src_port, dport=p, flags="S", seq=random.randint(0, 2**32 - 1))
                for p in ports
            ]
            answered, unanswered = sr(
                pkts, timeout=self.timeout, verbose=0, retry=0
            )

            for snt, rcv in answered:
                dport = snt[TCP].dport
                responded.add(dport)
                service = get_service_name(dport)
                if rcv.haslayer(TCP):
                    flags = rcv[TCP].flags
                    if flags & 0x12:  # SYN-ACK
                        # Send RST to close connection cleanly
                        try:
                            rst = IP(dst=host) / TCP(
                                sport=src_port, dport=dport,
                                flags="R", seq=rcv[TCP].ack
                            )
                            sr1(rst, timeout=0.3, verbose=0)
                        except Exception:
                            pass
                        results.append(PortResult(
                            port=dport, protocol="tcp", state="open",
                            service=service, reason="SYN/ACK received",
                        ))
                    elif flags & 0x04:  # RST
                        results.append(PortResult(
                            port=dport, protocol="tcp", state="closed",
                            service=service, reason="RST received",
                        ))
                elif rcv.haslayer(ICMP):
                    icmp = rcv[ICMP]
                    if icmp.type == 3 and icmp.code in (1, 2, 3, 9, 10, 13):
                        results.append(PortResult(
                            port=dport, protocol="tcp", state="filtered",
                            service=service, reason="ICMP unreachable",
                        ))

            # Unanswered = filtered
            for pkt in unanswered:
                dport = pkt[TCP].dport
                if dport not in responded:
                    service = get_service_name(dport)
                    results.append(PortResult(
                        port=dport, protocol="tcp", state="filtered",
                        service=service, reason="no response",
                    ))
        except Exception:
            # Fall back to connect scan for this batch
            for p in ports:
                results.append(self._probe_connect(host, p))

        return results

    # ── UDP scan ─────────────────────────────────────────────────────────────

    def _udp_scan(
        self,
        host: str,
        ports: list[int],
        progress_cb: Optional[Callable],
    ) -> list[PortResult]:
        if not SCAPY_AVAILABLE:
            return []

        results = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(self.max_workers, 20)) as pool:
            futures = {pool.submit(self._probe_udp, host, p): p for p in ports}
            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                results.append(result)
                if progress_cb:
                    progress_cb(result)

        return sorted(results, key=lambda r: r.port)

    def _probe_udp(self, host: str, port: int) -> PortResult:
        service = get_service_name(port, "udp")
        try:
            pkt = IP(dst=host) / UDP(dport=port)
            reply = sr1(pkt, timeout=self.timeout * 2, verbose=0)
            if reply is None:
                return PortResult(
                    port=port, protocol="udp", state="open|filtered",
                    service=service, reason="no response",
                )
            if reply.haslayer(UDP):
                return PortResult(
                    port=port, protocol="udp", state="open",
                    service=service, reason="UDP reply",
                )
            if reply.haslayer(ICMP):
                icmp = reply[ICMP]
                if icmp.type == 3 and icmp.code == 3:
                    return PortResult(
                        port=port, protocol="udp", state="closed",
                        service=service, reason="ICMP port unreachable",
                    )
                return PortResult(
                    port=port, protocol="udp", state="filtered",
                    service=service, reason=f"ICMP type {icmp.type}",
                )
        except Exception:
            pass
        return PortResult(
            port=port, protocol="udp", state="open|filtered",
            service=service, reason="error",
        )
