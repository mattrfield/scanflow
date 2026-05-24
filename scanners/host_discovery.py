"""Host discovery — ICMP ping, ARP scan, TCP ping fallback."""

import socket
import subprocess
import time
import concurrent.futures
from typing import Callable, Optional

from scanners.base import HostResult
from utils.network import is_root, is_local_ip, resolve_hostname

SCAPY_AVAILABLE = False
try:
    from scapy.all import ARP, Ether, IP, ICMP, sr1, srp, conf
    conf.verb = 0
    SCAPY_AVAILABLE = True
except ImportError:
    pass


class HostDiscovery:
    def __init__(self, timeout: float = 2.0, max_workers: int = 50):
        self.timeout = timeout
        self.max_workers = max_workers

    def discover(
        self,
        targets: list[str],
        progress_cb: Optional[Callable[[str, HostResult], None]] = None,
    ) -> list[HostResult]:
        results = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers) as pool:
            futures = {pool.submit(self._probe_host, ip): ip for ip in targets}
            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                if result is not None:
                    results.append(result)
                    if progress_cb:
                        progress_cb(futures[future], result)
                else:
                    ip = futures[future]
                    down = HostResult(ip=ip, is_up=False, reason="no response")
                    if progress_cb:
                        progress_cb(ip, down)
        return results

    def _probe_host(self, ip: str) -> Optional[HostResult]:
        # ARP first for local IPs (most reliable on LAN)
        if is_local_ip(ip) and SCAPY_AVAILABLE and is_root():
            result = self._arp_ping(ip)
            if result:
                return result

        # ICMP ping via scapy if root
        if SCAPY_AVAILABLE and is_root():
            result = self._icmp_ping_scapy(ip)
            if result:
                return result

        # subprocess ping as fallback (1 packet, short deadline)
        result = self._icmp_ping_subprocess(ip)
        if result:
            return result

        # TCP ping as last resort (try 80, then 443)
        for port in [80, 443, 22]:
            result = self._tcp_ping(ip, port)
            if result:
                return result

        return HostResult(ip=ip, is_up=False, reason="no response")

    def _arp_ping(self, ip: str) -> Optional[HostResult]:
        try:
            pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip)
            ans, _ = srp(pkt, timeout=self.timeout, verbose=0)
            if ans:
                rcv = ans[0][1]
                hostname = resolve_hostname(ip)
                return HostResult(
                    ip=ip,
                    hostname=hostname,
                    is_up=True,
                    latency_ms=None,
                    mac_address=rcv.hwsrc,
                    reason="ARP reply",
                )
        except Exception:
            pass
        return None

    def _icmp_ping_scapy(self, ip: str) -> Optional[HostResult]:
        try:
            t0 = time.monotonic()
            pkt = IP(dst=ip) / ICMP()
            reply = sr1(pkt, timeout=self.timeout, verbose=0)
            if reply is not None:
                latency = (time.monotonic() - t0) * 1000
                hostname = resolve_hostname(ip)
                return HostResult(
                    ip=ip,
                    hostname=hostname,
                    is_up=True,
                    latency_ms=round(latency, 2),
                    reason="ICMP echo reply",
                )
        except Exception:
            pass
        return None

    def _icmp_ping_subprocess(self, ip: str) -> Optional[HostResult]:
        try:
            t0 = time.monotonic()
            result = subprocess.run(
                ["ping", "-c", "1", "-W", "1000", "-t", "2", ip],
                capture_output=True,
                text=True,
                timeout=3,
            )
            if result.returncode == 0:
                latency = (time.monotonic() - t0) * 1000
                # Try to extract RTT from ping output
                import re
                m = re.search(r"time[=<](\d+\.?\d*)\s*ms", result.stdout)
                if m:
                    latency = float(m.group(1))
                hostname = resolve_hostname(ip)
                return HostResult(
                    ip=ip,
                    hostname=hostname,
                    is_up=True,
                    latency_ms=round(latency, 2),
                    reason="ICMP ping",
                )
        except Exception:
            pass
        return None

    def _tcp_ping(self, ip: str, port: int) -> Optional[HostResult]:
        try:
            t0 = time.monotonic()
            with socket.create_connection((ip, port), timeout=self.timeout):
                latency = (time.monotonic() - t0) * 1000
                hostname = resolve_hostname(ip)
                return HostResult(
                    ip=ip,
                    hostname=hostname,
                    is_up=True,
                    latency_ms=round(latency, 2),
                    reason=f"TCP port {port} open",
                )
        except (ConnectionRefusedError, OSError):
            # Connection refused = host is up but port closed
            latency = (time.monotonic() - t0) * 1000
            hostname = resolve_hostname(ip)
            return HostResult(
                ip=ip,
                hostname=hostname,
                is_up=True,
                latency_ms=round(latency, 2),
                reason=f"TCP port {port} refused (host up)",
            )
        except Exception:
            pass
        return None
