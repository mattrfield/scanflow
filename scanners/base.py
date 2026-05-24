from dataclasses import dataclass, field
from typing import Optional


@dataclass
class HostResult:
    ip: str
    hostname: Optional[str] = None
    is_up: bool = False
    latency_ms: Optional[float] = None
    mac_address: Optional[str] = None
    reason: str = ""


@dataclass
class PortResult:
    port: int
    protocol: str  # 'tcp' | 'udp'
    state: str     # 'open' | 'closed' | 'filtered' | 'open|filtered'
    service: str = ""
    reason: str = ""
    version: Optional[str] = None
    banner: Optional[str] = None
    notes: str = ""


@dataclass
class OSInfo:
    guess: str = "Unknown"
    os_type: str = "unknown"   # 'linux' | 'windows' | 'macos' | 'network' | 'unknown'
    confidence: int = 0
    ttl: Optional[int] = None
    details: list = field(default_factory=list)


@dataclass
class ScanConfig:
    targets: list
    ports: list
    scan_type: str = "connect"   # 'syn' | 'connect' | 'udp' | 'ping'
    version_detect: bool = False
    os_detect: bool = False
    timing: int = 4              # 0-5 like nmap
    verbose: bool = False
    max_workers: int = 100
    timeout: float = 1.0
