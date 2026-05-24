"""Service version detection via banner grabbing and protocol probing."""

import socket
import ssl
import time
import re
from typing import Optional

from scanners.base import PortResult


# Protocol probes: (probe_bytes, expected_response_regex, service_name)
PROBES: list[tuple[bytes, str, str]] = [
    (b"HEAD / HTTP/1.0\r\n\r\n",           r"HTTP/[12]",         "http"),
    (b"\x16\x03\x01\x00\x69\x01",          r"",                  "ssl/tls"),   # TLS ClientHello
    (b"SSH-2.0-scanflow\r\n",              r"SSH-",               "ssh"),
    (b"EHLO scanflow\r\n",                  r"2\d\d",             "smtp"),
    (b"USER anonymous\r\n",                 r"2\d\d|5\d\d",       "ftp"),
    (b"STAT\r\n",                           r"\+OK|ERR",          "pop3"),
    (b"a1 CAPABILITY\r\n",                  r"\* CAPABILITY",     "imap"),
    (b"\x00\x00\x00\x29\xff\x53\x4d\x42",  r"",                  "smb"),
    (b"\x80\x00\x00\x28\x72\xfe\x1d\x13",  r"",                  "rdp"),
]


class ServiceDetector:
    def __init__(self, timeout: float = 3.0):
        self.timeout = timeout

    def detect(self, host: str, port_result: PortResult) -> PortResult:
        port = port_result.port
        if port_result.state != "open":
            return port_result

        banner = self._grab_banner(host, port)
        if banner:
            port_result.banner = banner[:512]  # Cap banner size

        version_info = self._fingerprint(host, port, banner)
        if version_info:
            if version_info.get("service"):
                port_result.service = version_info["service"]
            if version_info.get("version"):
                port_result.version = version_info["version"]
            if version_info.get("notes"):
                port_result.notes = version_info["notes"]

        return port_result

    def _grab_banner(self, host: str, port: int) -> Optional[str]:
        # Try plain TCP first
        banner = self._tcp_banner(host, port)
        if banner:
            return banner
        # Try TLS if common HTTPS-like port
        if port in (443, 8443, 990, 993, 995, 465, 636, 5986):
            banner = self._tls_banner(host, port)
        return banner

    def _tcp_banner(self, host: str, port: int) -> Optional[str]:
        try:
            with socket.create_connection((host, port), timeout=self.timeout) as sock:
                sock.settimeout(self.timeout)
                # Wait briefly for unsolicited banner
                data = b""
                try:
                    data = sock.recv(2048)
                except socket.timeout:
                    pass

                # If no banner, probe with HTTP GET (works for many services)
                if not data:
                    try:
                        sock.sendall(b"GET / HTTP/1.0\r\nHost: " + host.encode() + b"\r\n\r\n")
                        data = sock.recv(2048)
                    except Exception:
                        pass

                if data:
                    return self._safe_decode(data)
        except Exception:
            pass
        return None

    def _tls_banner(self, host: str, port: int) -> Optional[str]:
        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            with socket.create_connection((host, port), timeout=self.timeout) as raw:
                with context.wrap_socket(raw) as sock:
                    sock.settimeout(self.timeout)
                    try:
                        sock.sendall(b"GET / HTTP/1.0\r\nHost: " + host.encode() + b"\r\n\r\n")
                        data = sock.recv(2048)
                        if data:
                            return self._safe_decode(data)
                    except Exception:
                        pass
        except Exception:
            pass
        return None

    def _fingerprint(self, host: str, port: int, banner: Optional[str]) -> dict:
        result = {}

        if banner:
            banner_lower = banner.lower()

            # SSH
            m = re.search(r"SSH-(\S+)", banner, re.IGNORECASE)
            if m:
                result["service"] = "ssh"
                result["version"] = m.group(1).strip()
                return result

            # HTTP/HTTPS
            m = re.search(r"Server:\s*([^\r\n]+)", banner, re.IGNORECASE)
            if m:
                server = m.group(1).strip()
                result["service"] = "https" if port in (443, 8443) else "http"
                result["version"] = server
                # Check for interesting headers
                notes = []
                if "X-Powered-By" in banner:
                    powered = re.search(r"X-Powered-By:\s*([^\r\n]+)", banner, re.IGNORECASE)
                    if powered:
                        notes.append(f"Powered by: {powered.group(1).strip()}")
                if notes:
                    result["notes"] = "; ".join(notes)
                return result

            # HTTP without Server header
            if re.search(r"^HTTP/[12]", banner):
                result["service"] = "https" if port in (443, 8443) else "http"
                m2 = re.search(r"^HTTP/[\d.]+ (\d{3} [^\r\n]+)", banner)
                if m2:
                    result["version"] = m2.group(1).strip()
                return result

            # FTP
            if re.search(r"^220.*ftp|^220.*filezilla|^220.*vsftpd|^220.*proftpd|^220.*pure-ftpd", banner_lower):
                result["service"] = "ftp"
                m = re.search(r"^220\s+([^\r\n]+)", banner, re.IGNORECASE)
                if m:
                    result["version"] = m.group(1).strip()[:80]
                return result

            # SMTP
            if re.search(r"^220.*smtp|^220.*postfix|^220.*sendmail|^220.*exim|^220.*mail", banner_lower):
                result["service"] = "smtp"
                m = re.search(r"^220\s+([^\r\n]+)", banner, re.IGNORECASE)
                if m:
                    result["version"] = m.group(1).strip()[:80]
                return result

            # POP3
            if re.search(r"^\+OK", banner):
                result["service"] = "pop3"
                result["version"] = banner[:60].strip()
                return result

            # IMAP
            if re.search(r"^\* OK", banner):
                result["service"] = "imap"
                result["version"] = banner[:60].strip()
                return result

            # MySQL
            if len(banner) > 4 and b"\x0a" in banner.encode("latin-1", errors="replace")[:10]:
                if re.search(r"\d+\.\d+\.\d+", banner[:50]):
                    result["service"] = "mysql"
                    m = re.search(r"(\d+\.\d+\.\d+[\w.-]*)", banner)
                    if m:
                        result["version"] = m.group(1)
                    return result

            # Redis
            if banner.startswith("-ERR") or banner.startswith("+PONG") or banner.startswith("$"):
                result["service"] = "redis"
                return result

            # Telnet
            if "\xff\xfd" in banner or "\xff\xfb" in banner or "telnet" in banner_lower:
                result["service"] = "telnet"
                return result

            # Generic: try to extract version-like string
            m = re.search(r"([\w\-\/\.]+)\s+v?(\d+[\.\d]+[\w\-\.]*)", banner, re.IGNORECASE)
            if m and len(m.group(1)) < 30:
                result["service"] = m.group(1).lower()
                result["version"] = m.group(2)

        return result

    @staticmethod
    def _safe_decode(data: bytes) -> str:
        try:
            return data.decode("utf-8", errors="replace")
        except Exception:
            return data.decode("latin-1", errors="replace")
