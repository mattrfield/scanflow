#!/usr/bin/env python3
"""
scanflow — a beginner-friendly, colorful network scanner.

Usage examples:
  sudo scanflow 192.168.1.1
  sudo scanflow 192.168.1.0/24 -sS
  scanflow 10.0.0.1 -p 22,80,443
  scanflow 10.0.0.1 -A -v
  scanflow 10.0.0.1 --top-ports 100 -sV
"""

import sys
import time
import os

# Suppress scapy warnings before import
import warnings
warnings.filterwarnings("ignore")
os.environ.setdefault("SCAPY_TELEMETRY_ENABLED", "0")

import click
from rich.console import Console

from ui.banner import VERSION
from ui import display
from ui.display import (
    console, print_banner, print_scan_header, print_stage,
    print_host_result, print_port_table, print_legend, print_summary,
    make_progress_bar,
)
from scanners.base import ScanConfig
from scanners.host_discovery import HostDiscovery
from scanners.port_scanner import PortScanner
from scanners.service_detector import ServiceDetector
from scanners.os_detector import OSDetector
from utils.network import parse_targets, parse_ports, is_root, resolve_hostname
from utils.ports_db import get_top_ports, TOP_1000_PORTS


def determine_scan_type(syn: bool, connect: bool, udp: bool, ping_only: bool) -> str:
    if ping_only:
        return "ping"
    if udp:
        return "udp"
    if connect:
        return "connect"
    if syn:
        if not is_root():
            console.print(
                "[yellow]⚠  SYN scan requires root privileges.[/]\n"
                "   [dim]Falling back to TCP Connect scan. Run with sudo for SYN scan.[/]\n"
            )
            return "connect"
        return "syn"
    # Auto-select: use SYN if root, connect otherwise
    if is_root():
        return "syn"
    return "connect"


def build_port_list(
    port_spec: str,
    top_ports: int,
    fast: bool,
    all_ports: bool,
) -> list[int]:
    if all_ports:
        return list(range(1, 65536))
    if fast:
        return get_top_ports(100)
    if top_ports:
        return get_top_ports(top_ports)
    if port_spec:
        return parse_ports(port_spec)
    # Default: top 1000
    return get_top_ports(1000)


@click.command(context_settings={"help_option_names": ["-h", "--help"]})
@click.argument("targets", nargs=-1, required=True)
# Scan type
@click.option("-sS", "--syn",        is_flag=True, help="TCP SYN scan (stealth, requires root)")
@click.option("-sT", "--connect",    is_flag=True, help="TCP Connect scan (no root needed)")
@click.option("-sU", "--udp",        is_flag=True, help="UDP scan (requires root)")
@click.option("-sn", "--ping-only",  is_flag=True, help="Host discovery only — no port scan")
# Port selection
@click.option("-p",  "--ports",      default="",   metavar="PORTS", help="Ports: 22,80 or 1-1024")
@click.option("-F",  "--fast",       is_flag=True, help="Fast scan — top 100 ports")
@click.option("--top-ports",         default=0,    metavar="N",     help="Scan top N ports (default 1000)")
@click.option("-p-", "all_ports",    is_flag=True, help="Scan all 65535 ports")
# Detection
@click.option("-sV", "--version-detect", is_flag=True, help="Probe open ports for service version")
@click.option("-O",  "--os-detect",      is_flag=True, help="Attempt OS fingerprinting")
@click.option("-A",  "--aggressive",     is_flag=True, help="Aggressive: -sV -O combined")
# Timing
@click.option("-T",  "--timing",     default=3, metavar="0-5", type=click.IntRange(0, 5),
              help="Timing template (0=paranoid … 5=insane, default 3)")
# Output
@click.option("-v",  "--verbose",    is_flag=True, help="Show explanations and extra detail")
@click.option("--show-closed",       is_flag=True, help="Include closed ports in output")
@click.option("--no-color",          is_flag=True, help="Disable colors")
@click.version_option(VERSION, "--version", "-V")
def main(
    targets, syn, connect, udp, ping_only,
    ports, fast, top_ports, all_ports,
    version_detect, os_detect, aggressive,
    timing, verbose, show_closed, no_color,
):
    """
    \b
    scanflow — Network scanner with human-friendly output.

    \b
    TARGETS   IP, hostname, CIDR (192.168.1.0/24), or range (192.168.1.1-20).
              Separate multiple targets with spaces or commas.

    \b
    EXAMPLES
      sudo scanflow 192.168.1.1
      sudo scanflow 192.168.1.0/24 -sS --top-ports 200
      scanflow 10.0.0.1 -p 22,80,443,8080 -sV
      scanflow 10.0.0.1 -A -v -T4
      sudo scanflow 192.168.1.1-10 -sS -sV -O
    """
    if no_color:
        from rich.console import Console as _C
        display.console = _C(highlight=False, no_color=True)
        globals()["console"] = display.console

    if aggressive:
        version_detect = True
        os_detect = True

    # ── Parse targets ─────────────────────────────────────────────────────────
    all_targets_raw = []
    for t in targets:
        for part in t.split(","):
            all_targets_raw.append(part.strip())

    resolved_targets = []
    for t in all_targets_raw:
        resolved_targets.extend(parse_targets(t))

    if not resolved_targets:
        console.print("[red]✗  No valid targets. Check your input.[/]")
        sys.exit(1)

    # ── Build port list ───────────────────────────────────────────────────────
    port_list = build_port_list(ports, top_ports, fast, all_ports)

    # ── Determine scan method ─────────────────────────────────────────────────
    scan_type = determine_scan_type(syn, connect, udp, ping_only)

    # ── Print banner & config ─────────────────────────────────────────────────
    print_banner()

    extras = []
    if version_detect:
        extras.append(("Version detection", "enabled"))
    if os_detect:
        extras.append(("OS detection", "enabled"))
    extras.append(("Timing template", f"T{timing}"))
    if not is_root():
        extras.append(("Privileges", "[yellow]no root — some features limited[/]"))

    print_scan_header(resolved_targets, port_list, scan_type, extras)

    start_time = time.monotonic()

    # ────────────────────────────────────────────────────────────────────────
    # Stage 1: Host Discovery
    # ────────────────────────────────────────────────────────────────────────
    total_stages = 1 if ping_only else (3 if (version_detect or os_detect) else 2)
    print_stage(1, total_stages, "Host Discovery")
    console.print()

    discovery = HostDiscovery(
        timeout=_timing_timeout(timing),
        max_workers=min(50, len(resolved_targets)),
    )

    live_hosts = []

    with make_progress_bar("Probing hosts") as progress:
        task = progress.add_task("Probing hosts", total=len(resolved_targets))

        def on_host(ip: str, result):
            progress.advance(task)
            print_host_result(result, verbose=verbose)
            if result.is_up:
                live_hosts.append(result)

        discovery.discover(resolved_targets, progress_cb=on_host)

    console.print()
    if not live_hosts:
        console.print("[yellow]⚠  No live hosts found. Exiting.[/]")
        sys.exit(0)

    console.print(
        f" [green]Found {len(live_hosts)} live host(s)[/] out of {len(resolved_targets)} target(s).\n"
    )

    if ping_only:
        elapsed = time.monotonic() - start_time
        print_summary(
            len(resolved_targets), len(live_hosts), 0, 0, elapsed, scan_type
        )
        sys.exit(0)

    # ────────────────────────────────────────────────────────────────────────
    # Stage 2: Port Scanning
    # ────────────────────────────────────────────────────────────────────────
    print_stage(2, total_stages, "Port Scan")
    console.print()

    scanner = PortScanner(timing=timing)
    detector = ServiceDetector(timeout=_timing_timeout(timing) * 1.5)

    host_port_results: dict[str, list] = {}
    total_open = 0

    for host_result in live_hosts:
        ip = host_result.ip
        hostname = host_result.hostname

        label = f"{ip}" + (f" ({hostname})" if hostname else "")
        console.print(f" [dim]Scanning[/] [bold cyan]{label}[/] …")

        open_ports_live: list = []

        with make_progress_bar(f"  {ip}") as progress:
            task = progress.add_task(f"  {ip}", total=len(port_list))

            def on_port(result, _progress=progress, _task=task):
                _progress.advance(_task)
                if result.state == "open":
                    open_ports_live.append(result)

            results = scanner.scan(ip, port_list, method=scan_type, progress_cb=on_port)

        host_port_results[ip] = results
        open_count = sum(1 for r in results if r.state == "open")
        total_open += open_count
        console.print(
            f"   [dim]→ Found[/] [green]{open_count} open port(s)[/] [dim]out of {len(port_list)} scanned[/]\n"
        )

    # ────────────────────────────────────────────────────────────────────────
    # Stage 3: Service/OS Detection (optional)
    # ────────────────────────────────────────────────────────────────────────
    host_os_info: dict[str, object] = {}

    if version_detect or os_detect:
        print_stage(3, total_stages, "Service & OS Detection")
        console.print()

        for host_result in live_hosts:
            ip = host_result.ip
            port_results = host_port_results.get(ip, [])
            open_ports = [r.port for r in port_results if r.state == "open"]

            if version_detect and open_ports:
                console.print(f" [dim]Probing services on[/] [cyan]{ip}[/] …")
                with make_progress_bar("  Service probes") as progress:
                    task = progress.add_task("  Service probes", total=len(open_ports))
                    for pr in port_results:
                        if pr.state == "open":
                            detector.detect(ip, pr)
                            progress.advance(task)

            if os_detect:
                console.print(f" [dim]Fingerprinting OS on[/] [cyan]{ip}[/] …")
                os_det = OSDetector(timeout=_timing_timeout(timing))
                host_os_info[ip] = os_det.detect(ip, open_ports)

        console.print()

    # ────────────────────────────────────────────────────────────────────────
    # Results
    # ────────────────────────────────────────────────────────────────────────
    print_legend(verbose=verbose)

    for host_result in live_hosts:
        ip = host_result.ip
        port_results = host_port_results.get(ip, [])
        os_info = host_os_info.get(ip)
        print_port_table(
            ip,
            host_result.hostname,
            port_results,
            os_info,
            verbose=verbose,
            show_closed=show_closed,
        )

    elapsed = time.monotonic() - start_time
    print_summary(
        len(resolved_targets),
        len(live_hosts),
        len(port_list),
        total_open,
        elapsed,
        scan_type,
    )

    if verbose:
        console.print()
        console.print(
            " [dim]Tip: Run with [bold]-sV[/] to detect service versions, "
            "[bold]-O[/] for OS guessing, or [bold]-A[/] for both.[/]"
        )
        console.print(
            " [dim]Tip: Use [bold]sudo scanflow[/] to enable SYN (stealth) scanning.[/]"
        )
        console.print()


def _timing_timeout(t: int) -> float:
    return {0: 5.0, 1: 3.0, 2: 2.0, 3: 1.0, 4: 0.75, 5: 0.4}.get(t, 1.0)


if __name__ == "__main__":
    main()
