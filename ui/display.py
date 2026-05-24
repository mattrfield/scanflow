"""Rich-based terminal display — all visual output goes through here."""

import time
from typing import Optional
from datetime import datetime

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import (
    Progress, SpinnerColumn, BarColumn, TextColumn,
    TimeElapsedColumn, TaskProgressColumn, MofNCompleteColumn,
)
from rich.live import Live
from rich.layout import Layout
from rich.text import Text
from rich.rule import Rule
from rich.align import Align
from rich.columns import Columns
from rich import box

from ui.banner import BANNER, VERSION, TAGLINE
from scanners.base import HostResult, PortResult, OSInfo
from utils.ports_db import get_service_desc, get_risk_level

console = Console()

STATE_COLORS = {
    "open":         "bold green",
    "closed":       "dim red",
    "filtered":     "bold yellow",
    "open|filtered": "yellow",
}

STATE_ICONS = {
    "open":         "●",
    "closed":       "○",
    "filtered":     "◌",
    "open|filtered": "◌",
}

RISK_COLORS = {
    "critical": "bold red",
    "high":     "red",
    "medium":   "yellow",
    "low":      "dim",
    "unknown":  "dim",
}

OS_ICONS = {
    "linux":   "🐧",
    "windows": "🪟",
    "macos":   "🍎",
    "unix":    "🖥 ",
    "network": "🌐",
    "unknown": "❓",
}


def print_banner() -> None:
    console.print(Text(BANNER, style="bold cyan"))
    console.print(
        Align.center(
            Text(f"v{VERSION}  ·  {TAGLINE}", style="dim cyan")
        )
    )
    console.print()


def print_scan_header(
    targets: list[str],
    ports: list[int],
    scan_type: str,
    extras: list[str],
) -> None:
    type_label = {
        "syn":     "TCP SYN Scan  (stealth, requires root)",
        "connect": "TCP Connect Scan",
        "udp":     "UDP Scan",
        "ping":    "Ping / Host Discovery Only",
    }.get(scan_type, scan_type)

    port_str = _format_port_range(ports)

    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="dim")
    grid.add_column(style="bold")
    grid.add_row("Target(s):", ", ".join(targets[:5]) + (f" … +{len(targets)-5}" if len(targets) > 5 else ""))
    grid.add_row("Scan type:", type_label)
    grid.add_row("Ports:", port_str)
    grid.add_row("Started:", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    for k, v in (extras or []):
        grid.add_row(k + ":", v)

    console.print(Panel(grid, title="[bold cyan]Scan Configuration[/]", border_style="cyan", expand=False))
    console.print()


def print_stage(n: int, total: int, name: str, done: bool = False) -> None:
    icon = "[green]✔[/]" if done else "[cyan]►[/]"
    console.print(f" {icon}  [dim]Stage {n}/{total}[/] [bold]{name}[/]")


def make_progress_bar(description: str = "Scanning") -> Progress:
    return Progress(
        SpinnerColumn(spinner_name="dots", style="bold cyan"),
        TextColumn("[bold]{task.description}"),
        BarColumn(bar_width=40, style="cyan", complete_style="green"),
        TaskProgressColumn(),
        MofNCompleteColumn(),
        TimeElapsedColumn(),
        console=console,
        transient=False,
    )


def print_host_result(result: HostResult, verbose: bool = False) -> None:
    if result.is_up:
        lat = f"  [dim]({result.latency_ms:.1f} ms)[/]" if result.latency_ms else ""
        hostname = f"  [dim]{result.hostname}[/]" if result.hostname else ""
        mac = f"  [dim]MAC: {result.mac_address}[/]" if result.mac_address else ""
        console.print(
            f" [bold green]●[/] [bold white]{result.ip}[/]{hostname}{lat}{mac}"
            f"  [dim]via {result.reason}[/]"
        )
        if verbose:
            console.print(
                "   [dim]↳ This host responded to our probe — a service or operating"
                " system is actively running here.[/]"
            )
    else:
        console.print(f" [dim]○ {result.ip}  (no response)[/]")


def print_port_table(
    host: str,
    hostname: Optional[str],
    port_results: list[PortResult],
    os_info: Optional[OSInfo],
    verbose: bool = False,
    show_closed: bool = False,
) -> None:
    display_ports = [
        p for p in port_results
        if p.state == "open" or (show_closed and p.state in ("closed", "filtered"))
    ]

    open_count    = sum(1 for p in port_results if p.state == "open")
    filter_count  = sum(1 for p in port_results if p.state == "filtered")
    closed_count  = sum(1 for p in port_results if p.state == "closed")

    title_host = f"[bold cyan]{host}[/]"
    if hostname:
        title_host += f"  [dim]({hostname})[/]"

    console.print()
    console.print(Rule(f" {title_host} ", style="cyan"))
    console.print()

    # OS info
    if os_info and os_info.confidence > 0:
        icon = OS_ICONS.get(os_info.os_type, "❓")
        console.print(
            f" [dim]OS guess:[/] [bold]{icon} {os_info.guess}[/]"
            f"  [dim](confidence {os_info.confidence}%)[/]"
        )
        if verbose and os_info.details:
            console.print(f"   [dim]Evidence: {', '.join(os_info.details)}[/]")
        console.print()

    if not display_ports:
        console.print(" [dim]No open ports found in scanned range.[/]")
    else:
        table = Table(
            box=box.SIMPLE_HEAD,
            show_header=True,
            header_style="bold cyan",
            padding=(0, 1),
        )
        table.add_column("PORT",    width=10, style="bold")
        table.add_column("STATE",   width=12)
        table.add_column("SERVICE", width=14)
        table.add_column("VERSION / BANNER", min_width=24)
        if verbose:
            table.add_column("NOTES", min_width=30, style="dim")

        for pr in sorted(display_ports, key=lambda p: p.port):
            state_style = STATE_COLORS.get(pr.state, "white")
            state_icon  = STATE_ICONS.get(pr.state, " ")
            state_text  = Text(f"{state_icon} {pr.state}", style=state_style)

            port_text = Text(f"{pr.port}/{pr.protocol}", style="bold")

            version = pr.version or ""
            if pr.banner and not version:
                version = pr.banner.split("\n")[0][:60]
            version = version[:72]

            service_style = "white"
            risk = get_risk_level(pr.port)
            if risk in ("critical", "high"):
                service_style = RISK_COLORS[risk]

            row = [port_text, state_text, Text(pr.service, style=service_style), version]
            if verbose:
                notes_parts = []
                if pr.notes:
                    notes_parts.append(pr.notes)
                desc = get_service_desc(pr.port)
                if desc:
                    notes_parts.append(desc)
                row.append("\n".join(notes_parts)[:80])
            table.add_row(*row)

        console.print(table)

    # Stats line
    stats_parts = [
        f"[green]{open_count} open[/]",
        f"[yellow]{filter_count} filtered[/]",
        f"[dim]{closed_count} closed[/]",
    ]
    console.print(" " + "  ·  ".join(stats_parts))
    console.print()

    # Beginner callout for critical/high-risk open ports
    warnings = [p for p in display_ports if p.state == "open" and get_risk_level(p.port) in ("critical", "high")]
    if warnings:
        console.print(" [bold yellow]⚠  Notable open ports:[/]")
        for p in warnings[:6]:
            risk = get_risk_level(p.port)
            desc = get_service_desc(p.port)
            risk_label = Text(f"[{risk.upper()}]", style=RISK_COLORS.get(risk, "yellow"))
            console.print(
                f"   [bold]{p.port}/{p.protocol}[/]  {risk_label}  [dim]{desc}[/]"
            )
        console.print()


def print_legend(verbose: bool = False) -> None:
    if not verbose:
        return
    console.print(Rule("Understanding Your Results", style="dim"))
    table = Table(box=box.SIMPLE, show_header=False, padding=(0, 2))
    table.add_column(width=18)
    table.add_column()
    table.add_row(
        Text("● open",    style="bold green"),
        "Port is accepting connections — a service is running here."
    )
    table.add_row(
        Text("◌ filtered", style="bold yellow"),
        "Packets are being dropped, likely by a firewall — we can't tell if a service is running."
    )
    table.add_row(
        Text("○ closed",  style="dim red"),
        "Port is reachable but no service is listening — the OS sends a reset."
    )
    console.print(table)
    console.print()


def print_summary(
    total_hosts: int,
    live_hosts: int,
    total_ports_scanned: int,
    total_open: int,
    elapsed: float,
    scan_type: str,
) -> None:
    console.print(Rule("Scan Summary", style="cyan"))
    grid = Table.grid(padding=(0, 3))
    grid.add_column(style="dim", width=26)
    grid.add_column(style="bold")
    grid.add_row("Hosts scanned:",      str(total_hosts))
    grid.add_row("Hosts up:",           f"[green]{live_hosts}[/]")
    grid.add_row("Ports scanned/host:", str(total_ports_scanned))
    grid.add_row("Open ports found:",   f"[green]{total_open}[/]")
    grid.add_row("Scan method:",        scan_type)
    grid.add_row("Elapsed time:",       f"{elapsed:.2f}s")
    console.print(Panel(grid, border_style="dim cyan", expand=False))


def _format_port_range(ports: list[int]) -> str:
    if not ports:
        return "none"
    if len(ports) == 65535:
        return "All 65535 ports"
    if len(ports) >= 1000:
        return f"Top {len(ports)} ports"
    if len(ports) <= 10:
        return ", ".join(str(p) for p in sorted(ports))
    return f"{len(ports)} ports ({min(ports)}–{max(ports)})"
