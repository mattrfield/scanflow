"""
Generate a realistic terminal screenshot as SVG using Rich's record mode.
Simulates a full scanflow run so we get a representative, reproducible image.
"""

import time
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.rule import Rule
from rich import box
from rich.columns import Columns
from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn, MofNCompleteColumn, TimeElapsedColumn

WIDTH = 90

console = Console(record=True, width=WIDTH, force_terminal=True)

BANNER = r"""
 ███████╗ ██████╗ █████╗ ███╗   ██╗███████╗██╗      ██████╗ ██╗    ██╗
 ██╔════╝██╔════╝██╔══██╗████╗  ██║██╔════╝██║     ██╔═══██╗██║    ██║
 ███████╗██║     ███████║██╔██╗ ██║█████╗  ██║     ██║   ██║██║ █╗ ██║
 ╚════██║██║     ██╔══██║██║╚████║██╔══╝  ██║     ██║   ██║██║███╗██║
 ███████║╚██████╗██║  ██║██║ ╚███║██║     ███████╗╚██████╔╝╚███╔███╔╝
 ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚══╝╚═╝     ╚══════╝ ╚═════╝  ╚══╝╚══╝
"""

console.print(Text(BANNER, style="bold cyan"))
from rich.align import Align
console.print(Align.center(Text("v1.0.0  ·  A beginner-friendly network scanner", style="dim cyan")))
console.print()

# Config panel
grid = Table.grid(padding=(0, 2))
grid.add_column(style="dim")
grid.add_column(style="bold")
grid.add_row("Target(s):", "192.168.1.0/24")
grid.add_row("Scan type:", "TCP SYN Scan  (stealth, requires root)")
grid.add_row("Ports:", "Top 1000 ports")
grid.add_row("Started:", "2026-05-24 08:42:11")
grid.add_row("Version detection:", "enabled")
grid.add_row("OS detection:", "enabled")
grid.add_row("Timing template:", "T4")
console.print(Panel(grid, title="[bold cyan]Scan Configuration[/]", border_style="cyan", expand=False))
console.print()

# Stage 1
console.print(" [green]✔[/]  [dim]Stage 1/3[/] [bold]Host Discovery[/]")
console.print()
console.print(" [bold green]●[/] [bold white]192.168.1.1[/]  [dim]router.local[/]  [dim](0.8 ms)[/]  [dim]via ARP reply[/]  [dim]MAC: a4:b1:c2:d3:e4:f5[/]")
console.print(" [bold green]●[/] [bold white]192.168.1.5[/]  [dim](2.1 ms)[/]  [dim]via ICMP echo reply[/]")
console.print(" [bold green]●[/] [bold white]192.168.1.12[/]  [dim]devbox.local[/]  [dim](0.4 ms)[/]  [dim]via ARP reply[/]  [dim]MAC: b8:27:eb:11:22:33[/]")
console.print(" [dim]○ 192.168.1.20  (no response)[/]")
console.print(" [dim]○ 192.168.1.25  (no response)[/]")
console.print(" [bold green]●[/] [bold white]192.168.1.42[/]  [dim](1.3 ms)[/]  [dim]via TCP port 80 open[/]")
console.print()
console.print("  Probing hosts [green]━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━[/] [bold]100%[/]  254/254  0:00:03")
console.print()
console.print(" [green]Found 4 live host(s)[/] out of 254 target(s).\n")

# Stage 2
console.print(" [green]✔[/]  [dim]Stage 2/3[/] [bold]Port Scan[/]")
console.print()
console.print(" [dim]Scanning[/] [bold cyan]192.168.1.1 (router.local)[/] …")
console.print("   192.168.1.1 [green]━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━[/] [bold]100%[/]  1000/1000  0:00:04")
console.print("   [dim]→ Found[/] [green]4 open port(s)[/] [dim]out of 1000 scanned[/]\n")
console.print(" [dim]Scanning[/] [bold cyan]192.168.1.12 (devbox.local)[/] …")
console.print("   192.168.1.12 [green]━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━[/] [bold]100%[/]  1000/1000  0:00:05")
console.print("   [dim]→ Found[/] [green]7 open port(s)[/] [dim]out of 1000 scanned[/]\n")

# Stage 3
console.print(" [green]✔[/]  [dim]Stage 3/3[/] [bold]Service & OS Detection[/]")
console.print()

# Results - host 1
console.print()
console.print(Rule(" [bold cyan]192.168.1.1[/]  [dim](router.local)[/] ", style="cyan"))
console.print()
console.print(" [dim]OS guess:[/] [bold]🌐 Cisco IOS / Network device[/]  [dim](confidence 72%)[/]")
console.print()

t1 = Table(box=box.SIMPLE_HEAD, show_header=True, header_style="bold cyan", padding=(0, 1))
t1.add_column("PORT",    width=10, style="bold")
t1.add_column("STATE",   width=12)
t1.add_column("SERVICE", width=14)
t1.add_column("VERSION / BANNER", min_width=30)

t1.add_row("22/tcp",   Text("● open", style="bold green"),   "ssh",   "OpenSSH 8.9p1")
t1.add_row("23/tcp",   Text("● open", style="bold green"),   Text("telnet", style="red"), "BusyBox telnetd")
t1.add_row("80/tcp",   Text("● open", style="bold green"),   "http",  "lighttpd/1.4.59")
t1.add_row("443/tcp",  Text("● open", style="bold green"),   "https", "lighttpd/1.4.59")
console.print(t1)
console.print(" [green]4 open[/]  ·  [yellow]18 filtered[/]  ·  [dim]978 closed[/]")
console.print()
console.print(" [bold yellow]⚠  Notable open ports:[/]")
console.print("   [bold]23/tcp[/]  [red][HIGH][/]  [dim]Telnet — unencrypted remote[/]")
console.print()

# Results - host 2
console.print(Rule(" [bold cyan]192.168.1.12[/]  [dim](devbox.local)[/] ", style="cyan"))
console.print()
console.print(" [dim]OS guess:[/] [bold]🐧 Linux 4.x / 5.x[/]  [dim](confidence 85%)[/]")
console.print()

t2 = Table(box=box.SIMPLE_HEAD, show_header=True, header_style="bold cyan", padding=(0, 1))
t2.add_column("PORT",    width=10, style="bold")
t2.add_column("STATE",   width=12)
t2.add_column("SERVICE", width=14)
t2.add_column("VERSION / BANNER", min_width=30)

t2.add_row("22/tcp",    Text("● open", style="bold green"),   "ssh",           "OpenSSH 9.2p1 Debian-2")
t2.add_row("80/tcp",    Text("● open", style="bold green"),   "http",          "nginx/1.24.0")
t2.add_row("443/tcp",   Text("● open", style="bold green"),   "https",         "nginx/1.24.0")
t2.add_row("3306/tcp",  Text("● open", style="bold green"),   Text("mysql", style="red"),          "MySQL 8.0.35")
t2.add_row("5432/tcp",  Text("● open", style="bold green"),   Text("postgresql", style="red"),     "PostgreSQL 15.4")
t2.add_row("6379/tcp",  Text("● open", style="bold green"),   Text("redis", style="bold red"),     "Redis 7.2.1")
t2.add_row("9200/tcp",  Text("● open", style="bold green"),   Text("elasticsearch", style="red"),  "8.10.2")
console.print(t2)
console.print(" [green]7 open[/]  ·  [yellow]5 filtered[/]  ·  [dim]988 closed[/]")
console.print()
console.print(" [bold yellow]⚠  Notable open ports:[/]")
console.print("   [bold]3306/tcp[/]   [red][HIGH][/]      [dim]MySQL database server[/]")
console.print("   [bold]5432/tcp[/]   [red][HIGH][/]      [dim]PostgreSQL database[/]")
console.print("   [bold]6379/tcp[/]   [bold red][CRITICAL][/]  [dim]Redis key-value store[/]")
console.print("   [bold]9200/tcp[/]   [red][HIGH][/]      [dim]Elasticsearch HTTP API[/]")
console.print()

# Summary
console.print(Rule("Scan Summary", style="cyan"))
summary = Table.grid(padding=(0, 3))
summary.add_column(style="dim", width=26)
summary.add_column(style="bold")
summary.add_row("Hosts scanned:",      "254")
summary.add_row("Hosts up:",           "[green]4[/]")
summary.add_row("Ports scanned/host:", "1000")
summary.add_row("Open ports found:",   "[green]11[/]")
summary.add_row("Scan method:",        "syn  (TCP SYN)")
summary.add_row("Elapsed time:",       "18.43s")
console.print(Panel(summary, border_style="dim cyan", expand=False))

# Export
svg = console.export_svg(title="scanflow — network scanner")
with open("/Users/mattsatt/scanflow/docs/screenshot.svg", "w") as f:
    f.write(svg)

print("SVG saved to docs/screenshot.svg")
