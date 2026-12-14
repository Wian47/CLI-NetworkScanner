"""CLI entrypoint for NetworkScan Pro (launches TUI by default or runs headless commands)."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import shutil
import sys
from typing import Any

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from netscan import __description__, __title__, __version__
from netscan.config import Config
from netscan.core.discovery import detect_local_subnets, discover_devices
from netscan.core.dns import lookup_dns
from netscan.core.geoip import lookup_geoip, render_world_map
from netscan.core.network import format_bytes, get_interfaces, get_public_ip, get_system_summary
from netscan.core.ping import run_ping
from netscan.core.scanner import parse_ports, scan_ports
from netscan.core.ssl_inspector import inspect_ssl
from netscan.core.traceroute import run_traceroute
from netscan.storage import ScanStorage

if os.name == "nt":
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8")
            except Exception:
                pass
    console = Console(force_terminal=True, legacy_windows=False)
else:
    console = Console()


def _emit_json(data: Any) -> None:
    print(json.dumps(data, indent=2, default=str))


async def _cmd_scan(args: argparse.Namespace) -> int:
    if args.common:
        ports = list(Config.COMMON_PORTS)
    elif args.ports:
        ports = parse_ports(args.ports)
    else:
        ports = list(Config.COMMON_PORTS)

    summary = await scan_ports(
        args.target,
        ports,
        timeout=args.timeout,
        concurrency=args.threads,
        grab_banners=not args.no_banner,
        check_vulns=True,
    )
    if args.json:
        _emit_json(summary.to_dict())
        return 0 if not summary.error else 1

    if summary.error:
        console.print(f"[red]Error:[/red] {summary.error}")
        return 1

    table = Table(
        title=f"Scan Results — {summary.target} ({summary.resolved_ip})",
        box=box.ROUNDED,
        border_style="cyan",
    )
    table.add_column("Port", style="bold cyan")
    table.add_column("State", style="green")
    table.add_column("Service")
    table.add_column("Latency")
    table.add_column("Banner / Risk")

    for p in summary.open_ports:
        risk = f" [{p.max_severity}]" if p.findings else ""
        table.add_row(
            f"{p.port}/{p.protocol}",
            p.state,
            p.service,
            f"{p.latency_ms:.1f} ms",
            f"{p.banner or '—'}{risk}",
        )
    if not summary.open_ports:
        console.print(f"[yellow]No open ports found on {summary.target} ({summary.total_ports} scanned).[/yellow]")
    console.print(table)
    console.print(
        f"[dim]Scanned {summary.total_ports} ports in {summary.duration_s:.2f}s — "
        f"{len(summary.open_ports)} open, {summary.closed_count} closed, {summary.filtered_count} filtered[/dim]"
    )
    ScanStorage().save_scan(
        "PORT_SCAN",
        summary.target,
        f"{len(summary.open_ports)} open / {summary.total_ports} ports",
        summary.to_dict(),
    )
    return 0


async def _cmd_ping(args: argparse.Namespace) -> int:
    summary = await run_ping(args.target, count=args.count, interval=args.interval, timeout=args.timeout)
    if args.json:
        _emit_json(summary.to_dict())
        return 0 if summary.reachable else 1

    if summary.error:
        console.print(f"[red]Error:[/red] {summary.error}")
        return 1

    status = "[green]Host is reachable[/green]" if summary.reachable else "[red]Host is unreachable[/red]"
    table = Table(title=f"Ping Results — {summary.target} ({summary.resolved_ip})", box=box.ROUNDED, border_style="cyan")
    table.add_column("Metric", style="bold")
    table.add_column("Value")
    table.add_row("Status", status)
    table.add_row("Packets Sent", str(summary.sent))
    table.add_row("Packets Received", str(summary.received))
    table.add_row("Packet Loss", f"{summary.loss_pct:.1f}%")
    if summary.avg_ms is not None:
        table.add_row("Min / Avg / Max", f"{summary.min_ms:.2f} / {summary.avg_ms:.2f} / {summary.max_ms:.2f} ms")
    if summary.jitter_ms is not None:
        table.add_row("Jitter", f"{summary.jitter_ms:.2f} ms")
    console.print(table)
    return 0 if summary.reachable else 1


async def _cmd_trace(args: argparse.Namespace) -> int:
    summary = await run_traceroute(args.target, max_hops=args.max_hops, timeout=args.timeout)
    if args.json:
        _emit_json(summary.to_dict())
        return 0 if not summary.error else 1

    if summary.error:
        console.print(f"[red]Error:[/red] {summary.error}")
        return 1

    table = Table(
        title=f"Traceroute Results — {summary.target} ({summary.resolved_ip})",
        box=box.ROUNDED,
        border_style="cyan",
    )
    table.add_column("Hop", style="bold cyan", justify="right")
    table.add_column("IP Address")
    table.add_column("Hostname")
    table.add_column("Avg RTT", justify="right")

    for h in summary.hops:
        rtt_s = f"{h.rtt_ms:.2f} ms" if h.rtt_ms is not None else "*"
        table.add_row(str(h.hop), h.ip, h.hostname, rtt_s)
    console.print(table)
    return 0


async def _cmd_dns(args: argparse.Namespace) -> int:
    summary = await lookup_dns(args.target, args.type.upper(), nameserver=args.server)
    if args.json:
        _emit_json(summary.to_dict())
        return 0 if not summary.error else 1

    if summary.error:
        console.print(f"[yellow]{summary.error}[/yellow]")
        return 1

    rtype = summary.record_type
    val_col = "IP Address" if rtype in ("A", "AAAA") else ("Mail Server" if rtype == "MX" else "Value")
    table = Table(
        title=f"{rtype} Record Lookup Results — {summary.query}",
        box=box.ROUNDED,
        border_style="cyan",
    )
    table.add_column("Type", style="bold cyan")
    table.add_column(val_col)
    table.add_column("TTL")
    if rtype == "MX":
        table.add_column("Priority")

    for rec in summary.records:
        row = [rec.record_type, rec.value, f"{rec.ttl}s" if rec.ttl is not None else "—"]
        if rtype == "MX":
            row.append(str(rec.priority) if rec.priority is not None else "—")
        table.add_row(*row)
    console.print(table)
    return 0


async def _cmd_netinfo(args: argparse.Namespace) -> int:
    if args.type == "public":
        pub = await get_public_ip()
        if args.json:
            _emit_json(pub)
            return 0
        console.print(
            Panel(
                f"[bold cyan]Public IP:[/bold cyan] {pub.get('ip', 'Unavailable')}\n"
                f"[bold cyan]Location:[/bold cyan]  {pub.get('city', '—')}, {pub.get('country', '—')}\n"
                f"[bold cyan]Org:[/bold cyan]       {pub.get('org', '—')}\n"
                f"[dim]Public IP retrieved successfully.[/dim]",
                title="Public IP Information",
                border_style="cyan",
            )
        )
        return 0

    sys_info = get_system_summary()
    ifaces = get_interfaces()
    if args.json:
        _emit_json({"system": sys_info, "interfaces": [i.to_dict() for i in ifaces]})
        return 0

    console.print(
        f"[bold cyan]Hostname:[/bold cyan] {sys_info['hostname']}  "
        f"[bold cyan]Local IP:[/bold cyan] {sys_info['local_ip']}  "
        f"[bold cyan]OS:[/bold cyan] {sys_info['os']}"
    )
    table = Table(title="Network Interfaces", box=box.ROUNDED, border_style="cyan")
    table.add_column("Interface", style="bold")
    table.add_column("Status")
    table.add_column("IPv4")
    table.add_column("MAC")
    table.add_column("RX / TX")
    for i in ifaces:
        table.add_row(
            i.name,
            "[green]UP[/green]" if i.is_up else "[red]DOWN[/red]",
            i.ipv4 or "—",
            i.mac or "—",
            f"{format_bytes(i.bytes_recv)} / {format_bytes(i.bytes_sent)}",
        )
    console.print(table)
    return 0


async def _cmd_ssl(args: argparse.Namespace) -> int:
    report = await inspect_ssl(args.target, port=args.port)
    if args.json:
        _emit_json(report.to_dict())
        return 0 if not report.error else 1

    if report.error:
        console.print(f"[red]Error:[/red] {report.error}")
        return 1

    table = Table(title=f"SSL Certificate Details — {report.host}:{report.port}", box=box.ROUNDED, border_style="cyan")
    table.add_column("Field", style="bold")
    table.add_column("Value")
    table.add_row("Status", "[green]Valid[/green]" if report.valid else "[red]Invalid[/red]")
    table.add_row("Grade", f"[bold]{report.grade}[/bold]")
    table.add_row("Subject", report.subject.get("commonName", report.host))
    table.add_row("Issuer", report.issuer.get("commonName", report.issuer.get("organizationName", "Unknown")))
    table.add_row("Protocol / Cipher", f"{report.protocol} ({report.cipher})")
    table.add_row("Expires", f"{report.not_after} ({report.days_remaining} days remaining)")
    table.add_row("Public Key", f"{report.key_type} {report.key_bits}-bit")
    console.print(table)
    return 0


async def _cmd_geoip(args: argparse.Namespace) -> int:
    res = await lookup_geoip(args.target)
    if args.json:
        _emit_json(res.to_dict())
        return 0 if not res.error else 1

    if res.error:
        console.print(f"[red]Error:[/red] {res.error}")
        return 1

    table = Table(title=f"Geolocation Information — {res.ip}", box=box.ROUNDED, border_style="cyan")
    table.add_column("Field", style="bold")
    table.add_column("Value")
    table.add_row("IP", res.ip)
    table.add_row("Country", f"{res.country} ({res.country_code})")
    table.add_row("Region / City", f"{res.region}, {res.city}")
    table.add_row("ISP / Org", f"{res.isp} / {res.org}")
    table.add_row("ASN", res.asn or "—")
    table.add_row("Coordinates", f"{res.lat}, {res.lon}")
    console.print(table)
    console.print(Panel(render_world_map(res.lat, res.lon, res.city or res.country), title="World Map", border_style="cyan"))
    return 0


async def _cmd_discover(args: argparse.Namespace) -> int:
    cidr = args.network or detect_local_subnets()[0]
    if not args.json:
        console.print(f"[cyan]Scanning {cidr} for device discovery...[/cyan]")
    devices = await discover_devices(cidr, concurrency=args.threads, timeout=args.timeout)
    if args.json:
        _emit_json({"network": cidr, "devices": [d.to_dict() for d in devices]})
        return 0

    table = Table(title=f"Discovered Devices — {cidr}", box=box.ROUNDED, border_style="cyan")
    table.add_column("IP Address", style="bold cyan")
    table.add_column("Hostname")
    table.add_column("MAC")
    table.add_column("Vendor")
    table.add_column("RTT")
    for d in devices:
        table.add_row(d.ip, d.hostname or "—", d.mac or "—", d.vendor, f"{d.rtt_ms:.1f}ms" if d.rtt_ms else "—")
    console.print(table)
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    deps = ["textual", "rich", "psutil", "dns", "requests", "cryptography"]
    status: dict[str, Any] = {"python": sys.version.split()[0], "packages": {}, "tools": {}}
    for pkg in deps:
        try:
            __import__(pkg)
            status["packages"][pkg] = True
        except ImportError:
            status["packages"][pkg] = False
    for tool in ("ping", "traceroute", "tracert", "ip", "arp"):
        status["tools"][tool] = bool(shutil.which(tool))

    if args.json:
        _emit_json(status)
        return 0

    table = Table(title=f"{__title__} v{__version__} — Environment Check", box=box.ROUNDED, border_style="cyan")
    table.add_column("Component", style="bold")
    table.add_column("Status")
    for pkg, ok in status["packages"].items():
        table.add_row(f"python:{pkg}", "[green]OK[/green]" if ok else "[red]MISSING[/red]")
    for tool, ok in status["tools"].items():
        table.add_row(f"bin:{tool}", "[green]FOUND[/green]" if ok else "[dim]not found[/dim]")
    console.print(table)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netscan",
        description=f"{__title__} v{__version__} — {__description__}. Run with no arguments to launch the full TUI.",
    )
    parser.add_argument("--version", action="version", version=f"{__title__} {__version__}")
    parser.add_argument("--json", action="store_true", help="Output machine-readable JSON")
    parser.add_argument("--quiet", action="store_true", help="Suppress extra banners")

    sub = parser.add_subparsers(dest="command")

    # TUI explicit command
    p_tui = sub.add_parser("tui", help="Launch the interactive Terminal UI (default when no command is given)")
    p_tui.add_argument(
        "--view",
        default="dashboard",
        choices=["dashboard", "scanner", "ping", "traceroute", "dns", "ssl", "discovery", "bandwidth", "geoip", "history"],
        help="Initial TUI view",
    )

    # Port scan
    p_scan = sub.add_parser("scan", help="Scan TCP ports on a target")
    p_scan.add_argument("target", help="Target host or IP")
    p_scan.add_argument("--ports", "-p", default="", help="Port list/range e.g. 80,443,8000-8010")
    p_scan.add_argument("--common", action="store_true", help="Scan common ports")
    p_scan.add_argument("--timeout", type=float, default=1.5)
    p_scan.add_argument("--threads", type=int, default=100)
    p_scan.add_argument("--no-banner", action="store_true")

    # Ping
    p_ping = sub.add_parser("ping", help="Ping a host")
    p_ping.add_argument("target", help="Target host or IP")
    p_ping.add_argument("--count", "-c", type=int, default=4)
    p_ping.add_argument("--interval", "-i", type=float, default=0.5)
    p_ping.add_argument("--timeout", "-t", type=float, default=2.0)

    # Traceroute
    p_trace = sub.add_parser("trace", help="Trace network route to target")
    p_trace.add_argument("target", help="Target host or IP")
    p_trace.add_argument("--max-hops", type=int, default=20)
    p_trace.add_argument("--timeout", type=float, default=2.0)

    # DNS
    p_dns = sub.add_parser("dns", help="Perform DNS record lookups")
    p_dns.add_argument("target", help="Domain name or IP (for PTR)")
    p_dns.add_argument("--type", "-t", default="A", help="Record type (A, AAAA, MX, TXT, NS, CNAME, SOA, CAA, PTR, ALL)")
    p_dns.add_argument("--server", "-s", default=None, help="Custom DNS server")

    # Netinfo
    p_net = sub.add_parser("netinfo", help="Show local or public network info")
    p_net.add_argument("--type", choices=["local", "public"], default="local")

    # SSL
    p_ssl = sub.add_parser("ssl", help="Inspect SSL/TLS certificate")
    p_ssl.add_argument("target", help="Hostname")
    p_ssl.add_argument("--port", "-p", type=int, default=443)

    # GeoIP
    p_geo = sub.add_parser("geoip", help="Geolocate an IP address or domain")
    p_geo.add_argument("target", help="IP address or domain")

    # Discover
    p_disc = sub.add_parser("discover", help="Discover active devices on a subnet")
    p_disc.add_argument("--network", "-n", default="", help="CIDR range e.g. 192.168.1.0/24")
    p_disc.add_argument("--threads", type=int, default=64)
    p_disc.add_argument("--timeout", type=float, default=1.0)

    # Check
    sub.add_parser("check", help="Check system dependencies")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command is None or args.command == "tui":
        from netscan.tui.app import run_tui

        view_name = getattr(args, "view", "dashboard")
        run_tui(initial_view=f"view-{view_name}")
        return 0

    if args.command == "check":
        return _cmd_check(args)

    dispatch = {
        "scan": _cmd_scan,
        "ping": _cmd_ping,
        "trace": _cmd_trace,
        "dns": _cmd_dns,
        "netinfo": _cmd_netinfo,
        "ssl": _cmd_ssl,
        "geoip": _cmd_geoip,
        "discover": _cmd_discover,
    }
    handler = dispatch.get(args.command)
    if handler is None:
        parser.print_help()
        return 1
    return asyncio.run(handler(args))


if __name__ == "__main__":
    sys.exit(main())
