"""Port & Vulnerability Scanner view."""

from __future__ import annotations

import asyncio

from textual import work
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, DataTable, Input, ProgressBar, RichLog, Select, Static, Switch

from netscan.config import Config
from netscan.core.models import PortResult, PortScanSummary
from netscan.core.scanner import parse_ports, scan_ports
from netscan.tui.widgets import StatCard

PRESET_OPTIONS = [(name, name) for name in Config.PORT_PRESETS] + [("Custom", "Custom")]


class ScannerView(Vertical):
    """Async TCP port scanner with live banner grabbing and vulnerability inspection."""

    def __init__(self, id: str = "view-scanner") -> None:
        super().__init__(id=id, classes="view-container")
        self._cancel_event: asyncio.Event | None = None
        self._last_summary: PortScanSummary | None = None
        self._port_map: dict[str, PortResult] = {}

    def compose(self) -> ComposeResult:
        with Horizontal(classes="view-header"):
            yield Static("◈ PORT & VULNERABILITY SCANNER", classes="view-title")
            yield Static("Async TCP Connect + Banner Grab + CVE Heuristics", classes="view-subtitle")

        with Horizontal(classes="control-bar"):
            yield Input(value="127.0.0.1", placeholder="Target host or IP", id="scan-target")
            yield Select(PRESET_OPTIONS, value="Common (20)", id="scan-preset")
            yield Input(value="21,22,80,443,8080", placeholder="Custom ports e.g. 1-1024", id="scan-ports")
            yield Button("▶ Scan", variant="primary", id="scan-start")
            yield Button("■ Stop", variant="error", id="scan-stop", disabled=True)

        with Horizontal(classes="control-row-secondary"):
            yield Static("Timeout (s):", classes="switch-label")
            yield Input(value="1.2", id="scan-timeout")
            yield Static("Banner Grab:", classes="switch-label")
            yield Switch(value=True, id="scan-banners")
            yield Static("Vuln Audit:", classes="switch-label")
            yield Switch(value=True, id="scan-vulns")

        yield ProgressBar(total=100, show_eta=False, id="scan-progress")

        with Horizontal(classes="stats-row"):
            yield StatCard("TARGET IP", "—", "Resolved", id="scan-stat-ip")
            yield StatCard("OPEN PORTS", "0", "Discovered", variant="ok", id="scan-stat-open")
            yield StatCard("FINDINGS", "0", "Security Alerts", id="scan-stat-vulns")
            yield StatCard("DURATION", "0.00s", "Elapsed", id="scan-stat-time")

        with Horizontal(classes="split-horizontal"):
            with Vertical(classes="split-left"):
                yield Static("OPEN PORTS (Select row to inspect banner & findings)", classes="card-title")
                yield DataTable(id="scan-table", cursor_type="row")
            with Vertical(classes="split-right"):
                yield Static("SERVICE & VULNERABILITY INSPECTOR", classes="card-title")
                yield RichLog(id="scan-inspector", markup=True, wrap=True, classes="inspector-log")

    def on_mount(self) -> None:
        self.query_one("#scan-timeout", Input).styles.width = 10
        self.query_one("#scan-preset", Select).styles.width = 20
        tbl = self.query_one("#scan-table", DataTable)
        tbl.add_columns("Port", "Service", "Latency", "Risk", "Banner")
        self.query_one("#scan-inspector", RichLog).write(
            "[dim]Run a port scan and click any open port to inspect its full banner and security findings.[/dim]"
        )

    def start_for_target(self, target: str) -> None:
        self.query_one("#scan-target", Input).value = target
        self._run_scan()

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id == "scan-preset" and isinstance(event.value, str):
            ports = Config.PORT_PRESETS.get(event.value)
            if ports:
                preview = ",".join(str(p) for p in ports[:8]) + (",..." if len(ports) > 8 else "")
                self.query_one("#scan-ports", Input).value = preview

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "scan-start":
            self._run_scan()
        elif event.button.id == "scan-stop" and self._cancel_event:
            self._cancel_event.set()
            self.notify("Stopping port scan...", severity="warning")

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.data_table.id != "scan-table":
            return
        key = str(event.row_key.value)
        res = self._port_map.get(key)
        if res:
            self._render_inspector(res)

    def _render_inspector(self, res: PortResult) -> None:
        log = self.query_one("#scan-inspector", RichLog)
        log.clear()
        log.write(f"[bold cyan]Port {res.port}/{res.protocol}[/bold cyan]  —  [bold]{res.service}[/bold]")
        log.write(f"Latency: [green]{res.latency_ms:.1f} ms[/green]\n")
        log.write("[bold]Banner:[/bold]")
        log.write(f"  {res.banner or '[dim]No banner returned[/dim]'}\n")
        if not res.findings:
            log.write("[green]✓ No obvious misconfigurations or known CVEs detected.[/green]")
        else:
            log.write(f"[bold red]⚠ {len(res.findings)} Security Finding(s):[/bold red]")
            for f in res.findings:
                color = {"CRITICAL": "bold red", "HIGH": "red", "MEDIUM": "yellow", "LOW": "cyan"}.get(
                    f.severity, "white"
                )
                cve_str = f" ({f.cve})" if f.cve else ""
                log.write(f"\n[{color}][{f.severity}] {f.title}{cve_str}[/{color}]")
                log.write(f"  {f.description}")
                log.write(f"  [dim]Fix: {f.recommendation}[/dim]")

    @work(exclusive=True, group="port-scan")
    async def _run_scan(self) -> None:
        target = self.query_one("#scan-target", Input).value.strip()
        if not target:
            self.notify("Enter a target host or IP", severity="error")
            return

        preset = str(self.query_one("#scan-preset", Select).value)
        if preset in Config.PORT_PRESETS:
            ports = list(Config.PORT_PRESETS[preset])
        else:
            try:
                ports = parse_ports(self.query_one("#scan-ports", Input).value)
            except ValueError:
                self.notify("Invalid port specification (use e.g. 80,443,8000-8080)", severity="error")
                return

        if not ports:
            self.notify("No valid ports selected", severity="error")
            return

        try:
            timeout = max(0.2, float(self.query_one("#scan-timeout", Input).value))
        except ValueError:
            timeout = 1.2

        grab_banners = self.query_one("#scan-banners", Switch).value
        check_vulns = self.query_one("#scan-vulns", Switch).value

        self._cancel_event = asyncio.Event()
        self._port_map.clear()
        tbl = self.query_one("#scan-table", DataTable)
        tbl.clear()
        pbar = self.query_one("#scan-progress", ProgressBar)
        pbar.update(total=len(ports), progress=0)

        self.query_one("#scan-start", Button).disabled = True
        self.query_one("#scan-stop", Button).disabled = False
        self.app.set_hud_status(f"SCANNING {target}", busy=True)  # type: ignore[attr-defined]

        def on_progress(done: int, total: int, result: PortResult | None) -> None:
            pbar.update(progress=done)
            if result is not None:
                key = str(result.port)
                self._port_map[key] = result
                sev = result.max_severity
                risk_badge = {
                    "CRITICAL": "[bold red]CRITICAL[/bold red]",
                    "HIGH": "[red]HIGH[/red]",
                    "MEDIUM": "[yellow]MEDIUM[/yellow]",
                    "LOW": "[cyan]LOW[/cyan]",
                    "NONE": "[green]OK[/green]",
                }.get(sev, "[green]OK[/green]")
                tbl.add_row(
                    str(result.port),
                    result.service,
                    f"{result.latency_ms:.1f}ms",
                    risk_badge,
                    (result.banner or "—")[:50],
                    key=key,
                )

        summary = await scan_ports(
            target,
            ports,
            timeout=timeout,
            concurrency=Config.DEFAULT_CONCURRENCY,
            grab_banners=grab_banners,
            check_vulns=check_vulns,
            on_progress=on_progress,
            cancel_event=self._cancel_event,
        )

        self._last_summary = summary
        self.query_one("#scan-start", Button).disabled = False
        self.query_one("#scan-stop", Button).disabled = True
        self.app.set_hud_status("READY", busy=False)  # type: ignore[attr-defined]

        if summary.error:
            self.notify(summary.error, severity="error")
            return

        findings = summary.all_findings
        self.query_one("#scan-stat-ip", StatCard).update_metric(summary.resolved_ip or "—", target)
        self.query_one("#scan-stat-open", StatCard).update_metric(
            str(len(summary.open_ports)),
            f"of {summary.total_ports} scanned",
            variant="ok" if summary.open_ports else "",
        )
        self.query_one("#scan-stat-vulns", StatCard).update_metric(
            str(len(findings)),
            "Alerts detected" if findings else "Clean",
            variant="danger" if findings else "ok",
        )
        self.query_one("#scan-stat-time", StatCard).update_metric(f"{summary.duration_s:.2f}s", "Elapsed")

        if summary.open_ports:
            self._render_inspector(summary.open_ports[0])

        # Persist to SQLite history
        self.app.record_scan(  # type: ignore[attr-defined]
            "PORT_SCAN",
            target,
            f"{len(summary.open_ports)} open / {summary.total_ports} ports ({len(findings)} alerts)",
            summary.to_dict(),
        )
        self.notify(f"Scan finished: {len(summary.open_ports)} open port(s) on {target}")
