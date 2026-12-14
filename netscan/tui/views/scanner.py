"""Port & Vulnerability Scanner view."""

from __future__ import annotations

import asyncio

from textual import work
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, Checkbox, DataTable, Input, ProgressBar, RichLog, Select, Static

from netscan.config import Config
from netscan.core.models import PortResult, PortScanSummary
from netscan.core.scanner import parse_ports, scan_ports
from netscan.tui.palette import BLUE, GREEN, RED, c, dim, sev
from netscan.tui.widgets import Panel, StatCard, ViewHeader

PRESET_OPTIONS = [(name, name) for name in Config.PORT_PRESETS] + [("Custom list", "Custom")]


def _preview(ports: list[int]) -> str:
    return ",".join(str(p) for p in ports[:8]) + (",…" if len(ports) > 8 else "")


class ScannerView(Vertical):
    """Async TCP port scanner with live banner grabbing and vulnerability inspection."""

    def __init__(self, id: str = "view-scanner") -> None:
        super().__init__(id=id, classes="view-container")
        self._cancel_event: asyncio.Event | None = None
        self._last_summary: PortScanSummary | None = None
        self._port_map: dict[str, PortResult] = {}

    def compose(self) -> ComposeResult:
        yield ViewHeader("Port scan", "Find open TCP ports, read what answers, flag known risks")

        with Horizontal(classes="controls"):
            yield Static("Host", classes="field-label")
            yield Input(value="127.0.0.1", placeholder="Host or IP", id="scan-target", compact=True)
            yield Static("Ports", classes="field-label")
            yield Select(PRESET_OPTIONS, value="Common (20)", id="scan-preset", compact=True, allow_blank=False)
            yield Input(
                value=_preview(Config.PORT_PRESETS["Common (20)"]),
                placeholder="e.g. 22,80,8000-8100",
                id="scan-ports",
                compact=True,
                disabled=True,
            )
        with Horizontal(classes="controls"):
            yield Static("Timeout", classes="field-label")
            yield Input(value="1.2", id="scan-timeout", compact=True, classes="narrow")
            yield Static("s", classes="field-unit")
            yield Checkbox("Banners", value=True, id="scan-banners", compact=True)
            yield Checkbox("Risk check", value=True, id="scan-vulns", compact=True)
            yield Static(classes="spacer")
            yield Button("Scan", variant="primary", id="scan-start", compact=True)
            yield Button("Stop", variant="error", id="scan-stop", disabled=True, compact=True)

        yield ProgressBar(total=100, show_eta=False, show_percentage=False, id="scan-progress")

        with Horizontal(classes="stats-row"):
            yield StatCard("Address", "—", "", id="scan-stat-ip")
            yield StatCard("Open ports", "—", "", variant="ok", id="scan-stat-open")
            yield StatCard("Risks", "—", "", id="scan-stat-vulns")
            yield StatCard("Took", "—", "", id="scan-stat-time")

        with Horizontal(classes="split"):
            with Panel("Open ports", classes="split-left"):
                yield DataTable(id="scan-table", cursor_type="row")
            with Panel("Details", classes="split-right"):
                yield RichLog(id="scan-inspector", min_width=20, markup=True, wrap=True, classes="inspector-log")

    def on_mount(self) -> None:
        tbl = self.query_one("#scan-table", DataTable)
        tbl.add_columns("Port", "Service", "Latency", "Risk", "Banner")
        self.query_one("#scan-inspector", RichLog).write(
            dim("Press Scan. Then pick a port to see its banner and any risks.")
        )

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id in ("scan-target", "scan-ports", "scan-timeout"):
            self._run_scan()

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.data_table.id == "scan-table" and event.row_key is not None:
            res = self._port_map.get(str(event.row_key.value))
            if res:
                self._render_inspector(res)

    def start_for_target(self, target: str) -> None:
        self.query_one("#scan-target", Input).value = target
        self._run_scan()

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id == "scan-preset" and isinstance(event.value, str):
            ports = Config.PORT_PRESETS.get(event.value)
            # The free-text list only applies to the Custom preset; make that visible.
            self.query_one("#scan-ports", Input).disabled = ports is not None
            if ports:
                self.query_one("#scan-ports", Input).value = _preview(ports)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "scan-start":
            self._run_scan()
        elif event.button.id == "scan-stop" and self._cancel_event:
            self._cancel_event.set()
            self.notify("Stopping scan…", severity="warning")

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
        log.write(f"[b]{res.port}/{res.protocol}[/b]  {res.service}  {dim(f'{res.latency_ms:.1f} ms')}")
        log.write("")
        log.write(dim("Banner"))
        log.write(f"{res.banner}" if res.banner else dim("Nothing sent back"))
        log.write("")
        if not res.findings:
            log.write(c(GREEN, "No known risks for this service."))
            return
        n = len(res.findings)
        log.write(c(RED, f"{n} risk{'s' if n != 1 else ''}"))
        for f in res.findings:
            cve_str = f"  {dim(f.cve)}" if f.cve else ""
            log.write("")
            log.write(f"{sev(f.severity)}  [b]{f.title}[/b]{cve_str}")
            log.write(f.description)
            log.write(f"{c(BLUE, 'Fix')}  {f.recommendation}")

    @work(exclusive=True, group="port-scan")
    async def _run_scan(self) -> None:
        target = self.query_one("#scan-target", Input).value.strip()
        if not target:
            self.notify("Type a host or IP to scan", severity="error")
            return

        preset = str(self.query_one("#scan-preset", Select).value)
        if preset in Config.PORT_PRESETS:
            ports = list(Config.PORT_PRESETS[preset])
        else:
            try:
                ports = parse_ports(self.query_one("#scan-ports", Input).value)
            except ValueError:
                self.notify("Ports must look like 80,443 or 8000-8080", severity="error")
                return

        if not ports:
            self.notify("That port list is empty", severity="error")
            return

        try:
            timeout = max(0.2, float(self.query_one("#scan-timeout", Input).value))
        except ValueError:
            timeout = 1.2

        grab_banners = self.query_one("#scan-banners", Checkbox).value
        check_vulns = self.query_one("#scan-vulns", Checkbox).value

        self._cancel_event = asyncio.Event()
        self._port_map.clear()
        tbl = self.query_one("#scan-table", DataTable)
        tbl.clear()
        pbar = self.query_one("#scan-progress", ProgressBar)
        pbar.update(total=len(ports), progress=0)

        self.query_one("#scan-start", Button).disabled = True
        self.query_one("#scan-stop", Button).disabled = False
        self.app.set_hud_status(f"Scanning {target}", busy=True)  # type: ignore[attr-defined]

        def on_progress(done: int, total: int, result: PortResult | None) -> None:
            pbar.update(progress=done)
            if result is not None:
                key = str(result.port)
                self._port_map[key] = result
                severity = result.max_severity
                risk_badge = sev(severity)
                tbl.add_row(
                    str(result.port),
                    result.service,
                    f"{result.latency_ms:.1f} ms",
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
        self.app.set_hud_status("Idle", busy=False)  # type: ignore[attr-defined]

        if summary.error:
            self.notify(summary.error, severity="error")
            return

        findings = summary.all_findings
        self.query_one("#scan-stat-ip", StatCard).update_metric(
            summary.resolved_ip or "—", target if target != summary.resolved_ip else ""
        )
        self.query_one("#scan-stat-open", StatCard).update_metric(
            str(len(summary.open_ports)),
            f"of {summary.total_ports}",
            variant="ok" if summary.open_ports else "",
        )
        self.query_one("#scan-stat-vulns", StatCard).update_metric(
            str(len(findings)),
            "" if findings else "none found",
            variant="danger" if findings else "ok",
        )
        self.query_one("#scan-stat-time", StatCard).update_metric(f"{summary.duration_s:.2f} s")

        if summary.open_ports:
            self._render_inspector(summary.open_ports[0])

        # Persist to SQLite history
        self.app.record_scan(  # type: ignore[attr-defined]
            "PORT_SCAN",
            target,
            f"{len(summary.open_ports)} of {summary.total_ports} open, {len(findings)} risks",
            summary.to_dict(),
        )
        n_open = len(summary.open_ports)
        self.notify(f"Scanned {target}: {n_open} open port{'s' if n_open != 1 else ''}")
