"""Visual Traceroute view."""

from __future__ import annotations

import asyncio

from textual import work
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, DataTable, Input, Sparkline, Static

from netscan.core.models import TraceHop
from netscan.core.traceroute import run_traceroute
from netscan.tui.widgets import StatCard


class TracerouteView(Vertical):
    """Hop-by-hop visual network path tracer."""

    def __init__(self, id: str = "view-traceroute") -> None:
        super().__init__(id=id, classes="view-container")
        self._cancel_event: asyncio.Event | None = None
        self._hop_rtts: list[float] = []

    def compose(self) -> ComposeResult:
        with Horizontal(classes="view-header"):
            yield Static("◈ VISUAL TRACEROUTE", classes="view-title")
            yield Static("Live Hop Path & Latency Profile", classes="view-subtitle")

        with Horizontal(classes="control-bar"):
            yield Input(value="cloudflare.com", placeholder="Target host or IP", id="trace-target")
            yield Static("Max Hops:", classes="switch-label")
            yield Input(value="20", id="trace-max-hops")
            yield Button("▶ Trace", variant="primary", id="trace-start")
            yield Button("■ Stop", variant="error", id="trace-stop", disabled=True)

        with Horizontal(classes="stats-row"):
            yield StatCard("DESTINATION", "—", "Resolved IP", id="trace-stat-ip")
            yield StatCard("HOPS", "0", "Discovered", id="trace-stat-hops")
            yield StatCard("STATUS", "IDLE", "Path State", id="trace-stat-status")
            yield StatCard("DURATION", "0.00s", "Elapsed", id="trace-stat-time")

        with Vertical(classes="sparkline-box"):
            yield Static("[cyan]Hop-by-Hop Latency Profile (ms)[/cyan]", classes="stat-title")
            yield Sparkline([0.0], id="trace-spark", classes="spark-rx")

        yield DataTable(id="trace-table", cursor_type="row")

    def on_mount(self) -> None:
        self.query_one("#trace-max-hops", Input).styles.width = 8
        tbl = self.query_one("#trace-table", DataTable)
        tbl.add_columns("Hop", "IP Address", "Hostname", "Avg RTT", "Latency Bar")

    def start_for_target(self, target: str) -> None:
        self.query_one("#trace-target", Input).value = target
        self._run_trace()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "trace-start":
            self._run_trace()
        elif event.button.id == "trace-stop" and self._cancel_event:
            self._cancel_event.set()

    @work(exclusive=True, group="trace-job")
    async def _run_trace(self) -> None:
        target = self.query_one("#trace-target", Input).value.strip()
        if not target:
            self.notify("Enter a destination host or IP", severity="error")
            return
        try:
            max_hops = max(1, min(64, int(self.query_one("#trace-max-hops", Input).value)))
        except ValueError:
            max_hops = 20

        self._cancel_event = asyncio.Event()
        self._hop_rtts.clear()
        tbl = self.query_one("#trace-table", DataTable)
        tbl.clear()

        self.query_one("#trace-start", Button).disabled = True
        self.query_one("#trace-stop", Button).disabled = False
        self.query_one("#trace-stat-status", StatCard).update_metric("TRACING...", variant="warn")
        self.app.set_hud_status(f"TRACING {target}", busy=True)  # type: ignore[attr-defined]

        def on_hop(hop: TraceHop) -> None:
            if hop.timed_out or hop.rtt_ms is None:
                self._hop_rtts.append(0.0)
                tbl.add_row(str(hop.hop), "[dim]*[/dim]", "[dim]Request timed out[/dim]", "—", "[dim]···[/dim]")
            else:
                self._hop_rtts.append(hop.rtt_ms)
                bar_len = min(24, max(1, int(hop.rtt_ms / 5.0)))
                color = "green" if hop.rtt_ms < 50 else ("yellow" if hop.rtt_ms < 150 else "red")
                tbl.add_row(
                    str(hop.hop),
                    hop.ip,
                    hop.hostname,
                    f"{hop.rtt_ms:.2f} ms",
                    f"[{color}]{'█' * bar_len}[/{color}]",
                )
            self.query_one("#trace-spark", Sparkline).data = list(self._hop_rtts) or [0.0]
            self.query_one("#trace-stat-hops", StatCard).update_metric(str(len(self._hop_rtts)))

        summary = await run_traceroute(
            target,
            max_hops=max_hops,
            on_hop=on_hop,
            cancel_event=self._cancel_event,
        )

        self.query_one("#trace-start", Button).disabled = False
        self.query_one("#trace-stop", Button).disabled = True
        self.app.set_hud_status("READY", busy=False)  # type: ignore[attr-defined]

        if summary.error:
            self.query_one("#trace-stat-status", StatCard).update_metric("ERROR", variant="danger")
            self.notify(summary.error, severity="error")
            return

        self.query_one("#trace-stat-ip", StatCard).update_metric(summary.resolved_ip or "—", target)
        self.query_one("#trace-stat-status", StatCard).update_metric(
            "REACHED" if summary.reached else "INCOMPLETE",
            variant="ok" if summary.reached else "warn",
        )
        self.query_one("#trace-stat-time", StatCard).update_metric(f"{summary.duration_s:.2f}s")
        self.app.record_scan(  # type: ignore[attr-defined]
            "TRACEROUTE",
            target,
            f"{len(summary.hops)} hops ({'reached' if summary.reached else 'partial'})",
            summary.to_dict(),
        )
