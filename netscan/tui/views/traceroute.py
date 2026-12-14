"""Visual Traceroute view."""

from __future__ import annotations

import asyncio

from textual import work
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, DataTable, Input, Sparkline, Static

from netscan.core.models import TraceHop
from netscan.core.traceroute import run_traceroute
from netscan.tui.palette import bar, dim
from netscan.tui.widgets import Panel, StatCard, ViewHeader


class TracerouteView(Vertical):
    """Hop-by-hop visual network path tracer."""

    def __init__(self, id: str = "view-traceroute") -> None:
        super().__init__(id=id, classes="view-container")
        self._cancel_event: asyncio.Event | None = None
        self._hop_rtts: list[float] = []

    def compose(self) -> ComposeResult:
        yield ViewHeader("Traceroute", "Every router between you and the host, and where the delay builds up")

        with Horizontal(classes="controls"):
            yield Static("Host", classes="field-label")
            yield Input(value="cloudflare.com", placeholder="Host or IP", id="trace-target", compact=True)
            yield Static("Max hops", classes="field-label")
            yield Input(value="20", id="trace-max-hops", compact=True, classes="narrow")
            yield Button("Trace", variant="primary", id="trace-start", compact=True)
            yield Button("Stop", variant="error", id="trace-stop", disabled=True, compact=True)

        with Horizontal(classes="stats-row"):
            yield StatCard("Destination", "—", "", id="trace-stat-ip")
            yield StatCard("Hops", "—", "", id="trace-stat-hops")
            yield StatCard("Result", "Not run", "", id="trace-stat-status")
            yield StatCard("Took", "—", "", id="trace-stat-time")

        with Panel("Latency by hop", classes="spark-panel"):
            yield Sparkline([], id="trace-spark", classes="spark-rx")

        with Panel("Path", classes="fill"):
            yield DataTable(id="trace-table", cursor_type="row")

    def on_mount(self) -> None:
        tbl = self.query_one("#trace-table", DataTable)
        tbl.add_columns("Hop", "Address", "Name", "Time", "")

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self._run_trace()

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
            self.notify("Type a host or IP to trace", severity="error")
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
        self.query_one("#trace-stat-status", StatCard).update_metric("Tracing…", "", variant="warn")
        self.app.set_hud_status(f"Tracing {target}", busy=True)  # type: ignore[attr-defined]

        def on_hop(hop: TraceHop) -> None:
            if hop.timed_out or hop.rtt_ms is None:
                self._hop_rtts.append(0.0)
                tbl.add_row(str(hop.hop), dim("*"), dim("no answer"), "—", "")
            else:
                self._hop_rtts.append(hop.rtt_ms)
                tbl.add_row(
                    str(hop.hop),
                    hop.ip,
                    hop.hostname if hop.hostname and hop.hostname != hop.ip else dim("—"),
                    f"{hop.rtt_ms:.1f} ms",
                    bar(hop.rtt_ms, scale=5.0),
                )
            self.query_one("#trace-spark", Sparkline).data = list(self._hop_rtts)
            self.query_one("#trace-stat-hops", StatCard).update_metric(str(len(self._hop_rtts)))

        summary = await run_traceroute(
            target,
            max_hops=max_hops,
            on_hop=on_hop,
            cancel_event=self._cancel_event,
        )

        self.query_one("#trace-start", Button).disabled = False
        self.query_one("#trace-stop", Button).disabled = True
        self.app.set_hud_status("Idle", busy=False)  # type: ignore[attr-defined]

        if summary.error:
            self.query_one("#trace-stat-status", StatCard).update_metric("Failed", "", variant="danger")
            self.notify(summary.error, severity="error")
            return

        self.query_one("#trace-stat-ip", StatCard).update_metric(summary.resolved_ip or "—", target if target != summary.resolved_ip else "")
        self.query_one("#trace-stat-status", StatCard).update_metric(
            "Reached" if summary.reached else "Stopped short",
            variant="ok" if summary.reached else "warn",
        )
        self.query_one("#trace-stat-time", StatCard).update_metric(f"{summary.duration_s:.2f} s")
        self.app.record_scan(  # type: ignore[attr-defined]
            "TRACEROUTE",
            target,
            f"{len(summary.hops)} hops, {'reached' if summary.reached else 'stopped short'}",
            summary.to_dict(),
        )
