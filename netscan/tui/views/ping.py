"""Live Ping & Jitter Monitor view."""

from __future__ import annotations

import asyncio
from collections import deque

from textual import work
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, DataTable, Input, Sparkline, Static, Switch

from netscan.core.models import PingSample, PingSummary
from netscan.core.ping import run_ping
from netscan.tui.widgets import StatCard


class PingView(Vertical):
    """Real-time ping monitor with live latency sparkline and jitter analytics."""

    def __init__(self, id: str = "view-ping") -> None:
        super().__init__(id=id, classes="view-container")
        self._cancel_event: asyncio.Event | None = None
        self._rtt_series: deque[float] = deque(maxlen=60)

    def compose(self) -> ComposeResult:
        with Horizontal(classes="view-header"):
            yield Static("◈ LIVE PING & JITTER MONITOR", classes="view-title")
            yield Static("ICMP + TCP Fallback • Real-Time RTT Graph", classes="view-subtitle")

        with Horizontal(classes="control-bar"):
            yield Input(value="127.0.0.1", placeholder="Host or IP", id="ping-target")
            yield Static("Count:", classes="switch-label")
            yield Input(value="8", id="ping-count")
            yield Static("Interval (s):", classes="switch-label")
            yield Input(value="0.6", id="ping-interval")
            yield Static("Continuous:", classes="switch-label")
            yield Switch(value=False, id="ping-continuous")
            yield Button("▶ Ping", variant="primary", id="ping-start")
            yield Button("■ Stop", variant="error", id="ping-stop", disabled=True)

        with Horizontal(classes="stats-row"):
            yield StatCard("PACKETS", "0 / 0", "Recv / Sent", id="ping-stat-pkts")
            yield StatCard("LOSS", "0.0%", "Packet Loss", variant="ok", id="ping-stat-loss")
            yield StatCard("MIN / AVG", "—", "Milliseconds", id="ping-stat-avg")
            yield StatCard("MAX", "—", "Peak RTT", id="ping-stat-max")
            yield StatCard("JITTER", "—", "Mean Variance", id="ping-stat-jitter")

        with Vertical(classes="sparkline-box"):
            yield Static("[cyan]Live RTT Latency (ms)[/cyan]", classes="stat-title")
            yield Sparkline([0.0], id="ping-spark", classes="spark-rx")

        yield DataTable(id="ping-table", cursor_type="row")

    def on_mount(self) -> None:
        self.query_one("#ping-count", Input).styles.width = 8
        self.query_one("#ping-interval", Input).styles.width = 8
        tbl = self.query_one("#ping-table", DataTable)
        tbl.add_columns("Seq", "Status", "RTT", "TTL", "Method", "Latency Bar")

    def start_for_target(self, target: str) -> None:
        self.query_one("#ping-target", Input).value = target
        self._run_ping()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "ping-start":
            self._run_ping()
        elif event.button.id == "ping-stop" and self._cancel_event:
            self._cancel_event.set()

    @work(exclusive=True, group="ping-job")
    async def _run_ping(self) -> None:
        target = self.query_one("#ping-target", Input).value.strip()
        if not target:
            self.notify("Enter a target host or IP", severity="error")
            return
        try:
            count = max(1, int(self.query_one("#ping-count", Input).value))
        except ValueError:
            count = 8
        try:
            interval = max(0.1, float(self.query_one("#ping-interval", Input).value))
        except ValueError:
            interval = 0.6
        continuous = self.query_one("#ping-continuous", Switch).value

        self._cancel_event = asyncio.Event()
        self._rtt_series.clear()
        tbl = self.query_one("#ping-table", DataTable)
        tbl.clear()

        self.query_one("#ping-start", Button).disabled = True
        self.query_one("#ping-stop", Button).disabled = False
        self.app.set_hud_status(f"PINGING {target}", busy=True)  # type: ignore[attr-defined]

        def on_sample(sample: PingSample, summary: PingSummary) -> None:
            if sample.success and sample.rtt_ms is not None:
                self._rtt_series.append(sample.rtt_ms)
                bar_len = min(24, max(1, int(sample.rtt_ms / 4.0)))
                bar_color = "green" if sample.rtt_ms < 50 else ("yellow" if sample.rtt_ms < 150 else "red")
                bar = f"[{bar_color}]{'█' * bar_len}[/{bar_color}]"
                tbl.add_row(
                    str(sample.seq),
                    "[green]OK[/green]",
                    f"{sample.rtt_ms:.2f} ms",
                    str(sample.ttl) if sample.ttl is not None else "—",
                    sample.method,
                    bar,
                )
            else:
                self._rtt_series.append(0.0)
                tbl.add_row(
                    str(sample.seq),
                    "[red]TIMEOUT[/red]",
                    "—",
                    "—",
                    sample.method,
                    f"[red]{sample.error or 'Lost'}[/red]",
                )

            self.query_one("#ping-spark", Sparkline).data = list(self._rtt_series) or [0.0]
            self.query_one("#ping-stat-pkts", StatCard).update_metric(f"{summary.received} / {summary.sent}")
            loss_var = "ok" if summary.loss_pct == 0 else ("warn" if summary.loss_pct < 50 else "danger")
            self.query_one("#ping-stat-loss", StatCard).update_metric(f"{summary.loss_pct:.1f}%", variant=loss_var)
            if summary.min_ms is not None and summary.avg_ms is not None:
                self.query_one("#ping-stat-avg", StatCard).update_metric(
                    f"{summary.min_ms:.1f} / {summary.avg_ms:.1f} ms"
                )
            if summary.max_ms is not None:
                self.query_one("#ping-stat-max", StatCard).update_metric(f"{summary.max_ms:.2f} ms")
            if summary.jitter_ms is not None:
                self.query_one("#ping-stat-jitter", StatCard).update_metric(f"{summary.jitter_ms:.2f} ms")

        summary = await run_ping(
            target,
            count=count,
            interval=interval,
            continuous=continuous,
            on_sample=on_sample,
            cancel_event=self._cancel_event,
        )

        self.query_one("#ping-start", Button).disabled = False
        self.query_one("#ping-stop", Button).disabled = True
        self.app.set_hud_status("READY", busy=False)  # type: ignore[attr-defined]

        if summary.error:
            self.notify(summary.error, severity="error")
            return

        avg_txt = f"{summary.avg_ms:.1f}ms avg" if summary.avg_ms is not None else "unreachable"
        self.app.record_scan(  # type: ignore[attr-defined]
            "PING",
            target,
            f"{summary.received}/{summary.sent} ok ({summary.loss_pct:.0f}% loss, {avg_txt})",
            summary.to_dict(),
        )
