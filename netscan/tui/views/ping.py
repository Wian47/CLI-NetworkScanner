"""Live Ping & Jitter Monitor view."""

from __future__ import annotations

import asyncio
from collections import deque

from textual import work
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, Checkbox, DataTable, Input, Sparkline, Static

from netscan.core.models import PingSample, PingSummary
from netscan.core.ping import run_ping
from netscan.tui.palette import GREEN, RED, bar, c, dim
from netscan.tui.widgets import Panel, StatCard, ViewHeader


class PingView(Vertical):
    """Real-time ping monitor with live latency sparkline and jitter analytics."""

    def __init__(self, id: str = "view-ping") -> None:
        super().__init__(id=id, classes="view-container")
        self._cancel_event: asyncio.Event | None = None
        self._rtt_series: deque[float] = deque(maxlen=60)

    def compose(self) -> ComposeResult:
        yield ViewHeader("Ping", "Is it up, how fast does it answer, how steady is that")

        with Horizontal(classes="controls"):
            yield Static("Host", classes="field-label")
            yield Input(value="127.0.0.1", placeholder="Host or IP", id="ping-target", compact=True)
            yield Static("Count", classes="field-label")
            yield Input(value="8", id="ping-count", compact=True, classes="narrow")
            yield Static("Every", classes="field-label")
            yield Input(value="0.6", id="ping-interval", compact=True, classes="narrow")
            yield Static("s", classes="field-unit")
            yield Checkbox("Keep going", value=False, id="ping-continuous", compact=True)
            yield Button("Ping", variant="primary", id="ping-start", compact=True)
            yield Button("Stop", variant="error", id="ping-stop", disabled=True, compact=True)

        with Horizontal(classes="stats-row"):
            yield StatCard("Replies", "—", "", id="ping-stat-pkts")
            yield StatCard("Lost", "—", "", variant="ok", id="ping-stat-loss")
            yield StatCard("Min / avg", "—", "", id="ping-stat-avg")
            yield StatCard("Max", "—", "", id="ping-stat-max")
            yield StatCard("Jitter", "—", "", id="ping-stat-jitter")

        with Panel("Round-trip time", classes="spark-panel"):
            yield Sparkline([], id="ping-spark", classes="spark-rx")

        with Panel("Replies", classes="fill"):
            yield DataTable(id="ping-table", cursor_type="row")

    def on_mount(self) -> None:
        tbl = self.query_one("#ping-table", DataTable)
        tbl.add_columns("#", "Result", "Time", "TTL", "Via", "")

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self._run_ping()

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
            self.notify("Type a host or IP to ping", severity="error")
            return
        try:
            count = max(1, int(self.query_one("#ping-count", Input).value))
        except ValueError:
            count = 8
        try:
            interval = max(0.1, float(self.query_one("#ping-interval", Input).value))
        except ValueError:
            interval = 0.6
        continuous = self.query_one("#ping-continuous", Checkbox).value

        self._cancel_event = asyncio.Event()
        self._rtt_series.clear()
        tbl = self.query_one("#ping-table", DataTable)
        tbl.clear()

        self.query_one("#ping-start", Button).disabled = True
        self.query_one("#ping-stop", Button).disabled = False
        self.app.set_hud_status(f"Pinging {target}", busy=True)  # type: ignore[attr-defined]

        def on_sample(sample: PingSample, summary: PingSummary) -> None:
            if sample.success and sample.rtt_ms is not None:
                self._rtt_series.append(sample.rtt_ms)
                tbl.add_row(
                    str(sample.seq),
                    c(GREEN, "reply"),
                    f"{sample.rtt_ms:.2f} ms",
                    str(sample.ttl) if sample.ttl is not None else "—",
                    dim(sample.method),
                    bar(sample.rtt_ms),
                )
            else:
                self._rtt_series.append(0.0)
                tbl.add_row(
                    str(sample.seq),
                    c(RED, "no reply"),
                    "—",
                    "—",
                    dim(sample.method),
                    dim(sample.error or "timed out"),
                )
            tbl.move_cursor(row=tbl.row_count - 1)

            self.query_one("#ping-spark", Sparkline).data = list(self._rtt_series)
            self.query_one("#ping-stat-pkts", StatCard).update_metric(f"{summary.received}", f"of {summary.sent}")
            loss_var = "ok" if summary.loss_pct == 0 else ("warn" if summary.loss_pct < 50 else "danger")
            self.query_one("#ping-stat-loss", StatCard).update_metric(f"{summary.loss_pct:.0f}%", variant=loss_var)
            if summary.min_ms is not None and summary.avg_ms is not None:
                self.query_one("#ping-stat-avg", StatCard).update_metric(
                    f"{summary.min_ms:.1f} / {summary.avg_ms:.1f}", "ms"
                )
            if summary.max_ms is not None:
                self.query_one("#ping-stat-max", StatCard).update_metric(f"{summary.max_ms:.1f}", "ms")
            if summary.jitter_ms is not None:
                self.query_one("#ping-stat-jitter", StatCard).update_metric(f"{summary.jitter_ms:.2f}", "ms")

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
        self.app.set_hud_status("Idle", busy=False)  # type: ignore[attr-defined]

        if summary.error:
            self.notify(summary.error, severity="error")
            return

        avg_txt = f"{summary.avg_ms:.1f} ms average" if summary.avg_ms is not None else "unreachable"
        self.app.record_scan(  # type: ignore[attr-defined]
            "PING",
            target,
            f"{summary.received} of {summary.sent} replied, {summary.loss_pct:.0f}% lost, {avg_txt}",
            summary.to_dict(),
        )
