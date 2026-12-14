"""Real-Time Bandwidth Monitor view."""

from __future__ import annotations

from collections import deque

from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, DataTable, Select, Sparkline, Static

from netscan.core.network import BandwidthSampler, format_bytes, format_rate, get_interfaces
from netscan.tui.palette import AMBER, GREEN, RED, c, dim
from netscan.tui.widgets import Panel, StatCard, ViewHeader


class BandwidthView(Vertical):
    """Live per-interface RX/TX throughput monitor with sparklines and peaks."""

    def __init__(self, id: str = "view-bandwidth") -> None:
        super().__init__(id=id, classes="view-container")
        self._sampler = BandwidthSampler()
        self._selected_iface = "ALL"
        self._paused = False
        self._peak_rx = 0.0
        self._peak_tx = 0.0
        self._rx_series: deque[float] = deque([0.0] * 60, maxlen=60)
        self._tx_series: deque[float] = deque([0.0] * 60, maxlen=60)

    def compose(self) -> ComposeResult:
        ifaces = [("All interfaces", "ALL")] + [(i.name, i.name) for i in get_interfaces()]

        yield ViewHeader("Bandwidth", "Live traffic through this machine, sampled every second")

        with Horizontal(classes="controls"):
            yield Static("Interface", classes="field-label")
            yield Select(ifaces, value="ALL", id="bw-iface", compact=True, allow_blank=False)
            yield Static(classes="spacer")
            yield Button("Pause", id="bw-pause", compact=True)
            yield Button("Reset peaks", id="bw-reset", compact=True)

        with Horizontal(classes="stats-row"):
            yield StatCard("Download", "0 B/s", "", variant="ok", id="bw-rx-card")
            yield StatCard("Upload", "0 B/s", "", variant="warn", id="bw-tx-card")
            yield StatCard("Received", "0 B", "", id="bw-tot-rx")
            yield StatCard("Sent", "0 B", "", id="bw-tot-tx")

        with Panel("Last 60 seconds", classes="spark-panel tall"):
            with Horizontal(classes="spark-line"):
                yield Static(c(GREEN, "↓"), classes="spark-label")
                yield Sparkline(list(self._rx_series), id="bw-spark-rx", classes="spark-rx")
            with Horizontal(classes="spark-line"):
                yield Static(c(AMBER, "↑"), classes="spark-label")
                yield Sparkline(list(self._tx_series), id="bw-spark-tx", classes="spark-tx")

        with Panel("Interfaces", classes="fill"):
            yield DataTable(id="bw-iface-table", cursor_type="row")

    def on_mount(self) -> None:
        tbl = self.query_one("#bw-iface-table", DataTable)
        tbl.add_columns("Name", "Link", "Speed", "MTU", "Received", "Sent", "Errors in/out")
        self._refresh_table()

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id == "bw-iface" and isinstance(event.value, str):
            self._selected_iface = event.value
            self._reset_series()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "bw-pause":
            self._paused = not self._paused
            event.button.label = "Resume" if self._paused else "Pause"
        elif event.button.id == "bw-reset":
            self._reset_series()
            self.notify("Peaks reset")

    def _reset_series(self) -> None:
        self._peak_rx = 0.0
        self._peak_tx = 0.0
        self._rx_series = deque([0.0] * 60, maxlen=60)
        self._tx_series = deque([0.0] * 60, maxlen=60)

    def tick(self) -> tuple[float, float]:
        """Sample bandwidth once; returns (rx_bps, tx_bps) for global HUD."""
        sample = self._sampler.sample(self._selected_iface)
        if not self._paused:
            self._peak_rx = max(self._peak_rx, sample.rx_bps)
            self._peak_tx = max(self._peak_tx, sample.tx_bps)
            self._rx_series.append(sample.rx_bps)
            self._tx_series.append(sample.tx_bps)

            self.query_one("#bw-rx-card", StatCard).update_metric(
                format_rate(sample.rx_bps), f"peak {format_rate(self._peak_rx)}"
            )
            self.query_one("#bw-tx-card", StatCard).update_metric(
                format_rate(sample.tx_bps), f"peak {format_rate(self._peak_tx)}"
            )
            self.query_one("#bw-tot-rx", StatCard).update_metric(
                format_bytes(sample.total_rx_bytes), f"{sample.rx_pps:.0f} packets/s"
            )
            self.query_one("#bw-tot-tx", StatCard).update_metric(
                format_bytes(sample.total_tx_bytes), f"{sample.tx_pps:.0f} packets/s"
            )
            self.query_one("#bw-spark-rx", Sparkline).data = list(self._rx_series)
            self.query_one("#bw-spark-tx", Sparkline).data = list(self._tx_series)
            self._refresh_table()
        return sample.rx_bps, sample.tx_bps

    def _refresh_table(self) -> None:
        tbl = self.query_one("#bw-iface-table", DataTable)
        tbl.clear()
        for i in get_interfaces():
            state = c(GREEN, "up") if i.is_up else c(RED, "down")
            speed = f"{i.speed_mbps} Mb/s" if i.speed_mbps else dim("—")
            tbl.add_row(
                i.name,
                state,
                speed,
                str(i.mtu),
                format_bytes(i.bytes_recv),
                format_bytes(i.bytes_sent),
                f"{i.errin}/{i.errout}",
            )
