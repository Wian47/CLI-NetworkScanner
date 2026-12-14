"""Dashboard Command Center view."""

from __future__ import annotations

from collections import deque

from textual import work
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, DataTable, Input, Sparkline, Static

from netscan.core.network import (
    format_bytes,
    format_rate,
    get_interfaces,
    get_public_ip,
    get_system_summary,
)
from netscan.tui.palette import AMBER, GREEN, RED, c, dim, tool_name
from netscan.tui.widgets import Panel, StatCard, ViewHeader


class DashboardView(Vertical):
    """Overview: this machine, live traffic, interfaces and recent runs."""

    BINDINGS = [("r", "refresh", "Refresh")]

    def __init__(self, id: str = "view-dashboard") -> None:
        super().__init__(id=id, classes="view-container")
        self._rx_history: deque[float] = deque([0.0] * 40, maxlen=40)
        self._tx_history: deque[float] = deque([0.0] * 40, maxlen=40)

    def compose(self) -> ComposeResult:
        sys_info = get_system_summary()
        yield ViewHeader("Overview", f"This machine, its traffic, and what you ran recently  {dim(sys_info['os'] + ' ' + sys_info['arch'])}")

        with Horizontal(classes="controls"):
            yield Input(placeholder="Host or IP to probe, e.g. 1.1.1.1", id="dash-quick-target", compact=True)
            yield Button("Port scan", variant="primary", id="dash-btn-scan", compact=True)
            yield Button("Ping", id="dash-btn-ping", compact=True)
            yield Button("DNS", id="dash-btn-dns", compact=True)
            yield Button("Certificate", id="dash-btn-ssl", compact=True)
            yield Button("Locate", id="dash-btn-geo", compact=True)

        with Horizontal(classes="stats-row"):
            yield StatCard("This machine", sys_info["local_ip"], sys_info["hostname"], variant="ok", id="dash-local-ip")
            yield StatCard("Public address", "Looking up…", "", id="dash-public-ip")
            yield StatCard("Download", "0 B/s", "", variant="ok", id="dash-rx-card")
            yield StatCard("Upload", "0 B/s", "", id="dash-tx-card")

        with Panel("Traffic, last 40 seconds", classes="spark-panel"):
            with Horizontal(classes="spark-line"):
                yield Static(c(GREEN, "↓"), classes="spark-label")
                yield Sparkline(list(self._rx_history), id="dash-spark-rx", classes="spark-rx")
            with Horizontal(classes="spark-line"):
                yield Static(c(AMBER, "↑"), classes="spark-label")
                yield Sparkline(list(self._tx_history), id="dash-spark-tx", classes="spark-tx")

        with Horizontal(classes="split"):
            with Panel("Interfaces", classes="split-left") as p:
                p.border_subtitle = "r refresh"
                yield DataTable(id="dash-ifaces-table", cursor_type="row")
            with Panel("Recent runs", classes="split-right"):
                yield DataTable(id="dash-history-table", cursor_type="row")

    def on_mount(self) -> None:
        iface_tbl = self.query_one("#dash-ifaces-table", DataTable)
        iface_tbl.add_columns("Name", "Link", "IPv4", "MAC", "Received", "Sent")

        hist_tbl = self.query_one("#dash-history-table", DataTable)
        hist_tbl.add_columns("Tool", "Target", "Result")

        self.refresh_interfaces()
        self.refresh_history()
        self._load_public_ip()

    def push_bandwidth(self, rx_bps: float, tx_bps: float) -> None:
        self._rx_history.append(rx_bps)
        self._tx_history.append(tx_bps)
        self.query_one("#dash-rx-card", StatCard).update_metric(format_rate(rx_bps))
        self.query_one("#dash-tx-card", StatCard).update_metric(format_rate(tx_bps))
        self.query_one("#dash-spark-rx", Sparkline).data = list(self._rx_history)
        self.query_one("#dash-spark-tx", Sparkline).data = list(self._tx_history)

    def refresh_interfaces(self) -> None:
        tbl = self.query_one("#dash-ifaces-table", DataTable)
        tbl.clear()
        for iface in get_interfaces():
            status = c(GREEN, "up") if iface.is_up else c(RED, "down")
            tbl.add_row(
                iface.name,
                status,
                iface.ipv4 or "—",
                iface.mac or "—",
                format_bytes(iface.bytes_recv),
                format_bytes(iface.bytes_sent),
            )

    def refresh_history(self) -> None:
        tbl = self.query_one("#dash-history-table", DataTable)
        tbl.clear()
        records = self.app.storage.list_scans(limit=12)  # type: ignore[attr-defined]
        if not records:
            tbl.add_row(dim("—"), dim("Nothing yet"), dim("Type a host above and pick a tool"))
            return
        for rec in records:
            tbl.add_row(tool_name(rec.scan_type), rec.target, rec.summary)

    @work(exclusive=True, group="dash-pubip")
    async def _load_public_ip(self) -> None:
        info = await get_public_ip()
        card = self.query_one("#dash-public-ip", StatCard)
        ip = info.get("ip") or "Offline"
        loc_parts = [p for p in (info.get("city"), info.get("country")) if p]
        sub = ", ".join(loc_parts) if loc_parts else info.get("org", "")
        variant = "ok" if ip != "Offline" else "warn"
        card.update_metric(ip, (sub or "")[:28], variant=variant)

    def action_refresh(self) -> None:
        self.refresh_interfaces()
        self.refresh_history()
        self._load_public_ip()
        self.notify("Overview refreshed")

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == "dash-quick-target":
            self.app.launch_tool("view-scanner", event.value.strip() or "127.0.0.1")  # type: ignore[attr-defined]

    def on_button_pressed(self, event: Button.Pressed) -> None:
        btn_id = event.button.id or ""

        target = self.query_one("#dash-quick-target", Input).value.strip() or "127.0.0.1"
        route_map = {
            "dash-btn-scan": "view-scanner",
            "dash-btn-ping": "view-ping",
            "dash-btn-dns": "view-dns",
            "dash-btn-ssl": "view-ssl",
            "dash-btn-geo": "view-geoip",
        }
        view_id = route_map.get(btn_id)
        if view_id:
            self.app.launch_tool(view_id, target)  # type: ignore[attr-defined]
