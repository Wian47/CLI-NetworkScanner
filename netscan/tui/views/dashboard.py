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
from netscan.tui.widgets import StatCard


class DashboardView(Vertical):
    """Live NetOps Command Center."""

    def __init__(self, id: str = "view-dashboard") -> None:
        super().__init__(id=id, classes="view-container")
        self._rx_history: deque[float] = deque([0.0] * 40, maxlen=40)
        self._tx_history: deque[float] = deque([0.0] * 40, maxlen=40)

    def compose(self) -> ComposeResult:
        sys_info = get_system_summary()
        with Horizontal(classes="view-header"):
            yield Static("◈ NETOPS COMMAND CENTER", classes="view-title")
            yield Static(f"{sys_info['os']} ({sys_info['arch']})", classes="view-subtitle")

        # Top metric cards
        with Horizontal(classes="stats-row"):
            yield StatCard("LOCAL IP", sys_info["local_ip"], sys_info["hostname"], variant="ok", id="dash-local-ip")
            yield StatCard("PUBLIC IP", "Fetching...", "Click Refresh", id="dash-public-ip")
            yield StatCard("DOWNLOAD", "0 B/s", "Live RX", variant="ok", id="dash-rx-card")
            yield StatCard("UPLOAD", "0 B/s", "Live TX", id="dash-tx-card")

        # Quick Target Launcher
        with Horizontal(classes="control-bar"):
            yield Input(placeholder="Quick target (e.g. cloudflare.com, 1.1.1.1, 192.168.1.1)...", id="dash-quick-target")
            yield Button("Port Scan", variant="primary", id="dash-btn-scan")
            yield Button("Ping", variant="success", id="dash-btn-ping")
            yield Button("DNS", id="dash-btn-dns")
            yield Button("SSL", id="dash-btn-ssl")
            yield Button("GeoIP", id="dash-btn-geo")
            yield Button("↻", id="dash-btn-refresh")

        # Live dual sparklines
        with Horizontal(classes="sparkline-box"):
            with Vertical():
                yield Static("[green]↓ Live Download Throughput[/green]", classes="stat-title")
                yield Sparkline(list(self._rx_history), id="dash-spark-rx", classes="spark-rx")
            with Vertical():
                yield Static("[yellow]↑ Live Upload Throughput[/yellow]", classes="stat-title")
                yield Sparkline(list(self._tx_history), id="dash-spark-tx", classes="spark-tx")

        # Split lower panes: Active Interfaces | Recent Scans
        with Horizontal(classes="split-horizontal"):
            with Vertical(classes="split-left"):
                yield Static("ACTIVE NETWORK INTERFACES", classes="card-title")
                yield DataTable(id="dash-ifaces-table", cursor_type="row")
            with Vertical(classes="split-right"):
                yield Static("RECENT SCAN HISTORY", classes="card-title")
                yield DataTable(id="dash-history-table", cursor_type="row")

    def on_mount(self) -> None:
        iface_tbl = self.query_one("#dash-ifaces-table", DataTable)
        iface_tbl.add_columns("Interface", "Status", "IPv4", "MAC", "RX Total", "TX Total")

        hist_tbl = self.query_one("#dash-history-table", DataTable)
        hist_tbl.add_columns("Type", "Target", "Summary")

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
            status = "[green]UP[/green]" if iface.is_up else "[red]DOWN[/red]"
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
            tbl.add_row("—", "No scans yet", "Launch a scan above!")
            return
        for rec in records:
            tbl.add_row(f"[cyan]{rec.scan_type}[/cyan]", rec.target, rec.summary)

    @work(exclusive=True, group="dash-pubip")
    async def _load_public_ip(self) -> None:
        info = await get_public_ip()
        card = self.query_one("#dash-public-ip", StatCard)
        ip = info.get("ip", "Unavailable")
        loc_parts = [p for p in (info.get("city"), info.get("country")) if p]
        sub = ", ".join(loc_parts) if loc_parts else info.get("org", "External IP")
        variant = "ok" if ip and ip != "Unavailable" else "warn"
        card.update_metric(ip, sub[:28], variant=variant)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        btn_id = event.button.id or ""
        if btn_id == "dash-btn-refresh":
            self.refresh_interfaces()
            self.refresh_history()
            self._load_public_ip()
            self.notify("Dashboard refreshed")
            return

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
