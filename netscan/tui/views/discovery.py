"""LAN Device Discovery view."""

from __future__ import annotations

import asyncio

from textual import work
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, DataTable, Input, ProgressBar, Static

from netscan.core.discovery import detect_local_subnets, discover_devices
from netscan.core.models import DiscoveredDevice
from netscan.tui.widgets import StatCard


class DiscoveryView(Vertical):
    """Discover active hosts on local subnets and hand them off to the Port Scanner."""

    def __init__(self, id: str = "view-discovery") -> None:
        super().__init__(id=id, classes="view-container")
        self._cancel_event: asyncio.Event | None = None
        self._selected_ip: str = ""

    def compose(self) -> ComposeResult:
        subnets = detect_local_subnets()
        default_cidr = subnets[0] if subnets else "127.0.0.0/30"

        with Horizontal(classes="view-header"):
            yield Static("◈ LAN DEVICE DISCOVERY", classes="view-title")
            yield Static("Concurrent Subnet Sweep + ARP MAC & Vendor Resolution", classes="view-subtitle")

        with Horizontal(classes="control-bar"):
            yield Input(value=default_cidr, placeholder="CIDR e.g. 192.168.1.0/24", id="disc-cidr")
            yield Button("▶ Discover", variant="primary", id="disc-start")
            yield Button("■ Stop", variant="error", id="disc-stop", disabled=True)
            yield Button("🔍 Scan Selected Host", variant="success", id="disc-scan-host", disabled=True)

        yield ProgressBar(total=100, show_eta=False, id="disc-progress")

        with Horizontal(classes="stats-row"):
            yield StatCard("SUBNET", default_cidr, "Target CIDR", id="disc-stat-cidr")
            yield StatCard("HOSTS FOUND", "0", "Active Devices", variant="ok", id="disc-stat-found")
            yield StatCard("SCANNED", "0 / 0", "Addresses", id="disc-stat-scanned")

        yield DataTable(id="disc-table", cursor_type="row")

    def on_mount(self) -> None:
        tbl = self.query_one("#disc-table", DataTable)
        tbl.add_columns("IP Address", "Hostname", "MAC Address", "Vendor", "RTT", "Method")

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.data_table.id != "disc-table":
            return
        self._selected_ip = str(event.row_key.value)
        self.query_one("#disc-scan-host", Button).disabled = not bool(self._selected_ip)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id
        if bid == "disc-start":
            self._run_discover()
        elif bid == "disc-stop" and self._cancel_event:
            self._cancel_event.set()
        elif bid == "disc-scan-host" and self._selected_ip:
            self.app.launch_tool("view-scanner", self._selected_ip)  # type: ignore[attr-defined]

    @work(exclusive=True, group="lan-discover")
    async def _run_discover(self) -> None:
        cidr = self.query_one("#disc-cidr", Input).value.strip()
        if not cidr:
            self.notify("Enter a CIDR network (e.g. 192.168.1.0/24)", severity="error")
            return

        self._cancel_event = asyncio.Event()
        self._selected_ip = ""
        self.query_one("#disc-scan-host", Button).disabled = True
        tbl = self.query_one("#disc-table", DataTable)
        tbl.clear()
        pbar = self.query_one("#disc-progress", ProgressBar)
        pbar.update(total=100, progress=0)

        self.query_one("#disc-start", Button).disabled = True
        self.query_one("#disc-stop", Button).disabled = False
        self.query_one("#disc-stat-cidr", StatCard).update_metric(cidr)
        self.app.set_hud_status(f"DISCOVERING {cidr}", busy=True)  # type: ignore[attr-defined]

        found_count = 0

        def on_progress(done: int, total: int, device: DiscoveredDevice | None) -> None:
            nonlocal found_count
            pbar.update(total=max(1, total), progress=done)
            self.query_one("#disc-stat-scanned", StatCard).update_metric(f"{done} / {total}")
            if device is not None:
                found_count += 1
                self.query_one("#disc-stat-found", StatCard).update_metric(str(found_count))

        try:
            devices = await discover_devices(
                cidr,
                on_progress=on_progress,
                cancel_event=self._cancel_event,
            )
        except ValueError as exc:
            self.notify(f"Invalid CIDR: {exc}", severity="error")
            self.query_one("#disc-start", Button).disabled = False
            self.query_one("#disc-stop", Button).disabled = True
            self.app.set_hud_status("READY", busy=False)  # type: ignore[attr-defined]
            return

        for dev in devices:
            rtt_str = f"{dev.rtt_ms:.1f} ms" if dev.rtt_ms is not None else "—"
            tbl.add_row(
                dev.ip,
                dev.hostname or "—",
                dev.mac or "—",
                dev.vendor,
                rtt_str,
                dev.method,
                key=dev.ip,
            )

        self.query_one("#disc-stat-found", StatCard).update_metric(str(len(devices)))
        self.query_one("#disc-start", Button).disabled = False
        self.query_one("#disc-stop", Button).disabled = True
        self.app.set_hud_status("READY", busy=False)  # type: ignore[attr-defined]

        self.app.record_scan(  # type: ignore[attr-defined]
            "DISCOVERY",
            cidr,
            f"{len(devices)} active host(s) discovered",
            {"cidr": cidr, "devices": [d.to_dict() for d in devices]},
        )
        self.notify(f"Discovery complete: {len(devices)} host(s) found on {cidr}")
