"""LAN Device Discovery view."""

from __future__ import annotations

import asyncio

from textual import work
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, DataTable, Input, ProgressBar, Static

from netscan.core.discovery import detect_local_subnets, discover_devices
from netscan.core.models import DiscoveredDevice
from netscan.tui.palette import dim
from netscan.tui.widgets import Panel, StatCard, ViewHeader


class DiscoveryView(Vertical):
    """Discover active hosts on local subnets and hand them off to the Port Scanner."""

    def __init__(self, id: str = "view-discovery") -> None:
        super().__init__(id=id, classes="view-container")
        self._cancel_event: asyncio.Event | None = None
        self._selected_ip: str = ""

    def compose(self) -> ComposeResult:
        subnets = detect_local_subnets()
        default_cidr = subnets[0] if subnets else "127.0.0.0/30"

        yield ViewHeader("LAN devices", "Sweep a local network for devices that answer")

        with Horizontal(classes="controls"):
            yield Static("Network", classes="field-label")
            yield Input(value=default_cidr, placeholder="e.g. 192.168.1.0/24", id="disc-cidr", compact=True)
            yield Button("Find devices", variant="primary", id="disc-start", compact=True)
            yield Button("Stop", variant="error", id="disc-stop", disabled=True, compact=True)
            yield Button("Port-scan selected", id="disc-scan-host", disabled=True, compact=True)

        yield ProgressBar(total=100, show_eta=False, show_percentage=False, id="disc-progress")

        with Horizontal(classes="stats-row"):
            yield StatCard("Network", default_cidr, "", id="disc-stat-cidr")
            yield StatCard("Found", "—", "", variant="ok", id="disc-stat-found")
            yield StatCard("Checked", "—", "", id="disc-stat-scanned")

        with Panel("Devices", classes="fill"):
            yield DataTable(id="disc-table", cursor_type="row")

    def on_mount(self) -> None:
        tbl = self.query_one("#disc-table", DataTable)
        tbl.add_columns("Address", "Name", "MAC", "Maker", "Time", "Seen via")

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.data_table.id != "disc-table" or event.row_key is None:
            return
        self._selected_ip = str(event.row_key.value)
        btn = self.query_one("#disc-scan-host", Button)
        btn.disabled = not bool(self._selected_ip)
        btn.label = f"Port-scan {self._selected_ip}" if self._selected_ip else "Port-scan selected"

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.data_table.id == "disc-table" and event.row_key is not None:
            self.app.launch_tool("view-scanner", str(event.row_key.value))  # type: ignore[attr-defined]

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self._run_discover()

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
            self.notify("Type a network like 192.168.1.0/24", severity="error")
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
        self.app.set_hud_status(f"Sweeping {cidr}", busy=True)  # type: ignore[attr-defined]

        found_count = 0

        def on_progress(done: int, total: int, device: DiscoveredDevice | None) -> None:
            nonlocal found_count
            pbar.update(total=max(1, total), progress=done)
            self.query_one("#disc-stat-scanned", StatCard).update_metric(f"{done}", f"of {total}")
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
            self.notify(f"That network isn't valid: {exc}", severity="error")
            self.query_one("#disc-start", Button).disabled = False
            self.query_one("#disc-stop", Button).disabled = True
            self.app.set_hud_status("Idle", busy=False)  # type: ignore[attr-defined]
            return

        for dev in devices:
            rtt_str = f"{dev.rtt_ms:.1f} ms" if dev.rtt_ms is not None else "—"
            tbl.add_row(
                dev.ip,
                dev.hostname or dim("—"),
                dev.mac or dim("—"),
                dev.vendor or dim("unknown"),
                rtt_str,
                dim(dev.method),
                key=dev.ip,
            )

        self.query_one("#disc-stat-found", StatCard).update_metric(str(len(devices)))
        self.query_one("#disc-start", Button).disabled = False
        self.query_one("#disc-stop", Button).disabled = True
        self.app.set_hud_status("Idle", busy=False)  # type: ignore[attr-defined]

        self.app.record_scan(  # type: ignore[attr-defined]
            "DISCOVERY",
            cidr,
            f"{len(devices)} devices answered",
            {"cidr": cidr, "devices": [d.to_dict() for d in devices]},
        )
        self.notify(f"{len(devices)} device{'s' if len(devices) != 1 else ''} on {cidr}. Enter on one to port-scan it.")
