"""GeoIP & Network Intelligence view with terminal world map."""

from __future__ import annotations

from itertools import zip_longest

from rich.table import Table
from textual import work
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, Input, Static

from netscan.core.geoip import lookup_geoip
from netscan.tui.palette import MUTED, RED, c, dim
from netscan.tui.widgets import Panel, StatCard, ViewHeader, WorldMap


class GeoIPView(Vertical):
    """IP geolocation, ASN intelligence, and ASCII world map visualization."""

    def __init__(self, id: str = "view-geoip") -> None:
        super().__init__(id=id, classes="view-container")

    def compose(self) -> ComposeResult:
        yield ViewHeader("IP location", "Where an address is, who runs it, and whether it's a proxy or data centre")

        with Horizontal(classes="controls"):
            yield Static("Address", classes="field-label")
            yield Input(value="8.8.8.8", placeholder="IP address or domain", id="geo-target", compact=True)
            yield Button("Locate", variant="primary", id="geo-run", compact=True)

        with Horizontal(classes="stats-row"):
            yield StatCard("Address", "—", "", id="geo-stat-ip")
            yield StatCard("Place", "—", "", id="geo-stat-loc")
            yield StatCard("Network", "—", "", id="geo-stat-isp")
            yield StatCard("Type", "—", "", id="geo-stat-flags")

        with Panel("Map", classes="fill", id="geo-map-panel"):
            yield WorldMap(id="geo-map")
        with Panel("Details", id="geo-details-panel"):
            yield Static(dim("Press Locate to look up the address."), id="geo-details")

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self._run_lookup()

    def on_resize(self, event) -> None:
        # On short terminals the map needs the rows more than the summary,
        # which the details panel repeats anyway.
        self.query_one(".stats-row").display = self.size.height >= 28

    def start_for_target(self, target: str) -> None:
        self.query_one("#geo-target", Input).value = target
        self._run_lookup()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "geo-run":
            self._run_lookup()

    @work(exclusive=True, group="geoip-job")
    async def _run_lookup(self) -> None:
        target = self.query_one("#geo-target", Input).value.strip()
        if not target:
            self.notify("Type an IP address or domain", severity="error")
            return

        self.app.set_hud_status(f"Locating {target}", busy=True)  # type: ignore[attr-defined]
        res = await lookup_geoip(target)
        self.app.set_hud_status("Idle", busy=False)  # type: ignore[attr-defined]

        details = self.query_one("#geo-details", Static)

        if res.error:
            self.notify(res.error, severity="error")
            details.update(f"{c(RED, 'Couldn’t locate that address.')} {res.error}")
            return

        loc = ", ".join(p for p in (res.city, res.region, res.country) if p) or "Unknown"
        flags = []
        if res.is_proxy:
            flags.append("proxy or VPN")
        if res.is_hosting:
            flags.append("data centre")
        if res.is_mobile:
            flags.append("mobile")
        flag_text = (", ".join(flags) if flags else "residential").capitalize()

        self.query_one("#geo-stat-ip", StatCard).update_metric(
            res.ip, "cached" if res.cached else "", variant="ok"
        )
        self.query_one("#geo-stat-loc", StatCard).update_metric(
            res.city or res.country or "Unknown", res.country_code or ""
        )
        self.query_one("#geo-stat-isp", StatCard).update_metric((res.isp or res.org or "Unknown")[:22], (res.asn or "").split(" ")[0])
        self.query_one("#geo-stat-flags", StatCard).update_metric(
            flag_text, variant="warn" if res.is_proxy else "ok"
        )

        # Render highlighted world map
        self.query_one("#geo-map", WorldMap).pin = (res.lat, res.lon, f"{res.city or res.country}, {res.ip}")

        rows = [
            ("Address", res.ip),
            ("Place", loc),
            ("Postcode", res.postal or "—"),
            ("Time zone", res.timezone or "—"),
            ("Coordinates", f"{res.lat}, {res.lon}"),
            ("ISP", res.isp or "—"),
            ("Organisation", res.org or "—"),
            ("ASN", res.asn or "—"),
            ("Reverse DNS", res.reverse_dns or "—"),
        ]
        if res.query != res.ip:
            rows.insert(0, ("You asked for", res.query))
        grid = Table.grid(padding=(0, 2), expand=True)
        for _ in range(2):
            grid.add_column(style=MUTED, no_wrap=True)
            grid.add_column(ratio=1, no_wrap=True, overflow="ellipsis")
        half = (len(rows) + 1) // 2
        for left, right in zip_longest(rows[:half], rows[half:], fillvalue=("", "")):
            grid.add_row(left[0], str(left[1]), right[0], str(right[1]))
        details.update(grid)

        self.app.record_scan("GEOIP", target, f"{res.ip} in {loc}", res.to_dict())  # type: ignore[attr-defined]
