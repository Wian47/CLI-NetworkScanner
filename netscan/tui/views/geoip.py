"""GeoIP & Network Intelligence view with terminal world map."""

from __future__ import annotations

from textual import work
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, Input, RichLog, Static

from netscan.core.geoip import lookup_geoip, render_world_map
from netscan.tui.widgets import StatCard


class GeoIPView(Vertical):
    """IP geolocation, ASN intelligence, and ASCII world map visualization."""

    def __init__(self, id: str = "view-geoip") -> None:
        super().__init__(id=id, classes="view-container")

    def compose(self) -> ComposeResult:
        with Horizontal(classes="view-header"):
            yield Static("◈ GEOIP & ASN INTELLIGENCE", classes="view-title")
            yield Static("Location Pinpoint • ASN/ISP • Proxy & Hosting Flags", classes="view-subtitle")

        with Horizontal(classes="control-bar"):
            yield Input(value="8.8.8.8", placeholder="IP address or domain", id="geo-target")
            yield Button("▶ Locate", variant="primary", id="geo-run")

        with Horizontal(classes="stats-row"):
            yield StatCard("IP ADDRESS", "—", "Resolved", id="geo-stat-ip")
            yield StatCard("LOCATION", "—", "City, Country", id="geo-stat-loc")
            yield StatCard("ISP / ORG", "—", "Network", id="geo-stat-isp")
            yield StatCard("FLAGS", "—", "Risk Indicators", id="geo-stat-flags")

        with Horizontal(classes="split-horizontal"):
            with Vertical(classes="split-left"):
                yield Static("WORLD MAP PINPOINT", classes="card-title")
                yield Static(render_world_map(None, None), id="geo-map-box")
            with Vertical(classes="split-right"):
                yield Static("INTELLIGENCE PROFILE", classes="card-title")
                yield RichLog(id="geo-details", markup=True, wrap=True, classes="inspector-log")

    def on_mount(self) -> None:
        self.query_one("#geo-details", RichLog).write(
            "[dim]Enter an IP address or domain and click Locate.[/dim]"
        )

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
            self.notify("Enter an IP address or domain", severity="error")
            return

        self.app.set_hud_status(f"LOCATING {target}", busy=True)  # type: ignore[attr-defined]
        res = await lookup_geoip(target)
        self.app.set_hud_status("READY", busy=False)  # type: ignore[attr-defined]

        log = self.query_one("#geo-details", RichLog)
        log.clear()

        if res.error:
            self.notify(res.error, severity="error")
            log.write(f"[bold red]Error:[/bold red] {res.error}")
            return

        loc = ", ".join(p for p in (res.city, res.region, res.country) if p) or "Unknown"
        flags = []
        if res.is_proxy:
            flags.append("PROXY/VPN")
        if res.is_hosting:
            flags.append("HOSTING")
        if res.is_mobile:
            flags.append("MOBILE")
        flag_text = ", ".join(flags) if flags else "CLEAN"

        self.query_one("#geo-stat-ip", StatCard).update_metric(
            res.ip, "Cached" if res.cached else "Live", variant="ok"
        )
        self.query_one("#geo-stat-loc", StatCard).update_metric(
            res.city or res.country or "Unknown", res.country_code or ""
        )
        self.query_one("#geo-stat-isp", StatCard).update_metric((res.isp or res.org or "Unknown")[:22], res.asn[:24])
        self.query_one("#geo-stat-flags", StatCard).update_metric(
            flag_text, variant="warn" if res.is_proxy else "ok"
        )

        # Render highlighted world map
        raw_map = render_world_map(res.lat, res.lon, label=f"{res.city or res.country} ({res.ip})")
        colored_map = raw_map.replace("◉", "[bold red]◉[/bold red]")
        self.query_one("#geo-map-box", Static).update(f"[cyan]{colored_map}[/cyan]")

        log.write(f"[bold cyan]Query:[/bold cyan]       {res.query}")
        log.write(f"[bold cyan]IP Address:[/bold cyan]  {res.ip}")
        log.write(f"[bold cyan]Location:[/bold cyan]    {loc}")
        log.write(f"[bold cyan]Postal:[/bold cyan]      {res.postal or '—'}")
        log.write(f"[bold cyan]Timezone:[/bold cyan]    {res.timezone or '—'}")
        log.write(f"[bold cyan]Coordinates:[/bold cyan] {res.lat}, {res.lon}")
        log.write(f"[bold cyan]ISP:[/bold cyan]         {res.isp or '—'}")
        log.write(f"[bold cyan]Org:[/bold cyan]         {res.org or '—'}")
        log.write(f"[bold cyan]ASN:[/bold cyan]         {res.asn or '—'}")
        log.write(f"[bold cyan]Reverse DNS:[/bold cyan] {res.reverse_dns or '—'}")

        self.app.record_scan("GEOIP", target, f"{res.ip} — {loc}", res.to_dict())  # type: ignore[attr-defined]
