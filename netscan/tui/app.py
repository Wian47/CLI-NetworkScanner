"""Main Textual TUI Application for NetworkScan Pro."""

from __future__ import annotations

from functools import partial
from pathlib import Path
from typing import Any

from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.command import Hit, Hits, Provider
from textual.containers import Horizontal, Vertical
from textual.widgets import ContentSwitcher, Footer, Label, ListItem, ListView, Static

from netscan import __title__, __version__
from netscan.core.network import format_rate, get_system_summary
from netscan.storage import ScanStorage
from netscan.tui.views.bandwidth import BandwidthView
from netscan.tui.views.dashboard import DashboardView
from netscan.tui.views.discovery import DiscoveryView
from netscan.tui.views.dns import DNSView
from netscan.tui.views.geoip import GeoIPView
from netscan.tui.views.history import HistoryView
from netscan.tui.views.ping import PingView
from netscan.tui.views.scanner import ScannerView
from netscan.tui.views.ssl_view import SSLView
from netscan.tui.views.traceroute import TracerouteView
from netscan.tui.palette import MUTED, PATCHBAY
from netscan.tui.widgets import HelpModal, TopHUD

# (key, view id, group, label). Group splits the list into "probe a host",
# "look around the network" and "records" so the sidebar can rule between them.
NAV_ITEMS: list[tuple[str, str, str, str]] = [
    ("1", "view-dashboard", "home", "Overview"),
    ("2", "view-scanner", "host", "Port scan"),
    ("3", "view-ping", "host", "Ping"),
    ("4", "view-traceroute", "host", "Traceroute"),
    ("5", "view-dns", "host", "DNS"),
    ("6", "view-ssl", "host", "Certificates"),
    ("7", "view-discovery", "net", "LAN devices"),
    ("8", "view-bandwidth", "net", "Bandwidth"),
    ("9", "view-geoip", "net", "IP location"),
    ("0", "view-history", "records", "History"),
]

THEMES = [
    "patchbay",
    "tokyo-night",
    "dracula",
    "nord",
    "catppuccin-mocha",
    "gruvbox",
    "monokai",
    "textual-dark",
]


class NetScanCommands(Provider):
    """Command palette provider for NetworkScan Pro views and actions."""

    async def search(self, query: str) -> Hits:
        matcher = self.matcher(query)
        app = self.app
        assert isinstance(app, NetScanApp)

        commands: list[tuple[str, str, Any]] = [
            (f"Open {label}", f"Shortcut: {key}", partial(app.switch_view, view_id))
            for key, view_id, _, label in NAV_ITEMS
        ]
        commands.extend(
            [
                ("Next colour theme", "Switch to the next colour theme", app.action_cycle_theme),
                ("Hide or show module list", "Toggle the left-hand module list", app.action_toggle_sidebar),
                ("Keyboard shortcuts", "Show every key binding", app.action_show_help),
            ]
        )

        for name, help_text, callback in commands:
            score = matcher.match(name)
            if score > 0:
                yield Hit(score, matcher.highlight(name), callback, help=help_text)


class NetScanApp(App[None]):
    """NetworkScan Pro v2 — Full Terminal UI Network Operations Center."""

    TITLE = __title__
    SUB_TITLE = f"v{__version__}"
    CSS_PATH = Path(__file__).parent / "styles.tcss"
    COMMANDS = App.COMMANDS | {NetScanCommands}

    BINDINGS = [
        Binding("1", "nav('view-dashboard')", "Dashboard", show=False),
        Binding("2", "nav('view-scanner')", "Scan", show=False),
        Binding("3", "nav('view-ping')", "Ping", show=False),
        Binding("4", "nav('view-traceroute')", "Trace", show=False),
        Binding("5", "nav('view-dns')", "DNS", show=False),
        Binding("6", "nav('view-ssl')", "SSL", show=False),
        Binding("7", "nav('view-discovery')", "LAN", show=False),
        Binding("8", "nav('view-bandwidth')", "BW", show=False),
        Binding("9", "nav('view-geoip')", "GeoIP", show=False),
        Binding("0", "nav('view-history')", "History", show=False),
        Binding("ctrl+b", "toggle_sidebar", "Modules"),
        Binding("ctrl+t", "cycle_theme", "Theme"),
        Binding("question_mark", "show_help", "Help", key_display="?"),
        Binding("ctrl+q", "quit", "Quit"),
    ]

    def __init__(self, db_path: Path | str | None = None, initial_view: str = "view-dashboard") -> None:
        super().__init__()
        self.storage = ScanStorage(db_path=db_path)
        self._initial_view = initial_view
        self._theme_idx = 0
        self._sys_info = get_system_summary()

    def compose(self) -> ComposeResult:
        yield TopHUD(self._sys_info["hostname"], self._sys_info["local_ip"])

        with Horizontal(id="app-body"):
            with Vertical(id="sidebar"):
                with ListView(id="nav-list"):
                    prev_group = None
                    for key, view_id, group, label in NAV_ITEMS:
                        classes = "group-start" if prev_group is not None and group != prev_group else ""
                        prev_group = group
                        yield ListItem(
                            Label(f"[{MUTED}]{key}[/]  {label}"),
                            id=f"nav-{view_id}",
                            classes=classes,
                        )
                yield Static(f"[{MUTED}]?[/] help\n[{MUTED}]^P[/] commands", id="sidebar-footer")

            with ContentSwitcher(initial=self._initial_view, id="main-switcher"):
                yield DashboardView()
                yield ScannerView()
                yield PingView()
                yield TracerouteView()
                yield DNSView()
                yield SSLView()
                yield DiscoveryView()
                yield BandwidthView()
                yield GeoIPView()
                yield HistoryView()

        yield Footer()

    def on_mount(self) -> None:
        self.register_theme(PATCHBAY)
        self.theme = PATCHBAY.name
        self._sync_nav_highlight(self._initial_view)
        self.set_interval(1.0, self._tick_telemetry)

    def _tick_telemetry(self) -> None:
        try:
            bw_view = self.query_one(BandwidthView)
            rx_bps, tx_bps = bw_view.tick()
            self.query_one(TopHUD).set_traffic(format_rate(rx_bps), format_rate(tx_bps))
            self.query_one(DashboardView).push_bandwidth(rx_bps, tx_bps)
        except Exception:
            pass

    def _sync_nav_highlight(self, view_id: str) -> None:
        nav = self.query_one("#nav-list", ListView)
        for idx, (_, vid, _, _) in enumerate(NAV_ITEMS):
            if vid == view_id:
                nav.index = idx
                break

    def switch_view(self, view_id: str) -> None:
        switcher = self.query_one("#main-switcher", ContentSwitcher)
        switcher.current = view_id
        self._sync_nav_highlight(view_id)
        if view_id == "view-history":
            self.query_one(HistoryView).reload()
        elif view_id == "view-dashboard":
            self.query_one(DashboardView).refresh_history()

    def launch_tool(self, view_id: str, target: str) -> None:
        """Switch to a tool view, pre-fill its target, and immediately run it."""
        self.switch_view(view_id)
        view = self.query_one(f"#{view_id}")
        if hasattr(view, "start_for_target"):
            view.start_for_target(target)  # type: ignore[attr-defined]

    def set_hud_status(self, text: str, busy: bool = False) -> None:
        try:
            self.query_one(TopHUD).set_status(text, busy=busy)
        except Exception:
            pass

    def record_scan(self, scan_type: str, target: str, summary: str, data: dict[str, Any]) -> None:
        self.storage.save_scan(scan_type, target, summary, data)
        try:
            self.query_one(DashboardView).refresh_history()
        except Exception:
            pass

    def on_list_view_selected(self, event: ListView.Selected) -> None:
        if event.list_view.id != "nav-list":
            return
        item_id = event.item.id or ""
        if item_id.startswith("nav-"):
            self.switch_view(item_id.removeprefix("nav-"))

    def action_nav(self, view_id: str) -> None:
        # Don't steal number keys while typing inside an Input
        if self.focused is not None and self.focused.__class__.__name__ == "Input":
            return
        self.switch_view(view_id)

    # Below this width the module list costs more than it gives;
    # number keys still switch views and ctrl+b brings it back.
    SIDEBAR_AUTO_HIDE_BELOW = 100

    def action_toggle_sidebar(self) -> None:
        self._sidebar_pinned = True
        self.query_one("#sidebar").toggle_class("collapsed")

    def on_resize(self, event) -> None:
        if getattr(self, "_sidebar_pinned", False):
            return
        self.query_one("#sidebar").set_class(event.size.width < self.SIDEBAR_AUTO_HIDE_BELOW, "collapsed")

    def action_cycle_theme(self) -> None:
        avail = [t for t in THEMES if t in self.available_themes]
        if not avail:
            return
        self._theme_idx = (self._theme_idx + 1) % len(avail)
        self.theme = avail[self._theme_idx]
        self.notify(f"Theme: {self.theme}")

    def action_show_help(self) -> None:
        if self.focused is not None and self.focused.__class__.__name__ == "Input":
            return
        self.push_screen(HelpModal())


def run_tui(initial_view: str = "view-dashboard") -> None:
    """Launch the interactive NetworkScan Pro TUI."""
    app = NetScanApp(initial_view=initial_view)
    app.run()
