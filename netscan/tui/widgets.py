"""Reusable widgets for NetworkScan Pro TUI."""

from __future__ import annotations

from textual.app import ComposeResult
from textual.containers import Vertical
from textual.screen import ModalScreen
from textual.widgets import Button, Static

from netscan import __title__, __version__


class StatCard(Vertical):
    """Compact metric card with title, bold value, and optional subtitle."""

    def __init__(
        self,
        title: str,
        value: str = "—",
        subtitle: str = "",
        *,
        variant: str = "",
        id: str | None = None,
    ) -> None:
        super().__init__(id=id)
        self._title = title
        self._value = value
        self._subtitle = subtitle
        if variant:
            self.add_class(variant)

    def compose(self) -> ComposeResult:
        yield Static(self._title, classes="stat-title")
        yield Static(self._value, classes="stat-value")
        yield Static(self._subtitle, classes="stat-sub")

    def update_metric(self, value: str, subtitle: str | None = None, variant: str | None = None) -> None:
        self.query_one(".stat-value", Static).update(value)
        if subtitle is not None:
            self.query_one(".stat-sub", Static).update(subtitle)
        if variant is not None:
            self.remove_class("ok", "warn", "danger")
            if variant:
                self.add_class(variant)


class TopHUD(Static):
    """Top status HUD bar displaying brand, local host info, live traffic, and status."""

    def __init__(self, hostname: str, local_ip: str) -> None:
        super().__init__(id="top-hud")
        self._hostname = hostname
        self._local_ip = local_ip

    def compose(self) -> ComposeResult:
        yield Static(f"◈ {__title__.upper()}", id="hud-brand")
        yield Static(f"v{__version__}", id="hud-version")
        yield Static(f"HOST: [bold]{self._hostname}[/bold]  IP: [cyan]{self._local_ip}[/cyan]", id="hud-host")
        yield Static("↓ 0 B/s  ↑ 0 B/s", id="hud-traffic")
        yield Static("● READY", id="hud-status")

    def set_traffic(self, rx_text: str, tx_text: str) -> None:
        self.query_one("#hud-traffic", Static).update(f"[green]↓ {rx_text}[/green]  [yellow]↑ {tx_text}[/yellow]")

    def set_status(self, text: str, busy: bool = False) -> None:
        color = "yellow" if busy else "green"
        icon = "◉" if busy else "●"
        self.query_one("#hud-status", Static).update(f"[{color}]{icon} {text}[/{color}]")


class HelpModal(ModalScreen[None]):
    """Keyboard shortcuts and quick tips modal."""

    BINDINGS = [("escape", "dismiss", "Close"), ("?", "dismiss", "Close")]

    def compose(self) -> ComposeResult:
        with Vertical(id="help-dialog"):
            yield Static("◈ NetworkScan Pro — Keyboard Shortcuts", id="help-title")
            yield Static(
                "[bold cyan]Navigation[/bold cyan]\n"
                "  [bold]1[/bold]  Dashboard Command Center\n"
                "  [bold]2[/bold]  Port & Vulnerability Scanner\n"
                "  [bold]3[/bold]  Live Ping & Jitter Monitor\n"
                "  [bold]4[/bold]  Visual Traceroute\n"
                "  [bold]5[/bold]  DNS Suite & Resolver Benchmark\n"
                "  [bold]6[/bold]  SSL/TLS Certificate Inspector\n"
                "  [bold]7[/bold]  LAN Device Discovery\n"
                "  [bold]8[/bold]  Real-Time Bandwidth Monitor\n"
                "  [bold]9[/bold]  GeoIP & World Map\n"
                "  [bold]0[/bold]  Scan History & Report Export\n\n"
                "[bold cyan]Global Actions[/bold cyan]\n"
                "  [bold]Ctrl+P[/bold]  Command Palette (search actions & themes)\n"
                "  [bold]Ctrl+B[/bold]  Toggle Sidebar\n"
                "  [bold]Ctrl+T[/bold]  Cycle Color Theme\n"
                "  [bold]?[/bold]       Toggle This Help Overlay\n"
                "  [bold]Ctrl+Q[/bold]  Quit Application\n\n"
                "[bold cyan]Pro Tips[/bold cyan]\n"
                "  • Use the Dashboard Quick Launcher to jump straight into any tool.\n"
                "  • Click a discovered host in LAN Discovery to send it to Port Scanner.\n"
                "  • All completed scans are auto-saved to SQLite History (`0`)."
            )
            yield Button("Close [Esc]", variant="primary", id="help-close-btn")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss()
