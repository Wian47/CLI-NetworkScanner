"""Reusable widgets for NetworkScan Pro TUI."""

from __future__ import annotations

from rich.text import Text
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.reactive import reactive
from textual.screen import ModalScreen
from textual.widget import Widget
from textual.widgets import Button, Static

from netscan import __title__, __version__
from netscan.core.geoip import land_pixels, map_bounds, map_size_for, pin_pixel
from netscan.tui.palette import AMBER, CHALK, GREEN, MUTED, ORANGE

# Map colours: land sits between rail and muted; the sea is the panel itself.
MAP_LAND = "#4d5a6a"
MAP_GRID = "#222931"        # 30-degree graticule over the sea, barely there
MAP_CROSS_SEA = "#3d3128"   # pin crosshair where it crosses water
MAP_CROSS_LAND = "#6b7686"  # ... and where it crosses land: just a lift


class WorldMap(Widget):
    """Pixel world map built from half blocks, sized to fill its space.

    Each cell is two square pixels (top uses the foreground colour of ▀,
    bottom the background), so it draws cleanly in any monospace font.
    A pin draws an orange crosshair through the whole map.
    """

    DEFAULT_CSS = "WorldMap { width: 1fr; height: 1fr; }"

    pin: reactive[tuple[float, float, str] | None] = reactive(None)

    def render(self) -> Text:
        width, height = self.size.width, self.size.height
        caption_rows = 2 if self.pin else 0
        w, h = map_size_for(width, max(3, height - caption_rows))
        pw, ph = w, h * 2
        land = land_pixels(pw, ph)
        top, bottom = map_bounds()

        def grid_line(px: int, py: int) -> bool:
            lon = px / pw * 360.0 - 180.0
            lat = top - py / ph * (top - bottom)
            step_x, step_y = 360.0 / pw, (top - bottom) / ph
            return (lon % 30.0) < step_x or (lat % 30.0) < step_y

        pin_xy = pin_pixel(self.pin[0], self.pin[1], pw, ph) if self.pin else None

        def colour(px: int, py: int) -> str | None:
            is_land = land[py][px]
            if pin_xy:
                if px == pin_xy[0] and py // 2 == pin_xy[1] // 2:
                    return ORANGE  # the whole cell, so it reads at any size
                if px == pin_xy[0] or py == pin_xy[1]:
                    return MAP_CROSS_LAND if is_land else MAP_CROSS_SEA
            if is_land:
                return MAP_LAND
            if w >= 60 and grid_line(px, py):  # too noisy on small maps
                return MAP_GRID
            return None  # sea: let the panel show through

        pad = " " * max(0, (width - w) // 2)
        top_pad = max(0, (height - h - caption_rows) // 2)
        out = Text(no_wrap=True, overflow="crop")
        out.append("\n" * top_pad)
        for cy in range(h):
            out.append(pad)
            for cx in range(w):
                upper, lower = colour(cx, cy * 2), colour(cx, cy * 2 + 1)
                if upper is None and lower is None:
                    out.append(" ")
                elif upper == lower:
                    out.append("█", style=upper)
                elif lower is None:
                    out.append("▀", style=upper)
                elif upper is None:
                    out.append("▄", style=lower)
                else:
                    out.append("▀", style=f"{upper} on {lower}")
            out.append("\n")
        if self.pin:
            lat, lon, label = self.pin
            caption_len = 2 + len(label) + len(f"  {lat:.2f}, {lon:.2f}")
            out.append("\n" + (pad if len(pad) + caption_len <= width else ""))
            out.append("● ", style=ORANGE)
            out.append(label, style=CHALK)
            out.append(f"  {lat:.2f}, {lon:.2f}", style=MUTED)
        return out


class Panel(Vertical):
    """A hairline-bordered region whose title sits in the border."""

    def __init__(self, title: str = "", *children, classes: str = "", id: str | None = None) -> None:
        super().__init__(*children, classes=f"panel {classes}".strip(), id=id)
        self.border_title = title


class ViewHeader(Horizontal):
    """One-line view heading: title in bold, purpose in muted text."""

    def __init__(self, title: str, purpose: str) -> None:
        super().__init__(classes="view-header")
        self._title = title
        self._purpose = purpose

    def compose(self) -> ComposeResult:
        yield Static(self._title, classes="view-title")
        yield Static(self._purpose, classes="view-subtitle")


class StatCard(Vertical):
    """Two-line metric: muted label above, bold value with a quiet note beside it."""

    def __init__(
        self,
        title: str,
        value: str = "—",
        subtitle: str = "",
        *,
        variant: str = "",
        id: str | None = None,
    ) -> None:
        super().__init__(id=id, classes="stat")
        self._title = title
        self._value = value
        self._subtitle = subtitle
        if variant:
            self.add_class(variant)

    def compose(self) -> ComposeResult:
        yield Static(self._title, classes="stat-title")
        with Horizontal(classes="stat-line"):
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


class TopHUD(Horizontal):
    """Single-row status bar: product, this machine, live traffic, current activity."""

    def __init__(self, hostname: str, local_ip: str) -> None:
        super().__init__(id="top-hud")
        self._hostname = hostname
        self._local_ip = local_ip

    def compose(self) -> ComposeResult:
        yield Static(f"[b]{__title__}[/b] [{MUTED}]{__version__}[/]", id="hud-brand")
        yield Static(f"{self._hostname}  [{MUTED}]{self._local_ip}[/]", id="hud-host")
        yield Static(f"[{MUTED}]↓[/] 0 B/s  [{MUTED}]↑[/] 0 B/s", id="hud-traffic")
        yield Static(f"[{GREEN}]●[/] Idle", id="hud-status")

    def set_traffic(self, rx_text: str, tx_text: str) -> None:
        self.query_one("#hud-traffic", Static).update(f"[{GREEN}]↓[/] {rx_text}  [{AMBER}]↑[/] {tx_text}")

    def set_status(self, text: str, busy: bool = False) -> None:
        dot = f"[{ORANGE}]●[/]" if busy else f"[{GREEN}]●[/]"
        self.query_one("#hud-status", Static).update(f"{dot} {text}")


HELP_TEXT = f"""\
[b]Move around[/b]
  [{ORANGE}]1[/]  Overview          [{ORANGE}]6[/]  Certificates
  [{ORANGE}]2[/]  Port scan         [{ORANGE}]7[/]  LAN devices
  [{ORANGE}]3[/]  Ping              [{ORANGE}]8[/]  Bandwidth
  [{ORANGE}]4[/]  Traceroute        [{ORANGE}]9[/]  IP location
  [{ORANGE}]5[/]  DNS               [{ORANGE}]0[/]  History

  Number keys work whenever a text field isn't focused.
  [{ORANGE}]Tab[/] moves between fields, [{ORANGE}]Enter[/] in a field runs the tool.

[b]Anywhere[/b]
  [{ORANGE}]Ctrl+P[/]  Search commands
  [{ORANGE}]Ctrl+B[/]  Hide or show the module list
  [{ORANGE}]Ctrl+T[/]  Next colour theme
  [{ORANGE}]?[/]       This help
  [{ORANGE}]Ctrl+Q[/]  Quit

[b]Good to know[/b]
  Type a host on the Overview and pick a tool to run it straight away.
  Select a device in LAN devices to port-scan it.
  Every finished run is saved to History, where you can export it."""


class HelpModal(ModalScreen[None]):
    """Keyboard shortcuts and quick tips modal."""

    BINDINGS = [("escape", "dismiss", "Close"), ("question_mark", "dismiss", "Close")]

    def compose(self) -> ComposeResult:
        with Vertical(id="help-dialog") as dialog:
            dialog.border_title = "Keyboard"
            dialog.border_subtitle = "Esc to close"
            yield Static(HELP_TEXT, id="help-body")
            yield Button("Close", variant="primary", id="help-close-btn", compact=True)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss()
