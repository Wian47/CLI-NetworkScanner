"""Patch-bay palette: colours borrowed from a network closet.

Steel rack panels, T568B cable orange for the one thing that matters right
now (focus / active module), link-light green for healthy state. Status hues
are reserved for status; everything else stays in the steel/chalk range.
"""

from __future__ import annotations

from textual.theme import Theme

STEEL = "#1c2229"  # app background
PANEL = "#232a33"  # raised surfaces, inputs
RAIL = "#38424f"  # hairline rules and panel borders
CHALK = "#d6dce4"  # primary text
MUTED = "#8691a0"  # labels, secondary text
ORANGE = "#ee8f3a"  # cable orange: focus + active item
GREEN = "#8cc56b"  # link light: up / ok
BLUE = "#6ea8da"  # signal: neutral data highlights
AMBER = "#e3bf55"  # caution
RED = "#e2696b"  # fault

PATCHBAY = Theme(
    name="patchbay",
    primary=ORANGE,
    secondary=BLUE,
    accent=ORANGE,
    warning=AMBER,
    error=RED,
    success=GREEN,
    foreground=CHALK,
    background=STEEL,
    surface=PANEL,
    panel=PANEL,
    dark=True,
    variables={
        "border": ORANGE,
        "border-blurred": RAIL,
        "footer-background": STEEL,
        "footer-key-foreground": ORANGE,
        "footer-description-foreground": MUTED,
        "block-cursor-background": "#3a3026",
        "block-cursor-foreground": CHALK,
        "block-cursor-text-style": "none",
        "block-cursor-blurred-background": "#2c333d",
        "block-cursor-blurred-text-style": "none",
        "input-selection-background": f"{ORANGE} 35%",
        "scrollbar": RAIL,
        "scrollbar-background": STEEL,
    },
)

SEVERITY_COLOR = {
    "CRITICAL": RED,
    "HIGH": RED,
    "MEDIUM": AMBER,
    "LOW": BLUE,
    "INFO": MUTED,
    "NONE": GREEN,
}


def sev(severity: str) -> str:
    """Render a severity as a sentence-case coloured word."""
    color = SEVERITY_COLOR.get(severity.upper(), CHALK)
    label = "OK" if severity.upper() == "NONE" else severity.capitalize()
    weight = "bold " if severity.upper() == "CRITICAL" else ""
    return f"[{weight}{color}]{label}[/]"


def c(color: str, text: str) -> str:
    return f"[{color}]{text}[/]"


def dim(text: str) -> str:
    return f"[{MUTED}]{text}[/]"


def latency_color(ms: float) -> str:
    return GREEN if ms < 50 else (AMBER if ms < 150 else RED)


def bar(ms: float, scale: float = 4.0, width: int = 24) -> str:
    n = min(width, max(1, int(ms / scale)))
    return f"[{latency_color(ms)}]{'▆' * n}[/]"


TOOL_NAMES = {
    "PORT_SCAN": "Port scan",
    "PING": "Ping",
    "TRACEROUTE": "Traceroute",
    "DNS": "DNS",
    "SSL": "Certificate",
    "DISCOVERY": "LAN devices",
    "GEOIP": "IP location",
}


def tool_name(scan_type: str) -> str:
    """Human name for a stored scan_type key."""
    return TOOL_NAMES.get(scan_type, scan_type.replace("_", " ").capitalize())
