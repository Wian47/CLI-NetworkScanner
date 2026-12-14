"""Scan History & Report Export view."""

from __future__ import annotations

import json

from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from rich.syntax import Syntax
from textual.widgets import Button, DataTable, Input, RichLog, Select

from netscan.tui.palette import dim, tool_name
from netscan.tui.widgets import Panel, ViewHeader

from netscan.core.models import ScanRecord

TYPE_FILTERS = [
    ("All tools", "ALL"),
    ("Port scan", "PORT_SCAN"),
    ("Ping", "PING"),
    ("Traceroute", "TRACEROUTE"),
    ("DNS", "DNS"),
    ("Certificates", "SSL"),
    ("LAN devices", "DISCOVERY"),
    ("IP location", "GEOIP"),
]


class HistoryView(Vertical):
    """Browse persisted SQLite scan history and export reports."""

    def __init__(self, id: str = "view-history") -> None:
        super().__init__(id=id, classes="view-container")
        self._records: dict[str, ScanRecord] = {}
        self._selected_id: int | None = None

    def compose(self) -> ComposeResult:
        yield ViewHeader("History", "Everything you've run, saved locally. Export or delete it here")

        with Horizontal(classes="controls"):
            yield Input(placeholder="Search hosts and results", id="hist-search", compact=True)
            yield Select(TYPE_FILTERS, value="ALL", id="hist-filter", compact=True, allow_blank=False)
            yield Button("Export JSON", variant="primary", id="hist-exp-json", disabled=True, compact=True)
            yield Button("Markdown", id="hist-exp-md", disabled=True, compact=True)
            yield Button("CSV", id="hist-exp-csv", disabled=True, compact=True)
            yield Button("Delete", variant="error", id="hist-delete", disabled=True, compact=True)

        with Horizontal(classes="split"):
            with Panel("Saved runs", classes="split-left"):
                yield DataTable(id="hist-table", cursor_type="row")
            with Panel("Saved data", classes="split-right"):
                yield RichLog(id="hist-inspector", min_width=20, markup=True, wrap=True, classes="inspector-log")

    def on_mount(self) -> None:
        tbl = self.query_one("#hist-table", DataTable)
        tbl.add_columns("#", "Tool", "Target", "When", "Result")
        self.reload()

    def reload(self) -> None:
        search = self.query_one("#hist-search", Input).value.strip() or None
        ftype = str(self.query_one("#hist-filter", Select).value)
        records = self.app.storage.list_scans(limit=150, scan_type=ftype, search=search)  # type: ignore[attr-defined]

        self._records.clear()
        self._selected_id = None
        self._set_action_buttons(enabled=False)

        tbl = self.query_one("#hist-table", DataTable)
        tbl.clear()
        for rec in records:
            key = str(rec.id)
            self._records[key] = rec
            tbl.add_row(dim(str(rec.id)), tool_name(rec.scan_type), rec.target, dim(str(rec.timestamp)[:16]), rec.summary, key=key)

    def _set_action_buttons(self, *, enabled: bool) -> None:
        for bid in ("#hist-exp-json", "#hist-exp-md", "#hist-exp-csv", "#hist-delete"):
            self.query_one(bid, Button).disabled = not enabled

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "hist-search":
            self.reload()

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id == "hist-filter":
            self.reload()

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.data_table.id != "hist-table":
            return
        key = str(event.row_key.value)
        rec = self._records.get(key)
        if not rec:
            return
        self._selected_id = rec.id
        self._set_action_buttons(enabled=True)

        log = self.query_one("#hist-inspector", RichLog)
        log.clear()
        log.write(f"[b]{tool_name(rec.scan_type)}[/b]  {rec.target}")
        log.write(dim(f"#{rec.id}  {rec.timestamp}"))
        log.write(rec.summary)
        log.write("")
        log.write(Syntax(json.dumps(rec.data, indent=2, default=str)[:4000], "json", theme="ansi_dark", background_color="default"))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id or ""
        if bid == "hist-refresh":
            self.reload()
            return
        if self._selected_id is None:
            return
        rec = self._records.get(str(self._selected_id))
        if not rec:
            return

        if bid == "hist-delete":
            self.app.storage.delete_scan(rec.id)  # type: ignore[attr-defined]
            self.reload()
            self.query_one("#hist-inspector", RichLog).clear()
            self.notify(f"Deleted run #{rec.id}")
            return

        fmt_map = {"hist-exp-json": "json", "hist-exp-md": "md", "hist-exp-csv": "csv"}
        fmt = fmt_map.get(bid)
        if fmt:
            out = self.app.storage.export_record(rec, fmt=fmt)  # type: ignore[attr-defined]
            self.notify(f"Exported to {out}")
