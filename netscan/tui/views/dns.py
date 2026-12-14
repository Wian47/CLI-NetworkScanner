"""DNS Suite & Public Resolver Benchmark view."""

from __future__ import annotations

from textual import work
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, DataTable, Input, Select, Static

from netscan.core.dns import SUPPORTED_RECORD_TYPES, benchmark_resolvers, lookup_dns
from netscan.tui.palette import BLUE, GREEN, RED, c, dim, latency_color
from netscan.tui.widgets import Panel, StatCard, ViewHeader

RTYPE_OPTIONS = [(rt, rt) for rt in SUPPORTED_RECORD_TYPES]


class DNSView(Vertical):
    """DNS record explorer and resolver latency benchmark."""

    def __init__(self, id: str = "view-dns") -> None:
        super().__init__(id=id, classes="view-container")

    def compose(self) -> ComposeResult:
        yield ViewHeader("DNS", "Look up a name's records, and see which public resolver is fastest from here")

        with Horizontal(classes="controls"):
            yield Static("Name", classes="field-label")
            yield Input(value="cloudflare.com", placeholder="Domain, or an IP for PTR", id="dns-query", compact=True)
            yield Select(RTYPE_OPTIONS, value="ALL", id="dns-type", compact=True, allow_blank=False)
            yield Static("via", classes="field-label")
            yield Input(value="", placeholder="system resolver", id="dns-ns", compact=True, classes="narrow-m")
            yield Button("Look up", variant="primary", id="dns-run", compact=True)
            yield Button("Compare", id="dns-bench", compact=True)

        with Horizontal(classes="stats-row"):
            yield StatCard("Name", "—", "", id="dns-stat-query")
            yield StatCard("Records", "—", "", id="dns-stat-count")
            yield StatCard("Answered by", "system", "", id="dns-stat-ns")
            yield StatCard("Took", "—", "", id="dns-stat-time")

        with Horizontal(classes="split"):
            with Panel("Records", classes="split-left"):
                yield DataTable(id="dns-table", cursor_type="row")
            with Panel("Resolvers, fastest first", classes="split-right"):
                yield DataTable(id="dns-bench-table", cursor_type="row")

    def on_mount(self) -> None:
        tbl = self.query_one("#dns-table", DataTable)
        tbl.add_columns("Type", "Value", "TTL", "Priority")
        btbl = self.query_one("#dns-bench-table", DataTable)
        btbl.add_columns("Resolver", "Server", "Time", "")
        btbl.add_row(dim("Press Compare"), "", "", "")

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self._run_lookup()

    def start_for_target(self, target: str) -> None:
        self.query_one("#dns-query", Input).value = target
        self._run_lookup()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "dns-run":
            self._run_lookup()
        elif event.button.id == "dns-bench":
            self._run_benchmark()

    @work(exclusive=True, group="dns-lookup")
    async def _run_lookup(self) -> None:
        query = self.query_one("#dns-query", Input).value.strip()
        if not query:
            self.notify("Type a domain to look up", severity="error")
            return
        rtype = str(self.query_one("#dns-type", Select).value)
        ns = self.query_one("#dns-ns", Input).value.strip() or None

        self.app.set_hud_status(f"Looking up {query}", busy=True)  # type: ignore[attr-defined]
        summary = await lookup_dns(query, rtype, nameserver=ns)
        self.app.set_hud_status("Idle", busy=False)  # type: ignore[attr-defined]

        tbl = self.query_one("#dns-table", DataTable)
        tbl.clear()

        self.query_one("#dns-stat-query", StatCard).update_metric(query, "" if rtype == "ALL" else rtype)
        self.query_one("#dns-stat-ns", StatCard).update_metric(summary.nameserver)
        self.query_one("#dns-stat-time", StatCard).update_metric(f"{summary.duration_ms:.0f}", "ms")

        if summary.error:
            self.query_one("#dns-stat-count", StatCard).update_metric("0", variant="warn")
            self.notify(summary.error, severity="warning")
            return

        self.query_one("#dns-stat-count", StatCard).update_metric(str(len(summary.records)), variant="ok")
        for rec in summary.records:
            tbl.add_row(
                c(BLUE, rec.record_type),
                rec.value,
                f"{rec.ttl}s" if rec.ttl is not None else "—",
                str(rec.priority) if rec.priority is not None else "—",
            )

        self.app.record_scan(  # type: ignore[attr-defined]
            "DNS",
            query,
            f"{len(summary.records)} {rtype} records in {summary.duration_ms:.0f} ms",
            summary.to_dict(),
        )

    @work(exclusive=True, group="dns-bench")
    async def _run_benchmark(self) -> None:
        domain = self.query_one("#dns-query", Input).value.strip() or "cloudflare.com"
        self.app.set_hud_status("Comparing resolvers", busy=True)  # type: ignore[attr-defined]
        results = await benchmark_resolvers(domain)
        self.app.set_hud_status("Idle", busy=False)  # type: ignore[attr-defined]

        btbl = self.query_one("#dns-bench-table", DataTable)
        btbl.clear()
        for r in results:
            if r.success and r.latency_ms is not None:
                color = latency_color(r.latency_ms * 1.6)
                btbl.add_row(r.name, dim(r.server), c(color, f"{r.latency_ms:.1f} ms"), c(GREEN, "answered"))
            else:
                btbl.add_row(r.name, dim(r.server), "—", c(RED, "no answer"))
        if results and results[0].success:
            self.notify(f"Fastest from here: {results[0].name}")
