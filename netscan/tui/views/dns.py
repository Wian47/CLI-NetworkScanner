"""DNS Suite & Public Resolver Benchmark view."""

from __future__ import annotations

from textual import work
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, DataTable, Input, Select, Static

from netscan.core.dns import SUPPORTED_RECORD_TYPES, benchmark_resolvers, lookup_dns
from netscan.tui.widgets import StatCard

RTYPE_OPTIONS = [(rt, rt) for rt in SUPPORTED_RECORD_TYPES]


class DNSView(Vertical):
    """DNS record explorer and resolver latency benchmark."""

    def __init__(self, id: str = "view-dns") -> None:
        super().__init__(id=id, classes="view-container")

    def compose(self) -> ComposeResult:
        with Horizontal(classes="view-header"):
            yield Static("◈ DNS SUITE & RESOLVER BENCHMARK", classes="view-title")
            yield Static("Query A/AAAA/MX/TXT/NS/SOA/CAA/PTR + Compare Resolvers", classes="view-subtitle")

        with Horizontal(classes="control-bar"):
            yield Input(value="cloudflare.com", placeholder="Domain or IP (for PTR)", id="dns-query")
            yield Select(RTYPE_OPTIONS, value="ALL", id="dns-type")
            yield Input(value="", placeholder="Custom DNS (optional, e.g. 1.1.1.1)", id="dns-ns")
            yield Button("▶ Lookup", variant="primary", id="dns-run")
            yield Button("⚡ Benchmark DNS", variant="success", id="dns-bench")

        with Horizontal(classes="stats-row"):
            yield StatCard("QUERY", "—", "Target", id="dns-stat-query")
            yield StatCard("RECORDS", "0", "Returned", id="dns-stat-count")
            yield StatCard("RESOLVER", "system", "Nameserver", id="dns-stat-ns")
            yield StatCard("QUERY TIME", "—", "Latency", id="dns-stat-time")

        with Horizontal(classes="split-horizontal"):
            with Vertical(classes="split-left"):
                yield Static("DNS RECORDS", classes="card-title")
                yield DataTable(id="dns-table", cursor_type="row")
            with Vertical(classes="split-right"):
                yield Static("RESOLVER BENCHMARK (Fastest First)", classes="card-title")
                yield DataTable(id="dns-bench-table", cursor_type="row")

    def on_mount(self) -> None:
        self.query_one("#dns-type", Select).styles.width = 14
        tbl = self.query_one("#dns-table", DataTable)
        tbl.add_columns("Type", "Value", "TTL", "Priority")

        btbl = self.query_one("#dns-bench-table", DataTable)
        btbl.add_columns("Resolver", "Server", "Latency", "Status")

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
            self.notify("Enter a domain name or IP", severity="error")
            return
        rtype = str(self.query_one("#dns-type", Select).value)
        ns = self.query_one("#dns-ns", Input).value.strip() or None

        self.app.set_hud_status(f"DNS {rtype} {query}", busy=True)  # type: ignore[attr-defined]
        summary = await lookup_dns(query, rtype, nameserver=ns)
        self.app.set_hud_status("READY", busy=False)  # type: ignore[attr-defined]

        tbl = self.query_one("#dns-table", DataTable)
        tbl.clear()

        self.query_one("#dns-stat-query", StatCard).update_metric(query, rtype)
        self.query_one("#dns-stat-ns", StatCard).update_metric(summary.nameserver)
        self.query_one("#dns-stat-time", StatCard).update_metric(f"{summary.duration_ms:.1f} ms")

        if summary.error:
            self.query_one("#dns-stat-count", StatCard).update_metric("0", variant="warn")
            self.notify(summary.error, severity="warning")
            return

        self.query_one("#dns-stat-count", StatCard).update_metric(str(len(summary.records)), variant="ok")
        for rec in summary.records:
            tbl.add_row(
                f"[cyan]{rec.record_type}[/cyan]",
                rec.value,
                f"{rec.ttl}s" if rec.ttl is not None else "—",
                str(rec.priority) if rec.priority is not None else "—",
            )

        self.app.record_scan(  # type: ignore[attr-defined]
            "DNS",
            query,
            f"{rtype}: {len(summary.records)} record(s) in {summary.duration_ms:.0f}ms",
            summary.to_dict(),
        )

    @work(exclusive=True, group="dns-bench")
    async def _run_benchmark(self) -> None:
        domain = self.query_one("#dns-query", Input).value.strip() or "cloudflare.com"
        self.app.set_hud_status("BENCHMARKING DNS", busy=True)  # type: ignore[attr-defined]
        results = await benchmark_resolvers(domain)
        self.app.set_hud_status("READY", busy=False)  # type: ignore[attr-defined]

        btbl = self.query_one("#dns-bench-table", DataTable)
        btbl.clear()
        for r in results:
            if r.success and r.latency_ms is not None:
                color = "green" if r.latency_ms < 30 else ("yellow" if r.latency_ms < 80 else "red")
                btbl.add_row(r.name, r.server, f"[{color}]{r.latency_ms:.1f} ms[/{color}]", "[green]OK[/green]")
            else:
                btbl.add_row(r.name, r.server, "—", "[red]FAIL[/red]")
        self.notify("DNS resolver benchmark complete")
