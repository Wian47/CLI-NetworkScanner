"""SSL/TLS Certificate Inspector view."""

from __future__ import annotations

from textual import work
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, DataTable, Input, RichLog, Static

from netscan.core.ssl_inspector import inspect_ssl
from netscan.tui.widgets import StatCard


class SSLView(Vertical):
    """Inspect TLS certificates, cipher suites, expiry, and security grade."""

    def __init__(self, id: str = "view-ssl") -> None:
        super().__init__(id=id, classes="view-container")

    def compose(self) -> ComposeResult:
        with Horizontal(classes="view-header"):
            yield Static("◈ SSL / TLS CERTIFICATE INSPECTOR", classes="view-title")
            yield Static("Chain Verification • Cipher Audit • Automated Grading", classes="view-subtitle")

        with Horizontal(classes="control-bar"):
            yield Input(value="github.com", placeholder="Hostname (e.g. github.com)", id="ssl-host")
            yield Static("Port:", classes="switch-label")
            yield Input(value="443", id="ssl-port")
            yield Button("▶ Inspect", variant="primary", id="ssl-run")

        with Horizontal(classes="stats-row"):
            yield StatCard("GRADE", "—", "TLS Score", id="ssl-stat-grade")
            yield StatCard("PROTOCOL", "—", "Negotiated", id="ssl-stat-proto")
            yield StatCard("EXPIRES IN", "—", "Validity", id="ssl-stat-expiry")
            yield StatCard("PUBLIC KEY", "—", "Algorithm", id="ssl-stat-key")

        with Horizontal(classes="split-horizontal"):
            with Vertical(classes="split-left"):
                yield Static("CERTIFICATE DETAILS & SANs", classes="card-title")
                yield RichLog(id="ssl-details", markup=True, wrap=True, classes="inspector-log")
            with Vertical(classes="split-right"):
                yield Static("SECURITY AUDIT FINDINGS", classes="card-title")
                yield DataTable(id="ssl-issues-table", cursor_type="row")

    def on_mount(self) -> None:
        self.query_one("#ssl-port", Input).styles.width = 10
        tbl = self.query_one("#ssl-issues-table", DataTable)
        tbl.add_columns("Severity", "Finding", "Detail")
        self.query_one("#ssl-details", RichLog).write(
            "[dim]Enter a hostname and click Inspect to audit its SSL/TLS certificate.[/dim]"
        )

    def start_for_target(self, target: str) -> None:
        self.query_one("#ssl-host", Input).value = target
        self._run_inspect()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "ssl-run":
            self._run_inspect()

    @work(exclusive=True, group="ssl-job")
    async def _run_inspect(self) -> None:
        host = self.query_one("#ssl-host", Input).value.strip()
        if not host:
            self.notify("Enter a hostname", severity="error")
            return
        try:
            port = int(self.query_one("#ssl-port", Input).value)
        except ValueError:
            port = 443

        self.app.set_hud_status(f"TLS AUDIT {host}", busy=True)  # type: ignore[attr-defined]
        report = await inspect_ssl(host, port=port)
        self.app.set_hud_status("READY", busy=False)  # type: ignore[attr-defined]

        log = self.query_one("#ssl-details", RichLog)
        log.clear()
        tbl = self.query_one("#ssl-issues-table", DataTable)
        tbl.clear()

        if report.error:
            self.query_one("#ssl-stat-grade", StatCard).update_metric("ERR", "Failed", variant="danger")
            log.write(f"[bold red]Error:[/bold red] {report.error}")
            self.notify(report.error, severity="error")
            return

        grade_var = "ok" if report.grade in ("A+", "A") else ("warn" if report.grade in ("B", "C") else "danger")
        self.query_one("#ssl-stat-grade", StatCard).update_metric(
            report.grade,
            "Verified" if report.valid else "Invalid",
            variant=grade_var,
        )
        self.query_one("#ssl-stat-proto", StatCard).update_metric(report.protocol or "—", report.cipher[:24])
        exp_var = "ok" if report.days_remaining > 30 else ("warn" if report.days_remaining > 0 else "danger")
        self.query_one("#ssl-stat-expiry", StatCard).update_metric(
            f"{report.days_remaining}d",
            report.not_after[:10],
            variant=exp_var,
        )
        self.query_one("#ssl-stat-key", StatCard).update_metric(
            f"{report.key_type} {report.key_bits}",
            f"Sig: {report.signature_algorithm}",
        )

        cn = report.subject.get("commonName", report.host)
        issuer_cn = report.issuer.get("commonName", report.issuer.get("organizationName", "Unknown"))
        log.write(f"[bold cyan]Subject CN:[/bold cyan]  {cn}")
        log.write(f"[bold cyan]Issuer:[/bold cyan]      {issuer_cn}")
        log.write(f"[bold cyan]Valid From:[/bold cyan]  {report.not_before}")
        log.write(f"[bold cyan]Valid Until:[/bold cyan] {report.not_after} ({report.days_remaining} days)")
        log.write(f"[bold cyan]Cipher:[/bold cyan]      {report.cipher} ({report.cipher_bits}-bit)")
        log.write(f"[bold cyan]Serial:[/bold cyan]      {report.serial_number}")
        if report.sans:
            log.write(f"\n[bold cyan]Subject Alternative Names ({len(report.sans)}):[/bold cyan]")
            for san in report.sans[:25]:
                log.write(f"  • {san}")
            if len(report.sans) > 25:
                log.write(f"  [dim]... and {len(report.sans) - 25} more[/dim]")

        for issue in report.issues:
            color = {
                "CRITICAL": "bold red",
                "HIGH": "red",
                "MEDIUM": "yellow",
                "LOW": "cyan",
                "INFO": "green",
            }.get(issue.severity, "white")
            tbl.add_row(f"[{color}]{issue.severity}[/{color}]", issue.title, issue.detail)

        self.app.record_scan(  # type: ignore[attr-defined]
            "SSL",
            f"{report.host}:{report.port}",
            f"Grade {report.grade} | {report.protocol} | {report.days_remaining}d left",
            report.to_dict(),
        )
