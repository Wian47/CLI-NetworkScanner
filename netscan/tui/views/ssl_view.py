"""SSL/TLS Certificate Inspector view."""

from __future__ import annotations

from textual import work
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, DataTable, Input, RichLog, Static

from netscan.core.ssl_inspector import inspect_ssl
from netscan.tui.palette import RED, c, dim, sev
from netscan.tui.widgets import Panel, StatCard, ViewHeader


class SSLView(Vertical):
    """Inspect TLS certificates, cipher suites, expiry, and security grade."""

    def __init__(self, id: str = "view-ssl") -> None:
        super().__init__(id=id, classes="view-container")

    def compose(self) -> ComposeResult:
        yield ViewHeader("Certificates", "Check a site's TLS certificate, when it expires, and how well it's set up")

        with Horizontal(classes="controls"):
            yield Static("Host", classes="field-label")
            yield Input(value="github.com", placeholder="Hostname, e.g. github.com", id="ssl-host", compact=True)
            yield Static("Port", classes="field-label")
            yield Input(value="443", id="ssl-port", compact=True, classes="narrow")
            yield Button("Check", variant="primary", id="ssl-run", compact=True)

        with Horizontal(classes="stats-row"):
            yield StatCard("Grade", "—", "", id="ssl-stat-grade")
            yield StatCard("Protocol", "—", "", id="ssl-stat-proto")
            yield StatCard("Expires in", "—", "", id="ssl-stat-expiry")
            yield StatCard("Key", "—", "", id="ssl-stat-key")

        with Horizontal(classes="split"):
            with Panel("Certificate", classes="split-left"):
                yield RichLog(id="ssl-details", min_width=20, markup=True, wrap=True, classes="inspector-log")
            with Panel("Issues", classes="split-right"):
                yield DataTable(id="ssl-issues-table", cursor_type="row")

    def on_mount(self) -> None:
        tbl = self.query_one("#ssl-issues-table", DataTable)
        tbl.add_columns("Severity", "Issue", "Detail")
        self.query_one("#ssl-details", RichLog).write(dim("Press Check to fetch the certificate."))

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self._run_inspect()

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
            self.notify("Type a hostname to check", severity="error")
            return
        try:
            port = int(self.query_one("#ssl-port", Input).value)
        except ValueError:
            port = 443

        self.app.set_hud_status(f"Checking {host}", busy=True)  # type: ignore[attr-defined]
        report = await inspect_ssl(host, port=port)
        self.app.set_hud_status("Idle", busy=False)  # type: ignore[attr-defined]

        log = self.query_one("#ssl-details", RichLog)
        log.clear()
        tbl = self.query_one("#ssl-issues-table", DataTable)
        tbl.clear()

        if report.error:
            self.query_one("#ssl-stat-grade", StatCard).update_metric("—", "failed", variant="danger")
            log.write(c(RED, "Couldn't get a certificate"))
            log.write(report.error)
            self.notify(report.error, severity="error")
            return

        grade_var = "ok" if report.grade in ("A+", "A") else ("warn" if report.grade in ("B", "C") else "danger")
        self.query_one("#ssl-stat-grade", StatCard).update_metric(
            report.grade,
            "trusted" if report.valid else "not trusted",
            variant=grade_var,
        )
        self.query_one("#ssl-stat-proto", StatCard).update_metric(report.protocol or "—", "")
        exp_var = "ok" if report.days_remaining > 30 else ("warn" if report.days_remaining > 0 else "danger")
        self.query_one("#ssl-stat-expiry", StatCard).update_metric(
            f"{report.days_remaining} days",
            report.not_after[:10],
            variant=exp_var,
        )
        self.query_one("#ssl-stat-key", StatCard).update_metric(
            f"{report.key_type} {report.key_bits}",
            "",
        )

        cn = report.subject.get("commonName", report.host)
        issuer_cn = report.issuer.get("commonName", report.issuer.get("organizationName", "Unknown"))
        rows = [
            ("Issued to", cn),
            ("Issued by", issuer_cn),
            ("Valid from", report.not_before),
            ("Valid until", f"{report.not_after}  {dim(f'{report.days_remaining} days left')}"),
            ("Cipher", f"{report.cipher}  {dim(f'{report.cipher_bits}-bit')}"),
            ("Signature", report.signature_algorithm),
            ("Serial", report.serial_number),
        ]
        for label, value in rows:
            log.write(f"{dim(label.ljust(12))}{value}")
        if report.sans:
            log.write("")
            log.write(dim(f"Also covers {len(report.sans)} name{'s' if len(report.sans) != 1 else ''}"))
            for san in report.sans[:25]:
                log.write(f"  {san}")
            if len(report.sans) > 25:
                log.write(dim(f"  and {len(report.sans) - 25} more"))

        if not report.issues:
            tbl.add_row(sev("NONE"), "Nothing to flag", "")
        for issue in report.issues:
            tbl.add_row(sev(issue.severity), issue.title, dim(issue.detail))

        self.app.record_scan(  # type: ignore[attr-defined]
            "SSL",
            f"{report.host}:{report.port}",
            f"Grade {report.grade}, {report.protocol}, {report.days_remaining} days left",
            report.to_dict(),
        )
