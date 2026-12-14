"""SQLite scan history storage and report exporter."""

from __future__ import annotations

import csv
import datetime
import json
import sqlite3
from pathlib import Path
from typing import Any

from netscan.config import Config
from netscan.core.models import ScanRecord


class ScanStorage:
    """Thread-safe SQLite repository for scan history & report exports."""

    def __init__(self, db_path: Path | str | None = None) -> None:
        self.db_path = Path(db_path) if db_path else Config.get_db_path()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scan_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_type TEXT NOT NULL,
                    target TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    payload TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_scan_history_ts ON scan_history(timestamp DESC)"
            )

    def save_scan(
        self,
        scan_type: str,
        target: str,
        summary: str,
        data: dict[str, Any],
    ) -> int:
        ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        payload = json.dumps(data, default=str)
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO scan_history (scan_type, target, timestamp, summary, payload)
                VALUES (?, ?, ?, ?, ?)
                """,
                (scan_type, target, ts, summary, payload),
            )
            return int(cur.lastrowid or 0)

    def list_scans(
        self,
        limit: int = 100,
        scan_type: str | None = None,
        search: str | None = None,
    ) -> list[ScanRecord]:
        query = "SELECT id, scan_type, target, timestamp, summary, payload FROM scan_history"
        clauses: list[str] = []
        params: list[Any] = []
        if scan_type and scan_type != "ALL":
            clauses.append("scan_type = ?")
            params.append(scan_type)
        if search:
            clauses.append("(target LIKE ? OR summary LIKE ? OR scan_type LIKE ?)")
            like = f"%{search}%"
            params.extend([like, like, like])
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY id DESC LIMIT ?"
        params.append(limit)

        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()

        records: list[ScanRecord] = []
        for row in rows:
            try:
                data = json.loads(row["payload"])
            except Exception:
                data = {}
            records.append(
                ScanRecord(
                    id=row["id"],
                    scan_type=row["scan_type"],
                    target=row["target"],
                    timestamp=row["timestamp"],
                    summary=row["summary"],
                    data=data,
                )
            )
        return records

    def get_scan(self, scan_id: int) -> ScanRecord | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id, scan_type, target, timestamp, summary, payload FROM scan_history WHERE id = ?",
                (scan_id,),
            ).fetchone()
        if not row:
            return None
        try:
            data = json.loads(row["payload"])
        except Exception:
            data = {}
        return ScanRecord(
            id=row["id"],
            scan_type=row["scan_type"],
            target=row["target"],
            timestamp=row["timestamp"],
            summary=row["summary"],
            data=data,
        )

    def delete_scan(self, scan_id: int) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM scan_history WHERE id = ?", (scan_id,))
            return cur.rowcount > 0

    def clear_all(self) -> int:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM scan_history")
            return cur.rowcount

    def export_record(
        self,
        record: ScanRecord,
        fmt: str = "json",
        output_dir: Path | None = None,
    ) -> Path:
        out_dir = output_dir or Config.REPORTS_DIR
        out_dir.mkdir(parents=True, exist_ok=True)
        safe_target = "".join(c if c.isalnum() or c in ".-_" else "_" for c in record.target)[:40]
        stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        ext = fmt.lower().lstrip(".")
        path = out_dir / f"{record.scan_type.lower()}_{safe_target}_{stamp}.{ext}"

        if ext == "json":
            path.write_text(json.dumps(record.to_dict(), indent=2, default=str), encoding="utf-8")
        elif ext == "md":
            md = self._render_markdown(record)
            path.write_text(md, encoding="utf-8")
        elif ext == "csv":
            self._write_csv(record, path)
        else:
            raise ValueError(f"Unsupported export format: {fmt}")
        return path

    @staticmethod
    def _render_markdown(record: ScanRecord) -> str:
        lines = [
            f"# NetworkScan Pro Report — {record.scan_type}",
            "",
            f"- **Target**: `{record.target}`",
            f"- **Timestamp**: {record.timestamp}",
            f"- **Summary**: {record.summary}",
            "",
            "## Raw Data",
            "",
            "```json",
            json.dumps(record.data, indent=2, default=str),
            "```",
            "",
        ]
        return "\n".join(lines)

    @staticmethod
    def _write_csv(record: ScanRecord, path: Path) -> None:
        data = record.data
        rows: list[dict[str, Any]] = []
        for list_key in ("open_ports", "hops", "records", "devices", "samples", "issues"):
            if isinstance(data.get(list_key), list) and data[list_key]:
                rows = [r if isinstance(r, dict) else {"value": r} for r in data[list_key]]
                break
        if not rows:
            rows = [{"scan_type": record.scan_type, "target": record.target, "summary": record.summary}]

        fieldnames = list(rows[0].keys())
        with path.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=fieldnames)
            writer.writeheader()
            for r in rows:
                writer.writerow({k: json.dumps(v) if isinstance(v, (dict, list)) else v for k, v in r.items()})
