"""Unit and integration tests for netscan.core engines and SQLite storage."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from netscan.core.discovery import detect_local_subnets, lookup_vendor
from netscan.core.geoip import render_world_map
from netscan.core.network import BandwidthSampler, format_bytes, format_rate, get_interfaces, get_system_summary
from netscan.core.ping import run_ping
from netscan.core.scanner import analyze_vulnerabilities, guess_service, parse_ports, scan_ports
from netscan.storage import ScanStorage


def test_parse_ports() -> None:
    assert parse_ports("80,443,22") == [22, 80, 443]
    assert parse_ports("8000-8003, 80") == [80, 8000, 8001, 8002, 8003]
    assert parse_ports("100-98") == [98, 99, 100]


def test_vuln_heuristics() -> None:
    findings = analyze_vulnerabilities(2375, "docker", "")
    assert any(f.severity == "CRITICAL" for f in findings)

    ssh_findings = analyze_vulnerabilities(22, "ssh", "SSH-2.0-OpenSSH_7.4")
    assert any("CVE-2018-15473" in f.cve for f in ssh_findings)

    clean = analyze_vulnerabilities(443, "https", "cloudflare")
    assert clean == []


def test_guess_service() -> None:
    assert guess_service(22) == "ssh"
    assert guess_service(9999, "SSH-2.0-OpenSSH_9.6") == "ssh"
    assert guess_service(8080, "HTTP/1.1 200 OK") == "http"


@pytest.mark.asyncio
async def test_async_port_scanner_against_local_server() -> None:
    async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(b"SSH-2.0-OpenSSH_7.4-TestBanner\r\n")
        await writer.drain()
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass

    server = await asyncio.start_server(handle_client, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]

    progress_ticks = 0

    def on_prog(done: int, total: int, res) -> None:
        nonlocal progress_ticks
        progress_ticks += 1

    try:
        summary = await scan_ports(
            "127.0.0.1",
            [port],
            timeout=1.5,
            grab_banners=True,
            check_vulns=True,
            on_progress=on_prog,
        )
    finally:
        server.close()
        await server.wait_closed()

    assert not summary.error
    assert summary.resolved_ip == "127.0.0.1"
    assert len(summary.open_ports) == 1
    assert summary.open_ports[0].port == port
    assert "OpenSSH_7.4" in summary.open_ports[0].banner
    assert len(summary.open_ports[0].findings) >= 1
    assert progress_ticks == 1


@pytest.mark.asyncio
async def test_ping_loopback() -> None:
    summary = await run_ping("127.0.0.1", count=2, interval=0.1, timeout=1.5)
    assert not summary.error
    assert summary.sent == 2
    assert summary.received >= 1
    assert summary.reachable is True


def test_network_helpers_and_sampler() -> None:
    assert format_bytes(0) == "0 B"
    assert format_bytes(1024) == "1.00 KB"
    assert format_rate(2048) == "2.00 KB/s"
    sys_info = get_system_summary()
    assert sys_info["hostname"]
    assert len(get_interfaces()) >= 1
    assert len(detect_local_subnets()) >= 1

    sampler = BandwidthSampler()
    s1 = sampler.sample("ALL")
    s2 = sampler.sample("ALL")
    assert s1.total_rx_bytes >= 0
    assert s2.rx_bps >= 0.0


def test_vendor_and_world_map() -> None:
    assert lookup_vendor("DC:A6:32:11:22:33") == "Raspberry Pi"
    assert lookup_vendor("00:00:00:00:00:00") == "Unknown"
    rendered = render_world_map(37.7749, -122.4194, label="San Francisco")
    assert "◉" in rendered
    assert "San Francisco" in rendered


def test_storage_crud_and_exports(tmp_path: Path) -> None:
    db = ScanStorage(db_path=tmp_path / "test.db")
    scan_id = db.save_scan(
        "PORT_SCAN",
        "127.0.0.1",
        "1 open / 2 ports",
        {"open_ports": [{"port": 80, "service": "http", "state": "open"}]},
    )
    assert scan_id > 0

    rows = db.list_scans(search="127.0.0.1")
    assert len(rows) == 1
    rec = db.get_scan(scan_id)
    assert rec is not None

    out_dir = tmp_path / "reports"
    p_json = db.export_record(rec, fmt="json", output_dir=out_dir)
    p_md = db.export_record(rec, fmt="md", output_dir=out_dir)
    p_csv = db.export_record(rec, fmt="csv", output_dir=out_dir)

    assert p_json.exists() and json.loads(p_json.read_text())["target"] == "127.0.0.1"
    assert p_md.exists() and "NetworkScan Pro Report" in p_md.read_text()
    assert p_csv.exists() and "http" in p_csv.read_text()

    assert db.delete_scan(scan_id) is True
    assert db.list_scans() == []
