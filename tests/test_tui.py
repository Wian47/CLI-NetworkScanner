"""Headless Textual Pilot tests for NetworkScan Pro TUI."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from textual.widgets import ContentSwitcher, DataTable, Input, Select

from netscan.tui.app import NAV_ITEMS, NetScanApp
from netscan.tui.widgets import HelpModal


@pytest.mark.asyncio
async def test_tui_mounts_and_switches_all_views(tmp_path: Path) -> None:
    app = NetScanApp(db_path=tmp_path / "tui_test.db")
    async with app.run_test(size=(140, 42)) as pilot:
        switcher = app.query_one("#main-switcher", ContentSwitcher)
        assert switcher.current == "view-dashboard"

        # Cycle through every workspace via its keyboard shortcut
        for key, view_id, _, _ in NAV_ITEMS:
            await pilot.press(key)
            assert switcher.current == view_id

        # Toggle sidebar
        sidebar = app.query_one("#sidebar")
        assert not sidebar.has_class("collapsed")
        await pilot.press("ctrl+b")
        assert sidebar.has_class("collapsed")
        await pilot.press("ctrl+b")
        assert not sidebar.has_class("collapsed")

        # Cycle theme
        before_theme = app.theme
        await pilot.press("ctrl+t")
        assert app.theme != before_theme

        # Open & close Help modal
        await pilot.press("?")
        assert isinstance(app.screen, HelpModal)
        await pilot.press("escape")
        assert not isinstance(app.screen, HelpModal)


@pytest.mark.asyncio
async def test_tui_port_scan_flow_and_history_persistence(tmp_path: Path) -> None:
    async def echo_banner(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(b"SSH-2.0-OpenSSH_9.6\r\n")
        await writer.drain()
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass

    server = await asyncio.start_server(echo_banner, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]

    app = NetScanApp(db_path=tmp_path / "tui_scan.db")
    try:
        async with app.run_test(size=(140, 42)) as pilot:
            # Switch to Port Scanner view
            await pilot.press("2")
            app.query_one("#scan-target", Input).value = "127.0.0.1"
            app.query_one("#scan-preset", Select).value = "Custom"
            app.query_one("#scan-ports", Input).value = str(port)
            await pilot.click("#scan-start")

            # Wait for background worker to finish
            await app.workers.wait_for_complete()
            await pilot.pause(0.1)

            table = app.query_one("#scan-table", DataTable)
            assert table.row_count == 1

            # Switch to History view and confirm scan was auto-saved
            app.switch_view("view-history")
            await pilot.pause(0.1)
            hist_table = app.query_one("#hist-table", DataTable)
            assert hist_table.row_count == 1
    finally:
        server.close()
        await server.wait_closed()
