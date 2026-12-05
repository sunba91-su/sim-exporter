from __future__ import annotations

from pathlib import Path

import pytest
from textual.widgets import ContentSwitcher, Input, TextArea

from sim_analyzer.config import AppConfig
from sim_analyzer.core.write_authorization import WRITE_CONFIRMATION_PHRASE
from sim_analyzer.crud.encoders import encode_spn
from sim_analyzer.testing.mock_backend import MockCardBackend
from sim_analyzer.tui.app import SCAApp
from sim_analyzer.tui.screens import NAVIGATION, PANES
from sim_analyzer.tui.screens.crud import CrudScreen
from sim_analyzer.tui.screens.filesystem import FileInspectorPane
from sim_analyzer.tui.screens.security_apdu import ApduPane
from sim_analyzer.tui.screens.write_confirm import WriteConfirmScreen


def test_sixteen_navigation_entries_and_panes() -> None:
    assert len(NAVIGATION) == 16
    assert len(PANES) == 16
    ids = [pane_id for pane_id, _ in NAVIGATION]
    assert ids == [
        "dashboard",
        "readers",
        "card",
        "atr",
        "applications",
        "filesystem",
        "inspector",
        "network",
        "usim",
        "isim",
        "security",
        "apdu",
        "diagnostics",
        "reports",
        "settings",
        "about",
    ]


@pytest.mark.asyncio
async def test_app_mounts_and_keyboard_navigation() -> None:
    app = SCAApp(AppConfig(), backend=MockCardBackend(), auto_scan=False)
    async with app.run_test(size=(140, 45)) as pilot:
        switcher = app.query_one("#content", ContentSwitcher)
        assert switcher.current == "dashboard"
        assert app.query_one("#sidebar")
        await pilot.press("f3")
        assert switcher.current == "filesystem"
        await pilot.press("f4")
        assert switcher.current == "network"
        await pilot.press("f7")
        assert switcher.current == "apdu"
        await pilot.press("f2")
        assert switcher.current == "dashboard"
        await pilot.press("f1")
        assert switcher.current == "about"


@pytest.mark.asyncio
async def test_background_scan_populates_views() -> None:
    app = SCAApp(AppConfig(), backend=MockCardBackend(), auto_scan=True)
    async with app.run_test(size=(140, 45)) as pilot:
        await pilot.press("f2")
        for _ in range(100):
            if app.report is not None:
                break
            await pilot.pause(0.05)
        assert app.report is not None
        assert app.display_report is not None
        assert app.display_report.redacted is True
        assert app.readers
        assert app.doctor is not None
        assert len(app.display_report.files) > 10
        await pilot.press("f3")
        assert app.query_one("#content", ContentSwitcher).current == "filesystem"
        await pilot.press("f7")
        assert app.query_one("#content", ContentSwitcher).current == "apdu"


@pytest.mark.asyncio
async def test_card_failure_does_not_freeze_ui() -> None:
    app = SCAApp(AppConfig(), backend=MockCardBackend(readers=[]), auto_scan=True)
    async with app.run_test(size=(120, 40)) as pilot:
        for _ in range(100):
            if app.last_error is not None:
                break
            await pilot.pause(0.05)
        assert app.last_error is not None
        await pilot.press("f2")
        assert app.query_one("#content", ContentSwitcher).current == "dashboard"
        await pilot.press("f3")
        assert app.query_one("#content", ContentSwitcher).current == "filesystem"


@pytest.mark.asyncio
async def test_filesystem_filter_and_selection() -> None:
    app = SCAApp(AppConfig(), backend=MockCardBackend(), auto_scan=True)
    async with app.run_test(size=(160, 50)) as pilot:
        for _ in range(100):
            if app.report is not None:
                break
            await pilot.pause(0.05)
        await pilot.press("f3")
        filter_input = app.query_one("#file-filter", Input)
        filter_input.value = "EF.SPN"
        await pilot.pause(0.1)
        tree = app.query_one("#fs-tree")
        assert tree.root.children
        labels = [
            str(child.label)
            for group in tree.root.children
            for child in group.children
        ]
        assert any("EF.SPN" in label for label in labels)
        assert not any("EF.UST" in label for label in labels)


@pytest.mark.asyncio
async def test_failed_rescan_clears_stale_snapshot() -> None:
    backend = MockCardBackend()
    app = SCAApp(AppConfig(), backend=backend, auto_scan=True)
    async with app.run_test(size=(140, 45)) as pilot:
        for _ in range(100):
            if app.report is not None:
                break
            await pilot.pause(0.05)
        assert app.report is not None
        app.set_selected_file(next(entry for entry in app.display_report.files if entry.readable))
        assert app.selected_file is not None

        backend.present = False
        app.last_error = None
        app.start_scan()
        for _ in range(100):
            if app.last_error is not None:
                break
            await pilot.pause(0.05)
        assert app.last_error is not None
        assert app.report is None
        assert app.display_report is None
        assert app.selected_file is None
        assert app.query_one(FileInspectorPane).entry is None


@pytest.mark.asyncio
async def test_tui_crud_modal_cancel_sends_no_write(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SCA_ENABLE_WRITES", "1")
    backend = MockCardBackend(require_adm=True)
    app = SCAApp(AppConfig(), backend=backend, auto_scan=True)
    async with app.run_test(size=(160, 50)) as pilot:
        for _ in range(100):
            if app.report is not None:
                break
            await pilot.pause(0.05)
        entry = next(item for item in app.display_report.files if item.path == "USIM/EF.SPN")
        before = len(backend.commands)
        app.open_crud("update", entry)
        await pilot.pause(0.1)
        assert isinstance(app.screen, CrudScreen)
        await pilot.click("#crud-cancel")
        await pilot.pause(0.1)
        assert len(backend.commands) == before


@pytest.mark.asyncio
async def test_tui_crud_decoded_update_with_adm(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SCA_ENABLE_WRITES", "1")
    backend = MockCardBackend(require_adm=True)
    app = SCAApp(AppConfig(), backend=backend, auto_scan=True)
    async with app.run_test(size=(160, 50)) as pilot:
        for _ in range(100):
            if app.report is not None:
                break
            await pilot.pause(0.05)
        entry = next(item for item in app.display_report.files if item.path == "USIM/EF.SPN")
        app.open_crud("update", entry)
        await pilot.pause(0.1)
        assert isinstance(app.screen, CrudScreen)
        app.screen.query_one("#crud-payload", TextArea).load_text('"Lab Net"')
        app.screen.query_one("#crud-adm", Input).value = "12345678"
        app.screen.query_one("#crud-phrase", Input).value = WRITE_CONFIRMATION_PHRASE
        await pilot.click("#crud-save")
        for _ in range(120):
            if backend.files["USIM"][0x6F46].data == encode_spn("Lab Net"):
                break
            await pilot.pause(0.05)
        assert backend.files["USIM"][0x6F46].data == encode_spn("Lab Net")
        assert any(command.ins == 0x20 for command in backend.commands)
        assert any(command.ins == 0xD6 for command in backend.commands)


@pytest.mark.asyncio
async def test_tui_crud_create_and_delete_registry_file(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SCA_ENABLE_WRITES", "1")
    backend = MockCardBackend(require_adm=True)
    app = SCAApp(AppConfig(), backend=backend, auto_scan=True)
    async with app.run_test(size=(160, 50)) as pilot:
        for _ in range(100):
            if app.report is not None:
                break
            await pilot.pause(0.05)
        missing = next(item for item in app.display_report.files if item.path == "MF/EF.PL")
        assert missing.status.value == "not_found"
        app.open_crud("create", missing)
        await pilot.pause(0.1)
        assert isinstance(app.screen, CrudScreen)
        app.screen.query_one("#crud-adm", Input).value = "12345678"
        app.screen.query_one("#crud-phrase", Input).value = WRITE_CONFIRMATION_PHRASE
        await pilot.click("#crud-save")
        for _ in range(100):
            if 0x2F05 in backend.files["MF"]:
                break
            await pilot.pause(0.05)
        assert 0x2F05 in backend.files["MF"]

        for _ in range(100):
            if app.report is not None and any(
                item.path == "MF/EF.PL" and item.readable for item in app.report.files
            ):
                break
            await pilot.pause(0.05)
        present = next(item for item in app.report.files if item.path == "MF/EF.PL")
        app.open_crud("delete", present)
        await pilot.pause(0.1)
        assert isinstance(app.screen, CrudScreen)
        app.screen.query_one("#crud-adm", Input).value = "12345678"
        app.screen.query_one("#crud-phrase", Input).value = WRITE_CONFIRMATION_PHRASE
        await pilot.click("#crud-save")
        for _ in range(100):
            if 0x2F05 not in backend.files["MF"]:
                break
            await pilot.pause(0.05)
        assert 0x2F05 not in backend.files["MF"]


@pytest.mark.asyncio
async def test_tui_raw_read_apdu() -> None:
    backend = MockCardBackend()
    app = SCAApp(AppConfig(), backend=backend, auto_scan=False)
    async with app.run_test(size=(140, 45)) as pilot:
        app.request_raw_apdu("00B0000000")
        pane = app.query_one(ApduPane)
        for _ in range(100):
            if pane.last_result is not None:
                break
            await pilot.pause(0.05)
        assert pane.last_result is not None
        assert pane.last_result["write_class"] is False
        assert backend.commands


@pytest.mark.asyncio
async def test_tui_write_requires_modal_and_confirmation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SCA_ENABLE_WRITES", "1")
    backend = MockCardBackend()
    app = SCAApp(AppConfig(), backend=backend, auto_scan=False)
    async with app.run_test(size=(140, 45)) as pilot:
        app.request_raw_apdu("00D6000002AABB")
        await pilot.pause(0.1)
        assert isinstance(app.screen, WriteConfirmScreen)
        app.screen.query_one("#confirm-phrase", Input).value = WRITE_CONFIRMATION_PHRASE
        await pilot.click("#confirm-write")
        for _ in range(100):
            if backend.commands:
                break
            await pilot.pause(0.05)
        assert len(backend.commands) == 1
        assert backend.commands[0].ins == 0xD6


@pytest.mark.asyncio
async def test_tui_write_cancel_sends_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SCA_ENABLE_WRITES", "1")
    backend = MockCardBackend()
    app = SCAApp(AppConfig(), backend=backend, auto_scan=False)
    async with app.run_test(size=(140, 45)) as pilot:
        app.request_raw_apdu("00D6000002AABB")
        await pilot.pause(0.1)
        assert isinstance(app.screen, WriteConfirmScreen)
        await pilot.click("#cancel-write")
        await pilot.pause(0.1)
        assert backend.commands == []


@pytest.mark.asyncio
async def test_export_from_reports_pane(tmp_path: Path) -> None:
    app = SCAApp(AppConfig(report_dir=str(tmp_path)), backend=MockCardBackend(), auto_scan=True)
    async with app.run_test(size=(140, 45)) as pilot:
        for _ in range(100):
            if app.report is not None:
                break
            await pilot.pause(0.05)
        app.export_report("json", str(tmp_path))
        for _ in range(100):
            if list(tmp_path.glob("*.json")):
                break
            await pilot.pause(0.05)
        assert list(tmp_path.glob("*.json"))
