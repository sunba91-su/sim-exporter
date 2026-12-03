from __future__ import annotations

from sim_analyzer.tui.screens.admin import AboutPane, DiagnosticsPane, ReportsPane, SettingsPane
from sim_analyzer.tui.screens.common import ReportPane
from sim_analyzer.tui.screens.dashboard import (
    ApplicationsPane,
    AtrPane,
    CardPane,
    DashboardPane,
    ReaderPane,
)
from sim_analyzer.tui.screens.filesystem import FileInspectorPane, FilesystemPane
from sim_analyzer.tui.screens.network_services import NetworkPane, ServicePane
from sim_analyzer.tui.screens.security_apdu import ApduPane, SecurityPane

NAVIGATION = [
    ("dashboard", "Dashboard"),
    ("readers", "Reader Management"),
    ("card", "Card Information"),
    ("atr", "ATR Analyzer"),
    ("applications", "Application Browser"),
    ("filesystem", "Filesystem Explorer"),
    ("inspector", "File Inspector"),
    ("network", "Network Analyzer"),
    ("usim", "USIM Services"),
    ("isim", "ISIM Services"),
    ("security", "Security Metadata"),
    ("apdu", "APDU Monitor"),
    ("diagnostics", "Diagnostics"),
    ("reports", "Reports"),
    ("settings", "Settings"),
    ("about", "About & Docs"),
]

PANES = [
    DashboardPane,
    ReaderPane,
    CardPane,
    AtrPane,
    ApplicationsPane,
    FilesystemPane,
    FileInspectorPane,
    NetworkPane,
    lambda: ServicePane(pane_id="usim", table_key="UST", title="USIM Service Analyzer"),
    lambda: ServicePane(pane_id="isim", table_key="IST", title="ISIM Service Analyzer"),
    SecurityPane,
    ApduPane,
    DiagnosticsPane,
    ReportsPane,
    SettingsPane,
    AboutPane,
]

__all__ = [
    "AboutPane",
    "ApduPane",
    "ApplicationsPane",
    "AtrPane",
    "CardPane",
    "DashboardPane",
    "DiagnosticsPane",
    "FileInspectorPane",
    "FilesystemPane",
    "NAVIGATION",
    "NetworkPane",
    "PANES",
    "ReaderPane",
    "ReportPane",
    "ReportsPane",
    "SecurityPane",
    "ServicePane",
    "SettingsPane",
]
