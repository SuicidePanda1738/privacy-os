"""Content pages, in sidebar order."""

from .overview import OverviewPage
from .interfaces import InterfacesPage
from .applications import ApplicationsPage
from .activity import ActivityPage
from .privacy import PrivacyPage
from .vpn import VpnPage
from .mac import MacPage
from .settings import SettingsPage
from .diagnostics import DiagnosticsPage

PAGES = (
    OverviewPage, InterfacesPage, ApplicationsPage, ActivityPage, PrivacyPage,
    VpnPage, MacPage, SettingsPage, DiagnosticsPage,
)
