from __future__ import annotations

from enum import Enum
from pathlib import Path

from oyster_pki.brand import NAME

APP_NAME = NAME
APP_ID = "io.abysss.Oyster"
ICON_FILE = Path(__file__).with_name("assets") / "oyster.svg"

WINDOW_SIZE = (1240, 800)
WINDOW_MIN_SIZE = (960, 640)
SIDEBAR_WIDTH = 240
BRAND_MARK_SIZE = 40
CONTENT_MAX_WIDTH = 1180
STAT_ICON_SIZE = 22
DETAIL_MIN_WIDTH = 360
FORM_MAX_WIDTH = 760
COMBO_MIN_CHARS = 24
CLIPBOARD_CLEAR_MS = 45_000
STATUS_MESSAGE_MS = 6_000
DAYS_MAX = 36_500
PATH_LEN_MAX = 9


class Page(str, Enum):
    DASHBOARD = "Dashboard"
    CERTIFICATES = "Certificates"
    ISSUE = "Issue certificate"
    NEW_CA = "New CA"
    ANALYSE = "Analyse"
    VAULT = "Vault"
    GUIDE = "Guide"
    SETTINGS = "Settings"


PAGE_ICONS = {
    Page.DASHBOARD: "dashboard",
    Page.CERTIFICATES: "certificates",
    Page.ISSUE: "issue",
    Page.NEW_CA: "new-ca",
    Page.ANALYSE: "analyse",
    Page.VAULT: "vault",
    Page.GUIDE: "guide",
    Page.SETTINGS: "gear",
}
NAV_GROUPS = (
    ("PKI", (Page.DASHBOARD, Page.CERTIFICATES, Page.ISSUE, Page.NEW_CA)),
    ("TOOLS", (Page.ANALYSE, Page.VAULT)),
    ("APP", (Page.GUIDE, Page.SETTINGS)),
)
