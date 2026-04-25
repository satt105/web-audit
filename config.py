# ## License
# This project is licensed under the Free Non-Commercial License (FNCL) v0.0.1 See [LICENSE.md](LICENSE.md) for details.
# © 2026 Thomas Bouret (alias Satt105)
"""Central application metadata and asset resolution helpers.

This module centralises every value that is shared across the codebase and
the Nuitka build script (author, version, asset paths).  Keeping these in a
single place makes it straightforward to bump a version or to rebrand the
executable without touching the rest of the code.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

# -- Application identity ----------------------------------------------------

PROJECT_NAME = "Web Audit"
PROJECT_SLUG = "web-audit"
APP_VERSION = "0.0.0.1"
APP_COPYRIGHT = "Satt105 Copyright (c) 2026"
APP_AUTHOR = "Satt105"
APP_LANG = "en"
APP_DESCRIPTION = (
    "Command-line web security audit tool: DNS, TLS, HTTP security headers, "
    "redirects, open ports, cookies, email posture and more."
)

# -- Networking defaults -----------------------------------------------------

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)

DEFAULT_HTTP_TIMEOUT = 10.0
DEFAULT_TCP_TIMEOUT = 2.0
DEFAULT_DNS_TIMEOUT = 3.0
DEFAULT_DNS_LIFETIME = 5.0

# -- Reporting ---------------------------------------------------------------

REPORT_FILENAME_PREFIX = "audit"
REPORT_LOGO_RELATIVE_PATH = Path("assets") / "logo.png"


def project_root() -> Path:
    """Return the directory that contains this ``config`` module.

    Works both when running from source and when frozen by Nuitka, because
    the module file exists in both contexts.
    """
    return Path(__file__).resolve().parent


def resolve_asset_path(relative_path: str | Path) -> Path | None:
    """Look for an asset in every location where it might live.

    The list of candidates covers the source checkout, the folder next to
    the launched executable, the PyInstaller ``_MEIPASS`` temp directory
    and the two Nuitka ``onefile`` environment variables.  Returns the
    first existing path or ``None`` if nothing matches.
    """
    relative = Path(relative_path)

    candidates: list[Path] = [
        project_root() / relative,
        Path(sys.argv[0]).resolve().parent / relative,
    ]

    pyinstaller_dir = getattr(sys, "_MEIPASS", None)
    if pyinstaller_dir:
        candidates.append(Path(str(pyinstaller_dir)) / relative)

    nuitka_parent = os.environ.get("NUITKA_ONEFILE_PARENT")
    if nuitka_parent:
        candidates.append(Path(nuitka_parent) / relative)

    nuitka_temp = os.environ.get("NUITKA_ONEFILE_TEMP")
    if nuitka_temp:
        candidates.append(Path(nuitka_temp) / relative)

    for candidate in candidates:
        if candidate.exists():
            return candidate
    return None
