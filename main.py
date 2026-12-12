#!/usr/bin/env python3
"""M WiFi Security Lab — Wireless Security Auditing & Monitoring Platform.

Powered by M Designs.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from PySide6.QtWidgets import QApplication

from application.container import ServiceContainer
from presentation.main_window import MainWindow
from utils.logging_config import configure_logging


def parse_cli_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="m-wifi-security-lab",
        description="M WiFi Security Lab — Authorized Wireless Security Auditing & Monitoring Platform",
    )
    parser.add_argument(
        "--db",
        default="data/mwifi_security_lab.db",
        help="Path to SQLite database file (default: data/mwifi_security_lab.db)",
    )
    parser.add_argument(
        "--provider",
        choices=["auto", "mock", "nmcli", "iw"],
        default=None,
        help="Override passive wireless discovery provider",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_cli_args(argv)
    configure_logging(log_dir=Path("logs"))

    app = QApplication(sys.argv)
    app.setApplicationName("M WiFi Security Lab")
    app.setOrganizationName("M Designs")

    container = ServiceContainer(db_path=args.db, provider_mode=args.provider)
    window = MainWindow(container)
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
