"""Dark and Light QSS stylesheets for M WiFi Security Lab (M Designs palette)."""

from __future__ import annotations

PALETTE = {
    "primary": "#059669",
    "primary_hover": "#047857",
    "dark_bg": "#0F172A",
    "dark_surface": "#1E293B",
    "dark_border": "#334155",
    "dark_text": "#F8FAFC",
    "dark_muted": "#94A3B8",
    "accent": "#FBBF24",
    "danger": "#EF4444",
    "light_bg": "#ECFDF5",
    "light_surface": "#FFFFFF",
    "light_border": "#CBD5E1",
    "light_text": "#0F172A",
    "light_muted": "#475569",
}


def get_stylesheet(theme: str = "dark") -> str:
    """Return complete QSS stylesheet for 'dark' or 'light' theme."""
    is_dark = (theme or "dark").lower() == "dark"
    bg = PALETTE["dark_bg"] if is_dark else PALETTE["light_bg"]
    surface = PALETTE["dark_surface"] if is_dark else PALETTE["light_surface"]
    border = PALETTE["dark_border"] if is_dark else PALETTE["light_border"]
    text = PALETTE["dark_text"] if is_dark else PALETTE["light_text"]
    muted = PALETTE["dark_muted"] if is_dark else PALETTE["light_muted"]
    sidebar_bg = "#0B1220" if is_dark else "#0F172A"
    alt_row = "#162032" if is_dark else "#F8FAFC"

    return f"""
    QMainWindow, QDialog {{
        background-color: {bg};
        color: {text};
        font-family: "Segoe UI", "Inter", "Ubuntu", sans-serif;
        font-size: 13px;
    }}
    QWidget {{
        color: {text};
    }}
    QFrame#Sidebar {{
        background-color: {sidebar_bg};
        border-right: 1px solid {border};
    }}
    QLabel#BrandTitle {{
        color: #10B981;
        font-size: 17px;
        font-weight: 700;
    }}
    QLabel#BrandTagline {{
        color: #94A3B8;
        font-size: 11px;
    }}
    QPushButton[nav="true"] {{
        background-color: transparent;
        color: #CBD5E1;
        text-align: left;
        padding: 10px 14px;
        border-radius: 8px;
        font-weight: 500;
        border: none;
    }}
    QPushButton[nav="true"]:hover {{
        background-color: #1E293B;
        color: #FFFFFF;
    }}
    QPushButton[nav="true"][active="true"] {{
        background-color: {PALETTE["primary"]};
        color: #FFFFFF;
        font-weight: 700;
    }}
    QFrame#TopBar {{
        background-color: {surface};
        border-bottom: 1px solid {border};
    }}
    QFrame#Card {{
        background-color: {surface};
        border: 1px solid {border};
        border-radius: 10px;
    }}
    QLabel#CardTitle {{
        color: {muted};
        font-size: 11px;
        font-weight: 600;
        text-transform: uppercase;
    }}
    QLabel#CardValue {{
        color: {text};
        font-size: 24px;
        font-weight: 700;
    }}
    QLabel#PageTitle {{
        font-size: 20px;
        font-weight: 700;
        color: {text};
    }}
    QLabel#PageSubtitle {{
        font-size: 12px;
        color: {muted};
    }}
    QPushButton {{
        background-color: {PALETTE["primary"]};
        color: #FFFFFF;
        border: none;
        border-radius: 6px;
        padding: 8px 14px;
        font-weight: 600;
    }}
    QPushButton:hover {{
        background-color: {PALETTE["primary_hover"]};
    }}
    QPushButton:disabled {{
        background-color: {border};
        color: {muted};
    }}
    QPushButton[secondary="true"] {{
        background-color: {surface};
        color: {text};
        border: 1px solid {border};
    }}
    QPushButton[secondary="true"]:hover {{
        border-color: {PALETTE["primary"]};
    }}
    QPushButton[warning="true"] {{
        background-color: {PALETTE["accent"]};
        color: #0F172A;
    }}
    QLineEdit, QComboBox, QSpinBox, QTextEdit, QPlainTextEdit {{
        background-color: {bg};
        color: {text};
        border: 1px solid {border};
        border-radius: 6px;
        padding: 6px 10px;
    }}
    QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QTextEdit:focus {{
        border-color: {PALETTE["primary"]};
    }}
    QTableWidget {{
        background-color: {surface};
        alternate-background-color: {alt_row};
        gridline-color: {border};
        border: 1px solid {border};
        border-radius: 8px;
        selection-background-color: {PALETTE["primary"]};
        selection-color: #FFFFFF;
    }}
    QHeaderView::section {{
        background-color: {bg};
        color: {muted};
        padding: 7px 8px;
        border: none;
        border-bottom: 1px solid {border};
        font-weight: 700;
        font-size: 11px;
    }}
    QTabWidget::pane {{
        border: 1px solid {border};
        border-radius: 8px;
        background-color: {surface};
    }}
    QTabBar::tab {{
        background-color: {bg};
        color: {muted};
        padding: 8px 16px;
        border-top-left-radius: 6px;
        border-top-right-radius: 6px;
        margin-right: 4px;
    }}
    QTabBar::tab:selected {{
        background-color: {PALETTE["primary"]};
        color: #FFFFFF;
        font-weight: 700;
    }}
    QListWidget {{
        background-color: {surface};
        border: 1px solid {border};
        border-radius: 8px;
        padding: 4px;
    }}
    """
