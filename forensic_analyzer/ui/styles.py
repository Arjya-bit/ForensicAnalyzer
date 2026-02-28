"""
UI Style configuration for the ForensicAnalyzer dark theme.
"""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk

from forensic_analyzer.core.constants import (
    DARK_BG, DARK_FG, DARK_ACCENT, DARK_SUCCESS, DARK_WARNING, DARK_ERROR,
    DARK_SURFACE, DARK_SURFACE2, DARK_OVERLAY, DARK_SUBTEXT, DARK_ENTRY_BG,
    DARK_TREEVIEW_BG, DARK_TREEVIEW_SEL,
)


def setup_styles(root: tk.Tk) -> None:
    """Configure ttk styles for the dark forensic theme."""
    style = ttk.Style(root)
    style.theme_use("clam")

    style.configure(".", background=DARK_BG, foreground=DARK_FG, fieldbackground=DARK_ENTRY_BG)
    style.configure("TFrame", background=DARK_BG)
    style.configure("TLabel", background=DARK_BG, foreground=DARK_FG, font=("Segoe UI", 10))
    style.configure("Title.TLabel", background=DARK_BG, foreground=DARK_ACCENT, font=("Segoe UI", 14, "bold"))
    style.configure("Subtitle.TLabel", background=DARK_BG, foreground=DARK_SUBTEXT, font=("Segoe UI", 9))
    style.configure("Status.TLabel", background=DARK_SURFACE, foreground=DARK_FG, font=("Segoe UI", 10), padding=6)
    style.configure("Stat.TLabel", background=DARK_SURFACE, foreground=DARK_SUCCESS, font=("Segoe UI", 12, "bold"))
    style.configure("StatLabel.TLabel", background=DARK_SURFACE, foreground=DARK_SUBTEXT, font=("Segoe UI", 9))
    style.configure("Category.TLabel", background=DARK_BG, foreground=DARK_WARNING, font=("Segoe UI", 10, "bold"))

    style.configure("TEntry", fieldbackground=DARK_ENTRY_BG, foreground=DARK_FG, insertcolor=DARK_FG)

    style.configure("TButton", background=DARK_SURFACE2, foreground=DARK_FG, font=("Segoe UI", 10), padding=6)
    style.map("TButton",
              background=[("active", DARK_OVERLAY), ("disabled", DARK_SURFACE)],
              foreground=[("disabled", DARK_OVERLAY)])
    style.configure("Accent.TButton", background=DARK_ACCENT, foreground=DARK_BG, font=("Segoe UI", 10, "bold"))
    style.map("Accent.TButton", background=[("active", "#74c7ec"), ("disabled", DARK_SURFACE)])
    style.configure("Danger.TButton", background=DARK_ERROR, foreground=DARK_BG, font=("Segoe UI", 10, "bold"))
    style.map("Danger.TButton", background=[("active", "#eba0ac"), ("disabled", DARK_SURFACE)])

    style.configure("TLabelframe", background=DARK_BG, foreground=DARK_ACCENT, font=("Segoe UI", 10, "bold"))
    style.configure("TLabelframe.Label", background=DARK_BG, foreground=DARK_ACCENT, font=("Segoe UI", 10, "bold"))

    style.configure("TCheckbutton", background=DARK_BG, foreground=DARK_FG, font=("Segoe UI", 9))
    style.map("TCheckbutton", background=[("active", DARK_BG)])
    style.configure("TRadiobutton", background=DARK_BG, foreground=DARK_FG, font=("Segoe UI", 9))
    style.map("TRadiobutton", background=[("active", DARK_BG)])

    style.configure("TCombobox", fieldbackground=DARK_ENTRY_BG, foreground=DARK_FG, selectbackground=DARK_ACCENT)

    style.configure("TNotebook", background=DARK_BG)
    style.configure("TNotebook.Tab", background=DARK_SURFACE, foreground=DARK_FG, padding=[12, 6], font=("Segoe UI", 10))
    style.map("TNotebook.Tab",
              background=[("selected", DARK_ACCENT)],
              foreground=[("selected", DARK_BG)])

    style.configure("Horizontal.TProgressbar", background=DARK_ACCENT, troughcolor=DARK_SURFACE, thickness=20)
    style.configure("TScale", background=DARK_BG, troughcolor=DARK_SURFACE2)

    style.configure("Treeview",
                     background=DARK_TREEVIEW_BG, foreground=DARK_FG,
                     fieldbackground=DARK_TREEVIEW_BG, rowheight=28,
                     font=("Segoe UI", 9))
    style.configure("Treeview.Heading",
                     background=DARK_SURFACE2, foreground=DARK_ACCENT,
                     font=("Segoe UI", 9, "bold"))
    style.map("Treeview",
              background=[("selected", DARK_TREEVIEW_SEL)],
              foreground=[("selected", DARK_FG)])
