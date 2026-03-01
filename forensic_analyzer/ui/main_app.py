"""
ForensicAnalyzer Main Application UI.

Modern dark-themed Tkinter interface integrating all forensic modules.
"""

from __future__ import annotations

import datetime
import json
import math
import os
import queue
import subprocess
import sys
import threading
import time
from collections import Counter
from pathlib import Path

import tkinter as tk
from tkinter import filedialog, messagebox, ttk

import numpy as np

from forensic_analyzer.core.constants import (
    VERSION, APP_TITLE, DARK_BG, DARK_FG, DARK_ACCENT, DARK_SUCCESS,
    DARK_WARNING, DARK_ERROR, DARK_SURFACE, DARK_SURFACE2, DARK_OVERLAY,
    DARK_SUBTEXT, DARK_ENTRY_BG, DARK_TREEVIEW_BG, DARK_PURPLE, DARK_PEACH,
    HEATMAP_LOW, HEATMAP_MEDIUM, HEATMAP_HIGH, HEATMAP_CRITICAL,
    DISKMAP_UNSCANNED, DISKMAP_KNOWN_SIG, DISKMAP_SLACK, DISKMAP_ANOMALY,
    DISKMAP_ZERO, DEFAULT_ENTROPY_THRESHOLD, DEFAULT_ENTROPY_BLOCK_SIZE,
    FileSignature, SIGNATURES, SUSPICION_CRITICAL_THRESHOLD,
)
from forensic_analyzer.core.entropy_engine import (
    EntropyScanner, EntropyScanResult, BlockResult,
    compute_entropy_np, compute_byte_frequency,
)
from forensic_analyzer.core.file_carver import FileCarver, RecoveryRecord
from forensic_analyzer.core.correlation_engine import (
    CorrelationEngine, CorrelationResult,
)
from forensic_analyzer.parsers.mft_parser import MFTParser, MFTEntry
from forensic_analyzer.parsers.usn_parser import USNParser, USNRecord, JournalGap
from forensic_analyzer.utils.disk_utils import (
    format_size, get_source_size, normalize_device_path,
    build_permission_help, detect_usb_devices, USBDevice,
    detect_drive_type, DriveType, extract_region,
)
from forensic_analyzer.utils.forensic_ops import (
    enable_network_quarantine, disable_network_quarantine,
    enable_write_protection,
)
from forensic_analyzer.utils.reporting import (
    export_recovery_csv, export_findings_csv,
    generate_forensic_html_report,
)
from forensic_analyzer.ui.styles import setup_styles

try:
    import matplotlib
    matplotlib.use("Agg")
    from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
    from matplotlib.figure import Figure
    HAS_MATPLOTLIB = True
except ImportError:
    HAS_MATPLOTLIB = False


def hex_dump(data: bytes, offset: int = 0, width: int = 16, max_lines: int = 64) -> str:
    lines = []
    for i in range(0, min(len(data), width * max_lines), width):
        addr = offset + i
        hp = " ".join(f"{b:02X}" for b in data[i:i + width])
        ap = "".join(chr(b) if 32 <= b < 127 else "." for b in data[i:i + width])
        lines.append(f"{addr:08X}  {hp:<{width * 3 - 1}}  |{ap}|")
    return "\n".join(lines)


class ForensicAnalyzerApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title(APP_TITLE)
        self.geometry("1360x900")
        self.minsize(1100, 750)
        self.configure(bg=DARK_BG)

        self.source_var = tk.StringVar()
        self.output_var = tk.StringVar(value=str(Path.cwd() / "recovered_files"))
        self.chunk_size_var = tk.StringVar(value="4")
        self.usb_choice_var = tk.StringVar()
        self.status_var = tk.StringVar(value="Ready")
        self.search_var = tk.StringVar()
        self.scan_mode_var = tk.StringVar(value="standard")
        self.entropy_threshold_var = tk.DoubleVar(value=DEFAULT_ENTROPY_THRESHOLD)
        self.block_size_var = tk.StringVar(value=str(DEFAULT_ENTROPY_BLOCK_SIZE))

        default_sigs = {
            "jpeg", "png", "gif", "bmp", "pdf", "zip", "docx", "xlsx",
            "pptx", "mp3", "mp3_id3", "mp4", "wav", "avi", "sqlite",
        }
        self.signature_vars: dict[str, tk.BooleanVar] = {
            sig.key: tk.BooleanVar(value=(sig.key in default_sigs)) for sig in SIGNATURES
        }

        self.worker_thread: threading.Thread | None = None
        self.stop_event = threading.Event()
        self.event_queue: queue.Queue = queue.Queue()
        self.running = False
        self.usb_devices: list[USBDevice] = []
        self.usb_label_to_path: dict[str, str] = {}
        self.last_usb_paths: tuple[str, ...] = ()
        self.records: list[RecoveryRecord] = []
        self.scan_start_time: float = 0.0
        self.entropy_result: EntropyScanResult | None = None
        self.correlation_result: CorrelationResult | None = None
        self.mft_entries: list[MFTEntry] = []
        self.usn_records: list[USNRecord] = []
        self.journal_gaps: list[JournalGap] = []
        self.drive_type: DriveType | None = None
        self.quarantine_active = False
        self._diskmap_cells: list[tuple] = []
        self._selected_diskmap_block: BlockResult | None = None

        setup_styles(self)
        self._build_ui()
        self.after(500, lambda: self._refresh_usb(False))
        self.after(6000, self._schedule_usb)
        self.search_var.trace_add("write", lambda *_: self._filter_results())

    # ═══════════════════════════════════════════════════════════════
    #  BUILD UI
    # ═══════════════════════════════════════════════════════════════

    def _build_ui(self) -> None:
        self.columnconfigure(0, weight=1)
        # Row 7 = notebook gets ALL remaining vertical space
        self.rowconfigure(7, weight=1)

        # ── ROW 0: Title bar ─────────────────────────────────────
        tf = ttk.Frame(self)
        tf.grid(row=0, column=0, sticky="ew", padx=16, pady=(10, 0))
        ttk.Label(tf, text="ForensicAnalyzer", style="Title.TLabel").pack(side="left")
        ttk.Label(tf, text=f"v{VERSION} — Entropy-Mapping & File Recovery",
                  style="Subtitle.TLabel").pack(side="left", padx=(12, 0), pady=(4, 0))
        self.quarantine_btn = ttk.Button(tf, text="Lockdown Mode", style="Danger.TButton",
                                          command=self._toggle_quarantine)
        self.quarantine_btn.pack(side="right", padx=4)
        ttk.Button(tf, text="Write-Block", command=self._toggle_write_block).pack(side="right", padx=4)

        # ── ROW 1: Source / Output / USB ─────────────────────────
        sf = ttk.LabelFrame(self, text="  Source & Output  ")
        sf.grid(row=1, column=0, sticky="ew", padx=16, pady=(8, 2))
        sf.columnconfigure(1, weight=1)
        ttk.Label(sf, text="Source:").grid(row=0, column=0, sticky="w", padx=8, pady=3)
        ttk.Entry(sf, textvariable=self.source_var).grid(row=0, column=1, sticky="ew", padx=4, pady=3)
        ttk.Button(sf, text="Browse", command=self._browse_source).grid(row=0, column=2, padx=4, pady=3)
        ttk.Label(sf, text="Output:").grid(row=1, column=0, sticky="w", padx=8, pady=3)
        ttk.Entry(sf, textvariable=self.output_var).grid(row=1, column=1, sticky="ew", padx=4, pady=3)
        ttk.Button(sf, text="Browse", command=self._browse_output).grid(row=1, column=2, padx=4, pady=3)
        ttk.Label(sf, text="USB:").grid(row=2, column=0, sticky="w", padx=8, pady=3)
        self.usb_combo = ttk.Combobox(sf, textvariable=self.usb_choice_var, state="readonly", values=[])
        self.usb_combo.grid(row=2, column=1, sticky="ew", padx=4, pady=3)
        self.usb_combo.bind("<<ComboboxSelected>>", self._on_usb_sel)
        bf = ttk.Frame(sf)
        bf.grid(row=2, column=2, padx=4, pady=3)
        ttk.Button(bf, text="Refresh", command=lambda: self._refresh_usb(True)).pack(side="left", padx=(0, 4))
        self.use_usb_btn = ttk.Button(bf, text="Use USB", command=self._use_usb, state="disabled")
        self.use_usb_btn.pack(side="left")

        # ── ROW 2: Options (scan mode, threshold slider, file types) ──
        of = ttk.LabelFrame(self, text="  Recovery & Entropy Options  ")
        of.grid(row=2, column=0, sticky="ew", padx=16, pady=2)
        of.columnconfigure(1, weight=1)

        mf = ttk.Frame(of)
        mf.grid(row=0, column=0, columnspan=3, sticky="w", padx=8, pady=(4, 2))
        ttk.Label(mf, text="Scan Mode:").pack(side="left", padx=(0, 6))
        for v, l in [("quick", "Quick"), ("standard", "Standard"), ("deep", "Deep")]:
            ttk.Radiobutton(mf, text=l, variable=self.scan_mode_var, value=v,
                            command=self._apply_mode).pack(side="left", padx=(0, 12))
        ttk.Label(mf, text="Chunk(MB):").pack(side="left", padx=(20, 4))
        ttk.Entry(mf, width=5, textvariable=self.chunk_size_var).pack(side="left")
        ttk.Label(mf, text="Block:").pack(side="left", padx=(16, 4))
        ttk.Entry(mf, width=8, textvariable=self.block_size_var).pack(side="left")

        sl = ttk.Frame(of)
        sl.grid(row=1, column=0, columnspan=3, sticky="ew", padx=8, pady=2)
        ttk.Label(sl, text="Entropy Threshold:").pack(side="left", padx=(0, 6))
        ttk.Scale(sl, from_=7.0, to=8.0, variable=self.entropy_threshold_var,
                  orient="horizontal", length=300,
                  command=lambda v: self.threshold_lbl.configure(text=f"{self.entropy_threshold_var.get():.2f}")
                  ).pack(side="left", padx=(0, 8))
        self.threshold_lbl = ttk.Label(sl, text=f"{DEFAULT_ENTROPY_THRESHOLD:.2f}")
        self.threshold_lbl.pack(side="left")

        tpf = ttk.Frame(of)
        tpf.grid(row=2, column=0, columnspan=3, sticky="ew", padx=8, pady=(2, 2))
        cats: dict[str, list] = {}
        for sig in SIGNATURES:
            cats.setdefault(sig.category, []).append(sig)
        col = 0
        for cat, sigs in cats.items():
            cf = ttk.Frame(tpf)
            cf.grid(row=0, column=col, sticky="nw", padx=(0, 16))
            ttk.Label(cf, text=cat.upper(), style="Category.TLabel").pack(anchor="w")
            for sig in sigs:
                ttk.Checkbutton(cf, text=f"{sig.extension.upper()}", variable=self.signature_vars[sig.key]).pack(anchor="w", padx=(8, 0))
            col += 1
        btf = ttk.Frame(of)
        btf.grid(row=3, column=0, columnspan=3, sticky="w", padx=8, pady=(0, 4))
        ttk.Button(btf, text="Select All", command=lambda: [v.set(True) for v in self.signature_vars.values()]).pack(side="left", padx=(0, 6))
        ttk.Button(btf, text="Deselect All", command=lambda: [v.set(False) for v in self.signature_vars.values()]).pack(side="left")

        # ── ROW 3: Action buttons ────────────────────────────────
        af = ttk.Frame(self)
        af.grid(row=3, column=0, sticky="ew", padx=16, pady=(6, 0))
        self.start_btn = ttk.Button(af, text="Start Recovery", style="Accent.TButton", command=self._start_recovery)
        self.start_btn.pack(side="left", padx=(0, 4))
        self.entropy_btn = ttk.Button(af, text="Entropy Scan", style="Accent.TButton", command=self._start_entropy_scan)
        self.entropy_btn.pack(side="left", padx=(0, 4))
        self.stop_btn = ttk.Button(af, text="Stop", style="Danger.TButton", command=self._stop_scan, state="disabled")
        self.stop_btn.pack(side="left", padx=(0, 4))
        ttk.Button(af, text="Clear", command=self._clear_results).pack(side="left", padx=(0, 4))
        ttk.Button(af, text="Open Output", command=self._open_output).pack(side="left", padx=(0, 4))
        ttk.Button(af, text="Export Report", command=self._export_report).pack(side="left", padx=(0, 4))
        ttk.Button(af, text="Save Session", command=self._save_session).pack(side="left", padx=(0, 4))
        ttk.Button(af, text="Load Session", command=self._load_session).pack(side="left", padx=(0, 4))
        ttk.Button(af, text="Load MFT", command=self._load_mft).pack(side="right", padx=(4, 0))
        ttk.Button(af, text="Load USN", command=self._load_usn).pack(side="right", padx=(4, 0))
        ttk.Button(af, text="Correlate", command=self._run_correlation).pack(side="right", padx=(4, 0))

        # ── ROW 4: Progress bar ──────────────────────────────────
        pf = ttk.Frame(self)
        pf.grid(row=4, column=0, sticky="ew", padx=16, pady=(4, 0))
        pf.columnconfigure(0, weight=1)
        self.progress = ttk.Progressbar(pf, mode="determinate")
        self.progress.grid(row=0, column=0, sticky="ew")

        # ── ROW 5: Stats dashboard ───────────────────────────────
        self.stats_frame = ttk.Frame(self)
        self.stats_frame.grid(row=5, column=0, sticky="ew", padx=16, pady=(4, 0))
        stat_names = ["Files Recovered", "Total Size", "Scan Time", "Images",
                      "Documents", "Media", "Anomaly Regions", "Suspicion Score"]
        self.stat_labels: dict[str, tk.Label] = {}
        for i, name in enumerate(stat_names):
            self.stats_frame.columnconfigure(i, weight=1)
            inner = tk.Frame(self.stats_frame, bg=DARK_SURFACE, padx=8, pady=4)
            inner.grid(row=0, column=i, sticky="ew", padx=(0 if i == 0 else 3, 0))
            vl = tk.Label(inner, text="0", bg=DARK_SURFACE, fg=DARK_SUCCESS,
                          font=("Segoe UI", 12, "bold"))
            vl.pack()
            tk.Label(inner, text=name, bg=DARK_SURFACE, fg=DARK_SUBTEXT,
                     font=("Segoe UI", 8)).pack()
            self.stat_labels[name] = vl

        # ── ROW 6: Status bar ────────────────────────────────────
        stf = ttk.Frame(self)
        stf.grid(row=6, column=0, sticky="ew", padx=16, pady=(4, 0))
        ttk.Label(stf, textvariable=self.status_var, style="Status.TLabel").pack(fill="x")

        # ── ROW 7: Notebook (gets all remaining space) ───────────
        nb = ttk.Notebook(self)
        nb.grid(row=7, column=0, sticky="nsew", padx=16, pady=(6, 8))
        self._build_results_tab(nb)
        self._build_heatmap_tab(nb)
        self._build_entropy_graph_tab(nb)
        self._build_diskmap_tab(nb)
        self._build_hex_tab(nb)
        self._build_bfd_tab(nb)
        self._build_findings_tab(nb)
        self._build_timeline_tab(nb)
        self._build_log_tab(nb)

    # ── Tab builders ─────────────────────────────────────────────

    def _make_tab_header(self, parent, icon, title, description):
        """Create a consistent header bar for each tab with icon, title, and description."""
        hdr = tk.Frame(parent, bg=DARK_SURFACE, padx=12, pady=8)
        hdr.columnconfigure(1, weight=1)
        tk.Label(hdr, text=icon, bg=DARK_SURFACE, fg=DARK_ACCENT,
                 font=("Segoe UI", 14)).grid(row=0, column=0, rowspan=2, padx=(0, 10), sticky="n")
        tk.Label(hdr, text=title, bg=DARK_SURFACE, fg=DARK_FG,
                 font=("Segoe UI", 11, "bold"), anchor="w").grid(row=0, column=1, sticky="w")
        tk.Label(hdr, text=description, bg=DARK_SURFACE, fg=DARK_SUBTEXT,
                 font=("Segoe UI", 9), anchor="w").grid(row=1, column=1, sticky="w")
        return hdr

    def _build_results_tab(self, nb):
        f = ttk.Frame(nb); nb.add(f, text="  Results  ")
        f.columnconfigure(0, weight=1); f.rowconfigure(2, weight=1)
        hdr = self._make_tab_header(f, "\u2691", "Recovery Results",
            "Recovered files from carving scan. Click a row to inspect in Hex Viewer and Byte Frequency tabs.")
        hdr.grid(row=0, column=0, columnspan=2, sticky="ew", padx=4, pady=(4, 2))
        sf = ttk.Frame(f); sf.grid(row=1, column=0, sticky="ew", padx=4, pady=(4, 2))
        ttk.Label(sf, text="Filter:").pack(side="left", padx=4)
        ttk.Entry(sf, textvariable=self.search_var, width=40).pack(side="left")
        self.results_count_var = tk.StringVar(value="0 files")
        tk.Label(sf, textvariable=self.results_count_var, bg=DARK_BG, fg=DARK_SUBTEXT,
                 font=("Segoe UI", 9)).pack(side="right", padx=8)
        cols = ("index", "name", "type", "category", "offset", "size", "entropy", "sha256")
        self.tree = ttk.Treeview(f, columns=cols, show="headings", selectmode="browse")
        for c, t, w in [("index","#",50),("name","Filename",200),("type","Type",140),
                         ("category","Category",80),("offset","Offset",110),("size","Size",80),
                         ("entropy","Entropy",65),("sha256","SHA-256",180)]:
            self.tree.heading(c, text=t, command=lambda x=c: self._sort_tree(x))
            self.tree.column(c, width=w)
        self.tree.grid(row=2, column=0, sticky="nsew", padx=4, pady=2)
        self.tree.bind("<<TreeviewSelect>>", self._on_result_select)
        sy = ttk.Scrollbar(f, orient="vertical", command=self.tree.yview)
        sy.grid(row=2, column=1, sticky="ns"); self.tree.configure(yscrollcommand=sy.set)

    def _build_heatmap_tab(self, nb):
        f = ttk.Frame(nb); nb.add(f, text="  Entropy Heatmap  ")
        f.columnconfigure(0, weight=1); f.rowconfigure(1, weight=1)
        hdr = self._make_tab_header(f, "\u2593", "Entropy Heatmap (Histogram)",
            "Distribution of entropy values across disk blocks. "
            "Green = low entropy (text/empty), Blue = medium (structured data), "
            "Yellow = compressed, Red = encrypted/random (above threshold).")
        hdr.grid(row=0, column=0, columnspan=2, sticky="ew", padx=4, pady=(4, 2))
        if HAS_MATPLOTLIB:
            self.heatmap_fig = Figure(figsize=(10, 4), dpi=100, facecolor=DARK_BG)
            self.heatmap_ax = self.heatmap_fig.add_subplot(111)
            self.heatmap_ax.set_facecolor(DARK_ENTRY_BG)
            self.heatmap_canvas_widget = FigureCanvasTkAgg(self.heatmap_fig, master=f)
            self.heatmap_canvas_widget.get_tk_widget().grid(row=1, column=0, sticky="nsew", padx=4, pady=4)
            # Stats bar below histogram
            self.heatmap_stats_var = tk.StringVar(value="Run an entropy scan to view the histogram.")
            tk.Label(f, textvariable=self.heatmap_stats_var, bg=DARK_SURFACE, fg=DARK_FG,
                     font=("Consolas", 9), padx=8, pady=4, anchor="w").grid(
                row=2, column=0, sticky="ew", padx=4, pady=(0, 4))
        else:
            self.heatmap_canvas = tk.Canvas(f, bg=DARK_BG, highlightthickness=0)
            self.heatmap_canvas.grid(row=1, column=0, sticky="nsew", padx=4, pady=4)
            tk.Label(f, text="Install matplotlib for histogram heatmap", bg=DARK_BG,
                     fg=DARK_WARNING).grid(row=2, column=0)

    def _build_entropy_graph_tab(self, nb):
        f = ttk.Frame(nb); nb.add(f, text="  Entropy Graph  ")
        f.columnconfigure(0, weight=1); f.rowconfigure(1, weight=1)
        hdr = self._make_tab_header(f, "\u2248", "Entropy Graph",
            "Shannon entropy plotted per block across the entire source. "
            "The red dashed line shows the detection threshold. "
            "Red-shaded regions indicate potential encryption or high-entropy anomalies.")
        hdr.grid(row=0, column=0, columnspan=2, sticky="ew", padx=4, pady=(4, 2))
        if HAS_MATPLOTLIB:
            self.entropy_fig = Figure(figsize=(10, 3), dpi=100, facecolor=DARK_BG)
            self.entropy_ax = self.entropy_fig.add_subplot(111)
            self.entropy_ax.set_facecolor(DARK_ENTRY_BG)
            self.entropy_canvas_widget = FigureCanvasTkAgg(self.entropy_fig, master=f)
            self.entropy_canvas_widget.get_tk_widget().grid(row=1, column=0, sticky="nsew", padx=4, pady=4)
            self.entropy_graph_stats_var = tk.StringVar(value="Run an entropy scan to view the graph.")
            tk.Label(f, textvariable=self.entropy_graph_stats_var, bg=DARK_SURFACE, fg=DARK_FG,
                     font=("Consolas", 9), padx=8, pady=4, anchor="w").grid(
                row=2, column=0, sticky="ew", padx=4, pady=(0, 4))
        else:
            tk.Label(f, text="Install matplotlib for entropy graphs", bg=DARK_BG, fg=DARK_WARNING).grid(row=1, column=0)

    def _build_diskmap_tab(self, nb):
        f = ttk.Frame(nb); nb.add(f, text="  Disk Map  ")
        f.columnconfigure(0, weight=1); f.rowconfigure(1, weight=1)
        hdr = self._make_tab_header(f, "\u2592", "Disk Map",
            "Visual block-level map of the source device. Each cell represents one scanned block. "
            "Click any cell to inspect its raw bytes in the Hex Viewer tab.")
        hdr.grid(row=0, column=0, columnspan=2, sticky="ew", padx=4, pady=(4, 2))
        self.diskmap_canvas = tk.Canvas(f, bg=DARK_BG, highlightthickness=0)
        self.diskmap_canvas.grid(row=1, column=0, sticky="nsew", padx=4, pady=4)
        self.diskmap_canvas.bind("<Configure>", lambda e: self._draw_diskmap())
        self.diskmap_canvas.bind("<Button-1>", self._on_diskmap_click)
        lf = tk.Frame(f, bg=DARK_SURFACE, padx=8, pady=6)
        lf.grid(row=2, column=0, sticky="ew", padx=4, pady=(0, 4))
        for color, label in [(DISKMAP_UNSCANNED, "Unscanned"), (DISKMAP_KNOWN_SIG, "Known File Signature"),
                              (DISKMAP_ZERO, "Zero-filled"), (DISKMAP_SLACK, "Wipe Pattern Detected"),
                              (DISKMAP_ANOMALY, "High-Entropy Anomaly")]:
            tk.Label(lf, text="\u2588\u2588", bg=DARK_SURFACE, fg=color,
                     font=("Consolas", 10)).pack(side="left", padx=(4, 1))
            tk.Label(lf, text=label, bg=DARK_SURFACE, fg=DARK_FG,
                     font=("Segoe UI", 9)).pack(side="left", padx=(0, 12))
        ttk.Button(lf, text="Extract Region", command=self._extract_region).pack(side="right")
        self.diskmap_info_var = tk.StringVar(value="")
        tk.Label(lf, textvariable=self.diskmap_info_var, bg=DARK_SURFACE, fg=DARK_ACCENT,
                 font=("Consolas", 9)).pack(side="right", padx=8)

    def _build_hex_tab(self, nb):
        f = ttk.Frame(nb); nb.add(f, text="  Hex Viewer  ")
        f.columnconfigure(0, weight=1); f.rowconfigure(2, weight=1)
        hdr = self._make_tab_header(f, "\u2590", "Hex Viewer",
            "Raw hexadecimal and ASCII view of file or disk region data. "
            "Non-zero bytes are highlighted in red. Select a file from the Results tab or click a block in the Disk Map.")
        hdr.grid(row=0, column=0, columnspan=2, sticky="ew", padx=4, pady=(4, 2))
        info_bar = tk.Frame(f, bg=DARK_SURFACE, padx=8, pady=4)
        info_bar.grid(row=1, column=0, columnspan=2, sticky="ew", padx=4, pady=(2, 2))
        self.hex_info_var = tk.StringVar(value="No data loaded  |  Select a file from Results tab or click a region in the Disk Map")
        tk.Label(info_bar, textvariable=self.hex_info_var, bg=DARK_SURFACE, fg=DARK_ACCENT,
                 font=("Consolas", 9), anchor="w").pack(fill="x")
        self.hex_text = tk.Text(f, wrap="none", state="disabled", bg=DARK_ENTRY_BG,
                                 fg="#a6e3a1", font=("Consolas", 10), padx=8, pady=8)
        self.hex_text.grid(row=2, column=0, sticky="nsew", padx=4, pady=2)
        self.hex_text.tag_configure("nonzero", foreground="#f38ba8", font=("Consolas", 10, "bold"))
        self.hex_text.tag_configure("header", foreground=DARK_ACCENT, font=("Consolas", 10, "bold"))
        sy = ttk.Scrollbar(f, orient="vertical", command=self.hex_text.yview)
        sy.grid(row=2, column=1, sticky="ns"); self.hex_text.configure(yscrollcommand=sy.set)

    def _build_bfd_tab(self, nb):
        f = ttk.Frame(nb); nb.add(f, text="  Byte Frequency  ")
        f.columnconfigure(0, weight=1); f.rowconfigure(1, weight=1)
        hdr = self._make_tab_header(f, "\u2587", "Byte Frequency Distribution (BFD)",
            "Frequency of each byte value (0x00-0xFF) in the selected file. "
            "A flat/uniform distribution suggests encryption or compression. "
            "Spikes at specific values indicate structured or text data.")
        hdr.grid(row=0, column=0, columnspan=2, sticky="ew", padx=4, pady=(4, 2))
        if HAS_MATPLOTLIB:
            self.bfd_fig = Figure(figsize=(10, 3), dpi=100, facecolor=DARK_BG)
            self.bfd_ax = self.bfd_fig.add_subplot(111)
            self.bfd_ax.set_facecolor(DARK_ENTRY_BG)
            self.bfd_canvas_widget = FigureCanvasTkAgg(self.bfd_fig, master=f)
            self.bfd_canvas_widget.get_tk_widget().grid(row=1, column=0, sticky="nsew", padx=4, pady=4)
            self.bfd_stats_var = tk.StringVar(value="Select a file from the Results tab to view byte frequency.")
            tk.Label(f, textvariable=self.bfd_stats_var, bg=DARK_SURFACE, fg=DARK_FG,
                     font=("Consolas", 9), padx=8, pady=4, anchor="w").grid(
                row=2, column=0, sticky="ew", padx=4, pady=(0, 4))
        else:
            tk.Label(f, text="Install matplotlib for BFD charts", bg=DARK_BG, fg=DARK_WARNING).grid(row=1, column=0)

    def _build_findings_tab(self, nb):
        f = ttk.Frame(nb); nb.add(f, text="  Findings  ")
        f.columnconfigure(0, weight=1); f.rowconfigure(2, weight=1)
        hdr = self._make_tab_header(f, "\u26A0", "Forensic Findings",
            "Suspicious activities and anti-forensic indicators detected by the correlation engine. "
            "Severity: CRITICAL (confirmed anti-forensic), HIGH, MEDIUM, LOW. "
            "Load MFT/USN artifacts and run Correlate for deeper analysis.")
        hdr.grid(row=0, column=0, columnspan=2, sticky="ew", padx=4, pady=(4, 2))
        # Summary stats bar
        summary = tk.Frame(f, bg=DARK_SURFACE, padx=8, pady=4)
        summary.grid(row=1, column=0, columnspan=2, sticky="ew", padx=4, pady=(2, 2))
        self.findings_summary_var = tk.StringVar(value="No findings yet  |  Run scans and then Correlate to generate findings")
        tk.Label(summary, textvariable=self.findings_summary_var, bg=DARK_SURFACE, fg=DARK_ACCENT,
                 font=("Consolas", 9), anchor="w").pack(fill="x")
        cols = ("severity", "score", "category", "title", "offset", "size", "file")
        self.findings_tree = ttk.Treeview(f, columns=cols, show="headings", selectmode="browse")
        for c, t, w in [("severity","Severity",80),("score","Score",60),("category","Category",110),
                         ("title","Title",350),("offset","Offset",110),("size","Size",90),("file","Related File",200)]:
            self.findings_tree.heading(c, text=t); self.findings_tree.column(c, width=w)
        self.findings_tree.grid(row=2, column=0, sticky="nsew", padx=4, pady=4)
        sy = ttk.Scrollbar(f, orient="vertical", command=self.findings_tree.yview)
        sy.grid(row=2, column=1, sticky="ns"); self.findings_tree.configure(yscrollcommand=sy.set)
        for tag, clr in [("CRITICAL",DARK_ERROR),("HIGH",DARK_PEACH),("MEDIUM",DARK_WARNING),("LOW",DARK_SUBTEXT)]:
            self.findings_tree.tag_configure(tag, foreground=clr)

    def _build_timeline_tab(self, nb):
        f = ttk.Frame(nb); nb.add(f, text="  Timeline  ")
        f.columnconfigure(0, weight=1); f.rowconfigure(2, weight=1)
        hdr = self._make_tab_header(f, "\u23F1", "Forensic Timeline",
            "Chronological sequence of events correlated from entropy anomalies, MFT timestamps, "
            "and USN journal records. Events are color-coded by severity.")
        hdr.grid(row=0, column=0, columnspan=2, sticky="ew", padx=4, pady=(4, 2))
        summary = tk.Frame(f, bg=DARK_SURFACE, padx=8, pady=4)
        summary.grid(row=1, column=0, columnspan=2, sticky="ew", padx=4, pady=(2, 2))
        self.timeline_summary_var = tk.StringVar(value="No events yet  |  Run scans, load MFT/USN artifacts, and Correlate to build the timeline")
        tk.Label(summary, textvariable=self.timeline_summary_var, bg=DARK_SURFACE, fg=DARK_ACCENT,
                 font=("Consolas", 9), anchor="w").pack(fill="x")
        cols = ("timestamp", "type", "description", "file", "offset")
        self.timeline_tree = ttk.Treeview(f, columns=cols, show="headings", selectmode="browse")
        for c, t, w in [("timestamp","Timestamp",160),("type","Type",130),
                         ("description","Description",400),("file","File",180),("offset","Offset",110)]:
            self.timeline_tree.heading(c, text=t); self.timeline_tree.column(c, width=w)
        self.timeline_tree.grid(row=2, column=0, sticky="nsew", padx=4, pady=4)
        sy = ttk.Scrollbar(f, orient="vertical", command=self.timeline_tree.yview)
        sy.grid(row=2, column=1, sticky="ns"); self.timeline_tree.configure(yscrollcommand=sy.set)
        self.timeline_tree.tag_configure("critical", foreground=DARK_ERROR)
        self.timeline_tree.tag_configure("warning", foreground=DARK_WARNING)

    def _build_log_tab(self, nb):
        f = ttk.Frame(nb); nb.add(f, text="  Log  ")
        f.columnconfigure(0, weight=1); f.rowconfigure(1, weight=1)
        hdr = self._make_tab_header(f, "\u2263", "Activity Log",
            "Timestamped log of all scan operations, events, and status messages during this session.")
        hdr.grid(row=0, column=0, columnspan=2, sticky="ew", padx=4, pady=(4, 2))
        self.log_text = tk.Text(f, wrap="word", state="disabled", bg=DARK_ENTRY_BG,
                                 fg=DARK_FG, font=("Consolas", 10), padx=8, pady=8)
        self.log_text.grid(row=1, column=0, sticky="nsew", padx=4, pady=4)
        self.log_text.tag_configure("timestamp", foreground=DARK_ACCENT)
        self.log_text.tag_configure("separator", foreground=DARK_OVERLAY)
        sy = ttk.Scrollbar(f, orient="vertical", command=self.log_text.yview)
        sy.grid(row=1, column=1, sticky="ns"); self.log_text.configure(yscrollcommand=sy.set)

    # ═══════════════════════════════════════════════════════════════
    #  CALLBACKS
    # ═══════════════════════════════════════════════════════════════

    def _browse_source(self):
        s = filedialog.askopenfilename(title="Select source"); s and self.source_var.set(s)
    def _browse_output(self):
        s = filedialog.askdirectory(title="Select output"); s and self.output_var.set(s)
    def _on_usb_sel(self, _):
        p = self.usb_label_to_path.get(self.usb_choice_var.get().strip()); p and self.source_var.set(p)
    def _use_usb(self):
        p = self.usb_label_to_path.get(self.usb_choice_var.get().strip())
        if p: self.source_var.set(p); self._log(f"USB selected: {p}")
        else: messagebox.showwarning("No USB", "Select a USB device first.")

    def _schedule_usb(self):
        if self.winfo_exists(): self._refresh_usb(False); self.after(6000, self._schedule_usb)

    def _refresh_usb(self, manual):
        devs = detect_usb_devices(); self.usb_devices = devs; self.usb_label_to_path = {}
        labels = [d.display_label() for d in devs]
        for d, lbl in zip(devs, labels): self.usb_label_to_path[lbl] = d.path
        prev = self.usb_choice_var.get(); self.usb_combo.configure(values=labels)
        if labels:
            self.use_usb_btn.configure(state="normal")
            self.usb_choice_var.set(prev if prev in labels else labels[0])
        else:
            self.use_usb_btn.configure(state="disabled"); self.usb_choice_var.set("")
        if manual: self._log(f"USB refresh: {len(devs)} device(s)")

    def _apply_mode(self):
        m = self.scan_mode_var.get()
        q = {"jpeg","png","pdf","zip","docx","mp3","mp3_id3"}
        s = q | {"gif","bmp","xlsx","pptx","mp4","wav","avi","sqlite"}
        t = q if m == "quick" else s if m == "standard" else set(self.signature_vars)
        for k, v in self.signature_vars.items(): v.set(k in t)

    def _log(self, msg):
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        self.log_text.configure(state="normal")
        if msg.startswith("="):
            self.log_text.insert("end", f"[{ts}] {msg}\n", "separator")
        else:
            self.log_text.insert("end", f"[{ts}] ", "timestamp")
            self.log_text.insert("end", f"{msg}\n")
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def _update_stats(self):
        cc = Counter(r.category for r in self.records); ts = sum(r.size for r in self.records)
        el = time.time() - self.scan_start_time if self.scan_start_time else 0
        an = len(self.entropy_result.anomaly_regions) if self.entropy_result else 0
        sc = self.correlation_result.total_suspicion_score if self.correlation_result else 0
        for k, v in {"Files Recovered": str(len(self.records)), "Total Size": format_size(ts),
                      "Scan Time": f"{el:.1f}s", "Images": str(cc.get("image", 0)),
                      "Documents": str(cc.get("document", 0)), "Media": str(cc.get("media", 0)),
                      "Anomaly Regions": str(an), "Suspicion Score": str(sc)}.items():
            if k in self.stat_labels:
                fg = DARK_ERROR if k == "Suspicion Score" and sc >= SUSPICION_CRITICAL_THRESHOLD else DARK_SUCCESS
                self.stat_labels[k].configure(text=v, fg=fg)

    def _clear_results(self):
        if self.running: messagebox.showwarning("Running", "Stop first."); return
        for w in [self.tree, self.findings_tree, self.timeline_tree]:
            for r in w.get_children(): w.delete(r)
        for w in [self.log_text, self.hex_text]:
            w.configure(state="normal"); w.delete("1.0", "end"); w.configure(state="disabled")
        self.progress["value"] = 0; self.status_var.set("Ready"); self.records.clear()
        self.entropy_result = None; self.correlation_result = None
        self.mft_entries.clear(); self.usn_records.clear(); self.journal_gaps.clear()
        # Clear visualizations
        if HAS_MATPLOTLIB and hasattr(self, 'heatmap_ax'):
            self.heatmap_ax.clear(); self.heatmap_ax.set_facecolor(DARK_ENTRY_BG)
            self.heatmap_ax.text(0.5, 0.5, "Run an Entropy Scan to generate the histogram",
                color=DARK_SUBTEXT, fontsize=12, ha="center", va="center",
                transform=self.heatmap_ax.transAxes)
            self.heatmap_ax.set_xticks([]); self.heatmap_ax.set_yticks([])
            self.heatmap_fig.tight_layout(); self.heatmap_canvas_widget.draw()
            self.heatmap_stats_var.set("Run an entropy scan to view the histogram.")
        elif hasattr(self, 'heatmap_canvas'):
            self.heatmap_canvas.delete("all")
        self.diskmap_canvas.delete("all")
        # Reset summary texts
        self.results_count_var.set("0 files")
        self.findings_summary_var.set("No findings yet  |  Run scans and then Correlate to generate findings")
        self.timeline_summary_var.set("No events yet  |  Run scans, load MFT/USN artifacts, and Correlate to build the timeline")
        self.hex_info_var.set("No data loaded  |  Select a file from Results tab or click a region in the Disk Map")
        self.diskmap_info_var.set("")
        if HAS_MATPLOTLIB:
            if hasattr(self, 'entropy_graph_stats_var'):
                self.entropy_graph_stats_var.set("Run an entropy scan to view the graph.")
            if hasattr(self, 'bfd_stats_var'):
                self.bfd_stats_var.set("Select a file from the Results tab to view byte frequency.")
        self._update_stats()

    def _sort_tree(self, col):
        items = [(self.tree.set(k, col), k) for k in self.tree.get_children("")]
        try: items.sort(key=lambda t: int(t[0]) if t[0].isdigit() else t[0])
        except ValueError: items.sort(key=lambda t: t[0])
        for i, (_, k) in enumerate(items): self.tree.move(k, "", i)

    def _filter_results(self):
        q = self.search_var.get().strip().lower()
        for r in self.tree.get_children(): self.tree.delete(r)
        for r in self.records:
            if q and q not in f"{r.label} {r.extension} {r.sha256} {os.path.basename(r.output_path)}".lower(): continue
            self._insert_record(r)

    def _insert_record(self, r):
        self.tree.insert("", "end", values=(r.index, os.path.basename(r.output_path), r.label,
            r.category, f"0x{r.offset:012X}", format_size(r.size), f"{r.entropy:.2f}", r.sha256[:16]+"..."))
        self.results_count_var.set(f"{len(self.tree.get_children())} files")

    def _open_output(self):
        d = self.output_var.get().strip()
        if not d or not os.path.isdir(d): messagebox.showerror("Error", "Output folder not found."); return
        if os.name == "nt": os.startfile(d)
        elif sys.platform == "darwin": subprocess.run(["open", d], check=False)
        else: subprocess.run(["xdg-open", d], check=False)

    # ── Hex viewer ───────────────────────────────────────────────

    def _on_result_select(self, _):
        sel = self.tree.selection()
        if not sel: return
        vals = self.tree.item(sel[0], "values")
        if not vals or len(vals) < 2: return
        fn = vals[1]
        for r in self.records:
            if os.path.basename(r.output_path) == fn:
                self._show_hex_record(r); self._show_bfd_file(r.output_path); break

    def _show_hex_record(self, r):
        try:
            with open(r.output_path, "rb") as f: data = f.read(4096)
        except OSError: data = b""
        self.hex_info_var.set(f"{os.path.basename(r.output_path)} | {r.label} | {format_size(r.size)} | SHA:{r.sha256[:24]}...")
        self._render_hex(data, r.offset)

    def _show_hex_offset(self, offset, size=4096):
        src = self.source_var.get().strip()
        if not src or not os.path.exists(src): return
        try:
            with open(src, "rb") as f: f.seek(offset); data = f.read(size)
        except OSError: data = b""
        self.hex_info_var.set(f"Offset: 0x{offset:X} | {format_size(len(data))}")
        self._render_hex(data, offset)

    def _render_hex(self, data, offset):
        self.hex_text.configure(state="normal"); self.hex_text.delete("1.0", "end")
        w = 16
        # Column header
        hdr = "OFFSET    " + " ".join(f"{i:02X}" for i in range(w)) + "  |ASCII DECODE     |"
        self.hex_text.insert("end", hdr + "\n", "header")
        self.hex_text.insert("end", "\u2500" * len(hdr) + "\n", "header")
        for i in range(0, min(len(data), w * 128), w):
            a = offset + i; lb = data[i:i + w]
            self.hex_text.insert("end", f"{a:08X}  ")
            for b in lb:
                tag = "nonzero" if b != 0 else None
                self.hex_text.insert("end", f"{b:02X} ", tag if tag else ())
            if len(lb) < w: self.hex_text.insert("end", "   " * (w - len(lb)))
            ap = "".join(chr(b) if 32 <= b < 127 else "." for b in lb)
            self.hex_text.insert("end", f" |{ap}|\n")
        self.hex_text.configure(state="disabled")

    def _show_bfd_file(self, path):
        if not HAS_MATPLOTLIB: return
        try:
            with open(path, "rb") as f: data = f.read(65536)
        except OSError: return
        freq = compute_byte_frequency(data)
        self.bfd_ax.clear(); self.bfd_ax.set_facecolor(DARK_ENTRY_BG)

        # Color bars: highlight 0x00 and 0xFF, ASCII printable range in different color
        colors = []
        for i in range(256):
            if i == 0x00 or i == 0xFF:
                colors.append(DARK_WARNING)
            elif 32 <= i < 127:
                colors.append(DARK_SUCCESS)
            else:
                colors.append(DARK_ACCENT)
        self.bfd_ax.bar(range(256), freq, color=colors, width=1.0)

        # Add mean line
        mean_freq = sum(freq) / 256 if sum(freq) > 0 else 0
        self.bfd_ax.axhline(y=mean_freq, color=DARK_ERROR, linewidth=1, linestyle="--",
                             label=f"Mean ({mean_freq:.1f})", alpha=0.7)

        # Mark key byte value ranges
        self.bfd_ax.set_xlabel("Byte Value (0x00 - 0xFF)", color=DARK_FG, fontsize=10)
        self.bfd_ax.set_ylabel("Frequency (count)", color=DARK_FG, fontsize=10)
        self.bfd_ax.set_title("Byte Frequency Distribution", color=DARK_FG, fontsize=11, fontweight="bold")
        self.bfd_ax.set_xlim(-1, 257)
        self.bfd_ax.tick_params(colors=DARK_FG, labelsize=7)
        self.bfd_ax.grid(axis="y", color=DARK_OVERLAY, alpha=0.3, linewidth=0.5)
        self.bfd_ax.legend(facecolor=DARK_SURFACE, edgecolor=DARK_OVERLAY, labelcolor=DARK_FG, fontsize=8)
        self.bfd_fig.tight_layout(); self.bfd_canvas_widget.draw()

        # Update stats
        total_bytes = sum(freq)
        zero_pct = (freq[0] / total_bytes * 100) if total_bytes > 0 else 0
        ff_pct = (freq[255] / total_bytes * 100) if total_bytes > 0 else 0
        nonzero = sum(1 for f in freq if f > 0)
        max_byte = max(range(256), key=lambda i: freq[i])
        std_dev = (sum((f - mean_freq) ** 2 for f in freq) / 256) ** 0.5 if total_bytes > 0 else 0
        uniformity = "HIGH (likely encrypted)" if std_dev < mean_freq * 0.3 and nonzero > 200 else \
                     "MEDIUM (compressed)" if std_dev < mean_freq * 0.8 else "LOW (structured data)"
        self.bfd_stats_var.set(
            f"Bytes analyzed: {total_bytes}  |  "
            f"Unique values: {nonzero}/256  |  "
            f"0x00: {zero_pct:.1f}%  |  0xFF: {ff_pct:.1f}%  |  "
            f"Peak: 0x{max_byte:02X} ({freq[max_byte]})  |  "
            f"Uniformity: {uniformity}"
        )

    # ── Heatmap (Histogram) ─────────────────────────────────────

    def _draw_heatmap(self):
        if not HAS_MATPLOTLIB:
            if hasattr(self, 'heatmap_canvas'):
                self.heatmap_canvas.delete("all")
                if not self.entropy_result or not self.entropy_result.block_results:
                    self.heatmap_canvas.create_text(self.heatmap_canvas.winfo_width()//2,
                        self.heatmap_canvas.winfo_height()//2, text="Run Entropy Scan for heatmap",
                        fill=DARK_SUBTEXT, font=("Segoe UI", 12))
            return
        if not self.entropy_result or not self.entropy_result.block_results:
            self.heatmap_ax.clear(); self.heatmap_ax.set_facecolor(DARK_ENTRY_BG)
            self.heatmap_ax.text(0.5, 0.5, "Run an Entropy Scan to generate the histogram",
                color=DARK_SUBTEXT, fontsize=12, ha="center", va="center",
                transform=self.heatmap_ax.transAxes)
            self.heatmap_ax.set_xticks([]); self.heatmap_ax.set_yticks([])
            self.heatmap_fig.tight_layout(); self.heatmap_canvas_widget.draw(); return

        blocks = self.entropy_result.block_results
        entropies = [b.entropy for b in blocks]
        thr = self.entropy_threshold_var.get()

        self.heatmap_ax.clear(); self.heatmap_ax.set_facecolor(DARK_ENTRY_BG)

        # Create histogram bins from 0 to 8
        bins = np.linspace(0, 8.0, 41)  # 40 bins
        counts, edges, patches = self.heatmap_ax.hist(entropies, bins=bins, edgecolor=DARK_SURFACE, linewidth=0.5)

        # Color each bar based on entropy zone
        for patch, left_edge in zip(patches, edges[:-1]):
            mid = left_edge + (edges[1] - edges[0]) / 2
            if mid < 4.0:
                patch.set_facecolor(HEATMAP_LOW)
            elif mid < 7.0:
                patch.set_facecolor(HEATMAP_MEDIUM)
            elif mid < thr:
                patch.set_facecolor(HEATMAP_HIGH)
            else:
                patch.set_facecolor(HEATMAP_CRITICAL)

        # Add threshold line
        self.heatmap_ax.axvline(x=thr, color=DARK_ERROR, linewidth=1.5, linestyle="--",
                                 label=f"Threshold ({thr:.2f})")

        # Zone labels at top
        max_count = max(counts) if max(counts) > 0 else 1
        zone_labels = [
            (2.0, "Low\n(Text/Empty)", HEATMAP_LOW),
            (5.5, "Medium\n(Structured)", HEATMAP_MEDIUM),
            ((7.0 + thr) / 2, "Compressed", HEATMAP_HIGH),
            ((thr + 8.0) / 2, "Encrypted/\nRandom", HEATMAP_CRITICAL),
        ]
        for x, label, color in zone_labels:
            self.heatmap_ax.text(x, max_count * 0.92, label, color=color,
                fontsize=7, ha="center", va="top", fontweight="bold", alpha=0.85)

        self.heatmap_ax.set_xlabel("Entropy (bits per byte)", color=DARK_FG, fontsize=10)
        self.heatmap_ax.set_ylabel("Number of Blocks", color=DARK_FG, fontsize=10)
        self.heatmap_ax.set_title("Entropy Distribution Histogram", color=DARK_FG, fontsize=11, fontweight="bold")
        self.heatmap_ax.set_xlim(0, 8.2)
        self.heatmap_ax.tick_params(colors=DARK_FG, labelsize=8)
        self.heatmap_ax.legend(facecolor=DARK_SURFACE, edgecolor=DARK_OVERLAY, labelcolor=DARK_FG, fontsize=8)
        self.heatmap_ax.grid(axis="y", color=DARK_OVERLAY, alpha=0.3, linewidth=0.5)
        self.heatmap_fig.tight_layout(); self.heatmap_canvas_widget.draw()

        # Update stats text
        n = len(entropies)
        low = sum(1 for e in entropies if e < 4.0)
        med = sum(1 for e in entropies if 4.0 <= e < 7.0)
        high = sum(1 for e in entropies if 7.0 <= e < thr)
        crit = sum(1 for e in entropies if e >= thr)
        avg_e = sum(entropies) / n if n else 0
        self.heatmap_stats_var.set(
            f"Total: {n} blocks  |  "
            f"Low(<4): {low} ({100*low/n:.1f}%)  |  "
            f"Medium(4-7): {med} ({100*med/n:.1f}%)  |  "
            f"Compressed(7-{thr:.1f}): {high} ({100*high/n:.1f}%)  |  "
            f"Encrypted(>{thr:.1f}): {crit} ({100*crit/n:.1f}%)  |  "
            f"Avg: {avg_e:.2f}"
        )

    # ── Entropy graph ────────────────────────────────────────────

    def _draw_entropy_graph(self):
        if not HAS_MATPLOTLIB or not self.entropy_result: return
        blocks = self.entropy_result.block_results
        if not blocks: return
        offsets = [b.offset for b in blocks]; entropies = [b.entropy for b in blocks]
        thr = self.entropy_threshold_var.get()
        self.entropy_ax.clear(); self.entropy_ax.set_facecolor(DARK_ENTRY_BG)
        self.entropy_ax.plot(offsets, entropies, color=DARK_ACCENT, linewidth=0.5, alpha=0.8, label="Block Entropy")
        self.entropy_ax.axhline(y=thr, color=DARK_ERROR, linewidth=1.5, linestyle="--", label=f"Threshold ({thr:.2f})")
        self.entropy_ax.fill_between(offsets, entropies, thr, where=[e > thr for e in entropies],
                                      color=DARK_ERROR, alpha=0.3, label="Above threshold")
        # Add zone shading
        self.entropy_ax.axhspan(0, 4.0, alpha=0.04, color=HEATMAP_LOW)
        self.entropy_ax.axhspan(4.0, 7.0, alpha=0.04, color=HEATMAP_MEDIUM)
        self.entropy_ax.axhspan(7.0, thr, alpha=0.04, color=HEATMAP_HIGH)
        # Add horizontal grid
        self.entropy_ax.grid(axis="both", color=DARK_OVERLAY, alpha=0.2, linewidth=0.5)
        self.entropy_ax.set_xlabel("Offset (bytes)", color=DARK_FG, fontsize=10)
        self.entropy_ax.set_ylabel("Shannon Entropy (bits/byte)", color=DARK_FG, fontsize=10)
        self.entropy_ax.set_title("Entropy per Block across Source", color=DARK_FG, fontsize=11, fontweight="bold")
        self.entropy_ax.set_ylim(0, 8.5)
        self.entropy_ax.tick_params(colors=DARK_FG, labelsize=8)
        self.entropy_ax.legend(facecolor=DARK_SURFACE, edgecolor=DARK_OVERLAY, labelcolor=DARK_FG, fontsize=8, loc="upper right")
        self.entropy_fig.tight_layout(); self.entropy_canvas_widget.draw()

        # Update stats
        above = sum(1 for e in entropies if e >= thr)
        avg_e = sum(entropies) / len(entropies) if entropies else 0
        min_e = min(entropies) if entropies else 0
        max_e = max(entropies) if entropies else 0
        anomaly_ct = len(self.entropy_result.anomaly_regions)
        wipe_ct = len(self.entropy_result.wipe_regions)
        self.entropy_graph_stats_var.set(
            f"Blocks: {len(entropies)}  |  "
            f"Min: {min_e:.2f}  |  Max: {max_e:.2f}  |  Avg: {avg_e:.2f}  |  "
            f"Above threshold: {above}  |  Anomaly regions: {anomaly_ct}  |  Wipe regions: {wipe_ct}"
        )

    # ── Disk map ─────────────────────────────────────────────────

    def _draw_diskmap(self):
        self.diskmap_canvas.delete("all"); self._diskmap_cells = []
        if not self.entropy_result or not self.entropy_result.block_results:
            self.diskmap_canvas.create_text(self.diskmap_canvas.winfo_width()//2,
                self.diskmap_canvas.winfo_height()//2, text="Run Entropy Scan for disk map",
                fill=DARK_SUBTEXT, font=("Segoe UI", 12)); return
        cw, ch = self.diskmap_canvas.winfo_width(), self.diskmap_canvas.winfo_height()
        if cw < 10 or ch < 10: return
        blocks = self.entropy_result.block_results; n = len(blocks)
        cell = max(3, min(12, int(math.sqrt(cw * ch / max(n, 1)))))
        cols = max(1, cw // cell); thr = self.entropy_threshold_var.get()
        for i, block in enumerate(blocks):
            x, y = (i % cols) * cell, (i // cols) * cell
            if block.is_zero_filled: color = DISKMAP_ZERO
            elif block.wipe_pattern: color = DISKMAP_SLACK
            elif block.has_magic_bytes: color = DISKMAP_KNOWN_SIG
            elif block.entropy > thr and not block.has_magic_bytes: color = DISKMAP_ANOMALY
            else: color = DISKMAP_UNSCANNED
            self.diskmap_canvas.create_rectangle(x, y, x+cell, y+cell, fill=color, outline="")
            self._diskmap_cells.append((x, y, cell, cell, i))

    def _on_diskmap_click(self, event):
        if not self.entropy_result: return
        for x, y, w, h, idx in self._diskmap_cells:
            if x <= event.x <= x+w and y <= event.y <= y+h:
                if idx < len(self.entropy_result.block_results):
                    block = self.entropy_result.block_results[idx]
                    self._show_hex_offset(block.offset); self._selected_diskmap_block = block
                    # Update disk map info bar
                    status = "Zero-filled" if block.is_zero_filled else \
                             f"Wipe: {block.wipe_pattern}" if block.wipe_pattern else \
                             "Known signature" if block.has_magic_bytes else \
                             "HIGH ENTROPY" if block.entropy > self.entropy_threshold_var.get() else "Normal"
                    self.diskmap_info_var.set(
                        f"Block #{idx}  |  Offset: 0x{block.offset:X}  |  "
                        f"Entropy: {block.entropy:.3f}  |  Status: {status}")
                break

    def _extract_region(self):
        if not self._selected_diskmap_block:
            messagebox.showinfo("No selection", "Click a region on the disk map."); return
        block = self._selected_diskmap_block; src = self.source_var.get().strip()
        if not src: return
        path = filedialog.asksaveasfilename(title="Extract Region", defaultextension=".bin",
                                             initialfile=f"region_0x{block.offset:X}.bin")
        if not path: return
        written = extract_region(src, path, block.offset, max(block.size, 1024*1024))
        self._log(f"Extracted {format_size(written)} from 0x{block.offset:X}"); messagebox.showinfo("Done", f"Extracted {format_size(written)}")

    # ═══════════════════════════════════════════════════════════════
    #  RECOVERY & ENTROPY SCAN WORKERS
    # ═══════════════════════════════════════════════════════════════

    def _set_running(self, running):
        self.running = running
        if running: self.stop_event.clear()
        self.start_btn.configure(state="disabled" if running else "normal")
        self.entropy_btn.configure(state="disabled" if running else "normal")
        self.stop_btn.configure(state="normal" if running else "disabled")
        if running: self.progress["value"] = 0

    def _stop_scan(self):
        if self.running: self.stop_event.set(); self.status_var.set("Stopping..."); self._log("Stop requested.")

    def _start_recovery(self):
        if self.running: return
        src = normalize_device_path(self.source_var.get().strip()); self.source_var.set(src)
        out = self.output_var.get().strip()
        if not src or not os.path.exists(src): messagebox.showerror("Error", "Select a valid source."); return
        if not out: messagebox.showerror("Error", "Select output folder."); return
        try:
            with open(src, "rb") as p: p.read(1)
        except PermissionError as e: messagebox.showerror("Permission", build_permission_help(src, e)); return
        except OSError as e: messagebox.showerror("Error", str(e)); return
        try: cb = int(float(self.chunk_size_var.get().strip()) * 1024 * 1024)
        except ValueError: messagebox.showerror("Error", "Invalid chunk size."); return
        sigs = [s for s in SIGNATURES if self.signature_vars[s.key].get()]
        if not sigs: messagebox.showerror("Error", "Select file types."); return
        deep = self.scan_mode_var.get() == "deep"
        self._set_running(True); self.scan_start_time = time.time()
        self._log("=" * 50); self._log(f"RECOVERY STARTED | Source: {src}")
        self.worker_thread = threading.Thread(target=self._recovery_worker, daemon=True,
            kwargs={"source": src, "output": out, "chunk_bytes": cb, "selected": sigs, "deep": deep})
        self.worker_thread.start(); self.after(100, self._process_events)

    def _recovery_worker(self, source, output, chunk_bytes, selected, deep):
        pcb = lambda p, t: self.event_queue.put(("progress", (p, t)))
        lcb = lambda m: self.event_queue.put(("log", m))
        rcb = lambda r: self.event_queue.put(("record", r))
        try:
            carver = FileCarver(chunk_size=chunk_bytes, deep_scan=deep)
            count, total = carver.recover(source, output, selected, pcb, lcb, rcb, self.stop_event)
            self.event_queue.put(("done", (count, total, self.stop_event.is_set())))
        except PermissionError as e: self.event_queue.put(("error", build_permission_help(source, e)))
        except Exception as e: self.event_queue.put(("error", str(e)))

    def _start_entropy_scan(self):
        if self.running: return
        src = self.source_var.get().strip()
        if not src or not os.path.exists(src): messagebox.showerror("Error", "Select a valid source."); return
        try: bs = int(self.block_size_var.get().strip())
        except ValueError: messagebox.showerror("Error", "Invalid block size."); return
        self._set_running(True); self.scan_start_time = time.time()
        self._log("=" * 50); self._log(f"ENTROPY SCAN | Block: {bs} | Threshold: {self.entropy_threshold_var.get():.2f}")
        self.worker_thread = threading.Thread(target=self._entropy_worker, daemon=True,
            kwargs={"source": src, "block_size": bs})
        self.worker_thread.start(); self.after(100, self._process_events)

    def _entropy_worker(self, source, block_size):
        pcb = lambda p, t: self.event_queue.put(("progress", (p, t)))
        lcb = lambda m: self.event_queue.put(("log", m))
        try:
            size = get_source_size(source)
            if source.startswith("/dev/") or (os.name == "nt" and "PhysicalDrive" in source):
                self.drive_type = detect_drive_type(source); lcb(f"Drive: {self.drive_type.description}")
            scanner = EntropyScanner(block_size=block_size, entropy_threshold=self.entropy_threshold_var.get(),
                                      anomaly_min_size=int(self.entropy_threshold_var.get() * 500000))
            result = scanner.scan(source, size, pcb, lcb, self.stop_event)
            self.event_queue.put(("entropy_done", result))
        except Exception as e: self.event_queue.put(("error", str(e)))

    # ── NTFS artifact loading ────────────────────────────────────

    def _load_mft(self):
        path = filedialog.askopenfilename(title="Load $MFT")
        if not path: return
        self._log(f"Loading MFT: {path}")
        try:
            self.mft_entries = MFTParser().parse_file(path, max_entries=500000)
            ts = [e for e in self.mft_entries if e.is_timestomped]
            de = [e for e in self.mft_entries if not e.is_in_use and e.filename]
            self._log(f"MFT: {len(self.mft_entries)} entries, {len(ts)} timestomped, {len(de)} deleted")
        except Exception as e: self._log(f"MFT error: {e}"); messagebox.showerror("Error", str(e))

    def _load_usn(self):
        path = filedialog.askopenfilename(title="Load $UsnJrnl:$J")
        if not path: return
        self._log(f"Loading USN: {path}")
        try:
            parser = USNParser()
            self.usn_records = parser.parse_file(path, max_records=1000000)
            self.journal_gaps = parser.detect_journal_gaps()
            self._log(f"USN: {len(self.usn_records)} records, {len(self.journal_gaps)} gaps")
        except Exception as e: self._log(f"USN error: {e}"); messagebox.showerror("Error", str(e))

    def _run_correlation(self):
        if not self.entropy_result and not self.mft_entries and not self.usn_records:
            messagebox.showinfo("No data", "Run scans or load artifacts first."); return
        self._log("Running correlation...")
        try:
            engine = CorrelationEngine(drive_type=self.drive_type)
            self.correlation_result = engine.correlate(
                entropy_result=self.entropy_result, mft_entries=self.mft_entries or None,
                usn_records=self.usn_records or None, journal_gaps=self.journal_gaps or None)
            self._populate_findings(); self._populate_timeline(); self._update_stats()
            cr = self.correlation_result
            self._log(f"Correlation: {len(cr.findings)} findings, score={cr.total_suspicion_score}, critical={cr.critical_count}")
        except Exception as e: self._log(f"Correlation error: {e}"); messagebox.showerror("Error", str(e))

    def _populate_findings(self):
        for r in self.findings_tree.get_children(): self.findings_tree.delete(r)
        if not self.correlation_result:
            self.findings_summary_var.set("No findings yet  |  Run scans and then Correlate to generate findings")
            return
        findings = self.correlation_result.findings
        for f in findings:
            self.findings_tree.insert("", "end", values=(f.severity, f.score, f.category, f.title,
                f"0x{f.offset:X}" if f.offset else "-", format_size(f.size) if f.size else "-",
                f.related_file or "-"), tags=(f.severity,))
        # Update summary
        sev_counts = Counter(f.severity for f in findings)
        total_score = self.correlation_result.total_suspicion_score
        verdict = "CONFIRMED ANTI-FORENSIC ACTIVITY" if total_score >= SUSPICION_CRITICAL_THRESHOLD else "Suspicious indicators found" if total_score > 0 else "Clean"
        self.findings_summary_var.set(
            f"Total: {len(findings)} findings  |  "
            f"CRITICAL: {sev_counts.get('CRITICAL', 0)}  |  HIGH: {sev_counts.get('HIGH', 0)}  |  "
            f"MEDIUM: {sev_counts.get('MEDIUM', 0)}  |  LOW: {sev_counts.get('LOW', 0)}  |  "
            f"Score: {total_score}  |  Verdict: {verdict}")

    def _populate_timeline(self):
        for r in self.timeline_tree.get_children(): self.timeline_tree.delete(r)
        if not self.correlation_result:
            self.timeline_summary_var.set("No events yet  |  Run scans, load MFT/USN artifacts, and Correlate to build the timeline")
            return
        events = self.correlation_result.timeline[:2000]
        for e in events:
            self.timeline_tree.insert("", "end", values=(
                e.timestamp.strftime("%Y-%m-%d %H:%M:%S"), e.event_type, e.description,
                e.related_file or "-", f"0x{e.offset:X}" if e.offset else "-"), tags=(e.severity,))
        # Update summary
        type_counts = Counter(e.event_type for e in events)
        total_events = len(self.correlation_result.timeline)
        type_summary = "  |  ".join(f"{t}: {c}" for t, c in sorted(type_counts.items(), key=lambda x: -x[1])[:5])
        shown_note = f"  |  (showing {len(events)} of {total_events})" if total_events > 2000 else ""
        self.timeline_summary_var.set(f"Total events: {total_events}{shown_note}  |  {type_summary}")

    # ── Quarantine ───────────────────────────────────────────────

    def _toggle_quarantine(self):
        if not self.quarantine_active:
            if not messagebox.askyesno("Lockdown", "BLOCK ALL network traffic?\nRemote connections will be severed."): return
            st = enable_network_quarantine()
            if st.network_blocked:
                self.quarantine_active = True; self.quarantine_btn.configure(text="Disable Lockdown")
                self._log("QUARANTINE ENABLED")
            else: messagebox.showerror("Error", st.error or "Failed")
        else:
            disable_network_quarantine(); self.quarantine_active = False
            self.quarantine_btn.configure(text="Lockdown Mode"); self._log("QUARANTINE DISABLED")

    def _toggle_write_block(self):
        if not messagebox.askyesno("Write-Block", "Enable write-blocking on secondary drives?"): return
        st = enable_write_protection()
        self._log("Write-blocking ENABLED" if st.write_protect_enabled else f"Write-block failed: {st.error}")

    # ═══════════════════════════════════════════════════════════════
    #  EVENT LOOP
    # ═══════════════════════════════════════════════════════════════

    def _process_events(self):
        while True:
            try: event, payload = self.event_queue.get_nowait()
            except queue.Empty: break
            if event == "progress":
                p, t = payload
                if t > 0:
                    pct = min(100.0, (p / t) * 100); self.progress["value"] = pct
                    el = time.time() - self.scan_start_time; sp = p / el if el > 0 else 0
                    eta = (t - p) / sp if sp > 0 else 0
                    self.status_var.set(f"Scanning... {pct:.1f}% | {format_size(p)}/{format_size(t)} | {format_size(int(sp))}/s | ETA:{eta:.0f}s")
                self._update_stats()
            elif event == "record":
                self.records.append(payload); self._insert_record(payload); self._update_stats()
            elif event == "log": self._log(str(payload))
            elif event == "done":
                count, tb, stopped = payload; self._set_running(False)
                el = time.time() - self.scan_start_time
                self.progress["value"] = 0 if stopped else 100
                self.status_var.set(f"{'Stopped' if stopped else 'Complete'} — {count} files ({format_size(tb)}) in {el:.1f}s")
                self._update_stats(); self._log(f"RECOVERY {'STOPPED' if stopped else 'COMPLETE'}"); self._log("=" * 50)
            elif event == "entropy_done":
                self.entropy_result = payload; self._set_running(False)
                el = time.time() - self.scan_start_time; r = payload
                self.progress["value"] = 100
                self.status_var.set(f"Entropy complete — {r.total_blocks} blocks, {len(r.anomaly_regions)} anomalies in {el:.1f}s")
                self._log(f"ENTROPY COMPLETE: {len(r.anomaly_regions)} anomalies, {len(r.wipe_regions)} wipes, {len(r.aborted_wipe_boundaries)} aborted")
                self._draw_heatmap(); self._draw_entropy_graph(); self._draw_diskmap(); self._update_stats()
                if self.mft_entries or self.usn_records: self._run_correlation()
            elif event == "error":
                self._set_running(False); self.status_var.set("Error")
                messagebox.showerror("Error", str(payload)); self._log(f"ERROR: {payload}")
        if self.running: self.after(100, self._process_events)

    # ═══════════════════════════════════════════════════════════════
    #  EXPORT & SESSION
    # ═══════════════════════════════════════════════════════════════

    def _export_report(self):
        path = filedialog.asksaveasfilename(title="Export Report", defaultextension=".html",
            filetypes=[("HTML", "*.html"), ("CSV", "*.csv")])
        if not path: return
        src = self.source_var.get().strip()
        ss = get_source_size(src) if src and os.path.exists(src) else 0
        if path.endswith(".csv"):
            if self.correlation_result and self.correlation_result.findings: export_findings_csv(self.correlation_result.findings, path)
            elif self.records: export_recovery_csv(self.records, path)
        else:
            generate_forensic_html_report(src, ss, self.records or None, self.entropy_result, self.correlation_result,
                {"block_size": self.block_size_var.get(), "entropy_threshold": f"{self.entropy_threshold_var.get():.2f}"}, path)
        self._log(f"Report exported: {path}"); messagebox.showinfo("Exported", f"Saved to:\n{path}")

    def _save_session(self):
        if not self.records and not self.entropy_result: messagebox.showinfo("No data", "Nothing to save."); return
        path = filedialog.asksaveasfilename(title="Save Session", defaultextension=".json", filetypes=[("JSON", "*.json")])
        if not path: return
        session = {"version": VERSION, "timestamp": datetime.datetime.now().isoformat(),
                    "source": self.source_var.get(), "output": self.output_var.get(),
                    "records": [{"index": r.index, "offset": r.offset, "size": r.size, "label": r.label,
                                  "extension": r.extension, "mime": r.mime, "category": r.category,
                                  "output_path": r.output_path, "sha256": r.sha256, "entropy": r.entropy,
                                  "timestamp": r.timestamp} for r in self.records]}
        with open(path, "w", encoding="utf-8") as f: json.dump(session, f, indent=2)
        self._log(f"Session saved: {path}")

    def _load_session(self):
        path = filedialog.askopenfilename(title="Load Session", filetypes=[("JSON", "*.json")])
        if not path: return
        try:
            with open(path, "r", encoding="utf-8") as f: session = json.load(f)
        except Exception as e: messagebox.showerror("Error", str(e)); return
        self.records.clear()
        for r in self.tree.get_children(): self.tree.delete(r)
        self.source_var.set(session.get("source", "")); self.output_var.set(session.get("output", ""))
        for rd in session.get("records", []):
            r = RecoveryRecord(index=rd["index"], offset=rd["offset"], size=rd["size"], label=rd["label"],
                extension=rd["extension"], mime=rd["mime"], category=rd.get("category", ""),
                output_path=rd["output_path"], sha256=rd.get("sha256", ""), entropy=rd.get("entropy", 0.0),
                timestamp=rd.get("timestamp", ""))
            self.records.append(r); self._insert_record(r)
        self._update_stats(); self._log(f"Session loaded: {path} ({len(self.records)} records)")
