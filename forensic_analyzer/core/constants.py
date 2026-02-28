"""
Constants, theme colors, file signatures, and shared configuration.
"""

from __future__ import annotations

from dataclasses import dataclass


# ═══════════════════════════════════════════════════════════════════════════════
#  APP METADATA
# ═══════════════════════════════════════════════════════════════════════════════

VERSION = "3.0.0"
APP_TITLE = f"ForensicAnalyzer v{VERSION}"
READ_BLOCK_SIZE = 1024 * 1024
DEFAULT_ENTROPY_BLOCK_SIZE = 4096
DEFAULT_ENTROPY_THRESHOLD = 7.9
DEFAULT_CHI_SQUARE_THRESHOLD = 300.0
DEFAULT_ANOMALY_MIN_SIZE = 5 * 1024 * 1024  # 5 MB

# ═══════════════════════════════════════════════════════════════════════════════
#  DARK THEME COLORS
# ═══════════════════════════════════════════════════════════════════════════════

DARK_BG = "#1e1e2e"
DARK_FG = "#cdd6f4"
DARK_ACCENT = "#89b4fa"
DARK_SUCCESS = "#a6e3a1"
DARK_WARNING = "#f9e2af"
DARK_ERROR = "#f38ba8"
DARK_SURFACE = "#313244"
DARK_SURFACE2 = "#45475a"
DARK_OVERLAY = "#585b70"
DARK_SUBTEXT = "#a6adc8"
DARK_ENTRY_BG = "#11111b"
DARK_TREEVIEW_BG = "#181825"
DARK_TREEVIEW_SEL = "#45475a"
DARK_BUTTON_BG = "#89b4fa"
DARK_BUTTON_FG = "#1e1e2e"
DARK_PURPLE = "#cba6f7"
DARK_PEACH = "#fab387"

# Heatmap colors
HEATMAP_LOW = "#a6e3a1"       # Green — low entropy / text
HEATMAP_MEDIUM = "#89b4fa"    # Blue  — medium / images
HEATMAP_HIGH = "#f9e2af"      # Yellow — compressed
HEATMAP_CRITICAL = "#f38ba8"  # Red   — encrypted / random

# Disk map colors
DISKMAP_UNSCANNED = "#45475a"
DISKMAP_KNOWN_SIG = "#a6e3a1"
DISKMAP_SLACK = "#f9e2af"
DISKMAP_ANOMALY = "#f38ba8"
DISKMAP_ZERO = "#89b4fa"

# ═══════════════════════════════════════════════════════════════════════════════
#  WIPE PATTERN SIGNATURES
# ═══════════════════════════════════════════════════════════════════════════════

# Gutmann overwrite pass patterns (selected representative passes)
GUTMANN_PATTERNS: dict[str, bytes] = {
    "Gutmann Pass 5 (0x55)": b"\x55" * 16,
    "Gutmann Pass 6 (0xAA)": b"\xAA" * 16,
    "Gutmann Pass 7 (0x92 0x49 0x24)": b"\x92\x49\x24" * 6,
    "Gutmann Pass 8 (0x49 0x24 0x92)": b"\x49\x24\x92" * 6,
    "Gutmann Pass 9 (0x24 0x92 0x49)": b"\x24\x92\x49" * 6,
    "Gutmann Pass 25 (0x6D 0xB6 0xDB)": b"\x6D\xB6\xDB" * 6,
    "Gutmann Pass 26 (0xB6 0xDB 0x6D)": b"\xB6\xDB\x6D" * 6,
    "Gutmann Pass 27 (0xDB 0x6D 0xB6)": b"\xDB\x6D\xB6" * 6,
}

# DoD 5220.22-M patterns
DOD_PATTERNS: dict[str, bytes] = {
    "DoD Pass 1 (0x00)": b"\x00" * 16,
    "DoD Pass 2 (0xFF)": b"\xFF" * 16,
    "DoD Pass 3 (0xF6)": b"\xF6" * 16,
}

# All wipe patterns combined
ALL_WIPE_PATTERNS: dict[str, bytes] = {**GUTMANN_PATTERNS, **DOD_PATTERNS}

# ═══════════════════════════════════════════════════════════════════════════════
#  FILE SIGNATURES (20+ types)
# ═══════════════════════════════════════════════════════════════════════════════


@dataclass(frozen=True)
class FileSignature:
    key: str
    label: str
    extension: str
    mime: str
    category: str  # "image", "document", "media", "archive", "database", "executable"
    start: bytes
    end: bytes | None = None
    mode: str = "end_marker"
    min_size: int = 64
    max_size: int = 256 * 1024 * 1024
    form_type: bytes | None = None


SIGNATURES: tuple[FileSignature, ...] = (
    # ── Images ────────────────────────────────────────────────────────
    FileSignature(
        key="jpeg", label="JPEG Image", extension="jpg", mime="image/jpeg",
        category="image", start=b"\xFF\xD8\xFF", end=b"\xFF\xD9",
        min_size=512, max_size=128 * 1024 * 1024,
    ),
    FileSignature(
        key="png", label="PNG Image", extension="png", mime="image/png",
        category="image", start=b"\x89PNG\r\n\x1a\n",
        end=b"\x00\x00\x00\x00IEND\xAE\x42\x60\x82",
        min_size=128, max_size=128 * 1024 * 1024,
    ),
    FileSignature(
        key="gif", label="GIF Image", extension="gif", mime="image/gif",
        category="image", start=b"GIF89a", end=b"\x00\x3B",
        min_size=64, max_size=64 * 1024 * 1024,
    ),
    FileSignature(
        key="gif87", label="GIF87a Image", extension="gif", mime="image/gif",
        category="image", start=b"GIF87a", end=b"\x00\x3B",
        min_size=64, max_size=64 * 1024 * 1024,
    ),
    FileSignature(
        key="bmp", label="Bitmap Image", extension="bmp", mime="image/bmp",
        category="image", start=b"BM", mode="bmp",
        min_size=64, max_size=256 * 1024 * 1024,
    ),
    FileSignature(
        key="tiff_le", label="TIFF Image (LE)", extension="tiff", mime="image/tiff",
        category="image", start=b"II\x2A\x00", mode="tiff",
        min_size=128, max_size=256 * 1024 * 1024,
    ),
    FileSignature(
        key="tiff_be", label="TIFF Image (BE)", extension="tiff", mime="image/tiff",
        category="image", start=b"MM\x00\x2A", mode="tiff",
        min_size=128, max_size=256 * 1024 * 1024,
    ),
    FileSignature(
        key="webp", label="WebP Image", extension="webp", mime="image/webp",
        category="image", start=b"RIFF", mode="riff",
        form_type=b"WEBP", min_size=64, max_size=128 * 1024 * 1024,
    ),
    FileSignature(
        key="ico", label="ICO Icon", extension="ico", mime="image/x-icon",
        category="image", start=b"\x00\x00\x01\x00", mode="ico",
        min_size=64, max_size=16 * 1024 * 1024,
    ),
    # ── Documents ─────────────────────────────────────────────────────
    FileSignature(
        key="pdf", label="PDF Document", extension="pdf", mime="application/pdf",
        category="document", start=b"%PDF-", end=b"%%EOF",
        min_size=256, max_size=256 * 1024 * 1024,
    ),
    FileSignature(
        key="docx", label="DOCX Document", extension="docx",
        mime="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        category="document", start=b"PK\x03\x04", mode="zip",
        min_size=2048, max_size=256 * 1024 * 1024,
    ),
    FileSignature(
        key="xlsx", label="XLSX Spreadsheet", extension="xlsx",
        mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        category="document", start=b"PK\x03\x04", mode="zip",
        min_size=2048, max_size=256 * 1024 * 1024,
    ),
    FileSignature(
        key="pptx", label="PPTX Presentation", extension="pptx",
        mime="application/vnd.openxmlformats-officedocument.presentationml.presentation",
        category="document", start=b"PK\x03\x04", mode="zip",
        min_size=2048, max_size=256 * 1024 * 1024,
    ),
    # ── Archives ──────────────────────────────────────────────────────
    FileSignature(
        key="zip", label="ZIP Archive", extension="zip", mime="application/zip",
        category="archive", start=b"PK\x03\x04", mode="zip",
        min_size=128, max_size=512 * 1024 * 1024,
    ),
    FileSignature(
        key="rar", label="RAR Archive", extension="rar", mime="application/x-rar-compressed",
        category="archive", start=b"Rar!\x1A\x07", mode="max_scan",
        min_size=128, max_size=512 * 1024 * 1024,
    ),
    FileSignature(
        key="7z", label="7-Zip Archive", extension="7z", mime="application/x-7z-compressed",
        category="archive", start=b"\x37\x7A\xBC\xAF\x27\x1C", mode="max_scan",
        min_size=128, max_size=512 * 1024 * 1024,
    ),
    FileSignature(
        key="gz", label="GZip Archive", extension="gz", mime="application/gzip",
        category="archive", start=b"\x1F\x8B\x08", mode="max_scan",
        min_size=64, max_size=512 * 1024 * 1024,
    ),
    # ── Media ─────────────────────────────────────────────────────────
    FileSignature(
        key="mp3", label="MP3 Audio", extension="mp3", mime="audio/mpeg",
        category="media", start=b"\xFF\xFB", mode="max_scan",
        min_size=1024, max_size=128 * 1024 * 1024,
    ),
    FileSignature(
        key="mp3_id3", label="MP3 Audio (ID3)", extension="mp3", mime="audio/mpeg",
        category="media", start=b"ID3", mode="max_scan",
        min_size=1024, max_size=128 * 1024 * 1024,
    ),
    FileSignature(
        key="mp4", label="MP4 Video", extension="mp4", mime="video/mp4",
        category="media", start=b"\x00\x00\x00", mode="mp4",
        min_size=1024, max_size=2 * 1024 * 1024 * 1024,
    ),
    FileSignature(
        key="wav", label="WAV Audio", extension="wav", mime="audio/wav",
        category="media", start=b"RIFF", mode="riff",
        form_type=b"WAVE", min_size=64, max_size=512 * 1024 * 1024,
    ),
    FileSignature(
        key="avi", label="AVI Video", extension="avi", mime="video/x-msvideo",
        category="media", start=b"RIFF", mode="riff",
        form_type=b"AVI ", min_size=64, max_size=2 * 1024 * 1024 * 1024,
    ),
    FileSignature(
        key="flac", label="FLAC Audio", extension="flac", mime="audio/flac",
        category="media", start=b"fLaC", mode="max_scan",
        min_size=256, max_size=512 * 1024 * 1024,
    ),
    FileSignature(
        key="ogg", label="OGG Audio", extension="ogg", mime="audio/ogg",
        category="media", start=b"OggS", mode="max_scan",
        min_size=256, max_size=256 * 1024 * 1024,
    ),
    FileSignature(
        key="mkv", label="MKV Video", extension="mkv", mime="video/x-matroska",
        category="media", start=b"\x1A\x45\xDF\xA3", mode="max_scan",
        min_size=1024, max_size=2 * 1024 * 1024 * 1024,
    ),
    # ── Database ──────────────────────────────────────────────────────
    FileSignature(
        key="sqlite", label="SQLite Database", extension="db", mime="application/x-sqlite3",
        category="database", start=b"SQLite format 3\x00", mode="sqlite",
        min_size=512, max_size=256 * 1024 * 1024,
    ),
    # ── Executables ───────────────────────────────────────────────────
    FileSignature(
        key="exe", label="Windows Executable", extension="exe", mime="application/x-dosexec",
        category="executable", start=b"MZ", mode="pe",
        min_size=512, max_size=256 * 1024 * 1024,
    ),
    FileSignature(
        key="elf", label="ELF Binary", extension="elf", mime="application/x-elf",
        category="executable", start=b"\x7FELF", mode="max_scan",
        min_size=512, max_size=256 * 1024 * 1024,
    ),
)

# Separate ZIP-based signatures needing content inspection
ZIP_BASED_KEYS = {"docx", "xlsx", "pptx", "zip"}

OFFICE_MARKERS: dict[str, list[bytes]] = {
    "docx": [b"word/document.xml", b"word/"],
    "xlsx": [b"xl/workbook.xml", b"xl/"],
    "pptx": [b"ppt/presentation.xml", b"ppt/"],
}

# All known magic byte prefixes for whitelisting
ALL_MAGIC_PREFIXES: list[bytes] = [sig.start for sig in SIGNATURES]

# ═══════════════════════════════════════════════════════════════════════════════
#  SUSPICION SCORE WEIGHTS
# ═══════════════════════════════════════════════════════════════════════════════

SCORE_HIGH_ENTROPY = 50
SCORE_SECTOR_ALIGNED = 20
SCORE_TIMESTAMP_MISMATCH = 30
SCORE_DOD_GUTMANN_MATCH = 30
SCORE_BROWSER_SLACK = 50
SCORE_SSD_BYPASS_TRIM = 40
SCORE_JOURNAL_GAP = 25
SCORE_ORPHANED_WRITE = 20
SCORE_NO_MAGIC_BYTES = 15
SCORE_FLAT_BFD = 10

# Threshold for "Confirmed Anti-Forensic Activity"
SUSPICION_CRITICAL_THRESHOLD = 100
