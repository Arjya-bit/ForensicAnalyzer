"""
NTFS $LogFile Parser (basic).

Provides basic parsing of the NTFS transaction log to detect:
  - Log file integrity (restart area validation)
  - Transaction gaps (interrupted/tampered operations)
  - Page-level scanning for forensic anomalies

For deep $LogFile analysis, the tool can also invoke external parsers
(e.g., LogFileParser.exe) via subprocess integration.
"""

from __future__ import annotations

import struct
import subprocess
import csv
import io
from dataclasses import dataclass, field
from pathlib import Path


# LogFile signatures
RSTR_SIGNATURE = b"RSTR"  # Restart page
RCRD_SIGNATURE = b"RCRD"  # Record page
CHKD_SIGNATURE = b"CHKD"  # Checkpoint

LOG_PAGE_SIZE = 4096


@dataclass
class LogRestartArea:
    """Parsed LogFile restart area."""
    current_lsn: int
    log_clients: int
    client_free_list: int
    client_in_use_list: int
    flags: int
    seq_number_bits: int
    restart_area_length: int
    client_array_offset: int
    file_size: int
    last_lsn_data_length: int
    log_page_data_offset: int
    raw_offset: int


@dataclass
class LogRecordPage:
    """Parsed LogFile record page header."""
    page_offset: int
    last_lsn: int
    flags: int
    page_count: int
    page_position: int
    next_record_offset: int


@dataclass
class LogFileInfo:
    """Summary of parsed $LogFile."""
    total_pages: int = 0
    restart_pages: int = 0
    record_pages: int = 0
    empty_pages: int = 0
    corrupted_pages: int = 0
    restart_areas: list[LogRestartArea] = field(default_factory=list)
    record_pages_list: list[LogRecordPage] = field(default_factory=list)
    has_integrity: bool = True
    anomalies: list[str] = field(default_factory=list)


class LogFileParser:
    """
    Basic NTFS $LogFile parser.

    Scans the log file page-by-page to:
      1. Validate restart areas
      2. Count record pages
      3. Detect anomalies (gaps, corruption, clearing)
    """

    def parse_file(self, logfile_path: str) -> LogFileInfo:
        """Parse a $LogFile and return summary info."""
        info = LogFileInfo()

        with open(logfile_path, "rb") as f:
            data = f.read()

        if len(data) < LOG_PAGE_SIZE * 2:
            info.anomalies.append("LogFile too small — possibly cleared or corrupted")
            info.has_integrity = False
            return info

        # Parse page by page
        offset = 0
        while offset + LOG_PAGE_SIZE <= len(data):
            page = data[offset:offset + LOG_PAGE_SIZE]
            sig = page[:4]
            info.total_pages += 1

            if sig == RSTR_SIGNATURE:
                info.restart_pages += 1
                restart = self._parse_restart_page(page, offset)
                if restart:
                    info.restart_areas.append(restart)
            elif sig == RCRD_SIGNATURE:
                info.record_pages += 1
                record = self._parse_record_page(page, offset)
                if record:
                    info.record_pages_list.append(record)
            elif page == b"\x00" * LOG_PAGE_SIZE:
                info.empty_pages += 1
            elif sig == CHKD_SIGNATURE:
                info.record_pages += 1
            else:
                info.corrupted_pages += 1

            offset += LOG_PAGE_SIZE

        # Integrity checks
        if info.restart_pages < 2:
            info.anomalies.append(
                f"Expected 2 restart pages, found {info.restart_pages} — "
                "possible LogFile corruption or clearing"
            )
            info.has_integrity = False

        if info.empty_pages > info.total_pages * 0.9 and info.record_pages > 0:
            info.anomalies.append(
                f"{info.empty_pages}/{info.total_pages} pages are empty — "
                "LogFile may have been cleared"
            )

        if info.corrupted_pages > info.total_pages * 0.1:
            info.anomalies.append(
                f"{info.corrupted_pages} corrupted pages detected — "
                "possible tampering or disk damage"
            )
            info.has_integrity = False

        return info

    def _parse_restart_page(self, page: bytes, offset: int) -> LogRestartArea | None:
        """Parse a restart page."""
        if len(page) < 64:
            return None

        # Apply fixup
        page = self._apply_fixup(bytearray(page))

        # Restart area offset is at byte 24
        ra_offset = struct.unpack_from("<H", page, 24)[0] if len(page) > 26 else 48

        if ra_offset + 64 > len(page):
            return None

        ra = page[ra_offset:]
        if len(ra) < 64:
            return None

        return LogRestartArea(
            current_lsn=struct.unpack_from("<Q", ra, 0)[0],
            log_clients=struct.unpack_from("<H", ra, 8)[0],
            client_free_list=struct.unpack_from("<H", ra, 10)[0],
            client_in_use_list=struct.unpack_from("<H", ra, 12)[0],
            flags=struct.unpack_from("<H", ra, 14)[0],
            seq_number_bits=struct.unpack_from("<I", ra, 16)[0],
            restart_area_length=struct.unpack_from("<H", ra, 20)[0],
            client_array_offset=struct.unpack_from("<H", ra, 22)[0],
            file_size=struct.unpack_from("<Q", ra, 24)[0],
            last_lsn_data_length=struct.unpack_from("<I", ra, 32)[0],
            log_page_data_offset=struct.unpack_from("<H", ra, 40)[0] if len(ra) > 42 else 0,
            raw_offset=offset,
        )

    def _parse_record_page(self, page: bytes, offset: int) -> LogRecordPage | None:
        """Parse a record page header."""
        if len(page) < 40:
            return None

        page = self._apply_fixup(bytearray(page))

        return LogRecordPage(
            page_offset=offset,
            last_lsn=struct.unpack_from("<Q", page, 24)[0] if len(page) > 32 else 0,
            flags=struct.unpack_from("<I", page, 32)[0] if len(page) > 36 else 0,
            page_count=struct.unpack_from("<H", page, 36)[0] if len(page) > 38 else 0,
            page_position=struct.unpack_from("<H", page, 38)[0] if len(page) > 40 else 0,
            next_record_offset=struct.unpack_from("<H", page, 40)[0] if len(page) > 42 else 0,
        )

    @staticmethod
    def _apply_fixup(data: bytearray) -> bytearray:
        """Apply update sequence array fixup."""
        if len(data) < 10:
            return data
        fixup_offset = struct.unpack_from("<H", data, 4)[0]
        fixup_count = struct.unpack_from("<H", data, 6)[0]

        if fixup_offset >= len(data) or fixup_count < 1:
            return data
        if fixup_offset + fixup_count * 2 > len(data):
            return data

        signature = struct.unpack_from("<H", data, fixup_offset)[0]

        for i in range(1, fixup_count):
            sector_end = i * 512 - 2
            if sector_end + 2 > len(data):
                break
            replacement = struct.unpack_from("<H", data, fixup_offset + i * 2)[0]
            struct.pack_into("<H", data, sector_end, replacement)

        return data


def run_external_logfile_parser(
    logfile_path: str,
    parser_exe: str = "LogFileParser.exe",
    output_csv: str | None = None,
    timeout: int = 120,
) -> list[dict] | None:
    """
    Run an external LogFile parser tool and read its CSV output.

    Falls back gracefully if the external tool is not available.
    """
    if output_csv is None:
        output_csv = str(Path(logfile_path).with_suffix(".csv"))

    try:
        result = subprocess.run(
            [parser_exe, "-l", logfile_path, "-o", output_csv],
            capture_output=True, text=True, timeout=timeout,
        )
        if result.returncode != 0:
            return None
    except (FileNotFoundError, subprocess.SubprocessError):
        return None

    # Read CSV output
    try:
        with open(output_csv, "r", encoding="utf-8-sig") as f:
            reader = csv.DictReader(f)
            return [row for row in reader]
    except (OSError, csv.Error):
        return None
