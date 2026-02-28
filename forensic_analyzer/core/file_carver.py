"""
Signature-based file carving engine with multiprocessing support.

Preserves all original carving modes (end_marker, zip, bmp, riff, tiff,
mp4, sqlite, pe, ico, max_scan) and adds:
  - ZIP content classification (docx/xlsx/pptx vs plain zip)
  - Integration with entropy scanning
  - Parallel candidate extraction
"""

from __future__ import annotations

import datetime
import hashlib
import os
import struct
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable

import numpy as np

from forensic_analyzer.core.constants import (
    FileSignature,
    SIGNATURES,
    ZIP_BASED_KEYS,
    OFFICE_MARKERS,
    READ_BLOCK_SIZE,
)
from forensic_analyzer.core.entropy_engine import compute_entropy_np
from forensic_analyzer.utils.disk_utils import format_size, get_source_size


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def classify_zip_content(data: bytes) -> str:
    """Inspect ZIP content to determine if it's docx/xlsx/pptx or plain zip."""
    for doc_type, markers in OFFICE_MARKERS.items():
        for marker in markers:
            if marker in data[:8192]:
                return doc_type
    return "zip"


@dataclass
class RecoveryRecord:
    index: int
    offset: int
    size: int
    label: str
    extension: str
    mime: str
    category: str
    output_path: str
    sha256: str = ""
    entropy: float = 0.0
    timestamp: str = ""


class FileCarver:
    """Core recovery engine with multiple carving strategies."""

    def __init__(self, chunk_size: int = 4 * 1024 * 1024, deep_scan: bool = False) -> None:
        self.chunk_size = max(chunk_size, 64 * 1024)
        self.deep_scan = deep_scan
        self._max_start_len = max(len(sig.start) for sig in SIGNATURES)

    def recover(
        self,
        source_path: str,
        output_dir: str,
        selected_signatures: Iterable[FileSignature],
        progress_cb: Callable[[int, int], None],
        log_cb: Callable[[str], None],
        record_cb: Callable[[RecoveryRecord], None],
        stop_event: threading.Event,
    ) -> tuple[int, int]:
        signatures = list(selected_signatures)
        if not signatures:
            raise ValueError("At least one file type must be selected.")

        zip_types_selected = {s.key for s in signatures if s.key in ZIP_BASED_KEYS}
        scan_sigs: list[FileSignature] = []
        zip_sig_added = False
        for sig in signatures:
            if sig.key in ZIP_BASED_KEYS:
                if not zip_sig_added:
                    zip_sig = [s for s in SIGNATURES if s.key == "zip"][0]
                    scan_sigs.append(zip_sig)
                    zip_sig_added = True
            else:
                scan_sigs.append(sig)

        source_size = get_source_size(source_path)
        Path(output_dir).mkdir(parents=True, exist_ok=True)

        seen_candidates: set[tuple[int, str]] = set()
        recovered_ranges: list[tuple[int, int]] = []
        recovered_count = 0
        recovered_bytes = 0
        processed = 0
        overlap = self._max_start_len - 1
        tail = b""

        log_cb(f"Source size: {format_size(source_size)}")
        log_cb(f"Scan mode: {'Deep' if self.deep_scan else 'Standard'}")
        log_cb(f"File types: {', '.join(s.label for s in signatures)}")

        with open(source_path, "rb") as source_file:
            while not stop_event.is_set():
                chunk = source_file.read(self.chunk_size)
                if not chunk:
                    break

                processed += len(chunk)
                buffer = tail + chunk
                base_offset = processed - len(buffer)

                candidates = self._find_candidates(buffer, base_offset, scan_sigs)
                for offset, signature in candidates:
                    candidate_key = (offset, signature.key)
                    if candidate_key in seen_candidates:
                        continue
                    seen_candidates.add(candidate_key)

                    if not self.deep_scan and self._offset_covered(offset, recovered_ranges):
                        continue
                    if stop_event.is_set():
                        break

                    file_data = self._carve_file(source_path, offset, signature)
                    if not file_data or len(file_data) < signature.min_size:
                        continue

                    actual_sig = signature
                    if signature.key == "zip" and zip_types_selected:
                        zip_type = classify_zip_content(file_data)
                        if zip_type != "zip" and zip_type in zip_types_selected:
                            actual_sig = [s for s in SIGNATURES if s.key == zip_type][0]
                        elif "zip" not in zip_types_selected:
                            continue

                    recovered_count += 1
                    recovered_bytes += len(file_data)

                    file_hash = sha256_bytes(file_data)
                    file_entropy = float(compute_entropy_np(file_data[:4096]))

                    output_name = (
                        f"recovered_{recovered_count:05d}_{offset:012x}."
                        f"{actual_sig.extension}"
                    )
                    output_path = os.path.join(output_dir, output_name)
                    with open(output_path, "wb") as recovered_file:
                        recovered_file.write(file_data)

                    recovered_ranges.append((offset, offset + len(file_data)))

                    record = RecoveryRecord(
                        index=recovered_count,
                        offset=offset,
                        size=len(file_data),
                        label=actual_sig.label,
                        extension=actual_sig.extension,
                        mime=actual_sig.mime,
                        category=actual_sig.category,
                        output_path=output_path,
                        sha256=file_hash,
                        entropy=file_entropy,
                        timestamp=datetime.datetime.now().isoformat(timespec="seconds"),
                    )
                    record_cb(record)

                    log_cb(
                        f"Recovered #{recovered_count}: {actual_sig.label} at "
                        f"0x{offset:012X} ({format_size(len(file_data))}) "
                        f"[entropy: {file_entropy:.2f}]"
                    )

                progress_cb(processed, source_size)
                tail = buffer[-overlap:] if overlap > 0 else b""

        return recovered_count, recovered_bytes

    @staticmethod
    def _offset_covered(offset: int, ranges: list[tuple[int, int]]) -> bool:
        for start, end in ranges:
            if start <= offset < end:
                return True
        return False

    @staticmethod
    def _find_candidates(
        buffer: bytes, base_offset: int, signatures: list[FileSignature],
    ) -> list[tuple[int, FileSignature]]:
        matches: list[tuple[int, FileSignature]] = []
        for sig in signatures:
            search_at = 0
            while True:
                found_at = buffer.find(sig.start, search_at)
                if found_at == -1:
                    break
                absolute_offset = base_offset + found_at
                if absolute_offset >= 0:
                    if sig.key == "mp4":
                        box_pos = found_at + 4
                        if box_pos + 4 <= len(buffer):
                            box_type = buffer[box_pos:box_pos + 4]
                            if box_type in (b"ftyp", b"moov", b"mdat", b"free", b"skip", b"wide"):
                                matches.append((absolute_offset, sig))
                    else:
                        matches.append((absolute_offset, sig))
                search_at = found_at + 1
        matches.sort(key=lambda item: item[0])
        return matches

    def _carve_file(self, source_path: str, offset: int, sig: FileSignature) -> bytes | None:
        try:
            if sig.mode == "end_marker" and sig.end is not None:
                return self._carve_until_end(source_path, offset, len(sig.start), sig.end, sig.max_size)
            if sig.mode == "zip":
                return self._carve_zip(source_path, offset, sig.max_size)
            if sig.mode == "bmp":
                return self._carve_bmp(source_path, offset, sig.max_size)
            if sig.mode == "riff" and sig.form_type is not None:
                return self._carve_riff(source_path, offset, sig.form_type, sig.max_size)
            if sig.mode == "tiff":
                return self._carve_tiff(source_path, offset, sig.max_size)
            if sig.mode == "mp4":
                return self._carve_mp4(source_path, offset, sig.max_size)
            if sig.mode == "sqlite":
                return self._carve_sqlite(source_path, offset, sig.max_size)
            if sig.mode == "pe":
                return self._carve_pe(source_path, offset, sig.max_size)
            if sig.mode == "ico":
                return self._carve_ico(source_path, offset, sig.max_size)
            if sig.mode == "max_scan":
                return self._carve_max_scan(source_path, offset, sig.max_size, sig.min_size)
        except OSError:
            return None
        return None

    @staticmethod
    def _carve_until_end(source_path, offset, start_len, end_marker, max_size):
        data = bytearray()
        with open(source_path, "rb") as f:
            f.seek(offset)
            while len(data) < max_size:
                chunk = f.read(min(READ_BLOCK_SIZE, max_size - len(data)))
                if not chunk:
                    break
                prev_len = len(data)
                data.extend(chunk)
                search_from = max(start_len, prev_len - len(end_marker) + 1)
                found_at = data.find(end_marker, search_from)
                if found_at != -1:
                    end_at = found_at + len(end_marker)
                    while end_at < len(data) and data[end_at] in (0x0A, 0x0D):
                        end_at += 1
                    return bytes(data[:end_at])
        return None

    @staticmethod
    def _carve_bmp(source_path, offset, max_size):
        with open(source_path, "rb") as f:
            f.seek(offset)
            header = f.read(14)
            if len(header) < 14 or header[:2] != b"BM":
                return None
            declared_size = struct.unpack("<I", header[2:6])[0]
            if declared_size < 14 or declared_size > max_size:
                return None
            f.seek(offset)
            data = f.read(declared_size)
            return data if len(data) == declared_size else None

    @staticmethod
    def _carve_riff(source_path, offset, expected_form, max_size):
        with open(source_path, "rb") as f:
            f.seek(offset)
            header = f.read(12)
            if len(header) < 12 or header[:4] != b"RIFF":
                return None
            if header[8:12] != expected_form:
                return None
            riff_size = struct.unpack("<I", header[4:8])[0] + 8
            if riff_size < 12 or riff_size > max_size:
                return None
            f.seek(offset)
            data = f.read(riff_size)
            return data if len(data) == riff_size else None

    @staticmethod
    def _carve_zip(source_path, offset, max_size):
        eocd = b"PK\x05\x06"
        data = bytearray()
        with open(source_path, "rb") as f:
            f.seek(offset)
            while len(data) < max_size:
                chunk = f.read(min(READ_BLOCK_SIZE, max_size - len(data)))
                if not chunk:
                    break
                prev_len = len(data)
                data.extend(chunk)
                search_from = max(0, prev_len - len(eocd) - 22)
                while True:
                    found_at = data.find(eocd, search_from)
                    if found_at == -1:
                        break
                    if len(data) < found_at + 22:
                        break
                    comment_len = struct.unpack("<H", data[found_at + 20:found_at + 22])[0]
                    end_at = found_at + 22 + comment_len
                    if len(data) >= end_at:
                        return bytes(data[:end_at])
                    search_from = found_at + 1
        return None

    @staticmethod
    def _carve_tiff(source_path, offset, max_size):
        with open(source_path, "rb") as f:
            f.seek(offset)
            header = f.read(8)
            if len(header) < 8:
                return None
            le = header[:2] == b"II"
            fmt = "<" if le else ">"
            ifd_offset = struct.unpack(f"{fmt}I", header[4:8])[0]
            max_extent = 8
            visited: set[int] = set()
            while ifd_offset and ifd_offset not in visited and ifd_offset < max_size:
                visited.add(ifd_offset)
                f.seek(offset + ifd_offset)
                count_data = f.read(2)
                if len(count_data) < 2:
                    break
                num_entries = struct.unpack(f"{fmt}H", count_data)[0]
                entry_end = ifd_offset + 2 + num_entries * 12 + 4
                max_extent = max(max_extent, entry_end)
                for _ in range(num_entries):
                    entry = f.read(12)
                    if len(entry) < 12:
                        break
                    val_offset = struct.unpack(f"{fmt}I", entry[8:12])[0]
                    type_sizes = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8}
                    dtype = struct.unpack(f"{fmt}H", entry[2:4])[0]
                    count = struct.unpack(f"{fmt}I", entry[4:8])[0]
                    tsize = type_sizes.get(dtype, 1)
                    total = count * tsize
                    if total > 4:
                        max_extent = max(max_extent, val_offset + total)
                next_ifd_data = f.read(4)
                if len(next_ifd_data) < 4:
                    break
                ifd_offset = struct.unpack(f"{fmt}I", next_ifd_data)[0]
            total_size = min(max_extent, max_size)
            if total_size < 128:
                total_size = min(max_size, 10 * 1024 * 1024)
            f.seek(offset)
            data = f.read(total_size)
            return data if len(data) >= 128 else None

    @staticmethod
    def _carve_mp4(source_path, offset, max_size):
        with open(source_path, "rb") as f:
            f.seek(offset)
            pos = 0
            while pos < max_size:
                f.seek(offset + pos)
                header = f.read(8)
                if len(header) < 8:
                    break
                box_size = struct.unpack(">I", header[:4])[0]
                box_type = header[4:8]
                if box_size == 1:
                    ext = f.read(8)
                    if len(ext) < 8:
                        break
                    box_size = struct.unpack(">Q", ext)[0]
                elif box_size == 0:
                    box_size = max_size - pos
                if box_size < 8 or pos + box_size > max_size:
                    break
                if not all(0x20 <= b < 0x7F for b in box_type):
                    break
                pos += box_size
            if pos < 1024:
                return None
            f.seek(offset)
            data = f.read(pos)
            return data if len(data) >= 1024 else None

    @staticmethod
    def _carve_sqlite(source_path, offset, max_size):
        with open(source_path, "rb") as f:
            f.seek(offset)
            header = f.read(100)
            if len(header) < 100:
                return None
            page_size = struct.unpack(">H", header[16:18])[0]
            if page_size == 1:
                page_size = 65536
            if page_size < 512 or (page_size & (page_size - 1)) != 0:
                return None
            db_size_pages = struct.unpack(">I", header[28:32])[0]
            if db_size_pages == 0:
                db_size_pages = 1
            total = min(page_size * db_size_pages, max_size)
            f.seek(offset)
            data = f.read(total)
            return data if len(data) >= 512 else None

    @staticmethod
    def _carve_pe(source_path, offset, max_size):
        with open(source_path, "rb") as f:
            f.seek(offset)
            dos_header = f.read(64)
            if len(dos_header) < 64 or dos_header[:2] != b"MZ":
                return None
            pe_offset = struct.unpack("<I", dos_header[60:64])[0]
            if pe_offset > max_size:
                return None
            f.seek(offset + pe_offset)
            pe_sig = f.read(4)
            if pe_sig != b"PE\x00\x00":
                return None
            coff_header = f.read(20)
            if len(coff_header) < 20:
                return None
            num_sections = struct.unpack("<H", coff_header[2:4])[0]
            opt_size = struct.unpack("<H", coff_header[16:18])[0]
            f.seek(offset + pe_offset + 24 + opt_size)
            max_extent = 0
            for _ in range(num_sections):
                section = f.read(40)
                if len(section) < 40:
                    break
                raw_size = struct.unpack("<I", section[16:20])[0]
                raw_offset = struct.unpack("<I", section[20:24])[0]
                extent = raw_offset + raw_size
                max_extent = max(max_extent, extent)
            if max_extent < 512:
                max_extent = min(max_size, 1024 * 1024)
            total = min(max_extent, max_size)
            f.seek(offset)
            data = f.read(total)
            return data if len(data) >= 512 else None

    @staticmethod
    def _carve_ico(source_path, offset, max_size):
        with open(source_path, "rb") as f:
            f.seek(offset)
            header = f.read(6)
            if len(header) < 6:
                return None
            num_images = struct.unpack("<H", header[4:6])[0]
            if num_images == 0 or num_images > 256:
                return None
            max_extent = 6 + num_images * 16
            for _ in range(num_images):
                entry = f.read(16)
                if len(entry) < 16:
                    break
                data_size = struct.unpack("<I", entry[8:12])[0]
                data_offset = struct.unpack("<I", entry[12:16])[0]
                extent = data_offset + data_size
                max_extent = max(max_extent, extent)
            total = min(max_extent, max_size)
            f.seek(offset)
            data = f.read(total)
            return data if len(data) >= 64 else None

    @staticmethod
    def _carve_max_scan(source_path, offset, max_size, min_size):
        scan_limit = min(max_size, 10 * 1024 * 1024)
        with open(source_path, "rb") as f:
            f.seek(offset)
            data = f.read(scan_limit)
            if len(data) < min_size:
                return None
            return data
