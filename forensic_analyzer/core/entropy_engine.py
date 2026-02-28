"""
High-performance entropy analysis engine using numpy.

Provides:
  - Shannon entropy (vectorized with numpy)
  - Chi-Square goodness-of-fit test
  - Byte Frequency Distribution (BFD) analysis
  - Wipe pattern fingerprinting (Gutmann / DoD 5220.22-M)
  - Sliding-window block scanning with multiprocessing
  - Known-compression whitelisting
"""

from __future__ import annotations

import mmap
import os
import struct
import threading
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Callable

import numpy as np

from forensic_analyzer.core.constants import (
    ALL_MAGIC_PREFIXES,
    ALL_WIPE_PATTERNS,
    DEFAULT_ANOMALY_MIN_SIZE,
    DEFAULT_CHI_SQUARE_THRESHOLD,
    DEFAULT_ENTROPY_BLOCK_SIZE,
    DEFAULT_ENTROPY_THRESHOLD,
    SIGNATURES,
)


# ═══════════════════════════════════════════════════════════════════════════════
#  DATA CLASSES
# ═══════════════════════════════════════════════════════════════════════════════


@dataclass
class BlockResult:
    """Result for a single scanned block."""
    offset: int
    size: int
    entropy: float
    chi_square: float
    has_magic_bytes: bool
    matched_signature: str  # empty string if none
    is_zero_filled: bool
    is_ones_filled: bool
    wipe_pattern: str  # empty string if none
    sector_aligned: bool
    byte_freq: np.ndarray = field(default_factory=lambda: np.zeros(256, dtype=np.int64))

    @property
    def is_anomalous(self) -> bool:
        """High entropy, no magic bytes, not a known wipe pattern."""
        return (
            self.entropy > DEFAULT_ENTROPY_THRESHOLD
            and not self.has_magic_bytes
            and not self.is_zero_filled
            and not self.wipe_pattern
        )


@dataclass
class AnomalyRegion:
    """A contiguous region of anomalous high-entropy blocks."""
    start_offset: int
    end_offset: int
    block_count: int
    avg_entropy: float
    avg_chi_square: float
    sector_aligned: bool
    total_byte_freq: np.ndarray = field(default_factory=lambda: np.zeros(256, dtype=np.int64))

    @property
    def size(self) -> int:
        return self.end_offset - self.start_offset


@dataclass
class WipeRegion:
    """A contiguous region matching a wipe pattern."""
    start_offset: int
    end_offset: int
    pattern_name: str
    block_count: int

    @property
    def size(self) -> int:
        return self.end_offset - self.start_offset


@dataclass
class AbortedWipeBoundary:
    """Boundary where a wipe pattern abruptly ends."""
    offset: int
    wipe_pattern: str
    entropy_before: float
    entropy_after: float


@dataclass
class EntropyScanResult:
    """Aggregate result of a full entropy scan."""
    total_blocks: int = 0
    block_results: list[BlockResult] = field(default_factory=list)
    anomaly_regions: list[AnomalyRegion] = field(default_factory=list)
    wipe_regions: list[WipeRegion] = field(default_factory=list)
    aborted_wipe_boundaries: list[AbortedWipeBoundary] = field(default_factory=list)
    source_size: int = 0
    block_size: int = DEFAULT_ENTROPY_BLOCK_SIZE
    scan_cancelled: bool = False


# ═══════════════════════════════════════════════════════════════════════════════
#  VECTORIZED MATH (NUMPY)
# ═══════════════════════════════════════════════════════════════════════════════


def compute_entropy_np(data: bytes | np.ndarray) -> float:
    """Shannon entropy using numpy vectorization. Returns 0.0-8.0."""
    if isinstance(data, bytes):
        arr = np.frombuffer(data, dtype=np.uint8)
    else:
        arr = data
    if arr.size == 0:
        return 0.0
    counts = np.bincount(arr, minlength=256)
    probs = counts[counts > 0] / arr.size
    return float(-np.sum(probs * np.log2(probs)))


def compute_chi_square_np(data: bytes | np.ndarray) -> float:
    """
    Chi-Square goodness-of-fit test against uniform distribution.
    Low value (~250) = perfectly uniform (encrypted / true random).
    High value (>300) = non-uniform (compressed / normal data).
    Truly random data: expected ~256 (with df=255).
    """
    if isinstance(data, bytes):
        arr = np.frombuffer(data, dtype=np.uint8)
    else:
        arr = data
    if arr.size == 0:
        return 0.0
    counts = np.bincount(arr, minlength=256).astype(np.float64)
    expected = arr.size / 256.0
    chi_sq = np.sum((counts - expected) ** 2 / expected)
    return float(chi_sq)


def compute_byte_frequency(data: bytes | np.ndarray) -> np.ndarray:
    """Byte frequency distribution — histogram of 256 byte values."""
    if isinstance(data, bytes):
        arr = np.frombuffer(data, dtype=np.uint8)
    else:
        arr = data
    return np.bincount(arr, minlength=256).astype(np.int64)


def is_flat_bfd(byte_freq: np.ndarray, tolerance: float = 0.15) -> bool:
    """Check if BFD is approximately flat (uniform). True = likely encrypted."""
    if byte_freq.sum() == 0:
        return False
    normalized = byte_freq / byte_freq.sum()
    expected = 1.0 / 256.0
    max_deviation = np.max(np.abs(normalized - expected))
    return float(max_deviation) < (expected * tolerance)


# ═══════════════════════════════════════════════════════════════════════════════
#  SIGNATURE & PATTERN MATCHING
# ═══════════════════════════════════════════════════════════════════════════════


def check_magic_bytes(data: bytes) -> tuple[bool, str]:
    """Check if data starts with any known file signature."""
    for sig in SIGNATURES:
        if data[:len(sig.start)] == sig.start:
            # For RIFF-based, also check form type
            if sig.form_type is not None:
                if len(data) >= 12 and data[8:12] == sig.form_type:
                    return True, sig.label
                continue
            # For MP4, validate box type
            if sig.key == "mp4":
                if len(data) >= 8:
                    box_type = data[4:8]
                    if box_type in (b"ftyp", b"moov", b"mdat", b"free", b"skip", b"wide"):
                        return True, sig.label
                continue
            return True, sig.label
    return False, ""


def check_wipe_pattern(data: bytes) -> str:
    """Check if data matches a known wipe pattern. Returns pattern name or ''."""
    if len(data) < 16:
        return ""
    # Check if entire block is a single repeated byte
    first = data[0:1]
    if data == first * len(data):
        val = data[0]
        if val == 0x00:
            return "Zero-fill (0x00)"
        elif val == 0xFF:
            return "Ones-fill (0xFF)"
        elif val == 0xF6:
            return "DoD Pass 3 (0xF6)"
        elif val == 0x55:
            return "Gutmann Pass 5 (0x55)"
        elif val == 0xAA:
            return "Gutmann Pass 6 (0xAA)"

    # Check for multi-byte Gutmann patterns
    sample = data[:48]  # Check first 48 bytes
    for name, pattern in ALL_WIPE_PATTERNS.items():
        if len(pattern) == 0:
            continue
        # Tile pattern to match sample length
        tiled = (pattern * ((len(sample) // len(pattern)) + 1))[:len(sample)]
        if sample == tiled:
            return name

    return ""


# ═══════════════════════════════════════════════════════════════════════════════
#  BLOCK SCANNING (SINGLE BLOCK)
# ═══════════════════════════════════════════════════════════════════════════════


def scan_block(data: bytes, offset: int, block_size: int) -> BlockResult:
    """Analyze a single block of data and return BlockResult."""
    arr = np.frombuffer(data, dtype=np.uint8)

    entropy = compute_entropy_np(arr)
    chi_square = compute_chi_square_np(arr)
    byte_freq = compute_byte_frequency(arr)
    has_magic, sig_name = check_magic_bytes(data)
    is_zero = bool(np.all(arr == 0))
    is_ones = bool(np.all(arr == 0xFF))
    wipe = check_wipe_pattern(data)
    aligned = (offset % 512 == 0)

    return BlockResult(
        offset=offset,
        size=block_size,
        entropy=entropy,
        chi_square=chi_square,
        has_magic_bytes=has_magic,
        matched_signature=sig_name,
        is_zero_filled=is_zero,
        is_ones_filled=is_ones,
        wipe_pattern=wipe,
        sector_aligned=aligned,
        byte_freq=byte_freq,
    )


def _scan_chunk_worker(
    source_path: str,
    chunk_offset: int,
    chunk_size: int,
    block_size: int,
) -> list[BlockResult]:
    """Worker function for multiprocessing: scan a chunk of blocks."""
    results = []
    with open(source_path, "rb") as f:
        f.seek(chunk_offset)
        pos = 0
        while pos < chunk_size:
            data = f.read(block_size)
            if not data:
                break
            if len(data) < block_size:
                # Pad last block
                data = data + b"\x00" * (block_size - len(data))
            block_offset = chunk_offset + pos
            result = scan_block(data, block_offset, block_size)
            results.append(result)
            pos += block_size
    return results


# ═══════════════════════════════════════════════════════════════════════════════
#  ENTROPY SCANNER (FULL DISK / IMAGE)
# ═══════════════════════════════════════════════════════════════════════════════


class EntropyScanner:
    """
    High-performance entropy scanner using numpy + multiprocessing.

    Scans source in fixed blocks, computes entropy/chi-square for each block,
    detects anomalies, wipe patterns, and aborted wipe boundaries.
    """

    def __init__(
        self,
        block_size: int = DEFAULT_ENTROPY_BLOCK_SIZE,
        entropy_threshold: float = DEFAULT_ENTROPY_THRESHOLD,
        chi_square_threshold: float = DEFAULT_CHI_SQUARE_THRESHOLD,
        anomaly_min_size: int = DEFAULT_ANOMALY_MIN_SIZE,
        max_workers: int | None = None,
    ) -> None:
        self.block_size = block_size
        self.entropy_threshold = entropy_threshold
        self.chi_square_threshold = chi_square_threshold
        self.anomaly_min_size = anomaly_min_size
        self.max_workers = max_workers or max(1, (os.cpu_count() or 2) - 1)

    def scan(
        self,
        source_path: str,
        source_size: int,
        progress_cb: Callable[[int, int], None] | None = None,
        log_cb: Callable[[str], None] | None = None,
        stop_event: threading.Event | None = None,
    ) -> EntropyScanResult:
        """
        Run full entropy scan on source.

        Uses multiprocessing to distribute block scanning across CPU cores.
        Falls back to single-threaded if multiprocessing fails.
        """
        result = EntropyScanResult(
            source_size=source_size,
            block_size=self.block_size,
        )

        if source_size == 0:
            return result

        total_blocks = (source_size + self.block_size - 1) // self.block_size
        result.total_blocks = total_blocks

        # Determine chunk sizes for worker distribution
        # Each worker gets a chunk of ~4MB (multiple blocks)
        worker_chunk = max(self.block_size, 4 * 1024 * 1024)
        worker_chunk = (worker_chunk // self.block_size) * self.block_size
        num_chunks = (source_size + worker_chunk - 1) // worker_chunk

        if log_cb:
            log_cb(
                f"Entropy scan: {total_blocks} blocks x {self.block_size}B, "
                f"{num_chunks} chunks across {self.max_workers} workers"
            )

        all_blocks: list[BlockResult] = []
        processed_bytes = 0

        try:
            with ProcessPoolExecutor(max_workers=self.max_workers) as executor:
                futures = {}
                for i in range(num_chunks):
                    if stop_event and stop_event.is_set():
                        result.scan_cancelled = True
                        break
                    chunk_offset = i * worker_chunk
                    chunk_sz = min(worker_chunk, source_size - chunk_offset)
                    future = executor.submit(
                        _scan_chunk_worker,
                        source_path, chunk_offset, chunk_sz, self.block_size,
                    )
                    futures[future] = chunk_offset

                for future in as_completed(futures):
                    if stop_event and stop_event.is_set():
                        result.scan_cancelled = True
                        break
                    try:
                        chunk_results = future.result(timeout=300)
                        all_blocks.extend(chunk_results)
                        processed_bytes += sum(b.size for b in chunk_results)
                        if progress_cb:
                            progress_cb(processed_bytes, source_size)
                    except Exception as exc:
                        if log_cb:
                            log_cb(f"Worker error: {exc}")
        except Exception:
            # Fallback to single-threaded scanning
            if log_cb:
                log_cb("Multiprocessing unavailable, falling back to single-threaded scan")
            all_blocks = self._scan_single_threaded(
                source_path, source_size, progress_cb, log_cb, stop_event
            )
            if stop_event and stop_event.is_set():
                result.scan_cancelled = True

        # Sort by offset
        all_blocks.sort(key=lambda b: b.offset)
        result.block_results = all_blocks

        # Post-processing: detect anomaly regions, wipe regions, aborted boundaries
        if not result.scan_cancelled:
            result.anomaly_regions = self._find_anomaly_regions(all_blocks)
            result.wipe_regions = self._find_wipe_regions(all_blocks)
            result.aborted_wipe_boundaries = self._find_aborted_wipe_boundaries(all_blocks)

            if log_cb:
                log_cb(
                    f"Entropy scan complete: {len(result.anomaly_regions)} anomaly regions, "
                    f"{len(result.wipe_regions)} wipe regions, "
                    f"{len(result.aborted_wipe_boundaries)} aborted wipe boundaries"
                )

        return result

    def _scan_single_threaded(
        self,
        source_path: str,
        source_size: int,
        progress_cb: Callable[[int, int], None] | None,
        log_cb: Callable[[str], None] | None,
        stop_event: threading.Event | None,
    ) -> list[BlockResult]:
        """Fallback single-threaded scanner."""
        blocks = []
        with open(source_path, "rb") as f:
            offset = 0
            while offset < source_size:
                if stop_event and stop_event.is_set():
                    break
                data = f.read(self.block_size)
                if not data:
                    break
                if len(data) < self.block_size:
                    data = data + b"\x00" * (self.block_size - len(data))
                block = scan_block(data, offset, self.block_size)
                blocks.append(block)
                offset += self.block_size
                if progress_cb:
                    progress_cb(offset, source_size)
        return blocks

    def _find_anomaly_regions(self, blocks: list[BlockResult]) -> list[AnomalyRegion]:
        """Merge contiguous anomalous blocks into regions."""
        regions = []
        current_blocks: list[BlockResult] = []

        for block in blocks:
            is_high_entropy_no_sig = (
                block.entropy > self.entropy_threshold
                and not block.has_magic_bytes
                and not block.is_zero_filled
                and not block.is_ones_filled
                and not block.wipe_pattern
            )
            if is_high_entropy_no_sig:
                current_blocks.append(block)
            else:
                if current_blocks:
                    region = self._blocks_to_anomaly_region(current_blocks)
                    if region.size >= self.anomaly_min_size:
                        regions.append(region)
                    current_blocks = []

        if current_blocks:
            region = self._blocks_to_anomaly_region(current_blocks)
            if region.size >= self.anomaly_min_size:
                regions.append(region)

        return regions

    def _blocks_to_anomaly_region(self, blocks: list[BlockResult]) -> AnomalyRegion:
        """Create an AnomalyRegion from a list of contiguous blocks."""
        total_freq = np.zeros(256, dtype=np.int64)
        for b in blocks:
            total_freq += b.byte_freq
        return AnomalyRegion(
            start_offset=blocks[0].offset,
            end_offset=blocks[-1].offset + blocks[-1].size,
            block_count=len(blocks),
            avg_entropy=float(np.mean([b.entropy for b in blocks])),
            avg_chi_square=float(np.mean([b.chi_square for b in blocks])),
            sector_aligned=(blocks[0].offset % 512 == 0),
            total_byte_freq=total_freq,
        )

    def _find_wipe_regions(self, blocks: list[BlockResult]) -> list[WipeRegion]:
        """Merge contiguous blocks with the same wipe pattern."""
        regions = []
        current_pattern = ""
        current_blocks: list[BlockResult] = []

        for block in blocks:
            pattern = block.wipe_pattern
            if pattern and pattern == current_pattern:
                current_blocks.append(block)
            else:
                if current_blocks and current_pattern:
                    regions.append(WipeRegion(
                        start_offset=current_blocks[0].offset,
                        end_offset=current_blocks[-1].offset + current_blocks[-1].size,
                        pattern_name=current_pattern,
                        block_count=len(current_blocks),
                    ))
                if pattern:
                    current_pattern = pattern
                    current_blocks = [block]
                else:
                    current_pattern = ""
                    current_blocks = []

        if current_blocks and current_pattern:
            regions.append(WipeRegion(
                start_offset=current_blocks[0].offset,
                end_offset=current_blocks[-1].offset + current_blocks[-1].size,
                pattern_name=current_pattern,
                block_count=len(current_blocks),
            ))

        return regions

    def _find_aborted_wipe_boundaries(self, blocks: list[BlockResult]) -> list[AbortedWipeBoundary]:
        """Detect where a wipe pattern abruptly stops."""
        boundaries = []
        for i in range(1, len(blocks)):
            prev = blocks[i - 1]
            curr = blocks[i]
            # Transition from wipe/zero to normal entropy
            if (prev.wipe_pattern or prev.is_zero_filled or prev.is_ones_filled):
                if not curr.wipe_pattern and not curr.is_zero_filled and not curr.is_ones_filled:
                    if 2.0 < curr.entropy < 7.0:
                        boundaries.append(AbortedWipeBoundary(
                            offset=curr.offset,
                            wipe_pattern=prev.wipe_pattern or ("Zero-fill" if prev.is_zero_filled else "Ones-fill"),
                            entropy_before=prev.entropy,
                            entropy_after=curr.entropy,
                        ))
        return boundaries
