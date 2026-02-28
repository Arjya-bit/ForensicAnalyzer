"""
NTFS $MFT (Master File Table) Parser.

Parses MFT entries to extract:
  - $Standard_Information ($SI) timestamps
  - $File_Name ($FN) timestamps
  - File sizes (logical vs physical for slack space analysis)
  - Cluster runs (data attribute)
  - Deleted file detection

Works with raw MFT files extracted from disk images.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import BinaryIO

# NTFS epoch: January 1, 1601
NTFS_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)

# MFT entry signature
MFT_SIGNATURE = b"FILE"

# Attribute type IDs
ATTR_STANDARD_INFORMATION = 0x10
ATTR_FILE_NAME = 0x30
ATTR_DATA = 0x80
ATTR_INDEX_ROOT = 0x90
ATTR_INDEX_ALLOCATION = 0xA0

# File flags
FILE_FLAG_DIRECTORY = 0x02
FILE_FLAG_DELETED = 0x00  # In-use flag is 0x01


def ntfs_to_datetime(ntfs_timestamp: int) -> datetime | None:
    """Convert NTFS 64-bit timestamp to Python datetime."""
    if ntfs_timestamp == 0:
        return None
    try:
        # NTFS timestamp is 100-nanosecond intervals since 1601-01-01
        microseconds = ntfs_timestamp // 10
        return NTFS_EPOCH + timedelta(microseconds=microseconds)
    except (OverflowError, OSError, ValueError):
        return None


@dataclass
class NTFSTimestamps:
    """NTFS timestamp set (MACE: Modified, Accessed, Created, Entry-modified)."""
    created: datetime | None = None
    modified: datetime | None = None
    accessed: datetime | None = None
    entry_modified: datetime | None = None

    def to_dict(self) -> dict:
        return {
            "created": self.created.isoformat() if self.created else None,
            "modified": self.modified.isoformat() if self.modified else None,
            "accessed": self.accessed.isoformat() if self.accessed else None,
            "entry_modified": self.entry_modified.isoformat() if self.entry_modified else None,
        }


@dataclass
class ClusterRun:
    """A single data run in an MFT data attribute."""
    start_cluster: int
    length_clusters: int


@dataclass
class MFTEntry:
    """Parsed MFT entry with all forensic-relevant attributes."""
    entry_number: int
    sequence_number: int
    is_in_use: bool
    is_directory: bool
    filename: str = ""
    parent_entry: int = 0
    si_timestamps: NTFSTimestamps = field(default_factory=NTFSTimestamps)
    fn_timestamps: NTFSTimestamps = field(default_factory=NTFSTimestamps)
    logical_size: int = 0
    physical_size: int = 0
    cluster_runs: list[ClusterRun] = field(default_factory=list)
    raw_offset: int = 0  # Offset of this entry in the MFT file

    @property
    def is_timestomped(self) -> bool:
        """
        Detect timestomping: $SI creation date significantly differs from $FN creation date.
        Attackers typically alter $SI but $FN is kernel-protected.
        """
        if not self.si_timestamps.created or not self.fn_timestamps.created:
            return False
        delta = abs((self.si_timestamps.created - self.fn_timestamps.created).total_seconds())
        # If more than 1 hour difference, flag as suspicious
        return delta > 3600

    @property
    def timestamp_delta_seconds(self) -> float | None:
        """Absolute difference between $SI and $FN creation times in seconds."""
        if not self.si_timestamps.created or not self.fn_timestamps.created:
            return None
        return abs((self.si_timestamps.created - self.fn_timestamps.created).total_seconds())

    @property
    def slack_space_size(self) -> int:
        """Bytes of slack space (physical - logical)."""
        if self.physical_size > self.logical_size:
            return self.physical_size - self.logical_size
        return 0

    def to_dict(self) -> dict:
        return {
            "entry_number": self.entry_number,
            "sequence_number": self.sequence_number,
            "is_in_use": self.is_in_use,
            "is_directory": self.is_directory,
            "filename": self.filename,
            "parent_entry": self.parent_entry,
            "si_timestamps": self.si_timestamps.to_dict(),
            "fn_timestamps": self.fn_timestamps.to_dict(),
            "logical_size": self.logical_size,
            "physical_size": self.physical_size,
            "is_timestomped": self.is_timestomped,
            "slack_space_size": self.slack_space_size,
        }


class MFTParser:
    """
    Parse raw NTFS $MFT file.

    Usage:
        parser = MFTParser()
        entries = parser.parse_file("/path/to/$MFT")
    """

    def __init__(self, entry_size: int = 1024) -> None:
        self.entry_size = entry_size

    def parse_file(
        self,
        mft_path: str,
        max_entries: int = 0,
        callback: callable = None,
    ) -> list[MFTEntry]:
        """Parse all entries from an MFT file."""
        entries = []
        with open(mft_path, "rb") as f:
            entry_num = 0
            while True:
                raw = f.read(self.entry_size)
                if not raw or len(raw) < self.entry_size:
                    break
                entry = self._parse_entry(raw, entry_num, entry_num * self.entry_size)
                if entry is not None:
                    entries.append(entry)
                    if callback:
                        callback(entry)
                entry_num += 1
                if max_entries and entry_num >= max_entries:
                    break
        return entries

    def parse_stream(
        self,
        stream: BinaryIO,
        max_entries: int = 0,
    ) -> list[MFTEntry]:
        """Parse MFT entries from a binary stream."""
        entries = []
        entry_num = 0
        while True:
            raw = stream.read(self.entry_size)
            if not raw or len(raw) < self.entry_size:
                break
            entry = self._parse_entry(raw, entry_num, entry_num * self.entry_size)
            if entry is not None:
                entries.append(entry)
            entry_num += 1
            if max_entries and entry_num >= max_entries:
                break
        return entries

    def _parse_entry(self, data: bytes, entry_number: int, raw_offset: int) -> MFTEntry | None:
        """Parse a single MFT entry from raw bytes."""
        # Validate signature
        if data[:4] != MFT_SIGNATURE:
            return None

        # Apply fixup array
        data = self._apply_fixup(bytearray(data))
        if data is None:
            return None

        # Parse entry header
        flags = struct.unpack_from("<H", data, 22)[0]
        is_in_use = bool(flags & 0x01)
        is_directory = bool(flags & 0x02)
        sequence_number = struct.unpack_from("<H", data, 16)[0]

        entry = MFTEntry(
            entry_number=entry_number,
            sequence_number=sequence_number,
            is_in_use=is_in_use,
            is_directory=is_directory,
            raw_offset=raw_offset,
        )

        # Parse attributes
        attr_offset = struct.unpack_from("<H", data, 20)[0]
        self._parse_attributes(data, attr_offset, entry)

        return entry

    def _apply_fixup(self, data: bytearray) -> bytearray | None:
        """Apply MFT fixup array to repair sector boundaries."""
        if len(data) < 48:
            return None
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
            stored = struct.unpack_from("<H", data, sector_end)[0]
            if stored != signature:
                return data  # Fixup mismatch, return as-is
            replacement = struct.unpack_from("<H", data, fixup_offset + i * 2)[0]
            struct.pack_into("<H", data, sector_end, replacement)

        return data

    def _parse_attributes(self, data: bytes, offset: int, entry: MFTEntry) -> None:
        """Walk the attribute list and parse relevant attributes."""
        while offset + 8 < len(data):
            attr_type = struct.unpack_from("<I", data, offset)[0]
            if attr_type == 0xFFFFFFFF:
                break
            attr_length = struct.unpack_from("<I", data, offset + 4)[0]
            if attr_length == 0 or offset + attr_length > len(data):
                break

            attr_data = data[offset:offset + attr_length]

            if attr_type == ATTR_STANDARD_INFORMATION:
                self._parse_standard_info(attr_data, entry)
            elif attr_type == ATTR_FILE_NAME:
                self._parse_file_name(attr_data, entry)
            elif attr_type == ATTR_DATA:
                self._parse_data_attr(attr_data, entry)

            offset += attr_length

    def _parse_standard_info(self, attr_data: bytes, entry: MFTEntry) -> None:
        """Parse $Standard_Information attribute for timestamps."""
        # Resident attribute: content starts after header
        if len(attr_data) < 24:
            return
        non_resident = attr_data[8]
        if non_resident:
            return

        content_offset = struct.unpack_from("<H", attr_data, 20)[0]
        content = attr_data[content_offset:]

        if len(content) < 48:
            return

        created = struct.unpack_from("<Q", content, 0)[0]
        modified = struct.unpack_from("<Q", content, 8)[0]
        entry_mod = struct.unpack_from("<Q", content, 16)[0]
        accessed = struct.unpack_from("<Q", content, 24)[0]

        entry.si_timestamps = NTFSTimestamps(
            created=ntfs_to_datetime(created),
            modified=ntfs_to_datetime(modified),
            accessed=ntfs_to_datetime(accessed),
            entry_modified=ntfs_to_datetime(entry_mod),
        )

    def _parse_file_name(self, attr_data: bytes, entry: MFTEntry) -> None:
        """Parse $File_Name attribute for timestamps and filename."""
        if len(attr_data) < 24:
            return
        non_resident = attr_data[8]
        if non_resident:
            return

        content_offset = struct.unpack_from("<H", attr_data, 20)[0]
        content = attr_data[content_offset:]

        if len(content) < 66:
            return

        parent_ref = struct.unpack_from("<Q", content, 0)[0]
        entry.parent_entry = parent_ref & 0x0000FFFFFFFFFFFF

        created = struct.unpack_from("<Q", content, 8)[0]
        modified = struct.unpack_from("<Q", content, 16)[0]
        entry_mod = struct.unpack_from("<Q", content, 24)[0]
        accessed = struct.unpack_from("<Q", content, 32)[0]

        entry.fn_timestamps = NTFSTimestamps(
            created=ntfs_to_datetime(created),
            modified=ntfs_to_datetime(modified),
            accessed=ntfs_to_datetime(accessed),
            entry_modified=ntfs_to_datetime(entry_mod),
        )

        # Logical and physical sizes from $FN
        entry.logical_size = struct.unpack_from("<Q", content, 40)[0]
        entry.physical_size = struct.unpack_from("<Q", content, 48)[0]

        # Filename
        name_length = content[64]
        name_namespace = content[65]
        if name_length > 0 and len(content) >= 66 + name_length * 2:
            try:
                entry.filename = content[66:66 + name_length * 2].decode("utf-16-le", errors="replace")
            except Exception:
                entry.filename = f"<entry_{entry.entry_number}>"

    def _parse_data_attr(self, attr_data: bytes, entry: MFTEntry) -> None:
        """Parse $DATA attribute for cluster runs."""
        if len(attr_data) < 24:
            return
        non_resident = attr_data[8]
        if not non_resident:
            return  # Resident data, no cluster runs

        if len(attr_data) < 64:
            return

        run_offset = struct.unpack_from("<H", attr_data, 32)[0]
        real_size = struct.unpack_from("<Q", attr_data, 48)[0]

        if real_size > 0:
            entry.logical_size = max(entry.logical_size, real_size)

        # Parse data runs
        entry.cluster_runs = self._parse_data_runs(attr_data[run_offset:])

    @staticmethod
    def _parse_data_runs(data: bytes) -> list[ClusterRun]:
        """Parse NTFS data run list."""
        runs = []
        offset = 0
        prev_cluster = 0

        while offset < len(data):
            header = data[offset]
            if header == 0:
                break
            offset += 1

            length_size = header & 0x0F
            offset_size = (header >> 4) & 0x0F

            if length_size == 0 or offset + length_size + offset_size > len(data):
                break

            # Read length
            run_length = int.from_bytes(data[offset:offset + length_size], "little", signed=False)
            offset += length_size

            # Read offset (signed)
            if offset_size > 0:
                run_offset_bytes = data[offset:offset + offset_size]
                run_offset = int.from_bytes(run_offset_bytes, "little", signed=True)
                offset += offset_size
                prev_cluster += run_offset
            else:
                # Sparse run
                prev_cluster = 0

            if run_length > 0:
                runs.append(ClusterRun(
                    start_cluster=prev_cluster,
                    length_clusters=run_length,
                ))

        return runs


def find_timestomped_entries(entries: list[MFTEntry]) -> list[MFTEntry]:
    """Filter entries that show timestomping indicators."""
    return [e for e in entries if e.is_timestomped]


def find_deleted_entries(entries: list[MFTEntry]) -> list[MFTEntry]:
    """Filter entries marked as deleted (not in use)."""
    return [e for e in entries if not e.is_in_use and e.filename]


def find_entries_with_slack(entries: list[MFTEntry], min_slack: int = 64) -> list[MFTEntry]:
    """Filter entries with significant slack space."""
    return [e for e in entries if e.slack_space_size >= min_slack]


def find_entry_by_cluster(entries: list[MFTEntry], cluster: int) -> MFTEntry | None:
    """Find MFT entry that owns a given cluster."""
    for entry in entries:
        for run in entry.cluster_runs:
            if run.start_cluster <= cluster < run.start_cluster + run.length_clusters:
                return entry
    return None
