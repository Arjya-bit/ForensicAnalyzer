"""
NTFS $I30 (Directory Index) Slack Space Parser.

Carves deleted directory entries from $I30 index slack space.
These entries survive file deletion and contain original filenames,
timestamps, and sizes — even after the MFT entry is overwritten.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from datetime import datetime

from forensic_analyzer.parsers.mft_parser import ntfs_to_datetime, NTFSTimestamps


# Index entry flags
INDEX_ENTRY_NODE = 0x01
INDEX_ENTRY_END = 0x02


@dataclass
class I30Entry:
    """A parsed $I30 directory index entry (including deleted/slack entries)."""
    parent_reference: int
    parent_entry_number: int
    filename: str
    timestamps: NTFSTimestamps
    logical_size: int
    physical_size: int
    file_flags: int
    is_directory: bool
    from_slack: bool  # True if recovered from slack space
    raw_offset: int

    def to_dict(self) -> dict:
        return {
            "filename": self.filename,
            "parent_entry_number": self.parent_entry_number,
            "timestamps": self.timestamps.to_dict(),
            "logical_size": self.logical_size,
            "physical_size": self.physical_size,
            "is_directory": self.is_directory,
            "from_slack": self.from_slack,
        }


class I30Parser:
    """
    Parse $I30 index records and their slack space.

    Can parse both:
      - $INDEX_ROOT attribute data (resident, small directories)
      - $INDEX_ALLOCATION attribute data (non-resident, large directories)
    """

    def __init__(self) -> None:
        self.entries: list[I30Entry] = []
        self.slack_entries: list[I30Entry] = []

    def parse_index_data(
        self,
        data: bytes,
        parse_slack: bool = True,
    ) -> list[I30Entry]:
        """
        Parse $I30 index records.
        Handles both INDEX_ROOT and INDEX_ALLOCATION formats.
        """
        self.entries = []
        self.slack_entries = []

        if not data or len(data) < 24:
            return self.entries

        # Detect if this is INDEX_ROOT (starts with index header)
        # or INDEX_ALLOCATION (starts with INDX signature)
        if data[:4] == b"INDX":
            self._parse_index_allocation(data, parse_slack)
        else:
            # Assume it's raw index node data
            self._parse_index_node(data, 0, len(data), parse_slack)

        return self.entries

    def parse_file(
        self,
        path: str,
        parse_slack: bool = True,
    ) -> list[I30Entry]:
        """Parse $I30 data from a file."""
        with open(path, "rb") as f:
            data = f.read()
        return self.parse_index_data(data, parse_slack)

    def _parse_index_allocation(self, data: bytes, parse_slack: bool) -> None:
        """Parse INDEX_ALLOCATION records (4096-byte blocks with INDX signature)."""
        block_size = 4096
        offset = 0

        while offset + block_size <= len(data):
            block = data[offset:offset + block_size]

            if block[:4] != b"INDX":
                offset += block_size
                continue

            # Apply fixup
            block = self._apply_indx_fixup(bytearray(block))

            # Index node header starts at offset 24 in INDX record
            if len(block) < 28:
                offset += block_size
                continue

            node_offset = struct.unpack_from("<I", block, 24)[0] + 24
            node_size = struct.unpack_from("<I", block, 28)[0] + 24
            alloc_size = struct.unpack_from("<I", block, 32)[0] + 24 if len(block) > 32 else block_size

            # Parse active entries
            self._parse_index_entries(block, node_offset, node_size, offset, is_slack=False)

            # Parse slack space (between end of active entries and end of allocation)
            if parse_slack and node_size < alloc_size:
                self._carve_slack_entries(block, node_size, min(alloc_size, len(block)), offset)

            offset += block_size

    def _parse_index_node(self, data: bytes, start: int, end: int, parse_slack: bool) -> None:
        """Parse an index node's entries."""
        if len(data) < start + 16:
            return

        entries_offset = struct.unpack_from("<I", data, start)[0] + start
        entries_size = struct.unpack_from("<I", data, start + 4)[0] + start
        alloc_size = struct.unpack_from("<I", data, start + 8)[0] + start if start + 12 <= len(data) else end

        self._parse_index_entries(data, entries_offset, entries_size, 0, is_slack=False)

        if parse_slack and entries_size < alloc_size:
            self._carve_slack_entries(data, entries_size, min(alloc_size, len(data)), 0)

    def _parse_index_entries(
        self, data: bytes, start: int, end: int, base_offset: int, is_slack: bool,
    ) -> None:
        """Walk index entries within a node."""
        pos = start
        while pos + 16 < end and pos + 16 < len(data):
            entry_length = struct.unpack_from("<H", data, pos + 8)[0]
            if entry_length < 16 or pos + entry_length > len(data):
                break

            flags = struct.unpack_from("<I", data, pos + 12)[0]
            if flags & INDEX_ENTRY_END:
                break

            # Parse the $FN-like content within the index entry
            fn_offset = pos + 16  # $FN content starts after the index entry header
            entry = self._parse_fn_content(data, fn_offset, base_offset + pos, is_slack)
            if entry:
                if is_slack:
                    self.slack_entries.append(entry)
                self.entries.append(entry)

            pos += entry_length

    def _carve_slack_entries(
        self, data: bytes, start: int, end: int, base_offset: int,
    ) -> None:
        """Carve $FN structures from slack space."""
        pos = start
        while pos + 66 < end and pos + 66 < len(data):
            # Try to find $FN-like structure
            entry = self._parse_fn_content(data, pos, base_offset + pos, is_slack=True)
            if entry and entry.filename and len(entry.filename) > 0:
                self.slack_entries.append(entry)
                self.entries.append(entry)
                # Skip past this entry
                pos += 66 + len(entry.filename) * 2
            else:
                pos += 8  # Scan in 8-byte increments

    def _parse_fn_content(
        self, data: bytes, offset: int, raw_offset: int, is_slack: bool,
    ) -> I30Entry | None:
        """Parse $FILE_NAME attribute content from index entry."""
        if offset + 66 > len(data):
            return None

        parent_ref = struct.unpack_from("<Q", data, offset)[0]
        parent_entry = parent_ref & 0x0000FFFFFFFFFFFF

        # Validate parent entry number is reasonable
        if parent_entry > 0xFFFFFFFF:
            return None

        created = struct.unpack_from("<Q", data, offset + 8)[0]
        modified = struct.unpack_from("<Q", data, offset + 16)[0]
        entry_mod = struct.unpack_from("<Q", data, offset + 24)[0]
        accessed = struct.unpack_from("<Q", data, offset + 32)[0]
        logical_size = struct.unpack_from("<Q", data, offset + 40)[0]
        physical_size = struct.unpack_from("<Q", data, offset + 48)[0]
        file_flags = struct.unpack_from("<I", data, offset + 56)[0]

        name_length = data[offset + 64]
        name_namespace = data[offset + 65]

        if name_length == 0 or name_length > 255:
            return None
        if offset + 66 + name_length * 2 > len(data):
            return None

        try:
            filename = data[offset + 66:offset + 66 + name_length * 2].decode("utf-16-le", errors="replace")
        except Exception:
            return None

        # Basic validation: filename should have printable characters
        if not filename or not any(c.isprintable() for c in filename):
            return None

        timestamps = NTFSTimestamps(
            created=ntfs_to_datetime(created),
            modified=ntfs_to_datetime(modified),
            accessed=ntfs_to_datetime(accessed),
            entry_modified=ntfs_to_datetime(entry_mod),
        )

        return I30Entry(
            parent_reference=parent_ref,
            parent_entry_number=parent_entry,
            filename=filename,
            timestamps=timestamps,
            logical_size=logical_size,
            physical_size=physical_size,
            file_flags=file_flags,
            is_directory=bool(file_flags & 0x10000000),
            from_slack=is_slack,
            raw_offset=raw_offset,
        )

    @staticmethod
    def _apply_indx_fixup(data: bytearray) -> bytearray:
        """Apply fixup array to INDX record."""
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
            stored = struct.unpack_from("<H", data, sector_end)[0]
            if stored != signature:
                return data
            replacement = struct.unpack_from("<H", data, fixup_offset + i * 2)[0]
            struct.pack_into("<H", data, sector_end, replacement)

        return data
