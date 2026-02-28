"""
NTFS $USN Journal ($Extend\\$UsnJrnl:$J) Parser.

Parses USN Journal records to track:
  - File creation, modification, deletion, rename events
  - Massive data write events (hidden volume creation)
  - Journal gaps (evidence of tampering / clearing)
  - Orphaned writes (writes without corresponding MFT growth)
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from forensic_analyzer.parsers.mft_parser import NTFS_EPOCH, ntfs_to_datetime


# USN_REASON flags
USN_REASON_DATA_OVERWRITE = 0x00000001
USN_REASON_DATA_EXTEND = 0x00000002
USN_REASON_DATA_TRUNCATION = 0x00000004
USN_REASON_NAMED_DATA_OVERWRITE = 0x00000010
USN_REASON_NAMED_DATA_EXTEND = 0x00000020
USN_REASON_NAMED_DATA_TRUNCATION = 0x00000040
USN_REASON_FILE_CREATE = 0x00000100
USN_REASON_FILE_DELETE = 0x00000200
USN_REASON_EA_CHANGE = 0x00000400
USN_REASON_SECURITY_CHANGE = 0x00000800
USN_REASON_RENAME_OLD_NAME = 0x00001000
USN_REASON_RENAME_NEW_NAME = 0x00002000
USN_REASON_INDEXABLE_CHANGE = 0x00004000
USN_REASON_BASIC_INFO_CHANGE = 0x00008000
USN_REASON_HARD_LINK_CHANGE = 0x00010000
USN_REASON_COMPRESSION_CHANGE = 0x00020000
USN_REASON_ENCRYPTION_CHANGE = 0x00040000
USN_REASON_OBJECT_ID_CHANGE = 0x00080000
USN_REASON_REPARSE_POINT_CHANGE = 0x00100000
USN_REASON_STREAM_CHANGE = 0x00200000
USN_REASON_CLOSE = 0x80000000

REASON_MAP = {
    USN_REASON_DATA_OVERWRITE: "DATA_OVERWRITE",
    USN_REASON_DATA_EXTEND: "DATA_EXTEND",
    USN_REASON_DATA_TRUNCATION: "DATA_TRUNCATION",
    USN_REASON_NAMED_DATA_OVERWRITE: "NAMED_DATA_OVERWRITE",
    USN_REASON_NAMED_DATA_EXTEND: "NAMED_DATA_EXTEND",
    USN_REASON_NAMED_DATA_TRUNCATION: "NAMED_DATA_TRUNCATION",
    USN_REASON_FILE_CREATE: "FILE_CREATE",
    USN_REASON_FILE_DELETE: "FILE_DELETE",
    USN_REASON_EA_CHANGE: "EA_CHANGE",
    USN_REASON_SECURITY_CHANGE: "SECURITY_CHANGE",
    USN_REASON_RENAME_OLD_NAME: "RENAME_OLD_NAME",
    USN_REASON_RENAME_NEW_NAME: "RENAME_NEW_NAME",
    USN_REASON_BASIC_INFO_CHANGE: "BASIC_INFO_CHANGE",
    USN_REASON_HARD_LINK_CHANGE: "HARD_LINK_CHANGE",
    USN_REASON_COMPRESSION_CHANGE: "COMPRESSION_CHANGE",
    USN_REASON_ENCRYPTION_CHANGE: "ENCRYPTION_CHANGE",
    USN_REASON_CLOSE: "CLOSE",
}

# Source info flags
USN_SOURCE_DATA_MANAGEMENT = 0x00000001
USN_SOURCE_AUXILIARY_DATA = 0x00000002
USN_SOURCE_REPLICATION_MANAGEMENT = 0x00000004


@dataclass
class USNRecord:
    """Parsed USN Journal record (V2 or V3)."""
    usn: int  # Update Sequence Number
    timestamp: datetime | None
    reason: int
    source_info: int
    file_reference: int
    file_entry_number: int
    file_sequence: int
    parent_reference: int
    parent_entry_number: int
    parent_sequence: int
    filename: str
    file_attributes: int
    major_version: int
    raw_offset: int  # Offset within the journal

    @property
    def reason_flags(self) -> list[str]:
        """Decode reason into human-readable flags."""
        flags = []
        for bit, name in REASON_MAP.items():
            if self.reason & bit:
                flags.append(name)
        return flags

    @property
    def is_data_write(self) -> bool:
        return bool(self.reason & (USN_REASON_DATA_OVERWRITE | USN_REASON_DATA_EXTEND))

    @property
    def is_file_create(self) -> bool:
        return bool(self.reason & USN_REASON_FILE_CREATE)

    @property
    def is_file_delete(self) -> bool:
        return bool(self.reason & USN_REASON_FILE_DELETE)

    @property
    def is_rename(self) -> bool:
        return bool(self.reason & (USN_REASON_RENAME_OLD_NAME | USN_REASON_RENAME_NEW_NAME))

    def to_dict(self) -> dict:
        return {
            "usn": self.usn,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "reason_flags": self.reason_flags,
            "filename": self.filename,
            "file_entry_number": self.file_entry_number,
            "parent_entry_number": self.parent_entry_number,
            "is_data_write": self.is_data_write,
            "is_file_create": self.is_file_create,
            "is_file_delete": self.is_file_delete,
        }


@dataclass
class JournalGap:
    """Detected gap in USN sequence numbers (possible tampering)."""
    gap_start_usn: int
    gap_end_usn: int
    gap_size: int
    timestamp_before: datetime | None
    timestamp_after: datetime | None

    def to_dict(self) -> dict:
        return {
            "gap_start_usn": self.gap_start_usn,
            "gap_end_usn": self.gap_end_usn,
            "gap_size": self.gap_size,
            "timestamp_before": self.timestamp_before.isoformat() if self.timestamp_before else None,
            "timestamp_after": self.timestamp_after.isoformat() if self.timestamp_after else None,
        }


@dataclass
class OrphanedWrite:
    """A large data write event without corresponding MFT file growth."""
    usn_record: USNRecord
    description: str


class USNParser:
    """
    Parse raw $UsnJrnl:$J data.

    Handles USN_RECORD_V2 (most common) and USN_RECORD_V3.
    Skips zero-filled regions (journal sparse areas).
    """

    def __init__(self) -> None:
        self.records: list[USNRecord] = []
        self.gaps: list[JournalGap] = []

    def parse_file(
        self,
        journal_path: str,
        max_records: int = 0,
        callback: callable = None,
    ) -> list[USNRecord]:
        """Parse all records from a USN Journal file."""
        self.records = []
        with open(journal_path, "rb") as f:
            data = f.read()
        self._parse_data(data, max_records, callback)
        return self.records

    def parse_bytes(
        self,
        data: bytes,
        max_records: int = 0,
        callback: callable = None,
    ) -> list[USNRecord]:
        """Parse USN records from raw bytes."""
        self.records = []
        self._parse_data(data, max_records, callback)
        return self.records

    def _parse_data(
        self,
        data: bytes,
        max_records: int,
        callback: callable,
    ) -> None:
        """Internal parser: walk through journal data."""
        offset = 0
        total = len(data)
        record_count = 0

        while offset < total - 8:
            # Skip zero-filled regions (sparse journal)
            if data[offset:offset + 4] == b"\x00\x00\x00\x00":
                # Skip to next 8-byte aligned position
                offset += 8
                while offset < total - 4 and data[offset:offset + 4] == b"\x00\x00\x00\x00":
                    offset += 8
                continue

            # Read record length
            record_length = struct.unpack_from("<I", data, offset)[0]
            if record_length < 60 or record_length > 1024 or offset + record_length > total:
                offset += 8
                continue

            record_data = data[offset:offset + record_length]
            record = self._parse_record(record_data, offset)

            if record is not None:
                self.records.append(record)
                record_count += 1
                if callback:
                    callback(record)
                if max_records and record_count >= max_records:
                    break

            offset += record_length
            # Align to 8 bytes
            if offset % 8 != 0:
                offset += 8 - (offset % 8)

    def _parse_record(self, data: bytes, raw_offset: int) -> USNRecord | None:
        """Parse a single USN record (V2 or V3)."""
        if len(data) < 60:
            return None

        record_length = struct.unpack_from("<I", data, 0)[0]
        major_version = struct.unpack_from("<H", data, 4)[0]
        minor_version = struct.unpack_from("<H", data, 6)[0]

        if major_version == 2:
            return self._parse_v2(data, raw_offset)
        elif major_version == 3:
            return self._parse_v3(data, raw_offset)
        return None

    def _parse_v2(self, data: bytes, raw_offset: int) -> USNRecord | None:
        """Parse USN_RECORD_V2."""
        if len(data) < 60:
            return None

        file_ref = struct.unpack_from("<Q", data, 8)[0]
        parent_ref = struct.unpack_from("<Q", data, 16)[0]
        usn = struct.unpack_from("<Q", data, 24)[0]
        timestamp_raw = struct.unpack_from("<Q", data, 32)[0]
        reason = struct.unpack_from("<I", data, 40)[0]
        source_info = struct.unpack_from("<I", data, 44)[0]
        security_id = struct.unpack_from("<I", data, 48)[0]
        file_attributes = struct.unpack_from("<I", data, 52)[0]
        name_length = struct.unpack_from("<H", data, 56)[0]
        name_offset = struct.unpack_from("<H", data, 58)[0]

        filename = ""
        if name_length > 0 and name_offset + name_length <= len(data):
            try:
                filename = data[name_offset:name_offset + name_length].decode("utf-16-le", errors="replace")
            except Exception:
                filename = "<decode_error>"

        return USNRecord(
            usn=usn,
            timestamp=ntfs_to_datetime(timestamp_raw),
            reason=reason,
            source_info=source_info,
            file_reference=file_ref,
            file_entry_number=file_ref & 0x0000FFFFFFFFFFFF,
            file_sequence=(file_ref >> 48) & 0xFFFF,
            parent_reference=parent_ref,
            parent_entry_number=parent_ref & 0x0000FFFFFFFFFFFF,
            parent_sequence=(parent_ref >> 48) & 0xFFFF,
            filename=filename,
            file_attributes=file_attributes,
            major_version=2,
            raw_offset=raw_offset,
        )

    def _parse_v3(self, data: bytes, raw_offset: int) -> USNRecord | None:
        """Parse USN_RECORD_V3 (128-bit file references)."""
        if len(data) < 76:
            return None

        # V3 uses 128-bit file references (16 bytes each)
        file_ref_low = struct.unpack_from("<Q", data, 8)[0]
        parent_ref_low = struct.unpack_from("<Q", data, 24)[0]
        usn = struct.unpack_from("<Q", data, 40)[0]
        timestamp_raw = struct.unpack_from("<Q", data, 48)[0]
        reason = struct.unpack_from("<I", data, 56)[0]
        source_info = struct.unpack_from("<I", data, 60)[0]
        security_id = struct.unpack_from("<I", data, 64)[0]
        file_attributes = struct.unpack_from("<I", data, 68)[0]
        name_length = struct.unpack_from("<H", data, 72)[0]
        name_offset = struct.unpack_from("<H", data, 74)[0]

        filename = ""
        if name_length > 0 and name_offset + name_length <= len(data):
            try:
                filename = data[name_offset:name_offset + name_length].decode("utf-16-le", errors="replace")
            except Exception:
                filename = "<decode_error>"

        return USNRecord(
            usn=usn,
            timestamp=ntfs_to_datetime(timestamp_raw),
            reason=reason,
            source_info=source_info,
            file_reference=file_ref_low,
            file_entry_number=file_ref_low & 0x0000FFFFFFFFFFFF,
            file_sequence=(file_ref_low >> 48) & 0xFFFF,
            parent_reference=parent_ref_low,
            parent_entry_number=parent_ref_low & 0x0000FFFFFFFFFFFF,
            parent_sequence=(parent_ref_low >> 48) & 0xFFFF,
            filename=filename,
            file_attributes=file_attributes,
            major_version=3,
            raw_offset=raw_offset,
        )

    def detect_journal_gaps(self, min_gap_size: int = 1000) -> list[JournalGap]:
        """Detect gaps in USN sequence numbers indicating journal wiping."""
        if len(self.records) < 2:
            return []

        sorted_records = sorted(self.records, key=lambda r: r.usn)
        gaps = []

        for i in range(1, len(sorted_records)):
            prev = sorted_records[i - 1]
            curr = sorted_records[i]
            gap = curr.usn - prev.usn
            if gap > min_gap_size:
                gaps.append(JournalGap(
                    gap_start_usn=prev.usn,
                    gap_end_usn=curr.usn,
                    gap_size=gap,
                    timestamp_before=prev.timestamp,
                    timestamp_after=curr.timestamp,
                ))

        self.gaps = gaps
        return gaps

    def find_massive_writes(
        self,
        min_write_events: int = 100,
        time_window_seconds: int = 60,
    ) -> list[list[USNRecord]]:
        """
        Find clusters of rapid data write events (hidden volume creation).
        Returns groups of records that occurred within the time window.
        """
        write_records = [r for r in self.records if r.is_data_write]
        write_records.sort(key=lambda r: r.timestamp or datetime.min.replace(tzinfo=timezone.utc))

        clusters = []
        current_cluster: list[USNRecord] = []

        for record in write_records:
            if not record.timestamp:
                continue
            if not current_cluster:
                current_cluster.append(record)
                continue
            last_ts = current_cluster[-1].timestamp
            if last_ts and (record.timestamp - last_ts).total_seconds() <= time_window_seconds:
                current_cluster.append(record)
            else:
                if len(current_cluster) >= min_write_events:
                    clusters.append(current_cluster)
                current_cluster = [record]

        if len(current_cluster) >= min_write_events:
            clusters.append(current_cluster)

        return clusters

    def find_records_for_entry(self, entry_number: int) -> list[USNRecord]:
        """Find all journal records for a specific MFT entry number."""
        return [r for r in self.records if r.file_entry_number == entry_number]

    def find_records_in_timerange(
        self,
        start: datetime,
        end: datetime,
    ) -> list[USNRecord]:
        """Find records within a time range."""
        return [
            r for r in self.records
            if r.timestamp and start <= r.timestamp <= end
        ]
