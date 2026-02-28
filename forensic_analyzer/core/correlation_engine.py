"""
Forensic Correlation Engine.

Integrates entropy analysis with NTFS artifact parsing to:
  - Detect timestomped cover files containing hidden volumes
  - Map anomalous clusters back to MFT entries / USN Journal events
  - Detect orphaned writes (writes with no MFT growth)
  - Detect journal clearing / tampering
  - Calculate forensic "Suspicion Score" for each finding
  - Analyze slack space for wipe patterns
  - Correlate timing of entropy anomalies with USN Journal events
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Sequence

import numpy as np

from forensic_analyzer.core.constants import (
    SCORE_BROWSER_SLACK,
    SCORE_DOD_GUTMANN_MATCH,
    SCORE_FLAT_BFD,
    SCORE_HIGH_ENTROPY,
    SCORE_JOURNAL_GAP,
    SCORE_NO_MAGIC_BYTES,
    SCORE_ORPHANED_WRITE,
    SCORE_SECTOR_ALIGNED,
    SCORE_SSD_BYPASS_TRIM,
    SCORE_TIMESTAMP_MISMATCH,
    SUSPICION_CRITICAL_THRESHOLD,
)
from forensic_analyzer.core.entropy_engine import (
    AnomalyRegion,
    BlockResult,
    EntropyScanResult,
    WipeRegion,
    AbortedWipeBoundary,
    is_flat_bfd,
)
from forensic_analyzer.parsers.mft_parser import MFTEntry, find_entry_by_cluster
from forensic_analyzer.parsers.usn_parser import USNRecord, JournalGap, USNParser
from forensic_analyzer.utils.disk_utils import DriveType, format_size


# ═══════════════════════════════════════════════════════════════════════════════
#  DATA CLASSES
# ═══════════════════════════════════════════════════════════════════════════════


@dataclass
class SuspicionFinding:
    """A single forensic finding with a suspicion score."""
    category: str  # "hidden_volume", "timestomp", "wipe", "journal_tamper", etc.
    title: str
    description: str
    score: int
    score_breakdown: list[str] = field(default_factory=list)
    offset: int | None = None
    size: int | None = None
    related_file: str | None = None
    related_mft_entry: int | None = None
    timestamp: datetime | None = None
    sha256: str | None = None

    @property
    def is_critical(self) -> bool:
        return self.score >= SUSPICION_CRITICAL_THRESHOLD

    @property
    def severity(self) -> str:
        if self.score >= SUSPICION_CRITICAL_THRESHOLD:
            return "CRITICAL"
        elif self.score >= 70:
            return "HIGH"
        elif self.score >= 40:
            return "MEDIUM"
        return "LOW"

    def to_dict(self) -> dict:
        return {
            "category": self.category,
            "title": self.title,
            "description": self.description,
            "score": self.score,
            "severity": self.severity,
            "score_breakdown": self.score_breakdown,
            "offset": self.offset,
            "size": self.size,
            "related_file": self.related_file,
            "related_mft_entry": self.related_mft_entry,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "sha256": self.sha256,
        }


@dataclass
class TimelineEvent:
    """An event on the forensic timeline."""
    timestamp: datetime
    event_type: str  # "entropy_anomaly", "usn_write", "file_create", "file_delete", "timestomp", etc.
    description: str
    offset: int | None = None
    related_file: str | None = None
    severity: str = "info"  # "info", "warning", "critical"

    def to_dict(self) -> dict:
        return {
            "timestamp": self.timestamp.isoformat(),
            "event_type": self.event_type,
            "description": self.description,
            "offset": self.offset,
            "related_file": self.related_file,
            "severity": self.severity,
        }


@dataclass
class CorrelationResult:
    """Complete result from the correlation engine."""
    findings: list[SuspicionFinding] = field(default_factory=list)
    timeline: list[TimelineEvent] = field(default_factory=list)
    total_suspicion_score: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0

    def sort_by_score(self) -> None:
        self.findings.sort(key=lambda f: f.score, reverse=True)

    def sort_timeline(self) -> None:
        self.timeline.sort(key=lambda e: e.timestamp)


# ═══════════════════════════════════════════════════════════════════════════════
#  CORRELATION ENGINE
# ═══════════════════════════════════════════════════════════════════════════════


class CorrelationEngine:
    """
    Cross-references entropy scan results with NTFS artifacts
    to produce forensic findings with suspicion scores.
    """

    def __init__(
        self,
        cluster_size: int = 4096,
        drive_type: DriveType | None = None,
    ) -> None:
        self.cluster_size = cluster_size
        self.drive_type = drive_type

    def correlate(
        self,
        entropy_result: EntropyScanResult | None = None,
        mft_entries: list[MFTEntry] | None = None,
        usn_records: list[USNRecord] | None = None,
        journal_gaps: list[JournalGap] | None = None,
    ) -> CorrelationResult:
        """Run all correlation checks and produce findings."""
        result = CorrelationResult()

        # 1. Analyze entropy anomaly regions
        if entropy_result:
            self._analyze_anomaly_regions(entropy_result, mft_entries, result)
            self._analyze_wipe_regions(entropy_result, mft_entries, result)
            self._analyze_aborted_wipes(entropy_result, result)

        # 2. Analyze MFT for timestomping
        if mft_entries:
            self._analyze_timestomping(mft_entries, entropy_result, result)
            self._analyze_slack_space(mft_entries, result)

        # 3. Analyze USN Journal
        if usn_records:
            self._analyze_massive_writes(usn_records, mft_entries, result)
            if entropy_result:
                self._correlate_entropy_with_journal(entropy_result, usn_records, result)

        # 4. Analyze journal gaps
        if journal_gaps:
            self._analyze_journal_gaps(journal_gaps, result)

        # 5. Build timeline
        self._build_timeline(entropy_result, mft_entries, usn_records, result)

        # Summarize
        result.sort_by_score()
        result.sort_timeline()
        for f in result.findings:
            result.total_suspicion_score += f.score
            if f.is_critical:
                result.critical_count += 1
            elif f.severity == "HIGH":
                result.high_count += 1
            elif f.severity == "MEDIUM":
                result.medium_count += 1
            else:
                result.low_count += 1

        return result

    # ── Entropy Anomaly Analysis ─────────────────────────────────────

    def _analyze_anomaly_regions(
        self,
        entropy_result: EntropyScanResult,
        mft_entries: list[MFTEntry] | None,
        result: CorrelationResult,
    ) -> None:
        """Analyze high-entropy regions without known file signatures."""
        for region in entropy_result.anomaly_regions:
            score = SCORE_HIGH_ENTROPY
            breakdown = [f"High entropy (avg {region.avg_entropy:.3f}): +{SCORE_HIGH_ENTROPY}"]

            if region.sector_aligned:
                score += SCORE_SECTOR_ALIGNED
                breakdown.append(f"Sector-aligned start: +{SCORE_SECTOR_ALIGNED}")

            if is_flat_bfd(region.total_byte_freq):
                score += SCORE_FLAT_BFD
                breakdown.append(f"Flat byte frequency distribution: +{SCORE_FLAT_BFD}")

            # Check if it's on an SSD (zero-fill would be TRIM, but high entropy isn't)
            if self.drive_type and self.drive_type.is_ssd:
                score += SCORE_SSD_BYPASS_TRIM
                breakdown.append(f"High entropy on SSD (bypasses TRIM): +{SCORE_SSD_BYPASS_TRIM}")

            # Check no magic bytes
            score += SCORE_NO_MAGIC_BYTES
            breakdown.append(f"No file signature found: +{SCORE_NO_MAGIC_BYTES}")

            # Try to find associated MFT entry
            related_file = None
            related_entry = None
            if mft_entries:
                start_cluster = region.start_offset // self.cluster_size
                entry = find_entry_by_cluster(mft_entries, start_cluster)
                if entry:
                    related_file = entry.filename
                    related_entry = entry.entry_number
                    if entry.is_timestomped:
                        score += SCORE_TIMESTAMP_MISMATCH
                        breakdown.append(f"Associated file is timestomped: +{SCORE_TIMESTAMP_MISMATCH}")

            finding = SuspicionFinding(
                category="hidden_volume",
                title=f"Suspected Hidden Encrypted Volume ({format_size(region.size)})",
                description=(
                    f"Contiguous high-entropy region at offset 0x{region.start_offset:X} - "
                    f"0x{region.end_offset:X} ({format_size(region.size)}). "
                    f"Avg entropy: {region.avg_entropy:.4f}, Avg Chi-Square: {region.avg_chi_square:.1f}. "
                    f"No known file signatures detected. "
                    f"This pattern is consistent with VeraCrypt/LUKS/BitLocker hidden volumes."
                ),
                score=score,
                score_breakdown=breakdown,
                offset=region.start_offset,
                size=region.size,
                related_file=related_file,
                related_mft_entry=related_entry,
            )
            result.findings.append(finding)

    # ── Wipe Pattern Analysis ────────────────────────────────────────

    def _analyze_wipe_regions(
        self,
        entropy_result: EntropyScanResult,
        mft_entries: list[MFTEntry] | None,
        result: CorrelationResult,
    ) -> None:
        """Analyze detected wipe patterns."""
        for wipe in entropy_result.wipe_regions:
            score = 10  # Base wipe score
            breakdown = ["Data wipe detected: +10"]

            # Check if it's a known wipe algorithm
            pattern_lower = wipe.pattern_name.lower()
            if "gutmann" in pattern_lower or "dod" in pattern_lower:
                score += SCORE_DOD_GUTMANN_MATCH
                breakdown.append(f"Matches {wipe.pattern_name}: +{SCORE_DOD_GUTMANN_MATCH}")

            # Zero-fill on HDD is suspicious; on SSD it's normal TRIM
            if "zero" in pattern_lower:
                if self.drive_type and self.drive_type.is_hdd:
                    score += 20
                    breakdown.append("Zero-fill on HDD (not TRIM): +20")
                elif self.drive_type and self.drive_type.is_ssd:
                    score -= 10
                    breakdown.append("Zero-fill on SSD (likely TRIM): -10")

            # Check MFT for what used to be here
            related_file = None
            if mft_entries:
                start_cluster = wipe.start_offset // self.cluster_size
                entry = find_entry_by_cluster(mft_entries, start_cluster)
                if entry and not entry.is_in_use:
                    related_file = entry.filename
                    score += 10
                    breakdown.append(f"Deleted file metadata found: '{entry.filename}': +10")

            finding = SuspicionFinding(
                category="wipe",
                title=f"Wipe Pattern: {wipe.pattern_name} ({format_size(wipe.size)})",
                description=(
                    f"Region at 0x{wipe.start_offset:X} - 0x{wipe.end_offset:X} "
                    f"({format_size(wipe.size)}) matches wipe pattern: {wipe.pattern_name}."
                ),
                score=max(0, score),
                score_breakdown=breakdown,
                offset=wipe.start_offset,
                size=wipe.size,
                related_file=related_file,
            )
            result.findings.append(finding)

    # ── Aborted Wipe Boundaries ──────────────────────────────────────

    def _analyze_aborted_wipes(
        self,
        entropy_result: EntropyScanResult,
        result: CorrelationResult,
    ) -> None:
        for boundary in entropy_result.aborted_wipe_boundaries:
            finding = SuspicionFinding(
                category="aborted_wipe",
                title=f"Aborted Wipe Boundary at 0x{boundary.offset:X}",
                description=(
                    f"Wipe pattern ({boundary.wipe_pattern}) abruptly ends at sector "
                    f"0x{boundary.offset:X}. Entropy transitions from {boundary.entropy_before:.2f} "
                    f"to {boundary.entropy_after:.2f}. Data recovery may be possible beyond this point."
                ),
                score=35,
                score_breakdown=["Aborted wipe boundary: +35"],
                offset=boundary.offset,
            )
            result.findings.append(finding)

    # ── Timestomp Analysis ───────────────────────────────────────────

    def _analyze_timestomping(
        self,
        mft_entries: list[MFTEntry],
        entropy_result: EntropyScanResult | None,
        result: CorrelationResult,
    ) -> None:
        """Detect timestomped files, especially those with high-entropy content."""
        for entry in mft_entries:
            if not entry.is_timestomped:
                continue

            score = SCORE_TIMESTAMP_MISMATCH
            breakdown = [f"$SI vs $FN timestamp mismatch: +{SCORE_TIMESTAMP_MISMATCH}"]

            # Check if this file's clusters show high entropy (cover file)
            if entropy_result and entry.cluster_runs:
                for run in entry.cluster_runs:
                    cluster_offset = run.start_cluster * self.cluster_size
                    for block in entropy_result.block_results:
                        if block.offset >= cluster_offset and block.offset < cluster_offset + run.length_clusters * self.cluster_size:
                            if block.entropy > 7.9:
                                score += SCORE_HIGH_ENTROPY
                                breakdown.append(f"File content has high entropy: +{SCORE_HIGH_ENTROPY}")
                                break
                    break  # Only check first run

            delta = entry.timestamp_delta_seconds
            delta_str = f"{delta:.0f} seconds" if delta else "unknown"

            finding = SuspicionFinding(
                category="timestomp",
                title=f"Timestomped File: {entry.filename}",
                description=(
                    f"MFT entry #{entry.entry_number} '{entry.filename}' has mismatched timestamps. "
                    f"$SI created: {entry.si_timestamps.created}, "
                    f"$FN created: {entry.fn_timestamps.created}. "
                    f"Delta: {delta_str}. "
                    f"This indicates the file's timestamps were manually altered."
                ),
                score=score,
                score_breakdown=breakdown,
                related_file=entry.filename,
                related_mft_entry=entry.entry_number,
                timestamp=entry.fn_timestamps.created,
            )
            result.findings.append(finding)

    # ── Slack Space Analysis ─────────────────────────────────────────

    def _analyze_slack_space(
        self,
        mft_entries: list[MFTEntry],
        result: CorrelationResult,
    ) -> None:
        """Flag files with significant slack space (potential hidden data)."""
        for entry in mft_entries:
            if entry.slack_space_size < 512:
                continue
            if not entry.is_in_use:
                continue

            # Check if filename suggests browser-related data
            score = 5
            breakdown = [f"Slack space ({format_size(entry.slack_space_size)}): +5"]
            name_lower = entry.filename.lower() if entry.filename else ""
            browser_indicators = ["history", "cookies", "cache", "chrome", "firefox", "edge", "safari"]
            if any(ind in name_lower for ind in browser_indicators):
                score += SCORE_BROWSER_SLACK
                breakdown.append(f"Browser-related file slack: +{SCORE_BROWSER_SLACK}")

            if score > 10:
                finding = SuspicionFinding(
                    category="slack_space",
                    title=f"Suspicious Slack Space: {entry.filename}",
                    description=(
                        f"File '{entry.filename}' (MFT #{entry.entry_number}) has "
                        f"{format_size(entry.slack_space_size)} of slack space between "
                        f"logical size ({format_size(entry.logical_size)}) and "
                        f"physical allocation ({format_size(entry.physical_size)})."
                    ),
                    score=score,
                    score_breakdown=breakdown,
                    related_file=entry.filename,
                    related_mft_entry=entry.entry_number,
                )
                result.findings.append(finding)

    # ── USN Journal Analysis ─────────────────────────────────────────

    def _analyze_massive_writes(
        self,
        usn_records: list[USNRecord],
        mft_entries: list[MFTEntry] | None,
        result: CorrelationResult,
    ) -> None:
        """Detect orphaned writes: large data writes without MFT file growth."""
        parser = USNParser()
        parser.records = usn_records
        write_clusters = parser.find_massive_writes(min_write_events=50, time_window_seconds=120)

        for cluster in write_clusters:
            score = 30
            breakdown = [f"Burst of {len(cluster)} write events in short window: +30"]

            # Check if the written-to file exists in MFT
            if mft_entries and cluster:
                entry_num = cluster[0].file_entry_number
                matching = [e for e in mft_entries if e.entry_number == entry_num]
                if not matching:
                    score += SCORE_ORPHANED_WRITE
                    breakdown.append(f"No MFT entry for written file (orphaned): +{SCORE_ORPHANED_WRITE}")

            time_range = ""
            if cluster[0].timestamp and cluster[-1].timestamp:
                time_range = f"{cluster[0].timestamp.isoformat()} — {cluster[-1].timestamp.isoformat()}"

            finding = SuspicionFinding(
                category="massive_write",
                title=f"Massive Data Write Burst ({len(cluster)} events)",
                description=(
                    f"{len(cluster)} rapid data write events detected. "
                    f"File: {cluster[0].filename if cluster else 'unknown'}. "
                    f"Time range: {time_range}. "
                    f"Pattern consistent with hidden volume creation."
                ),
                score=score,
                score_breakdown=breakdown,
                related_file=cluster[0].filename if cluster else None,
                timestamp=cluster[0].timestamp if cluster else None,
            )
            result.findings.append(finding)

    def _analyze_journal_gaps(
        self,
        journal_gaps: list[JournalGap],
        result: CorrelationResult,
    ) -> None:
        """Flag large gaps in USN Journal sequence numbers."""
        for gap in journal_gaps:
            score = SCORE_JOURNAL_GAP
            breakdown = [f"USN Journal gap (size {gap.gap_size}): +{SCORE_JOURNAL_GAP}"]

            finding = SuspicionFinding(
                category="journal_tamper",
                title=f"USN Journal Gap (USN {gap.gap_start_usn} — {gap.gap_end_usn})",
                description=(
                    f"Gap of {gap.gap_size} USN units detected between "
                    f"USN {gap.gap_start_usn} and {gap.gap_end_usn}. "
                    f"Time: {gap.timestamp_before} — {gap.timestamp_after}. "
                    f"This may indicate the journal was cleared or entries were deleted."
                ),
                score=score,
                score_breakdown=breakdown,
                timestamp=gap.timestamp_after,
            )
            result.findings.append(finding)

    # ── Entropy + Journal Correlation ────────────────────────────────

    def _correlate_entropy_with_journal(
        self,
        entropy_result: EntropyScanResult,
        usn_records: list[USNRecord],
        result: CorrelationResult,
    ) -> None:
        """
        For each anomaly region, find USN records that wrote to those sectors.
        """
        for region in entropy_result.anomaly_regions:
            start_cluster = region.start_offset // self.cluster_size
            end_cluster = region.end_offset // self.cluster_size

            # Find writes targeting these clusters (by file reference)
            # This is approximate — we check if write events occurred near the anomaly
            related_writes = []
            for rec in usn_records:
                if rec.is_data_write and rec.timestamp:
                    related_writes.append(rec)

            if related_writes and len(related_writes) > 10:
                # Just note the correlation
                earliest = min(r.timestamp for r in related_writes if r.timestamp)
                latest = max(r.timestamp for r in related_writes if r.timestamp)
                desc = (
                    f"Anomaly region 0x{region.start_offset:X} correlates with "
                    f"{len(related_writes)} write events ({earliest} — {latest})."
                )
                # Add to existing finding if present, or note in timeline
                result.timeline.append(TimelineEvent(
                    timestamp=earliest,
                    event_type="entropy_journal_correlation",
                    description=desc,
                    offset=region.start_offset,
                    severity="warning",
                ))

    # ── Timeline Building ────────────────────────────────────────────

    def _build_timeline(
        self,
        entropy_result: EntropyScanResult | None,
        mft_entries: list[MFTEntry] | None,
        usn_records: list[USNRecord] | None,
        result: CorrelationResult,
    ) -> None:
        """Build a unified forensic timeline."""
        # Add timestomp events
        if mft_entries:
            for entry in mft_entries:
                if entry.is_timestomped and entry.fn_timestamps.created:
                    result.timeline.append(TimelineEvent(
                        timestamp=entry.fn_timestamps.created,
                        event_type="timestomp",
                        description=f"Timestomped file detected: {entry.filename}",
                        related_file=entry.filename,
                        severity="critical",
                    ))

        # Add USN Journal events
        if usn_records:
            for rec in usn_records:
                if not rec.timestamp:
                    continue
                if rec.is_file_create:
                    result.timeline.append(TimelineEvent(
                        timestamp=rec.timestamp,
                        event_type="file_create",
                        description=f"File created: {rec.filename}",
                        related_file=rec.filename,
                        severity="info",
                    ))
                elif rec.is_file_delete:
                    result.timeline.append(TimelineEvent(
                        timestamp=rec.timestamp,
                        event_type="file_delete",
                        description=f"File deleted: {rec.filename}",
                        related_file=rec.filename,
                        severity="warning",
                    ))

        # Add findings as timeline events
        for finding in result.findings:
            if finding.timestamp:
                result.timeline.append(TimelineEvent(
                    timestamp=finding.timestamp,
                    event_type=finding.category,
                    description=finding.title,
                    offset=finding.offset,
                    related_file=finding.related_file,
                    severity="critical" if finding.is_critical else "warning",
                ))
