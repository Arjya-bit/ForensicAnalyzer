"""
Forensic reporting module.

Generates chain-of-custody compliant reports in HTML and CSV formats.
Reports include:
  - Entropy scan results with anomaly details
  - Suspicion findings with scores and breakdowns
  - Recovered file inventory with hashes
  - Forensic timeline
  - Disk metadata and scan parameters
"""

from __future__ import annotations

import csv
import datetime
import hashlib
import os
from collections import Counter
from typing import Sequence

from forensic_analyzer.core.constants import VERSION
from forensic_analyzer.core.correlation_engine import (
    CorrelationResult,
    SuspicionFinding,
    TimelineEvent,
)
from forensic_analyzer.core.entropy_engine import (
    AnomalyRegion,
    EntropyScanResult,
    WipeRegion,
)
from forensic_analyzer.core.file_carver import RecoveryRecord
from forensic_analyzer.utils.disk_utils import format_size


def _report_hash(content: str) -> str:
    """SHA-256 of the report content for integrity verification."""
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


# ═══════════════════════════════════════════════════════════════════════════════
#  CSV EXPORT
# ═══════════════════════════════════════════════════════════════════════════════


def export_recovery_csv(records: list[RecoveryRecord], path: str) -> None:
    """Export recovery records to CSV."""
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            "#", "Filename", "Type", "Category", "MIME", "Offset",
            "Size", "Entropy", "SHA-256", "Timestamp", "Path",
        ])
        for r in records:
            writer.writerow([
                r.index, os.path.basename(r.output_path), r.label, r.category,
                r.mime, f"0x{r.offset:012X}", r.size, f"{r.entropy:.3f}",
                r.sha256, r.timestamp, r.output_path,
            ])


def export_findings_csv(findings: list[SuspicionFinding], path: str) -> None:
    """Export forensic findings to CSV."""
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            "Severity", "Score", "Category", "Title", "Description",
            "Offset", "Size", "Related File", "MFT Entry", "Timestamp",
            "SHA-256", "Score Breakdown",
        ])
        for finding in findings:
            writer.writerow([
                finding.severity, finding.score, finding.category,
                finding.title, finding.description,
                f"0x{finding.offset:X}" if finding.offset else "",
                finding.size or "",
                finding.related_file or "",
                finding.related_mft_entry or "",
                finding.timestamp.isoformat() if finding.timestamp else "",
                finding.sha256 or "",
                " | ".join(finding.score_breakdown),
            ])


def export_entropy_csv(
    entropy_result: EntropyScanResult,
    path: str,
    max_blocks: int = 100000,
) -> None:
    """Export entropy scan block data to CSV."""
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            "Offset", "Size", "Entropy", "Chi-Square", "Has Signature",
            "Matched Sig", "Zero-Filled", "Wipe Pattern", "Sector Aligned",
        ])
        for i, block in enumerate(entropy_result.block_results):
            if i >= max_blocks:
                break
            writer.writerow([
                f"0x{block.offset:X}", block.size,
                f"{block.entropy:.4f}", f"{block.chi_square:.2f}",
                block.has_magic_bytes, block.matched_signature,
                block.is_zero_filled, block.wipe_pattern, block.sector_aligned,
            ])


# ═══════════════════════════════════════════════════════════════════════════════
#  HTML REPORT (Chain of Custody)
# ═══════════════════════════════════════════════════════════════════════════════


def generate_forensic_html_report(
    source_path: str,
    source_size: int,
    records: list[RecoveryRecord] | None = None,
    entropy_result: EntropyScanResult | None = None,
    correlation: CorrelationResult | None = None,
    scan_params: dict | None = None,
    output_path: str = "forensic_report.html",
) -> str:
    """
    Generate a comprehensive chain-of-custody HTML report.

    Returns the path to the generated report.
    """
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    records = records or []
    scan_params = scan_params or {}

    cat_counts = Counter(r.category for r in records)
    total_recovered_size = sum(r.size for r in records)

    # ── Build Findings HTML ──────────────────────────────────────
    findings_html = ""
    if correlation and correlation.findings:
        for f in correlation.findings:
            severity_color = {
                "CRITICAL": "#f38ba8", "HIGH": "#fab387",
                "MEDIUM": "#f9e2af", "LOW": "#a6adc8",
            }.get(f.severity, "#cdd6f4")
            breakdown_html = "<br>".join(f.score_breakdown)
            findings_html += f"""<tr>
                <td style="color:{severity_color};font-weight:bold">{f.severity}</td>
                <td style="color:{severity_color};font-weight:bold">{f.score}</td>
                <td>{f.category}</td>
                <td>{f.title}</td>
                <td class="desc">{f.description}</td>
                <td class="mono">{f'0x{f.offset:X}' if f.offset else '-'}</td>
                <td>{format_size(f.size) if f.size else '-'}</td>
                <td>{f.related_file or '-'}</td>
                <td class="small">{breakdown_html}</td>
            </tr>\n"""

    # ── Build Anomaly Regions HTML ───────────────────────────────
    anomaly_html = ""
    if entropy_result:
        for region in entropy_result.anomaly_regions:
            anomaly_html += f"""<tr>
                <td class="mono">0x{region.start_offset:X}</td>
                <td class="mono">0x{region.end_offset:X}</td>
                <td>{format_size(region.size)}</td>
                <td>{region.avg_entropy:.4f}</td>
                <td>{region.avg_chi_square:.1f}</td>
                <td>{'Yes' if region.sector_aligned else 'No'}</td>
                <td>{region.block_count}</td>
            </tr>\n"""

    # ── Build Wipe Regions HTML ──────────────────────────────────
    wipe_html = ""
    if entropy_result:
        for wipe in entropy_result.wipe_regions:
            wipe_html += f"""<tr>
                <td class="mono">0x{wipe.start_offset:X}</td>
                <td class="mono">0x{wipe.end_offset:X}</td>
                <td>{format_size(wipe.size)}</td>
                <td>{wipe.pattern_name}</td>
                <td>{wipe.block_count}</td>
            </tr>\n"""

    # ── Build Recovery Table HTML ────────────────────────────────
    recovery_html = ""
    for r in records:
        ent_color = "#a6e3a1" if r.entropy < 5 else ("#f9e2af" if r.entropy < 7 else "#f38ba8")
        recovery_html += f"""<tr>
            <td>{r.index}</td>
            <td>{os.path.basename(r.output_path)}</td>
            <td>{r.label}</td>
            <td><span class="cat-{r.category}">{r.category}</span></td>
            <td class="mono">0x{r.offset:012X}</td>
            <td>{format_size(r.size)}</td>
            <td style="color:{ent_color}">{r.entropy:.3f}</td>
            <td class="mono" title="{r.sha256}">{r.sha256[:24]}...</td>
            <td>{r.timestamp}</td>
        </tr>\n"""

    # ── Build Timeline HTML ──────────────────────────────────────
    timeline_html = ""
    if correlation and correlation.timeline:
        for evt in correlation.timeline[:500]:
            sev_color = {
                "critical": "#f38ba8", "warning": "#f9e2af", "info": "#a6adc8",
            }.get(evt.severity, "#cdd6f4")
            timeline_html += f"""<tr>
                <td>{evt.timestamp.strftime('%Y-%m-%d %H:%M:%S') if evt.timestamp else '-'}</td>
                <td style="color:{sev_color}">{evt.event_type}</td>
                <td>{evt.description}</td>
                <td>{evt.related_file or '-'}</td>
                <td class="mono">{f'0x{evt.offset:X}' if evt.offset else '-'}</td>
            </tr>\n"""

    # ── Score Summary ────────────────────────────────────────────
    total_score = correlation.total_suspicion_score if correlation else 0
    critical_n = correlation.critical_count if correlation else 0
    high_n = correlation.high_count if correlation else 0

    # ── Assemble Full HTML ───────────────────────────────────────
    html = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8">
<title>ForensicAnalyzer — Chain of Custody Report</title>
<style>
  * {{ margin:0; padding:0; box-sizing:border-box; }}
  body {{ font-family:'Segoe UI',system-ui,sans-serif; background:#1e1e2e; color:#cdd6f4; padding:24px; }}
  h1 {{ color:#89b4fa; margin-bottom:4px; font-size:1.6em; }}
  h2 {{ color:#89b4fa; margin:24px 0 12px; font-size:1.2em; border-bottom:1px solid #313244; padding-bottom:6px; }}
  .subtitle {{ color:#a6adc8; margin-bottom:20px; font-size:0.9em; }}
  .meta-grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(250px,1fr)); gap:12px; margin-bottom:20px; }}
  .meta-card {{ background:#313244; border-radius:8px; padding:14px 18px; }}
  .meta-card .label {{ color:#a6adc8; font-size:0.8em; }}
  .meta-card .value {{ color:#cdd6f4; font-size:1em; font-weight:600; word-break:break-all; }}
  .stats {{ display:flex; gap:12px; flex-wrap:wrap; margin-bottom:20px; }}
  .stat-card {{ background:#313244; border-radius:8px; padding:16px 24px; text-align:center; min-width:120px; }}
  .stat-val {{ font-size:1.5em; font-weight:bold; color:#a6e3a1; }}
  .stat-val.critical {{ color:#f38ba8; }}
  .stat-lbl {{ font-size:0.8em; color:#a6adc8; }}
  table {{ width:100%; border-collapse:collapse; margin-bottom:20px; }}
  th {{ background:#45475a; color:#89b4fa; padding:10px 8px; text-align:left; font-size:0.8em; position:sticky; top:0; }}
  td {{ padding:7px 8px; border-bottom:1px solid #313244; font-size:0.8em; }}
  tr:hover {{ background:#313244; }}
  .mono {{ font-family:'Consolas','Courier New',monospace; font-size:0.78em; }}
  .desc {{ max-width:400px; }}
  .small {{ font-size:0.72em; color:#a6adc8; }}
  .cat-image {{ color:#89b4fa; }} .cat-document {{ color:#f9e2af; }}
  .cat-media {{ color:#cba6f7; }} .cat-archive {{ color:#a6e3a1; }}
  .cat-database {{ color:#fab387; }} .cat-executable {{ color:#f38ba8; }}
  .footer {{ margin-top:40px; padding:16px; background:#313244; border-radius:8px; font-size:0.8em; color:#a6adc8; }}
  .hash {{ font-family:'Consolas',monospace; font-size:0.75em; color:#585b70; word-break:break-all; }}
  @media print {{ body {{ background:white; color:black; }} th {{ background:#ddd; color:black; }} }}
</style>
</head><body>

<h1>ForensicAnalyzer — Chain of Custody Report</h1>
<p class="subtitle">Generated: {now} | ForensicAnalyzer v{VERSION} | Forensic Entropy-Mapping & File Recovery Suite</p>

<h2>Case Metadata</h2>
<div class="meta-grid">
  <div class="meta-card"><div class="label">Source</div><div class="value">{source_path}</div></div>
  <div class="meta-card"><div class="label">Source Size</div><div class="value">{format_size(source_size)}</div></div>
  <div class="meta-card"><div class="label">Report Time</div><div class="value">{now}</div></div>
  <div class="meta-card"><div class="label">Tool Version</div><div class="value">ForensicAnalyzer v{VERSION}</div></div>
  <div class="meta-card"><div class="label">Block Size</div><div class="value">{scan_params.get('block_size', 'N/A')}</div></div>
  <div class="meta-card"><div class="label">Entropy Threshold</div><div class="value">{scan_params.get('entropy_threshold', 'N/A')}</div></div>
</div>

<h2>Executive Summary</h2>
<div class="stats">
  <div class="stat-card"><div class="stat-val{' critical' if critical_n else ''}">{total_score}</div><div class="stat-lbl">Total Suspicion Score</div></div>
  <div class="stat-card"><div class="stat-val critical">{critical_n}</div><div class="stat-lbl">Critical Findings</div></div>
  <div class="stat-card"><div class="stat-val" style="color:#fab387">{high_n}</div><div class="stat-lbl">High Findings</div></div>
  <div class="stat-card"><div class="stat-val">{len(records)}</div><div class="stat-lbl">Files Recovered</div></div>
  <div class="stat-card"><div class="stat-val">{format_size(total_recovered_size)}</div><div class="stat-lbl">Total Recovered</div></div>
  <div class="stat-card"><div class="stat-val">{len(entropy_result.anomaly_regions) if entropy_result else 0}</div><div class="stat-lbl">Anomaly Regions</div></div>
  <div class="stat-card"><div class="stat-val">{len(entropy_result.wipe_regions) if entropy_result else 0}</div><div class="stat-lbl">Wipe Regions</div></div>
</div>

{'<h2>Forensic Findings (Suspicion Analysis)</h2><table><thead><tr><th>Severity</th><th>Score</th><th>Category</th><th>Title</th><th>Description</th><th>Offset</th><th>Size</th><th>Related File</th><th>Score Breakdown</th></tr></thead><tbody>' + findings_html + '</tbody></table>' if findings_html else ''}

{'<h2>Entropy Anomaly Regions (Suspected Hidden Volumes)</h2><table><thead><tr><th>Start Offset</th><th>End Offset</th><th>Size</th><th>Avg Entropy</th><th>Avg Chi-Square</th><th>Sector Aligned</th><th>Blocks</th></tr></thead><tbody>' + anomaly_html + '</tbody></table>' if anomaly_html else ''}

{'<h2>Wipe Pattern Regions</h2><table><thead><tr><th>Start</th><th>End</th><th>Size</th><th>Pattern</th><th>Blocks</th></tr></thead><tbody>' + wipe_html + '</tbody></table>' if wipe_html else ''}

{'<h2>Recovered Files</h2><table><thead><tr><th>#</th><th>Filename</th><th>Type</th><th>Category</th><th>Offset</th><th>Size</th><th>Entropy</th><th>SHA-256</th><th>Timestamp</th></tr></thead><tbody>' + recovery_html + '</tbody></table>' if recovery_html else ''}

{'<h2>Forensic Timeline</h2><table><thead><tr><th>Timestamp</th><th>Event Type</th><th>Description</th><th>Related File</th><th>Offset</th></tr></thead><tbody>' + timeline_html + '</tbody></table>' if timeline_html else ''}

<div class="footer">
  <strong>Chain of Custody Verification</strong><br>
  Report generated by ForensicAnalyzer v{VERSION} on {now}.<br>
  This report is intended for forensic analysis purposes. All SHA-256 hashes can be independently verified.<br>
  <span class="hash">Report integrity hash will be computed upon save.</span>
</div>

</body></html>"""

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)

    # Append report hash
    report_hash = _report_hash(html)
    with open(output_path, "r+", encoding="utf-8") as f:
        content = f.read()
        content = content.replace(
            "Report integrity hash will be computed upon save.",
            f"Report SHA-256: {report_hash}",
        )
        f.seek(0)
        f.write(content)

    return output_path
