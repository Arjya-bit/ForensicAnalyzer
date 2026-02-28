#!/usr/bin/env python3
"""
ForensicAnalyzer — Advanced Entropy-Mapping & File Recovery Forensic Suite.

Entry point. Launches the full Tkinter application with:
  - 20+ file type signature carving
  - Sliding-window entropy scanning (numpy + multiprocessing)
  - Chi-Square & Byte Frequency Distribution analysis
  - Visual entropy heatmap & line graph (matplotlib)
  - Interactive disk map with click-to-inspect
  - NTFS artifact parsing ($MFT, $USN Journal, $I30, $LogFile)
  - Forensic correlation engine with suspicion scoring
  - Timestomp detection ($SI vs $FN)
  - Wipe pattern fingerprinting (Gutmann / DoD 5220.22-M)
  - Aborted wipe boundary detection
  - SSD/HDD-aware analysis
  - Known-compression whitelisting
  - Custom entropy threshold slider
  - Region extraction for brute-force decryption
  - Network quarantine (lockdown mode)
  - Software write-blocking
  - Chain-of-custody HTML/CSV reporting
  - Session save/restore (JSON)
  - USB device auto-detection
  - Forensic timeline with event correlation
  - Hex viewer with non-zero byte highlighting
"""

from forensic_analyzer.ui.main_app import ForensicAnalyzerApp


def main() -> None:
    app = ForensicAnalyzerApp()
    app.mainloop()


if __name__ == "__main__":
    main()
