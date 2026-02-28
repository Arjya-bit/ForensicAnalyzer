"""
Forensic operations: quarantine, write-blocking, RAM capture, VSS access.

These are protective features to preserve evidence integrity during live analysis.
All destructive operations require explicit user confirmation through the UI.
"""

from __future__ import annotations

import os
import subprocess
import sys
import datetime
from dataclasses import dataclass


@dataclass
class QuarantineStatus:
    network_blocked: bool = False
    write_protect_enabled: bool = False
    error: str = ""


# ═══════════════════════════════════════════════════════════════════════════════
#  NETWORK QUARANTINE (Kill Switch)
# ═══════════════════════════════════════════════════════════════════════════════


def enable_network_quarantine() -> QuarantineStatus:
    """
    Block all inbound and outbound network traffic.
    Prevents remote attackers from triggering evidence destruction.

    REQUIRES elevated privileges (sudo / Administrator).
    """
    status = QuarantineStatus()

    if os.name == "nt":
        # Windows: netsh firewall
        try:
            subprocess.run(
                ["netsh", "advfirewall", "set", "allprofiles",
                 "firewallpolicy", "blockinbound,blockoutbound"],
                check=True, capture_output=True, timeout=10,
            )
            status.network_blocked = True
        except (subprocess.SubprocessError, OSError) as e:
            status.error = f"Failed to enable network quarantine: {e}"
    elif sys.platform.startswith("linux"):
        # Linux: iptables
        try:
            subprocess.run(["iptables", "-P", "INPUT", "DROP"],
                           check=True, capture_output=True, timeout=5)
            subprocess.run(["iptables", "-P", "OUTPUT", "DROP"],
                           check=True, capture_output=True, timeout=5)
            subprocess.run(["iptables", "-P", "FORWARD", "DROP"],
                           check=True, capture_output=True, timeout=5)
            # Allow loopback
            subprocess.run(["iptables", "-A", "INPUT", "-i", "lo", "-j", "ACCEPT"],
                           check=True, capture_output=True, timeout=5)
            subprocess.run(["iptables", "-A", "OUTPUT", "-o", "lo", "-j", "ACCEPT"],
                           check=True, capture_output=True, timeout=5)
            status.network_blocked = True
        except (subprocess.SubprocessError, OSError) as e:
            status.error = f"Failed to enable network quarantine: {e}"
    elif sys.platform == "darwin":
        # macOS: pfctl
        try:
            pf_rules = "block all\npass on lo0\n"
            subprocess.run(
                ["pfctl", "-ef", "-"],
                input=pf_rules.encode(), check=True,
                capture_output=True, timeout=10,
            )
            status.network_blocked = True
        except (subprocess.SubprocessError, OSError) as e:
            status.error = f"Failed to enable network quarantine: {e}"

    return status


def disable_network_quarantine() -> QuarantineStatus:
    """Restore normal network connectivity."""
    status = QuarantineStatus()

    if os.name == "nt":
        try:
            subprocess.run(
                ["netsh", "advfirewall", "set", "allprofiles",
                 "firewallpolicy", "blockinbound,allowoutbound"],
                check=True, capture_output=True, timeout=10,
            )
        except (subprocess.SubprocessError, OSError) as e:
            status.error = f"Failed to restore network: {e}"
    elif sys.platform.startswith("linux"):
        try:
            subprocess.run(["iptables", "-P", "INPUT", "ACCEPT"],
                           check=True, capture_output=True, timeout=5)
            subprocess.run(["iptables", "-P", "OUTPUT", "ACCEPT"],
                           check=True, capture_output=True, timeout=5)
            subprocess.run(["iptables", "-P", "FORWARD", "ACCEPT"],
                           check=True, capture_output=True, timeout=5)
            subprocess.run(["iptables", "-F"],
                           check=True, capture_output=True, timeout=5)
        except (subprocess.SubprocessError, OSError) as e:
            status.error = f"Failed to restore network: {e}"
    elif sys.platform == "darwin":
        try:
            subprocess.run(["pfctl", "-d"], check=True, capture_output=True, timeout=10)
        except (subprocess.SubprocessError, OSError) as e:
            status.error = f"Failed to restore network: {e}"

    return status


# ═══════════════════════════════════════════════════════════════════════════════
#  SOFTWARE WRITE-BLOCKING
# ═══════════════════════════════════════════════════════════════════════════════


def enable_write_protection() -> QuarantineStatus:
    """
    Enable software write-blocking on secondary drives.
    Windows: Sets StorageDevicePolicies\\WriteProtect = 1
    Linux: Remounts secondary drives as read-only
    """
    status = QuarantineStatus()

    if os.name == "nt":
        try:
            import winreg
            key_path = r"System\CurrentControlSet\Control\StorageDevicePolicies"
            try:
                key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path, 0,
                                     winreg.KEY_SET_VALUE)
            except FileNotFoundError:
                key = winreg.CreateKey(winreg.HKEY_LOCAL_MACHINE, key_path)
            winreg.SetValueEx(key, "WriteProtect", 0, winreg.REG_DWORD, 1)
            winreg.CloseKey(key)
            status.write_protect_enabled = True
        except Exception as e:
            status.error = f"Failed to enable write protection: {e}"
    elif sys.platform.startswith("linux"):
        # Linux: set block devices to read-only via blockdev
        try:
            result = subprocess.run(
                ["lsblk", "-J", "-o", "NAME,TYPE,MOUNTPOINT"],
                capture_output=True, text=True, timeout=5,
            )
            if result.returncode == 0:
                import json
                info = json.loads(result.stdout)
                for dev in info.get("blockdevices", []):
                    if dev.get("type") == "disk":
                        path = f"/dev/{dev['name']}"
                        # Skip boot device
                        children = dev.get("children", [])
                        is_boot = any(
                            c.get("mountpoint") == "/" for c in children
                        )
                        if not is_boot:
                            subprocess.run(
                                ["blockdev", "--setro", path],
                                check=False, capture_output=True, timeout=5,
                            )
                status.write_protect_enabled = True
        except Exception as e:
            status.error = f"Failed to enable write protection: {e}"

    return status


def disable_write_protection() -> QuarantineStatus:
    """Disable software write-blocking."""
    status = QuarantineStatus()

    if os.name == "nt":
        try:
            import winreg
            key_path = r"System\CurrentControlSet\Control\StorageDevicePolicies"
            try:
                key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path, 0,
                                     winreg.KEY_SET_VALUE)
                winreg.SetValueEx(key, "WriteProtect", 0, winreg.REG_DWORD, 0)
                winreg.CloseKey(key)
            except FileNotFoundError:
                pass
        except Exception as e:
            status.error = f"Failed to disable write protection: {e}"

    return status


# ═══════════════════════════════════════════════════════════════════════════════
#  RAM CAPTURE (Panic Dump)
# ═══════════════════════════════════════════════════════════════════════════════


def trigger_ram_dump(output_dir: str, tool_path: str = "") -> str:
    """
    Trigger an emergency RAM dump using available tools.
    Returns path to dump file or error message.
    """
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    dump_path = os.path.join(output_dir, f"ram_dump_{timestamp}.raw")

    if os.name == "nt":
        # Try WinPmem or DumpIt
        tools = [tool_path] if tool_path else ["winpmem.exe", "DumpIt.exe"]
        for tool in tools:
            try:
                result = subprocess.run(
                    [tool, dump_path],
                    check=True, capture_output=True, timeout=300,
                )
                return dump_path
            except (FileNotFoundError, subprocess.SubprocessError):
                continue
        return "ERROR: No RAM capture tool found (winpmem.exe or DumpIt.exe)"

    elif sys.platform.startswith("linux"):
        # Try LiME or /dev/mem
        if tool_path:
            try:
                subprocess.run(
                    [tool_path, dump_path], check=True,
                    capture_output=True, timeout=300,
                )
                return dump_path
            except (FileNotFoundError, subprocess.SubprocessError):
                pass

        # Fallback: /proc/kcore (requires root)
        try:
            with open("/proc/kcore", "rb") as src, open(dump_path, "wb") as dst:
                chunk = src.read(1024 * 1024)
                while chunk:
                    dst.write(chunk)
                    chunk = src.read(1024 * 1024)
            return dump_path
        except (OSError, PermissionError):
            return "ERROR: RAM capture requires root privileges and a memory acquisition tool"

    return "ERROR: RAM capture not supported on this platform"


# ═══════════════════════════════════════════════════════════════════════════════
#  VOLUME SHADOW COPY (VSS) ACCESS
# ═══════════════════════════════════════════════════════════════════════════════


@dataclass
class VSSSnapshot:
    id: str
    creation_time: str
    volume: str


def list_vss_snapshots() -> list[VSSSnapshot]:
    """List available Volume Shadow Copy snapshots (Windows only)."""
    if os.name != "nt":
        return []

    try:
        result = subprocess.run(
            ["vssadmin", "list", "shadows"],
            capture_output=True, text=True, timeout=15,
        )
        if result.returncode != 0:
            return []
    except (FileNotFoundError, subprocess.SubprocessError):
        return []

    snapshots = []
    current_id = ""
    current_time = ""
    current_vol = ""

    for line in result.stdout.splitlines():
        line = line.strip()
        if "Shadow Copy ID:" in line:
            current_id = line.split(":", 1)[1].strip()
        elif "Creation Time:" in line or "creation date:" in line.lower():
            current_time = line.split(":", 1)[1].strip()
        elif "Shadow Copy Volume:" in line or "Original Volume:" in line:
            current_vol = line.split(":", 1)[1].strip()
        elif "Shadow Copy Volume:" in line:
            if current_id:
                snapshots.append(VSSSnapshot(
                    id=current_id,
                    creation_time=current_time,
                    volume=current_vol,
                ))
                current_id = ""

    if current_id:
        snapshots.append(VSSSnapshot(
            id=current_id,
            creation_time=current_time,
            volume=current_vol,
        ))

    return snapshots


def mount_vss_snapshot(snapshot_id: str, mount_point: str) -> bool:
    """Mount a VSS snapshot to a directory (Windows only)."""
    if os.name != "nt":
        return False
    try:
        os.makedirs(mount_point, exist_ok=True)
        result = subprocess.run(
            ["mklink", "/D", mount_point, f"\\\\?\\GLOBALROOT\\Device\\{snapshot_id}\\"],
            check=True, capture_output=True, shell=True, timeout=10,
        )
        return result.returncode == 0
    except (subprocess.SubprocessError, OSError):
        return False
