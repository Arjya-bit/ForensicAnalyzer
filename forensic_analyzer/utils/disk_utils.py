"""
Disk utility functions for forensic analysis.

Provides:
  - Raw disk / image reading with mmap
  - Source size detection
  - SSD vs HDD detection
  - USB device detection (macOS, Linux, Windows)
  - Device path normalization
  - Permission helpers
  - Region extraction (export anomalous chunks)
"""

from __future__ import annotations

import json
import mmap
import os
import plistlib
import shlex
import stat
import struct
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path


# ═══════════════════════════════════════════════════════════════════════════════
#  HELPERS
# ═══════════════════════════════════════════════════════════════════════════════


def format_size(size_bytes: int) -> str:
    """Human-readable file size."""
    units = ["B", "KB", "MB", "GB", "TB"]
    size = float(size_bytes)
    for unit in units:
        if size < 1024 or unit == units[-1]:
            return f"{size:.2f} {unit}" if unit != "B" else f"{int(size)} {unit}"
        size /= 1024
    return f"{size_bytes} B"


def _coerce_int(value: object) -> int | None:
    try:
        if value is None:
            return None
        return int(value)
    except (TypeError, ValueError):
        return None


def _is_truthy_flag(value: object) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    return str(value).strip().lower() in {"1", "true", "yes"}


def _run_command_bytes(command: list[str], timeout_seconds: int = 6) -> bytes | None:
    try:
        result = subprocess.run(
            command, check=False, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, timeout=timeout_seconds,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return result.stdout if result.returncode == 0 else None


def _run_command_text(command: list[str], timeout_seconds: int = 8) -> str | None:
    try:
        result = subprocess.run(
            command, check=False, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True, timeout=timeout_seconds,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return result.stdout if result.returncode == 0 else None


# ═══════════════════════════════════════════════════════════════════════════════
#  DEVICE PATH & SIZE
# ═══════════════════════════════════════════════════════════════════════════════


def normalize_device_path(path: str) -> str:
    """Prefer compatibility device paths for direct block access."""
    if sys.platform != "darwin":
        return path
    if path.startswith("/dev/rdisk"):
        block_path = path.replace("/dev/rdisk", "/dev/disk", 1)
        if os.path.exists(block_path):
            return block_path
    return path


def _get_macos_device_size(path: str) -> int | None:
    info_raw = _run_command_bytes(["diskutil", "info", "-plist", path], timeout_seconds=4)
    if not info_raw:
        return None
    try:
        info = plistlib.loads(info_raw)
    except (ValueError, plistlib.InvalidFileException):
        return None
    return _coerce_int(info.get("TotalSize"))


def get_source_size(path: str) -> int:
    """Get the size of a file or block device."""
    try:
        source_stat = os.stat(path)
    except OSError:
        return 0
    if stat.S_ISREG(source_stat.st_mode):
        return source_stat.st_size
    if sys.platform == "darwin" and path.startswith("/dev/"):
        mac_size = _get_macos_device_size(path)
        if mac_size is not None:
            return mac_size
    if sys.platform.startswith("linux") and path.startswith("/dev/"):
        size_text = _run_command_text(["blockdev", "--getsize64", path], timeout_seconds=4)
        if size_text:
            try:
                return int(size_text.strip())
            except ValueError:
                pass
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


def build_permission_help(source: str, error: OSError | None = None) -> str:
    prefix = f"Permission denied for source: {source}"
    if sys.platform == "darwin" and source.startswith("/dev/"):
        run_as = (
            f"sudo {shlex.quote(sys.executable)} "
            f"{shlex.quote(str(Path(__file__).resolve()))}"
        )
        details = (
            "macOS blocks raw disk access for non-root users.\n"
            f"Run from Terminal with sudo, for example:\n{run_as}\n"
            "Also grant Full Disk Access to Terminal in System Settings > Privacy & Security."
        )
    else:
        details = "Run the app with elevated privileges or select a readable source file."
    if error is not None:
        return f"{prefix}\n\n{details}\n\nSystem error: {error}"
    return f"{prefix}\n\n{details}"


# ═══════════════════════════════════════════════════════════════════════════════
#  SSD / HDD DETECTION
# ═══════════════════════════════════════════════════════════════════════════════


@dataclass(frozen=True)
class DriveType:
    is_ssd: bool
    is_hdd: bool
    description: str

    @property
    def trim_expected(self) -> bool:
        """SSDs with TRIM: zeroed unallocated space is normal, not suspicious."""
        return self.is_ssd


def detect_drive_type(device_path: str) -> DriveType:
    """
    Detect whether target is SSD or HDD.

    - Linux: check /sys/block/<dev>/queue/rotational (0=SSD, 1=HDD)
    - Windows: fsutil or PowerShell
    - macOS: diskutil info
    """
    if sys.platform.startswith("linux"):
        # Extract device name from path like /dev/sda
        dev_name = os.path.basename(device_path)
        # Strip partition number
        while dev_name and dev_name[-1].isdigit():
            dev_name = dev_name[:-1]
        rotational_path = f"/sys/block/{dev_name}/queue/rotational"
        try:
            with open(rotational_path) as f:
                val = f.read().strip()
            if val == "0":
                return DriveType(is_ssd=True, is_hdd=False, description="SSD (rotational=0)")
            elif val == "1":
                return DriveType(is_ssd=False, is_hdd=True, description="HDD (rotational=1)")
        except OSError:
            pass

    elif os.name == "nt":
        # Windows: check TRIM status
        text = _run_command_text(
            ["fsutil", "behavior", "query", "DisableDeleteNotify"],
            timeout_seconds=4,
        )
        if text:
            # DisableDeleteNotify = 0 means TRIM is enabled (SSD)
            if "= 0" in text:
                return DriveType(is_ssd=True, is_hdd=False, description="SSD (TRIM enabled)")
            elif "= 1" in text:
                return DriveType(is_ssd=False, is_hdd=True, description="HDD (TRIM disabled)")

    elif sys.platform == "darwin":
        info_raw = _run_command_bytes(["diskutil", "info", "-plist", device_path], timeout_seconds=4)
        if info_raw:
            try:
                info = plistlib.loads(info_raw)
                is_solid = info.get("SolidState", False)
                if is_solid:
                    return DriveType(is_ssd=True, is_hdd=False, description="SSD (SolidState=true)")
                else:
                    return DriveType(is_ssd=False, is_hdd=True, description="HDD (SolidState=false)")
            except (ValueError, plistlib.InvalidFileException):
                pass

    return DriveType(is_ssd=False, is_hdd=False, description="Unknown drive type")


# ═══════════════════════════════════════════════════════════════════════════════
#  USB DEVICE DETECTION
# ═══════════════════════════════════════════════════════════════════════════════


@dataclass(frozen=True)
class USBDevice:
    path: str
    name: str
    size_bytes: int | None = None
    size_label: str | None = None
    mount_point: str | None = None

    def display_label(self) -> str:
        size_text = (
            format_size(self.size_bytes)
            if self.size_bytes is not None
            else (self.size_label if self.size_label else "size unknown")
        )
        mount_text = f" | mounted: {self.mount_point}" if self.mount_point else ""
        return f"{self.name} [{self.path}] ({size_text}{mount_text})"


def _detect_usb_devices_macos() -> list[USBDevice]:
    list_raw = _run_command_bytes(["diskutil", "list", "-plist"])
    if not list_raw:
        return []
    try:
        list_plist = plistlib.loads(list_raw)
    except (ValueError, plistlib.InvalidFileException):
        return []
    devices: list[USBDevice] = []
    for disk in list_plist.get("AllDisksAndPartitions", []):
        device_id = disk.get("DeviceIdentifier")
        if not device_id:
            continue
        device_path = f"/dev/{device_id}"
        preferred_path = normalize_device_path(device_path)
        info_raw = _run_command_bytes(["diskutil", "info", "-plist", device_path], timeout_seconds=4)
        if not info_raw:
            continue
        try:
            info = plistlib.loads(info_raw)
        except (ValueError, plistlib.InvalidFileException):
            continue
        protocol = str(info.get("BusProtocol") or info.get("Protocol") or "")
        if "usb" not in protocol.lower():
            continue
        name = str(info.get("MediaName") or info.get("VolumeName") or device_id)
        size_bytes = _coerce_int(info.get("TotalSize")) or _coerce_int(disk.get("Size"))
        mount_point = info.get("MountPoint")
        devices.append(USBDevice(
            path=preferred_path, name=name, size_bytes=size_bytes,
            mount_point=mount_point if isinstance(mount_point, str) and mount_point else None,
        ))
    return devices


def _detect_usb_devices_linux() -> list[USBDevice]:
    lsblk_raw = _run_command_text(
        ["lsblk", "-J", "-o", "NAME,PATH,RM,HOTPLUG,TRAN,SIZE,MODEL,TYPE,MOUNTPOINT"],
        timeout_seconds=5,
    )
    if not lsblk_raw:
        return []
    try:
        payload = json.loads(lsblk_raw)
    except json.JSONDecodeError:
        return []
    devices: list[USBDevice] = []

    def walk(node: dict, parent_usb: bool = False) -> None:
        node_tran = str(node.get("tran") or "").strip().lower()
        is_usb = (parent_usb or node_tran == "usb"
                  or _is_truthy_flag(node.get("rm"))
                  or _is_truthy_flag(node.get("hotplug")))
        node_type = str(node.get("type") or "").strip().lower()
        if is_usb and node_type == "disk":
            path = str(node.get("path") or "")
            if not path:
                name = str(node.get("name") or "")
                path = f"/dev/{name}" if name else ""
            if path:
                model = str(node.get("model") or "").strip()
                name = model if model else str(node.get("name") or path)
                devices.append(USBDevice(
                    path=path, name=name, size_bytes=None,
                    size_label=str(node.get("size") or "").strip() or None,
                    mount_point=str(node.get("mountpoint") or "").strip() or None,
                ))
        children = node.get("children")
        if isinstance(children, list):
            for child in children:
                if isinstance(child, dict):
                    walk(child, is_usb)

    for block in payload.get("blockdevices", []):
        if isinstance(block, dict):
            walk(block)
    return devices


def _detect_usb_devices_windows() -> list[USBDevice]:
    command = [
        "powershell", "-NoProfile", "-Command",
        ("Get-CimInstance Win32_DiskDrive | "
         "Where-Object { $_.InterfaceType -eq 'USB' } | "
         "Select-Object DeviceID,Model,Size | ConvertTo-Json -Compress"),
    ]
    payload_raw = _run_command_text(command, timeout_seconds=8)
    if not payload_raw or not payload_raw.strip():
        return []
    try:
        payload = json.loads(payload_raw.strip())
    except json.JSONDecodeError:
        return []
    rows = ([payload] if isinstance(payload, dict)
            else [r for r in payload if isinstance(r, dict)] if isinstance(payload, list)
            else [])
    devices: list[USBDevice] = []
    for row in rows:
        path = str(row.get("DeviceID") or "").strip()
        if path:
            model = str(row.get("Model") or "USB Device").strip()
            devices.append(USBDevice(
                path=path, name=model, size_bytes=_coerce_int(row.get("Size")),
            ))
    return devices


def detect_usb_devices() -> list[USBDevice]:
    """Detect connected USB storage devices."""
    if os.name == "nt":
        devices = _detect_usb_devices_windows()
    elif sys.platform == "darwin":
        devices = _detect_usb_devices_macos()
    else:
        devices = _detect_usb_devices_linux()
    deduped: list[USBDevice] = []
    seen: set[str] = set()
    for d in devices:
        if d.path not in seen:
            seen.add(d.path)
            deduped.append(d)
    return deduped


# ═══════════════════════════════════════════════════════════════════════════════
#  MEMORY-MAPPED READER
# ═══════════════════════════════════════════════════════════════════════════════


class MMapReader:
    """
    Memory-mapped file reader for efficient sequential/random access.

    Reads source in chunks using mmap for zero-copy access.
    Falls back to standard file I/O if mmap is not available.
    """

    def __init__(self, source_path: str) -> None:
        self.source_path = source_path
        self.size = get_source_size(source_path)
        self._file = None
        self._mmap = None

    def open(self) -> None:
        self._file = open(self.source_path, "rb")
        try:
            if self.size > 0:
                self._mmap = mmap.mmap(self._file.fileno(), 0, access=mmap.ACCESS_READ)
        except (mmap.error, OSError):
            self._mmap = None

    def close(self) -> None:
        if self._mmap:
            self._mmap.close()
            self._mmap = None
        if self._file:
            self._file.close()
            self._file = None

    def __enter__(self):
        self.open()
        return self

    def __exit__(self, *args):
        self.close()

    def read_chunk(self, offset: int, size: int) -> bytes:
        """Read a chunk of data at the given offset."""
        if self._mmap:
            end = min(offset + size, self.size)
            return bytes(self._mmap[offset:end])
        if self._file:
            self._file.seek(offset)
            return self._file.read(size)
        return b""

    def read_block(self, offset: int, block_size: int) -> bytes:
        """Read exactly one block, zero-padding if at end."""
        data = self.read_chunk(offset, block_size)
        if len(data) < block_size:
            data = data + b"\x00" * (block_size - len(data))
        return data


# ═══════════════════════════════════════════════════════════════════════════════
#  REGION EXTRACTION
# ═══════════════════════════════════════════════════════════════════════════════


def extract_region(
    source_path: str,
    output_path: str,
    start_offset: int,
    size: int,
    chunk_size: int = 4 * 1024 * 1024,
) -> int:
    """
    Extract a region from the source to a file.
    Returns bytes written.
    """
    written = 0
    with open(source_path, "rb") as src, open(output_path, "wb") as dst:
        src.seek(start_offset)
        remaining = size
        while remaining > 0:
            to_read = min(chunk_size, remaining)
            data = src.read(to_read)
            if not data:
                break
            dst.write(data)
            written += len(data)
            remaining -= len(data)
    return written
