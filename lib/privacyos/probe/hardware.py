"""Hardware detection used by Diagnostics and (later) the first-run wizard."""

from __future__ import annotations

import os
import platform
from dataclasses import dataclass
from pathlib import Path

from ..util import read_int, read_text, run

PCI = Path("/sys/bus/pci/devices")
GPU_VENDORS = {0x8086: "Intel", 0x1002: "AMD", 0x10DE: "NVIDIA"}
_SECURE_BOOT_VAR = Path(
    "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c")


@dataclass(frozen=True)
class Gpu:
    slot: str
    vendor: str            # Intel | AMD | NVIDIA | Unknown (0x....)
    name: str
    driver: str | None     # kernel driver bound right now, None = no driver
    boot_vga: bool


@dataclass(frozen=True)
class Cpu:
    architecture: str
    vendor: str            # Intel | AMD | other vendor id string
    model: str
    logical_cpus: int


def cpu() -> Cpu:
    vendor_id = model = ""
    for line in (read_text("/proc/cpuinfo", "") or "").splitlines():
        key, _, value = line.partition(":")
        key = key.strip()
        if key == "vendor_id" and not vendor_id:
            vendor_id = value.strip()
        elif key == "model name" and not model:
            model = value.strip()
    vendor = {"GenuineIntel": "Intel", "AuthenticAMD": "AMD"}.get(vendor_id, vendor_id or "Unknown")
    return Cpu(platform.machine(), vendor, model or "Unknown", os.cpu_count() or 0)


def _pci_names(slot: str) -> str:
    """Device name from the local PCI id database (no network involved)."""
    status, out = run(["lspci", "-s", slot, "-mm"])
    if status != 0 or not out.strip():
        return ""
    # Format: slot "class" "vendor" "device" ...
    fields = [f for f in out.strip().split('"') if f.strip()]
    return fields[3].strip() if len(fields) >= 4 else ""


def gpus() -> list[Gpu]:
    result = []
    try:
        devices = sorted(PCI.iterdir())
    except OSError:
        return result
    for device in devices:
        pci_class = read_int(device / "class", 0) or 0
        if (pci_class >> 16) != 0x03:          # display controller
            continue
        vendor_id = read_int(device / "vendor", 0) or 0
        driver_link = device / "driver"
        driver = os.path.basename(os.path.realpath(driver_link)) if driver_link.exists() else None
        vendor = GPU_VENDORS.get(vendor_id, f"Unknown (0x{vendor_id:04x})")
        result.append(Gpu(
            slot=device.name,
            vendor=vendor,
            name=_pci_names(device.name) or f"{vendor} graphics",
            driver=driver,
            boot_vga=bool(read_int(device / "boot_vga", 0)),
        ))
    return result


def secure_boot() -> str:
    """enabled | disabled | unsupported (legacy BIOS) | unknown."""
    if not Path("/sys/firmware/efi").exists():
        return "unsupported"
    try:
        data = _SECURE_BOOT_VAR.read_bytes()
    except OSError:
        return "unknown"
    # 4 bytes of attributes followed by the one-byte value.
    return "enabled" if len(data) >= 5 and data[4] == 1 else "disabled"


def connected_displays() -> list[tuple[str, str]]:
    """(connector, native mode) for each connected display, from DRM sysfs."""
    result = []
    try:
        connectors = sorted(Path("/sys/class/drm").iterdir())
    except OSError:
        return result
    for connector in connectors:
        if read_text(connector / "status") != "connected":
            continue
        modes = (read_text(connector / "modes", "") or "").splitlines()
        name = connector.name.split("-", 1)[1] if "-" in connector.name else connector.name
        result.append((name, modes[0] if modes else "unknown"))
    return result


NVIDIA_STATE_TEXT = {"absent": "no NVIDIA hardware", "loaded": "in use", "missing": "not in use"}


def nvidia_state(found: list[Gpu] | None = None) -> str:
    """absent | loaded | missing: whether NVIDIA's own kernel driver drives every NVIDIA card.

    The question only arises where the hardware is present. "missing" covers
    nouveau and no driver at all; NVIDIA's open kernel modules are also called
    "nvidia" and count as loaded.
    """
    cards = [g for g in (gpus() if found is None else found) if g.vendor == "NVIDIA"]
    if not cards:
        return "absent"
    return "loaded" if all(g.driver == "nvidia" for g in cards) else "missing"
