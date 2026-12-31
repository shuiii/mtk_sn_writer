"""COM port discovery + SN_Setup.ini port filter matching (Windows).

Mirrors the tool's behaviour: SN_Setup.ini carries
  Brom Port Filter / Preloader Port Filter / Kernel Port Filter
as space separated tokens like ``VID_0E8D&PID_2007`` or ``VID_0E8D&PID_2006&MI_02``.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import Iterable, List, Optional

from . import constants as C


@dataclass
class PortInfo:
    com: str                    # "COM14"
    hwid: str                   # "USB\\VID_0E8D&PID_2007&MI_02"
    desc: str = ""              # friendly name
    vid: Optional[str] = None
    pid: Optional[str] = None
    mi: Optional[str] = None

    @property
    def is_mediatek(self) -> bool:
        return bool(self.vid and self.vid.upper() == "0E8D")


def _parse_vidpid(hwid: str):
    m = re.search(r"VID_([0-9A-Fa-f]{4})&PID_([0-9A-Fa-f]{4})(?:&MI_([0-9A-Fa-f]{2}))?", hwid)
    if not m:
        return None, None, None
    return m.group(1).upper(), m.group(2).upper(), (m.group(3).upper() if m.group(3) else None)


def _from_pyserial() -> List[PortInfo]:
    """Currently *present* COM ports (pyserial asks the OS for live devices)."""
    try:
        from serial.tools import list_ports
    except Exception:
        return []
    out = []
    for p in list_ports.comports():
        hwid = p.hwid or ""
        vid = f"{p.vid:04X}" if p.vid is not None else None
        pid = f"{p.pid:04X}" if p.pid is not None else None
        mi = None
        if vid and pid:
            m = re.search(r"\bMI_([0-9A-Fa-f]{2})\b", hwid)
            if m:
                mi = m.group(1).upper()
            # canonical form so SN_Setup.ini tokens like VID_0E8D&PID_2006&MI_02 match
            hwid = f"USB\\VID_{vid}&PID_{pid}" + (f"&MI_{mi}" if mi else "")
        dev = p.device.upper() if p.device.upper().startswith("COM") else p.device
        out.append(PortInfo(dev, hwid, p.description or "", vid, pid, mi))
    out.sort(key=lambda x: int(re.sub(r"\D", "", x.com) or 0))
    return out


def _from_registry() -> List[PortInfo]:
    """Legacy registry scan.  NOTE: includes *stale* (unplugged) devices; only
    used as a fallback when pyserial is unavailable."""
    try:
        import winreg
    except ImportError:
        return []
    ports: List[PortInfo] = []
    seen = set()
    enum_root = r"SYSTEM\CurrentControlSet\Enum"
    for bus in ("USB", "ACPI", "FTDIBUS", "VCP"):
        try:
            k = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, f"{enum_root}\\{bus}")
        except OSError:
            continue
        with k:
            i = 0
            while True:
                try:
                    dev = winreg.EnumKey(k, i); i += 1
                except OSError:
                    break
                try:
                    dk = winreg.OpenKey(k, dev)
                except OSError:
                    continue
                with dk:
                    j = 0
                    while True:
                        try:
                            inst = winreg.EnumKey(dk, j); j += 1
                        except OSError:
                            break
                        try:
                            ik = winreg.OpenKey(dk, inst)
                        except OSError:
                            continue
                        with ik:
                            try:
                                pk = winreg.OpenKey(ik, r"Device Parameters")
                                with pk:
                                    com, _ = winreg.QueryValueEx(pk, "PortName")
                            except OSError:
                                continue
                            desc = ""
                            try:
                                desc, _ = winreg.QueryValueEx(ik, "FriendlyName")
                            except OSError:
                                pass
                            hwid = f"{bus}\\{dev}" if bus != "USB" else f"USB\\{dev}"
                            if com.upper().startswith("COM") and com.upper() not in seen:
                                seen.add(com.upper())
                                vid, pid, mi = _parse_vidpid(hwid)
                                ports.append(PortInfo(com.upper(), hwid, desc, vid, pid, mi))
    ports.sort(key=lambda p: int(re.sub(r"\D", "", p.com) or 0))
    return ports


def list_ports() -> List[PortInfo]:
    """Present serial ports.  pyserial's list is authoritative (live devices);
    the registry scan lists unplugged ghosts as well, so it is only a fallback."""
    try:
        ports = _from_pyserial()
    except Exception:
        ports = []
    if not ports:
        ports = _from_registry()
    return ports


def historic_com_ports(vid_pid: str = "VID_0E8D&PID_2000") -> List[PortInfo]:
    """COM numbers ever assigned to a given USB VID/PID (registry ghosts).

    Used by the preloader catcher: the MTK preloader port only lives for a
    fraction of a second, so we pre-arm on every COM name that the OS has
    previously bound to VID_0E8D&PID_2000 and try to open them in a hot loop.
    Opening a non-existent COM fails in ~20 us, which beats enumerating all
    ports (~5 ms) by two orders of magnitude.
    """
    out: List[PortInfo] = []
    try:
        import winreg
    except ImportError:
        return out
    key_path = rf"SYSTEM\CurrentControlSet\Enum\USB\{vid_pid}"
    try:
        root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path)
    except OSError:
        return out
    with root:
        i = 0
        while True:
            try:
                inst = winreg.EnumKey(root, i); i += 1
            except OSError:
                break
            try:
                ik = winreg.OpenKey(root, inst)
            except OSError:
                continue
            with ik:
                desc = ""
                try:
                    desc, _ = winreg.QueryValueEx(ik, "FriendlyName")
                except OSError:
                    pass
                try:
                    pk = winreg.OpenKey(ik, r"Device Parameters")
                except OSError:
                    continue
                with pk:
                    try:
                        com, _ = winreg.QueryValueEx(pk, "PortName")
                    except OSError:
                        continue
                if com.upper().startswith("COM"):
                    vid, pid, mi = _parse_vidpid(f"USB\\{vid_pid}")
                    out.append(PortInfo(com.upper(), f"USB\\{vid_pid}\\{inst}", desc, vid, pid, mi))
    return out


def parse_filter(text: str) -> List[str]:
    """Split a SN_Setup.ini filter line into upper-case tokens."""
    return [t.strip().upper() for t in re.split(r"[\s,;]+", text or "") if t.strip()]


def match_filter(port: PortInfo, tokens: Iterable[str]) -> bool:
    hw = (port.hwid or "").upper()
    for t in tokens:
        if t and t in hw:
            return True
    return False


def classify_ports(ports: Optional[List[PortInfo]] = None, filters: Optional[dict] = None) -> List[dict]:
    """Annotate every COM port with which SN Writer filter class it matches."""
    ports = ports if ports is not None else list_ports()
    filters = filters or {
        "brom": parse_filter(C.DEFAULT_BROM_FILTER),
        "preloader": parse_filter(C.DEFAULT_PRELOADER_FILTER),
        "kernel": parse_filter(C.DEFAULT_KERNEL_FILTER),
    }
    out = []
    for p in ports:
        roles = [role for role, toks in filters.items() if match_filter(p, toks)]
        if p.is_mediatek and not roles:
            roles = ["mediatek"]
        out.append({"port": p, "roles": roles})
    return out


def read_ini_filters(ini_path: str) -> dict:
    """Read the three port filter lines out of SN_Setup.ini (if present)."""
    res = {
        "brom": parse_filter(C.DEFAULT_BROM_FILTER),
        "preloader": parse_filter(C.DEFAULT_PRELOADER_FILTER),
        "kernel": parse_filter(C.DEFAULT_KERNEL_FILTER),
    }
    if not ini_path or not os.path.exists(ini_path):
        return res
    keymap = {"Brom Port Filter": "brom", "Preloader Port Filter": "preloader", "Kernel Port Filter": "kernel"}
    with open(ini_path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if "=" not in line:
                continue
            k, _, v = line.partition("=")
            k = k.strip()
            if k in keymap:
                res[keymap[k]] = parse_filter(v)
    return res
