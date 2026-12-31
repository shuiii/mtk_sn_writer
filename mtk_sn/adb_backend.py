"""ADB (root) backend: read/write the AP NVRAM records of a booted device.

The M700 (k6897v1_64, userdebug) runs ``adbd`` as root and mounts the AP NVRAM
partition at ``/mnt/vendor/nvdata``.  The AP records are ordinary files:

    /mnt/vendor/nvdata/APCFG/APRDEB/BSN          32 B record + "AA cs"
    /mnt/vendor/nvdata/APCFG/APRDEB/BT_Addr    2414 B record + "AA cs"
    /mnt/vendor/nvdata/APCFG/APRDEB/WIFI       6144 B record + "AA cs"
    /mnt/vendor/nvdata/APCFG/APRDEB/WIFI_CUSTOM  4 B record + "AA cs"

and the vendor ``/vendor/bin/nvram_tool`` talks to the MTK NVRAM service and
maintains the trailing ``AA cs`` checksum:

    nvram_tool read     <file> <size>
    nvram_tool writehex <file> <size> <hex>     (prints "write X ok" + verify)
    nvram_tool write    <file> <size> <ascii>

So AP fields (bt / wifi / bsn) can be written over plain ``adb`` without
entering META mode.  The modem-domain fields (imei1 / imei2 / sn->barcode)
live in the modem NVRAM (``/mnt/vendor/nvdata/md/...``), which only exists
when the kernel has the CCCI modem driver.  On a modem-less build
(``CONFIG_MTK_CCCI_DEVICES=n``, no ``/sys/kernel/ccci``) those fields have no
storage at all and are reported as unsupported with an explicit note.
"""

from __future__ import annotations

import os
import re
import shlex
import subprocess
import tempfile
from typing import Callable, Dict, List, Optional, Tuple

from . import constants as C
from . import lk_env, nvfields
from .client import FieldResult, NvramResult

ADB_DIR = "/mnt/vendor/nvdata/APCFG/APRDEB"
ADB_NVRAM_TOOL = "/vendor/bin/nvram_tool"

# LK environment lives in the `para` partition (ENV_v1 blocks, see lk_env.py).
# LK emits androidboot.serialno from env MTK_DEVICE_ID (default 0123456789ABCDEF),
# which Android init turns into ro.boot.serialno / ro.serialno.
PARA_DEV = "/dev/block/by-name/para"
PARA_SIZE = 524288

# field name -> (NVRAM file name, record size without the AA cs trailer)
ADB_FIELD_FILES = {
    "bt": ("BT_Addr", 2414),
    "wifi": ("WIFI", 6144),
    "bsn": ("BSN", 32),
}

MODEM_FIELDS = ("imei1", "imei2", "sn")
MODEM_ABSENT_NOTE = (
    "当前固件没有 modem NVRAM：内核未启用 CCCI（无 /sys/kernel/ccci、/dev/ccci*，"
    "ccci_mdinit stopped），/mnt/vendor/nvdata/md 为空，全盘不存在 "
    "LD0B_001/MP0B_001/MP09_001。IMEI/Barcode 仅存在于 modem NVRAM，adb 侧无可写位置"
)


def _default_exec(args: List[str], timeout: float = 25.0) -> subprocess.CompletedProcess:
    return subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)


class AdbNvram:
    """Field-level read/write of AP NVRAM records through ``adb`` + nvram_tool."""

    def __init__(self, serial: Optional[str] = None, adb: str = "adb",
                 log: Optional[Callable[[str], None]] = None,
                 exec_fn: Optional[Callable[[List[str], float], subprocess.CompletedProcess]] = None):
        self.serial = serial or None
        self.adb = adb
        self.log = log or (lambda m: None)
        self._exec = exec_fn or _default_exec
        self._modem_present: Optional[bool] = None
        self.sync_serialno = True       # bsn write also sets para env MTK_DEVICE_ID

    # ------------------------------------------------------------- adb plumbing
    def _base(self) -> List[str]:
        base = [self.adb]
        if self.serial:
            base += ["-s", self.serial]
        return base

    def _run(self, args: List[str], timeout: float = 25.0) -> Tuple[int, str]:
        p = self._exec(args, timeout)
        out = (p.stdout or b"") + (p.stderr or b"")
        return p.returncode, out.decode("utf-8", "replace")

    def _shell(self, cmd: str, timeout: float = 25.0) -> Tuple[int, str]:
        return self._run(self._base() + ["shell", cmd], timeout)

    def devices(self) -> List[Tuple[str, str]]:
        rc, out = self._run([self.adb, "devices"])
        found = []
        for line in out.splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 2:
                found.append((parts[0], parts[1]))
        return found

    def pick_device(self) -> Optional[str]:
        """Return the single online device's serial (or self.serial if set)."""
        if self.serial:
            return self.serial
        online = [s for s, st in self.devices() if st == "device"]
        if len(online) == 1:
            self.serial = online[0]
            return self.serial
        return online[0] if online else None

    def preflight(self) -> Tuple[bool, str]:
        """Check device online, root shell and nvram_tool is present."""
        serial = self.pick_device()
        if not serial:
            return False, "没有在线的 adb 设备（adb devices 为空或设备未授权）"
        rc, out = self._shell("id; command -v /vendor/bin/nvram_tool >/dev/null && echo TOOL_OK || echo TOOL_MISSING")
        if "uid=0" not in out:
            return False, f"adb shell 不是 root（需要 userdebug/root adb）：{out.strip()[:120]}"
        if "TOOL_OK" not in out:
            return False, "/vendor/bin/nvram_tool 不存在，无法安全写 AP NVRAM"
        return True, serial

    # --------------------------------------------------------- modem presence
    def has_modem(self) -> bool:
        """True only when the kernel exposes the CCCI modem and its nvdata dir is populated."""
        if self._modem_present is None:
            rc, out = self._shell(
                "test -d /sys/kernel/ccci && echo ccci=yes || echo ccci=no; "
                "ls /mnt/vendor/nvdata/md 2>/dev/null | wc -l")
            ccci = "ccci=yes" in out
            try:
                n = int(out.strip().splitlines()[-1].strip())
            except (ValueError, IndexError):
                n = 0
            self._modem_present = ccci and n > 0
        return self._modem_present

    # ------------------------------------------------------------- AP records
    def read_record(self, nvname: str, size: int) -> Tuple[Optional[bytes], str]:
        cmd = f"{ADB_NVRAM_TOOL} read {shlex.quote(nvname)} {int(size)}"
        rc, out = self._shell(cmd)
        m = re.search(re.escape(nvname) + r" \(hex\) = ([0-9A-Fa-f]+)", out)
        if rc != 0 or not m:
            return None, f"nvram_tool read {nvname} 失败: {out.strip()[:160]}"
        raw = bytes.fromhex(m.group(1))
        if len(raw) != size:
            return None, f"{nvname} 记录长度 {len(raw)} != 期望 {size}"
        return raw, ""

    def write_record(self, nvname: str, size: int, record: bytes) -> Tuple[bool, str]:
        if len(record) != size:
            return False, f"{nvname} 写入长度 {len(record)} != {size}"
        cmd = f"{ADB_NVRAM_TOOL} writehex {shlex.quote(nvname)} {int(size)} {record.hex()}"
        rc, out = self._shell(cmd)
        ok = (rc == 0 and f"write {nvname} ok" in out and "readback matches" in out)
        return ok, out.strip()[:200]

    # ------------------------------------------------- LK env / serialno sync
    def _exec_out(self, shell_cmd: str, timeout: float = 30.0) -> bytes:
        """Run `adb exec-out <cmd>` and return raw stdout bytes."""
        p = self._exec(self._base() + ["exec-out", shell_cmd], timeout)
        if p.returncode != 0:
            raise RuntimeError(
                f"exec-out failed rc={p.returncode}: "
                + ((p.stderr or b"").decode("utf-8", "replace")[:160]))
        return p.stdout or b""

    def read_para(self) -> bytes:
        """Read the whole 512 KiB `para` partition (raw)."""
        data = self._exec_out(f"dd if={PARA_DEV} bs={PARA_SIZE} count=1 2>/dev/null")
        if len(data) != PARA_SIZE:
            raise RuntimeError(f"para read got {len(data)} bytes, expected {PARA_SIZE}")
        return data

    def write_para(self, data: bytes) -> None:
        """Write a full 512 KiB `para` image via adb push + dd (raw, verified by caller)."""
        if len(data) != PARA_SIZE:
            raise ValueError(f"para image must be {PARA_SIZE} bytes")
        fd, local = tempfile.mkstemp(prefix="mtk_para_", suffix=".bin")
        remote = "/data/local/tmp/mtk_para_env.bin"
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            p = self._exec(self._base() + ["push", local, remote], 30.0)
            if p.returncode != 0:
                raise RuntimeError("adb push para 失败: "
                                   + ((p.stdout or b"") + (p.stderr or b"")).decode("utf-8", "replace")[:160])
            rc, out = self._shell(
                f"dd if={remote} of={PARA_DEV} bs={PARA_SIZE} count=1 conv=notrunc 2>&1; "
                f"sync; rm -f {remote}", 30.0)
            if rc != 0 or "records out" not in out and "copied" not in out:
                raise RuntimeError(f"dd para 失败 rc={rc}: {out.strip()[:160]}")
        finally:
            try:
                os.unlink(local)
            except OSError:
                pass

    def sync_serialno_env(self, value: str) -> Tuple[bool, str]:
        """Set LK env MTK_DEVICE_ID=<value> in `para` so ro.serialno == value on next boot."""
        try:
            para = self.read_para()
            entries, off, notes = lk_env.find_env_block(para)
            if entries is None:
                return False, "para 中未找到有效 ENV_v1 块: " + "; ".join(notes)
            if entries.get(lk_env.DEVICE_ID_KEY) == value:
                return True, f"para env MTK_DEVICE_ID 已是 {value}（无需改动）"
            new_para, off = lk_env.patch_para(para, value)
            self.write_para(new_para)
            back = self.read_para()
            if back != new_para:
                return False, "para 写后整体回读不一致"
            e2, _off2, notes2 = lk_env.find_env_block(back)
            if not e2 or e2.get(lk_env.DEVICE_ID_KEY) != value:
                return False, "para 写后 ENV_v1 校验失败: " + "; ".join(notes2)
            return True, (f"para env MTK_DEVICE_ID={value} 已写入(偏移 {off:#x})，"
                          "重启后 ro.serialno 生效")
        except Exception as exc:  # noqa: BLE001 - surface any failure as note
            return False, f"同步 para env 失败: {exc}"

    def _getprop(self, name: str) -> str:
        rc, out = self._shell(f"getprop {shlex.quote(name)}")
        return out.strip() if rc == 0 else ""

    def serial_status(self) -> Dict[str, str]:
        """Snapshot of ro.serialno / ro.boot.serialno / para env / BSN."""
        st: Dict[str, str] = {
            "ro_serialno": self._getprop("ro.serialno"),
            "boot_serialno": self._getprop("ro.boot.serialno"),
            "env_device_id": "",
            "bsn": "",
        }
        try:
            para = self.read_para()
            entries, _off, _notes = lk_env.find_env_block(para)
            if entries:
                st["env_device_id"] = entries.get(lk_env.DEVICE_ID_KEY, "")
        except Exception as exc:  # noqa: BLE001
            st["env_error"] = str(exc)
        r = self.read_field("bsn")
        if r.ok:
            st["bsn"] = r.value
        return st

    # --------------------------------------------------------------- fields
    def reboot(self) -> Tuple[bool, str]:
        """``adb reboot``: reboot the device (adb returns once the command is accepted)."""
        try:
            rc, out = self._run(self._base() + ["reboot"], 20.0)
        except Exception as exc:  # noqa: BLE001 - surface any failure as note
            return False, f"adb reboot 失败: {exc}"
        if rc == 0:
            return True, "adb reboot 已发送，设备正在重启"
        return False, (out.strip()[:160] or f"adb reboot rc={rc}")

    def read_field(self, name: str) -> FieldResult:
        if name not in C.FIELD_TARGETS:
            raise KeyError(name)
        if name in MODEM_FIELDS:
            if self.has_modem():
                return FieldResult(C.NVRAM_STATUS_UNSUPPORTED, "", b"",
                                   "adb 后端只处理 AP NVRAM；检测到 modem 存在，请走 META 通道")
            return FieldResult(C.NVRAM_STATUS_UNSUPPORTED, "", b"", MODEM_ABSENT_NOTE)
        spec = C.FIELD_TARGETS[name]
        nvname, size = ADB_FIELD_FILES[name]
        raw, err = self.read_record(nvname, size)
        if raw is None:
            return FieldResult(C.NVRAM_STATUS_FAIL, "", b"", err)
        val = nvfields.decode_value(spec, raw)
        return FieldResult(C.NVRAM_STATUS_OK, val, raw)

    def write_field(self, name: str, value: str) -> NvramResult:
        if name not in C.FIELD_TARGETS:
            raise KeyError(name)
        if name in MODEM_FIELDS:
            if self.has_modem():
                return NvramResult(C.NVRAM_STATUS_UNSUPPORTED, b"",
                                   "adb 后端只处理 AP NVRAM；检测到 modem 存在，请走 META 通道")
            return NvramResult(C.NVRAM_STATUS_UNSUPPORTED, b"", MODEM_ABSENT_NOTE)
        spec = C.FIELD_TARGETS[name]
        nvname, size = ADB_FIELD_FILES[name]
        enc = nvfields.encode_value(spec, value)          # validates, raises FieldError
        if name == "bsn" and self.sync_serialno and len(value.strip()) > lk_env.LK_SERIAL_MAX:
            raise nvfields.FieldError(
                f"BSN 最长 {lk_env.LK_SERIAL_MAX} 字符（LK serialno 缓冲仅 19 字节）；"
                "若确实需要更长值，请加 --no-sync-serialno 跳过 ro.serialno 同步")
        cur, err = self.read_record(nvname, size)
        if cur is None:
            return NvramResult(C.NVRAM_STATUS_FAIL, b"", err)
        new = bytearray(cur)
        new[spec.offset:spec.offset + spec.size] = enc
        new_b = bytes(new)
        ok, msg = self.write_record(nvname, size, new_b)
        if not ok:
            return NvramResult(C.NVRAM_STATUS_FAIL, new_b, f"nvram_tool writehex 失败: {msg}")
        back, err = self.read_record(nvname, size)
        if back is None:
            return NvramResult(C.NVRAM_STATUS_FAIL, new_b, f"写后读回失败: {err}")
        if back != new_b:
            return NvramResult(C.NVRAM_STATUS_READBACK_MISMATCH, back,
                               "写后整条记录读回不一致")
        expect = nvfields.decode_value(spec, new_b)
        if expect != value.strip() and spec.codec != "mac":
            return NvramResult(C.NVRAM_STATUS_READBACK_MISMATCH, back,
                               f"解码值 {expect!r} 与写入值不一致")
        if name == "bsn" and getattr(self, "sync_serialno", True):
            ok_env, note = self.sync_serialno_env(expect)
            if not ok_env:
                return NvramResult(C.NVRAM_STATUS_FAIL, back,
                                   f"BSN 已写入但 {note}")
            return NvramResult(C.NVRAM_STATUS_OK, back, note)
        return NvramResult(C.NVRAM_STATUS_OK, back)
