"""Catch the ephemeral MTK preloader port (VID_0E8D&PID_2000) and boot META.

When an M701/MT6897 phone is powered off and plugged into USB, the preloader
enumerates as a USB CDC serial port (VID_0E8D&PID_2000) for a very short
window and then continues booting Android.  The vendor SN Writer opens that
port the instant it appears and performs the BootAsMETA handshake; if the
host is too slow the window is missed and the port disappears.

Strategy used here:
  * any COM number is accepted: every newly enumerated non-BROM port is tried
    (the preloader can show up on a COM number this PC has never seen before);
  * as an optimisation, also pre-arm on every COM name the registry ever
    assigned to VID_0E8D&PID_2000 and try to open them in a hot loop; a
    failed open on a missing port costs ~20 us, so a port that only lives for
    a few milliseconds is still caught;
  * the live port list is rescanned every pass (~5 ms) so a brand-new COM
    number is noticed immediately.
  * as soon as open() succeeds hand the serial handle to the handshake and
    dump every received byte to a capture file.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Set

from . import bootmeta
from . import constants as C
from .transport import SerialTransport, Transport

PRELOADER_VID_PID = "VID_0E8D&PID_2000"


class CaptureFile:
    """Timestamped hex TX/RX dump of the ephemeral preloader session."""

    def __init__(self, path: Optional[str], log: Optional[Callable[[str], None]] = None):
        self.path = path
        self.log = log or (lambda m: None)
        self._fh = open(path, "w", encoding="utf-8") if path else None
        self._t0 = time.time()
        if self._fh:
            self._fh.write(f"# mtk preloader capture  {time.strftime('%Y-%m-%d %H:%M:%S')}\n")

    def _stamp(self) -> str:
        dt = time.time() - self._t0
        return f"{dt:8.3f}s"

    def _emit(self, tag: str, data: bytes) -> None:
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in data)
        line = f"[{self._stamp()}] {tag} {len(data):4d}B  {data.hex(' ').upper()}  |{text}|"
        if self._fh:
            self._fh.write(line + "\n")
            self._fh.flush()
        self.log(line)

    def tx(self, data: bytes) -> None:
        self._emit("TX", data)

    def rx(self, data: bytes) -> None:
        self._emit("RX", data)

    def note(self, msg: str) -> None:
        line = f"[{self._stamp()}] # {msg}"
        if self._fh:
            self._fh.write(line + "\n")
            self._fh.flush()

    def close(self) -> None:
        if self._fh:
            try:
                self._fh.close()
            except Exception:
                pass
            self._fh = None


class RecordingTransport(Transport):
    def __init__(self, inner: Transport, cap: CaptureFile):
        self.inner = inner
        self.cap = cap

    def write(self, data: bytes) -> None:
        self.cap.tx(data)
        self.inner.write(data)

    def read(self, timeout: float = 0.2) -> bytes:
        data = self.inner.read(timeout)
        if data:
            self.cap.rx(data)
        return data

    def reset_input(self) -> None:
        self.inner.reset_input()

    def close(self) -> None:
        self.inner.close()


@dataclass
class CatchResult:
    com: Optional[str] = None
    hwid: str = ""
    token: Optional[bytes] = None
    kernel_port: Optional[object] = None
    capture_path: Optional[str] = None
    open_latency_ms: Optional[float] = None
    handshake_ok: bool = False
    error: str = ""
    notes: List[str] = field(default_factory=list)


def _open_quietly(com: str, baud: int):
    """Open COM with tiny timeouts; returns serial instance or None.

    The failure reason is kept in ``_open_quietly.last_error`` so the caller
    can tell "port held by another program" from "port vanished mid-open".
    """
    try:
        import serial
        ser = serial.Serial(com, baudrate=baud, timeout=0.02, write_timeout=0.5)
        _open_quietly.last_error = ""
        return ser
    except Exception as exc:
        _open_quietly.last_error = f"{type(exc).__name__}: {exc}"
        return None


_open_quietly.last_error = ""


def _is_busy_error(err: str) -> bool:
    """True when the failure means another process owns the port."""
    if "Cannot configure port" in err or "could not configure" in err:
        # CreateFile succeeded, then the device went away before SetCommState:
        # transient, not another owner.
        return False
    return ("PermissionError" in err or "拒绝访问" in err or
            "Access is denied" in err or "being used by another process" in err)


def wait_preloader_port(timeout: float = 120.0, baud: int = 115200,
                        log: Optional[Callable[[str], None]] = None,
                        lister: Optional[Callable[[], List]] = None,
                        state: Optional[dict] = None,
                        stop_evt=None):
    """Hot-loop until a preloader port can be opened.

    Returns ``(com, serial_instance, elapsed_ms)`` or ``(None, None, None)``.
    The live port list is re-enumerated on every iteration (~5 ms) so a port
    that only lives for a few dozen milliseconds is still noticed, and a port
    that is present but refuses to open (held by SN_Writer.exe / SPFlashTool)
    is reported loudly instead of being silently retried.

    No COM number is assumed: historic registry entries for
    VID_0E8D&PID_2000 are only an optimisation; newly appearing non-BROM
    ports are added to the candidates whatever their COM number or VID/PID.
    Pass ``stop_evt`` (a ``threading.Event``) to abort promptly.
    """
    from . import ports as P
    log = log or (lambda m: None)
    lister = lister or P.list_ports
    state = state if state is not None else {}

    live: List = []
    try:
        live = list(lister())
    except Exception:
        pass
    baseline = {p.com: p for p in live}
    candidates: Set[str] = {p.com for p in P.historic_com_ports(PRELOADER_VID_PID)}
    # a preloader port that is already present (device plugged in right before)
    for p in baseline.values():
        vid, pid = (p.vid or "").upper(), (p.pid or "").upper()
        if vid == "0E8D" and pid == "2000":
            candidates.add(p.com)
        elif vid == "0E8D" and pid == "0003":
            log(f"当前在线的 {p.com} 是 BROM 口（{p.desc!r}）——设备处于紧急下载模式，"
                f"不是 preloader 口，无法用 META 握手；请拔线、彻底关机后再插")
    if not state.get("logged"):
        state["logged"] = True
        log(f"等待 preloader 口 (VID_0E8D&PID_2000)，不限定 COM 号：任何新出现的串口都会立即尝试；"
            f"历史曾用于 preloader 的 COM: {', '.join(sorted(candidates)) or '(无)'}；"
            f"当前在线: {', '.join(sorted(baseline)) or '(无)'}")

    t0 = time.time()
    deadline = t0 + timeout
    last_note = 0.0
    busy_logged: Set[str] = set()
    while True:
        if stop_evt is not None and stop_evt.is_set():
            return None, None, None
        now = time.time()
        if now >= deadline:
            return None, None, None
        # full re-enumeration every pass (~5 ms) so a new COM number is seen
        try:
            live = list(lister())
        except Exception:
            live = []
        live_map = {p.com: p for p in live}
        for p in live:
            if p.com in baseline:
                continue
            baseline[p.com] = p
            vid = (p.vid or "").upper()
            pid = (p.pid or "").upper()
            desc = p.desc or ""
            if vid == "0E8D" and pid == "0003":
                # BROM / EDL port: persistent, but META handshake does not
                # apply (BROM speaks the 0xA0 download protocol).
                log(f"发现 BROM 口 {p.com} ({desc!r}) —— 不是 preloader 口；设备进了紧急下载模式"
                    f"（多为按键被按住或 preloader 未起来）。META 握手不适用于 BROM，不加入候选")
                continue
            if vid == "0E8D" and pid == "2000":
                candidates.add(p.com)
                log(f"发现 preloader 口 {p.com} {vid}:{pid} {desc!r} → 立即尝试打开")
            elif vid == "0E8D" and pid in ("2007", "2006", "200E", "2026", "202D", "7101"):
                log(f"发现可能的 kernel META 口 {p.com} {vid}:{pid} {desc!r}（设备可能已在 META 模式）")
            else:
                candidates.add(p.com)
                log(f"发现新串口 {p.com} {vid}:{pid} {desc!r} → 加入候选并立即尝试打开")
        for com in list(candidates):
            if stop_evt is not None and stop_evt.is_set():
                return None, None, None
            ser = _open_quietly(com, baud)
            if ser is not None:
                elapsed = (time.time() - t0) * 1000.0
                log(f"检测到端口 {com} 并已打开（等待 {elapsed:.0f} ms）")
                return com, ser, elapsed
            err = getattr(_open_quietly, "last_error", "") or ""
            if com in live_map and _is_busy_error(err) and com not in busy_logged:
                busy_logged.add(com)
                desc = live_map[com].desc or ""
                state["busy"] = True
                state["busy_ports"] = sorted(busy_logged)
                state["busy_desc"] = desc
                log(f"!! 端口 {com} 已出现（{desc!r}）但打开被拒绝：被其他程序占用"
                    f"（{err[:60]}）。请先关闭 SN_Writer.exe / SPFlashToolV6.exe / 其他串口工具再捕获")
        if now - last_note >= 5.0:
            last_note = now
            log(f"等待 preloader 端口 (0E8D:2000) … 已等 {now - t0:.0f}s / {timeout:.0f}s")
        time.sleep(0.001)


def catch_preloader(timeout: float = 120.0, baud: int = 115200,
                    kernel_wait: float = 45.0, do_handshake: bool = True,
                    dump_seconds: float = 6.0,
                    mode: bytes = bootmeta.MODE_META,
                    capture_dir: Optional[str] = None,
                    log: Optional[Callable[[str], None]] = None,
                    lister: Optional[Callable[[], List]] = None) -> CatchResult:
    """Wait for the preloader port, run the BootAsMETA handshake and (on
    ATEMATEM) wait for the kernel META port to enumerate."""
    from . import ports as P
    log = log or (lambda m: None)
    res = CatchResult()

    cap_path = None
    if capture_dir:
        os.makedirs(capture_dir, exist_ok=True)
        cap_path = os.path.join(capture_dir, time.strftime("preloader_%Y%m%d_%H%M%S.log"))
    cap = CaptureFile(cap_path, log)
    res.capture_path = cap_path

    state: dict = {}
    com, ser, elapsed = wait_preloader_port(timeout, baud, log, lister, state)
    if ser is None:
        if state.get("busy"):
            ports_txt = ", ".join(state.get("busy_ports") or [])
            res.error = (f"preloader port seen on {ports_txt} but open was denied "
                         f"(occupied by another program, e.g. SN_Writer.exe / SPFlashToolV6.exe)")
            res.notes.append(f"busy ports: {ports_txt} ({state.get('busy_desc','')})")
        else:
            res.error = "timeout waiting for preloader port"
        cap.note(res.error)
        cap.close()
        return res
    res.com = com
    res.open_latency_ms = elapsed
    # best effort identity of that COM (it may have vanished from the list already)
    try:
        for p in P.list_ports():
            if p.com == com:
                res.hwid = p.hwid
                cap.note(f"port {com} hwid={p.hwid} desc={p.desc}")
    except Exception:
        pass

    transport = RecordingTransport(SerialTransport.from_serial(ser, com, baud), cap)
    try:
        if not do_handshake:
            log(f"--no-handshake：仅监听 {dump_seconds:.1f}s")
            deadline = time.time() + dump_seconds
            while time.time() < deadline:
                transport.read(min(0.1, max(0.01, deadline - time.time())))
            return res

        hs = bootmeta.PreloaderMetaHandshake(transport, mode=mode, timeout=3.0, log=log)
        try:
            token = hs.run()
        except bootmeta.HandshakeError as exc:
            res.error = str(exc)
            log(f"握手失败: {exc}")
            cap.note(f"handshake failed: {exc}")
            return res
        except Exception as exc:  # port vanished mid-handshake etc.
            res.error = f"{type(exc).__name__}: {exc}"
            log(f"握手异常: {res.error}")
            cap.note(f"handshake exception: {res.error}")
            return res
        res.token = token
        cap.note(f"token={token!r}")
    finally:
        try:
            transport.close()
        except Exception:
            pass

    # Live M700 test (2026-12-31): the preloader answers ATEMATEM, ATEM0001 ->
    # ATEM0002 -> ATEMATEX, and the device still enumerates the kernel META
    # port (0E8D:2007) ~20 s later -- the vendor SN Writer took the same path
    # (logged ATEMATEX, then ConnectInMetaModeByUSB on COM7 succeeded).
    if res.token in (bootmeta.TOKEN_OK, bootmeta.TOKEN_REFUSED):
        res.handshake_ok = True
        if res.token == bootmeta.TOKEN_OK:
            log(f"设备接受 ATEMATEM：正在进入 META 模式，等待 kernel META 口（最长 {kernel_wait:.0f}s）…")
        else:
            log(f"设备应答 ATEMATEX（预loader 拒绝直进 META）：厂商同路径随后仍出现 kernel META 口，"
                f"继续等待（最长 {kernel_wait:.0f}s）…")
        info = bootmeta.wait_for_meta_port(timeout=kernel_wait, exclude=com, log=log)
        res.kernel_port = info
        if info is not None:
            cap.note(f"kernel meta port {info.com} {info.hwid}")
        else:
            cap.note("kernel meta port did not appear")
    elif res.token is not None:
        res.error = f"device answered {res.token.decode('ascii', 'replace')} (META refused / unsupported)"
        log(f"设备返回 {res.token.decode('ascii', 'replace')}，未能进入 META")
    cap.close()

    # sidecar json for later inspection
    if cap_path:
        meta = {
            "com": res.com, "hwid": res.hwid,
            "open_latency_ms": res.open_latency_ms,
            "token": res.token.decode("ascii", "replace") if res.token else None,
            "handshake_ok": res.handshake_ok,
            "kernel_port": getattr(res.kernel_port, "com", None) if res.kernel_port else None,
            "error": res.error,
        }
        try:
            with open(cap_path + ".json", "w", encoding="utf-8") as fh:
                json.dump(meta, fh, ensure_ascii=False, indent=2)
        except OSError:
            pass
    return res
