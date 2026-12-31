"""Byte transports and the framed META link (TstFrame request/confirm)."""

from __future__ import annotations

import threading
import time
from typing import Callable, Optional

from .tstframe import (CHAN_AP_RX, CHAN_AP_TX, WAKE_MAGIC, FrameError,
                       FrameParser, TstFrame)


class Transport:
    def write(self, data: bytes) -> None:  # pragma: no cover - interface
        raise NotImplementedError

    def read(self, timeout: float = 0.2) -> bytes:  # pragma: no cover
        raise NotImplementedError

    def reset_input(self) -> None:
        pass

    def close(self) -> None:
        pass


class SerialTransport(Transport):
    """pyserial-backed transport with a lock shared by read/write/close.

    pyserial's Windows ``close()`` frees the OVERLAPPED structures and nulls
    the port handle; a concurrent ``read()`` from another thread would then
    die inside ctypes (``byref() argument must be a ctypes instance, not
    'NoneType'``).  Every access goes through ``self._lock`` and ``close()``
    marks the transport closed so ``read()`` simply returns ``b""``.
    """

    def __init__(self, com: str, baudrate: int = 115200, timeout: float = 0.05):
        import serial  # pyserial
        self._ser = serial.Serial(com, baudrate=baudrate, timeout=timeout, write_timeout=2.0)
        self.com = com
        self.baudrate = baudrate
        self._lock = threading.RLock()
        self._closed = False

    @classmethod
    def from_serial(cls, ser, com: str, baudrate: int = 115200) -> "SerialTransport":
        """Wrap an already-opened pyserial instance (used by the port catcher
        which must open the ephemeral preloader port the instant it appears)."""
        obj = cls.__new__(cls)
        obj._ser = ser
        obj.com = com
        obj.baudrate = baudrate
        obj._lock = threading.RLock()
        obj._closed = False
        return obj

    @property
    def closed(self) -> bool:
        return self._closed

    def write(self, data: bytes) -> None:
        with self._lock:
            if self._closed:
                raise OSError(f"串口 {self.com} 已关闭")
            self._ser.write(data)
            self._ser.flush()

    def read(self, timeout: float = 0.2) -> bytes:
        # NOTE: never assign ``self._ser.timeout`` on an open pyserial port.
        # Its setter calls _reconfigure_port() -> SetCommState, which raises
        # "Cannot configure port ... PermissionError" on a CDC/BROM port that
        # is mid-enumeration or just vanished.  The read timeout is fixed at
        # open time (0.02 s); we simply block for the first byte and then
        # drain whatever arrived with a tiny grace window.
        with self._lock:
            if self._closed:
                return b""
            try:
                first = self._ser.read(1)
                if not first:
                    return b""
                out = bytearray(first)
                grace_end = time.time() + 0.004
                while True:
                    n = int(getattr(self._ser, "in_waiting", 0) or 0)
                    if n > 0:
                        out.extend(self._ser.read(n))
                        grace_end = time.time() + 0.004
                        continue
                    if time.time() >= grace_end:
                        break
                    time.sleep(0.0005)
                return bytes(out)
            except Exception:
                if self._closed:      # normal race with close() on another thread
                    return b""
                raise

    def reset_input(self) -> None:
        with self._lock:
            if self._closed:
                return
            try:
                self._ser.reset_input_buffer()
            except Exception:
                pass

    def close(self) -> None:
        with self._lock:
            self._closed = True
            try:
                self._ser.close()
            except Exception:
                pass


class LoopTransport(Transport):
    """In-process transport: every write goes to ``device.feed``; the device
    answers through ``reply`` which is wired to this transport."""

    def __init__(self, device):
        self.device = device
        self._rx = bytearray()
        self._lock = threading.Lock()
        device.attach_reply(self.reply)

    def write(self, data: bytes) -> None:
        self.device.feed(bytes(data))

    def reply(self, data: bytes) -> None:
        with self._lock:
            self._rx.extend(data)

    def read(self, timeout: float = 0.2) -> bytes:
        deadline = time.time() + timeout
        while True:
            with self._lock:
                if self._rx:
                    out = bytes(self._rx)
                    self._rx.clear()
                    return out
            if time.time() >= deadline:
                return b""
            time.sleep(0.002)

    def reset_input(self) -> None:
        with self._lock:
            self._rx.clear()


class MetaLink:
    """TstFrame link: frames out, parsed frames in, request/confirm pairing.

    The real host sends the wake magic ``AC DB CF E5`` once before its first
    frame (a fresh META port ignores frames until it sees the magic), then
    frames on channel 0x66; the AP answers on channel 0x60 with ``len``
    counting the checksum byte.
    """

    def __init__(self, transport: Transport, log: Optional[Callable[[str], None]] = None,
                 timeout: float = 3.0, trace: bool = False):
        self.transport = transport
        self.parser = FrameParser(rx=True)
        self.log = log or (lambda msg: None)
        self.timeout = timeout
        self.trace = trace
        self._pending: list = []
        self._need_wake = True

    def wake(self) -> None:
        if self.trace:
            self.log(f"TX MAGIC {WAKE_MAGIC.hex(' ').upper()}")
        self.transport.write(WAKE_MAGIC)
        self._need_wake = False

    def send(self, frame: TstFrame) -> None:
        if self._need_wake:
            self.wake()
        raw = frame.encode()
        if self.trace:
            self.log(f"TX {raw.hex(' ').upper()}")
        self.transport.write(raw)

    def poll(self, timeout: float = 0.2) -> list:
        data = self.transport.read(timeout)
        if not data:
            return []
        if self.trace:
            self.log(f"RX {data.hex(' ').upper()}")
        return list(self.parser.feed(data))

    def recv(self, timeout: Optional[float] = None) -> Optional[TstFrame]:
        deadline = time.time() + (self.timeout if timeout is None else timeout)
        while True:
            if self._pending:
                return self._pending.pop(0)
            if getattr(self.transport, "closed", False):
                return None
            remain = deadline - time.time()
            if remain <= 0:
                return None
            chunk = self.transport.read(min(remain, 0.1))
            if chunk:
                if self.trace:
                    self.log(f"RX {chunk.hex(' ').upper()}")
                self._pending.extend(self.parser.feed(chunk))

    def transact(self, frame: TstFrame, match_msg_id: Optional[int] = None,
                 timeout: Optional[float] = None) -> Optional[TstFrame]:
        """Send a frame and wait for the AP confirm carrying the same token.

        Confirms are matched on (channel == 0x60, token == req token,
        id == match_msg_id).  Unrelated frames (async events, stale answers)
        are dropped.
        """
        self._pending.clear()
        if getattr(self.transport, "closed", False):
            return None
        want_token = None
        if len(frame.local) >= 2:
            want_token = frame.local[0] | (frame.local[1] << 8)
        self.send(frame)
        deadline = time.time() + (self.timeout if timeout is None else timeout)
        while True:
            remain = deadline - time.time()
            if remain <= 0:
                return None
            if getattr(self.transport, "closed", False):
                return None
            rsp = self.recv(remain)
            if rsp is None:
                return None
            if rsp.channel != CHAN_AP_RX or len(rsp.local) < 4:
                continue
            tok = rsp.local[0] | (rsp.local[1] << 8)
            mid = rsp.local[2] | (rsp.local[3] << 8)
            if want_token is not None and tok != want_token:
                continue
            if match_msg_id is not None and mid != match_msg_id:
                continue
            return rsp

    def close(self) -> None:
        self.transport.close()
