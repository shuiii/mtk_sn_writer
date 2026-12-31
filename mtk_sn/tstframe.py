"""TstFrame transport codec for MediaTek META (AP-META host <-> device) link.

Wire format reconstructed from a real SN_Writer <-> MT6897 capture
(``dumps/wire_capture.log``, 2026-12-31) and verified against disassembly of
``MetaCore.dll`` (``CMetaTstFrameEncoder::EncodeByChannelId`` @0x5575aa0):

    wake magic (host -> device only):  AC DB CF E5
    frame:  55 | len_hi len_lo | chan | body | xor
            (every byte AFTER the sync 0x55 is byte-stuffed:
             0x55 -> 5A 01, 0x5A -> 5A 5A)
    body:   local_len u16 LE | peer_len u16 LE | local[local_len] | peer[peer_len]

``len`` convention differs by direction (matches the encoder's two branches):
    host -> device : len = len(body)              (checksum not counted)
    device -> host : len = len(body) + 1          (checksum counted)
``xor`` is taken over the unstuffed bytes from the sync byte up to (excluding)
the checksum byte itself.

Channel ids observed on the wire: host requests are sent on 0x66, the AP
answers on 0x60; 0x64 is the modem-side (MDSLA) channel which this replica
does not use.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Iterator, Optional

from .constants import ESC_55, ESC_5A, ESC_BYTE, FRAME_SYNC

WAKE_MAGIC = b"\xac\xdb\xcf\xe5"
CHAN_AP_TX = 0x66
CHAN_AP_RX = 0x60
CHAN_MD = 0x64

BODY_HDR = struct.Struct("<HH")          # local_len, peer_len (u16 LE each)
HDR_LEN = 1 + BODY_HDR.size              # chan + body header = 5 bytes
MIN_FRAME = 3 + HDR_LEN + 1              # sync + len + hdr + checksum = 9 bytes


class FrameError(ValueError):
    pass


def stuff(data: bytes) -> bytes:
    """Byte-stuff everything after the leading sync byte."""
    out = bytearray()
    for b in data:
        if b == FRAME_SYNC:
            out.append(ESC_BYTE)
            out.append(ESC_55)
        elif b == ESC_BYTE:
            out.append(ESC_BYTE)
            out.append(ESC_5A)
        else:
            out.append(b)
    return bytes(out)


def unstuff(data: bytes) -> bytes:
    """Inverse of :func:`stuff` (also accepts an unstuffed byte stream)."""
    out = bytearray()
    i = 0
    n = len(data)
    while i < n:
        b = data[i]
        if b == ESC_BYTE:
            if i + 1 >= n:
                raise FrameError("truncated escape sequence")
            nxt = data[i + 1]
            if nxt == ESC_55:
                out.append(FRAME_SYNC)
            elif nxt == ESC_5A:
                out.append(ESC_BYTE)
            else:
                raise FrameError(f"bad escape sequence 5A {nxt:02X}")
            i += 2
        else:
            out.append(b)
            i += 1
    return bytes(out)


def xor_checksum(data: bytes) -> int:
    x = 0
    for b in data:
        x ^= b
    return x & 0xFF


@dataclass
class TstFrame:
    channel: int = CHAN_AP_TX
    local: bytes = b""
    peer: bytes = b""

    def body(self) -> bytes:
        return (BODY_HDR.pack(len(self.local) & 0xFFFF, len(self.peer) & 0xFFFF)
                + self.local + self.peer)

    def encode_unstuffed(self, rx: bool = False) -> bytes:
        """``rx=False``: host -> device (len = body). ``rx=True``: device -> host."""
        body = self.body()
        ln = len(body) + (1 if rx else 0)
        if ln > 0xFFFF:
            raise FrameError("frame too large")
        raw = bytes([FRAME_SYNC, (ln >> 8) & 0xFF, ln & 0xFF, self.channel & 0xFF]) + body
        return raw + bytes([xor_checksum(raw)])

    def encode(self) -> bytes:
        raw = self.encode_unstuffed(rx=False)
        return bytes([raw[0]]) + stuff(raw[1:])

    def encode_rx_style(self) -> bytes:
        """For simulators: encode the way the real device answers."""
        raw = self.encode_unstuffed(rx=True)
        return bytes([raw[0]]) + stuff(raw[1:])

    @classmethod
    def decode_unstuffed(cls, raw: bytes, rx: Optional[bool] = None) -> "TstFrame":
        if len(raw) < MIN_FRAME or raw[0] != FRAME_SYNC:
            raise FrameError("bad sync / too short")
        ln = (raw[1] << 8) | raw[2]
        chan = raw[3]
        body = raw[4:-1]
        if xor_checksum(raw[:-1]) != raw[-1]:
            raise FrameError("xor checksum mismatch")
        if rx is None:
            rx = ln == len(body) + 1
        want = len(body) + (1 if rx else 0)
        if ln != want:
            raise FrameError(f"length mismatch: field={ln} actual={len(body) + (1 if rx else 0)}")
        if len(body) < BODY_HDR.size:
            raise FrameError("body too short")
        llen, plen = BODY_HDR.unpack_from(body, 0)
        off = BODY_HDR.size
        if off + llen + plen != len(body):
            raise FrameError("payload lengths do not add up")
        local = body[off:off + llen]
        peer = body[off + llen:off + llen + plen]
        return cls(channel=chan, local=local, peer=peer)


class FrameParser:
    """Incremental parser for the raw byte stream of one direction.

    ``rx=True`` (default) parses device -> host frames (len includes the
    checksum byte); ``rx=False`` parses host -> device frames (len = body).
    """

    def __init__(self, rx: bool = True) -> None:
        self.rx = rx
        self._buf = bytearray()

    def feed(self, data: bytes) -> Iterator[TstFrame]:
        self._buf.extend(data)
        while True:
            frame, used = self._try_parse()
            if frame is None:
                return
            del self._buf[:used]
            yield frame

    def _attempt(self, i: int):
        """Try to decode one frame starting at buf[i] (== 0x55).

        Returns (frame, end_index, incomplete).  ``frame`` is None when the
        candidate is invalid or needs more bytes (incomplete=True).
        """
        buf = self._buf
        n = len(buf)
        dec = bytearray()
        j = i + 1
        need = None
        incomplete = False
        while need is None or len(dec) < need:
            if j >= n:
                incomplete = True
                break
            b = buf[j]
            if b == ESC_BYTE:
                if j + 1 >= n:
                    incomplete = True
                    break
                nxt = buf[j + 1]
                if nxt == ESC_5A:
                    dec.append(ESC_BYTE)
                    j += 2
                elif nxt == ESC_55:
                    dec.append(FRAME_SYNC)
                    j += 2
                else:
                    dec.append(ESC_BYTE)     # unescaped 0x5A -> literal
                    j += 1
            else:
                dec.append(b)
                j += 1
            if need is None and len(dec) >= 2:
                ln = (dec[0] << 8) | dec[1]
                body_len = ln - 1 if self.rx else ln
                if body_len < BODY_HDR.size or ln > 0x10000:
                    return None, i, False   # invalid header
                need = 3 + body_len + 1     # len(2) + chan + body + ck
        if need is None:
            return None, i, True            # partial length field
        if incomplete or len(dec) < need:
            return None, j, True
        raw = bytes([FRAME_SYNC]) + bytes(dec[:need])
        try:
            frame = TstFrame.decode_unstuffed(raw, rx=self.rx)
        except FrameError:
            return None, i, False
        return frame, j, False

    def _try_parse(self):
        """Lenient frame decode.

        Real device -> host frames (big FILE_OPERATION chunks in particular)
        occasionally contain a RAW 0x55 inside the body (not escaped), and a
        0x5A followed by anything other than 0x5A/0x01 is taken literally.
        Frame boundaries are validated by length + XOR checksum.
        """
        buf = self._buf
        n = len(buf)
        i = 0
        while i < n:
            if buf[i] != FRAME_SYNC:
                i += 1
                continue
            frame, end, incomplete = self._attempt(i)
            if frame is not None:
                return frame, end
            if incomplete:
                # A sync byte inside junk can announce a bogus length.  If a
                # later sync byte already yields a complete valid frame, take
                # it; otherwise wait for more bytes.
                k = buf.find(bytes([FRAME_SYNC]), i + 1)
                while k != -1:
                    f2, end2, _inc2 = self._attempt(k)
                    if f2 is not None:
                        return f2, end2
                    k = buf.find(bytes([FRAME_SYNC]), k + 1)
                return None, 0
            i += 1
        if n:
            del buf[:i]
        return None, 0
