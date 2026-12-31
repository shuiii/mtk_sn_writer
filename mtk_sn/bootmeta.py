"""Boot-to-META handshake (preloader -> META mode).

Recovered from MetaCore.dll ``PreloaderCmd::BootAsMETA`` (function at
0x5620e20, log strings at 0x5971074 / 0x5971000 / 0x5970fc4 ...) and
cross-checked against the public mtkclient META implementation
(``mtkclient/Library/meta.py``).

Flow implemented by the vendor DLL (authoritative, 0x5620e20..0x5621a30):

    1. wait for "READY" from the preloader (0x5620f90 loop)
    2. send "METAMETA" (8 bytes)                                   [0x5621007]
    3. send a 12-byte "META parameters" packet                     [0x5621131]
         04 00 00 00 | 01 00 00 00 | <K> <0> <W_lo> <W_hi>
         where K = tValue.m_cKernelUSBType (bitfield over tValue +0x26..+0x28,
         bit0 = (m_b... == 0), bit1 = (.. != 0), bit2 = ..) and W = u16
         at tValue+0x30.  With the shipping defaults K=1, W=0xC000 this is
         exactly ``04 00 00 00 01 00 00 00 01 00 00 C0`` (same constant
         mtkclient sends after ATEMATEM, verified by emulating
         0x5621068..0x562113f in rev/emu_param.py).
    4. read one token (0x5621336 waits for one of the 7 patterns below):
         ATEMATEM  -> success: device enters META mode   [0x5621759]
         ATEMATEX  -> META entry refused by preloader    [0x56217b8]
         METAFORB  -> host must send "DISCONNECT" (11B)  [0x5621817]
         ATEM0001  -> host sends 12-byte "para V1", then read next token
         ATEM0002  -> host sends 16-byte "para V2", then read next token
         METASLA   -> host sends "SLASTART" (9B), then SLA challenge (RANDOM)
         RANDOM    -> SLA challenge (timeval + key id), not supported here

Unlike the mtkclient variant, the vendor flow does NOT send anything after
ATEMATEM (no DISCONNECT, no extra packets) -- the "META parameters" packet is
sent up-front, right after METAMETA.  The ATEM0001/ATEM0002/V1/V2 constants
below come from mtkclient and match the vendor structure.

Confidence: READY/METAMETA/param12/V1/V2/token dispatch are [RE] from
MetaCore.dll (V1/V2 extracted by emulating the vendor function, see
rev/emu_v1v2.py); READY -> ATEM0001 -> ATEM0002 sequence was confirmed live
on an M700 (2026-12-31, dumps/preloader_20261231_122531.log).  The SLA branch
and ATEM_FALLBACK_BURST are from mtkclient and not live-verified.
"""

from __future__ import annotations

import time
from typing import Callable, List, Optional, Sequence

HS_READY = b"READY"
HS_DISCONNECT = b"DISCONNECT"
HS_SLASTART = b"SLASTART"

MODE_META = b"METAMETA"
MODE_EMETA = b"ADVEMETA"
MODE_FACT = b"FACTFACT"
MODE_ATE = b"FACTORYM"

# 12-byte META parameters sent right after METAMETA (u32 4, u32 1, K=1|W=0xC000<<16)
META_PARAM_PACKET = bytes.fromhex("0400000001000000010000C0")
# "para V1" (12 bytes) sent when device answers ATEM0001.
# RE: emulated vendor PreloaderCmd::CMD_BootAsMETA (rev/emu_v1v2.py) -> the
# V1 buffer holds the *same* content as the META param packet.
PARA_V1_PACKET = bytes.fromhex("0400000001000000010000C0")
# "para V2" (16 bytes) sent when device answers ATEM0002.
# RE: emulated flow -> header 6, 1, then K|W<<16 and a trailing zero dword.
PARA_V2_PACKET = bytes.fromhex("0600000001000000010000C000000000")
READY_ATEM = b"!READYATEM"
# fallback burst derived from mtkclient: second copy of the 12B params plus a
# 16-byte packet, in case a preloader wants the full triple before the token
ATEM_FALLBACK_BURST = (META_PARAM_PACKET, PARA_V2_PACKET)

# token order matters only for the debug listing; matcher checks any occurrence
TOKENS = (
    b"ATEMATEM", b"ATEMATEX", b"METAFORB", b"ATEM0001", b"ATEM0002",
    b"METASLA", b"RANDOM",
    # extra tokens seen in mtkclient / other preloaders (not in the 7-entry
    # vendor table but harmless to recognise)
    b"ATEMEVDX", b"ATEMEVDA", b"TOOBTSAF", b"TCAFTCAF", b"MYROTCAF",
)

TOKEN_OK = b"ATEMATEM"
TOKEN_REFUSED = b"ATEMATEX"
TOKEN_FORBID = b"METAFORB"
TOKEN_V1 = b"ATEM0001"
TOKEN_V2 = b"ATEM0002"
TOKEN_SLA = b"METASLA"
TOKEN_RANDOM = b"RANDOM"


class HandshakeError(RuntimeError):
    pass


class SlaRequired(HandshakeError):
    """Device requires SLA authentication (not supported by this replica)."""


class PreloaderMetaHandshake:
    def __init__(self, transport, mode: bytes = MODE_META, timeout: float = 5.0,
                 log: Optional[Callable[[str], None]] = None,
                 token_timeout: float = 2.5):
        self.transport = transport
        self.mode = mode
        self.timeout = timeout
        self.token_timeout = token_timeout
        self.log = log or (lambda m: None)
        self.buf = bytearray()           # unread bytes (consumed by _read_until)
        self.seen = bytearray()          # everything received, for diagnostics

    # -- low level ------------------------------------------------------------
    def _read_until(self, patterns: Sequence[bytes], timeout: float) -> bytes:
        """Read until one of *patterns* shows up in the stream; returns it and
        consumes everything up to the end of the matched pattern."""
        deadline = time.time() + timeout
        while True:
            for p in patterns:
                idx = self.buf.find(p)
                if idx >= 0:
                    del self.buf[:idx + len(p)]
                    return p
            remain = deadline - time.time()
            if remain <= 0:
                break
            chunk = self.transport.read(min(remain, 0.05))
            if chunk:
                self.buf.extend(chunk)
                self.seen.extend(chunk)
        raise HandshakeError(
            f"timeout waiting for {patterns[0]!r}; got {bytes(self.seen)[:80]!r}")

    def _read_token(self, timeout: float) -> bytes:
        return self._read_until(TOKENS, timeout)

    def _send(self, data: bytes) -> None:
        self.transport.write(data)

    # -- main flow -------------------------------------------------------------
    def run(self) -> bytes:
        """Execute the handshake; returns the final token seen from device.

        On success (ATEMATEM) the device is entering META mode; the caller
        must wait for the kernel META port to enumerate and connect to it.
        """
        self._read_until([HS_READY], self.timeout)
        self.log("preloader: READY -> sending METAMETA")
        self._send(self.mode)
        self._send(META_PARAM_PACKET)

        first = True
        while True:
            try:
                token = self._read_token(self.token_timeout if first else 2.0)
            except HandshakeError:
                if first:
                    # some preloaders (mtkclient's observed variant) want the
                    # full burst before answering; try once before giving up
                    first = False
                    self.log("preloader: no token yet, sending fallback burst")
                    for pkt in ATEM_FALLBACK_BURST:
                        self._send(pkt)
                    continue
                raise
            first = False
            self.log(f"preloader: token {token.decode('ascii', 'replace')}")
            if token == TOKEN_OK:
                return token
            if token == TOKEN_V1:
                self._send(PARA_V1_PACKET)
                continue
            if token == TOKEN_V2:
                self._send(PARA_V2_PACKET)
                continue
            if token == TOKEN_SLA:
                self._send(HS_SLASTART)
                raise SlaRequired("device requested SLA authentication (METASLA)")
            if token == TOKEN_RANDOM:
                raise SlaRequired("device sent SLA RANDOM challenge (not supported)")
            if token == TOKEN_FORBID:
                self._send(HS_DISCONNECT)
                return token
            # ATEMATEX / ATEMEVDX / TOOBTSAF / TCAFTCAF / MYROTCAF ...
            return token


def is_kernel_meta_port(info) -> bool:
    hwid = (info.hwid or "").upper()
    if "VID_0E8D" not in hwid:
        return False
    return any(t in hwid for t in (
        "PID_2007", "&MI_02", "&MI_01", "PID_2006", "PID_2026",
        "PID_202D", "PID_200E", "PID_2040", "PID_7101"))


def wait_for_meta_port(timeout: float = 30.0, poll: float = 0.15,
                       exclude: Optional[str] = None,
                       lister: Optional[Callable[[], List]] = None,
                       log: Optional[Callable[[str], None]] = None):
    """Poll serial ports until a kernel-META port (per SN_Setup.ini filter
    VID_0E8D&PID_2007 / 2006&MI_02 / 200E&MI_01 ...) shows up."""
    from . import ports as P
    log = log or (lambda m: None)
    lister = lister or P.list_ports
    deadline = time.time() + timeout
    while time.time() < deadline:
        for info in lister():
            if exclude and info.com == exclude:
                continue
            if is_kernel_meta_port(info):
                log(f"meta port found: {info.com} {info.hwid}")
                return info
        time.sleep(poll)
    return None
