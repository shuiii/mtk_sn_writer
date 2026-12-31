"""AP-META FT_FILE_OPERATION client (read / write files on the device).

Wire-verified on the M700 (COM7, 2026-12-31) for the read side
(PARSE / GETFILEINFO / RECEIVEFILE); SENDFILE layout comes from the
MetaCore.dll disassembly (see constants.py / ftmsg.py).

Why this exists
---------------
IMEI (modem LID 61200) and Barcode (modem LID 1225) live in the modem NVRAM
*file system*, which AP META's NVRAM primitives (id 22/24) cannot reach, and
the modem META (MDSLA) channel does not answer on this M700.  AP META however
exposes a generic file operation service (id 163/164) whose PARSE listing
works on /data and vendor paths.  The modem NVRAM partition is mounted at
/mnt/vendor/nvdata on the AP side, so the IMEI file (LD0B_001) and the
barcode file (MP09_001 / LD09_001) can be read, patched and written back
through it.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Tuple

from . import constants as C
from . import ftmsg
from . import nvfields
from .tstframe import CHAN_AP_RX, CHAN_AP_TX, TstFrame


@dataclass
class ParseResult:
    status: int
    files: List[ftmsg.FileInfo] = field(default_factory=list)
    note: str = ""

    @property
    def ok(self) -> bool:
        return self.status == C.FOP_STATUS_OK


@dataclass
class PullResult:
    status: int
    data: bytes = b""
    total: int = 0
    note: str = ""

    @property
    def ok(self) -> bool:
        return self.status == C.FOP_STATUS_OK


@dataclass
class PushResult:
    status: int
    send_result: int = 0
    chunks: int = 0
    note: str = ""

    @property
    def ok(self) -> bool:
        return self.status == C.FOP_STATUS_OK and self.send_result == 0


class FileOpError(RuntimeError):
    pass


class NvFs:
    """FT_FILE_OPERATION (163/164) client over a connected MetaLink."""

    def __init__(self, link, next_token: Callable[[], int],
                 log: Optional[Callable[[str], None]] = None,
                 chunk_size: int = C.FOP_CHUNK,
                 peer_hdr: bool = True):
        self.link = link
        self._next_token = next_token
        self.log = log or (lambda m: None)
        self.chunk_size = chunk_size
        self.peer_hdr = peer_hdr
        self._last_error = ""

    # ------------------------------------------------------------- low level
    def _send(self, tok: int, op: int, cmd: bytes, peer: bytes = b"") -> None:
        msg = ftmsg.build_file_operation_req(tok, op, cmd)
        frame = TstFrame(channel=CHAN_AP_TX, local=msg.to_local(), peer=peer)
        self.link.send(frame)

    def _recv_for(self, tok: int, timeout: float) -> Optional[ftmsg.FileOpCnf]:
        """Next channel-0x60 confirm carrying (tok, id=164); others dropped."""
        deadline = time.time() + timeout
        while True:
            remain = deadline - time.time()
            if remain <= 0:
                return None
            rsp = self.link.recv(remain)
            if rsp is None:
                return None
            if rsp.channel != CHAN_AP_RX or len(rsp.local) < 8:
                continue
            rtok, rid = rsp.local[0] | (rsp.local[1] << 8), rsp.local[2] | (rsp.local[3] << 8)
            if rtok != tok or rid != C.FT_FILE_OPERATION_CNF_ID:
                continue
            try:
                return ftmsg.parse_file_op_cnf(rsp.local, rsp.peer)
            except ValueError:
                continue

    def _call(self, op: int, cmd: bytes, peer: bytes = b"",
              timeout: float = 5.0) -> Optional[ftmsg.FileOpCnf]:
        tok = self._next_token()
        self._send(tok, op, cmd, peer)
        return self._recv_for(tok, timeout)

    # ------------------------------------------------------------- operations
    def parse(self, path: str, substr: str = "", timeout: float = 5.0) -> ParseResult:
        cnf = self._call(C.FOP_PARSE, ftmsg.fop_parse_cmd(path, substr), timeout=timeout)
        if cnf is None:
            return ParseResult(C.NVRAM_STATUS_TIMEOUT, [], "no FILE_OPERATION PARSE confirm")
        if not cnf.ok:
            return ParseResult(cnf.status, [], f"parse status={cnf.status}")
        infos: List[ftmsg.FileInfo] = []
        for i in range(cnf.file_count):
            st, info = self.getfileinfo(i, timeout=timeout)
            if st != C.FOP_STATUS_OK:
                return ParseResult(st, infos, f"getfileinfo({i}) failed status={st}")
            infos.append(info)
        return ParseResult(C.FOP_STATUS_OK, infos)

    def getfileinfo(self, index: int, timeout: float = 5.0
                    ) -> Tuple[int, ftmsg.FileInfo]:
        cnf = self._call(C.FOP_GETFILEINFO, ftmsg.fop_getfileinfo_cmd(index),
                         timeout=timeout)
        if cnf is None:
            return C.NVRAM_STATUS_TIMEOUT, ftmsg.FileInfo(0, 0, "")
        return cnf.status, cnf.file_info

    def receivefile(self, remote: str, timeout: float = 8.0,
                    progress: Optional[Callable[[int, int, int], None]] = None
                    ) -> PullResult:
        tok = self._next_token()
        self._send(tok, C.FOP_RECEIVEFILE, ftmsg.fop_receivefile_cmd(remote))
        data = bytearray()
        total = -1
        deadline_last = time.time() + timeout
        while True:
            remain = deadline_last - time.time()
            cnf = self._recv_for(tok, max(0.05, remain))
            if cnf is None:
                return PullResult(C.NVRAM_STATUS_TIMEOUT, bytes(data), total,
                                  "timeout waiting for RECEIVEFILE chunk")
            deadline_last = time.time() + timeout
            stage = cnf.stream_stage
            fsize = cnf.stream_size
            if progress:
                progress(fsize, stage, len(cnf.peer))
            if not cnf.ok:
                return PullResult(cnf.status, bytes(data), fsize,
                                  f"receive status={cnf.status} stage={stage} "
                                  f"recv_result={cnf.recv_result}")
            if stage == C.FOP_RECV_STAGE_END:
                total = fsize
                if total >= 0 and total != len(data):
                    return PullResult(C.NVRAM_STATUS_RECORD_INVALID, bytes(data), total,
                                      f"size mismatch: declared {total}, got {len(data)}")
                return PullResult(C.FOP_STATUS_OK, bytes(data), total)
            chunk = cnf.peer[len(ftmsg.FOP_PEER_HDR):] if cnf.peer else b""
            if not chunk and stage != C.FOP_RECV_STAGE_END:
                return PullResult(C.NVRAM_STATUS_FAIL, bytes(data), fsize,
                                  f"empty chunk stage={stage}")
            data += chunk
            if fsize >= 0 and len(data) > fsize + self.chunk_size + 16:
                return PullResult(C.NVRAM_STATUS_RECORD_INVALID, bytes(data), fsize,
                                  "received more bytes than declared")

    def sendfile(self, remote: str, data: bytes, timeout: float = 8.0,
                 progress: Optional[Callable[[int, int, int], None]] = None,
                 peer_hdr: Optional[bool] = None) -> PushResult:
        """Write *data* to *remote* following the MetaCore SendFile loop.

        Stage bitmask (stream_block.stage, from MetaCore.dll @0x5258590):
        starts at 1 (OPEN).  Each fread(0x6000) chunk ORs in 2 (MORE) when
        EOF was not reached, or 4 (LAST) on the short final read; after every
        send the loop clears bit 0 (``and al, 0xFE``) and stops once bit 4 is
        set.  Hence the wire sequence is: 5 for a single-chunk file, or
        3 -> 2 -> ... -> 2 -> 6 for a multi-chunk file (the final chunk still
        carries its data; an exact multiple of 0x6000 gets a trailing empty
        stage-6 chunk, mirroring feof()).  stream_block.file_size always
        carries the total declared size; chunk bytes go in the frame peer.
        """
        if peer_hdr is None:
            peer_hdr = self.peer_hdr
        total = len(data)
        stage = C.FOP_SEND_STAGE_OPEN
        pos = 0
        chunks = 0
        last_send_result = 0
        while True:
            chunk = data[pos:pos + self.chunk_size]
            pos += len(chunk)
            short_read = len(chunk) < self.chunk_size
            if short_read:
                stage |= C.FOP_SEND_STAGE_LAST
            else:
                stage |= C.FOP_SEND_STAGE_DATA
            cmd = ftmsg.fop_sendfile_cmd(remote, total, stage)
            peer = (ftmsg.FOP_PEER_HDR + chunk) if peer_hdr else chunk
            tok = self._next_token()
            self._send(tok, C.FOP_SENDFILE, cmd, peer)
            cnf = self._recv_for(tok, timeout)
            chunks += 1
            if progress:
                progress(pos, stage, len(chunk))
            if cnf is None:
                return PushResult(C.NVRAM_STATUS_TIMEOUT, last_send_result, chunks,
                                  f"no SENDFILE confirm at chunk {chunks} (stage={stage})")
            last_send_result = cnf.send_result
            if not cnf.ok or cnf.send_result != 0:
                return PushResult(cnf.status, cnf.send_result, chunks,
                                  f"sendfile rejected at chunk {chunks} stage={stage} "
                                  f"send_result={cnf.send_result} status={cnf.status}")
            is_last = bool(stage & C.FOP_SEND_STAGE_LAST)
            stage &= 0xFE                      # loop clears OPEN after each send
            if is_last:
                return PushResult(C.FOP_STATUS_OK, 0, chunks)
            if chunks > 4096:
                return PushResult(C.NVRAM_STATUS_FAIL, last_send_result, chunks,
                                  "too many chunks (runaway loop)")


# ---------------------------------------------------------------------------
# High-level modem-domain record helpers (IMEI / barcode files)
# ---------------------------------------------------------------------------
@dataclass
class ModemFile:
    path: str
    data: bytes


class ModemStore:
    """Locate, decode and patch the modem NVRAM files via NvFs.

    Caches the resolved file paths.  All writes are followed by a full pull
    and byte comparison by the caller (or by patch_* helpers here).
    """

    def __init__(self, fs: NvFs, log: Optional[Callable[[str], None]] = None):
        self.fs = fs
        self.log = log or (lambda m: None)
        self._paths = {}

    # -- path resolution ---------------------------------------------------
    def find_file(self, candidates, validator, label: str) -> Optional[ModemFile]:
        cache = self._paths.get(label)
        order = ([cache] if cache else []) + [c for c in candidates if c != cache]
        for path in order:
            r = self.fs.receivefile(path, timeout=6.0)
            if r.ok and validator(r.data):
                if path != cache:
                    self.log(f"modem file resolved: {label} -> {path} ({len(r.data)} B)")
                self._paths[label] = path
                return ModemFile(path, r.data)
        return None

    def read_imei_file(self) -> Optional[ModemFile]:
        return self.find_file(C.IMEI_FILE_CANDIDATES, nvfields.ld0b_is_valid, "imei")

    @staticmethod
    def _barcode_plausible(data: bytes) -> bool:
        if len(data) < C.BARCODE_RECORD_SIZE:
            return False
        rec = data[:C.BARCODE_RECORD_SIZE]
        txt = rec.split(b"\x00", 1)[0]
        if any(b < 0x20 or b > 0x7E for b in txt):
            return False
        if len(data) == C.BARCODE_RECORD_SIZE + 2:
            return data[-2] == 0xAA and nvfields.nvram_file_checksum(data[:-2]) == data[-1]
        return True

    def read_barcode_file(self) -> Optional[ModemFile]:
        return self.find_file(C.BARCODE_FILE_CANDIDATES, self._barcode_plausible, "barcode")

    def discover(self, dirs=None, timeout: float = 5.0) -> dict:
        """Best-effort survey of the modem NVRAM directories.

        Lists each directory with PARSE, pulls small files (<= 1 KiB), and
        classifies LD0B images / barcode-like 64 B records.  Returns
        {path: {"size": n, "kind": "ld0b"|"barcode"|"other"|"?"}}.
        """
        out = {}
        for d in (dirs or C.MODEM_NVRAM_DIRS):
            pr = self.fs.parse(d, "", timeout=timeout)
            if not pr.ok:
                out[d] = {"error": f"parse status={pr.status}"}
                continue
            entries = {}
            for info in pr.files:
                if info.file_type != C.FT_FILE_TYPE_FILE:
                    entries[info.name] = {"kind": "dir", "size": info.size}
                    continue
                full = d.rstrip("/") + "/" + info.name
                kind = "?"
                if info.size <= 1024:
                    r = self.fs.receivefile(full, timeout=timeout)
                    if r.ok:
                        if nvfields.ld0b_is_valid(r.data):
                            kind = "ld0b"
                        elif self._barcode_plausible(r.data):
                            kind = "barcode"
                        else:
                            kind = "other"
                    else:
                        kind = f"? (pull status={r.status})"
                entries[info.name] = {"kind": kind, "size": info.size}
            out[d] = entries
        return out

    # -- operation helpers -------------------------------------------------
    def _push_verify(self, remote: str, data: bytes, timeout: float = 8.0) -> Tuple[bool, str]:
        pr = self.fs.sendfile(remote, data, timeout=timeout)
        if not pr.ok:
            return False, f"sendfile failed: status={pr.status} send_result={pr.send_result} {pr.note}"
        rb = self.fs.receivefile(remote, timeout=timeout)
        if not rb.ok:
            return False, f"read-back failed: status={rb.status} {rb.note}"
        if rb.data != data:
            return False, (f"read-back differs ({len(rb.data)} B vs {len(data)} B written; "
                           f"first diff at {_first_diff(rb.data, data)})")
        return True, ""

    def read_imei(self, slot: int) -> Tuple[int, str, str]:
        """(status, imei_text, note) for slot 1/2."""
        mf = self.read_imei_file()
        if mf is None:
            return C.NVRAM_STATUS_FAIL, "", "LD0B_001 not found/readable via AP FILE_OPERATION"
        val = nvfields.decode_ld0b_slot(mf.data, slot)
        if val is None:
            return C.NVRAM_STATUS_RECORD_INVALID, "", f"slot {slot} is empty/unreadable"
        return C.NVRAM_STATUS_OK, val, ""

    def write_imei(self, slot: int, imei: str) -> Tuple[int, str]:
        imei = nvfields.normalize_imei(imei)
        mf = self.read_imei_file()
        if mf is None:
            return C.NVRAM_STATUS_FAIL, "LD0B_001 not found/readable via AP FILE_OPERATION"
        try:
            patched = nvfields.patch_ld0b_slot(mf.data, slot, imei)
        except nvfields.FieldError as exc:
            return C.NVRAM_STATUS_RECORD_INVALID, str(exc)
        ok, note = self._push_verify(mf.path, patched)
        if not ok:
            return C.NVRAM_STATUS_READBACK_MISMATCH, note
        # decode check on the read-back copy is implied by byte equality
        return C.NVRAM_STATUS_OK, ""

    def read_barcode(self) -> Tuple[int, str, str]:
        mf = self.read_barcode_file()
        if mf is None:
            return C.NVRAM_STATUS_FAIL, "", "barcode file not found/readable via AP FILE_OPERATION"
        return C.NVRAM_STATUS_OK, nvfields.decode_barcode_record(mf.data), ""

    def write_barcode(self, value: str) -> Tuple[int, str]:
        value = value.strip()
        if not value or len(value) > C.BARCODE_RECORD_SIZE:
            return C.NVRAM_STATUS_RECORD_INVALID, "barcode must be 1..64 ASCII chars"
        try:
            value.encode("ascii")
        except UnicodeEncodeError:
            return C.NVRAM_STATUS_RECORD_INVALID, "barcode must be ASCII"
        mf = self.read_barcode_file()
        if mf is None:
            return C.NVRAM_STATUS_FAIL, "barcode file not found/readable via AP FILE_OPERATION"
        new = bytearray(mf.data)
        new[:C.BARCODE_RECORD_SIZE] = nvfields.patch_barcode_record(
            bytes(new[:C.BARCODE_RECORD_SIZE]), value)
        # keep the NVRAM file trailer valid ("AA" + alternating checksum)
        if len(new) >= 2 and new[-2] == 0xAA:
            new[-1] = nvfields.nvram_file_checksum(bytes(new[:-2]))
        ok, note = self._push_verify(mf.path, bytes(new))
        if not ok:
            return C.NVRAM_STATUS_READBACK_MISMATCH, note
        return C.NVRAM_STATUS_OK, ""


def _first_diff(a: bytes, b: bytes) -> int:
    for i in range(min(len(a), len(b))):
        if a[i] != b[i]:
            return i
    return min(len(a), len(b))
