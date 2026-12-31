"""In-memory AP-META device simulator speaking the real TstFrame/FT protocol.

Used by ``--sim`` / the GUI simulator mode / unit tests.  It answers the
same primitives the M700 answered on COM7:

    FT_IS_ALIVE (8 -> 9)          : local 8 bytes, 4 zero dummy
    FT_VER_INFO (51 -> 52)        : local 4 + version blob
    FT_NVRAM_READ (22 -> 23)      : local 10 bytes, peer = 8 zeros + record
    FT_NVRAM_WRITE (24 -> 25)     : local 10 bytes, peer = 8 zeros + record

Replies are encoded ``rx``-style (len counts the checksum byte) on channel
0x60.  Records are laid out like the real APDB / MDDB entries.
"""

from __future__ import annotations

import struct
import threading
from typing import Callable, Dict, Optional, Tuple

from . import constants as C
from . import ftmsg, nvfields
from .tstframe import CHAN_AP_RX, CHAN_AP_TX, FrameParser, TstFrame

# (record_count, record_size) for every LID the simulator knows about
RECORD_LAYOUT: Dict[Tuple[str, str], Tuple[int, int]] = {
    ("ap", C.LID_BT_ADDR): (1, 2414),
    ("ap", C.LID_WIFI_ADDR): (1, 6144),
    ("ap", C.LID_WIFI_CUSTOM): (1, 4),
    ("ap", C.LID_PROD_INFO): (1, 1024),
    ("ap", C.LID_BSN): (1, 32),
    ("modem", C.LID_IMEI): (10, 10),
    ("modem", C.LID_BARCODE): (1, 64),
}

SIM_VERSION_BLOB = (b"MT6897-SIM\x00" + b"\x00" * 512)[:454]


def _default_records() -> Dict[Tuple[str, str], bytearray]:
    return {key: bytearray(count * size) for key, (count, size) in RECORD_LAYOUT.items()}


def _default_files() -> Dict[str, bytearray]:
    """Virtual modem NVRAM files (same layout the real AP exposes)."""
    files: Dict[str, bytearray] = {}
    base = bytearray(C.LD0B_SIZE)
    base[:len(C.LD0B_SIG)] = C.LD0B_SIG
    base[0x10:0x20] = bytes(range(0x10, 0x20))
    ld0b = nvfields.patch_ld0b_slot(bytes(base), 1, "490154203237518")
    ld0b = nvfields.patch_ld0b_slot(ld0b, 2, "356938035643809")
    files["/mnt/vendor/nvdata/md/NVRAM/NVD_IMEI/LD0B_001"] = bytearray(ld0b)
    rec = nvfields.patch_barcode_record(b"\x00" * C.BARCODE_RECORD_SIZE, "M700DEMO0001")
    files["/mnt/vendor/nvdata/md/NVRAM/NVD_IMEI/MP09_001"] = bytearray(
        nvfields.barcode_file_from_record(rec))
    files["/mnt/vendor/nvdata/md/NVRAM/NVD_IMEI/MP0B_001"] = bytearray(b"")
    del files["/mnt/vendor/nvdata/md/NVRAM/NVD_IMEI/MP0B_001"]
    return files


class SimulatedDevice:
    def __init__(self, log: Optional[Callable[[str], None]] = None):
        self.log = log or (lambda msg: None)
        self.parser = FrameParser(rx=False)       # host -> device frames
        self._reply = lambda data: None
        self.records = _default_records()
        # virtual modem NVRAM file system exposed through FT_FILE_OPERATION
        self.files: Dict[str, bytearray] = _default_files()
        self._sim_fs_dir_cache: Dict[str, str] = {}
        self.lid_numbers: Dict[str, int] = dict(C.LID_NUMBERS)
        self.connected = False
        self._lock = threading.Lock()
        self._rebuild_index()

    # wiring -----------------------------------------------------------------
    def attach_reply(self, cb: Callable[[bytes], None]) -> None:
        self._reply = cb

    def feed(self, data: bytes) -> None:
        with self._lock:
            for frame in self.parser.feed(data):
                rsp = self.handle(frame)
                if rsp is None:
                    continue
                if isinstance(rsp, (list, tuple)):
                    for one in rsp:
                        self._reply(one)
                else:
                    self._reply(rsp)

    # lid table ---------------------------------------------------------------
    def _rebuild_index(self) -> None:
        self._by_idx = {num: name for name, num in self.lid_numbers.items()}

    def set_lid_numbers(self, mapping: Dict[str, int]) -> None:
        """Replace the symbolic-LID -> numeric-LID table."""
        self.lid_numbers = dict(mapping)
        self._rebuild_index()

    def register_record(self, domain: str, lid: str, count: int, size: int) -> None:
        RECORD_LAYOUT[(domain, lid)] = (count, size)
        self.records[(domain, lid)] = bytearray(count * size)

    @staticmethod
    def _key_of(lid: str) -> Optional[Tuple[str, str]]:
        for key in RECORD_LAYOUT:
            if key[1] == lid:
                return key
        return None

    # device logic -------------------------------------------------------------
    def _reply_frame(self, local: bytes, peer: bytes = b"") -> bytes:
        return TstFrame(channel=CHAN_AP_RX, local=local, peer=peer).encode_rx_style()

    def handle(self, frame: TstFrame) -> Optional[bytes]:
        if frame.channel != CHAN_AP_TX:
            return None
        try:
            token, msg_id, payload = ftmsg.split_local(frame.local)
        except ValueError:
            return None

        if msg_id == C.FT_IS_ALIVE_REQ_ID:
            self.connected = True
            self.log(f"[sim] IS_ALIVE tok={token}")
            return self._reply_frame(struct.pack("<HH", token, C.FT_IS_ALIVE_CNF_ID)
                                     + b"\x00\x00\x00\x00")

        if msg_id == C.FT_VER_INFO_REQ_ID:
            return self._reply_frame(struct.pack("<HH", token, C.FT_VER_INFO_CNF_ID)
                                     + SIM_VERSION_BLOB)

        if msg_id in (C.FT_NVRAM_READ_REQ_ID, C.FT_NVRAM_WRITE_REQ_ID):
            if len(payload) < 4:
                return None
            file_idx, para = struct.unpack_from("<HH", payload, 0)
            lid = self._by_idx.get(file_idx)
            key = self._key_of(lid) if lid else None
            is_write = msg_id == C.FT_NVRAM_WRITE_REQ_ID
            status = C.NVRAM_STATUS_FAIL
            data = b""
            if key is not None and key in self.records:
                count, size = RECORD_LAYOUT[key]
                rec = self.records[key]
                if para < count:
                    start = para * size
                    if is_write:
                        chunk = ftmsg.peer_record(frame.peer)
                        if len(chunk) == size:
                            rec[start:start + size] = chunk
                            status = C.NVRAM_STATUS_OK
                            self.log(f"[sim] write lid={lid} para={para} len={size} OK")
                        else:
                            self.log(f"[sim] write lid={lid} para={para} bad peer len "
                                     f"{len(frame.peer)} (want {8 + size})")
                    else:
                        status = C.NVRAM_STATUS_OK
                        data = bytes(rec[start:start + size])
                        self.log(f"[sim] read lid={lid} para={para} len={size} OK")
            if key is None or status != C.NVRAM_STATUS_OK:
                op = "write" if is_write else "read"
                self.log(f"[sim] {op} unknown/invalid file_idx={file_idx} para={para}")
            cnf_id = C.FT_NVRAM_WRITE_CNF_ID if is_write else C.FT_NVRAM_READ_CNF_ID
            local = struct.pack("<HHHHB", token, cnf_id, file_idx, para, status) + b"\x00"
            peer = b"" if is_write else (ftmsg.peer_wrap(data) if data else b"")
            return self._reply_frame(local, peer)

        if msg_id == C.FT_FILE_OPERATION_REQ_ID:
            return self._handle_file_op(token, payload, frame.peer)

        self.log(f"[sim] unhandled msg_id={msg_id}")
        return None

    # ------------------------------------------------------- FILE_OPERATION
    @staticmethod
    def _fop_local(token: int, op: int, fields: bytes, status: int) -> bytes:
        buf = bytearray(C.FOP_CNF_SIZE)
        struct.pack_into("<HHI", buf, 0, token, C.FT_FILE_OPERATION_CNF_ID, op)
        buf[8:8 + len(fields)] = fields
        buf[C.FOP_CNF_STATUS_OFF] = status
        return bytes(buf)

    @staticmethod
    def _norm(p: str) -> str:
        p = p.replace("\\", "/")
        if not p.startswith("/"):
            p = "/" + p
        while "//" in p:
            p = p.replace("//", "/")
        if len(p) > 1:
            p = p.rstrip("/")
        return p

    def _handle_file_op(self, token: int, payload: bytes, peer: bytes):
        if len(payload) < 4:
            return None
        op = struct.unpack_from("<I", payload, 0)[0]
        cmd = payload[4:4 + ftmsg.FOP_CMD_LEN]
        if op == C.FOP_PARSE:
            path = self._norm(cmd[:256].split(b"\x00", 1)[0].decode("utf-8", "replace"))
            substr = cmd[256:512].split(b"\x00", 1)[0].decode("utf-8", "replace")
            hits = []
            for fp in sorted(self.files):
                d, _, base = fp.rpartition("/")
                d = d or "/"
                if d == path and substr in base:
                    hits.append((base, len(self.files[fp])))
            if not hits and path not in self._sim_known_dirs():
                local = self._fop_local(token, op, struct.pack("<I", 0), 1)
                self.log(f"[sim] file parse {path!r} -> status=1 (no such dir)")
                return self._reply_frame(local)
            local = self._fop_local(token, op, struct.pack("<I", len(hits)), 0)
            self._sim_fs_dir_cache = getattr(self, "_sim_fs_dir_cache", {})
            self._sim_last_parse = [(n, s) for n, s in hits]
            self.log(f"[sim] file parse {path!r} substr={substr!r} -> {len(hits)} hit(s)")
            return self._reply_frame(local)

        if op == C.FOP_GETFILEINFO:
            idx = struct.unpack_from("<I", cmd, 0)[0] if len(cmd) >= 4 else 0
            hits = getattr(self, "_sim_last_parse", [])
            if idx >= len(hits):
                local = self._fop_local(token, op, b"", 1)
                return self._reply_frame(local)
            name, size = hits[idx]
            fld = struct.pack("<II", C.FT_FILE_TYPE_FILE, size) + name.encode()[:255].ljust(256, b"\x00")
            local = self._fop_local(token, op, fld, 0)
            return self._reply_frame(local)

        if op == C.FOP_RECEIVEFILE:
            path = self._norm(cmd[:256].split(b"\x00", 1)[0].decode("utf-8", "replace"))
            data = self.files.get(path)
            if data is None:
                self.log(f"[sim] receivefile {path!r} -> status=1")
                local = self._fop_local(token, C.FOP_RECEIVEFILE, b"", 1)
                return self._reply_frame(local)
            frames = []
            chunk_sz = C.FOP_CHUNK
            off = 0
            n = len(data)
            first = True
            while off < n:
                chunk = bytes(data[off:off + chunk_sz])
                stage = C.FOP_RECV_STAGE_FIRST if first else C.FOP_RECV_STAGE_DATA
                first = False
                fld = struct.pack("<IB", off, stage) + b"\x00" * 3 + struct.pack("<I", 0)
                local = self._fop_local(token, C.FOP_RECEIVEFILE, fld, 0)
                frames.append(self._reply_frame(local, ftmsg.FOP_PEER_HDR + chunk))
                off += len(chunk)
            fld = struct.pack("<IB", n, C.FOP_RECV_STAGE_END) + b"\x00" * 3 + struct.pack("<I", 0)
            local = self._fop_local(token, C.FOP_RECEIVEFILE, fld, 0)
            frames.append(self._reply_frame(local))
            self.log(f"[sim] receivefile {path!r} -> {n} B in {len(frames) - 1} chunk(s)")
            return frames

        if op == C.FOP_SENDFILE:
            path = self._norm(cmd[:256].split(b"\x00", 1)[0].decode("utf-8", "replace"))
            fsize, stage = struct.unpack_from("<IB", cmd, 256)
            chunk = peer[len(ftmsg.FOP_PEER_HDR):] if len(peer) >= len(ftmsg.FOP_PEER_HDR) else b""
            send_result = 0
            if stage & C.FOP_SEND_STAGE_OPEN:
                self.files[path] = bytearray()
            if path not in self.files:
                send_result = 1
            else:
                self.files[path] += chunk
                if (stage & C.FOP_SEND_STAGE_LAST) and len(self.files[path]) != fsize:
                    send_result = 3
            fld = struct.pack("<I", send_result)
            local = self._fop_local(token, C.FOP_SENDFILE, fld, 0 if send_result == 0 else 1)
            self.log(f"[sim] sendfile {path!r} stage={stage} total={fsize} chunk={len(chunk)} "
                     f"-> send_result={send_result}")
            return self._reply_frame(local)

        self.log(f"[sim] unknown FILE_OPERATION op={op}")
        return None

    def _sim_known_dirs(self):
        dirs = set()
        for fp in self.files:
            parts = fp.split("/")
            for i in range(2, len(parts)):
                dirs.add("/".join(parts[:i]) or "/")
        return dirs


def start_simulator(log: Optional[Callable[[str], None]] = None):
    """Create a device + loop transport pair."""
    from .transport import LoopTransport
    dev = SimulatedDevice(log=log)
    tr = LoopTransport(dev)
    return dev, tr
