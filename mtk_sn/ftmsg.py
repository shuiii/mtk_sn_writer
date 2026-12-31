"""FT (factory test) primitive message layouts for AP META.

Wire-verified against the M700 capture (``dumps/wire_capture.log``) and the
AP-side message database XML embedded in MetaCore.dll:

    local payload = AP_FT_H(4) | body
    AP_FT_H       = token u16 LE | id u16 LE

    FT_IS_ALIVE_REQ / CNF      : 8 bytes  = AP_FT_H | 4 zero bytes
    FT_VER_INFO_REQ            : 4 bytes  = AP_FT_H
    FT_VER_INFO_CNF            : 4 + N    = AP_FT_H | version blob (454 B on M700)
    FT_NVRAM_READ_REQ  (22)    : 8 bytes  = AP_FT_H | file_idx u16 | para u16
    FT_NVRAM_READ_CNF  (23)    : 10 bytes = AP_FT_H | file_idx u16 | para u16 | status u8 | pad u8
                                 the record itself travels in the frame PEER buffer as
                                 peer = 8 zero bytes | record[rec_len]
    FT_NVRAM_WRITE_REQ (24)    : 8 bytes local, same as read
                                 peer = 8 zero bytes | record[rec_len]   (MUST include
                                 the 8-byte header: a header-less write shifted the
                                 record by 8 bytes on the live device)
    FT_NVRAM_WRITE_CNF (25)    : 10 bytes, same layout as read CNF (peer empty)
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Tuple

from . import constants as C

# ---- headers ---------------------------------------------------------------
AP_FT_H = struct.Struct("<HH")          # token, id
AP_FT_H_SIZE = AP_FT_H.size             # 4

# ---- NVRAM read / write (AP database flavour) ------------------------------
# FT_NVRAM_READ_REQ  size 8 : header(4) file_idx u16 para u16
# FT_NVRAM_READ_CNF  size 10: header(4) file_idx u16 para u16 status u8 (+1 pad)
AP_NVRAM_READ_REQ = struct.Struct("<HHHH")
AP_NVRAM_WRITE_REQ = struct.Struct("<HHHH")
AP_NVRAM_CNF = struct.Struct("<HHHHB")   # 9 bytes; frame carries 10 (1 pad)
AP_NVRAM_CNF_SIZE = 10

# peer buffer: 8-byte header (all zero on this firmware) followed by the record
PEER_HDR = b"\x00" * 8


def peer_wrap(record: bytes) -> bytes:
    """Build the peer buffer for a NVRAM write request."""
    return PEER_HDR + bytes(record)


def peer_record(peer: bytes) -> bytes:
    """Extract the NV record from a peer buffer (read confirm or write req)."""
    if len(peer) < len(PEER_HDR):
        return b""
    return bytes(peer[len(PEER_HDR):])


@dataclass
class FtMessage:
    msg_id: int
    token: int
    body: bytes = b""       # everything after AP_FT_H

    def to_local(self) -> bytes:
        return AP_FT_H.pack(self.token, self.msg_id) + self.body

    @classmethod
    def from_local(cls, data: bytes) -> "FtMessage":
        if len(data) < AP_FT_H_SIZE:
            raise ValueError("short FT local payload")
        token, msg_id = AP_FT_H.unpack_from(data, 0)
        return cls(msg_id=msg_id, token=token, body=bytes(data[AP_FT_H_SIZE:]))


def split_local(data: bytes) -> Tuple[int, int, bytes]:
    """Return (token, msg_id, body) or raise ValueError if too short."""
    if len(data) < AP_FT_H_SIZE:
        raise ValueError("short FT local payload")
    token, msg_id = AP_FT_H.unpack_from(data, 0)
    return token, msg_id, bytes(data[AP_FT_H_SIZE:])


# ---- builders / parsers ------------------------------------------------
def build_alive_req(token: int, dummy: bytes = b"\x00\x00\x00\x00") -> FtMessage:
    return FtMessage(C.FT_IS_ALIVE_REQ_ID, token, dummy)


def build_ver_info_req(token: int) -> FtMessage:
    return FtMessage(C.FT_VER_INFO_REQ_ID, token, b"")


def build_nvram_read_req(token: int, file_idx: int, para: int = 0) -> FtMessage:
    body = struct.pack("<HH", file_idx & 0xFFFF, para & 0xFFFF)
    return FtMessage(C.FT_NVRAM_READ_REQ_ID, token, body)


def build_nvram_write_req(token: int, file_idx: int, para: int = 0) -> FtMessage:
    body = struct.pack("<HH", file_idx & 0xFFFF, para & 0xFFFF)
    return FtMessage(C.FT_NVRAM_WRITE_REQ_ID, token, body)


@dataclass
class NvramCnf:
    token: int
    msg_id: int
    file_idx: int
    para: int
    status: int
    data: bytes = b""       # record payload (read confirm peer[8:])
    pad: int = 0


def parse_nvram_cnf(msg: FtMessage, peer: bytes = b"") -> NvramCnf:
    if len(msg.body) < 5:
        raise ValueError("short NVRAM confirm")
    file_idx, para, status = struct.unpack_from("<HHB", msg.body, 0)
    pad = msg.body[5] if len(msg.body) > 5 else 0
    data = peer_record(peer)
    return NvramCnf(msg.token, msg.msg_id, file_idx, para, status, data, pad)


# ===========================================================================
# FT_FILE_OPERATION (id 163 req / 164 cnf) -- AP META file access
# ---------------------------------------------------------------------------
# local REQ = AP_FT_H(4) | op u32 | cmd[512]                (520 bytes)
#   PARSE(0)        cmd = path[256] | filename_substr[256]  (NUL padded ASCII)
#   GETFILEINFO(1)  cmd = index u32
#   SENDFILE(2)     cmd = dest_file_name[256] | stream_block{file_size u32, stage u8}
#                   chunk bytes travel in the frame PEER buffer
#   RECEIVEFILE(3)  cmd = source_file_name[256]
# local CNF = AP_FT_H(4) | op u32 | result[...] ... status u8@272 (276 bytes)
#   PARSE         result = parse_cnf{file_count u32 @8}
#   GETFILEINFO   result = getfileinfo_cnf{file_info u32@8, u32@12, name[256]@16}
#   SENDFILE      result = sendfile_cnf{send_result u32 @8}
#   RECEIVEFILE   result = receivefile_cnf{stream_block @8, receive_result u32 @16}
#                 (device sends one CNF per chunk; data = peer[8:], peer starts
#                  with an 8-byte zero header just like the NVRAM peer buffer)
# ===========================================================================
FOP_CMD_LEN = 512


def _pad_name(name: str, size: int = 256) -> bytes:
    raw = name.encode("utf-8")[:size - 1]
    return raw + b"\x00" * (size - len(raw))


def _pack_str(s: str, size: int = 256) -> bytes:
    if isinstance(s, bytes):
        raw = s
    else:
        raw = s.encode("utf-8")
    if len(raw) > size - 1:
        raise ValueError(f"name too long: {len(raw)} > {size - 1}")
    return raw + b"\x00" * (size - len(raw))


def build_file_operation_req(token: int, op: int, cmd: bytes = b"") -> FtMessage:
    if len(cmd) > FOP_CMD_LEN:
        raise ValueError("FILE_OPERATION cmd too long")
    body = struct.pack("<I", op) + cmd.ljust(FOP_CMD_LEN, b"\x00")
    return FtMessage(C.FT_FILE_OPERATION_REQ_ID, token, body)


def fop_parse_cmd(path: str, substr: str = "") -> bytes:
    return _pack_str(path, 256) + _pack_str(substr, 256)


def fop_getfileinfo_cmd(index: int) -> bytes:
    return struct.pack("<I", index)


def fop_receivefile_cmd(path: str) -> bytes:
    return _pack_str(path, 256)


def fop_sendfile_cmd(path: str, file_size: int, stage: int) -> bytes:
    block = struct.pack("<IB", file_size & 0xFFFFFFFF, stage & 0xFF)
    return _pack_str(path, 256) + block


@dataclass
class FileInfo:
    file_type: int
    size: int
    name: str


@dataclass
class FileOpCnf:
    token: int
    op: int
    status: int                 # local[272]; 0 = ok
    raw: bytes = b""            # full local payload
    peer: bytes = b""           # frame peer buffer

    @property
    def ok(self) -> bool:
        return self.status == C.FOP_STATUS_OK

    # op specific ---------------------------------------------------------
    @property
    def file_count(self) -> int:
        return struct.unpack_from("<I", self.raw, 8)[0] if len(self.raw) >= 12 else 0

    @property
    def file_info(self) -> FileInfo:
        if len(self.raw) < 272:
            return FileInfo(0, 0, "")
        ftype, fsize = struct.unpack_from("<II", self.raw, 8)
        name = self.raw[16:272].split(b"\x00", 1)[0].decode("utf-8", "replace")
        return FileInfo(ftype, fsize, name)

    @property
    def send_result(self) -> int:
        return struct.unpack_from("<I", self.raw, 8)[0] if len(self.raw) >= 12 else 0xFFFFFFFF

    @property
    def stream_size(self) -> int:
        return struct.unpack_from("<I", self.raw, 8)[0] if len(self.raw) >= 12 else 0

    @property
    def stream_stage(self) -> int:
        return self.raw[12] if len(self.raw) >= 13 else 0

    @property
    def recv_result(self) -> int:
        return struct.unpack_from("<I", self.raw, 16)[0] if len(self.raw) >= 20 else 0


def parse_file_op_cnf(local: bytes, peer: bytes = b"") -> FileOpCnf:
    if len(local) < 8:
        raise ValueError("short FILE_OPERATION confirm")
    token, _mid = struct.unpack_from("<HH", local, 0)
    op = struct.unpack_from("<I", local, 4)[0]
    if len(local) > C.FOP_CNF_STATUS_OFF:
        status = local[C.FOP_CNF_STATUS_OFF]
    else:
        status = C.NVRAM_STATUS_FAIL
    return FileOpCnf(token=token, op=op, status=status, raw=bytes(local), peer=bytes(peer))


# chunk data in peer buffers carries the same 8-byte zero header as NVRAM
FOP_PEER_HDR = PEER_HDR
