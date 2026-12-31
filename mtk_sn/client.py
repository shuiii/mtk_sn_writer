"""High level SN-Writer-style client on top of the AP-META TstFrame link.

Flow on the live M700 kernel META port:
    connect (FT_IS_ALIVE 8 -> CNF 9)
    read  LID: FT_NVRAM_READ  22 -> CNF 23, record in peer[8:]
    write LID: FT_NVRAM_WRITE 24 -> CNF 25, full record sent in peer[8:]
               (field patched inside the full record, then read-back check)

BT (LID 1), WIFI (LID 55) and BSN (LID 78) are AP-domain records and work
through AP META.  IMEI (modem LID 61200) and SN/BARCODE (modem LID 1225) live
in the modem NV database and are NOT reachable via AP META on this firmware:
the vendor SN Writer's MDSLA (modem META) switch also times out on this M700.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Dict, Optional

from . import constants as C
from . import ftmsg, nvfields
from .nvfs import ModemStore, NvFs
from .tstframe import CHAN_AP_TX, TstFrame

MODEM_UNREACHABLE_NOTE = (
    "modem 域字段 (IMEI LID 61200 / BARCODE LID 1225) 需 modem META (MDSLA) 通道，"
    "AP META NVRAM 原语不可达；本机 M700 上厂商工具 MDSLA 亦超时。"
    "启用 FILE_OPERATION 文件通道（ModemStore）后可直接改写 /mnt/vendor/nvdata 下的 "
    "LD0B_001 与 barcode 文件"
)


@dataclass
class NvramResult:
    status: int
    data: bytes = b""
    note: str = ""

    @property
    def ok(self) -> bool:
        return self.status == C.NVRAM_STATUS_OK


@dataclass
class FieldResult:
    """Result of a field-level read: decoded text + raw NV record."""
    status: int
    value: str = ""
    raw: bytes = b""
    note: str = ""

    @property
    def ok(self) -> bool:
        return self.status == C.NVRAM_STATUS_OK


class MtkWriter:
    def __init__(self, link, lid_numbers: Optional[Dict[str, int]] = None,
                 log: Optional[Callable[[str], None]] = None,
                 allow_modem: bool = False,
                 use_file_op: Optional[bool] = None,
                 fs_chunk: int = C.FOP_CHUNK,
                 fs_peer_hdr: bool = True):
        self.link = link
        self.log = log or (lambda m: None)
        self.lid_numbers = dict(lid_numbers or (C.LID_NUMBERS if allow_modem
                                                else C.AP_LID_NUMBERS))
        self.allow_modem = allow_modem
        self.use_file_op = allow_modem if use_file_op is None else use_file_op
        self.fs_chunk = fs_chunk
        self.fs_peer_hdr = fs_peer_hdr
        self._modem: Optional[ModemStore] = None
        self._token = 0
        self.connected = False

    # helpers -----------------------------------------------------------------
    def _next_token(self) -> int:
        self._token = (self._token + 1) & 0xFFFF
        if self._token == 0:            # 0 is reserved / never sent
            self._token = 1
        return self._token

    def _file_idx(self, lid: str) -> int:
        if lid not in self.lid_numbers:
            raise KeyError(f"no numeric LID known for {lid}; pass a LID map")
        return self.lid_numbers[lid]

    def _call(self, msg: ftmsg.FtMessage, confirm_id: int,
              peer: bytes = b"", timeout: Optional[float] = None) -> Optional[TstFrame]:
        frame = TstFrame(channel=CHAN_AP_TX, local=msg.to_local(), peer=peer)
        return self.link.transact(frame, match_msg_id=confirm_id, timeout=timeout)

    @property
    def modem(self) -> ModemStore:
        """Lazy FILE_OPERATION-backed modem NVRAM store."""
        if self._modem is None:
            fs = NvFs(self.link, self._next_token, self.log,
                      chunk_size=self.fs_chunk, peer_hdr=self.fs_peer_hdr)
            self._modem = ModemStore(fs, self.log)
        return self._modem

    # public API ----------------------------------------------------------------
    def connect(self, attempts: int = 3) -> bool:
        for _ in range(max(1, attempts)):
            tok = self._next_token()
            msg = ftmsg.build_alive_req(tok)
            rsp = self._call(msg, C.FT_IS_ALIVE_CNF_ID)
            if rsp is not None and len(rsp.local) >= 4 and rsp.local[2:4] == b"\x09\x00":
                self.connected = True
                self.log(f"connect: OK (IS_ALIVE token={tok})")
                return True
        self.connected = False
        self.log("connect: FAILED (no IS_ALIVE confirm)")
        return False

    def disconnect(self) -> None:
        self.connected = False

    def ver_info(self, timeout: Optional[float] = None) -> Optional[bytes]:
        tok = self._next_token()
        rsp = self._call(ftmsg.build_ver_info_req(tok), C.FT_VER_INFO_CNF_ID, timeout=timeout)
        if rsp is None:
            return None
        return bytes(rsp.local[4:])

    def nvram_read(self, lid: str, para: int = 0,
                   timeout: Optional[float] = None) -> NvramResult:
        tok = self._next_token()
        msg = ftmsg.build_nvram_read_req(tok, self._file_idx(lid), para)
        rsp = self._call(msg, C.FT_NVRAM_READ_CNF_ID, timeout=timeout)
        if rsp is None or len(rsp.local) < 9:
            return NvramResult(C.NVRAM_STATUS_TIMEOUT, b"", "no NVRAM read confirm")
        try:
            cnf = ftmsg.parse_nvram_cnf(ftmsg.FtMessage.from_local(rsp.local), rsp.peer)
        except ValueError as exc:
            return NvramResult(C.NVRAM_STATUS_RECORD_INVALID, b"", str(exc))
        return NvramResult(cnf.status, cnf.data)

    def nvram_write(self, lid: str, data: bytes, para: int = 0,
                    timeout: Optional[float] = None) -> NvramResult:
        tok = self._next_token()
        msg = ftmsg.build_nvram_write_req(tok, self._file_idx(lid), para)
        rsp = self._call(msg, C.FT_NVRAM_WRITE_CNF_ID, peer=ftmsg.peer_wrap(data),
                         timeout=timeout)
        if rsp is None or len(rsp.local) < 9:
            return NvramResult(C.NVRAM_STATUS_TIMEOUT, b"", "no NVRAM write confirm")
        try:
            cnf = ftmsg.parse_nvram_cnf(ftmsg.FtMessage.from_local(rsp.local))
        except ValueError as exc:
            return NvramResult(C.NVRAM_STATUS_RECORD_INVALID, b"", str(exc))
        return NvramResult(cnf.status, b"", "" if cnf.status == C.NVRAM_STATUS_OK
                           else "device reported status 0")

    # field level -----------------------------------------------------------------
    def _check_domain(self, spec: C.FieldSpec) -> Optional[str]:
        if spec.domain == "modem" and not (self.allow_modem or self.use_file_op):
            return MODEM_UNREACHABLE_NOTE
        return None

    def _modem_read(self, name: str) -> FieldResult:
        store = self.modem
        if name in ("imei1", "imei2"):
            slot = 1 if name == "imei1" else 2
            mf = store.read_imei_file()
            if mf is None:
                return FieldResult(C.NVRAM_STATUS_FAIL, "", b"",
                                   "LD0B_001 not found/readable via AP FILE_OPERATION")
            off = C.LD0B_SLOT_BASE + (slot - 1) * C.LD0B_SLOT_STRIDE
            raw = mf.data[off:off + C.LD0B_SLOT_STRIDE]
            val = nvfields.decode_ld0b_slot(mf.data, slot)
            if val is None:
                return FieldResult(C.NVRAM_STATUS_RECORD_INVALID, "", raw,
                                   f"slot {slot} is empty/unreadable")
            return FieldResult(C.NVRAM_STATUS_OK, val, raw)
        if name == "sn":
            mf = store.read_barcode_file()
            if mf is None:
                return FieldResult(C.NVRAM_STATUS_FAIL, "", b"",
                                   "barcode file not found/readable via AP FILE_OPERATION")
            rec = mf.data[:C.BARCODE_RECORD_SIZE]
            return FieldResult(C.NVRAM_STATUS_OK, nvfields.decode_barcode_record(rec), rec)
        return FieldResult(C.NVRAM_STATUS_UNSUPPORTED, "", b"", f"unknown modem field {name}")

    def _modem_write(self, name: str, value: str) -> NvramResult:
        store = self.modem
        if name in ("imei1", "imei2"):
            slot = 1 if name == "imei1" else 2
            st, note = store.write_imei(slot, value)
            return NvramResult(st, b"", note)
        if name == "sn":
            st, note = store.write_barcode(value)
            return NvramResult(st, b"", note)
        return NvramResult(C.NVRAM_STATUS_UNSUPPORTED, b"", f"unknown modem field {name}")

    def read_field(self, name: str) -> FieldResult:
        if name not in C.FIELD_TARGETS:
            raise KeyError(name)
        spec = C.FIELD_TARGETS[name]
        blocked = self._check_domain(spec)
        if blocked:
            return FieldResult(C.NVRAM_STATUS_UNSUPPORTED, "", b"", blocked)
        if spec.domain == "modem" and self.use_file_op:
            return self._modem_read(name)
        r = self.nvram_read(spec.lid, spec.para)
        if not r.ok:
            return FieldResult(r.status, "", r.data, r.note or "device reported failure")
        try:
            value = nvfields.decode_value(spec, r.data)
        except nvfields.FieldError as exc:    # malformed record -> keep raw
            self.log(f"decode {name} failed: {exc}")
            return FieldResult(C.NVRAM_STATUS_RECORD_INVALID, "", r.data, str(exc))
        return FieldResult(C.NVRAM_STATUS_OK, value, r.data)

    def write_field(self, name: str, value: str) -> NvramResult:
        if name not in C.FIELD_TARGETS:
            raise KeyError(name)
        spec = C.FIELD_TARGETS[name]
        blocked = self._check_domain(spec)
        if blocked:
            return NvramResult(C.NVRAM_STATUS_UNSUPPORTED, b"", blocked)
        if spec.domain == "modem" and self.use_file_op:
            return self._modem_write(name, value)
        enc = nvfields.encode_value(spec, value)      # validates, raises FieldError
        cur = self.nvram_read(spec.lid, spec.para)
        if not cur.ok:
            return NvramResult(cur.status, b"",
                               "cannot read current record before patching" + (
                                   f" ({cur.note})" if cur.note else ""))
        rec = cur.data
        if spec.record_size and len(rec) != spec.record_size:
            return NvramResult(
                C.NVRAM_STATUS_RECORD_INVALID, b"",
                f"record is {len(rec)} B, expected {spec.record_size} B for LID {spec.lid}")
        if spec.offset + len(enc) > len(rec):
            return NvramResult(C.NVRAM_STATUS_RECORD_INVALID, b"",
                               f"offset {spec.offset}+{len(enc)} beyond record ({len(rec)} B)")
        new = bytearray(rec)
        new[spec.offset:spec.offset + len(enc)] = enc
        w = self.nvram_write(spec.lid, bytes(new), spec.para)
        if not w.ok:
            return w
        # read back & compare the full record (the device status byte alone is
        # not a reliable indicator: a malformed write was still answered 1)
        rb = self.nvram_read(spec.lid, spec.para)
        if not rb.ok:
            return NvramResult(rb.status, b"", "read-back failed: " + (rb.note or "device failure"))
        if rb.data != bytes(new):
            return NvramResult(C.NVRAM_STATUS_READBACK_MISMATCH, b"",
                               f"read-back differs (got {len(rb.data)} B, wrote {len(new)} B)")
        return NvramResult(C.NVRAM_STATUS_OK)

    def commit(self) -> bool:
        """No-op.

        SN Writer clears the META boot flag via SP_META_SetCleanBootFlag_r at
        the end of a session; the underlying FT primitive was not captured and
        NVRAM writes made through AP META are already persistent (read-back
        confirmed), so no extra frame is sent here.
        """
        self.log("commit: no-op (AP META writes are persistent; clear-flag primitive not captured)")
        return True
