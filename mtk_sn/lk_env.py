"""MTK LK environment stored in the `para` partition ("ENV_v1" format).

Recovered from lk_a (MTK6897 LK, file offset delta 0xe00 vs link addresses):

  block layout (0x4000 bytes, two copies may exist in `para`):
    [0x0000:0x0008]  magic  b"ENV_v1\\0\\0"
    [0x0008:0x3fec]  data, NUL separated "key=value" strings
    [0x3fec:0x3ff4]  zero padding
    [0x3ff4:0x3ffc]  magic  b"ENV_v1\\0\\0"  (trailer)
    [0x3ffc:0x4000]  u32  checksum = sum(data bytes [0x0008:0x3fec])

LK boot flow (disassembly of lk_a):
  get_serial() @0x8274:
    x0 = get_env("MTK_DEVICE_ID")        (@0x2e9f4 env lookup, global buffer)
    if x0: log "Set serial # from para.", copy up to 19 chars into g_serial
    else : log "Set serial # to default value.", copy "0123456789ABCDEF"
  the resulting string is emitted as `androidboot.serialno=%s` (bootconfig),
  which Android init turns into ro.boot.serialno -> ro.serialno.

So writing `MTK_DEVICE_ID=<BSN>` into the para env block makes ro.serialno
equal the BSN at the next boot.  Note LK truncates the value to 19 chars.
"""

from typing import Dict, List, Optional, Tuple

MAGIC = b"ENV_v1\x00\x00"
BLOCK_SIZE = 0x4000
DATA_START = 0x8
DATA_END = 0x3FEC
TRAILER_OFF = 0x3FF4
CHECKSUM_OFF = 0x3FFC
DEVICE_ID_KEY = "MTK_DEVICE_ID"
LK_SERIAL_MAX = 19          # strnlen(..., 0x13) in get_serial()


class EnvError(ValueError):
    pass


def block_checksum(block: bytes) -> int:
    if len(block) != BLOCK_SIZE:
        raise EnvError(f"env block must be {BLOCK_SIZE} bytes, got {len(block)}")
    return sum(block[DATA_START:DATA_END]) & 0xFFFFFFFF


def parse_block(block: bytes) -> Tuple[Optional[Dict[str, str]], str]:
    """Parse one 0x4000-byte ENV_v1 block.

    Returns (entries or None, reason).  ``reason`` is "" when valid.
    """
    if len(block) != BLOCK_SIZE:
        return None, f"bad size {len(block)}"
    if block[:8] != MAGIC:
        return None, "bad magic"
    if block[TRAILER_OFF:TRAILER_OFF + 8] != MAGIC:
        return None, "bad trailer magic"
    stored = int.from_bytes(block[CHECKSUM_OFF:CHECKSUM_OFF + 4], "little")
    calc = block_checksum(block)
    if stored != calc:
        return None, f"checksum mismatch stored=0x{stored:x} calc=0x{calc:x}"
    entries: Dict[str, str] = {}
    raw = block[DATA_START:DATA_END]
    for item in raw.split(b"\x00"):
        if not item:
            continue
        try:
            text = item.decode("ascii")
        except UnicodeDecodeError:
            return None, "non-ascii env data"
        if "=" not in text:
            return None, f"malformed entry {text!r}"
        k, v = text.split("=", 1)
        entries[k] = v
    return entries, ""


def build_block(entries: Dict[str, str]) -> bytes:
    """Serialize *entries* into a fresh, valid 0x4000-byte ENV_v1 block."""
    parts: List[bytes] = []
    for k, v in entries.items():
        if not k or "=" in k or "\x00" in k or "\x00" in v:
            raise EnvError(f"invalid env key/value {k!r}={v!r}")
        item = f"{k}={v}".encode("utf-8")
        if b"=" in item[:len(k)]:
            raise EnvError("key must not contain '='")
        parts.append(item + b"\x00")
    data = b"".join(parts)
    if len(data) > DATA_END - DATA_START:
        raise EnvError(f"env data too large ({len(data)} bytes)")
    block = bytearray(BLOCK_SIZE)
    block[0:8] = MAGIC
    block[DATA_START:DATA_START + len(data)] = data
    block[TRAILER_OFF:TRAILER_OFF + 8] = MAGIC
    block[CHECKSUM_OFF:CHECKSUM_OFF + 4] = block_checksum(bytes(block)).to_bytes(
        4, "little")
    return bytes(block)


def find_env_block(para: bytes) -> Tuple[Optional[Dict[str, str]], int, List[str]]:
    """Locate the first valid ENV_v1 block inside a raw para partition dump.

    Returns (entries, offset, notes).  Scans 0x20000 and 0x24000 (the two
    slots used on MT6897) then the whole image at 0x1000 alignment.
    """
    candidates = [0x20000, 0x24000]
    candidates += [o for o in range(0, max(0, len(para) - BLOCK_SIZE + 1), 0x1000)
                   if o not in candidates]
    notes: List[str] = []
    for off in candidates:
        if off + BLOCK_SIZE > len(para):
            continue
        blk = para[off:off + BLOCK_SIZE]
        if blk[:8] != MAGIC and blk[TRAILER_OFF:TRAILER_OFF + 8] != MAGIC:
            continue
        entries, reason = parse_block(blk)
        if entries is not None:
            return entries, off, notes
        notes.append(f"@{off:#x}: {reason}")
    return None, -1, notes


def set_entries(entries: Dict[str, str], updates: Dict[str, str]) -> Dict[str, str]:
    out = dict(entries)
    out.update(updates)
    return out


def set_device_id(entries: Dict[str, str], value: str) -> Dict[str, str]:
    if len(value) > LK_SERIAL_MAX:
        raise EnvError(
            f"serialno {value!r} is {len(value)} chars; LK keeps at most "
            f"{LK_SERIAL_MAX} (ro.serialno would be truncated)")
    if not value or any(c in value for c in " =\x00"):
        raise EnvError(f"invalid serialno {value!r}")
    return set_entries(entries, {DEVICE_ID_KEY: value})


def patch_para(para: bytes, device_id: str) -> Tuple[bytes, int]:
    """Return (new_para, env_offset) with MTK_DEVICE_ID set to *device_id*."""
    entries, off, notes = find_env_block(para)
    if entries is None:
        raise EnvError("no valid ENV_v1 block found: " + "; ".join(notes))
    new_entries = set_device_id(entries, device_id)
    blk = build_block(new_entries)
    out = bytearray(para)
    out[off:off + BLOCK_SIZE] = blk
    return bytes(out), off
