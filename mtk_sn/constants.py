"""Constants recovered from the SN Writer v10.2104 tool chain and from a live
MT6897 (M700) kernel-META session (see README / dumps/wire_capture.log).

Source markers:
  [DB]   value read from the message database XML embedded in MetaCore.dll
  [RE]   read from disassembly
  [CAP]  observed on the wire / live device (COM7, 2026-12-31)
  [APDB] parsed from APDB_MT6897___W2443 / MDDB pulled from the DUT
"""

from dataclasses import dataclass

# --- frame layer [DB][CAP] -------------------------------------------------
# TstFrame channels (see tstframe.py)
CHAN_AP_TX = 0x66          # host -> AP META
CHAN_AP_RX = 0x60          # AP META -> host
CHAN_MD = 0x64             # modem-side MDSLA channel (not used by this replica)

# --- FT message ids [DB] ---------------------------------------------------
FT_IS_ALIVE_REQ_ID = 8
FT_IS_ALIVE_CNF_ID = 9
FT_VER_INFO_REQ_ID = 51
FT_VER_INFO_CNF_ID = 52
FT_NVRAM_READ_REQ_ID = 22
FT_NVRAM_READ_CNF_ID = 23
FT_NVRAM_WRITE_REQ_ID = 24
FT_NVRAM_WRITE_CNF_ID = 25
FT_UTILITY_COMMAND_REQ_ID = 14
FT_UTILITY_COMMAND_CNF_ID = 15

# --- frame sync / escape bytes [RE] ---------------------------------------
FRAME_SYNC = 0x55
ESC_BYTE = 0x5A
ESC_55 = 0x01   # 0x55 -> 5A 01
ESC_5A = 0x5A   # 0x5A -> 5A 5A

# --- boot-to-META handshake tokens [RE][CAP] -------------------------------
HS_READY = b"READY"
HS_METAMETA = b"METAMETA"
HS_ATEMATEM = b"ATEMATEM"
HS_ATEMATEX = b"ATEMATEX"
HS_ATEM0001 = b"ATEM0001"
HS_ATEM0002 = b"ATEM0002"
HS_DISCONNECT = b"DISCONNECT"

# --- SN_Setup.ini port filters (defaults shipped with the tool) -----------
DEFAULT_BROM_FILTER = "VID_0E8D&PID_0003"
DEFAULT_PRELOADER_FILTER = "VID_0E8D&PID_2000 VID_0525&PID_A4A7 VID_1004&PID_6000"
DEFAULT_KERNEL_FILTER = (
    "VID_0E8D&PID_2007 VID_0E8D&PID_2006&MI_02 VID_0E8D&PID_2040&MI_02 "
    "VID_0BB4&PID_0005&MI_02 VID_1004&PID_6000 VID_0E8D&PID_202D&MI_01 "
    "VID_0E8D&PID_200E&MI_01 VID_0E8D&PID_2026&MI_02 VID_0E8D&PID_2040&MI_02 "
    "VID_0E8D&PID_7101&MI_00"
)

# --- NVRAM logical ids [APDB] ----------------------------------------------
# AP-domain LIDs reachable through AP META (file_idx = numeric LID, [CAP]):
LID_BT_ADDR = "AP_CFG_RDEB_FILE_BT_ADDR_LID"            # record 2414 B
LID_WIFI_ADDR = "AP_CFG_RDEB_FILE_WIFI_LID"             # record 6144 B
LID_WIFI_CUSTOM = "AP_CFG_RDEB_WIFI_CUSTOM_LID"         # record 4 B
LID_PROD_INFO = "AP_CFG_REEB_PRODUCT_INFO_LID"          # record 1024 B
LID_BSN = "AP_CFG_CUSTOM_FILE_BSN_LID"                  # record 32 B (ASCII)
# Modem-domain LIDs (live in the MD DB; NOT reachable through AP META on this
# firmware: reading them via AP META returns status 0 / empty peer, and even
# the vendor tool's MDSLA switch times out on this M700):
LID_IMEI = "NVRAM_EF_IMEI_IMEISV_LID"                   # 10 records x 10 B
LID_BARCODE = "NVRAM_EF_BARCODE_NUM_LID"                # 1 record x 64 B

AP_LID_NUMBERS = {
    LID_BT_ADDR: 1,
    LID_WIFI_ADDR: 55,
    LID_WIFI_CUSTOM: 56,
    LID_PROD_INFO: 61,
    LID_BSN: 78,
}
MODEM_LID_NUMBERS = {
    LID_IMEI: 61200,
    LID_BARCODE: 1225,
}
LID_NUMBERS = {**AP_LID_NUMBERS, **MODEM_LID_NUMBERS}
# backwards-friendly alias (the old placeholder table used this name)
SIM_LID_NUMBERS = LID_NUMBERS


@dataclass(frozen=True)
class FieldSpec:
    """How one logical identifier lives inside an NV record.

    offset/size describe the field inside the record (the bytes the device
    returns in the peer buffer after its 8-byte peer header); record_size is
    the full record length the device expects on write.
    """
    domain: str          # "ap" | "modem"
    lid: str
    codec: str           # "mac" | "ascii" | "imei_bcd"
    offset: int = 0
    size: int = 0
    para: int = 0        # record index (multi-record LIDs such as IMEI)
    record_size: int = 0


# --- logical write / read targets exposed by the CLI / GUI -----------------
# Layouts verified on the M700:
#   BT   : record[0:6]   = MAC bytes in display order (FA F6 46 F6 B7 F2 ...)
#   WIFI : record[0:4]   = u2Part1OwnVersion(7), u2Part1PeerVersion(22)
#          record[4:10]  = aucMacAddress[6] (currently all zero = unprogrammed)
#   BSN  : record[0:32]  = ASCII barcode, NUL padded
#   IMEI : modem record 10 B = imei(8 B BCD) + svn(1) + pad(1)
#   SN   : modem barcode record 64 B ASCII
FIELD_TARGETS = {
    "bt": FieldSpec("ap", LID_BT_ADDR, "mac", offset=0, size=6, record_size=2414),
    "wifi": FieldSpec("ap", LID_WIFI_ADDR, "mac", offset=4, size=6, record_size=6144),
    "bsn": FieldSpec("ap", LID_BSN, "ascii", offset=0, size=32, record_size=32),
    "imei1": FieldSpec("modem", LID_IMEI, "imei_bcd", offset=0, size=8, para=0, record_size=10),
    "imei2": FieldSpec("modem", LID_IMEI, "imei_bcd", offset=0, size=8, para=1, record_size=10),
    "sn": FieldSpec("modem", LID_BARCODE, "ascii", offset=0, size=64, para=0, record_size=64),
}

# --- NVRAM confirm status [CAP] --------------------------------------------
# The AP META NVRAM confirm carries one status byte at local[8] (the 10th
# byte is structure padding, arbitrary).  On the live device a successful
# read/write returned status = 1 and an unknown file_idx returned 0 with an
# empty peer buffer.  The status byte is NOT a reliable success indicator on
# write (a malformed write was also answered with 1), so callers must always
# read back and compare.
NVRAM_STATUS_OK = 1
NVRAM_STATUS_FAIL = 0

# Client-side pseudo statuses (never come from the device)
NVRAM_STATUS_TIMEOUT = 0xFF
NVRAM_STATUS_READBACK_MISMATCH = 0xFE
NVRAM_STATUS_UNSUPPORTED = 0xFD      # modem-domain field through AP META
NVRAM_STATUS_RECORD_INVALID = 0xFC   # record shorter than expected layout

# --- FT_FILE_OPERATION (AP META file access) [RE][CAP] ----------------------
# Wire-verified on the M700 (COM7, 2026-12-31): PARSE / GETFILEINFO /
# RECEIVEFILE pulled APDB_MT6897___W2443_ENUM (22539 B) from the device.
FT_FILE_OPERATION_REQ_ID = 163
FT_FILE_OPERATION_CNF_ID = 164

FOP_PARSE = 0
FOP_GETFILEINFO = 1
FOP_SENDFILE = 2
FOP_RECEIVEFILE = 3

# FT_FILE_TYPE
FT_FILE_TYPE_INVALID = 0
FT_FILE_TYPE_FILE = 1
FT_FILE_TYPE_FOLDER = 2

# stream_block.stage values
#   RECEIVEFILE (device -> host CNF, observed on wire):
#       3 = first data chunk, 2 = middle data chunk, 6 = transfer end (no data)
#   SENDFILE (host -> device REQ, from MetaCore.dll @0x5258590):
#       bitmask starting at OPEN=1; per fread(0x6000) chunk: |= MORE=2 when EOF
#       not reached, |= LAST=4 on the short final read; bit0 is cleared after
#       every send.  Wire sequence: single chunk -> 5; multi -> 3, 2, ..., 2, 6.
#       stream_block.file_size = total file size.
FOP_RECV_STAGE_FIRST = 3
FOP_RECV_STAGE_DATA = 2
FOP_RECV_STAGE_END = 6
FOP_SEND_STAGE_OPEN = 1
FOP_SEND_STAGE_DATA = 2
FOP_SEND_STAGE_LAST = 4
FOP_CHUNK = 0x6000            # 24576 B, the tool's SetSendFileBuf max / fread size

# confirm local layout (276 bytes):
#   [0:4] AP_FT_H  [4:8] op u32  [8:] op-specific payload ... [272] status u8
FOP_CNF_SIZE = 276
FOP_CNF_STATUS_OFF = 272
FOP_STATUS_OK = 0

# --- modem-domain NVRAM backing files [CAP/RE] ------------------------------
# IMEI is stored in the modem NVRAM partition as LD0B_001 (AES-128-ECB, see
# nvfields.py).  The AP side mounts the partition under /mnt/vendor/nvdata;
# the legacy path (/data/nvram) does not exist on this Android.
MODEM_NVRAM_DIRS = (
    "/mnt/vendor/nvdata/md/NVRAM",
    "/mnt/vendor/nvdata/md/NVRAM/NVD_IMEI",
    "/mnt/vendor/nvdata/md/NVRAM/CALIBRAT",
    "/mnt/vendor/nvdata/md/NVRAM/NVD_DATA",
    "/mnt/vendor/nvdata/md/NVRAM/NVD_CORE",
    "/data/nvram/md/NVRAM",
    "/data/nvram/md/NVRAM/NVD_IMEI",
)
IMEI_FILE_CANDIDATES = (
    "/mnt/vendor/nvdata/md/NVRAM/NVD_IMEI/LD0B_001",
    "/mnt/vendor/nvdata/md/NVRAM/NVD_IMEI/MP0B_001",
    "/data/nvram/md/NVRAM/NVD_IMEI/MP0B_001",
)
# NVRAM_EF_BARCODE_NUM_LID: older MTK tables use fileprefix "MP09" (calibrat /
# user category); newer LD-prefixed tables may name it LD09_001.
BARCODE_FILE_CANDIDATES = (
    "/mnt/vendor/nvdata/md/NVRAM/NVD_IMEI/MP09_001",
    "/mnt/vendor/nvdata/md/NVRAM/NVD_IMEI/LD09_001",
    "/mnt/vendor/nvdata/md/NVRAM/CALIBRAT/MP09_001",
    "/mnt/vendor/nvdata/md/NVRAM/CALIBRAT/LD09_001",
    "/mnt/vendor/nvdata/md/NVRAM/MP09_001",
    "/mnt/vendor/nvdata/md/NVRAM/LD09_001",
    "/data/nvram/md/NVRAM/NVD_IMEI/MP09_001",
)

# LD0B_001 record format (384 B): magic at 0, encrypted IMEI slots at 0x40/0x60
LD0B_SIZE = 384
LD0B_MAGIC = b"LDI\x00"
LD0B_SIG = b"LDI\x00\x10\xef\x0a\x00"
LD0B_SLOT_BASE = 0x40
LD0B_SLOT_STRIDE = 0x20       # 32 B = two AES-128 blocks
LD0B_AES_KEY = bytes.fromhex("3f06bd14d45fa985dd027410f0214d22")

# NVRAM_EF_BARCODE_NUM_LID record: 1 x 64 B ASCII (same text as AP BSN LID 78)
BARCODE_RECORD_SIZE = 64
