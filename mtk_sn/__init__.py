"""mtk_sn - raw-protocol reimplementation of MediaTek SN_Writer (META / FT NVRAM).

Modules
-------
constants   protocol & tool constants recovered from SN_Writer.exe / MetaCore.dll
tstframe    TstFrame byte-stuffing / checksum / streaming parser
ftmsg       FT_NVRAM_READ/WRITE request/confirm layouts
nvfields    IMEI / SN / MAC / BSN field codecs
ports       serial port enumeration + SN_Setup.ini port filters
transport   serial & in-process loop transports, framed request/confirm link
simulator   in-memory META device for offline testing
bootmeta    preloader-side boot-to-META handshake ("READY" / "METAMETA")
client      high level writer (connect / nvram read-write / commit)
"""

from .client import FieldResult, MtkWriter, NvramResult
from .transport import MetaLink, SerialTransport
from .tstframe import FrameError, FrameParser, TstFrame

__all__ = [
    "FieldResult", "MtkWriter", "NvramResult",
    "MetaLink", "SerialTransport",
    "FrameError", "FrameParser", "TstFrame",
]
__version__ = "0.1.0"
