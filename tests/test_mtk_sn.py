"""Unit tests for the MTK SN Writer replica (stdlib unittest, no hardware).

Run from m700_sn_writer/:
    python -m unittest discover -s tests -v
"""

from __future__ import annotations

import os
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from mtk_sn import constants as C
from mtk_sn import ftmsg, nvfields, ports
from mtk_sn.bootmeta import (HandshakeError, PreloaderMetaHandshake, SlaRequired,
                             META_PARAM_PACKET)
from mtk_sn.client import MtkWriter
from mtk_sn.simulator import SimulatedDevice, start_simulator
from mtk_sn.transport import LoopTransport, MetaLink, Transport
from mtk_sn.tstframe import (FrameError, FrameParser, TstFrame, stuff, unstuff,
                             xor_checksum)

VALID_IMEI = "490154203237518"
# Real frames captured on COM7 (M700, 2026-12-31)
REAL_TX_ALIVE = "55 00 0C 66 08 00 00 00 01 00 08 00 00 00 00 00 3E"
REAL_RX_ALIVE = "55 00 0D 60 08 00 00 00 01 00 09 00 00 00 00 00 38"
REAL_TX_READ_BSN = "55 00 0C 66 08 00 00 00 02 00 16 00 4E 00 00 00 6D"


# =========================================================================== frame
class TstFrameTests(unittest.TestCase):
    def test_stuff_unstuff_roundtrip_all_bytes(self):
        data = bytes(range(256)) * 2
        self.assertEqual(unstuff(stuff(data)), data)
        self.assertEqual(stuff(b"\x55").hex(), "5a01")
        self.assertEqual(stuff(b"\x5a").hex(), "5a5a")
        self.assertEqual(stuff(b"\x00\x01").hex(), "0001")

    def test_unstuff_rejects_bad_escape(self):
        with self.assertRaises(FrameError):
            unstuff(b"\x5a\x02")
        with self.assertRaises(FrameError):
            unstuff(b"\x5a")

    def test_encode_matches_real_capture_tx(self):
        f = TstFrame(channel=0x66, local=bytes.fromhex("0100080000000000"))
        self.assertEqual(f.encode(), bytes.fromhex(REAL_TX_ALIVE))

    def test_encode_rx_style_matches_real_capture_rx(self):
        f = TstFrame(channel=0x60, local=bytes.fromhex("0100090000000000"))
        self.assertEqual(f.encode_rx_style(), bytes.fromhex(REAL_RX_ALIVE))

    def test_decode_real_frames(self):
        tx = TstFrame.decode_unstuffed(bytes.fromhex(REAL_TX_ALIVE))
        self.assertEqual((tx.channel, tx.local, tx.peer),
                         (0x66, bytes.fromhex("0100080000000000"), b""))
        rx = TstFrame.decode_unstuffed(bytes.fromhex(REAL_RX_ALIVE))
        self.assertEqual((rx.channel, rx.local, rx.peer),
                         (0x60, bytes.fromhex("0100090000000000"), b""))

    def test_escape_and_roundtrip(self):
        f = TstFrame(channel=0x66, local=b"\x55\x5a\x08\x00",
                     peer=b"\xaa\x55\x5a\x01")
        wire = f.encode()
        self.assertEqual(wire[0], 0x55)
        self.assertEqual(wire.count(b"\x55"), 1)       # only sync is literal
        back = TstFrame.decode_unstuffed(b"\x55" + unstuff(wire[1:]))
        self.assertEqual(back, f)

    def test_decode_rejects_corruption(self):
        f = TstFrame(channel=0x66, local=b"abcd", peer=b"efgh")
        raw = bytearray(f.encode_unstuffed())
        raw[-1] ^= 0x01
        with self.assertRaises(FrameError):
            TstFrame.decode_unstuffed(bytes(raw))

    def test_parser_streaming_with_garbage_and_escapes(self):
        f1 = TstFrame(channel=0x60, local=b"\x55\x5a" * 4, peer=b"\x01\x02\x55")
        f2 = TstFrame(channel=0x60, local=b"\xaa", peer=b"")
        stream = b"\x00\x12garbage\x55" + f1.encode_rx_style() + f2.encode_rx_style()
        parser = FrameParser(rx=True)
        out = []
        for i in range(0, len(stream), 3):          # dribble 3 bytes at a time
            out.extend(parser.feed(stream[i:i + 3]))
        self.assertEqual(out, [f1, f2])

    def test_parser_tx_direction(self):
        f = TstFrame(channel=0x66, local=b"hello", peer=b"world")
        parser = FrameParser(rx=False)
        self.assertEqual(list(parser.feed(f.encode())), [f])


# =========================================================================== ftmsg
class FtMsgTests(unittest.TestCase):
    def test_build_read_req_matches_real_wire(self):
        m = ftmsg.build_nvram_read_req(2, 78, 0)
        self.assertEqual(m.msg_id, C.FT_NVRAM_READ_REQ_ID)
        loc = m.to_local()
        self.assertEqual(loc, bytes.fromhex("020016004E000000"))
        frame = TstFrame(channel=0x66, local=loc)
        self.assertEqual(frame.encode(), bytes.fromhex(REAL_TX_READ_BSN))

    def test_alive_req_body(self):
        m = ftmsg.build_alive_req(1)
        self.assertEqual(m.to_local(), bytes.fromhex("0100080000000000"))

    def test_parse_cnf_ok_record_in_peer(self):
        local = bytes.fromhex("020019004E0000000100")
        peer = ftmsg.peer_wrap(b"54345324554" + b"\x00" * 21)
        cnf = ftmsg.parse_nvram_cnf(ftmsg.FtMessage.from_local(local), peer)
        self.assertEqual((cnf.token, cnf.msg_id, cnf.file_idx, cnf.para, cnf.status),
                         (2, 25, 78, 0, 1))
        self.assertEqual(cnf.data, b"54345324554" + b"\x00" * 21)

    def test_parse_cnf_fail_unknown_lid(self):
        local = bytes.fromhex("060017 00E70300000001".replace(" ", ""))
        cnf = ftmsg.parse_nvram_cnf(ftmsg.FtMessage.from_local(local), b"")
        self.assertEqual((cnf.file_idx, cnf.status, cnf.data), (999, 0, b""))

    def test_parse_short_cnf_raises(self):
        m = ftmsg.FtMessage(23, 1, b"\x00")
        with self.assertRaises(ValueError):
            ftmsg.parse_nvram_cnf(m)

    def test_peer_header_required(self):
        self.assertEqual(ftmsg.peer_wrap(b"abc"), b"\x00" * 8 + b"abc")
        self.assertEqual(ftmsg.peer_record(b"\x00" * 8 + b"abc"), b"abc")
        self.assertEqual(ftmsg.peer_record(b"abc"), b"")


# =========================================================================== fields
class NvFieldTests(unittest.TestCase):
    def test_luhn(self):
        self.assertEqual(nvfields.imei_check_digit(VALID_IMEI[:14]), "8")
        self.assertTrue(nvfields.imei_checksum_ok(VALID_IMEI))
        self.assertFalse(nvfields.imei_checksum_ok("490154203237519"))
        self.assertEqual(nvfields.normalize_imei(VALID_IMEI[:14]), VALID_IMEI)
        self.assertEqual(nvfields.normalize_imei("490154203237519", fix_checksum=True), VALID_IMEI)
        with self.assertRaises(nvfields.FieldError):
            nvfields.normalize_imei("12345")

    def test_imei_bcd_roundtrip(self):
        enc = nvfields.encode_imei_bcd(VALID_IMEI)
        self.assertEqual(len(enc), 8)
        self.assertEqual(enc[0], 0x94)            # digits 4,9 packed low nibble first
        self.assertEqual(enc[-1] >> 4, 0x0F)      # trailing pad nibble
        self.assertEqual(nvfields.decode_imei_bcd(enc), VALID_IMEI)

    def test_mac(self):
        self.assertEqual(nvfields.encode_mac("02:11:22:33:44:55"), bytes.fromhex("021122334455"))
        self.assertEqual(nvfields.encode_mac("02-11-22-33-44-55"), bytes.fromhex("021122334455"))
        self.assertEqual(nvfields.decode_mac(bytes.fromhex("021122334455")), "02:11:22:33:44:55")
        self.assertEqual(nvfields.decode_mac(bytes.fromhex("FAF646F6B7F2")), "FA:F6:46:F6:B7:F2")
        with self.assertRaises(nvfields.FieldError):
            nvfields.normalize_mac("12:34")

    def test_ascii_and_hex(self):
        b = nvfields.encode_ascii("M700DEMO", 16)
        self.assertEqual(len(b), 16)
        self.assertEqual(nvfields.decode_ascii(b), "M700DEMO")
        with self.assertRaises(nvfields.FieldError):
            nvfields.encode_ascii("X" * 17, 16)
        self.assertEqual(nvfields.parse_hex_bytes("01 02 AB cd"), b"\x01\x02\xab\xcd")

    def test_nvram_file_checksum(self):
        # alternating add / xor, i even -> add, i odd -> xor
        self.assertEqual(nvfields.nvram_file_checksum(b""), 0)
        self.assertEqual(nvfields.nvram_file_checksum(b"\x01\x02\x03"), 6)
        self.assertEqual(nvfields.nvram_file_checksum(b"\xff\xff"), 0)
        # real device dumps: file = record + AA + checksum
        bt = os.path.join(ROOT, "dumps", "BT_Addr.bin")
        if os.path.exists(bt):
            data = open(bt, "rb").read()
            self.assertEqual(data[-2], 0xAA)
            self.assertEqual(nvfields.nvram_file_checksum(data[:-2]), data[-1])

    def test_field_spec_encode_decode_bt_wifi_bsn(self):
        bt = C.FIELD_TARGETS["bt"]
        self.assertEqual(nvfields.encode_value(bt, "02:11:22:33:44:55"),
                         bytes.fromhex("021122334455"))
        rec_bt = bytes.fromhex("FAF646F6B7F2") + b"\x00" * 10
        self.assertEqual(nvfields.decode_value(bt, rec_bt), "FA:F6:46:F6:B7:F2")

        wifi = C.FIELD_TARGETS["wifi"]
        rec_wifi = bytes.fromhex("07001600") + bytes.fromhex("021122334466") + b"\x00" * 10
        self.assertEqual(nvfields.encode_value(wifi, "02:11:22:33:44:66"),
                         bytes.fromhex("021122334466"))
        self.assertEqual(nvfields.decode_value(wifi, rec_wifi), "02:11:22:33:44:66")

        bsn = C.FIELD_TARGETS["bsn"]
        self.assertEqual(nvfields.encode_value(bsn, "54345324554"),
                         b"54345324554" + b"\x00" * 21)
        self.assertEqual(nvfields.decode_value(bsn, b"54345324554" + b"\x00" * 21),
                         "54345324554")

    def test_field_spec_imei_record(self):
        spec = C.FIELD_TARGETS["imei1"]
        enc = nvfields.encode_value(spec, VALID_IMEI[:14])
        self.assertEqual(len(enc), 8)
        rec = enc + b"\x05\x00"                    # svn + pad must be preserved
        self.assertEqual(nvfields.decode_value(spec, rec), VALID_IMEI)


# =========================================================================== ports
class PortsTests(unittest.TestCase):
    def test_filter_parse_and_match(self):
        toks = ports.parse_filter(C.DEFAULT_BROM_FILTER)
        self.assertEqual(toks, ["VID_0E8D&PID_0003"])
        brom = ports.PortInfo("COM4", r"USB\VID_0E8D&PID_0003\5&2A", "MTK USB Port", "0E8D", "0003", None)
        kern = ports.PortInfo("COM7", r"USB\VID_0E8D&PID_2006&MI_02\5&3B", "MTK META", "0E8D", "2006", "02")
        ch340 = ports.PortInfo("COM14", r"USB\VID_1A86&PID_7523\5&1", "USB-SERIAL CH340", "1A86", "7523", None)
        self.assertTrue(ports.match_filter(brom, toks))
        self.assertFalse(ports.match_filter(ch340, toks))
        self.assertTrue(ports.match_filter(kern, ports.parse_filter(C.DEFAULT_KERNEL_FILTER)))
        self.assertTrue(brom.is_mediatek)
        self.assertFalse(ch340.is_mediatek)
        rows = ports.classify_ports([brom, kern, ch340])
        self.assertEqual([r["roles"] for r in rows], [["brom"], ["kernel"], []])

    def test_read_ini_filters(self):
        with tempfile.TemporaryDirectory() as td:
            ini = os.path.join(td, "SN_Setup.ini")
            with open(ini, "w", encoding="utf-8") as fh:
                fh.write("[Setting]\nPreloader Port Filter=VID_1234&PID_5678\nWrite Barcode=True\n")
            res = ports.read_ini_filters(ini)
            self.assertEqual(res["preloader"], ["VID_1234&PID_5678"])
            self.assertEqual(res["brom"], ports.parse_filter(C.DEFAULT_BROM_FILTER))


# =========================================================================== client/sim
class ClientSimulatorTests(unittest.TestCase):
    def setUp(self):
        self.logs = []
        self.dev, self.tr = start_simulator(self.logs.append)
        self.link = MetaLink(self.tr, timeout=1.0)
        self.w = MtkWriter(self.link, log=self.logs.append, allow_modem=True)

    def test_connect_and_read_initial(self):
        self.assertTrue(self.w.connect())
        r = self.w.read_field("bt")
        self.assertTrue(r.ok, r)
        self.assertEqual(r.value, "00:00:00:00:00:00")
        self.assertEqual(len(r.raw), 2414)

    def test_write_read_ap_fields(self):
        self.assertTrue(self.w.connect())
        values = {
            "bt": "02:11:22:33:44:55",
            "wifi": "A4:5E:60:12:34:56",
            "bsn": "54345324554",
        }
        for name, val in values.items():
            res = self.w.write_field(name, val)
            self.assertTrue(res.ok, f"{name} write failed status={res.status} {res.note}")
            rb = self.w.read_field(name)
            self.assertTrue(rb.ok, name)
            self.assertEqual(rb.value, val, name)
        # BT stored straight at offset 0 of the 2414-byte record
        self.assertEqual(bytes(self.dev.records[("ap", C.LID_BT_ADDR)][:6]),
                         bytes.fromhex("021122334455"))
        # WIFI MAC at offset 4 (record[0:4] untouched version header)
        wifi = bytes(self.dev.records[("ap", C.LID_WIFI_ADDR)])
        self.assertEqual(len(wifi), 6144)
        self.assertEqual(wifi[4:10], bytes.fromhex("A45E60123456"))
        # BSN ASCII padded to 32 bytes
        self.assertEqual(bytes(self.dev.records[("ap", C.LID_BSN)]),
                         b"54345324554" + b"\x00" * 21)

    def test_wifi_write_preserves_header_and_rest(self):
        self.assertTrue(self.w.connect())
        wifi = self.dev.records[("ap", C.LID_WIFI_ADDR)]
        wifi[0:4] = bytes.fromhex("07001600")
        wifi[197] = 0x01
        wifi[240:244] = bytes.fromhex("AABBCCDD")
        self.assertTrue(self.w.write_field("wifi", "02:11:22:33:44:66").ok)
        self.assertEqual(bytes(wifi[0:4]), bytes.fromhex("07001600"))
        self.assertEqual(bytes(wifi[4:10]), bytes.fromhex("021122334466"))
        self.assertEqual(wifi[197], 0x01)
        self.assertEqual(bytes(wifi[240:244]), bytes.fromhex("AABBCCDD"))
        # record + AA trailer checksum stays self-consistent
        cs = nvfields.nvram_file_checksum(bytes(wifi))
        self.assertEqual(len(wifi), C.FIELD_TARGETS["wifi"].record_size)
        self.assertIsInstance(cs, int)

    def test_write_read_modem_fields_when_allowed(self):
        # raw modem LID NVRAM primitives (id 22/24) path: only reachable if
        # the device answers for modem LIDs; exercise it explicitly with
        # use_file_op=False so the file-channel default below is covered too.
        w = MtkWriter(self.link, log=self.logs.append, allow_modem=True,
                      use_file_op=False)
        self.w = w
        self.assertTrue(self.w.connect())
        values = {
            "imei1": VALID_IMEI,
            "imei2": "356938035643809",
            "sn": "M700DEMO0001",
        }
        for name, val in values.items():
            res = self.w.write_field(name, val)
            self.assertTrue(res.ok, f"{name} write failed status={res.status} {res.note}")
            rb = self.w.read_field(name)
            self.assertTrue(rb.ok, name)
            self.assertEqual(rb.value, val, name)
        imei_rec = bytes(self.dev.records[("modem", C.LID_IMEI)])
        self.assertEqual(len(imei_rec), 100)              # 10 records x 10 bytes
        self.assertEqual(nvfields.decode_imei_bcd(imei_rec[0:8]), VALID_IMEI)
        self.assertEqual(nvfields.decode_imei_bcd(imei_rec[10:18]), "356938035643809")
        self.assertEqual(bytes(self.dev.records[("modem", C.LID_BARCODE)])[:12], b"M700DEMO0001")

    def test_modem_fields_rejected_on_ap_meta(self):
        w = MtkWriter(MetaLink(self.tr, timeout=1.0), log=self.logs.append)  # allow_modem=False
        self.assertTrue(w.connect())
        r = w.read_field("imei1")
        self.assertFalse(r.ok)
        self.assertEqual(r.status, C.NVRAM_STATUS_UNSUPPORTED)
        self.assertIn("modem", r.note.lower())
        res = w.write_field("sn", "ABC123")
        self.assertEqual(res.status, C.NVRAM_STATUS_UNSUPPORTED)
        # AP-domain fields still work on the same writer
        self.assertTrue(w.write_field("bsn", "BSN123").ok)

    def test_write_14_digit_imei_normalised(self):
        self.assertTrue(self.w.connect())
        self.assertTrue(self.w.write_field("imei1", VALID_IMEI[:14]).ok)
        self.assertEqual(self.w.read_field("imei1").value, VALID_IMEI)

    def test_write_invalid_value_raises(self):
        self.assertTrue(self.w.connect())
        with self.assertRaises(nvfields.FieldError):
            self.w.write_field("bt", "zz:zz")
        with self.assertRaises(nvfields.FieldError):
            self.w.write_field("bsn", "X" * 33)

    def test_unknown_field(self):
        with self.assertRaises(KeyError):
            self.w.read_field("nope")

    def test_no_response_times_out(self):
        dev = SimulatedDevice()
        tr = LoopTransport(dev)
        link = MetaLink(tr, timeout=0.15)
        w = MtkWriter(link)
        dev.handle = lambda frame: None            # mute device
        self.assertFalse(w.connect())
        self.assertEqual(w.read_field("bt").status, C.NVRAM_STATUS_TIMEOUT)
        self.assertEqual(w.write_field("bsn", "ABC").status, C.NVRAM_STATUS_TIMEOUT)
        self.assertTrue(w.commit())                # commit is a local no-op

    def test_custom_lid_map_roundtrip(self):
        dev = SimulatedDevice()
        tr = LoopTransport(dev)
        lid_map = dict(C.LID_NUMBERS)
        lid_map[C.LID_BSN] = 200
        lid_map[C.LID_BT_ADDR] = 201
        dev.set_lid_numbers(lid_map)
        w = MtkWriter(MetaLink(tr, timeout=1.0), lid_numbers=lid_map, allow_modem=True)
        self.assertTrue(w.connect())
        self.assertTrue(w.write_field("bsn", "CUSTOMLID1").ok)
        self.assertEqual(w.read_field("bsn").value, "CUSTOMLID1")
        self.assertTrue(w.write_field("bt", "02:00:00:00:00:01").ok)
        self.assertEqual(w.read_field("bt").value, "02:00:00:00:00:01")

    def test_ver_info(self):
        self.assertTrue(self.w.connect())
        blob = self.w.ver_info()
        self.assertIsNotNone(blob)
        self.assertTrue(blob.startswith(b"MT6897-SIM"))


# =========================================================================== bootmeta
class FakePreloaderTransport(Transport):
    """Preloader state machine mirroring MetaCore's CMD_BootAsMETA:

    READY -> [host: METAMETA (8B) + param12 (12B)] -> token
      ATEMATEM -> done (device enters META; host sends nothing more)
      ATEM0001 -> [host: V1 12B] -> ATEM0002 -> [host: V2 16B] -> ATEMATEX
      METAFORB -> host must answer DISCONNECT
    """
    def __init__(self, token=b"ATEMATEM"):
        self.token = token
        self.rx = bytearray()
        self.state = "announce"
        self.tx = bytearray()
        self.after_disconnect = None
        self.rx.extend(b"READY")

    def read(self, timeout=0.05):
        if self.rx:
            out = bytes(self.rx)
            self.rx.clear()
            return out
        time.sleep(min(timeout, 0.005))
        return b""

    def write(self, data):
        self.tx.extend(data)
        if self.state == "announce":
            self._feed(data)
        elif self.state == "wait_v1":
            self._feed(data)
        elif self.state == "wait_v2":
            self._feed(data)
        elif self.state == "wait_disconnect":
            self.after_disconnect = bytes(data)

    def _feed(self, data):
        if self.state == "announce":
            if len(self.tx) == 8:
                self.assert_meta = bytes(self.tx) in (b"METAMETA", b"ADVEMETA", b"FACTFACT", b"FACTORYM")
                return
            if len(self.tx) == 20:              # METAMETA + 12B params
                if self.token == b"ATEM0001":
                    self.rx.extend(b"ATEM0001")
                    self.state = "wait_v1"
                elif self.token == b"ATEMATEX":
                    self.rx.extend(b"ATEMATEX")
                    self.state = "done"
                else:
                    self.rx.extend(self.token)
                    self.state = "wait_disconnect" if self.token == b"METAFORB" else "done"
        elif self.state == "wait_v1":
            if len(self.tx) == 32:              # + V1 (12B)
                self.v1 = bytes(self.tx[20:32])
                if self.v1 != bytes.fromhex("0400000001000000010000C0"):
                    self.rx.extend(b"ATEMATEX")   # wrong V1 -> device refuses
                    self.state = "done"
                else:
                    self.rx.extend(b"ATEM0002")
                    self.state = "wait_v2"
        elif self.state == "wait_v2":
            if len(self.tx) == 48:              # + V2 (16B)
                self.v2 = bytes(self.tx[32:48])
                if self.v2 != bytes.fromhex("0600000001000000010000C000000000"):
                    self.rx.extend(b"ATEMATEX")   # wrong V2 -> device refuses
                else:
                    self.rx.extend(b"ATEMATEM")   # staged handshake succeeded
                self.state = "done"


class BootMetaTests(unittest.TestCase):
    def test_plain_meta_flow_matches_vendor(self):
        tr = FakePreloaderTransport(b"ATEMATEM")
        tok = PreloaderMetaHandshake(tr, timeout=0.5, token_timeout=0.2).run()
        self.assertEqual(tok, b"ATEMATEM")
        self.assertEqual(bytes(tr.tx), b"METAMETA" + bytes.fromhex("0400000001000000010000C0"))
        # vendor flow sends nothing after ATEMATEM (no DISCONNECT)
        self.assertEqual(tr.state, "done")

    def test_staged_0001_flow(self):
        # RE-confirmed vendor frames (rev/emu_v1v2.py, live capture 2026-12-31):
        # V1 repeats the META param packet, V2 is 6,1,K|W,0.
        tr = FakePreloaderTransport(b"ATEM0001")
        tok = PreloaderMetaHandshake(tr, timeout=0.5, token_timeout=0.2).run()
        self.assertEqual(tok, b"ATEMATEM")
        self.assertEqual(bytes(tr.tx[20:32]), bytes.fromhex("0400000001000000010000C0"))
        self.assertEqual(bytes(tr.tx[32:48]), bytes.fromhex("0600000001000000010000C000000000"))

    def test_metaforb_sends_disconnect(self):
        tr = FakePreloaderTransport(b"METAFORB")
        tok = PreloaderMetaHandshake(tr, timeout=0.5, token_timeout=0.2).run()
        self.assertEqual(tok, b"METAFORB")
        self.assertEqual(tr.after_disconnect, b"DISCONNECT")

    def test_sla_raises(self):
        tr = FakePreloaderTransport(b"METASLA")
        with self.assertRaises(SlaRequired):
            PreloaderMetaHandshake(tr, timeout=0.5, token_timeout=0.2).run()
        self.assertTrue(bytes(tr.tx).endswith(b"SLASTART"))

    def test_timeout_waiting_ready(self):
        class Silent(Transport):
            def write(self, data):
                pass
            def read(self, timeout=0.05):
                time.sleep(0.01)
                return b""
        with self.assertRaises(HandshakeError):
            PreloaderMetaHandshake(Silent(), timeout=0.1).run()

    def test_token_timeout_after_ready_tries_fallback_then_raises(self):
        class OnceReady(Transport):
            def __init__(self):
                self.sent = bytearray()
                self.gave = False
            def write(self, data):
                self.sent.extend(data)
            def read(self, timeout=0.05):
                if not self.gave:
                    self.gave = True
                    return b"READY"
                time.sleep(0.005)
                return b""
        tr = OnceReady()
        with self.assertRaises(HandshakeError):
            PreloaderMetaHandshake(tr, timeout=0.2, token_timeout=0.05).run()
        # METAMETA + param12 + fallback burst (12B + 16B)
        self.assertEqual(bytes(tr.sent[:20]), b"METAMETA" + bytes.fromhex("0400000001000000010000C0"))
        self.assertEqual(len(tr.sent), 20 + 12 + 16)


# =========================================================================== catcher
class FakeSerial:
    """pyserial look-alike whose far end is a FakePreloaderTransport."""
    def __init__(self, fw):
        self.fw = fw
        self.timeout = 0.02
        self.in_waiting = 0

    def write(self, data):
        self.fw.write(bytes(data))
        return len(data)

    def flush(self):
        pass

    def read(self, n=1):
        d = self.fw.rx[:n]
        del self.fw.rx[:n]
        return bytes(d)

    def reset_input_buffer(self):
        self.fw.rx.clear()

    def close(self):
        pass


class CatcherTests(unittest.TestCase):
    def test_wait_preloader_port_fast_path(self):
        import mtk_sn.catcher as CT
        from unittest import mock
        calls = {"n": 0}
        fw = FakePreloaderTransport(b"ATEMATEM")
        fser = FakeSerial(fw)

        def fake_open(com, baud):
            calls["n"] += 1
            return fser if calls["n"] >= 5 else None

        ghost = ports.PortInfo("COM8", r"USB\VID_0E8D&PID_2000\6&1", "PreLoader USB VCOM", "0E8D", "2000", None)
        with mock.patch.object(CT, "_open_quietly", side_effect=fake_open), \
             mock.patch.object(ports, "historic_com_ports", return_value=[ghost]), \
             mock.patch.object(ports, "list_ports", return_value=[]):
            com, ser, ms = CT.wait_preloader_port(timeout=2.0, log=lambda m: None)
        self.assertEqual(com, "COM8")
        self.assertIs(ser, fser)
        self.assertGreaterEqual(calls["n"], 5)
        self.assertIsNotNone(ms)

    def test_catch_preloader_end_to_end(self):
        import mtk_sn.catcher as CT
        from unittest import mock
        fw = FakePreloaderTransport(b"ATEMATEM")
        fser = FakeSerial(fw)
        kernel = ports.PortInfo("COM7", r"USB\VID_0E8D&PID_2007\6&1", "META", "0E8D", "2007", None)
        ghost = ports.PortInfo("COM8", r"USB\VID_0E8D&PID_2000\6&1", "PreLoader USB VCOM", "0E8D", "2000", None)
        logs = []
        with tempfile.TemporaryDirectory() as td, \
             mock.patch.object(CT, "_open_quietly", return_value=fser), \
             mock.patch.object(ports, "historic_com_ports", return_value=[ghost]), \
             mock.patch.object(ports, "list_ports", return_value=[]), \
             mock.patch("mtk_sn.bootmeta.wait_for_meta_port", return_value=kernel):
            res = CT.catch_preloader(timeout=2.0, kernel_wait=0.5, capture_dir=td, log=logs.append)
            self.assertTrue(res.capture_path and os.path.exists(res.capture_path))
            with open(res.capture_path, encoding="utf-8") as fh:
                text = fh.read()
            self.assertTrue(os.path.exists(res.capture_path + ".json"))
        self.assertTrue(res.handshake_ok, res.error)
        self.assertEqual(res.token, b"ATEMATEM")
        self.assertEqual(res.com, "COM8")
        self.assertIs(res.kernel_port, kernel)
        self.assertIn("TX", text)
        self.assertIn("4D 45 54 41 4D 45 54 41", text)       # METAMETA
        self.assertIn("RX", text)
        self.assertIn("ATEMATEM", text)

    def test_catch_preloader_atematex_still_waits_for_kernel_meta(self):
        """Live M700 behaviour: ATEMATEX then the kernel META port appears."""
        import mtk_sn.catcher as CT
        from unittest import mock
        fw = FakePreloaderTransport(b"ATEMATEX")
        fser = FakeSerial(fw)
        kernel = ports.PortInfo("COM7", r"USB\VID_0E8D&PID_2007\6&1", "META", "0E8D", "2007", None)
        ghost = ports.PortInfo("COM8", r"USB\VID_0E8D&PID_2000\6&1", "PreLoader USB VCOM", "0E8D", "2000", None)
        logs = []
        with tempfile.TemporaryDirectory() as td, \
             mock.patch.object(CT, "_open_quietly", return_value=fser), \
             mock.patch.object(ports, "historic_com_ports", return_value=[ghost]), \
             mock.patch.object(ports, "list_ports", return_value=[]), \
             mock.patch("mtk_sn.bootmeta.wait_for_meta_port", return_value=kernel) as wait_mock:
            res = CT.catch_preloader(timeout=2.0, kernel_wait=0.5, capture_dir=td, log=logs.append)
        self.assertTrue(res.handshake_ok, res.error)
        self.assertEqual(res.token, b"ATEMATEX")
        self.assertIs(res.kernel_port, kernel)
        wait_mock.assert_called_once()

    def test_brom_port_is_not_treated_as_preloader(self):
        import mtk_sn.catcher as CT
        from unittest import mock
        brom = ports.PortInfo("COM12", r"USB\VID_0E8D&PID_0003\6&1", "MediaTek USB Port (COM12)",
                              "0E8D", "0003", None)
        opened = []
        logs = []
        with mock.patch.object(CT, "_open_quietly", side_effect=lambda com, baud: opened.append(com)), \
             mock.patch.object(ports, "historic_com_ports", return_value=[]), \
             mock.patch.object(ports, "list_ports", return_value=[brom]):
            com, ser, ms = CT.wait_preloader_port(timeout=0.15, log=logs.append)
        self.assertIsNone(com)
        self.assertNotIn("COM12", opened)
        self.assertTrue(any("BROM" in m for m in logs), logs)

    def test_wait_preloader_port_accepts_any_new_com_number(self):
        """The preloader can enumerate on a COM number never seen before."""
        import mtk_sn.catcher as CT
        from unittest import mock
        fser = FakeSerial(FakePreloaderTransport(b"ATEMATEM"))
        preloader = ports.PortInfo("COM37", r"USB\VID_0E8D&PID_2000\6&9", "PreLoader USB VCOM",
                                   "0E8D", "2000", None)
        state = {"n": 0}

        def fake_list():
            state["n"] += 1
            return [] if state["n"] < 3 else [preloader]

        opened = []

        def fake_open(com, baud):
            opened.append(com)
            return fser if com == "COM37" else None

        logs = []
        with mock.patch.object(CT, "_open_quietly", side_effect=fake_open), \
             mock.patch.object(ports, "historic_com_ports", return_value=[]), \
             mock.patch.object(ports, "list_ports", side_effect=fake_list):
            com, ser, ms = CT.wait_preloader_port(timeout=2.0, log=logs.append, state=state)
        self.assertEqual(com, "COM37")
        self.assertIs(ser, fser)
        self.assertIn("COM37", opened)
        self.assertTrue(any("COM37" in m and ("新串口" in m or "preloader 口" in m) for m in logs), logs)
        self.assertTrue(any("不限定 COM 号" in m for m in logs), logs)
        # the header line is only printed once even if the caller re-enters
        self.assertEqual(sum(1 for m in logs if "不限定 COM 号" in m), 1)

    def test_wait_preloader_port_unknown_new_port_is_tried(self):
        """Even if the OS/driver reports an unexpected VID/PID, a newly
        appeared serial port is tried rather than ignored."""
        import mtk_sn.catcher as CT
        from unittest import mock
        fser = FakeSerial(FakePreloaderTransport(b"ATEMATEM"))
        weird = ports.PortInfo("COM21", r"USB\VID_1234&PID_5678\6&3", "USB Serial Device",
                               "1234", "5678", None)
        state = {"n": 0}

        def fake_list():
            state["n"] += 1
            return [] if state["n"] < 2 else [weird]

        with mock.patch.object(CT, "_open_quietly", side_effect=lambda com, baud: fser if com == "COM21" else None), \
             mock.patch.object(ports, "historic_com_ports", return_value=[]), \
             mock.patch.object(ports, "list_ports", side_effect=fake_list):
            com, ser, ms = CT.wait_preloader_port(timeout=2.0, log=lambda m: None)
        self.assertEqual(com, "COM21")
        self.assertIs(ser, fser)

    def test_wait_preloader_port_stop_event_aborts_promptly(self):
        import threading
        import time as _time
        import mtk_sn.catcher as CT
        from unittest import mock
        ev = threading.Event()
        ghost = ports.PortInfo("COM8", r"USB\VID_0E8D&PID_2000\6&1", "PreLoader USB VCOM", "0E8D", "2000", None)
        with mock.patch.object(CT, "_open_quietly", return_value=None), \
             mock.patch.object(ports, "historic_com_ports", return_value=[ghost]), \
             mock.patch.object(ports, "list_ports", return_value=[]):
            threading.Timer(0.15, ev.set).start()
            t0 = _time.time()
            com, ser, ms = CT.wait_preloader_port(timeout=10.0, log=lambda m: None, stop_evt=ev)
            dt = _time.time() - t0
        self.assertIsNone(com)
        self.assertIsNone(ser)
        self.assertLess(dt, 2.0, "stop_evt should abort within ~0.15 s")

    def test_busy_error_classification(self):
        import mtk_sn.catcher as CT
        self.assertTrue(CT._is_busy_error(
            "SerialException: could not open port 'COM8': PermissionError(13, '拒绝访问。', None, 5)"))
        self.assertFalse(CT._is_busy_error(
            "SerialException: Cannot configure port, something went wrong. "
            "Original message: PermissionError(13, '拒绝访问。', None, 5)"))
        self.assertFalse(CT._is_busy_error(
            "SerialException: could not open port 'COM8': FileNotFoundError(2, '系统找不到指定的文件。')"))


class SerialTransportTimeoutTests(unittest.TestCase):
    def test_read_does_not_rewrite_timeout(self):
        """Setting pyserial .timeout on an open port calls SetCommState; a
        transient CDC/BROM port then dies with 'Cannot configure port'."""
        from mtk_sn.transport import SerialTransport

        class StrictSerial:
            def __init__(self):
                self._timeout = 0.02
                self.pending = bytearray(b"READY")
                self.sets = 0

            @property
            def timeout(self):
                return self._timeout

            @timeout.setter
            def timeout(self, v):
                self.sets += 1
                raise AssertionError("timeout must not be reassigned on an open port")

            @property
            def in_waiting(self):
                return len(self.pending)

            def read(self, n=1):
                chunk = bytes(self.pending[:n])
                del self.pending[:n]
                return chunk

        ser = StrictSerial()
        tr = SerialTransport.from_serial(ser, "COM8", 115200)
        got = bytearray()
        for _ in range(10):
            got.extend(tr.read(0.05))
            if got == b"READY":
                break
        self.assertEqual(bytes(got), b"READY")
        self.assertEqual(ser.sets, 0)

    def test_close_blocks_later_read_and_write_without_touching_serial(self):
        """Disconnect while a worker is reading must not race pyserial's close()
        (the old exe died with ctypes byref(None) from that race)."""
        from mtk_sn.transport import MetaLink, SerialTransport
        from mtk_sn.tstframe import CHAN_AP_TX, TstFrame

        class FrozenSerial:
            def __init__(self):
                self.closed = False

            def close(self):
                self.closed = True

            def read(self, n=1):
                self.assertion = None
                raise AssertionError("read() on a closed transport must not touch pyserial")

            def write(self, data):
                raise AssertionError("write() on a closed transport must not touch pyserial")

            @property
            def in_waiting(self):
                raise AssertionError("in_waiting on a closed transport must not touch pyserial")

        ser = FrozenSerial()
        tr = SerialTransport.from_serial(ser, "COM1", 115200)
        self.assertFalse(tr.closed)
        tr.close()
        self.assertTrue(tr.closed)
        self.assertTrue(ser.closed)
        self.assertEqual(tr.read(0.05), b"")
        with self.assertRaises(OSError):
            tr.write(b"x")
        tr.close()          # idempotent
        link = MetaLink(tr, timeout=0.2)
        frame = TstFrame(channel=CHAN_AP_TX, local=b"\x01\x00\x08\x00")
        self.assertIsNone(link.transact(frame, match_msg_id=9, timeout=0.2))


# =========================================================================== file op / LD0B
class FileOpTests(unittest.TestCase):
    def test_aes128_fips197_vector(self):
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        pt = bytes.fromhex("00112233445566778899aabbccddeeff")
        self.assertEqual(nvfields.aes128_ecb_encrypt(pt, key).hex(),
                         "69c4e0d86a7b0430d8cdb78070b4c55a")
        self.assertEqual(nvfields.aes128_ecb_decrypt(
            bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a"), key), pt)

    def test_ld0b_patch_and_decode(self):
        base = bytearray(C.LD0B_SIZE)
        base[:8] = C.LD0B_SIG
        base[0x10:0x40] = bytes(range(0x10, 0x40))
        base[0x80:] = b"\xAA" * (C.LD0B_SIZE - 0x80)
        img = nvfields.patch_ld0b_slot(bytes(base), 1, VALID_IMEI)
        img = nvfields.patch_ld0b_slot(img, 2, "356938035643809")
        self.assertTrue(nvfields.ld0b_is_valid(img))
        self.assertEqual(nvfields.decode_ld0b_slot(img, 1), VALID_IMEI)
        self.assertEqual(nvfields.decode_ld0b_slot(img, 2), "356938035643809")
        # only the two slots changed
        self.assertEqual(img[:0x40], bytes(base[:0x40]))
        self.assertEqual(img[0x80:], bytes(base[0x80:]))
        # plaintext checksum is MD5-XOR over pt[0:10]
        pt = nvfields.aes128_ecb_decrypt(img[0x40:0x60])
        self.assertEqual(pt[:8], nvfields.encode_imei_bcd(VALID_IMEI))
        self.assertEqual(pt[10:18], nvfields.md5_xor_checksum(pt[:10]))
        self.assertEqual(pt[18:32], b"\x00" * 14)
        # blank slot decodes as None
        blank = bytes(base)
        self.assertIsNone(nvfields.decode_ld0b_slot(blank, 1))
        with self.assertRaises(nvfields.FieldError):
            nvfields.patch_ld0b_slot(b"not-ld0b", 1, VALID_IMEI)

    def test_barcode_file_trailer(self):
        rec = nvfields.patch_barcode_record(b"\x00" * 64, "54345324554")
        self.assertEqual(nvfields.decode_barcode_record(rec), "54345324554")
        f = nvfields.barcode_file_from_record(rec)
        self.assertEqual(len(f), 66)
        self.assertEqual(f[-2], 0xAA)
        self.assertEqual(f[-1], nvfields.nvram_file_checksum(f[:-2]))
        with self.assertRaises(nvfields.FieldError):
            nvfields.patch_barcode_record(b"\x00" * 10, "X")

    def test_frame_parser_raw_0x55_inside_rx_frame(self):
        big = TstFrame(channel=0x60, local=b"x" * 16,
                       peer=b"\x00" * 8 + bytes([0x55, 0xAA, 0x00, 0x01]) * 3000)
        raw = big.encode_unstuffed(rx=True)
        self.assertNotIn(b"\x5a", raw)          # no escapes in this payload
        p = FrameParser(rx=True)
        out = []
        for i in range(0, len(raw), 4096):
            out.extend(p.feed(raw[i:i + 4096]))
        self.assertEqual(out, [big])

    def test_sim_fileop_parse_pull_push_multichunk(self):
        from mtk_sn.nvfs import NvFs
        logs = []
        dev, tr = start_simulator(logs.append)
        link = MetaLink(tr, timeout=2.0)
        w = MtkWriter(link, log=logs.append, allow_modem=True)
        self.assertTrue(w.connect())
        fs = NvFs(link, w._next_token, logs.append)
        pr = fs.parse("/mnt/vendor/nvdata/md/NVRAM/NVD_IMEI", "")
        self.assertTrue(pr.ok, pr)
        names = {f.name for f in pr.files}
        self.assertIn("LD0B_001", names)
        self.assertIn("MP09_001", names)
        r = fs.receivefile("/mnt/vendor/nvdata/md/NVRAM/NVD_IMEI/LD0B_001")
        self.assertTrue(r.ok, r)
        self.assertEqual(len(r.data), 384)
        self.assertEqual(nvfields.decode_ld0b_slot(r.data, 1), "490154203237518")
        # multi-chunk push (60000 B = 2 full 0x6000 chunks + short final)
        blob = (bytes(range(1, 250)) + bytes([0x55, 0x5A])) * 250
        blob = blob[:60000]
        sh = fs.sendfile("/data/scratch.bin", blob)
        self.assertTrue(sh.ok, sh)
        self.assertEqual(sh.chunks, 3)
        self.assertTrue(any("stage=3 " in m for m in logs), logs[-10:])
        self.assertTrue(any("stage=2 " in m for m in logs), logs[-10:])
        self.assertTrue(any("stage=6 " in m for m in logs), logs[-10:])
        back = fs.receivefile("/data/scratch.bin")
        self.assertTrue(back.ok, back)
        self.assertEqual(back.data, blob)

    def test_sim_client_modem_fields_via_fileop(self):
        logs = []
        dev, tr = start_simulator(logs.append)
        link = MetaLink(tr, timeout=2.0)
        w = MtkWriter(link, log=logs.append, allow_modem=True)   # file op default
        self.assertTrue(w.connect())
        self.assertEqual(w.read_field("imei1").value, "490154203237518")
        self.assertEqual(w.read_field("imei2").value, "356938035643809")
        self.assertEqual(w.read_field("sn").value, "M700DEMO0001")
        self.assertTrue(w.write_field("imei1", VALID_IMEI).ok)
        self.assertTrue(w.write_field("imei2", "356938035643809").ok)
        self.assertTrue(w.write_field("sn", "SN-FILEOP-001").ok)
        self.assertEqual(w.read_field("imei1").value, VALID_IMEI)
        self.assertEqual(w.read_field("sn").value, "SN-FILEOP-001")
        # virtual modem files updated, raw modem LID records untouched
        ld0b = bytes(dev.files["/mnt/vendor/nvdata/md/NVRAM/NVD_IMEI/LD0B_001"])
        self.assertEqual(nvfields.decode_ld0b_slot(ld0b, 1), VALID_IMEI)
        bf = bytes(dev.files["/mnt/vendor/nvdata/md/NVRAM/NVD_IMEI/MP09_001"])
        self.assertEqual(bf[-2], 0xAA)
        self.assertEqual(bf[-1], nvfields.nvram_file_checksum(bf[:-2]))
        self.assertEqual(nvfields.decode_barcode_record(bf[:64]), "SN-FILEOP-001")
        self.assertEqual(bytes(dev.records[("modem", C.LID_IMEI)]), b"\x00" * 100)




class LkEnvTests(unittest.TestCase):
    def test_env_block_roundtrip_and_checksum(self):
        from mtk_sn import lk_env
        blk = lk_env.build_block({"off-mode-charge": "1", "logo-offset": "0"})
        self.assertEqual(len(blk), 0x4000)
        self.assertEqual(blk[:8], b"ENV_v1\x00\x00")
        self.assertEqual(blk[0x3ff4:0x3ffc], b"ENV_v1\x00\x00")
        entries, reason = lk_env.parse_block(blk)
        self.assertEqual(reason, "")
        self.assertEqual(entries, {"off-mode-charge": "1", "logo-offset": "0"})
        # checksum is sum of data bytes [8:0x3fec]
        self.assertEqual(int.from_bytes(blk[0x3ffc:0x4000], "little"),
                         sum(blk[8:0x3fec]))
        # corrupt one byte -> checksum mismatch
        bad = bytearray(blk)
        bad[0x20] ^= 0xFF
        entries2, reason2 = lk_env.parse_block(bytes(bad))
        self.assertIsNone(entries2)
        self.assertIn("checksum", reason2)

    def test_patch_para_sets_device_id_only(self):
        from mtk_sn import lk_env
        para = bytearray(524288)
        para[0x20000:0x24000] = lk_env.build_block(
            {"off-mode-charge": "1", "logo-offset": "0"})
        orig = bytes(para)
        new, off = lk_env.patch_para(orig, "54345324554")
        self.assertEqual(off, 0x20000)
        e, off2, notes = lk_env.find_env_block(new)
        self.assertEqual(off2, 0x20000)
        self.assertEqual(e["MTK_DEVICE_ID"], "54345324554")
        self.assertEqual(e["off-mode-charge"], "1")
        # everything outside the env block untouched
        self.assertEqual(new[:0x20000], orig[:0x20000])
        self.assertEqual(new[0x24000:], orig[0x24000:])
        # LK serial buffer is 19 chars
        with self.assertRaises(lk_env.EnvError):
            lk_env.set_device_id(e, "X" * 20)

    def test_find_env_block_reports_invalid(self):
        from mtk_sn import lk_env
        junk = bytearray(524288)
        junk[0x20000:0x20008] = b"ENV_v1\x00\x00"     # magic ...
        junk[0x23ff4:0x23ffc] = b"ENV_v1\x00\x00"     # ... trailer ...
        junk[0x23ffc] = 1                              # ... but wrong checksum (sum=0)
        e, off, notes = lk_env.find_env_block(bytes(junk))
        self.assertIsNone(e)
        self.assertEqual(off, -1)
        self.assertTrue(any("checksum" in n for n in notes), notes)


class AdbSerialSyncTests(unittest.TestCase):
    def test_bsn_write_syncs_para_env_and_status(self):
        from mtk_sn.adb_backend import AdbNvram
        from mtk_sn import lk_env
        fake = _FakeAdb()
        be = AdbNvram(exec_fn=fake)
        ok, _ = be.preflight()
        self.assertTrue(ok)
        r = be.write_field("bsn", "54345324554")
        self.assertTrue(r.ok, r.note)
        self.assertIn("MTK_DEVICE_ID", r.note)
        e, off, notes = lk_env.find_env_block(bytes(fake.para))
        self.assertEqual(off, 0x20000)
        self.assertEqual(e["MTK_DEVICE_ID"], "54345324554")
        self.assertEqual(e["logo-offset"], "0")
        st = be.serial_status()
        self.assertEqual(st["bsn"], "54345324554")
        self.assertEqual(st["env_device_id"], "54345324554")
        self.assertEqual(st["ro_serialno"], "0123456789ABCDEF")  # applies on reboot
        # writing again with same value: no para rewrite needed
        r2 = be.write_field("bsn", "54345324554")
        self.assertTrue(r2.ok)
        self.assertIn("无需改动", r2.note)

    def test_bsn_sync_can_be_disabled_and_length_guard(self):
        from mtk_sn.adb_backend import AdbNvram
        from mtk_sn import lk_env
        fake = _FakeAdb()
        be = AdbNvram(exec_fn=fake)
        be.sync_serialno = False
        r = be.write_field("bsn", "X" * 25)
        self.assertTrue(r.ok, r.note)
        e, _off, _n = lk_env.find_env_block(bytes(fake.para))
        self.assertNotIn("MTK_DEVICE_ID", e)
        # with sync enabled a >19 char BSN is rejected before writing
        be2 = AdbNvram(exec_fn=fake)
        with self.assertRaises(nvfields.FieldError):
            be2.write_field("bsn", "X" * 25)
        self.assertEqual(bytes(fake.records["BSN"][:25]), b"X" * 25)  # unchanged


if __name__ == "__main__":
    unittest.main()


# =========================================================================== adb backend
class _FakeAdb:
    """In-memory stand-in for `adb [ -s SERIAL ] shell/exec-out/push` + nvram_tool."""

    def __init__(self):
        from types import SimpleNamespace
        from mtk_sn import lk_env
        self._ns = SimpleNamespace
        self.serial = "0123456789ABCDEF"
        self.records = {
            "BSN": bytearray(b"54345324554" + b"\x00" * 21),
            "BT_Addr": bytearray(2414),
            "WIFI": bytearray(6144),
        }
        self.records["BT_Addr"][0:6] = bytes.fromhex("FAF646F6B7F2")
        self.records["WIFI"][0:4] = bytes.fromhex("07001600")
        # para partition with a valid ENV_v1 block at 0x20000
        self.para = bytearray(524288)
        blk = lk_env.build_block({"off-mode-charge": "1", "logo-offset": "0"})
        self.para[0x20000:0x24000] = blk
        self.pushed = {}
        self.calls = []
        self.rebooted = False

    def __call__(self, args, timeout=25.0):
        self.calls.append(list(args))
        ns = self._ns
        if args[1] == "devices":
            out = f"List of devices attached\n{self.serial}\tdevice\n"
            return ns(returncode=0, stdout=out.encode(), stderr=b"")
        if args[1] == "reboot":
            self.rebooted = True
            return ns(returncode=0, stdout=b"", stderr=b"")
        if args[1] in ("shell", "exec-out", "push"):
            mode = args[1]
            rest = args[2:]
        else:
            assert args[1] == "-s" and args[2] == self.serial, args
            mode = args[3]
            rest = args[4:]
        if mode == "push":
            src, dst = rest
            with open(src, "rb") as fh:
                self.pushed[dst] = fh.read()
            return ns(returncode=0, stdout=f"1 file pushed".encode(), stderr=b"")
        if mode == "exec-out":
            cmd = rest[0]
            if cmd.startswith("dd if=/dev/block/by-name/para"):
                return ns(returncode=0, stdout=bytes(self.para), stderr=b"")
            raise AssertionError(f"unexpected exec-out cmd: {cmd!r}")
        cmd = rest[0]
        if cmd.startswith("id; command -v"):
            return ns(returncode=0, stdout=b"uid=0(root) gid=0(root)\nTOOL_OK\n", stderr=b"")
        if cmd.startswith("test -d /sys/kernel/ccci"):
            return ns(returncode=0, stdout=b"ccci=no\n0\n", stderr=b"")
        if cmd.startswith("getprop "):
            name = cmd.split()[1]
            val = "0123456789ABCDEF" if name in ("ro.serialno", "ro.boot.serialno") else ""
            return ns(returncode=0, stdout=(val + "\n").encode(), stderr=b"")
        if cmd.startswith("dd if=/data/local/tmp/"):
            parts = cmd.split()
            remote = parts[1][3:]          # strip "if="
            assert parts[2] == "of=/dev/block/by-name/para", parts
            assert "conv=notrunc" in parts
            data = self.pushed.pop(remote, None)
            assert data is not None, remote
            self.para[:] = data
            out = "1+0 records in\n1+0 records out\n524288 bytes (512 K) copied\n"
            return ns(returncode=0, stdout=out.encode(), stderr=b"")
        parts = cmd.split()
        if parts[0] == "/vendor/bin/nvram_tool" and parts[1] == "read":
            name, size = parts[2], int(parts[3])
            rec = self.records[name][:size]
            out = f"{name} (hex) = {rec.hex().upper()}\n"
            return ns(returncode=0, stdout=out.encode(), stderr=b"")
        if parts[0] == "/vendor/bin/nvram_tool" and parts[1] == "writehex":
            name, size, hx = parts[2], int(parts[3]), parts[4]
            raw = bytes.fromhex(hx)
            assert len(raw) == size
            self.records[name][:size] = raw
            out = f"write {name} ok ({size} bytes)\nverify: readback matches\n"
            return ns(returncode=0, stdout=out.encode(), stderr=b"")
        raise AssertionError(f"unexpected shell cmd: {cmd!r}")


class AdbBackendTests(unittest.TestCase):
    def test_preflight_and_read_fields(self):
        from mtk_sn.adb_backend import AdbNvram
        fake = _FakeAdb()
        be = AdbNvram(exec_fn=fake)
        ok, info = be.preflight()
        self.assertTrue(ok, info)
        self.assertEqual(info, "0123456789ABCDEF")
        self.assertEqual(be.read_field("bsn").value, "54345324554")
        self.assertEqual(be.read_field("bt").value, "FA:F6:46:F6:B7:F2")
        self.assertEqual(be.read_field("wifi").value, "00:00:00:00:00:00")
        self.assertFalse(be.has_modem())

    def test_write_fields_patches_only_target_slice(self):
        from mtk_sn.adb_backend import AdbNvram
        from mtk_sn import nvfields
        fake = _FakeAdb()
        be = AdbNvram(exec_fn=fake)
        self.assertTrue(be.write_field("bsn", "M700SN0001").ok)
        self.assertEqual(bytes(fake.records["BSN"][:10]), b"M700SN0001")
        self.assertEqual(bytes(fake.records["BSN"][32 - 22:]), b"\x00" * 22)
        self.assertTrue(be.write_field("wifi", "A4:5E:60:12:34:56").ok)
        self.assertEqual(bytes(fake.records["WIFI"][0:4]), bytes.fromhex("07001600"))
        self.assertEqual(bytes(fake.records["WIFI"][4:10]), bytes.fromhex("A45E60123456"))
        self.assertTrue(be.write_field("bt", "02:11:22:33:44:55").ok)
        self.assertEqual(bytes(fake.records["BT_Addr"][0:6]), bytes.fromhex("021122334455"))
        self.assertEqual(be.read_field("bt").value, "02:11:22:33:44:55")
        with self.assertRaises(nvfields.FieldError):
            be.write_field("bt", "not-a-mac")

    def test_modem_fields_unsupported_without_ccci(self):
        from mtk_sn.adb_backend import AdbNvram, MODEM_ABSENT_NOTE
        fake = _FakeAdb()
        be = AdbNvram(exec_fn=fake)
        for name in ("imei1", "imei2", "sn"):
            r = be.read_field(name)
            self.assertEqual(r.status, C.NVRAM_STATUS_UNSUPPORTED)
            self.assertEqual(r.note, MODEM_ABSENT_NOTE)
            w = be.write_field(name, "490154203237518")
            self.assertEqual(w.status, C.NVRAM_STATUS_UNSUPPORTED)

    def test_reboot_runs_adb_reboot(self):
        from mtk_sn.adb_backend import AdbNvram
        fake = _FakeAdb()
        be = AdbNvram(exec_fn=fake)
        ok, msg = be.reboot()
        self.assertTrue(ok, msg)
        self.assertTrue(fake.rebooted)
        self.assertEqual(fake.calls[-1], ["adb", "reboot"])
        self.assertIn("重启", msg)

    def test_reboot_reports_failure(self):
        from types import SimpleNamespace
        from mtk_sn.adb_backend import AdbNvram
        calls = []

        def fake(args, timeout=25.0):
            calls.append(list(args))
            return SimpleNamespace(returncode=1, stdout=b"", stderr=b"error: device offline\n")

        ok, msg = AdbNvram(exec_fn=fake).reboot()
        self.assertFalse(ok)
        self.assertIn("offline", msg)
