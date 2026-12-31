#!/usr/bin/env python3
"""mtk_sn_cli - command line front-end for the MTK SN Writer replica.

Examples
--------
  python mtk_sn_cli.py ports
  python mtk_sn_cli.py demo
  python mtk_sn_cli.py --sim read imei1 sn bt
  python mtk_sn_cli.py --sim write imei1=490154203237518 bt=02:11:22:33:44:55
  python mtk_sn_cli.py --port COM5 --lid-map lid_map.json read
  python mtk_sn_cli.py --port COM3 boot-meta

Exit codes: 0 = all operations ok, 1 = an operation failed / device error,
2 = usage or connection error.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from typing import Callable, Dict, List, Optional, Tuple

from mtk_sn import constants as C
from mtk_sn import nvfields, ports
from mtk_sn.bootmeta import (HandshakeError, PreloaderMetaHandshake, SlaRequired,
                             wait_for_meta_port, MODE_META, MODE_EMETA, MODE_FACT, MODE_ATE)
from mtk_sn.adb_backend import AdbNvram
from mtk_sn.client import MtkWriter
from mtk_sn.nvfs import ModemStore, NvFs
from mtk_sn.simulator import start_simulator
from mtk_sn.transport import MetaLink, SerialTransport
from mtk_sn.tstframe import FrameParser

ALL_FIELDS = ["bt", "wifi", "bsn", "imei1", "imei2", "sn"]


# --------------------------------------------------------------------------- utils
def make_logger(args) -> Callable[[str], None]:
    fh = open(args.log_file, "a", encoding="utf-8") if getattr(args, "log_file", None) else None

    def log(msg: str) -> None:
        line = time.strftime("[%H:%M:%S] ") + msg
        print(line, flush=True)
        if fh:
            fh.write(line + "\n")
            fh.flush()
    return log


def load_lid_map(path: Optional[str]) -> Optional[Dict[str, int]]:
    if not path:
        return None
    with open(path, "r", encoding="utf-8") as fh:
        raw = json.load(fh)
    if not isinstance(raw, dict):
        raise ValueError("lid map must be a JSON object {lid_name: number}")
    out: Dict[str, int] = {}
    for k, v in raw.items():
        if k in ("_comment", "comment"):
            continue
        if isinstance(v, bool) or not isinstance(v, int) or not (0 <= v <= 0xFFFF):
            raise ValueError(f"bad numeric LID for {k!r}: {v!r}")
        out[k] = v
    return out


def decode_status_name(status: int) -> str:
    return {
        C.NVRAM_STATUS_OK: "OK",
        C.NVRAM_STATUS_FAIL: "DEVICE_FAIL",
        C.NVRAM_STATUS_TIMEOUT: "TIMEOUT",
        C.NVRAM_STATUS_READBACK_MISMATCH: "READBACK_MISMATCH",
        C.NVRAM_STATUS_UNSUPPORTED: "MODEM_DOMAIN_UNREACHABLE",
        C.NVRAM_STATUS_RECORD_INVALID: "RECORD_INVALID",
    }.get(status, f"ERR_{status}")


def open_writer(args, log) -> Tuple[MetaLink, MtkWriter, Optional[object]]:
    lid_map = load_lid_map(args.lid_map)
    if args.sim:
        dev, tr = start_simulator(log)
        if lid_map:
            dev.set_lid_numbers(lid_map)
        link = MetaLink(tr, log, timeout=args.timeout, trace=args.trace)
        writer = MtkWriter(link, lid_numbers=lid_map or C.LID_NUMBERS, log=log,
                           allow_modem=True, fs_peer_hdr=not getattr(args, "no_peer_hdr", False))
        return link, writer, dev
    if not args.port:
        raise SystemExit("error: 需要 --port COMx 或 --sim（模拟器）")
    tr = SerialTransport(args.port, baudrate=args.baud)
    link = MetaLink(tr, log, timeout=args.timeout, trace=args.trace)
    if lid_map is None:
        lid_map = C.AP_LID_NUMBERS
        log("使用内置 AP LID 映射: BT=1, WIFI=55, WIFI_CUSTOM=56, PRODUCT_INFO=61, BSN=78")
    writer = MtkWriter(link, lid_numbers=lid_map, log=log, allow_modem=False,
                       use_file_op=not args.no_file_op)
    return link, writer, None


# --------------------------------------------------------------------------- commands
def cmd_ports(args, log) -> int:
    filters = ports.read_ini_filters(args.ini) if args.ini else None
    rows = ports.classify_ports(filters=filters)
    if not rows:
        print("未发现任何串口")
        return 0
    print(f"{'COM':<8} {'ROLES':<22} {'VID:PID:MI':<16} HWID / DESC")
    for r in rows:
        p = r["port"]
        vp = ":".join(x for x in (p.vid, p.pid, p.mi) if x) or "-"
        roles = ",".join(r["roles"]) or "-"
        print(f"{p.com:<8} {roles:<22} {vp:<16} {p.hwid}  {p.desc}")
    return 0


def _open_adb(args, log):
    be = AdbNvram(serial=getattr(args, "serial", None), log=log)
    if getattr(args, "no_sync_serialno", False):
        be.sync_serialno = False
    ok, info = be.preflight()
    if not ok:
        log(f"adb 预检失败: {info}")
        return None
    log(f"adb 设备: {info}")
    return be


def _adb_read(args, log) -> int:
    be = _open_adb(args, log)
    if be is None:
        return 1
    fields = args.fields or ALL_FIELDS
    bad = 0
    for name in fields:
        if name not in C.FIELD_TARGETS:
            log(f"未知字段 {name}，可选: {', '.join(ALL_FIELDS)}")
            return 2
        r = be.read_field(name)
        if r.status == C.NVRAM_STATUS_UNSUPPORTED:
            print(f"{name:<6} - {r.note}")
            continue
        if r.ok:
            raw_hex = r.raw[:32].hex(" ").upper()
            more = f" ... (+{len(r.raw) - 32} B)" if len(r.raw) > 32 else ""
            print(f"{name:<6} = {r.value:<20} raw[{len(r.raw)}]={raw_hex}{more}")
        else:
            print(f"{name:<6} ! status={decode_status_name(r.status)}"
                  + (f"  ({r.note})" if r.note else ""))
            bad += 1
    try:
        st = be.serial_status()
        ro, boot = st.get("ro_serialno", ""), st.get("boot_serialno", "")
        env, bsn = st.get("env_device_id", ""), st.get("bsn", "")
        if ro and bsn and ro == bsn:
            verdict = "OK"
        elif env and env == bsn:
            verdict = "PENDING REBOOT (para env 已同步，重启后 ro.serialno 生效)"
        else:
            verdict = "MISMATCH (write bsn=<值> 会同时同步 para env MTK_DEVICE_ID)"
        print(f"serialno: ro.serialno={ro or '-'}  ro.boot.serialno={boot or '-'}  "
              f"para.MTK_DEVICE_ID={env or '-'}  bsn={bsn or '-'}  [{verdict}]")
    except Exception as exc:  # noqa: BLE001
        log(f"serialno 状态读取失败: {exc}")
    return 0 if bad == 0 else 1


def _adb_write(args, pairs, log) -> int:
    be = _open_adb(args, log)
    if be is None:
        return 1
    failed = 0
    for name, value in pairs:
        try:
            res = be.write_field(name, value)
        except nvfields.FieldError as exc:
            log(f"{name}: 非法值 {value!r}: {exc}")
            failed += 1
            continue
        if res.ok:
            extra = f"；{res.note}" if res.note else ""
            log(f"{name}: adb write+readback OK ({value}){extra}")
        else:
            log(f"{name}: FAILED status={decode_status_name(res.status)}"
                + (f" ({res.note})" if res.note else ""))
            failed += 1
    return 0 if failed == 0 else 1


def cmd_read(args, log) -> int:
    if getattr(args, "adb", False):
        return _adb_read(args, log)
    link, writer, _ = open_writer(args, log)
    try:
        if not writer.connect():
            log("connect 失败：设备未应答（确认端口是 META 口并且设备已进入 META 模式）")
            return 1
        fields = args.fields or ALL_FIELDS
        bad = 0
        for name in fields:
            if name not in C.FIELD_TARGETS:
                log(f"未知字段 {name}，可选: {', '.join(ALL_FIELDS)}")
                return 2
            r = writer.read_field(name)
            if r.status == C.NVRAM_STATUS_UNSUPPORTED:
                print(f"{name:<6} - {r.note}")
                continue
            if r.ok:
                raw_hex = r.raw[:32].hex(" ").upper()
                more = f" ... (+{len(r.raw) - 32} B)" if len(r.raw) > 32 else ""
                print(f"{name:<6} = {r.value:<20} raw[{len(r.raw)}]={raw_hex}{more}")
            else:
                print(f"{name:<6} ! status={decode_status_name(r.status)}"
                      + (f"  ({r.note})" if r.note else ""))
                bad += 1
        return 0 if bad == 0 else 1
    finally:
        link.close()


def cmd_write(args, log) -> int:
    pairs: List[Tuple[str, str]] = []
    for item in args.assign:
        name, sep, value = item.partition("=")
        name = name.strip().lower()
        if not sep or name not in C.FIELD_TARGETS:
            log(f"参数格式错误 {item!r}，应为 FIELD=VALUE，FIELD ∈ {', '.join(ALL_FIELDS)}")
            return 2
        pairs.append((name, value.strip()))

    if getattr(args, "adb", False):
        return _adb_write(args, pairs, log)

    link, writer, dev = open_writer(args, log)
    try:
        if not writer.connect():
            log("connect 失败：设备未应答")
            return 1
        failed = 0
        for name, value in pairs:
            try:
                res = writer.write_field(name, value)
            except nvfields.FieldError as exc:
                log(f"{name}: 非法值 {value!r}: {exc}")
                failed += 1
                continue
            if res.ok:
                log(f"{name}: write+readback OK ({value})")
            else:
                log(f"{name}: FAILED status={decode_status_name(res.status)}"
                    + (f" ({res.note})" if res.note else ""))
                failed += 1
        if failed:
            log("存在失败项，跳过 commit")
            return 1
        if args.no_commit:
            log("已跳过 commit (--no-commit)")
            return 0
        ok = writer.commit()
        return 0 if ok else 1
    finally:
        link.close()


def cmd_demo(args, log) -> int:
    """Offline end-to-end run against the built-in simulator."""
    log("=== demo: 模拟设备闭环（不访问任何串口） ===")
    dev, tr = start_simulator(log)
    link = MetaLink(tr, log, timeout=1.0)
    writer = MtkWriter(link, log=log, allow_modem=True)
    sample = {
        "bt": "02:11:22:33:44:55",
        "wifi": "A4:5E:60:12:34:56",
        "bsn": "54345324554",
        "imei1": "490154203237518",
        "imei2": "356938035643809",
        "sn": "M700DEMO0001",
    }
    if not writer.connect():
        log("connect 失败")
        return 1
    rc = 0
    for name, value in sample.items():
        res = writer.write_field(name, value)
        rb = writer.read_field(name)
        ok = res.ok and rb.ok and rb.value == value
        log(f"{name:<6} write={'OK' if res.ok else decode_status_name(res.status):<12} "
            f"read={rb.value!r:<22} {'PASS' if ok else 'FAIL'}")
        if not ok:
            rc = 1
    if not writer.commit():
        rc = 1
    return rc


def cmd_file(args, log) -> int:
    """Raw AP FILE_OPERATION access: parse / pull / push / discover."""
    link, writer, _ = open_writer(args, log)
    try:
        if not writer.connect():
            log("connect 失败：设备未应答（确认端口是 META 口并且设备已进入 META 模式）")
            return 1
        fs = NvFs(link, writer._next_token, log, peer_hdr=not args.no_peer_hdr)
        store = ModemStore(fs, log)
        act = args.file_action
        if act in ("parse", "pull") and not args.path:
            log(f"file {act} 需要设备路径")
            return 2
        if act == "push" and (not args.path or not args.local):
            log("file push 需要 <设备路径> <本地文件>")
            return 2
        if act == "parse":
            pr = fs.parse(args.path, args.substr or "")
            if not pr.ok:
                log(f"parse {args.path!r}: FAILED status={pr.status} {pr.note}")
                return 1
            print(f"parse {args.path!r} substr={args.substr or ''!r}: {len(pr.files)} file(s)")
            for i, f in enumerate(pr.files):
                kind = {C.FT_FILE_TYPE_FILE: "FILE", C.FT_FILE_TYPE_FOLDER: "DIR"}.get(
                    f.file_type, f"T{f.file_type}")
                print(f"  [{i}] {kind} size={f.size} name={f.name}")
            return 0
        if act == "pull":
            r = fs.receivefile(args.path, timeout=args.timeout)
            if not r.ok:
                log(f"pull {args.path!r}: FAILED status={r.status} {r.note}")
                return 1
            out = args.local or os.path.basename(args.path)
            with open(out, "wb") as fh:
                fh.write(r.data)
            log(f"pull {args.path!r}: {len(r.data)} B -> {out}")
            return 0
        if act == "push":
            data = open(args.local, "rb").read()
            pr = fs.sendfile(args.path, data, timeout=args.timeout)
            if not pr.ok:
                log(f"push {args.path!r}: FAILED status={pr.status} "
                    f"send_result={pr.send_result} chunks={pr.chunks} {pr.note}")
                return 1
            rb = fs.receivefile(args.path, timeout=args.timeout)
            ok = rb.ok and rb.data == data
            log(f"push {args.path!r}: sent {len(data)} B in {pr.chunks} chunk(s); "
                f"readback {'MATCH' if ok else 'MISMATCH'} ({len(rb.data)} B)")
            return 0 if ok else 1
        if act == "discover":
            rep = store.discover(timeout=args.timeout)
            for d, entries in rep.items():
                if "error" in entries:
                    print(f"{d}: {entries['error']}")
                    continue
                print(f"{d}: {len(entries)} entr{'y' if len(entries) == 1 else 'ies'}")
                for name, meta in sorted(entries.items()):
                    print(f"    {name:<28} {meta.get('kind','?'):<10} {meta.get('size','')}")
            return 0
        log(f"未知 file 动作 {act}")
        return 2
    finally:
        link.close()


def cmd_boot_meta(args, log) -> int:
    if not args.port:
        log("需要 --port（preloader 串口）")
        return 2
    tr = SerialTransport(args.port, baudrate=args.baud)
    try:
        hs = PreloaderMetaHandshake(tr, mode=args.mode.encode("ascii"), timeout=args.timeout, log=log)
        try:
            token = hs.run()
        except SlaRequired as exc:
            log(f"SLA 校验设备：{exc}")
            return 1
        except HandshakeError as exc:
            log(f"握手失败: {exc}")
            return 1
        log(f"握手完成，设备应答 {token.decode('ascii', 'replace')}")
    finally:
        tr.close()
    if token in (b"ATEMATEM", b"ATEMATEX"):
        log(f"等待 META 端口重新枚举（最长 {args.wait:.0f}s）…")
        info = wait_for_meta_port(timeout=args.wait, exclude=args.port, log=log)
        if info is None:
            log("未检测到 META 端口；请手动确认设备状态后用 --port 指定")
            return 1
        print(f"META_PORT={info.com}")
    return 0


def cmd_probe(args, log) -> int:
    """Read-only port probe: open the COM port, listen, classify what is seen.

    Nothing is transmitted, so the attached device state cannot change.
    """
    if not args.port:
        log("需要 --port COMx")
        return 2
    rows = {r["port"].com: r for r in ports.classify_ports()}
    info = rows.get(args.port.upper())
    if info:
        p = info["port"]
        log(f"port {p.com}: {p.desc} | {p.hwid} | roles={','.join(info['roles']) or '-'}")
    else:
        log(f"port {args.port.upper()}: 不在当前枚举列表中")
    link = MetaLink(SerialTransport(args.port, baudrate=args.baud), log, timeout=0.2, trace=False)
    got = bytearray()
    deadline = time.time() + args.duration
    try:
        while time.time() < deadline:
            chunk = link.transport.read(min(0.2, max(0.01, deadline - time.time())))
            if chunk:
                got.extend(chunk)
                if len(got) > 4096:
                    break
    finally:
        link.close()
    if not got:
        log(f"{args.port}: 打开成功，{args.duration:.1f}s 内无主动上报数据（BROM/META 端口在收到主机请求前通常保持静默）")
        return 0
    log(f"{args.port}: 收到 {len(got)} 字节: {got[:64].hex(' ').upper()}")
    if b"READY" in got:
        log("检测到 READY：设备处于 preloader META 握手等待态（可用 boot-meta 继续）")
    frames = []
    parser = FrameParser()
    frames.extend(parser.feed(bytes(got)))
    if frames:
        log(f"解析到 {len(frames)} 个 TstFrame 帧（kernel META 端口）")
        for f in frames[:5]:
            tok = f.local[0] | (f.local[1] << 8) if len(f.local) >= 2 else -1
            mid = f.local[2] | (f.local[3] << 8) if len(f.local) >= 4 else -1
            log(f"  frame ch=0x{f.channel:02X} local={len(f.local)} peer={len(f.peer)} "
                f"tok={tok} id={mid}")
    return 0


def cmd_catch(args, log) -> int:
    """Catch the flash-and-vanish preloader port, handshake, wait for META port."""
    from mtk_sn.catcher import catch_preloader
    log(f"=== 捕获 preloader 端口（0E8D:2000）：设备关机，用 USB 线直接插电脑；最长等 {args.catch_timeout:.0f}s ===")
    res = catch_preloader(timeout=args.catch_timeout, baud=args.baud,
                          kernel_wait=args.kernel_wait,
                          do_handshake=not args.no_handshake,
                          capture_dir=args.capture_dir, log=log)
    if res.capture_path:
        log(f"抓包已保存: {res.capture_path}")
    if args.no_handshake:
        return 0 if res.com else 1
    if res.token is not None:
        log(f"最终 token: {res.token.decode('ascii', 'replace')}")
    if res.kernel_port is not None:
        print(f"META_PORT={res.kernel_port.com}")
        log(f"META 端口: {res.kernel_port.com} ({res.kernel_port.hwid})；下一步: "
            f"python mtk_sn_cli.py --port {res.kernel_port.com} --lid-map lid_map.json read")
        return 0
    if res.error:
        log(f"失败: {res.error}")
        return 1
    log("未捕获到设备或未进入 META（见上方抓包/日志）")
    return 1


# --------------------------------------------------------------------------- main
def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="mtk_sn_cli", description="MTK SN Writer 原始协议复刻工具（META TstFrame + FT NVRAM）")
    ap.add_argument("--sim", action="store_true", help="使用内置模拟设备，不访问串口")
    ap.add_argument("--adb", action="store_true",
                    help="通过 adb root 读写 AP NVRAM 文件（nvram_tool，不需要 META 模式）")
    ap.add_argument("--no-sync-serialno", action="store_true",
                    help="--adb 写 bsn 时不同步 para env MTK_DEVICE_ID（默认同步，重启后 ro.serialno=BSN）")
    ap.add_argument("--serial", help="adb 设备序列号（多设备时指定；默认自动选择唯一在线设备）")
    ap.add_argument("--port", help="串口号，例如 COM5")
    ap.add_argument("--baud", type=int, default=115200, help="串口波特率（默认 115200）")
    ap.add_argument("--timeout", type=float, default=5.0, help="命令应答超时秒数（默认 5.0；6KB WIFI 记录约需 0.6s）")
    ap.add_argument("--trace", action="store_true", help="打印 TX/RX 原始帧十六进制")
    ap.add_argument("--log-file", help="日志追加写入文件")
    ap.add_argument("--ini", help="SN_Setup.ini 路径（仅 ports 子命令使用）")
    ap.add_argument("--lid-map", help="JSON 文件：{LID 名称: 数字 file_idx}")
    ap.add_argument("--duration", type=float, default=2.0, help="probe 监听秒数（默认 2.0）")
    ap.add_argument("--no-peer-hdr", action="store_true", help=argparse.SUPPRESS)
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("ports", help="枚举串口并按 SN_Setup.ini 过滤器分类")
    sub.add_parser("probe", help="只读探测端口：打开并监听，不发送任何数据")
    p_read = sub.add_parser("read", help="读取字段（默认全部）")
    p_read.add_argument("fields", nargs="*", help=f"任选: {', '.join(ALL_FIELDS)}")
    p_write = sub.add_parser("write", help="写入字段并读回校验，成功后 commit")
    p_write.add_argument("assign", nargs="+", metavar="FIELD=VALUE")
    p_write.add_argument("--no-commit", action="store_true", help="写完不发送 clear-meta-flag")
    sub.add_parser("demo", help="模拟器闭环演示")
    p_boot = sub.add_parser("boot-meta", help="preloader 串口握手，让设备重启进入 META 模式")
    p_boot.add_argument("--mode", default="METAMETA", choices=["METAMETA", "ADVEMETA", "FACTFACT", "FACTORYM"])
    p_boot.add_argument("--wait", type=float, default=30.0, help="握手后等待 META 端口出现的秒数")
    p_catch = sub.add_parser("catch", help="热循环捕获一闪而过的 preloader 口(0E8D:2000)，握手进入 META 并等 kernel META 口")
    p_catch.add_argument("--catch-timeout", type=float, default=120.0, help="等待插入/端口出现的秒数（默认 120）")
    p_catch.add_argument("--kernel-wait", type=float, default=45.0, help="ATEMATEM 后等待 kernel META 口的秒数（默认 45）")
    p_catch.add_argument("--no-handshake", action="store_true", help="只监听并抓包，不发任何数据")
    p_catch.add_argument("--capture-dir", default="dumps", help="抓包输出目录（默认 dumps）")
    p_file = sub.add_parser("file", help="AP FILE_OPERATION 文件通道：parse/pull/push/discover")
    p_file.add_argument("file_action", choices=["parse", "pull", "push", "discover"])
    p_file.add_argument("path", nargs="?", help="设备路径（parse/pull/push）")
    p_file.add_argument("local", nargs="?", help="本地文件（pull 输出 / push 输入）")
    p_file.add_argument("--substr", help="parse 文件名子串过滤")
    p_file.add_argument("--no-peer-hdr", action="store_true", default=argparse.SUPPRESS,
                        help="SENDFILE 的 peer 数据不加 8 字节零头（默认加，按真机 CNF 习惯）")
    ap.add_argument("--no-file-op", action="store_true",
                    help="禁用 FILE_OPERATION modem 文件通道（IMEI/SN 将报 MODEM_DOMAIN_UNREACHABLE）")
    return ap


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    log = make_logger(args)
    handlers = {
        "ports": cmd_ports,
        "probe": cmd_probe,
        "read": cmd_read,
        "write": cmd_write,
        "demo": cmd_demo,
        "boot-meta": cmd_boot_meta,
        "catch": cmd_catch,
        "file": cmd_file,
    }
    try:
        return handlers[args.cmd](args, log)
    except (ValueError, KeyError) as exc:
        log(f"error: {exc}")
        return 2
    except OSError as exc:
        log(f"串口/文件错误: {exc}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
