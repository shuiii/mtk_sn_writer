#!/usr/bin/env python3
"""mtk_sn_gui - tkinter GUI for the MTK SN Writer replica.

Two tabs:

* "META 串口 / FT NVRAM" - classic SN Writer workflow on the META COM port:
  press "Start" -> the tool finds an already-online META port, or waits for
  the device (power off, plug USB; the preloader port 0E8D:2000 is caught,
  handshaken with METAMETA and the kernel META port is awaited) -> read /
  write identifiers (with read-back check) -> commit.
* "ADB NVRAM (root)" - the running device's AP NVRAM records written over
  plain ``adb`` (``/vendor/bin/nvram_tool``): bt / wifi / bsn.  Writing BSN
  also patches the LK env ``MTK_DEVICE_ID`` in the ``para`` partition so
  ``ro.serialno`` equals the BSN after the next reboot.  Also provides
  "重启设备" (adb reboot).
"""

from __future__ import annotations

import json
import queue
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk

from mtk_sn import bootmeta
from mtk_sn import constants as C
from mtk_sn import lk_env, ports
from mtk_sn.adb_backend import AdbNvram
from mtk_sn.bootmeta import PreloaderMetaHandshake
from mtk_sn.catcher import wait_preloader_port
from mtk_sn.client import MtkWriter
from mtk_sn.simulator import start_simulator
from mtk_sn.transport import MetaLink, SerialTransport

APP_TITLE = "MTK SN Writer (META / FT NVRAM / ADB)"
APP_VERSION = "1.3.0"

ABOUT_TEXT = (
    f"{APP_TITLE}\n"
    f"版本：v{APP_VERSION}\n"
    "\n"
    "作者：fly.fu@besnel.com\n"
    "版权：Copyright © 2026 besnel. All rights reserved.\n"
    "\n"
    "功能：\n"
    "  · META 串口：TstFrame + FT NVRAM 读写 BT / WiFi / BSN；\n"
    "    FT_FILE_OPERATION 文件通道读写 IMEI1 / IMEI2 / SN(Barcode)\n"
    "  · 串口「开始 / 停止」：自动检测任意 COM 号的 META 口，或捕获关机插 USB 时\n"
    "    闪现的 preloader 口 (VID_0E8D&PID_2000) 并握手进入 META；等待/连接中可随时停止\n"
    "  · ADB NVRAM (root)：adb + nvram_tool 读写 AP NVRAM；\n"
    "    写 BSN 时同步 para 分区 ENV_v1 的 MTK_DEVICE_ID（ro.serialno = BSN）\n"
    "  · 设备重启：adb reboot\n"
    "\n"
    "协议基准：MTK SN Writer V10.2104.0.0 / M700 (k6897v1_64)\n"
    "声明：仅供本人拥有或已获授权的设备使用。"
)

FIELDS = [
    ("bt", "BT MAC (AP LID 1)", 17),
    ("wifi", "WiFi MAC (AP LID 55, @4)", 17),
    ("bsn", "BSN (AP LID 78)", 32),
    ("imei1", "IMEI1 (LD0B_001 slot1)", 15),
    ("imei2", "IMEI2 (LD0B_001 slot2)", 15),
    ("sn", "SN / Barcode (MP09_001)", 16),
]

ADB_FIELDS = [
    ("bt", "BT MAC (BT_Addr)", 17),
    ("wifi", "WiFi MAC (WIFI @4)", 17),
    ("bsn", "BSN (BSN 文件 + para env)", 32),
]


class App:
    def __init__(self, root: tk.Tk):
        self.root = root
        root.title(APP_TITLE)
        root.geometry("940x840")
        root.minsize(900, 720)
        self._init_style()
        self.log_q: "queue.Queue[tuple[str, str]]" = queue.Queue()
        self.ui_q: "queue.Queue" = queue.Queue()     # callables run on the Tk thread
        self._tls = threading.local()
        self.link = None
        self.writer = None
        self.dev = None
        self.adb = None
        self.busy = False
        self._starting = False
        self._stop_evt = threading.Event()
        self._build()
        self.refresh_ports()
        self.root.after(100, self._drain_log)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    # ------------------------------------------------------------------ UI
    def _init_style(self):
        style = ttk.Style(self.root)
        if "vista" in style.theme_names():
            try:
                style.theme_use("vista")
            except Exception:
                pass
        style.configure("Title.TLabel", font=("Segoe UI", 13, "bold"), foreground="#1b2a3a")
        style.configure("Sub.TLabel", font=("Segoe UI", 9), foreground="#6b7785")
        style.configure("Hint.TLabel", font=("Segoe UI", 9), foreground="#6b7785")
        style.configure("Status.TLabel", font=("Segoe UI", 9), foreground="#0a7a4b")
        style.configure("Serial.TLabel", font=("Segoe UI", 9), foreground="#8a5a00")
        style.configure("Field.TLabel", font=("Segoe UI", 9))
        style.configure("Action.TButton", padding=(10, 4))
        style.configure("TNotebook.Tab", padding=(12, 5))

    def _build(self):
        header = ttk.Frame(self.root)
        header.pack(fill="x", padx=14, pady=(10, 0))
        left = ttk.Frame(header)
        left.pack(side="left", fill="x", expand=True)
        ttk.Label(left, text="MTK SN Writer", style="Title.TLabel").pack(anchor="w")
        ttk.Label(left, text="META TstFrame · FT NVRAM · FT_FILE_OPERATION · ADB NVRAM",
                  style="Sub.TLabel").pack(anchor="w", pady=(1, 0))
        ttk.Button(header, text="关于", width=8, style="Action.TButton",
                   command=self._on_about).pack(side="right", anchor="n", pady=(2, 0))
        ttk.Separator(self.root, orient="horizontal").pack(fill="x", padx=14, pady=(8, 2))

        self.nb = ttk.Notebook(self.root)
        self.nb.pack(fill="both", expand=True, padx=8, pady=(4, 8))
        self.tab_meta = ttk.Frame(self.nb)
        self.tab_adb = ttk.Frame(self.nb)
        self.nb.add(self.tab_meta, text="  META 串口 / FT NVRAM  ")
        self.nb.add(self.tab_adb, text="  ADB NVRAM (root) / ro.serialno  ")
        self.logboxes = {}
        self._build_meta_tab(self.tab_meta)
        self._build_adb_tab(self.tab_adb)
        self._on_mode()

    def _on_about(self):
        messagebox.showinfo("关于", ABOUT_TEXT, parent=self.root)

    def current_tab(self) -> str:
        try:
            return "adb" if str(self.nb.select()) == str(self.tab_adb) else "meta"
        except Exception:
            return "meta"

    # ---------------------------------------------------------- META tab UI
    def _build_meta_tab(self, parent):
        top = ttk.LabelFrame(parent, text=" 连接（点「开始」后自动寻找任意 COM 号的 META 口 / 等待设备进入 META） ",
                             padding=(12, 10))
        top.pack(fill="x", padx=10, pady=(10, 4))
        top.columnconfigure(4, weight=1)

        self.mode = tk.StringVar(value="serial")
        modebox = ttk.Frame(top)
        modebox.grid(row=0, column=0, columnspan=2, sticky="w", padx=(0, 12))
        ttk.Radiobutton(modebox, text="模拟器", variable=self.mode, value="sim",
                        command=self._on_mode).pack(side="left")
        ttk.Radiobutton(modebox, text="串口", variable=self.mode, value="serial",
                        command=self._on_mode).pack(side="left", padx=(10, 0))
        ttk.Label(top, text="串口").grid(row=0, column=2, sticky="w", padx=(0, 6))
        self.port_cb = ttk.Combobox(top, width=34, state="readonly")
        self.port_cb.grid(row=0, column=3, sticky="w")
        ttk.Button(top, text="刷新", width=7, style="Action.TButton",
                   command=self.refresh_ports).grid(row=0, column=4, sticky="w", padx=(8, 14))

        act = ttk.Frame(top)
        act.grid(row=0, column=5, rowspan=2, sticky="ne")
        self.start_btn = ttk.Button(act, text="▶ 开始 (Start)", width=16, style="Action.TButton",
                                    command=self._on_start)
        self.start_btn.grid(row=0, column=0, padx=(0, 6), pady=(0, 4), sticky="ew")
        self.stop_btn = ttk.Button(act, text="■ 停止 (Stop)", width=16, style="Action.TButton",
                                   command=self._on_stop, state="disabled")
        self.stop_btn.grid(row=0, column=1, pady=(0, 4), sticky="ew")
        self.meta_disc_btn = ttk.Button(act, text="断开", width=16, style="Action.TButton",
                                        command=self._on_disconnect, state="disabled")
        self.meta_disc_btn.grid(row=1, column=1, sticky="ew")

        self.status = tk.StringVar(value="未连接")
        ttk.Label(top, textvariable=self.status, style="Status.TLabel").grid(
            row=1, column=0, columnspan=5, sticky="w", pady=(8, 0))

        hint = ttk.Label(
            parent, style="Hint.TLabel", wraplength=880, justify="left",
            text="串口流程同官方 SN Writer：先点「▶ 开始 (Start)」——在线已有 META 口（任意 COM 号，按 USB VID 自动识别）"
                 "则直接连接；否则进入等待：把设备彻底关机后用 USB 线插电脑，preloader 口 (VID_0E8D&PID_2000) 只闪现一瞬间，"
                 "工具会自动捕获、握手并等待 kernel META 口出现后连接。等待/连接过程中点「■ 停止 (Stop)」可随时取消，"
                 "连接后点「断开」结束会话。串口下拉框默认「自动检测」，也可手动指定某个 COM 强制先试。"
                 "无需任何 LID 映射文件（内置：BT=1, WIFI=55, BSN=78）。")
        hint.pack(fill="x", padx=14, pady=(2, 0))

        mid = ttk.LabelFrame(parent, text=" 写号字段 ", padding=(12, 10))
        mid.pack(fill="x", padx=10, pady=(6, 4))
        mid.columnconfigure(1, weight=1)
        self.vars = {}
        for r, (name, label, width) in enumerate(FIELDS):
            ttk.Label(mid, text=label, width=26, style="Field.TLabel").grid(
                row=r, column=0, sticky="w", pady=3)
            v = tk.StringVar()
            self.vars[name] = v
            ttk.Entry(mid, textvariable=v, width=36).grid(row=r, column=1, sticky="w", pady=3)
        btns = ttk.Frame(mid)
        btns.grid(row=0, column=2, rowspan=len(FIELDS), sticky="ne", padx=(18, 0))
        for i, (text, cmd) in enumerate((
            ("读取全部", self._on_read),
            ("写入并读回校验", self._on_write),
            ("提交 / 收尾", self._on_commit),
        )):
            ttk.Button(btns, text=text, width=16, style="Action.TButton",
                       command=cmd).grid(row=i, column=0, sticky="ew", pady=3)

        low = ttk.LabelFrame(parent, text=" 日志 ", padding=(8, 6))
        low.pack(fill="both", expand=True, padx=10, pady=(4, 10))
        box = scrolledtext.ScrolledText(low, height=12, state="disabled", font=("Consolas", 9),
                                        padx=4, pady=4)
        box.pack(fill="both", expand=True)
        self.logboxes["meta"] = box

    # ----------------------------------------------------------- ADB tab UI
    def _build_adb_tab(self, parent):
        top = ttk.LabelFrame(parent, text=" ADB 连接（需要 userdebug / root adb + /vendor/bin/nvram_tool） ",
                             padding=(12, 10))
        top.pack(fill="x", padx=10, pady=(10, 4))
        top.columnconfigure(5, weight=1)

        ttk.Label(top, text="adb 路径").grid(row=0, column=0, sticky="w")
        self.adb_path_var = tk.StringVar(value="adb")
        ttk.Entry(top, textvariable=self.adb_path_var, width=13).grid(row=0, column=1, sticky="w", padx=(6, 4))
        ttk.Button(top, text="浏览…", width=7, style="Action.TButton",
                   command=self._pick_adb).grid(row=0, column=2, sticky="w")
        ttk.Label(top, text="设备").grid(row=0, column=3, sticky="w", padx=(12, 4))
        self.adb_dev_cb = ttk.Combobox(top, width=24, state="readonly")
        self.adb_dev_cb.grid(row=0, column=4, sticky="w")
        ttk.Button(top, text="刷新", width=7, style="Action.TButton",
                   command=self._on_adb_refresh).grid(row=0, column=5, sticky="w", padx=(8, 14))

        act = ttk.Frame(top)
        act.grid(row=0, column=6, rowspan=2, sticky="ne")
        ttk.Button(act, text="预检 / 连接", width=19, style="Action.TButton",
                   command=self._on_adb_preflight).grid(row=0, column=0, padx=(0, 6), pady=(0, 4), sticky="ew")
        ttk.Button(act, text="断开", width=19, style="Action.TButton",
                   command=self._on_adb_disconnect).grid(row=0, column=1, pady=(0, 4), sticky="ew")
        ttk.Button(act, text="重启设备 (adb reboot)", width=19, style="Action.TButton",
                   command=self._on_adb_reboot).grid(row=1, column=1, sticky="ew")

        self.adb_sync_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            top, variable=self.adb_sync_var,
            text="写 BSN 时同步 ro.serialno（写 para 分区 ENV_v1 的 MTK_DEVICE_ID，最长 19 字符，重启后生效）",
        ).grid(row=2, column=0, columnspan=7, sticky="w", pady=(10, 0))

        self.adb_status = tk.StringVar(value="未连接")
        ttk.Label(top, textvariable=self.adb_status, style="Status.TLabel").grid(
            row=3, column=0, columnspan=7, sticky="w", pady=(8, 0))

        mid = ttk.LabelFrame(parent, text=" AP NVRAM 字段（adb root + nvram_tool writehex/read，整条记录写回校验） ",
                             padding=(12, 10))
        mid.pack(fill="x", padx=10, pady=(6, 4))
        mid.columnconfigure(1, weight=1)
        self.adb_vars = {}
        for r, (name, label, width) in enumerate(ADB_FIELDS):
            ttk.Label(mid, text=label, width=26, style="Field.TLabel").grid(
                row=r, column=0, sticky="w", pady=3)
            v = tk.StringVar()
            self.adb_vars[name] = v
            ttk.Entry(mid, textvariable=v, width=36).grid(row=r, column=1, sticky="w", pady=3)
        btns = ttk.Frame(mid)
        btns.grid(row=0, column=2, rowspan=len(ADB_FIELDS), sticky="ne", padx=(18, 0))
        for i, (text, cmd) in enumerate((
            ("读取", self._on_adb_read),
            ("写入并读回校验", self._on_adb_write),
            ("刷新 serialno 状态", self._on_adb_serial),
        )):
            ttk.Button(btns, text=text, width=16, style="Action.TButton",
                       command=cmd).grid(row=i, column=0, sticky="ew", pady=3)

        self.adb_serial_var = tk.StringVar(value="serialno: （连接后显示 ro.serialno / ro.boot.serialno / para.MTK_DEVICE_ID / bsn）")
        ttk.Label(mid, textvariable=self.adb_serial_var, style="Serial.TLabel",
                  wraplength=840, justify="left").grid(row=len(ADB_FIELDS), column=0, columnspan=3,
                                                       sticky="w", pady=(10, 0))

        hint = ttk.Label(
            parent, style="Hint.TLabel", wraplength=880, justify="left",
            text="说明：IMEI1 / IMEI2 / SN(Barcode) 只存在于 modem NVRAM（LD0B_001 / MP09_001），"
                 "不在 AP NVRAM 里；当前 M700 固件未启用 CCCI modem（无 /sys/kernel/ccci、/mnt/vendor/nvdata/md 为空），"
                 "ADB 页只负责 bt / wifi / bsn 三项。IMEI / Barcode 请使用左侧 META 页。")
        hint.pack(fill="x", padx=14, pady=(2, 2))

        low = ttk.LabelFrame(parent, text=" ADB 日志 ", padding=(8, 6))
        low.pack(fill="both", expand=True, padx=10, pady=(4, 10))
        box = scrolledtext.ScrolledText(low, height=10, state="disabled", font=("Consolas", 9),
                                        padx=4, pady=4)
        box.pack(fill="both", expand=True)
        self.logboxes["adb"] = box

    def _pick_adb(self):
        path = filedialog.askopenfilename(title="选择 adb 可执行文件",
                                          filetypes=[("adb", "adb.exe"), ("EXE", "*.exe"), ("All", "*.*")])
        if path:
            self.adb_path_var.set(path)

    def _on_mode(self):
        state = "readonly" if self.mode.get() == "serial" else "disabled"
        self.port_cb.configure(state=state)

    def refresh_ports(self):
        auto = "自动检测（推荐）"
        values = [auto]
        for r in ports.classify_ports():
            p = r["port"]
            roles = ",".join(r["roles"]) or "-"
            values.append(f"{p.com} [{roles}] {p.desc}")
        cur = self.port_cb.get()
        self.port_cb["values"] = values
        if cur and cur in values:
            return
        if self.mode.get() == "serial":
            self.port_cb.set(auto)
        else:
            self.port_cb.set(auto)

    # ---------------------------------------------------------------- logging
    def ui(self, fn):
        """Schedule a widget update from any thread (drained on the Tk thread)."""
        self.ui_q.put(fn)

    def log(self, msg: str):
        tab = getattr(self._tls, "tab", None) or "meta"
        self.log_q.put((tab, time.strftime("[%H:%M:%S] ") + msg))

    def _drain_log(self):
        try:
            while True:
                fn = self.ui_q.get_nowait()
                try:
                    fn()
                except Exception:
                    pass
        except queue.Empty:
            pass
        try:
            while True:
                tab, line = self.log_q.get_nowait()
                box = self.logboxes.get(tab) or self.logboxes["meta"]
                box.configure(state="normal")
                box.insert("end", line + "\n")
                box.see("end")
                box.configure(state="disabled")
        except queue.Empty:
            pass
        self.root.after(100, self._drain_log)

    # ---------------------------------------------------------------- workers
    def _run(self, fn, *a, tab=None):
        if self.busy:
            messagebox.showinfo("请稍候", "上一个操作还在进行中")
            return
        self.busy = True
        target = tab or self.current_tab()

        def worker():
            self._tls.tab = target
            try:
                fn(*a)
            except Exception as exc:      # keep the UI alive on any device error
                self.log(f"错误: {exc}")
            finally:
                self._tls.tab = None
                if target == "meta":
                    self._starting = False
                self.busy = False
                self.ui(self._sync_meta_buttons)
        threading.Thread(target=worker, daemon=True).start()

    # ------------------------------------------------------------ META logic
    def _sync_meta_buttons(self):
        """Start / Stop button states (UI thread)."""
        running = bool(getattr(self, "_starting", False)) or self.writer is not None
        self.start_btn.configure(state="disabled" if (running or self.busy) else "normal")
        self.stop_btn.configure(state="normal" if running else "disabled")
        disc = getattr(self, "meta_disc_btn", None)
        if disc is not None:
            disc.configure(state="normal" if self.writer is not None else "disabled")

    def _on_start(self):
        # snapshot Tk variables on the UI thread before handing off to the worker
        self._stop_evt = threading.Event()
        self._starting = True
        self.start_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.status.set("正在查找 / 等待设备进入 META …（点「■ 停止」可取消）")
        mode = self.mode.get()
        port_text = self.port_cb.get() if mode == "serial" else ""
        self._run(self._do_start, mode, port_text, self._stop_evt, tab="meta")

    def _stop_meta(self, reason: str = "已停止"):
        ev = getattr(self, "_stop_evt", None)
        if ev is not None:
            ev.set()
        link, self.link, self.writer = self.link, None, None
        if link is not None:
            try:
                link.close()
            except Exception:
                pass
        self._starting = False
        self.status.set("未连接" if reason == "已断开" else "已停止")
        self.log(reason)
        self._sync_meta_buttons()

    def _on_stop(self):
        self._stop_meta("已停止")

    def _on_disconnect(self):
        self._stop_meta("已断开")

    def _pick_meta_com(self):
        """Return the COM name of an already-online MTK kernel META port, if any."""
        try:
            live = ports.list_ports()
        except Exception:
            live = []
        for p in live:
            if bootmeta.is_kernel_meta_port(p):
                return p.com, p.desc
        return None, ""

    def _wait_meta_port(self, ev, timeout: float, exclude: str = None):
        """Cancelable wait for a kernel META port (0E8D:2007 ...) to enumerate."""
        deadline = time.time() + timeout
        while time.time() < deadline and not ev.is_set():
            try:
                live = ports.list_ports()
            except Exception:
                live = []
            for p in live:
                if exclude and p.com == exclude:
                    continue
                if bootmeta.is_kernel_meta_port(p):
                    self.log(f"发现 META 口 {p.com} ({p.desc})")
                    return p
            time.sleep(0.1)
        return None

    def _wait_meta(self, ev):
        """Official 'Start' behaviour: find or wait for the device to enter META.

        * an online kernel META port -> use it;
        * otherwise hot-loop for the ephemeral preloader port (0E8D:2000),
          run the METAMETA handshake and wait for the kernel META port.
        """
        state: dict = {}
        while not ev.is_set():
            com, desc = self._pick_meta_com()
            if com:
                self.log(f"发现 META 口 {com} ({desc})，结束等待")
                return com
            pl_com, ser, elapsed = wait_preloader_port(timeout=3.0, baud=115200,
                                                       log=self.log, state=state,
                                                       stop_evt=ev)
            if ev.is_set():
                if ser is not None:
                    try:
                        ser.close()
                    except Exception:
                        pass
                return None
            if ser is None:
                if state.get("busy"):
                    self.log("提示：preloader 口被其他程序占用——请先关闭官方 SN_Writer.exe / SPFlashTool / 串口助手")
                continue
            self.log(f"捕获 preloader 口 {pl_com}（等待 {elapsed:.0f} ms）→ 发送 METAMETA 握手…")
            tr = SerialTransport.from_serial(ser, pl_com, 115200)
            token = None
            try:
                token = PreloaderMetaHandshake(tr, mode=bootmeta.MODE_META,
                                               timeout=3.0, log=self.log).run()
            except Exception as exc:
                self.log(f"preloader 握手失败: {exc}")
            finally:
                tr.close()
            if token in (bootmeta.TOKEN_OK, bootmeta.TOKEN_REFUSED):
                self.log(f"设备应答 {token.decode('ascii', 'replace')}，"
                         "等待 kernel META 口出现（最长 45s）…")
                info = self._wait_meta_port(ev, 45.0, exclude=pl_com)
                if info is not None:
                    return info.com
            elif token is not None:
                self.log(f"设备返回 {token.decode('ascii', 'replace')}，未能进入 META；继续等待…")
        return None

    def _connect_com(self, com: str, ev, max_attempts: int = 25,
                     settle: float = 0.0, budget: float = 75.0) -> bool:
        """Open *com* and handshake (IS_ALIVE), retrying until the device-side
        META service answers (time-budget based, default 75 s).

        Real-device evidence:
          * vendor MetaCore.log (11:20): on the freshly enumerated kernel META
            port it also failed to write (error 31) for ~30 s before the first
            FT_IS_ALIVE_CNF arrived;
          * our trace: first attempt writes but gets no reply, then pyserial
            raises SerialTimeoutException("Write timeout") until the device
            META reader is up.
        So keep re-opening + handshaking (following a renumbered port) for up
        to *budget* seconds; 「■ 停止」 cancels immediately at any point.
        """
        if ev.is_set():
            return False
        if settle > 0 and ev.wait(settle):
            return False
        t0 = time.time()
        deadline = t0 + budget
        last_err = ""
        attempt = 0
        noted = False
        while True:
            attempt += 1
            if ev.is_set():
                return False
            if attempt == 1:
                self.log(f"连接 META 口 {com} …")
            else:
                self.log(f"重试连接 {com}（第 {attempt} 次，已等 {time.time() - t0:.0f}s/{budget:.0f}s）…")
            try:
                link = MetaLink(SerialTransport(com), self.log, timeout=5.0)
            except Exception as exc:
                last_err = f"{type(exc).__name__}: {exc}"
                self.log(f"打开 {com} 失败: {last_err}")
                self.ui(lambda: self.status.set(f"打开 {com} 失败，重试中…"))
            else:
                if ev.is_set():
                    try:
                        link.close()
                    except Exception:
                        pass
                    return False
                self.link = link
                writer = MtkWriter(link, lid_numbers=C.AP_LID_NUMBERS, log=self.log,
                                   allow_modem=False, use_file_op=True)
                self.writer = writer
                ok = False
                try:
                    ok = writer.connect(attempts=1)
                except Exception as exc:
                    last_err = f"{type(exc).__name__}: {exc}"
                    self.log(f"{com} 握手异常: {last_err}")
                if ev.is_set():
                    try:
                        link.close()
                    except Exception:
                        pass
                    if self.link is link:
                        self.link = None
                        self.writer = None
                    return False
                if ok:
                    self.log("已连接 META。现在可以点「读取全部」，或填好字段后点「写入并读回校验」。")
                    self.ui(lambda: self.status.set(f"已连接 {com}"))
                    return True
                try:
                    link.close()
                except Exception:
                    pass
                if self.link is link:
                    self.link = None
                    self.writer = None
                if not last_err:
                    last_err = "无 IS_ALIVE 应答"
            if not noted:
                noted = True
                self.log("说明：kernel META 口刚出现时设备侧 META 服务可能还需约 30s 才就绪"
                         "（官方工具同样会先失败约 30s），工具会持续重试，"
                         f"最长 {budget:.0f}s；随时可点「■ 停止 (Stop)」。")
            if attempt >= max_attempts or time.time() >= deadline:
                break
            alt, _d = self._pick_meta_com()
            if alt and alt != com:
                self.log(f"META 口变为 {alt}，改用新端口")
                com = alt
            remain = deadline - time.time()
            wait = min(2.0, max(0.0, remain))
            elapsed = time.time() - t0
            self.ui(lambda a=attempt, e=elapsed, c=com: self.status.set(
                f"{c} 未就绪，重试中… 第 {a} 次 / 已等 {e:.0f}s（可点停止）"))
            if wait <= 0:
                break
            if ev.wait(wait):
                return False
        self.log(f"连接 {com} 失败（{last_err}），已重试 {attempt} 次 / {time.time() - t0:.0f}s："
                 "设备 META 服务可能未响应；可检查设备是否仍处于 META 模式，或点「开始」重新走流程")
        self.ui(lambda: self.status.set("连接失败"))
        return False

    def _do_start(self, mode, port_text, ev):
        if mode == "sim":
            self.dev, tr = start_simulator(self.log)
            self.link = MetaLink(tr, self.log, timeout=3.0)
            self.writer = MtkWriter(self.link, lid_numbers=C.LID_NUMBERS,
                                    log=self.log, allow_modem=True)
            self.log("已启动模拟设备")
            ok = self.writer.connect()
            text = ("已连接" if ok else "连接失败") + " (模拟器)"
            self.ui(lambda: self.status.set(text))
            return

        self.log("使用内置 NVRAM 映射（AP LID: BT=1, WIFI=55, BSN=78），无需 LID 映射文件")
        head = (port_text or "").split()[0] if (port_text or "").strip() else ""
        manual_com = head.upper() if (head.upper().startswith("COM") and head[3:].isdigit()) else ""
        if manual_com:
            self.log(f"使用手动指定的串口 {manual_com} 尝试直接连接…")
            if self._connect_com(manual_com, ev, max_attempts=2, budget=10.0):
                return
            if ev.is_set():
                self.ui(lambda: self.status.set("已停止"))
                return
            self.log("手动串口未连上，转为自动检测 / 等待 preloader…")

        com, _desc = self._pick_meta_com()
        if com:
            self.log(f"发现在线 META 口 {com}，直接连接…")
        else:
            self.log("未发现在线 META 口 → 进入等待（官方 Start 流程）：")
            self.log("  请把设备彻底关机，然后用 USB 线直接插入电脑；")
            self.log("  preloader 口 (VID_0E8D&PID_2000) 只闪现一瞬间，不限 COM 号，工具会自动捕获并握手进入 META。")
            self.log("  等待过程中点「■ 停止 (Stop)」可随时取消。")
            com = self._wait_meta(ev)
        if ev.is_set():
            self.log("已停止等待")
            self.ui(lambda: self.status.set("已停止"))
            return
        if not com:
            self.log("未获得 META 口，无法连接")
            return
        if not self._connect_com(com, ev, settle=0.5, budget=75.0):
            if ev.is_set():
                self.ui(lambda: self.status.set("已停止"))
            else:
                self.log(f"未能通过 {com} 连接；可检查设备是否仍处于 META 模式，或点「▶ 开始」重试")

    def _ensure(self) -> bool:
        if not self.writer:
            self.log("请先点「▶ 开始 (Start)」连接")
            return False
        return True

    def _on_read(self):
        self._run(self._do_read, tab="meta")

    def _do_read(self):
        writer = self.writer
        if not writer:
            self.log("请先点「▶ 开始 (Start)」连接")
            return
        for name, _label, _w in FIELDS:
            r = writer.read_field(name)
            if r.ok:
                self.ui(lambda n=name, v=r.value: self.vars[n].set(v))
                raw_hex = r.raw[:32].hex(" ").upper()
                self.log(f"{name} = {r.value}  raw[{len(r.raw)}]={raw_hex}")
            elif r.status == C.NVRAM_STATUS_UNSUPPORTED:
                self.log(f"{name}: {r.note}")
            else:
                self.log(f"{name}: 读取失败 status={r.status} {r.note}")

    def _on_write(self):
        if not messagebox.askyesno("确认写入", "将把上方字段写入设备 NV 并读回校验，继续？"):
            return
        values = {name: self.vars[name].get().strip() for name, _l, _w in FIELDS}
        self._run(self._do_write, values, tab="meta")

    def _do_write(self, values):
        writer = self.writer
        if not writer:
            self.log("请先点「▶ 开始 (Start)」连接")
            return
        failed = 0
        for name, _label, _w in FIELDS:
            value = values.get(name, "")
            if not value:
                continue
            try:
                r = writer.write_field(name, value)
            except Exception as exc:
                self.log(f"{name}: 非法值 {value!r}: {exc}")
                failed += 1
                continue
            if r.ok:
                self.log(f"{name}: 写入并读回校验 OK ({value})")
            else:
                self.log(f"{name}: 写入失败 status={r.status} {r.note}")
                failed += 1
        if not failed:
            self.log("全部字段成功，执行提交")
            writer.commit()
        else:
            self.log("存在失败项，未提交")

    def _on_commit(self):
        self._run(self._do_commit, tab="meta")

    def _do_commit(self):
        writer = self.writer
        if not writer:
            self.log("请先点「▶ 开始 (Start)」连接")
            return
        writer.commit()
        self.log("已提交")

    # ------------------------------------------------------------- ADB logic
    def _adb_ui(self):
        """Snapshot of ADB-panel widgets (read on the UI thread only)."""
        serial = self.adb_dev_cb.get().strip().split()[0] if self.adb_dev_cb.get().strip() else None
        adb = self.adb_path_var.get().strip() or "adb"
        sync = bool(self.adb_sync_var.get())
        return adb, serial, sync

    def _make_adb(self, ui) -> AdbNvram:
        adb, serial, sync = ui
        be = AdbNvram(serial=serial, adb=adb, log=self.log)
        be.sync_serialno = sync
        return be

    def _ensure_adb(self, ui):
        be = self._make_adb(ui)
        ok, info = be.preflight()
        if not ok:
            self.log(f"adb 预检失败: {info}")
            self.ui(lambda: self.adb_status.set("预检失败"))
            return None
        self.adb = be
        self.ui(lambda: self.adb_status.set(f"已连接 {info}"))
        return be

    def _on_adb_refresh(self):
        ui = self._adb_ui()
        self._run(self._do_adb_refresh, ui, tab="adb")

    def _do_adb_refresh(self, ui):
        adb, _serial, _sync = ui
        be = AdbNvram(adb=adb, log=self.log)
        try:
            devs = be.devices()
        except Exception as exc:
            self.log(f"adb devices 失败: {exc}  （检查 adb 路径）")
            return
        if not devs:
            self.log("未发现在线 adb 设备（adb devices 为空，或设备未授权）")
        items = [f"{s} [{st}]" for s, st in devs]
        for s, st in devs:
            self.log(f"adb 设备: {s}  {st}")

        def apply():
            self.adb_dev_cb["values"] = items
            online = [i for i in items if i.endswith("[device]")]
            cur = self.adb_dev_cb.get()
            if online and cur not in items:
                self.adb_dev_cb.set(online[0])
            elif not online and items and not cur:
                self.adb_dev_cb.set(items[0])
        self.ui(apply)

    def _on_adb_preflight(self):
        ui = self._adb_ui()
        self._run(self._do_adb_preflight, ui, tab="adb")

    def _do_adb_preflight(self, ui):
        be = self._ensure_adb(ui)
        if be is None:
            return
        self.log(f"adb 预检 OK: 设备 {be.serial}（root，nvram_tool 可用）")
        if be.has_modem():
            self.log("检测到 CCCI modem：adb 页只处理 AP NVRAM，IMEI/SN 请走 META 页")
        else:
            self.log("设备无 CCCI modem：IMEI1/IMEI2/SN(Barcode) 无存储，仅 bt/wifi/bsn 可写")
        self._do_adb_serial(ui, be)

    def _on_adb_read(self):
        ui = self._adb_ui()
        self._run(self._do_adb_read, ui, tab="adb")

    def _do_adb_read(self, ui):
        be = self._ensure_adb(ui)
        if be is None:
            return
        for name, _label, _w in ADB_FIELDS:
            r = be.read_field(name)
            if r.ok:
                self.ui(lambda n=name, v=r.value: self.adb_vars[n].set(v))
                raw_hex = r.raw[:32].hex(" ").upper()
                more = f" ... (+{len(r.raw) - 32} B)" if len(r.raw) > 32 else ""
                self.log(f"{name} = {r.value}  raw[{len(r.raw)}]={raw_hex}{more}")
            else:
                self.log(f"{name}: 读取失败 {r.note}")

    def _on_adb_write(self):
        values = {n: self.adb_vars[n].get().strip() for n, _l, _w in ADB_FIELDS
                  if self.adb_vars[n].get().strip()}
        if not values:
            messagebox.showinfo("没有写入内容", "请至少填写一个字段（BT / WiFi / BSN）")
            return
        ui = self._adb_ui()
        sync = ui[2]
        if sync and values.get("bsn") and len(values["bsn"]) > lk_env.LK_SERIAL_MAX:
            messagebox.showerror(
                "BSN 过长",
                f"已勾选“同步 ro.serialno”：BSN 最长 {lk_env.LK_SERIAL_MAX} 字符（当前 {len(values['bsn'])} 字符）。\n\n"
                "LK 的 serialno 缓冲只有 19 字节；要么缩短 BSN，要么取消勾选（只写 BSN 文件，ro.serialno 不变）。")
            return
        msg = "将把以下字段写入设备 AP NVRAM（nvram_tool writehex）并整条读回校验：\n"
        msg += "\n".join(f"  {k} = {v}" for k, v in values.items())
        if "bsn" in values:
            msg += "\n\nBSN 同步 ro.serialno：" + (
                "是（同时写 para 分区 ENV_v1 MTK_DEVICE_ID，重启后 ro.serialno=BSN）" if sync
                else "否（仅写 BSN 文件，不改 para）")
        if not messagebox.askyesno("确认 ADB 写入", msg + "\n\n继续？"):
            return
        self._run(self._do_adb_write, ui, values, tab="adb")

    def _do_adb_write(self, ui, values):
        be = self._ensure_adb(ui)
        if be is None:
            return
        failed = 0
        for name, value in values.items():
            try:
                res = be.write_field(name, value)
            except Exception as exc:
                self.log(f"{name}: 非法值 {value!r}: {exc}")
                failed += 1
                continue
            if res.ok:
                extra = f"；{res.note}" if res.note else ""
                self.log(f"{name}: adb 写入并读回校验 OK ({value}){extra}")
            else:
                self.log(f"{name}: 写入失败 status={res.status} {res.note}")
                failed += 1
        if not failed:
            self.log("全部字段成功")
        else:
            self.log("存在失败项")
        self._do_adb_serial(ui, be)

    def _on_adb_serial(self):
        ui = self._adb_ui()
        self._run(self._do_adb_serial, ui, tab="adb")

    def _do_adb_serial(self, ui, be=None):
        be = be or self._ensure_adb(ui)
        if be is None:
            return
        try:
            st = be.serial_status()
        except Exception as exc:
            self.log(f"serialno 状态读取失败: {exc}")
            return
        ro, boot = st.get("ro_serialno", ""), st.get("boot_serialno", "")
        env, bsn = st.get("env_device_id", ""), st.get("bsn", "")
        if ro and bsn and ro == bsn:
            verdict = "OK"
        elif env and env == bsn:
            verdict = "PENDING REBOOT (para env 已同步，重启后生效)"
        else:
            verdict = "MISMATCH (写 bsn=<值> 且勾选同步会同时写 para env MTK_DEVICE_ID)"
        text = (f"serialno: ro.serialno={ro or '-'}  ro.boot.serialno={boot or '-'}  "
                f"para.MTK_DEVICE_ID={env or '-'}  bsn={bsn or '-'}  [{verdict}]")
        self.log(text)
        self.ui(lambda: self.adb_serial_var.set(text))

    def _on_adb_reboot(self):
        if not messagebox.askyesno("确认重启",
                                   "将通过 adb reboot 重启设备？\n（重启过程中 adb 会短暂断开，约 20~40 秒后重新上线）"):
            return
        ui = self._adb_ui()
        self._run(self._do_adb_reboot, ui, tab="adb")

    def _do_adb_reboot(self, ui):
        adb, serial, _sync = ui
        be = AdbNvram(serial=serial, adb=adb, log=self.log)
        ok, msg = be.reboot()
        who = f" (设备 {be.serial})" if be.serial else ""
        if ok:
            self.log(f"重启: {msg}{who}")
            self.ui(lambda: self.adb_status.set("设备重启中… adb 重新上线后请点「刷新」/「预检」"))
        else:
            self.log(f"重启失败: {msg}")

    def _on_adb_disconnect(self):
        self.adb = None
        self.adb_status.set("未连接")
        self.log("已断开 ADB（adb 为无状态调用，无需关闭连接）")

    def _on_close(self):
        try:
            self._stop_evt.set()
            if self.link:
                self.link.close()
        finally:
            self.root.destroy()


def main():
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
