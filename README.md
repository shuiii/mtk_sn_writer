# m700_sn_writer — MTK SN Writer 原始协议复刻（AP META）

对 `D:\work\m700\SN_Writer_Tool_exe_v10.2104.0.0\Output`（联发科 **SN Writer V10.2104.0.0**，
`SN_Writer.exe` + `MetaCore.dll` v10.1742.0.00）的取证复刻：不调用厂商 DLL，直接用
Python 走 **TstFrame 串口协议 + AP-FT NVRAM 消息**访问 MTK **kernel META** 口（M700 上为
COM7，`VID_0E8D&PID_2007`）。

> 合规提醒：仅用于你自己拥有或已获授权的设备。IMEI 等射频标识的改写受当地法规约束。

## 1. 协议结论（已在 M700 真机 COM7 全链路验证，2026-12-31）

| 项目 | 结论 |
|---|---|
| 唤醒 | 主机先发 `AC DB CF E5`（META 口见到 magic 之前不应答） |
| 帧格式 | `55 \| len u16 BE \| chan u8 \| body \| xor`；sync 之后字节转义：`55→5A 01`、`5A→5A 5A`；xor 为从 0x55 起（不含校验字节）逐字节 XOR |
| body | `local_len u16 LE \| peer_len u16 LE \| local \| peer` |
| len 约定 | 主机→设备：`len = len(body)`；设备→主机：`len = len(body) + 1`（含校验字节） |
| 通道 | 主机请求 `0x66`，AP 应答 `0x60`；`0x64` 为 modem 侧 MDSLA（本机不通） |
| FT 头 | `AP_FT_H` = `token u16 LE \| id u16 LE` |
| 连接 | `FT_IS_ALIVE_REQ id=8`（local 8B = 头 + 4 零）→ `CNF id=9` |
| 版本 | `FT_VER_INFO_REQ id=51` → `CNF id=52`（M700 回 458B，`mt6897 …`） |
| NVRAM 读 | `id=22` local=`tok,22,file_idx u16,para u16` → `id=23` local 10B `tok,23,file_idx,para,status u8,pad`；**记录在 peer 区**：`peer = 8 字节零头 + record` |
| NVRAM 写 | `id=24` local 同读；**peer 必须为 `8 字节零头 + 完整记录`**（少了 8 字节头设备不报错但会把记录截错位）；`CNF id=25` local 同读，peer 空 |
| status | 成功=1，未知 LID=0 且 peer 空。**status 不可靠**（错位写仍回 1），所以写后必须读回整条记录比对 |
| AP 域 LID | `BT_ADDR=1`(2414B)、`WIFI=55`(6144B)、`WIFI_CUSTOM=56`(4B)、`PRODUCT_INFO=61`(1024B)、`BSN=78`(32B) |
| modem 域 LID | `IMEI_IMEISV=61200`（10 记录×10B：8B BCD + svn + pad）、`BARCODE=1225`（1×64B ASCII）——AP META NVRAM 原语(id 22/24)**不可达**（status=0 / peer 空），改走下方 FILE_OPERATION 文件通道 |
| 文件通道 | `FT_FILE_OPERATION id=163` → `CNF id=164`，local=`tok,163,op u32,cmd[512]`（520B）；CNF local 276B，`op@4`，`status@272`（0=成功，1=失败）。op：`PARSE=0`（cmd=path[256]+substr[256]；CNF `file_count@8`）、`GETFILEINFO=1`（cmd=index u32；CNF `file_type@8,file_size@12,name[256]@16`）、`RECEIVEFILE=3`（cmd=path；AP 连发多帧 CNF：`stream_block{file_size(起始偏移) u32@8, stage u8@12}`、`recv_result@16`，数据在 peer：`8 字节零头 + 块数据`，stage 3=首块→2=中间块→6=结束无数据，每块 20KB）、`SENDFILE=2`（cmd=dest[256]+stream_block{total_size u32,stage u8}，块数据在 peer `8 字节零头 + 数据`） |
| SENDFILE stage | 反汇编 MetaCore @0x5258590：初始 stage=1(OPEN)；每次 fread(0x6000) 非末块 `|=2`，末块(短读) `|=4`；发送后清 bit0(`&0xFE`)，bit4 置位即停。线上序列：单块=5；多块=3→2→…→2→6（末块仍带数据；文件长度恰为 0x6000 整数倍时会补发一个空 stage=6 块，与 feof 一致）。`file_size` 始终填文件总长 |
| modem 存储 | IMEI = `/mnt/vendor/nvdata/md/NVRAM/NVD_IMEI/LD0B_001`（384B：magic `LDI\0 10 EF 0A 00`，slot1@0x40、slot2@0x60 各 32B AES-128-ECB，key `3f06bd14d45fa985dd027410f0214d22`；明文=IMEI BCD 8B + filler 2B + MD5-XOR 校验 8B + 14B 0）；Barcode = 64B ASCII 记录 + `AA cs` 尾（文件名候选 `MP09_001`/`LD09_001`，MTK NVRAM 表 fileprefix `MP09`） |
| 字段布局 | BT `record[0:6]` 正序 MAC；WIFI `record[4:10]` = `aucMacAddress[6]`（`record[0:4]` 为 version 头 `07 00 16 00`）；BSN `record[0:32]` ASCII；WIFI_CUSTOM 见 dumps |
| 文件尾 | 设备 NV 文件 = `record + AA cs`（`cs` 为记录字节交替 add/xor 校验）；META 传输的记录**不含**这 2 字节 |

握手（preloader 0E8D:2000）：`READY` → 主机 `METAMETA` + 12B 参数 → `ATEM0001`→V1→`ATEM0002`→V2→
**`ATEMATEX`**，随后设备仍会枚举 kernel META 口（厂商工具走同路径后成功连上 COM7，约 20s）。
`catch` / `boot-meta` 因此把 `ATEMATEM` 与 `ATEMATEX` 都视为进入 META 并继续等待 META 口。

### 真机写入实测（COM7）

- 读：BT=`FA:F6:46:F6:B7:F2`，WIFI=`00:00:00:00:00:00`（未烧录，位于偏移 4），BSN=`54345324554`；
- 写：BT 原值回写 OK；BSN `54345324554→54345324555` 读回生效→恢复原值；WIFI 偏移 4 写
  `02:11:22:33:44:66` 读回生效→恢复全 0；恢复后四条 AP 记录与 `dumps/*.bin` 去尾 2B **逐字节一致**；
- **IMEI / SN(Barcode) 走 AP FILE_OPERATION 文件通道**：直接读写 `/mnt/vendor/nvdata/md/NVRAM/...`
  下的 LD0B_001 与 barcode 文件；写后整文件拉回逐字节比对。真机写入仍待设备在 kernel META 口
  空闲时验证（真机读侧 PARSE/GETFILEINFO/RECEIVEFILE 已实测）。若禁用（`--no-file-op`）或未启用
  文件通道，`imei1/imei2/sn` 返回 `MODEM_DOMAIN_UNREACHABLE` 提示。

## 2. 目录

```
m700_sn_writer/
├── mtk_sn/
│   ├── constants.py        # 帧/消息 id/真实 AP & modem LID/FieldSpec/NVRAM 状态/FILE_OPERATION/LD0B 常量
│   ├── tstframe.py         # TstFrame 编解码、转义、XOR、流式解析器（宽容未转义 0x55）
│   ├── ftmsg.py            # AP_FT_H、IS_ALIVE/VER_INFO/NVRAM READ/WRITE/FILE_OPERATION 163/164
│   ├── nvfields.py         # IMEI(Luhn+BCD)/MAC/ASCII、AES-128-ECB、LD0B_001 编解码、NV 文件尾校验
│   ├── nvfs.py             # FT_FILE_OPERATION 客户端（parse/getfileinfo/receivefile/sendfile）+ ModemStore
│   ├── adb_backend.py      # adb root 后端：nvram_tool 读写 AP NVRAM（BT/WIFI/BSN）；检测 CCCI/modem 缺失
│   ├── transport.py        # SerialTransport / LoopTransport / MetaLink(tok+id 配对, 自动唤醒)
│   ├── simulator.py        # 同协议模拟设备（rx 方向 len+1、0x60 通道、真实记录尺寸）
│   ├── client.py           # connect / ver_info / nvram_read/write / FILE_OPERATION modem 文件读写
│   ├── bootmeta.py         # preloader → META 握手
│   ├── catcher.py          # 捕获一闪而过的 preloader 口、握手、等 kernel META 口
│   └── ports.py            # 串口枚举 + SN_Setup.ini 过滤分类
├── mtk_sn_cli.py           # 命令行
├── mtk_sn_gui.py           # tkinter GUI
├── build_exe.bat           # 重新打包 dist\mtk_sn_cli.exe / mtk_sn_gui.exe
├── tests/test_mtk_sn.py    # 61 个单元测试（抓包帧、AES/LD0B、FILE_OPERATION 读/写/多块流、ADB 后端、LK para env/ro.serialno 同步）
├── dist/                   # 已重新打包的 exe
├── dumps/                  # 抓包、日志、NV 原始记录（BT_Addr/WIFI/WIFI_CUSTOM/BSN）
├── rev/                    # 抓包解码/反汇编/真机探测脚本
└── craft_study/            # craft-anything 取证工程
```

## 3. 用法

```bash
cd C:/Users/Administrator/WorkBuddy/Claw/m700_sn_writer
C:/Python311/python.exe -m unittest discover -s tests -v   # 61 tests
C:/Python311/python.exe mtk_sn_cli.py demo                 # 模拟器 6 字段闭环（IMEI/SN 走 FILE_OPERATION 虚拟文件）
C:/Python311/python.exe mtk_sn_cli.py --sim read bt wifi bsn
C:/Python311/python.exe mtk_sn_cli.py --port COM7 read                  # 读全部（含 imei1/imei2/sn）
C:/Python311/python.exe mtk_sn_cli.py --port COM7 read bt wifi bsn
C:/Python311/python.exe mtk_sn_cli.py --port COM7 file discover      # 列出 modem NVRAM 目录并识别 LD0B/barcode
C:/Python311/python.exe mtk_sn_cli.py --port COM7 file parse /mnt/vendor/nvdata/md/NVRAM/NVD_IMEI
C:/Python311/python.exe mtk_sn_cli.py --port COM7 file pull  /mnt/vendor/nvdata/md/NVRAM/NVD_IMEI/LD0B_001 LD0B.bak
C:/Python311/python.exe mtk_sn_cli.py --port COM7 file push  /mnt/vendor/nvdata/md/NVRAM/NVD_IMEI/LD0B_001 LD0B.new
C:/Python311/python.exe mtk_sn_cli.py --port COM7 write imei1=490154203237518 imei2=356938035643809 sn=M7000001
C:/Python311/python.exe mtk_sn_cli.py --port COM7 write bt=02:11:22:33:44:55 wifi=02:11:22:33:44:66 bsn=54345324554
C:/Python311/python.exe mtk_sn_cli.py catch --kernel-wait 45             # 关机后插 USB，自动捕获 preloader 并等 META 口
```

- 真机默认使用内置真实 AP LID 映射（BT=1, WIFI=55, WIFI_CUSTOM=56, PRODUCT_INFO=61, BSN=78），无需 `--lid-map`；
- `write` 对每项执行「读整条记录 → 按偏移打补丁 → 写回整条记录 → 读回整条记录比对」；
- `--timeout` 默认 5.0s（6KB WIFI 记录一次收发约 0.3s）；`--trace` 打印原始帧；
- `commit` 当前为 no-op（写入已持久化；厂商的 `SP_META_SetCleanBootFlag_r` 对应帧未抓到，不发送猜测帧）。

### ADB 模式（设备正常启动、adb 在线，免 META）

```bash
C:/Python311/python.exe mtk_sn_cli.py --adb read                 # 读全部：bt/wifi/bsn 可用；imei1/imei2/sn 给出不可用原因
C:/Python311/python.exe mtk_sn_cli.py --adb read bt wifi bsn
C:/Python311/python.exe mtk_sn_cli.py --adb write bsn=54345324554 bt=FA:F6:46:F6:B7:F2 wifi=A4:5E:60:12:34:56
C:/Python311/python.exe mtk_sn_cli.py --adb --serial 54345324554 read bsn       # 多设备时指定序列号
C:/Python311/python.exe mtk_sn_cli.py --adb write bsn=54345324554 --no-sync-serialno   # 只写 BSN，不动 para
```

- adb shell 需为 root（k6897v1_64 为 userdebug）；AP NVRAM 文件位于
  `/mnt/vendor/nvdata/APCFG/APRDEB/{BSN,BT_Addr,WIFI,WIFI_CUSTOM}`；
- **BSN ↔ ro.serialno 同步（默认开启）**：写 `bsn=<值>` 时除更新 BSN 记录外，还会把
  `<值>` 写入 `para` 分区 ENV_v1 块的 `MTK_DEVICE_ID` 环境变量（块位于 `para` 偏移
  `0x20000`，magic `ENV_v1\0\0`，数据区 `[8:0x3fec]`，尾 magic `@0x3ff4`，
  u32 校验和 `@0x3ffc = sum(数据字节)`）。LK 启动时 `get_serial()`（lk_a 文件偏移
  `0x8274`）调用 `get_env("MTK_DEVICE_ID")`（`0x2e9f4`），有值则打印
  `Set serial # from para.` 并作为 `androidboot.serialno=%s` 输出，否则回退默认值
  `0123456789ABCDEF`；Android init 再把它变成 `ro.boot.serialno` / `ro.serialno`。
  **重启后生效**；`--adb read` 末尾会打印
  `serialno: ro.serialno=… ro.boot.serialno=… para.MTK_DEVICE_ID=… bsn=… [OK|PENDING REBOOT|MISMATCH]`。
  真机已验证：`bsn=54345324554` → 重启后 `ro.serialno`/`ro.boot.serialno`/`/proc/bootconfig`
  均为 `54345324554`，adb 设备序列号也为 `54345324554`；测试后已把 BSN 恢复为原值
  `54345324554`（BSN 文件 md5 仍是 `448d172cf8ef8b7717e969d0a39319be`）。
  约束：LK serialno 缓冲 19 字节，同步开启时 BSN 最长 19 字符；需要更长值用
  `--no-sync-serialno` 跳过同步（只写 BSN）。`--no-sync-serialno` 亦可避免改 `para`。
- `para` 分区原始备份：`tmp_lk/para_full.bin`（512 KiB，md5 `283b35fce487dd5e4b58ecbb37212a8e`）；
  写后整块回读逐字节比对，ENV 解析/校验见 `mtk_sn/lk_env.py`。
- 写入走 `/vendor/bin/nvram_tool writehex <file> <size> <hex>`（由 MTK NVRAM 服务维护 `AA cs` 尾校验），
  随后 `nvram_tool read` 整条读回逐字节比对；已验证同值写回后 4 个文件 md5 不变
  （BSN `448d172c…`、BT_Addr `a3f3d2b9…`、WIFI `5f7b5df7…`、WIFI_CUSTOM `e368f3ef…`）；
- **IMEI/Barcode 在 adb 侧没有存储**：当前 k6897v1_64 固件内核 `CONFIG_MTK_CCCI_DEVICES` 未启用
  （无 `/sys/kernel/ccci`、`/dev/ccci*`，`ccci_mdinit` stopped，`gsm.version.baseband` 为空），
  `/mnt/vendor/nvdata/md`、`md3` 为空，`/dev/block/by-name/{nvram,md_sec,proinfo}` 全零，
  全盘无 `LD0B_001/MP0B_001/MP09_001`；官方 SN Writer V1.2436 在同一固件上也是 AP META 正常、
  MDSLA 等 2 分钟超时（`SNWriter_LOG\2026-12-31-14-24-24\SN Writer.log`）。因此 `--adb` 的
  imei1/imei2/sn 明确返回不可用说明，不伪造文件。

### exe

```bash
dist\mtk_sn_cli.exe --port COM7 read bt wifi bsn
dist\mtk_sn_cli.exe --adb read bt wifi bsn
dist\mtk_sn_cli.exe demo
dist\mtk_sn_gui.exe
```

GUI 字段已按真实布局更新：BT/WIFI/BSN 走 AP META NVRAM 原语；IMEI1/IMEI2 (LD0B_001) 与 SN/Barcode (MP09_001) 走 AP FILE_OPERATION 文件通道。

GUI 分两个 Tab 独立实现（`mtk_sn_gui.py`，当前 v1.3.0；顶部标题 + 右侧「关于」显示版本 / 作者 fly.fu@besnel.com / 版权 besnel）：

- 布局约定（v1.3.0 调整）：两个 Tab 的操作按钮统一右对齐，字段框 / 日志框使用相同内边距与字体样式。
  - **META 页**：连接区右上角 `▶ 开始 (Start)`、`■ 停止 (Stop)` 并排，「断开」在「停止」正下方（仅连接后可用）；
    字段区右侧依次为「读取全部 / 写入并读回校验 / 提交 / 收尾」。
  - **ADB 页**：连接区右上角 `预检 / 连接`、`断开` 并排，「重启设备 (adb reboot)」在「断开」正下方；
    字段区右侧依次为「读取 / 写入并读回校验 / 刷新 serialno 状态」。
- **META 串口 / FT NVRAM**：官方 SN Writer 式「▶ 开始 (Start) / ■ 停止 (Stop)」流程——
  - 不预设 COM 号：串口下拉默认「自动检测（推荐）」，在线已有 kernel META 口（任意 COM 号，按 USB VID
    0E8D 与 PID 识别）直接连接；也可手动选一个 COM 强制先试，失败后再转自动检测。
  - 没有在线 META 口则进入等待：热循环枚举所有 COM，关机插 USB 时闪现的 preloader 口
    (VID_0E8D&PID_2000) 捕获后发 `METAMETA` 握手，再等 kernel META 口出现并连接。历史注册表里的
    preloader COM 只作为加速预置，**任何新出现的非 BROM 串口（不限定 COM 号 / VID）都会立即尝试打开**。
  - 等待/连接过程中「■ 停止 (Stop)」可用，点击后立即取消（`wait_preloader_port(..., stop_evt=)`，
    实测 ~0.3s 退出）；连接成功后「开始」置灰、「停止」等价于断开。
  - 连接 kernel META 口带时间预算重试（默认 **75s**）：真机实测 ATEMATEX 后 kernel META 口
    (0E8D:2007) 很快出现，但设备侧 META 服务还要约 30s 才就绪——厂商 `MetaCore.log` 同样先写失败
    (error 31) 约 30s 才收到首个 `FT_IS_ALIVE_CNF`；本工具先等 0.5s，再以 2s 间隔反复「重开端口 +
    IS_ALIVE 握手」（`Write timeout` / 无应答都继续重试，端口换号自动跟随），最长 75s；重试中
    「■ 停止」随时取消，状态栏显示重试次数与已等秒数。
  - **无需 LID 映射文件**：LID 是 MTK NVRAM 逻辑记录号，内置映射 `BT=1, WIFI=55, BSN=78`
    （`mtk_sn/constants.py: AP_LID_NUMBERS`）已覆盖本机，GUI 不再显示 LID 文件输入框。
  - 连接后读写 6 个字段、提交、日志（模拟器模式同样走「开始 / 停止」）。
- **ADB NVRAM (root) / ro.serialno**：adb 路径 + 设备下拉（`adb devices`）+ 预检/连接，读写 `bt` / `wifi` / `bsn`
  （`nvram_tool writehex` + 整条读回校验）；“写 BSN 时同步 ro.serialno”复选框默认勾选，
  勾选时 BSN 超过 19 字符（LK `LK_SERIAL_MAX`）在提交前直接拦截报错；写入后自动刷新并显示
  `serialno: ro.serialno=… ro.boot.serialno=… para.MTK_DEVICE_ID=… bsn=… [OK|PENDING REBOOT|MISMATCH]`；
  带「重启设备 (adb reboot)」按钮（确认后执行 `adb reboot`）；
  IMEI1/IMEI2/SN(Barcode) 不在 AP NVRAM（当前固件无 CCCI modem），面板内明文提示改走 META 页。
  每个 Tab 有独立日志框；后台线程只经队列投递 UI 更新（不在 worker 线程碰 Tk 控件）。
- 线程安全修复：`SerialTransport` 读写与 `close()` 共用一把锁并带 `closed` 标记，`MetaLink` 在传输已关闭时
  立即返回空——解决「连接卡住时点断开」触发 pyserial 并发 close/read 的
  `byref() argument must be a ctypes instance, not 'NoneType'`。

## 4. 待办 / 已知限制

- **adb 在线（Android 启动完成）时**：BT/WIFI/BSN 可直接 `--adb read/write` 读写真实 AP NVRAM 文件；
  IMEI1/IMEI2/SN(Barcode) 仅存在于 modem NVRAM（`/mnt/vendor/nvdata/md/NVRAM/...`），本机
  k6897v1_64 固件无 CCCI/modem（内核 `CONFIG_MTK_CCCI_DEVICES=n`），md 目录为空，无法真机写入或读回验证。
- IMEI、SN(Barcode) 采用 AP FILE_OPERATION 文件通道，绕开 M700 上不通的 modem META (MDSLA /
  chan 0x64) 与不可达的 modem LID NVRAM 原语。真机读侧已实测；真机 `SENDFILE` 写侧（peer 是否带
  8 字节零头、CNF send_result 语义）与 barcode 实际文件名（MP09_001 / LD09_001 / 其他）需设备
  在 kernel META 口空闲时用 `file discover` / `file push` 最终确认；可用 `--no-peer-hdr` 切换 peer 头。
- 写入后 modem 可能缓存旧 IMEI，通常重启设备生效。
- `SP_META_SetCleanBootFlag_r` 的实际 FT/Utility 帧未确认。
- 清理记录：`SN_Setup.ini` 已恢复为原厂（与 `.bak` md5 一致 `aa05d48a…`），被改过的版本保存在
  `SN_Setup.ini.edited_bak`。
