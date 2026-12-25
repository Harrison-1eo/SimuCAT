# SimuCAT Phase 1 复审报告（2026-12-25）

> **状态更新：** 本文件是基线 `97b48dc` 的首轮原始发现与证据，保留原行号不再改写。6 项 P1 和绝大多数 P2 已在 `5278943`、`1a175d0`、`5a55a0b` 及后续提交中修复并加回归；当前发布结论、验证证据和已声明限制见 `PHASE1_RELEASE_REPORT_2026-12-25.md`。请勿把本文件的历史“当前不可发布”结论当作最终树状态。

- 审查基线：`phase1-hardening` 分支，HEAD `97b48dc`（审查时相对 `origin/phase1-hardening` ahead 1）
- 范围：README 所声明的 Phase 1（3 轴 Lexium 18ME CSP + DC SYNC0、软 ESC、CoE/SDO、ESI/SII、传输、CLI、构建/CI/打包）
- 方法：逐模块源码审查 + 独立子审查 + 从当前 HEAD 重新构建 + 单测/ASan/L3/真实 SOEM/安装/独立探针。审查未修改任何源码；本报告是唯一新增文件。
- 未审：Phase 2/3 roadmap。已明确声明不做的 FoE/EoE/SoE、SDO Block、多模式 CiA 402 等不按缺陷计数。

## 结论

**正常路径已经可用，但当前 HEAD 还不是“Phase 1 完善、可推广、可发布”的状态。未发现 P0 级内存破坏或可直接远程利用的漏洞；有 6 项 P1 发布/安全/协议阻断项、22 项 P2、32 项 P3/工程质量缺口。**

核心 3 轴路径实测是可工作的：Ubuntu 24.04 / GCC 13.3 下 Release 与 ASan/UBSan 均 14/14 ctest 通过；未修改的 SOEM v1.4.0 over veth 可以识别 3 个 12B/28B PDO 的 Lexium 18ME，进入 OP、1ms DC SYNC0、CSP 260 周期，WKC 9/9；4136 帧 PCAP 通过 Python 审计且 tshark 0 malformed；安装后下游 CMake consumer 和搬家后的 CPack 解包 CLI 都通过；官方 LXM18ME V001 ESI 的可选测试也通过（105 objects / 2142 assertions）。这些是真实的正面结果，不是旧的“只看 WKC/打印 PASS”。

但下面的 P1 说明：**CI 新打包步骤会必然失败；SII Reload 标准命令被写错且测试固化了错值；标准 SOEM 大对象分段 SDO 不成立；PD watchdog 可被不完整写绕过；合法 FMMU 组合被拒绝；Unix socket 路径检查缺少目录 owner 边界。** 建议修复 P1、处理 P2 中的可推广性/安全项，再打发布 tag 或宣称 CI/Phase 1 完整。

## 已实测通过

- 当前 HEAD 在 Ubuntu 24.04 容器重新构建：Release ctest **14/14**，Debug ASan/UBSan ctest **14/14**。
- `make check-release`、`make check-asan`：单测 + CLI contract + demo + verify_pcap + tshark malformed=0，通过。
- L3：真实未修改 SOEM v1.4.0，3 台 12B RxPDO / 28B TxPDO，SM0/1=256B，SM2/3=12/28B，DC Delay 0/300/600ns，WKC 9/9，SW=0x1237、Error=0，260 cycles；4136 帧、tshark malformed=0；SIGTERM 后 CLI exit 143。
- 可选 `SIMUCAT_VENDOR_ESI`：10/10 用例、2142 assertions、105 objects 通过。
- 安装：`cmake --install`、普通 CMake consumer（不设置 C++20）、CPack TGZ、解包到其他 cwd 后运行 demo，均通过。
- 正常 CLI：`inspect-esi --require-phase1`、`sii-compile --alias 101`、默认 demo（SW=0x1237、Err=0）、signal 清理、PCAP quota/原子发布、默认私有 Unix socket、安装数据路径优先于恶意 cwd，均通过。
- 旧审计中的多项问题已修复：CA WO 泄露、非法动态 PDO 映射、SDO 超长截断、6502h CSP bit、非法模式继续运动、齿轮比热改、递归栈、UDP fail-closed、InMemory ABBA、PCAP 符号链接/原子发布、Unix credentials/peer pin 等。

## P1 — 应先修复

### P1-1 CI 的 CPack 断言在 `set -euo pipefail` 下以 SIGPIPE 141 必然失败

[.github/workflows/ci.yml:37](/home/harrison/SimuCAT/.github/workflows/ci.yml#L37)、[ci.yml:54–59](/home/harrison/SimuCAT/.github/workflows/ci.yml#L54)

该 step 开启 `set -euo pipefail`，随后使用 `tar -tzf "$TGZ" | grep -q '^simucat-.*/bin/simucat$'`。`grep -q` 命中后提前退出，`tar` 继续写入被关闭的管道而收到 SIGPIPE，pipeline 返回 141，`set -e` 中止。用当前仓库 `git archive` 产生的 tar 和同一条 bash 命令复现：`pipeline_rc=141`。因此 `linux-unit` 新增的 Install/package/consumer step 每次都会停在这里，后面的解包/demo gate 从未执行。

修复：先把 `tar -tzf "$TGZ"` 输出到临时文件，再对该文件逐条 `grep -q`；不要对 tar 管道配 `grep -q` + pipefail。

### P1-2 SII Reload 命令值写错，测试和文档固化了错误值

[esc_core.cpp:695–736](/home/harrison/SimuCAT/libs/ecat_sim/src/esc_core.cpp#L695), 尤其 [727–735](/home/harrison/SimuCAT/libs/ecat_sim/src/esc_core.cpp#L727)；错误测试 [test_hardening.cpp:113–150](/home/harrison/SimuCAT/tests/unit/test_hardening.cpp#L113)、[test_release_gates.cpp:342–346](/home/harrison/SimuCAT/tests/unit/test_release_gates.cpp#L342)

ET1100 Register Description §3.44 Table 65（[官方 ET1100 datasheet v2.1](https://download.beckhoff.com/download/Document/io/ethercat-development-products/ethercat_et1100_datasheet_v2i1.pdf)）规定 0x0502 Command[10:8]：`001` Read、`010` Write、`100` **Reload**；`011` 是 Reserved/invalid。代码却把 `0x0300` 当 Reload；对真正的 `0x0400` 不进入任何分支，只把 ctrl 重置为能力位后返回 WKC=1。结果是符合规范的主站 Reload 既不校验 CRC 也不重载配置，而保留命令 0x0300 会直接重写活动 SM 配置。当前两处测试把 0x0300 当标准，必须一并改掉。

注：SOEM v1.4.0 `ethercattype.h` 也写着 `EC_ECMD_RELOAD=0x0300`，但该枚举在 SOEM 源树中没有任何调用点，不能作为硬件规范依据。旧 `PHASE1_AUDIT_REPORT.md` 第 75 条“标准是 0x0300”的修复方向本身是错误的。

修复：将 `cmd==0x04` 作为 Reload；`0x03` 置 invalid-command error，不清配置。修正测试和旧审计结论，补 `0x0400` 的正向测试。

### P1-3 分段 SDO 下载硬编码 7 字节段，标准 SOEM 大对象下载失败

[coe_engine.cpp:1185–1204](/home/harrison/SimuCAT/libs/ecat_sim/src/coe_engine.cpp#L1185)、[coe_engine.cpp:1352–1363](/home/harrison/SimuCAT/libs/ecat_sim/src/coe_engine.cpp#L1352)

服务端要求每个 download segment 的 SDO body 恰好 8 字节（命令 1B + 数据 7B），且非末段必须 `n==0`；CoE 的 mailbox frame 长度可直接决定段数据长度，只有最小 8 字节 SDO 段才使用 n 字段。SOEM `ecx_SDOwrite()` 的段长度算法是 `maxdata = mbx_l - 0x10`，首段后 `maxdata += 7`，写 `framedatasize+3` 字节的 SDO body。对 256B mailbox，超过约 240B 的对象会发送约 247B 的段；当前服务端用 `06070010` DataTypeLengthMismatch 拒绝。探针以 80B 对象、128B mailbox 发送合法的 16B 非末段：`cmd=80 abort=06070010`；同数据改 7B 段才成功。

修复：按实际 SDO/mailbox 长度计算 download segment 有效数据；仅当段 body 为最小 8 字节时使用 n；非末段不要强制 7B。补 SOEM 风格的长段以及 128B/256B mailbox 回归。上传端固定 7B 是合法保守实现，但也建议按 mailbox 容量放大。

### P1-4 任意部分 SM2 写都会重置 PDI/PD 过程看门狗，安全超时可被无限续期

[esc_core.cpp:1173–1180](/home/harrison/SimuCAT/libs/ecat_sim/src/esc_core.cpp#L1173)、[1340–1343](/home/harrison/SimuCAT/libs/ecat_sim/src/esc_core.cpp#L1340)、[step_time:1536–1551](/home/harrison/SimuCAT/libs/ecat_sim/src/esc_core.cpp#L1536)

ET1100 的 PD watchdog trigger 在 SyncManager buffer 完整且成功写入后产生；当前只检查写入范围与 SM2 有任何重叠。20ms watchdog 进入 OP 后，每隔 10ms 只写 SM2 起始 1 字节，到 21ms 仍 `pd_watchdog_expired()==false` 且保持 OP；不写的对照组已转 SAFEOP/0x001B。写的 WKC 仍为 1。当前只处理 SM2，也未覆盖其它带 Control.6 watchdog 的 SM。

修复：只有完整覆盖并成功写整个 SM buffer（以及符合 Control.6 的 SM）才重置；把“部分写”当成安全触发是不可接受的。补 1B、前缀/后缀、跨界和 FMMU 部分写的回归。

### P1-5 FMMU 校验过严：合法的读/写重叠和物理别名被 0x001D/0x001E 拒绝

[esc_core.cpp:137–157](/home/harrison/SimuCAT/libs/ecat_sim/src/esc_core.cpp#L137)、[95–108](/home/harrison/SimuCAT/libs/ecat_sim/src/esc_core.cpp#L95)

ET1100 允许同一逻辑区由一张读 FMMU 与一张写 FMMU 分别映射、允许多张 FMMU 指向同一物理内存，并规定同方向重叠时低编号 FMMU 优先，而不是 AL 错误。当前 `validate_fmmus()` 对任何逻辑/物理重叠都返回 0x001D/0x001E，并把 active 且 type=0 的 FMMU 判非法。探针：FMMU0 Read、FMMU1 Write 都 logical 0..3 但 phys 0x1400/0x1500；两者都写成功，SafeOp 却失败，`state=2 err=1 code=0x1D`。这不影响当前 SOEM 示例的 disjoint 标准布局，但与你宣称的通用 4-port/FMMU 语义不一致，也会拒绝部分标准主站布局。

修复：按 ET1100 规则形成“读选中一张、写选中一张”的合并视图；同方向重叠低编号优先、允许物理别名。若有意保守禁止，必须清楚标记为私有约束而不是 ET1100 错误。

### P1-6 Unix socket 目录安全未检查目录 owner，可被别的 UID 重命名/移走

[transport.cpp:156–199](/home/harrison/SimuCAT/libs/ecat_sim/src/transport.cpp#L156)（尤其 [176–185](/home/harrison/SimuCAT/libs/ecat_sim/src/transport.cpp#L176)）；[trusted_directory_components:102–149](/home/harrison/SimuCAT/libs/ecat_sim/src/transport.cpp#L102)

`socket_directory_safe()` 只看 group/world 写位，不检查每个祖先目录的 `st_uid`。一个其他非 root UID 所有、mode 0755 的目录，对 owner 仍完全可写，可 rename/unlink 其下我们的 socket/子目录；检查却放行。探针：UID1000 在 UID1234 的 0755 目录下打开自己的 0700 child socket，`open=1`；UID1234 随后 `mv child child.renamed` 成功。symlink 检查同样只看 symlink owner，没有可信父目录上下文。默认 `/run/user/$uid` 或私有 XDG 路径不受影响；但这是调用者指定 socket 路径时的真实边界绕过，可导致本地路径劫持/DoS。

修复：祖先目录 owner 必须是 euid 或 root（root 目录可由 root 改但 root 已可信；其它 UID 即使 0755 也不可信）；Linux 用 `openat2(RESOLVE_NO_SYMLINKS)`/`O_NOFOLLOW` + 目录 fd，让 bind/unlink 使用同一目录句柄。

## P2 — 应修/评估

1. **`--bind ""` 被静默改成 `0.0.0.0`**（[main.cpp:1355–1356](/home/harrison/SimuCAT/apps/simucat_cli/src/main.cpp#L1355)）。空值本应报错/保持 127.0.0.1，却扩大监听；必须同时显式 `--allow-unauthenticated`，故非未授权绕过，但仍是脚本变量为空时的 footgun。应拒绝空值。
2. **demo 验收容差偏松，且 `--pcap` 不要求最低帧数**（[main.cpp:61](/home/harrison/SimuCAT/apps/simucat_cli/src/main.cpp#L61)、[813–825](/home/harrison/SimuCAT/apps/simucat_cli/src/main.cpp#L813)）。名义 50 cycles 的 3,000,000 counts 行程用 131,072 counts 容差（约 4.4%；正常演示 Pos=3060000/Cmd=3000000/FErr=-60000 已用掉一半）；固定两拍滞后或 4.4% 比例误差仍 exit 0。post-WKC checks 已不再是旧的假绿，但应收紧并输出实测容差。
3. **当前 HEAD 未推送，Actions 从未运行当前提交**（`git status` 显示 ahead 1；GitHub 最新 run 的 head 是 55eea7e）。新增 macos-unit、CPack 断言、make ASAN 等只验证旧 HEAD，不能称“当前 CI 全绿”。修 P1-1 后 push 并等 3 job 全绿。
4. **数字参数按 base 0 解析**（[main.cpp:308–318](/home/harrison/SimuCAT/apps/simucat_cli/src/main.cpp#L308)；[soem_lexium3_probe.c:227](/home/harrison/SimuCAT/tests/integration/soem_lexium3_probe.c#L227)）。`--alias 0101`=65，`--cycles ' 50'`、`+60`、`0x32` 可通过；实机 probe `--step 020000` 越过安全检查（8192）而非 20000。应只接受严格十进制（或显式文档化 0x）。
5. **YAML 无法设置 `max_deceleration_cps2`**（[cia402_servo.hpp:42–43](/home/harrison/SimuCAT/libs/ecat_sim/include/simucat/cia402_servo.hpp#L42)、[topology_loader.cpp:278–361](/home/harrison/SimuCAT/libs/ecat_sim/src/topology_loader.cpp#L278)）。配置字段存在而 `apply_slave_kv` 没有分支，输入该 key 反而报 unknown；只有加速度可配。垂直轴/安全调参不能设置独立减速度。应补 YAML 分支和范围校验。
6. **0x0900/0x0910 的特种写语义不完整**（[esc_core.cpp:160–176](/home/harrison/SimuCAT/libs/ecat_sim/src/esc_core.cpp#L160)、[1502–1508](/home/harrison/SimuCAT/libs/ecat_sim/src/esc_core.cpp#L1502)、[topology_graph.cpp:501–506](/home/harrison/SimuCAT/libs/ecat_sim/src/topology_graph.cpp#L501)）。仅 exact BWR 0x0900 可用；标准主站 FPWR/APWR 0x0900 得 WKC0 且不刷新端口时间；0x0910 直接写也被只读过滤。应以特殊功能寄存器路由处理这些 access，并让 TopologyGraph 按范围重叠识别。
7. **0x0990 读回不是下一 SYNC0，而永久是最后写入的 Start Time**（[esc_core.cpp:388–421](/home/harrison/SimuCAT/libs/ecat_sim/src/esc_core.cpp#L388)、[1087–1096](/home/harrison/SimuCAT/libs/ecat_sim/src/esc_core.cpp#L1087)）。首个 pulse 后 `next_sync0=11ms` but `read_u64(0x0990)==10ms`。应将运行时 next_sync0 镜像到该读寄存器，同时保留独立 start 字段。
8. **0x0984 bit0 语义错误**（[esc_core.cpp:408–418](/home/harrison/SimuCAT/libs/ecat_sim/src/esc_core.cpp#L408)）。它是 “First SYNC0 pulse pending”，首个 pulse 后应清零；代码用 `sync0_active()`，一直保持 1。应基于 `sync0_count==0 && armed` 等状态；bit2 plausibility 也未实现。
9. **SM 配置可写性用 AL 状态而非 SM Enable 位**（[esc_core.cpp:999–1008](/home/harrison/SimuCAT/libs/ecat_sim/src/esc_core.cpp#L999)、[1043–1056](/home/harrison/SimuCAT/libs/ecat_sim/src/esc_core.cpp#L1043)）。在 PreOp 即使 SM Enable=1 也可写 start/length/control（探针把 SM2 0x1800→0x1900 得 WKC1）；SafeOp 中禁用 SM 的合法改写也被一概拒绝。应按 `activate&1` 和寄存器粒度控制。
10. **SM 控制字保留模式/方向不校验、length=1 被当启用**（[esc_core.hpp:69–72](/home/harrison/SimuCAT/libs/ecat_sim/include/simucat/sim/esc_core.hpp#L69)、[esc_core.cpp:77–84](/home/harrison/SimuCAT/libs/ecat_sim/src/esc_core.cpp#L77)）。SM3 control=0x2C（direction=11）与 SM2 control=0x65（mode=01）都能进 SafeOp；ET1100 不支持这些保留值。应校验 control 位并拒绝 process SM length<=1。
11. **空 SM1 读 WKC0 可被 BRD 的 bitwise-OR 与 FMMU 逻辑读绕过**（[esc_core.cpp:953–962](/home/harrison/SimuCAT/libs/ecat_sim/src/esc_core.cpp#L953)、[1243–1284](/home/harrison/SimuCAT/libs/ecat_sim/src/esc_core.cpp#L1243)）。FPRD 得0，BRD 得1，按 FMMU 的 LRD 也得1；会暴露旧邮箱字节。应将 mailbox-empty guard 提升到统一读入口，或禁止 mailbox 被 FMMU 映射。
12. **被 validator 拒绝的循环 PDO 仍先使能并走一拍 CSP 才 fault**（[cia402_servo.cpp:900–915](/home/harrison/SimuCAT/libs/ecat_sim/src/cia402_servo.cpp#L900)、[964–981](/home/harrison/SimuCAT/libs/ecat_sim/src/cia402_servo.cpp#L964)、[1013–1015](/home/harrison/SimuCAT/libs/ecat_sim/src/cia402_servo.cpp#L1013)）。SwitchedOn 帧同时带 cw=0x000F/target=500000 和非法 60FE:1 时，先走 4294 counts 才进入 FaultReactionActive；安全顺序错误。应在任何状态机/physics 前取失败并 fault，阻止本帧 enable。
13. **1C32/1C33 周期对象与真实 DC 周期不一致**（[cia402_servo.cpp:145–153](/home/harrison/SimuCAT/libs/ecat_sim/src/cia402_servo.cpp#L145)、[245–285](/home/harrison/SimuCAT/libs/ecat_sim/src/cia402_servo.cpp#L245)）。`set_cycle_time_us(2500)` 只改 :2 不改 :10；SDO 写 :2=2ms 成功 ACK 但 :10/DC 仍 1ms。应设唯一真值并同步/拒绝写入。
14. **通用 ESI 路径丢弃 Object 级 `<Access WriteRestrictions="PreOP">`**（[esi_model.hpp:122–132](/home/harrison/SimuCAT/libs/ecat_esi/include/simucat/esi/esi_model.hpp#L122)、[esi_parser.cpp:745](/home/harrison/SimuCAT/libs/ecat_esi/src/esi_parser.cpp#L745)、[coe_engine.cpp:145–149](/home/harrison/SimuCAT/libs/ecat_sim/src/coe_engine.cpp#L145)）。含子项对象或 VAR 外路径会成 RW 并在 SafeOp/OP 允许写。参考 ESI 把限制定在 SubItem，所以当前 Lexium 模型未触发；通用性/访问控制仍错。应保存并继承 object 级 restriction。
15. **UDP 超长数据报在源认证前返回且不消费，可饿死合法 peer**（[transport.cpp:1125–1141](/home/harrison/SimuCAT/libs/ecat_sim/src/transport.cpp#L1125)、[1056–1074](/home/harrison/SimuCAT/libs/ecat_sim/src/transport.cpp#L1056)）。接收 buffer=1514 时非 peer 发 2000B + 合法 peer 60B，连续 poll 都 EMSGSIZE，合法包永不出现；CLI 默认 65536B 不受影响，MiniMaster 1578B 受影响。应在尺寸错误时先查源并消费，或内部统一收最大 UDP。
16. **Veth 自发送跟踪无 TTL，4096 后发送永久 ENOBUFS**（[transport.cpp:1429–1451](/home/harrison/SimuCAT/libs/ecat_sim/src/transport.cpp#L1429)、[1508–1531](/home/harrison/SimuCAT/libs/ecat_sim/src/transport.cpp#L1508)、[1546–1549](/home/harrison/SimuCAT/libs/ecat_sim/src/transport.cpp#L1546)）。只靠后续收到自己的 PACKET_OUTGOING 才删除，超限只 close/reopen 能恢复；并发下 sendto 后才 emplace 有漏抑制窗口。应有 TTL/溢出淘汰、无竞态登记。
17. **MiniMaster 接受与当前请求不关联的应答**（[mini_master.cpp:39–51](/home/harrison/SimuCAT/libs/ecat_sim/src/mini_master.cpp#L39)、[101–112](/home/harrison/SimuCAT/libs/ecat_sim/src/mini_master.cpp#L101)、[856–874](/home/harrison/SimuCAT/libs/ecat_sim/src/mini_master.cpp#L856)）。低层及 cyclic_dc_lrw 只检查 data size，不校验 dg idx/cmd/station；颠倒两份应答会返回错误寄存器字节和 WKC 1。应关联 idx/地址/命令，失配丢包并等到 deadline。
18. **MiniMaster mailbox counter 一次失步后永久拒绝正常 SDO**（[mini_master.cpp:304–344](/home/harrison/SimuCAT/libs/ecat_sim/src/mini_master.cpp#L304)）。`last_rx_counter_` 在 index/sub 校验前更新，只接受绝对 1..7 后继，无重同步窗口；丢一包非目标回复后所有 SDO 失败，只有 reset_mailbox_counters 才恢复。
19. **MiniMaster 超时只是每次 recv 的 500ms，高层操作可挂几十秒**（[mini_master.cpp:192–219](/home/harrison/SimuCAT/libs/ecat_sim/src/mini_master.cpp#L192)、[304–317](/home/harrison/SimuCAT/libs/ecat_sim/src/mini_master.cpp#L304)、[454–543](/home/harrison/SimuCAT/libs/ecat_sim/src/mini_master.cpp#L454)）。read_sii_identity 7 个读每个最多 10s，mailbox poll 32×500ms，分片再叠加；无整体 deadline/退避。应共享截止时间。
20. **SII 解析器把 Phase 1 Lexium 假设当通用结构规则，拒绝真实设备 SII**（[sii_compiler.cpp:663–670](/home/harrison/SimuCAT/libs/ecat_sii/src/sii_compiler.cpp#L663)、[609–615](/home/harrison/SimuCAT/libs/ecat_sii/src/sii_compiler.cpp#L609)、[728–732](/home/harrison/SimuCAT/libs/ecat_sii/src/sii_compiler.cpp#L728)）。零长度 SM 合法（由 PDO 推导容量）、固定 IO 区 0x0F00 合法、非 0x1600/1A00 索引属于厂商扩展；EtherCrab 真实 dump 中 akd/el2004 报 capacity、el2828/el2889 报 outside RAM、el2262 报 index，均 CRC 正确且 `slaveinfo` 可读。应把结构校验与 Lexium 能力门分层；现在 `EscCore::load_sii_image` 会因 `valid=false` 直接不加载。
21. **同一 Device 重复 Object Index 被静默接受并合并/覆盖**（[esi_parser.cpp:733–916](/home/harrison/SimuCAT/libs/ecat_esi/src/esi_parser.cpp#L733)、[coe_engine.cpp:127–167](/home/harrison/SimuCAT/libs/ecat_sim/src/coe_engine.cpp#L127)）。两个 0x2000（Name A UDINT / B UINT）都接受，后者覆盖前者；应解析时拒绝重复 index。
22. **Phase 1 能力门接受 PDO 指向未启用额外 SM**（[esi_parser.cpp:1170–1172](/home/harrison/SimuCAT/libs/ecat_esi/src/esi_parser.cpp#L1170)、[1308–1323](/home/harrison/SimuCAT/libs/ecat_esi/src/esi_parser.cpp#L1308)、[sii_compiler.cpp:717–732](/home/harrison/SimuCAT/libs/ecat_sii/src/sii_compiler.cpp#L717)）。把 RxPDO 从 SM2 改连到 enable=0 的新 SM 后 phase1_error 仍空、compile ok；这种设备主站无法建立 PDO。关联校验必须要求 enable=1。

## P3 — 低风险加固、工程/文档缺口

1. `--pcap-max-bytes 24..99` 成功退出但只发布 24B/0 packet 的 PCAP，并称 saved prefix valid（[pcap_recorder.cpp:145–149](/home/harrison/SimuCAT/libs/ecat_proto/src/pcap_recorder.cpp#L145)、[413–431](/home/harrison/SimuCAT/libs/ecat_proto/src/pcap_recorder.cpp#L413)、[main.cpp:793–796](/home/harrison/SimuCAT/apps/simucat_cli/src/main.cpp#L793)）；`verify_pcap.py` 反而会拒绝。拒绝无法装下首包的 quota 或在 demo 要求 ≥1 帧。
2. release 二进制内仍保留 PCAP 的 `SIMUCAT_TEST_ONLY_PCAP_POST_PUBLISH_FAULT` 故障环境钩子（[pcap_recorder.cpp:76–96](/home/harrison/SimuCAT/libs/ecat_proto/src/pcap_recorder.cpp#L76)、[258–262](/home/harrison/SimuCAT/libs/ecat_proto/src/pcap_recorder.cpp#L258)）；实测 `throw-after-fclose` 使 CLI abort(134) 并留下 0600 临时文件，因为 main 无顶层 catch，terminate 未展开 PcapAbortGuard。应以编译宏隔离 test seam，并加异常清理。
3. CMake 路径没有 Makefile 的最低编译器检查（[CMakeLists.txt:1–15](/home/harrison/SimuCAT/CMakeLists.txt#L1)、[Makefile:8–11](/home/harrison/SimuCAT/Makefile#L8)）；Ubuntu 20.04 GCC 9.4 `cmake --preset` 成功后 `span` 不存在才 50 个错误。README 有提示，但应 configure-time `try_compile`。
4. README 说 inapplicable options 会 exit 2，但 `--pcap-max-bytes` 不带 `--pcap` 被接受且忽略（[main.cpp:1275–1296](/home/harrison/SimuCAT/apps/simucat_cli/src/main.cpp#L1275)、[1300–1328](/home/harrison/SimuCAT/apps/simucat_cli/src/main.cpp#L1300)）。
5. SOEM L3 master 不要求 `ec_slavecount==3`/身份匹配，循环 `min(count,3)`，最终位置容差 500000 counts；少 1–2 台也可能打印 “All 3 axes PASSED”。`run_soem_test.sh` 不解析 slaveinfo（[soem_lexium3_csp.c:64–74](/home/harrison/SimuCAT/tests/integration/soem_lexium3_csp.c#L64)、[120](/home/harrison/SimuCAT/tests/integration/soem_lexium3_csp.c#L120)、[126–183](/home/harrison/SimuCAT/tests/integration/soem_lexium3_csp.c#L126)）。
6. L3 脚本硬编码 `gcc -I/usr/local/include/soem … -lsoem` 与 `slaveinfo`；probe 的交叉编译只写 “cross-built with aarch64-linux-gnu-gcc”，没有可复现命令（[run_soem_test.sh:90–99](/home/harrison/SimuCAT/tests/integration/run_soem_test.sh#L90)、[hardware-verification.md:26](/home/harrison/SimuCAT/docs/hardware-verification.md#L26)）。应支持 SOEM_PREFIX/参数与 `command -v` 检查。
7. CPack 同时 install 顶层 README/hardware/log 与整目录 docs，包内有重复文档和已明确过时/“不作为证据”的 12-23 旧日志（[CMakeLists.txt:60–67](/home/harrison/SimuCAT/CMakeLists.txt#L60)、[hardware-verification.md:112–115](/home/harrison/SimuCAT/docs/hardware-verification.md#L112)）。只装当前版本，旧材料放 history 或排除。
8. Docker 已 pin base digest 与 SOEM commit，但 apt 包无版本/snapshot，仍 root、默认 capabilities、bridge 网络；建议 apt snapshot/锁版本、`cap_drop: ALL` 后只加 NET、network none（[Dockerfile.dev:10–21](/home/harrison/SimuCAT/docker/Dockerfile.dev#L10)、[docker-compose.ci.yml:6–19](/home/harrison/SimuCAT/docker/docker-compose.ci.yml#L6)）。
9. `--force` 允许输出路径等于输入源，`sii-compile --esi x.xml --out x.xml --force` 把 ESI 覆盖成 2048B SII；应拒绝同 inode/canonical 路径（[main.cpp:555–560](/home/harrison/SimuCAT/apps/simucat_cli/src/main.cpp#L555)、[1063–1070](/home/harrison/SimuCAT/apps/simucat_cli/src/main.cpp#L1063)）。
10. CI 只生成 CPack TGZ 后立即丢弃，无 artifact 上传、SHA256/签名；用户只能自行从源码构建且不能校验产物（[ci.yml:51–66](/home/harrison/SimuCAT/.github/workflows/ci.yml#L51)）。
11. SII Write Enable 不跨帧自动清零、错误位不锁存（[esc_core.cpp:701–704](/home/harrison/SimuCAT/libs/ecat_sim/src/esc_core.cpp#L701)、[715–736](/home/harrison/SimuCAT/libs/ecat_sim/src/esc_core.cpp#L715)）：帧后读 0x0502 仍是 0x0041。应在 SOF 清 enable，显式保存错误位。
12. DC Pulse Length / single-shot / acknowledge 模式，0x0981 auto-activation/debug、0x0984 bit2 均未建模（[esc_core.hpp:84–113](/home/harrison/SimuCAT/libs/ecat_sim/include/simucat/sim/esc_core.hpp#L84)、[esc_core.cpp:106–112](/home/harrison/SimuCAT/libs/ecat_sim/src/esc_core.cpp#L106)、[1115–1133](/home/harrison/SimuCAT/libs/ecat_sim/src/esc_core.cpp#L1115)）。cycle=0 直接不武装，所以 single-shot 永远不会发；要么实现，要么写入时拒绝并文档化。
13. MailboxRouter 不校验接收 SM0 counter，重复/旧请求会重复执行（[mailbox_router.cpp:10–18](/home/harrison/SimuCAT/libs/ecat_sim/src/mailbox_router.cpp#L10)、[64–95](/home/harrison/SimuCAT/libs/ecat_sim/src/mailbox_router.cpp#L64)、[coe_engine.cpp:687](/home/harrison/SimuCAT/libs/ecat_sim/src/coe_engine.cpp#L687)）。应按 channel/type 检查 1..7 counter并处理重复。
14. PD watchdog 超时后写 0x0420=0 不能清 expired/0x0440（[esc_core.cpp:1134–1144](/home/harrison/SimuCAT/libs/ecat_sim/src/esc_core.cpp#L1134)、[1536–1551](/home/harrison/SimuCAT/libs/ecat_sim/src/esc_core.cpp#L1536)）。应为 0x0420 增加禁用的副作用并复位状态。
15. 离开 OperationEnabled 后 6077h actual torque 不刷新（[cia402_servo.cpp:886–890](/home/harrison/SimuCAT/libs/ecat_sim/src/cia402_servo.cpp#L886)、[981–1011](/home/harrison/SimuCAT/libs/ecat_sim/src/cia402_servo.cpp#L981)、[1061](/home/harrison/SimuCAT/libs/ecat_sim/src/cia402_servo.cpp#L1061)）：失能/QuickStop/Fault 后仍显示上次 1000。应在非使能路径清零/衰减。
16. 每次 SDO 写都复制整个 Object Dictionary（[coe_engine.cpp:1086](/home/harrison/SimuCAT/libs/ecat_sim/src/coe_engine.cpp#L1086)、[1132](/home/harrison/SimuCAT/libs/ecat_sim/src/coe_engine.cpp#L1132)、[1230](/home/harrison/SimuCAT/libs/ecat_sim/src/coe_engine.cpp#L1230)、[806–807](/home/harrison/SimuCAT/libs/ecat_sim/src/coe_engine.cpp#L806)）；大 OD 下小而持续请求产生内存带宽放大；应只快照受影响对象/undo log。
17. `build_bus` 对 programmatic `TopologyConfig` 不检查 `clock_drift_ppm`、gear 等，且忽略 `set_clock_drift_ppm` 返回值（[topology_loader.cpp:363–393](/home/harrison/SimuCAT/libs/ecat_sim/src/topology_loader.cpp#L363)、[1046](/home/harrison/SimuCAT/libs/ecat_sim/src/topology_loader.cpp#L1046)、[1066](/home/harrison/SimuCAT/libs/ecat_sim/src/topology_loader.cpp#L1066)）；NaN drift/gear=0 build 仍 ok 并被静默当 0/1。YAML 路径会拒绝，公开 API 不会。
18. `TopologyLoader::parse_file` 的 regular/size 检查与打开之间存在 TOCTOU；换 FIFO 可阻塞，换增长文件可超过 8MiB 后分配（[topology_loader.cpp:496–526](/home/harrison/SimuCAT/libs/ecat_sim/src/topology_loader.cpp#L496)）。应打开后 fstat + 流式限长读。
19. link down 后 Port Descriptor 0x0007 的 MII 位不清（[esc_core.cpp:342–350](/home/harrison/SimuCAT/libs/ecat_sim/src/esc_core.cpp#L342)、[topology_graph.cpp:193–217](/home/harrison/SimuCAT/libs/ecat_sim/src/topology_graph.cpp#L193)）；主站会误判端口存在。若 MII 是静态语义，应把描述/行为统一。
20. `serve_transport` 不读 `transport.last_error()` 的 recv 错误；非阻塞 send EAGAIN 被当致命并 break（[topology_graph.cpp:568–592](/home/harrison/SimuCAT/libs/ecat_sim/src/topology_graph.cpp#L568)、[575–579](/home/harrison/SimuCAT/libs/ecat_sim/src/topology_graph.cpp#L575)）。应区分为超时/致命、带出详细错误，并有界等可写。
21. DataType 数组型 SubItem 展开不更新 derived_bits，并静默忽略显式 SubIdx（[esi_parser.cpp:517–550](/home/harrison/SimuCAT/libs/ecat_esi/src/esi_parser.cpp#L517)、[573–575](/home/harrison/SimuCAT/libs/ecat_esi/src/esi_parser.cpp#L573)）；示例 S 的 top bit_size=16 但 subitems 覆盖到 32。应补位长汇总和 SubIdx 冲突检查。
22. XML declaration 仅检查位置不检查语法（[xml_dom.cpp:173–178](/home/harrison/SimuCAT/libs/ecat_esi/src/xml_dom.cpp#L173)、[246–261](/home/harrison/SimuCAT/libs/ecat_esi/src/xml_dom.cpp#L246)）：`<?xml?><A/>`、`<?xml hello?><A/>` 都被接受。应解析 version/encoding/standalone 要求。
23. XML 命名空间保留前缀/空前缀声明不校验（[xml_dom.cpp:380–397](/home/harrison/SimuCAT/libs/ecat_esi/src/xml_dom.cpp#L380)）：`xmlns:xml="urn:wrong"` 或空绑定被接受；应强制 XML namespace 规则。
24. 属性不进入 200k node 预算（[xml_dom.cpp:200–201](/home/harrison/SimuCAT/libs/ecat_esi/src/xml_dom.cpp#L200)、[440–496](/home/harrison/SimuCAT/libs/ecat_esi/src/xml_dom.cpp#L440)）：8MB 单元素 708309 属性 → ~89MB RSS。应加属性总/内存预算。
25. 公共 `XmlParser::parse_file()` 不检查 regular file/size（[xml_dom.cpp:642–666](/home/harrison/SimuCAT/libs/ecat_esi/src/xml_dom.cpp#L642)）；FIFO 可阻塞。应复用 `parse_esi_file` 的防护或移除未用 API。
26. PCAP `write_packet` 传空 frame 会设 error_ = "not open"（[pcap_recorder.cpp:410–412](/home/harrison/SimuCAT/libs/ecat_proto/src/pcap_recorder.cpp#L410)），污染已成功的 capture，close 会删除有效前缀。空 frame 应作为独立参数错误，不污染状态。
27. `open_atomic` 忽略旧 `close_locked()` 的失败并清 error（[pcap_recorder.cpp:137–140](/home/harrison/SimuCAT/libs/ecat_proto/src/pcap_recorder.cpp#L137)）；复用 recorder 时会掩盖上一文件发布失败。
28. PCAP 秒字段 32-bit 在 2106 后静默回绕；时间戳倒退被静默钳到上一条（[pcap_recorder.cpp:415–420](/home/harrison/SimuCAT/libs/ecat_proto/src/pcap_recorder.cpp#L415)）。长期/通用库应拒绝或切 pcapng，并记录 clamp warning。
29. SII 解析只对 STRINGS/GENERAL 去重，FMMU/SyncM/TXPDO/RXPDO/DC 可重复合并；Enable=1 的 Unused SM 也通过（[sii_compiler.cpp:506–520](/home/harrison/SimuCAT/libs/ecat_sii/src/sii_compiler.cpp#L506)、[695–696](/home/harrison/SimuCAT/libs/ecat_sii/src/sii_compiler.cpp#L695)），与 phase1 校验口径不一致。
30. `TopologyLoader` 拒绝 `soft_limit_min == soft_limit_max`（[topology_loader.cpp:375–376](/home/harrison/SimuCAT/libs/ecat_sim/src/topology_loader.cpp#L375)），而 OD 验证/单测明确承认 607D 的 min==max 合法（[test_coe_servo_hardening.cpp:991](/home/harrison/SimuCAT/tests/unit/test_coe_servo_hardening.cpp#L991)）。同一配置的两个入口语义不一致；应定一致规则。
31. `build_bus` “先临时 preflight 再真实 add_slave”不是异常安全：真实 add_slave/on_init 分配/回调异常无回滚（[topology_loader.cpp:1031–1076](/home/harrison/SimuCAT/libs/ecat_sim/src/topology_loader.cpp#L1031)）；一旦中途抛出，调用者 bus 会留下来的一半节点。应构建临时 bus 后 swap 或加 scope guard。
32. `process_frame`/`step_to` 直接调用 behavior 回调，异常可逃逸；`serve_transport` 未捕获，会终止服务并留下状态（[topology_graph.cpp:91–99](/home/harrison/SimuCAT/libs/ecat_sim/src/topology_graph.cpp#L91)、[570–587](/home/harrison/SimuCAT/libs/ecat_sim/src/topology_graph.cpp#L570)）。异常安全边界应明确或捕获转 fatal error。

## 审查边界与未证实事项

- 未运行 macOS/Apple Clang；macOS 分支（sun_len、没有 SO_PASSCRED 的路径）只有静态走查，且当前 HEAD 的 Actions 没跑。本次 Linux/Ubuntu 24.04 结果不能代替 macOS 验证。
- 未在真实 RK3588 + 3×Lexium 上复跑 hardware probe，只能审阅 `docs/real-probe-*.log` 与脚本；旧 12-23 日志已由文档标为过时。
- 未做 fuzz/覆盖度测量/长时 soak；未现场触发磁盘满/OOM，只用 test seam 模拟。
- L3 用的 SOEM v1.4.0 确实通过 3 轴 CSP/DC；但这不覆盖 >240B 对象的分段 SDO、SDO Block、多 PDO alternative、长 SDO Info 等。硬件 probe 的小步长逻辑和实机数据未由本次独立重跑证实。
- 未持有可独立追溯的 Schneider 官方 ESI 原件来确认其“自编 fixture”来源/许可声明；但本地对 LXM18ME_V001 的可选测试通过 105 objects。
- 线程模型仍是单线程/非线程安全（README 有说明）；不要把它当 hard real-time 或实际安全认证设备。
- 当前 HEAD 相对 origin ahead 1，且审查中 WSL 曾重启过一次；核心结果来自重新复制/重新构建的同一提交。源码未被修改。

## 建议的修复顺序

1. 先修 P1-1（CI 必挂）；push 并让当前 HEAD 三个 job 全绿。
2. 协议阻断：SII Reload 0x0400 + 修正测试；SDO 长段；PD watchdog 完整写；FMMU 规范合并；Unix 目录 owner。
3. P2 优先：非法 PDO 帧先 fault 再使能；1C32/33/DC 周期一致性；object-level PreOP 限制；SDO 对象级去重/disabled SM；UDP/Veth/MiniMaster 鲁棒性；demo 收紧和 YAML max_deceleration。
4. 收尾：P3 文档/打包/CI/可靠性，并加对应回归；上线前给 release artifact + checksum，再做 3 轴实物验证和 macOS 验证。

---

### 附：独立审查覆盖

- `cli-release`：CLI/构建/安装/CI/文档/集成（返回 P1 1、P2 3、P3 11）。
- `esc-core`：EscCore/clock/MailboxRouter + TopologyGraph 契约（返回 P1 3、P2 6、P3 4）。
- `coe-servo`：CoE/SDO + CiA402（返回 P1 1、P2 3、P3 2）。
- `transport-topology`：传输/TopologyGraph/YAML/MiniMaster（返回 P1 1、P2 5、P3 4）。
- `proto-esi`：ecat_proto/ecat_esi/ecat_sii（返回 P2 3、P3 12，无 P0/P1）。
- 主审查：独立构建/ASan/L3/SOEM/安装/官方/vendor ESI 运行与源码复核，并补 max_deceleration 等交叉缺口。
