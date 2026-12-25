# SimuCAT Phase 1 加固与复审交付报告（2026-12-25）

基线：`phase1-hardening` 的 `97b48dc`。复审迭代提交：
`5278943` → `1a175d0` → `5a55a0b` → `b37a185` → `61c9063` → `90f21fa`
（后续文档提交以 `git log` 为准）。
本文件取代 `PHASE1_REVIEW_2026-12-25.md` 中“当前仍不可发布”的结论；后者保留为
首轮审查证据和原始行号记录。

## 结论

首轮审查的 6 项 P1 已全部在源码和回归测试中关闭；第二轮 3 个全新 subagent
又提出并已修复一批新的 P1/P2 回归。最终树已通过 Release/UBSan/ASan 单测、
正式 L3 SOEM、加固后的 Compose 能力模拟、CLI 合约、L2 PCAP 审计和
RK3588 实机无使能发现；可以在明确列出的 Phase 1 范围内视为可发布。

没有声称“所有 EtherCAT 设备通用”。Phase 1 目标仍是 3 轴 Lexium 18ME CSP +
1 ms DC SYNC0；不在范围内的能力在 README 的“Deliberate Phase 1 limits”中
明确列明。

## 当前验证（最新树）

- CMake `linux-release`：ctest **14/14** 通过。
- 独立 Debug ASan/UBSan：ctest **14/14** 通过（含泄漏检测）。
- 设置 `SIMUCAT_VENDOR_ESI=/vendor/LXM18ME_V001.xml`：全部 ctest **14/14**
  通过，官方 ESI 分支仍为 105 objects / 599 subindices / 53 data types。
- `make -j8 check-release`：单测、CLI contract、demo、verify_pcap 通过；
  tshark `_ws.malformed=0`，1052 帧 PCAP 通过结构审计。
- 加固后的 Compose 等价能力（`cap_drop: ALL`，仅 NET_ADMIN/NET_RAW 与
  测试所需的 CHOWN/FOWNER/SETUID，`network none`、只读根、/tmp tmpfs）：
  tar 解包、构建、ctest **14/14** 和完整 L3 均通过。
- L3：真实未修改 SOEM v1.4.0 over veth，3 台 12 B RxPDO / 28 B TxPDO，
  WKC 9/9，260 cycles，DC SYNC0；4136 帧 PCAP 通过 Python 审计，
  tshark malformed=0。非静态演示路径。
- RK3588（`rk3588-4eth` / topeet，aarch64）最新源码探针编译成功，经停 IgH、
  eth2 拉起的默认无使能发现模式 exit 0：3 台 Vendor 0xBC6 / Product
  0x96041 / Rev 1，supported_modes 0x3AD（CSP bit7），1C32:1=2、1C33:1=4、
  C13.05=1。后恢复 IgH，3 台重新枚举为 PREOP。同日此前已有 `--hold` 与
  `--step 1000 --confirm-enable` 成功日志，见 `docs/hardware-verification.md`
  和对应 `real-probe-*.log`；本次没有重复使能。
- 第二轮独立复审在 5278943 上验证过安装、无显式 C++20 的下游 consumer、
  CPack TGZ 解包运行和异地 cwd。后续修改只增加此安装文档过滤和源码加固，
  最终 CMake 构建与 CPack 目标仍通过。

## 已修复的第一轮 P1

1. CI 打包的 `tar | grep -q` 在 `pipefail` 下 SIGPIPE：先写 list 再 grep。
2. SII Reload 标准命令由错误的 0x0300 改为 0x0400；0x0300 被拒绝并保留配置。
3. CoE 大对象分段 SDO：按 256 B mailbox 计算 segment payload（>7 B、末段
   可变长），MiniMaster 与 SOEM 风格双向 400 B round-trip 有回归。
4. PD watchdog 只有 SM2 全 buffer 覆盖（可同帧累积）才续期；部分写不再续命。
5. FMMU 合法重叠和读写方向优先级（最低编号优先、双向互补）按 ETG 修正；
   非法 type 仍 fail closed。
6. Unix socket 路径每一层目录 owner 验证补充；另补 symlink/realpath 检查。

## 第二轮修复与新增回归（摘要）

- SM 写保护从“SAFEOP/OP 全拒”改为逐 SM activated 保护；**在 SAFEOP/OP
  重新 Activate 时对完整 candidate 调 `validate_sync_managers`，失败回滚
  SM block 并置 AL error**；Activate.0=1 时（包括 length 0/1）禁止静默改字段。
- 0x0900 时间戳锁存改为每 EscCore 的帧内请求标志，只有实际被寻址并接受的
  write 才给该从站各 port 锁存；BWR 广播命中全部，FPWR 单点只命中一个，
  WKC=0 不命中。
- 0x0990 活动状态回写过去 start 会被拒并置 AL 0x2D，不再倒放计划；激活时
  也已有 0x2D 检查。0x0984 bit0 与 C++ `set_dc_sync0_cycle_time_ns` 路径
  一致。TopologyLoader 的 cycle_time_us 在 on_init 绑定 ESC 后重放到
  0x09A0，使 1C32/1C33 与实际 DC 时基一致。
- 0x0420 dogwatch disable 清 expired/status；SII Write Enable 在每帧 SOF
  自动清除；0x0910 8-byte 直写、0x0990/0x0984 读回镜像覆盖。
- 手册语义：软限位默认按实际位置越界故障（旧 clamp 保留为 opt-out）；
  203F 为 UDINT、603F/1001 与 warning 分离；CSP 状态字 bits10/12 常置；
  硬限位是方向 warning 而不是 0x7300 故障；605E 负代码完成到 Fault；
  605C 支持 -4 斜坡与 -3/-1/0 立即停，-2/+1（需未建模 6084/609A）拒绝。
- 60FE 由 manual-only 2004:5A == 2 门控；补 2004:5A 子项并同步 sub0
  （reference 与官方 ESI 路径）；60FD DI4/DI5 映射按手册（DI4=Probe2,
  DI5=Probe1）与 bit19/20 同步；6062/6063/60FC/6074 反馈对象每周期更新；
  60B0/60B1/60B2 与 607Eh bit7 真的有 CSP 效果；605C 零值/6085/60C5/60C6
  零值提交归一为 1。
- 2013 在 reference 路径补全为 19+sub0，权限/默认值按官方 DT2013
  （2/3/6/7/8/9/17/18 RW；默认 8/1/3000/5/1/5 等）；官方 ESI 不被破坏。
- 2013:6 接受 0/1/2 合法值；1C32:2/1C33:1 为 RW_PreOp 且 1C32/10、1C33/10
  与 DC cycle 一致；1C32/1C33 CA 仍按不兼容拒绝。
- 传输/发布：UDP 固定 peer 的超长不合来源会先验源、消费并丢弃，不再饿死合法
  peer；veth 发送登记在 sendto 前并在 TTL 过期后回退 fail-closed ENOBUFS
  （不淘汰在途回显）；MiniMaster 应答按 datagram index/cmd/address/data
  size 关联，错误 frame 在同一 deadline 内丢弃继续收；邮箱 counter 不匹配会
  重新锚定而非永久失步；高层操作共享 operation deadline。
- CLI/loader：严格十进制 `--cycles/--alias/--step`，空 bind 拒绝，
  `--pcap-max-bytes` 需要 `--pcap` 且配额 >=100 B，--force 不可覆盖
  topology 或它引用的 ESI；demo 容差收紧为 65,536 counts；
  sub-ms 合法 cycle 会按时间缩 lead-in 和参考速度，125 µs 三轴 demo 通过；
  XML/Topology 文件用 open+fstat 固定 inode 后读取，属性数有上限；
  程序化 TopologyConfig 同样校验 finite/clock/gear；serve_transport 保留
  致命 recv 的原因并跳过短暂 EAGAIN/EMSGSIZE。
- 构建：CMake 在 configure 期检测 C++20 `<span>`；Compose 用
  `tar --no-same-owner` 并在 cap_drop ALL 下补足 UID-owner 测试所需的
  CHOWN/FOWNER/SETUID；SOEM 脚本可 prefix 配置，在 `ec_config_map` 后验证
  Obytes/Ibytes 与 3 轴身份；README 更新为最新行为。

## 仍未做 / 明确限制（不阻塞 Phase 1 范围）

- 无法在当前会话中运行 GitHub Actions 或 macOS；本地等价步骤全通过。第一次
  ACTIONS 实跑仍需用户 push 后确认。
- 605Dh halt option 未建模：手册 CSP 表与通用表对 bit8 的措辞冲突，需厂商澄清。
- 软限位 603F=0x8612 是 SimuCAT extension，手册无该码；203F 对该情形保持
  0，不声称对应厂家真值。硬限位/参数/跟随等有据路径已设对应厂商码。
- SII parser 按 Phase 1 Lexium profile 校验（标准 PDO 索引范围、SM 在
  0x1000..0x5000、非零 SM size）。其它厂商 fixed I/O/零长度 SM 的通用 SII
  是 Phase 2 范围，README 已明确声明。
- `allow_dynamic_peer` 未 pin 时的超长首包仍可能比合法首包先占队列；固定
  peer（默认推荐）路径已修。TAP/veth 的真实内核权限相关压力/超时未做。
- 真实实机 `--hold/--step` 今天上午已完成；本次仅复跑无使能发现，未再次
  运动。没有声称硬实时或安全认证。
- TopologyLoader 会在 `on_init` 将 YAML 的 `cycle_time_us` prefill 到 ESC
  0x09A0（这是让 1C32/1C33 与 DC 时基一致的必要修复）。因此 master 即使不
  显式写 09A0，在其它 DC 条件满足时也可进 OP；这是以 topology 作为配置
  来源的明确行为，不再要求“必须先写 09A0”这一额外 token。README 的 125us/
  容差段落和测试体现了这一点。
- 手册 2013:1A/1B/1E 与官方 V001 ESI 不一致，记录仍按 ESI 的 0..19 形状；
  2013:04 按手册改为 RW。605C 的 DB 保持物理语义/enable-jump 厂家码等仍
  只是运动学近似或源冲突，README 已写明，不作硬件真值声明。

## 审查轨迹

- 第一轮 report：`PHASE1_REVIEW_2026-12-25.md`（6 P1 / 22 P2 / 32 P3，
  含原始行号和证据）。
- 第二轮：3 个全新 subagent 分别复核 core/proto+manual/transport-release，
  共报出新 SM re-enable bypass、per-slave latch、cycle_time 1C32 不同步、
  DI4/5 探针映射、125us、2013/2004 metadata 等，均已在 5a55a0b 及后续修复。
- 第三轮：在 5a55a0b 上再次派 2 个全新 subagent 复审（core+manual、
  release+transport）。release/transport 报告 1 个新 P2（125us 零运动假绿）
  和若干残留；core/manual 报告同一 125us 假绿（列为 P1）、SM wide-datagram
  非原子回滚、60B1/B2 未按 C01 门控、inactive→active 的过期 start、2013:04
  等。可复现的假绿/回滚/门控项已在 b37a185、61c9063、90f21fa 修复：
  125us 必须实际位移，C01.13/14/16/17 门控与 607E bit6，wide write 整段回滚，
  过期 start 不再激活/调度，2013:04 RW，CMake gate 增测浮点 from_chars。
  剩余 source conflict / 设计边界见下节及 README。最终再次通过 Release 14/14 与
  ASan/UBSan 14/14。
