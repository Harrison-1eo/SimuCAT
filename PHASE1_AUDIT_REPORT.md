# SimuCAT Phase 1 发布前审查报告

> **历史审查快照**：本报告记录的是基线 `main@c292009` 的问题，不是当前提交的
> 发布结论。后续修复在 `b6482a4`、`daeb7d6`、`8a1e2f5` 及之后的提交中完成，
> 独立复审与当前验证结果以各轮复审记录和最终 README/git 历史为准。

审查基线：`main@c292009`（2026-12-23）；仓库 57 个受控文件，约 10,119 行 C/C++/Python/文档。
工作树：审查没有修改源码；只新增本报告，并产生被 `.gitignore` 忽略的构建产物。以下路径相对仓库根。

## 结论

**不建议按当前状态发布 v0.1.0，也不应把本仓库宣传为“Phase 1 已闭环”或“工业级”。**

核心正常路径不是空的：临时修复两处头文件后，6 套 L1 测试（24 个用例、768 个断言）通过；真实 SOEM v1.4.0 的 `slaveinfo -map -sdo` 能识别 3 台伺服、8B/22B PDO、DC 延迟 0/300/600 ns；默认 CLI demo 能进入 OperationEnabled 并跑到目标附近；给 SOEM 测试主站补上正确的 DC 等待后，SOEM 的 3 轴 CSP 主站也能进入 OperationEnabled 并跟随轨迹。

但这些结果都建立在**先绕过当前交付树的构建阻断**之上；按 README 的原始构建/验收入口，项目无法构建，真实 SOEM CSP 验收脚本按原样失败。公开使用前还发现多处可复现的功能、协议权限、边界和输入安全缺陷。

## 阻断级（P0）

### P0-1　原始仓库在文档支持的环境无法构建

- `libs/ecat_esi/src/xml_dom.cpp:48` 使用 `uint32_t`，却未包含 `<cstdint>`；Ubuntu 24.04 / GCC 13.3（`docker/Dockerfile.dev` 的目标系统）构建报 `'uint32_t' was not declared in this scope`。
- 只补 `<cstdint>` 后，`libs/ecat_sim/src/transport.cpp:19` 与 `:23` 同时包含 `<linux/if.h>` 和 `<net/if.h>`，Linux 构建立即报 `IFF_UP` 冲突及 `struct ifreq/ifconf/ifmap` 重定义。
- README 宣称 WSL2 Ubuntu 原生可 `make check`，但当前 WSL2 Ubuntu 20.04 的 GCC 9.4 不识别 Makefile 的 `-std=c++20`，其 libstdc++ 也没有 `<span>`；README 没有最低编译器/libstdc++ 版本。
- 结果：`make -j4 check`、`cmake --preset linux-release && cmake --build --preset linux-release && ctest --preset linux-release`、`docker compose ...` 都不能按原文直接从干净检出跑通。仅做上述两处 include 修复的临时副本，CMake/GCC 13 下 6/6 CTest 才通过。
- 修复：补 `<cstdint>`；修正 Linux 头文件包含（只保留 `<net/if.h>` 或正确安排顺序）；给 Makefile/CMake 加工具链版本检查和明确错误；在 Ubuntu 24.04（以及声明的 WSL/macOS）从干净检出跑 CI。

### P0-2　宣称的 Docker + SOEM 3 轴 L3 验收按原样失败

- `tests/integration/soem_lexium3_csp.c:108-151` 在达到 OP 后立刻按循环号发送 5 拍 `0x0006`、5 拍 `0x0007`，之后永久 `0x000F`。SOEM `ec_dcsync0()` 把首个 SYNC0 设在约 100 ms 后；仿真器在首个 SYNC0 前不执行 PDS 状态机。首拍到达时控制字已经变成 `0x000F`，于是三轴永久停在 `SwitchOnDisabled`（`SW=0x0240`，位置 0），脚本退出 1。临时把状态序列对齐到首个 SYNC0 后，同一真实 SOEM 主站可以通过并使三轴到 `0x1237`——根因在验收主站时序，但定义的发布验收因此一直不成立。
- 即使修好该时序，`tests/integration/run_soem_test.sh` 后面的 `tests/integration/verify_pcap.py:76-78` 又会拒绝 veth 捕获到的合法短请求帧（实测 `FAIL: Packet 1 below Ethernet minimum 60 bytes (29)`），导致脚本继续退出 1；`TopologyGraph::process_frame` 直接把原始 veth 帧写进 PCAP，而审计器硬要求 ≥60 字节，两边规则冲突。
- 急停部分只发一帧 `0x0002`，没有检查 WKC、statusword、停稳时间或错误码，不能算“急停验收”。
- 修复：主站根据实际 statusword 推进状态并等待/持续收发直到首个 SYNC0；保留反馈周期；把 veth 的短请求按约定处理（捕获前补齐或允许合法短捕获）；验证急停结果；把 L3 纳入 CI 而非仅手动 Compose。

### P0-3　不具备发布物/开源许可/自动化的最低条件

- 没有 `LICENSE`、`COPYING`、`NOTICE`、第三方许可说明或 SPDX 头；“Open-Source”没有法律依据。
- 没有 GitHub Actions/GitLab CI 等实际 CI；`docker/docker-compose.ci.yml` 只是手动脚本，且本报告已证明它当前跑不通。
- 没有 CMake `install()`、CPack、版本 tag、发布二进制、安装文档；README 没有告诉用户二进制在何处，默认拓扑路径是相对当前目录的字符串。

## 高严重度（P1）

### 验收会“假绿”

1. **`demo-lexium3` 只验证 WKC 就返回 0。** `apps/simucat_cli/src/main.cpp:278-305` 不检查最终 statusword、`0x603F`、位置/跟随误差、抱闸或最后读回结果；实测把 `following_error_window` 调成 100 后三轴均为 `SW=0x2208`（Fault）、位置远未跟随，CLI 仍退出 0；Z 轴抱闸永远不释放也退出 0。它还硬编码 1 ms、3 台、地址 `0x1001..0x1003` 和 8B/22B 布局（`:142-177`），输出与实际 `cycle_time_us` 不一致。
2. **`verify_pcap.py` 只做结构检查，所以 NOP-only 空壳抓包也会 PASS。** 它只统计 CoE/DC/LRW 数量并打印，无任何最低数量、WKC、状态或位置断言（`:118-161`）；`Makefile:99-107` 只跑这个 Python，不跑 `tshark`，与设计手册的“Wireshark 官方解析器权威裁判”不符。

### 配置与格式解析：坏输入被当成功

3. **手写 YAML 子集没有 schema/范围校验，且会静默改值。** `libs/ecat_sim/src/topology_loader.cpp:46-50,52-117,135-205`：未知 key 被忽略，`30junk`、`101oops` 被部分解析，int 直接截断，`station_alias: -1` 变 65535，`require_dc_sync0: ture` 变 false，未闭合引号照收；空文档 `ok=true`，`build_bus` 成功创建 0 个从站。错误 bool/未知安全参数会静默改变系统行为；`clock_drift_ppm: nan/inf` 被接受，UBSan 在 `libs/ecat_sim/src/esc_core.cpp:317` 报浮点转 `int64_t` 的 UB，且默认 demo 中会出现某轴 SYNC0 次数与其它轴不一致却退 0。
4. **ESI 解析器缺少 SW/结构校验，无效文件显示成功。** `XmlParser::parse_root` 不检查根后的非法尾随内容；`parse_esi_string` 只要根名对就 `ok=true`。实测 `<EtherCATInfo/>`、没有 Type/SM/FMMU/PDO 的 Device 都被 `inspect-esi` 接受并返回 0；`sii-compile` 为无 SM/PDO 的残缺 Device 生成 2048B 并报 `CRC OK`；多 Device 文件始终静默选第一台（`main.cpp:86`）。`EsiObjectSubItem` 的 `type/bit_size/access/pdo_mapping` 在解析器里从未赋值；测试只要求对象数 `>=10`，样本有 11 个，而运行时 OD 实际有 32 个对象。没有官方厂商 ESI 回归证据，“完整 ETG.2000 / 官方 ESI 无缝替换”的声明不成立。
5. **SII 解析/编译边界不完整。** `SiiCompiler::parse()` 即使 CRC 不匹配也可以 `valid=true`；加载 SII 时 `EscCore::load_sii_image` 未检查 CRC。PDO 条目数/字符串数/类别长度存在窄化截断；字符串按字节截 255，非 ASCII 可能被砍坏；`append_category` 把字节数转 `uint16_t` 字长无检查。输入文件大小也没有总上限，大 ESI 可耗尽内存。

### CoE：权限、长度和动态映射直接破坏协议语义

6. **动态 PDO 映射几乎不校验合法性。** `libs/ecat_sim/src/coe_engine.cpp:197-220,382-416`：探针将 RO 且 `rx_pdo_mappable=false` 的 `0x1018:1` Vendor ID 写进 `0x1600:1`，SDO 下载被确认成功；随后 `unpack_rx_pdo()` 把 Vendor ID 从 `0x0800005A` 改成 `0x56781234`。未知对象、位长不匹配、第 5 项使 RxPDO 变 11B（SM2 仍 8B）也被接受；`unpack_rx_pdo` 直接 memcpy 到 OD，绕过 `on_write` 和访问限制。应在映射写入时检查对象/子索引存在、方向 mappable、访问权限、位长一致、重复、总位数不超过 SM2/SM3 长度并返回标准 SDO Abort。
7. **Complete Access 上传绕过 Write-Only 权限。** `coe_engine.cpp:331-371`：普通上传 `0x2200:2` 正确返回 `0x06010001`，但 CA 上传 `0x2200` 直接成功并把 WO 子项明文带出。
8. **SDO 下载的“超长”被静默截断并成功。** `coe_engine.cpp:473-517,583-585,638-655`：分段 init 声明 2B 却末段提供 7B，服务端截成 2B 后正常 ack；普通 inline 和通用 CA 同样忽略尾随数据。失败应返回长度/参数不匹配 Abort，不能接受部分写入。
9. **没有自动测试覆盖的畸形 SDO 请求会静默丢弃转而让主站超时。** `coe_engine.cpp:300,521,527,568,673,797` 多次直接 `return`；不会返回标准 Abort，也不会统一清理当前分段会话。
10. **SDO Info 长名称静默截断、无 MoreFollows/后续分片。** `coe_engine.cpp:907-913,943-949`；长对象名会被截成看似完整的前缀；分段 upload/download 只有一个无超时的 `seg_`，异常/放弃会长期占用。

### CiA 402 / 安全语义

11. **`0x6502 Supported Drive Modes` 位值写反了。** `cia402_servo.cpp:175` 写 `0x000000A5`（PP/PV/IP/CSV 位），**没有 CSP（bit6=0x40）**；实际只在 mode 8 执行 CSP。这会让配置工具认为设备不支持 CSP。仅实现 CSP 时应为 `0x40`；要声明其它模式必须真正实现。
12. **主站请求不支持的模式仍继续按 CSP 运动。** `cia402_servo.cpp:517-531` 只处理 `req_mode==8`，无 `else`；实测请求 mode 9 后 `0x6060=9`、`0x6061` 仍 8，设备保持 OperationEnabled 并按目标位置 CSP 运动。这是错误配置下不安全运动。
13. **齿轮比/进给常数不合法性约束，使能中修改会让位置跳变。** `cia402_servo.cpp:46-53,511-525`：0 被公式静默当 1 但读回仍 0；使能中改 1:1→2:1 后用户位置显示从 21000 跳成 13500、内部位置 27000、跟随误差突增。拒绝 0/越界并在非允许状态拒绝修改或重标定。
14. **抱闸/跟随误差/掉 OP 的安全语义不完整。** `cia402_servo.cpp:178-189,315-374,416-425,533-541`：抱闸释放延时路径直接 return，释放期间跟随误差已超窗 1000 倍也不报警/不累计 timeout；QuickStop、退出 OP、watchdog 掉 SafeOp 会瞬清速度/失能，不走减速、抱闸啮合延时或错误码，与真实垂直轴保护不符。
15. **AL 状态机允许非法转换且配置校验严重不足。** `esc_core.cpp:64` 允许 OP→PREOP（ETG.1000.6 ESM 没有此直接边）；`:456-484` 只比较 SM0/SM1 enabled；实测完全无 SM/FMMU/DC 的空配置 slave 也可 INIT→PREOP→SAFEOP→OP。SM 方向、起始地址、长度边界/重叠、SM2/SM3 存在性、PDO 位长与容量都不验证，定义好的 `0x0017/18/1C/1D/1E/1F` 未使用。另：写 AL Control 的“0=no state change”或仅写 ACK `0x10`，会把错误设成 `0x0012`（`esc_core.cpp:426-430`；已用探针确认），而这是合法的主站流程。
16. **QuickStop 只实现一种减速策略，却接受任意 `0x605A` 选项。** `cia402_servo.cpp:137,324-329,363-371`：选项 1/2/3/4 都按同一 quick-stop 减速，故障反应没有 `0x605E` 语义；非法选项不拒绝。“完整 CiA 402 状态机”名不副实。物理模型也只是运动学+加速度代理，不是真正的力矩/惯量/摩擦/重力/抱闸负载模型。

### 传输、网络和时钟边界

17. **`UnixSocketTransport::open` 无条件 `unlink` 任意已有路径。** `transport.cpp:134-157,189-198` 不检查是否为 socket、所有权和活跃状态。实测 `run --transport unix --socket <普通文件>` 会删除普通文件并正常启动；第二个实例可静默接管第一个的路径，第一个退出又会删除第二个的新 socket。应 lstat、只清 stale socket、记录 dev/inode，close 只删自己的 socket；收紧权限。
18. **UDP 重复绑定成功并静默抢走流量。** `transport.cpp:216-229` 设置 `SO_REUSEADDR` 后两个实例可同时 bind 同一地址端口（已复现）；第二实例接管后续包，第一个卡死。单实例 UDP 服务应允许 bind 冲突明确失败。此外 `recvfrom` 会记住任意来源为 peer（`:299-301`），没有源地址限制；默认 `127.0.0.1` 是安全默认，但 `--bind 0.0.0.0` 时任何能发包者都可以读写 SDO/PDO 并冒充对端，文档没有警告。
19. **SII Reload 的标准命令码实现错。** `esc_core.cpp:366-414` 从高字节取 `cmd`，但 reload 分支写 `cmd == 0x04`；ETG/SOEM 的标准读/写/Reload 是 `0x0100/0x0201/0x0300`。已复现写标准 `0x0300` 被静默清零、alias 不重载；只有实现的错误 `0x0400` 才触发。且 Reload 只重读 alias，不重载 SII 的 SM/PDI 配置。
20. **DC SYNC0 寄存器写入顺序可造成“ACTIVE 但不触发”。** `esc_core.cpp:659-678`：先写 `0x0981=0x03` 再写周期时，先写激活因周期 0 清 `armed=false`；之后写 `0x09A0` 只赋周期不重新 arm。已复现激活状态显示 1、5ms 内回调 0 次；反过来先周期后激活正常。对任何写入周期/激活/start 都应统一重算 active/armed/next。
21. **FRMW 差值边界有 UB 且 PLL 无界。** `esc_core.cpp:337-362` 将 64 位 diff 直接转 int64，随后 `std::abs(diff)` 对 `INT64_MIN` UB（UBSan 已复现）；真实 64 位参考时间差还会让 `pll_drift_correction_ns` 一次跳近 2^62。应用无符号模差并限制到安全范围。
22. **传输层静默截断数据报。** `transport.cpp:177-186,282-313,441-450` 等未用 `MSG_TRUNC`；发送端也没有统一最大帧检查。普通调用方无法知道数据报被截断，只有上层碰巧解析失败才安全。`InMemoryTransport` 也会按 buffer 大小静默截。应显式拒绝超长并统一返回错误。
23. **大拓扑递归栈溢出。** `topology_graph.cpp:162-232` 每跳递归，深度上界为 `4N+4`；`N=2000`、256KB 栈下可 SIGSEGV（已复现）。Phase1 3 轴不受影响，但拓扑是通用配置入口；改成显式栈/迭代并限制最大节点数。
24. **SM1 邮箱回复队列无上限，默认 `run` 可被小包洪泛打 OOM。** `esc_core.cpp:268-278,281-291,681-703,578-592`：完整写 SM0 会触发 CoE 回复；若主站从不读 SM1，第一条之后 `SM1 Full` 永不清，后续每个 Abort/回复都进入无界 `deque<vector>`。独立探针写 100,000 次请求后 RSS 3MB→8.4MB，线性增长且除 INIT 无回收。应设字节/条数硬上限并反压/丢弃；不要继续无限入队。
25. **`UnixSocketTransport::recv_frame` 对 `sun_path` 无界读取，确认栈越界。** `transport.cpp:175-186` 把内核返回的 `sockaddr_un.src.sun_path` 直接当 C 字符串赋给 `std::string`，未使用 `srclen`、未确保 NUL。发送端以无 NUL 的 108 字节地址发送后，Clang ASan 报 `stack-buffer-overflow ... READ of size 109`（`transport.cpp:183`）。应用 `srclen` 限制并用带长度构造，拒绝非 NUL 的异常地址。
26. **MiniMaster 完全信任对端声明的 SDO 长度，恶意/损坏从站可使主站永不返回。** `mini_master.cpp:442-479,497-512` 无最大大小/轮数/进展检查；探针给出 `total_size=0xffffffff` 且每段 `valid=0,is_last=0`，函数 500ms 已发送 4,442,344 帧仍不返回；给每段 1 字节则可将缓冲推至 4GiB。`frags_left` 也可永远非零。应设上限、最大轮数、每轮须有进展并校验结束标志。该缺陷只影响 MiniMaster 客户端，不影响默认 `run` 服务。

## 中/低严重度及质量缺口

- **CLI 参数解析过于宽松。** `apps/simucat_cli/src/main.cpp:398-408`：`demo-lexium3 --help` 会直接跑 demo，`run --help` 会启动服务；未知选项、缺值（`--topology` 无参数）静默回退默认值；无 `--version`；重复选项 first-wins，未说明。应严格解析并给子命令 help。
- **YAML `--cycles` 语义怪异。** 实际执行 `max(cycles,10)+60` 拍，`--cycles 1` 跑 70 拍；usage 未说明是 motion cycles。
- **`build_bus` 失败不原子**：已添加的前序从站不回滚，`error_out` 不清；空拓扑被接受；`connect_daisy_chain` 不断开旧连接。见 `topology_loader.cpp:207-257`。
- **状态/配置字段不完整**：断开端口后 Port Descriptor 的 MII 位永久保留（`esc_core.cpp:131-139`）；FreeRun 首拍固定 1ms、之后把 dt 限到 0.1s（`topology_graph.cpp:52-61`），非确定性；`0x607F/0x6085` 等配置单位与内部计数混用；`actual_position()`/JSON 与 OD 在齿轮非1时显示不同单位；`std::abs(INT32_MIN)` 在 `cia402_servo.cpp:230` 是 UB（UBSan 已见）；`CoeObjectDict::add_string` 位长 16 位可回绕；`std::clamp` 在负速度/NaN 时可违反前置条件。
- **无真正实时保证**：`run` 以 `poll(1ms)`+`RealTimeClock` 顺序执行，不是硬实时；“锁定 1ms DC SYNC0”至多是仿真周期计数，宿主机调度/追帧策略没有抖动/丢周期验证。
- **线程/重入边界未声明**：`TopologyGraph::process_frame/step_to` 与 `EscCore`、设备回调读写同一内存，不加锁；`frames_processed_` 的 atomic 不能代表线程安全。只有单运输线程模型在正常使用；应在接口文档/断言中明确，或加锁/投递队列。
- **PCAP 写失败静默**：`TopologyGraph::process_frame` 忽略 `PcapRecorder::write_packet` 返回值；磁盘满/写错只表现为审计时缺帧。`verify_pcap.py` 对不存在文件直接 traceback；`run_soem_test.sh` 固定 `sleep 1`，不轮询服务就绪、不留 server stderr。
- **TAP/Veth 边界**：TAP 接口名 `strncpy` 静默截断（实测新建了错误名字）；veth 的 promisc `setsockopt` 返回值被忽略，权限受限时可能静默收不到单播目标。TAP 无自动前置检查/文档；Linux 构建问题见 P0。
- **CMake/packaging**：`CMakePresets.json:2` 的 version 6 要求 CMake ≥3.25，但 README/CMakeLists 说 ≥3.22；无 install、没有 data/拓扑安装路径、无 `--version`；`SIMUCAT_FETCH_DEPS` 拉 Catch2 但测试不链接/不使用它，设计手册还对 Catch2/Phase 2 依赖与能力混写。默认拓扑依赖当前目录。
- **测试覆盖和声明**：`test_ecat_proto.cpp:119` 标题称“all 15 commands”，实际只断言子集；没有 Tap/Veth 自动测试、没有 CLI 负测、没有坏 ESI/YAML/SII、没有 dynamic PDO 非法映射、CA 权限/超长、AL 非法转换、SII reload、DC 顺序、int64_intmin、负向 INT32_MIN 的自动回归；`make check` 无 tshark。`source` 中 SII/ObjectSubItem 等未真正实现的功能没有被测试揭穿。macOS 从未在 CI/本次环境验证。
- **协议 framing 细节**：`FrameView::parse` 不检查 EtherCAT 头 bit11 保留位、datagram len/flags 的 11–13 保留位，也不检查 ecat_len ≤1498；会接受不一致于自身 `verify_pcap.py` 的帧。已确认这些保留位在 tshark 中直接标为 `Reserved: Invalid`。目前无内存越界（fuzz 未发现 ASan 错误），但说明“strict validator”边界不完整。
- **FrameBuilder 能构造自己校验器拒绝的帧，也未实现按命令的类型/长度限制。** `ecat_frame.cpp:96-144` 接受非法 command 0x0F；`add_logical_datagram(APRD,...)` 被按 ADP/ADO 解释；空 Builder 生成 60B、ecat_len=0，parse 返回失败。还允许 NOP 带 1B、BRD/ARMW 带 33B 等非法长度（ETG 表限定 NOP 无数据、BR* / ARMW / FRMW ≤32B）。较低层 `DatagramView` 构造器是 public、无需前置长度，且 `for_each_datagram` 的 noexcept 会把回调异常变成 terminate。
- **XML 对更多“非良构”输入报成功。** 除已知缺字段/尾随垃圾外，重复属性 `<A x='1' x='2'/>`（后值覆盖）、无空白属性 `x='1'y='2'`、非法名字 `<1A/>`、未知/漏分号实体、非法字符引用 `&#;` 都被 `XmlParser::parse_string` 接受。数字字符引用 `uint32_t` 累乘无溢出检查：`&#4294967393;` 回绕成 97 并输出 `a`；合法的 `&#233;`（é）反而保留原字面量——上限只允许 ≤0x7F。`parse_hex_bytes` 还会吞掉任意非十六进制字符并丢弃奇数 nibble（如 `"AAxBB0"`→`AA BB`），`<Eeprom><ConfigData>` 拼写错误被静默接受。
- **ETG.2000 数值/枚举从不做字段宽度或范围校验。** `esi_parser.cpp` 多处 `static_cast<uint16_t/uint8_t/int8_t/int32_t>`：`ProductCode=4294967297` 静默变 1，`BitLen=256` 变 0，`<TxPdo Sm='200'>` 变 -56（编成 0xFF）；非法 boolean/enum 也静默默认。多语言 `<Name>` 选择不一致：Device 偏好 LcId=1033，Vendor/PDO/Entry/Object 取第一个，真实多语言 ESI 会得到不稳定名称。ESI DC `<CycleTimeSync* Factor="...">` 的 Factor 完全丢弃，SII 中 Sync0CycleFactor 固定 0、Sync1 因子用除法重算，可能写错 DC 周期参数。
- **SII 结构校验比此前描述更宽。** `SiiCompiler::parse()` 只在遇到 `0xFFFF` 终标时置 `valid=true`；`GENERAL` 只校验 size≥6（规范固定32B）、PDO 的 nEntries 与实际 entry 不符、STRINGS count/长度截断、空/截断类别都会被接受（构造 CRC 正确的坏镜像验证）。`valid` 不包含 CRC（`crc_ok=0,valid=1` 可同时出现，`EscCore` 只看 valid）；只比较 CRC 低字节，篡改 Word 0x0007 高字节仍 `crc_ok=true`。`nEntries>255` 转 uint8_t 为 0：256 项 PDO 被编译后解析成 257 个假 PDO、首 PDO nEntries=0。`ByteSize=8388608` 时 Kbit 字段 16 位截断为 0，回读成 1Kbit。`ByteSize` 回绕到 0 后仍向 `vector.data()+0x7C` 写，ASan 因旧 capacity 保留未必报，但语义是越界 UB。
- **RMW 命令语义已与公开 Beckhoff EtherCAT 命令表交叉核对**：ARMW 对“地址非零”的从站写，BRW 是所有从站把内存值 OR 进 datagram 后写内存，代码这一部分符合该描述；不把“只应对下游写/上游不应写”的推断列为缺陷。SII CRC-8 多项式/初始化本身与公开实现一致，但 `valid` 不覆盖 CRC、结构校验不完整、CRC 高字节未强制为 0 仍是问题。
- **发布/文档一致性**：设计手册把 FoE/EoE/SoE/MDP、完整 CiA402 多模式、TUI、CHAOS、128 站压测等 Phase2 能力写在 Phase1 指标/表里；README 的“全部 15 命令精确 WKC”“ETG.2000 完整解析”“标准 SII”“工业级”等措辞超过代码和证据。应降到“Phase1 3 轴 CSP 原型”，并把未实现能力明确移到 Phase2。
- **Unix socket 对端可被任意来源覆盖、且发送可能永久阻塞事件线程。** `transport.cpp:159-170,182-185` 无凭证校验；`recv_frame` 每次都改写 `peer_path_`，即使 `open` 已给 peer。同步 `sendto` 无超时，非读响应的客户端可以填满其接收缓冲后卡住服务端（已复现），默认 `/tmp/simucat.sock` 未以 0600/0700 收紧。应使用 SO_PASSCRED/预期 peer 校验、非阻塞发送和有界队列，显式 fchmod。
- **UDP 配置的固定 peer 也被任意源覆盖。** `transport.cpp:280-290,293-301` 无条件用 `recvfrom` 的源替换 `peer_addr_be_/peer_port_be_`；配置 `peer_ip/peer_port` 后，另一 socket 发一包即把回复重定向给攻击者（已复现）。固定对端场景必须丢弃不匹配源或 `connect`，不能把源地址当身份。
- **XML `unescape_xml` 的二次复杂度。** `xml_dom.cpp:23-75` 每个 `&` 无分号都 `find(';')` 到输入尾；640KB 约 1.33s、每翻倍约 4 倍，10MB 可单核耗尽数分钟。属不可信 ESI 的 CPU DoS；应单遍扫描、限制 entity 长度并先限制总文件大小。
- **SII `Eeprom.ByteSize` 的 uint32 舍入可 OOM/生成 0 字节图。** `esi_parser.cpp:265-269` 接受任意 uint32，`sii_compiler.cpp:307-314` 的 `(target_bytes + 127U)` 可回绕、随后 `resize(target_bytes)`；探针 `4294967168` 抛 `bad_alloc`、`4294967169` 返回 size=0，并仍可能写入空 vector 后 124 字节位置（UB）。应有明确 ByteSize 上限和 checked arithmetic。
- **FMMU 位映射全范围遍历，可被小包放大 CPU。** `esc_core.cpp:738-746,804-846` 对 length 可达 65535 的 FMMU 逐 bit 扫，即使 datagram 只覆盖极小范围；FMMU 写也无合法位区间校验。探针 1400B LRD 每帧约 0.24ms/单 FMMU，8 个 FMMU×3 站可把事件循环压满。应先求区间交集，只迭代重叠位，并验证 FMMU 配置。
- **`InMemoryTransport::close` 存在 ABBA 死锁（静态确认）。** 头文件称 Thread-safe，`transport.cpp:91-102` 却按每端 `tx_->mtx → rx_->mtx` 嵌套锁；A 端与 B 端同时 close 的锁序相反。应 `std::scoped_lock` 两锁/固定地址序，或两次独立临界区。
- **文件输入整体读入、无大小/类型/时间预算。** `xml_dom.cpp:335-345`、`esi_parser.cpp:395-404`、`topology_loader.cpp:121-131`、`verify_pcap.py:29-31` 全部无上限读；超大普通文件可能 OOM，FIFO/字符设备可挂起或无限增长。应 fstat 必需 regular、硬上限、流式/限长解析。
- **PCAP/输出文件无配额且写错静默；路径跟随符号链接。** 启用 `--pcap` 时每帧写两次并 `auto_flush=true`，持续流量可写满磁盘；`TopologyGraph` 忽略 `write_packet` 返回值。`sii-compile --out`、PCAP、`/tmp/simucat_soem_l3.pcap` 等可预测路径以 root 运行时存在 symlink 覆盖风险，应用 `O_NOFOLLOW|O_EXCL`/私有临时目录与配额。 
- **不可信 ESI 文本可注入终端控制字符。** `main.cpp:61-73,99-106` 直接打印 Vendor/Device/Type 等字符串；恶意 Name 可带 ANSI/OSC 控制序列做日志欺骗。输出前应转义/过滤控制字符。
- **Docker/供应链加固不足。** `Dockerfile.dev:6,24-29` 使用浮动 `ubuntu:24.04`、apt 无版本、SOEM 仅 tag v1.4.0 无 commit/hash；`docker-compose.ci.yml:6-17` 把含 `.git` 的整个仓库可写挂载并在 root 下执行，给 NET_ADMIN/NET_RAW 却无 no-new-privileges/只读源。当前未见 `privileged`/host namespace/ docker.sock、无 `curl|sh` 或密钥文件；但贡献者可通过改构建脚本污染宿主工作树，发布前应固定 digest/commit、最小权限运行。

## 已验证的正向点

- 在上述两行 include 临时修复下：6 个 CTest suite、24 个用例、768 个断言全部通过；`make check` 的默认 demo + Python PCAP 审计通过（472 帧）。ASan/UBSan 在现有测试路径通过；我另做数百万随机/结构化变异（FrameView、SII parser、XML、YAML）未发现 ASan 内存错误。
- 真实 SOEM v1.4.0 `slaveinfo -map -sdo` 成功识别 3 台：Vendor `0x0800005a`、Product `0x00011801`，SM0/1=128B、SM2=8B、SM3=22B，WKC=9，DC Delay 0/300/600ns，CoE details `0x3f`，PDO 名称/位长正确。
- 把 CSP 测试状态序列延后到首个 SYNC0 后，真实 SOEM 高层 SDO/分段/Complete Access、3 轴启用、轨迹跟随均可工作。默认 demo 三轴 `SW=0x1237`、DC 延迟 0/300/600ns；3 个轴 SYNC0 计数 100。
- 基础 CoE：Expedited 读写、Normal、Segmented、CA `0x1C12/0x1600`、ODList/ObjDesc/EntryDesc 正常路径；正确返回普通 RO 写 `0x06010002`、缺子索引 `0x06090011`、对象不存在 `0x06020000`、data too low `0x06070013`、toggle 错 `0x05030000` 等测试通过。
- FMMU 位级映射、高逻辑地址、环形拓扑防循环、基础 AL 跳转/错误码、SM2 watchdog 过期回 SafeOp、DC 正常顺序传播延迟/FRMW 漂移测试通过；Unix/UDP/InMemory loopback、CAP_NET_* 下的 TAP/Veth 基本收发路径可用。

## 建议的发布门禁（按顺序）

1. **先修 P0-1/P0-2**：提交可复现的干净构建、真实 SOEM L3 通过日志和 tshark 结果；在 CI 自动执行。否则不要发布标签。
2. **修验收假绿**：demo 逐轴断言 `SW/0x603F/位置/跟随误差/SYNC0/实际周期`，失败非零；PCAP 审计要求 CoE/DC/LRW/关键字段最低值。
3. **修 CoE 数据完整性**：动态 PDO 映射校验、CA WO 权限、超长 SDO、SM 与 PDO 长度一致性；补恶意/边界自动化测试。
4. **修 CiA402 安全语义**：`0x6502` 能力位、未知模式拒绝、齿轮/进给合法性/状态、抱闸/跟随误差/掉 OP/watchdog 行为。
5. **修输入与本地安全**：Unix socket 安全删除、UDP 独占绑定与对外暴露告警、严格 YAML/ESI、finite/范围校验、数据报截断、深拓扑限制。
6. **补发布工程**：LICENSE/NOTICE/第三方许可、真实 CI 矩阵、install/打包/tag/checksum、命令/数据路径/权限/依赖文档，清理 Phase1/Phase2 能力边界。

## 审查限制

没有 macOS 运行环境，macOS 兼容性未被实测。Docker 构建第一次在环境代理的 TLS 拦截处失败，因此 Docker 失败不以该网络问题计为代码缺陷；后续在等效 Ubuntu 24.04 工具链中完成了构建验证。最初的独立协议/安全补审发生超时；按用户要求改用 `harrison/group/never-stuck` 重新委派后两路均完整返回，其确认项已并入本报告（未证实推测未计入缺陷）。所有源码变更/复现均只在临时副本，原仓库源码未改动。
