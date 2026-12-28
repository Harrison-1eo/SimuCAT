# SimuCAT：开源通用 EtherCAT 虚拟总线与组态引擎工程设计手册（C++20）

> [!IMPORTANT]
> **实施状态（2026-12-23）**：本文件保留三阶段设计蓝图；Phase 1 当前实际交付范围、构建方式、已知限制和验证结果以 [README.md](README.md) 为准。Phase 2/3 内容是 roadmap，并非本版本已实现功能。实机/厂商 ESI 不包含 `6092h` feed constant 或 `60C2h`，实现以参考 fixture 和实机取证为准；模拟器只声明并实现 CSP 模式。仓库不包含或再分发厂商 ESI 文档，`devices/esi/lexium18me_reference.xml` 是项目自制的 MIT 参考 fixture。

> [!NOTE]
> **项目名称**：**SimuCAT**
> **战略定位**：采用**三阶段演进路线**，先集中火力把**虚拟 EtherCAT 总线仿真引擎**做到极致通用与工业级完备（对标商业标杆 **acontis EC-Simulator**），再在稳固的共享内核上生长出图形化组态器（对标 **acontis EC-Engineer**），形成完整的开源商业级闭环。
> * **Phase 1（核心闭环 MVP）**：打通跨平台 C++20 共享底座与软件 ESC 引擎，以 **3 台施耐德 Lexium 18ME（23 位编码器 / CSP + DC SYNC0）** 为首个标杆靶机，在 macOS & WSL2 上实现纯本地零真机联调（MiniMaster / Wireshark / SOEM）。
> * **Phase 2（通用普适化虚拟总线平台）**：突破单一厂商和简单菊花链局限，升级为**任意厂商 ESI/ENI 零配置驱动、支持树形分支/热插拔/环网冗余、MDP 模块化设备、完整 CoE/FoE/EoE/SoE 邮箱协议簇、开放式 C++/Python/FMU/ROS2 联合仿真插件架构与大规模压测/混沌测试**的通用虚拟总线引擎。
> * **Phase 3（SimuCAT Studio 图形化组态与代码生成）**：基于成熟的共享内核推出 Web/Tauri 图形化拓扑组态器、ETG.2100 ENI 编译器及 IgH/SOEM 代码生成器，并与 Phase 1/2 虚拟总线无缝联动实现“组态 → 一键虚拟试运行”。

---

## 1. 三阶段架构全景

三阶段共用同一套 **跨平台 C++20 核心库（`libecat_core`）**，所有协议与设备能力采用接口解耦设计，确保 Phase 1 写下的每一行代码在 Phase 2 通用化扩展和 Phase 3 组态器阶段都不推倒重来。

```mermaid
flowchart TB
    subgraph MasterSide["真实主站层（零代码修改）"]
        M0["macOS 本地: MiniMaster / 自研单测 / SOEM(Docker)"]
        M1["WSL2 Ubuntu: 未修改 SOEM (veth/tap)"]
        M2["Linux / VM: 未修改 IgH (ec_generic) / CODESYS / 自研软PLC"]
    end

    subgraph Transport["跨平台传输层 (ITransport — 支持单路 & 双路环网冗余)"]
        T0["InMemory / Lockstep (macOS/CI 确定性单测)"]
        T1["UnixSocket / EtherCAT-over-UDP 0x88A4"]
        T2["Linux TAP / veth AF_PACKET (#ifdef __linux__)"]
    end

    subgraph Engine["Phase 1 & Phase 2: SimuCAT Universal Virtual Bus Engine"]
        CLK["ISimClock (RealTimeClock / VirtualStepClock)"]
        TOPO["TopologyGraph (4-Port 树形分支 / 热插拔 HotConnect / 环网冗余)"]
        CHAOS["Chaos & Telemetry (故障注入剧本 / PcapRecorder / 大规模压测)"]
        ESC["Software ESC 集群 (ET1100 64KB / FMMU / SM / DC SYNC0 / Watchdog)"]
        MBX["MailboxRouter (P1: CoE | P2: +FoE / +EoE / +SoE / +EMCY)"]
        DEV["通用设备与插件层 (P1: Lexium18ME CiA402 | P2: Generic/MDP/IO/多品牌伺服/Plugin ABI/FMU/ROS2)"]
        CTL["Control Plane (CLI / TUI / REST API / Python HIL SDK)"]
    end

    subgraph Core["共享跨平台底座: libecat_core (C++20)"]
        PROTO["ecat_proto (0x88A4 / WKC / ARMW / FRMW / PCAP Writer)"]
        ESI["ecat_esi (ETG.2000 ESI + ETG.5001 MDP Slots/Modules)"]
        SII["ecat_sii (ESI/ENI ↔ SII EEPROM 编译器)"]
        ENI["ecat_eni (P2: ENI 反向解析还原总线 | P3: ENI 正向编译生成)"]
    end

    subgraph Phase3["Phase 3: SimuCAT Studio (图形化组态与代码生成)"]
        GUI["Web/Tauri 拓扑画布 & PDO/DC/InitCmds 编辑器"]
        GEN["多目标导出器 (ENI XML / IgH C / SOEM C)"]
    end

    MasterSide <--> Transport
    Transport <--> TOPO
    TOPO <--> CHAOS
    CHAOS <--> ESC
    CLK --> ESC
    CLK --> DEV
    ESC <--> MBX
    MBX <--> DEV
    CTL -.->|"观测/热插拔/故障剧本"| TOPO
    CTL -.->|"联合仿真/状态断言"| DEV

    Engine --> Core
    Phase3 --> Core
    GUI --> GEN
    GEN -.->|"一键启动虚拟验证"| Engine
```

---

## 2. 跨平台开发与本地无真机测试策略（macOS → WSL2 → Linux）

> [!WARNING]
> **必须提前规避的两个平台限制**
> 1. **macOS 没有 Linux TAP / `AF_PACKET`**：macOS 本地核心开发使用 **`InMemoryTransport` / `UnixSocketTransport` / `UdpTransport`**；在 macOS 上跑未修改的真实 SOEM，统一通过 **Docker Desktop / OrbStack 中的 Ubuntu 容器（`--cap-add=NET_ADMIN`）** 获得原生 Linux `veth`/`tap`。
> 2. **WSL2 对 SOEM 和 IgH 的差异**：
>    * **SOEM 在 WSL2 上完全原生开箱即用**：主站与 `SimuCAT` 均运行在 WSL2 内部并通过 `veth` 对话，**无需配置 Hyper-V 物理网卡桥接**。
>    * **IgH (`ec_generic`) 在 WSL2 上需加载内核模块**：WSL2 默认内核不带外部模块头文件，验收 IgH 时建议采用轻量 Linux VM（如 OrbStack / Multipass / QEMU）或自定义编译的 WSL2 内核。

### 2.1 纯本地、零真机 3 层验证闭环

| 验证层级 | 运行环境 | 验证手段与裁判 | 覆盖目标 |
| :--- | :--- | :--- | :--- |
| **L1：协议与确定性单元测试** | **macOS 原生（秒级编译）** | 自研单测框架 + `InMemoryTransport` + `VirtualStepClock` + 内置 `MiniMaster` + ASan/UBSan | Phase 1 当前覆盖：帧编解码、WKC、4 端口转发、SII CRC、FMMU 位映射、CoE/SDO、DC SYNC0/SYNC1、PDI/PD watchdog、CSP 运动学。MDP、FoE/EoE/SoE、物理动力学属 Phase 2 roadmap，尚未实现 |
| **L2：Wireshark 官方解析器仲裁** | **macOS / WSL2 本地** | `SimuCAT` 内置 `PcapRecorder` 直接写 `.pcap`，用 **Wireshark / `tshark` 官方 `ecat` / `coe` / `foe` 解析器** 自动扫描断言零畸形包（`!_ws.malformed`） | 以 Wireshark 官方 dissector 作为“第三方权威规范裁判”，避免自说自话 |
| **L3：真实第三方主站黑盒集成** | **macOS Docker / WSL2 / Linux VM** | 未修改的 **SOEM**（及后期 **IgH `ec_generic`**）连接 `veth`/`tap`，覆盖单伺服、3 轴 Lexium 18ME、混合 IO+伺服、多分支耦合器、热插拔与断线冗余场景 | Phase 1 验证 3 轴真实 SOEM 互操作；扩展场景属后续阶段 |

---

## 3. C++20 工程目录规划（面向三阶段平滑演进）

```text
SimuCAT/
├── CMakeLists.txt
├── CMakePresets.json                  # macos-debug / macos-asan / wsl-debug / linux-release
├── cmake/
│   └── Dependencies.cmake             # 零强制外部依赖；仅 Threads（Phase 2 再扩展）
├── libs/
│   ├── ecat_proto/                    # [底座] 0x88A4 帧、WKC、ARMW/FRMW、原生 .pcap 写入器
│   ├── ecat_esi/                      # [底座] ETG.2000 ESI + ETG.5001 MDP (<Slots>/<Modules>) 解析器
│   ├── ecat_sii/                      # [底座] ESI/ENI → SII EEPROM .bin 编译器 (CRC8 + TLV)
│   ├── ecat_eni/                      # [底座] P2: ENI 解析还原总线拓扑 | P3: ENI 编译与 IgH/SOEM 代码生成
│   └── ecat_sim/                      # [Phase 1 & Phase 2 核心仿真引擎]
│       ├── include/simucat/sim/
│       │   ├── clock.hpp              # ISimClock (RealTimeClock / VirtualStepClock)
│       │   ├── transport.hpp          # ITransport (InMemory / Udp / UnixSocket / Linux Tap / VethRaw)
│       │   ├── topology_graph.hpp     # [P1→P2] 4-Port ESC 拓扑图、热插拔组、双口环网冗余
│       │   ├── esc_core.hpp           # ET1100 64KB 寄存器、FMMU、SM、SII、AL、Watchdog、DC SYNC0/SYNC1
│       │   ├── mailbox_router.hpp     # [P1→P2] 邮箱分发器 (CoE / FoE / EoE / SoE)
│       │   ├── coe_engine.hpp         # SDO (Expedited/Segmented/CompleteAccess)、SDO Info、EMCY
│       │   ├── device_behavior.hpp    # 通用设备行为接口 IDeviceBehavior + 动态库插件 ABI (IDevicePlugin)
│       │   ├── generic_device.hpp     # [P2] 零代码通用反射设备（任意未知 ESI 均可直接进 OP 通信）
│       │   ├── mdp_device.hpp         # [P2] ETG.5001 模块化耦合器与刀片式 IO 槽位引擎
│       │   ├── cia402_servo.hpp       # [P1→P2] CiA 402 单/多轴伺服 (Lexium 18ME + 通用多品牌参数集)
│       │   ├── chaos_engine.hpp       # [P2] 声明式故障注入剧本与混沌引擎
│       │   └── mini_master.hpp        # [本地自测] 轻量级 C++ 协议测试主站
│       └── src/
├── plugins/                           # [Phase 2] 官方内置可插拔设备与外部仿真桥
│   ├── fmu_bridge/                    # FMI 2.0/3.0 (.fmu) 物理模型联合仿真插件
│   ├── ros2_bridge/                   # 可选 ROS 2 Topic / Control 联合仿真桥
│   └── io_devices/                    # 标准 DI/DO/AI/AO、编码器、六维力传感器模型
├── apps/
│   ├── simucat_cli/                   # [Phase 1 & 2] simucat CLI / 守护进程 / 终端 TUI 监控面板
│   └── simucat_studio_server/         # [Phase 3] 图形化组态后端服务
├── bindings/
│   └── python/                        # [Phase 2] Python HIL / pytest / MuJoCo 联合仿真 SDK
├── devices/
│   ├── esi/                           # 开源参考 ESI 库 (Lexium 18ME / 通用耦合器 / 通用 DI-DO / 通用伺服)
│   └── topologies/
│       ├── lexium18me_3axis_csp.yaml  # Phase 1 默认靶机拓扑
│       ├── mixed_factory_line.yaml    # Phase 2 复杂树形分支 + 耦合器 + 多轴伺服 + 热插拔示例
│       └── redundant_ring.yaml        # Phase 2 环网线缆冗余测试示例
├── tests/
│   ├── unit/                          # 自研零依赖单测（macOS/Linux 原生秒级运行）
│   └── integration/                   # SOEM / IgH 端到端集成测试 & 64/128 从站大规模压测
└── docker/
    ├── Dockerfile.dev                 # Ubuntu 24.04 + GCC + SOEM + tshark 一体化联调环境
    └── docker-compose.ci.yml
```

---

## 4. Phase 1 详细设计：核心虚拟总线与 3 轴 Lexium 18ME 闭环（MVP）

Phase 1 的目标是**打穿协议纵深**，把最硬核的软件 ESC、DC SYNC0、CoE 动态映射与 3 台施耐德 Lexium 18ME 伺服（CSP 模式）在纯本地跑通并经受住 Wireshark 和真实 SOEM 的检验。

### 4.1 `ecat_proto` 与精确 WKC 规则
* 支持全部 EtherCAT 命令字：`NOP`, `APRD/APWR/APRW`, `FPRD/FPWR/FPRW`, `BRD/BWR/BRW`, `LRD/LWR/LRW`, **`ARMW/FRMW`**（DC 时钟同步必需）。
* 零拷贝 `DatagramView` 直接就地修改以太网帧缓冲区，精确遵循 WKC 规则（`LRW` 读 `+1`、写 `+2`、同时读写 `+3`；`AP*` 无论是否命中均执行 `ADP += 1`；`ARMW/FRMW` 参考站读 `+1`，其余站写 `+1`）。
* 原生 60 行 C++ 标准 `.pcap` 文件写入器（无第三方 libpcap 依赖），支持 macOS/WSL2 随时录包交由 Wireshark 检查。

### 4.2 `ecat_esi` & `ecat_sii`：ESI XML 解析与 SII EEPROM 自动编译
* 完整解析 ETG.2000 `#x` 十六进制、`<Vendor>`/`<Device>`、`<Sm>`、`<RxPdo>`/`<TxPdo>`、`<Mailbox><CoE>`、`<Dc><OpMode>`、`<Profile><Dictionary>`。
* `SiiCompiler` 实时将 `EsiDevice` 编译为标准 SII 二进制镜像（含 Word `0x0007` **CRC-8 校验**、Identity、Mailbox 参数以及 `STRINGS`/`GENERAL`/`FMMU`/`SyncM`/`TXPDO`/`RXPDO` Category TLV），供主站通过 ESC `0x0502..0x050F` 扫描读取。

### 4.3 `EscCore`：ET1100 寄存器与 DC SYNC0 精准仿真
* **64KB 寄存器与过程 RAM**：完整仿真 ESC Info (`0x0000`)、站址/别名 (`0x0010`)、DL Control/Status (`0x0100`/`0x0110`)、AL Control/Status/Code (`0x0120`/`0x0130`/`0x0134`)、SM Watchdog (`0x0400`)、SII 控制器 (`0x0502`)、8 路位级 FMMU (`0x0600`)、8 路 SyncManager (`0x0800`)。
* **双时钟 `ISimClock`**：`RealTimeClock`（对接真实 SOEM/IgH）与 `VirtualStepClock`（macOS/CI 确定性锁步推演，彻底消除非实时 OS 抖动干扰）。
* **DC SYNC0 全流程 (`0x0900..0x09FF`)**：
  1. `BWR 0x0900` 经过各从站进/出口时锁存虚拟时间戳（含可配置线缆传播延迟，如 `300ns/段`）；
  2. 支持主站写入 `0x0920`（System Time Offset）、`0x0928`（System Time Delay）与周期性 `FRMW 0x0910` 时钟漂移补偿；
  3. 支持 `0x0981`（Cyclic Activation = `0x03` / `AssignActivate = 0x0300`）、`0x0990`（Start Time）、`0x09A0`（SYNC0 Cycle Time），按周期精确触发 `on_sync0_event(dt)` 驱动伺服物理步进，并在主站未正确配置 DC 时按真实 Lexium 18ME 规则返回标准 `AL Status Code`（如 `0x001A` / `0x0032`）。

### 4.4 `CoeEngine` & `Cia402ServoDevice`（Lexium 18ME 23 位 CSP 靶机）
* **CoE 引擎**：支持 SDO Expedited、Segmented、**Complete Access**（SOEM/IgH 写 `0x1600`/`0x1A00`/`0x1C12`/`0x1C13` 高频使用）与 SDO Information Service。
* **Lexium 18ME 标杆参数**：
  * **23 位光学编码器**（$2^{23} = 8,388,608\text{ counts/rev}$），支持电子齿轮比（`0x6091`；实机/官方 ESI 无 `0x6092`）。
  * CiA 402 功率状态机（`0x6040` ↔ `0x6041`）与 CSP（Mode `8`）运动学仿真：最大速度/加速度限幅、使能瞬间首拍跳变保护、跟随误差（`0x60F4`）超窗报警（`0x603F = 0x8611`）、软限位（`0x607D`）、虚拟硬限位（`0x60FD`）及 Z 轴抱闸延迟。
  * 附带项目自制的 MIT 参考 fixture `devices/esi/lexium18me_reference.xml`（非厂商 ESI 文档）与 `lexium18me_3axis_csp.yaml`。

---

## 5. Phase 2 详细设计：打造通用、普适的工业级虚拟 EtherCAT 总线平台

> [!IMPORTANT]
> **Phase 2 的核心思想**：Phase 1 证明了“能跑通 3 台施耐德伺服”，而 Phase 2 要解决的是**“如何让全行业任何做 EtherCAT 软PLC / 运动控制 / 机器人的团队，拿到任意产线配置和任意品牌从站，都能直接把 SimuCAT 当作开源版 EC-Simulator 用起来”**。

为实现真正的通用与普适，Phase 2 从 **6 个核心维度** 进行系统化升级：

---

### 维度一：ENI 零配置一键驱动仿真（“扔进 ENI，1 秒还原整条产线”）
工业现场大量用户手里已经有一份由 TwinCAT / CODESYS / EC-Engineer 导出的标准 **ETG.2100 ENI XML**（可能包含 30 个不同品牌的混合从站），要求用户手写 YAML 门槛太高。

* **实现路径 (`ecat_eni::EniLoader`)**：
  1. 解析 ENI 中的 `<Config><Slave>` 列表，提取每个从站的 `PhysAddr`、`VendorId`、`ProductCode`、`RevisionNo`、`<PreviousPort>`（精确还原树形连接拓扑！）、`<ProcessData>`（Recv/Send 位偏移）、`<Mailbox>`、`<InitCmds>` 和 `<DC>`。
  2. **混合元数据合并策略**：
     * 若本地 ESI 仓库中存在匹配的 ESI XML → 合并完整对象字典与详细设备描述；
     * **即使没有原始 ESI XML** → 仅凭 ENI 中的 `<Slave>` 信息、`ProcessData` 长度和 `InitCmds`（如 `0x1C12`/`0x1C13`/`0x1600`/`0x1A00`），`SiiCompiler` 依然能自动合成一份完全合法的 SII EEPROM 镜像和反射式 PDO 对象字典，让主站 100% 识别并进入 `OP`！
  3. **CLI 极简体验**：
     ```bash
     # 零 YAML 配置！直接加载任意现有产线的 ENI 文件启动整条虚拟总线
     simucat run --eni /path/to/factory_line.eni.xml --interface veth-sim
     ```

---

### 维度二：4 端口树形拓扑、热插拔（Hot Connect）与线缆冗余（Cable Redundancy）

真实产线绝不只是简单的“3 台伺服串成一条线”，往往包含分线盒、机台快换模块和冗余环网。

#### 1. 精确 4 端口 ESC 硬件转发图 (`TopologyGraph`)
真实 ET1100 芯片有 4 个物理端口（Port 0/1/2/3），帧在硬件内部的转发顺序严格固定为：
**`Port 0 (入) → 内部处理单元 (Processing Unit) → Port 3 → Port 1 → Port 2 → Port 0 (出)`**。
* 将 `VirtualBus` 从线性 `std::vector<Slave>` 升级为 **`TopologyGraph` 有向连接图**：每个从站维护 `ports[4]`（连接目标从站指针 + 目标端口号 + 链路状态 Up/Down + 单段线缆延迟 `wire_delay_ns`）。
* 递归按 ET1100 物理端口顺序转发以太网帧，**天然支持 Beckhoff EK1100/EK1110/EK1122 等耦合器、星形/树形分支拓扑**，并且自动计算出完全符合硬件物理规律的 4 端口时间戳（`0x0900`/`0x0904`/`0x0908`/`0x090C`）！

#### 2. 动态热插拔组（Hot Connect Groups）
* 支持在拓扑中标记热插拔分组（如 `hc_group: "tool_changer_A"`, `station_alias: 101`, `initial_connected: false`）。
* 运行时通过 CLI / REST API / 测试剧本调用 `hc.attach("tool_changer_A")` 或 `hc.detach("tool_changer_A")`：
  * 自动将挂载点上游从站的对应端口 `DL Status (0x0110)` 从 Loop Closed 切换为 Open + Link + Comm（或反向断开）；
  * 下一次主站扫描时，新接入分组立即可被发现、分配地址并切入 `OP`，完整测试软PLC的动态拓扑重构与产线换模逻辑。

#### 3. 线缆冗余（Ring / Cable Redundancy）
* `TopologyGraph` 支持同时绑定**两个传输口**：`PrimaryTransport`（接 Slave 0 的 Port 0）与 `RedundancyTransport`（接末端从站的 Port 1），构成闭环环网。
* **正常环网时**：主口发出的帧遍历所有从站后从冗余口返回，冗余口发出的帧反方向遍历回主口。
* **注入单点断线故障时**（例如断开 Slave 2 → Slave 3 之间的网线）：Slave 2 的 Port 1 与 Slave 3 的 Port 0 自动硬件闭环（Loop Closed）；主口帧访问 Slave 0~2 后折返，冗余口帧访问 Slave N~3 后折返，主站通过合并两路 WKC 维持全线不宕机——完美验证高端软PLC的冗余容错能力！

---

### 维度三：全谱系通用设备建模与 MDP 模块化设备支持

为了真正做到“任意品牌、任意设备类型都通用”，将设备层拆分为 **3 个层次**：

1. **兜底层：`GenericReflectiveDevice`（零代码支持任意未知品牌从站）**
   * 只要用户丢进任何品牌、任何奇葩设备的 ESI XML（或 ENI），即使 `SimuCAT` 从未为它写过一行专属驱动代码，`GenericReflectiveDevice` 会自动根据对象字典和默认 PDO 创建可读写内存空间，自动响应 `InitCmds`、动态 PDO 映射、AL 状态机与周期过程数据，让主站稳定跑进 `OP`！
   * 所有 PDO 变量自动按名称暴露到 Control Plane（例如 `GET /slave/3/pdo/Ch1_Temperature` 或 `PUT /slave/3/pdo/Valve_Cmd`），测试脚本可直接读写。
2. **模块化层：`MdpModularDevice`（ETG.5001 Modular Device Profile）**
   * 解析 ESI 中的 `<Slots>`、`<Modules>`、`SlotIndexIncrement`（如多轴伺服按 `+0x800` 自动展开第 2/3/4 轴对象字典 `0x6840`/`0x7040`）和 `PdoIndexIncrement`（如 `+0x0010`）。
   * 完美支持 **Beckhoff EK1100 + 任意数量 EL1008/EL2008/EL3004/EL4004**、以及国内主流刀片式 IO 耦合器（汇川 GL20、宜科、雷赛、正运动等）的任意槽位插拔组合。
3. **标准工业设备行为库（开箱即用）**：
   * **通用多品牌 CiA 402 伺服模型**：在 Lexium 18ME 基础上，补齐 **CSV（速度模式 9）、CST（力矩模式 10）、PP（轮廓位置 1）、PV（轮廓速度 3）、HM（回零模式 6）** 以及**多轴合一驱动器（Multi-Axis Drive）**支持；通过 YAML 参数化配置适配施耐德、汇川（SV660N/IS620N）、禾川、倍福、松下、安川、台达等品牌差异（如自定义报警码表、PDO 偏移、回零方法）。
   * **标准 IO 与传感器库**：数字量 DI/DO（支持去抖延迟、逻辑联动规则如“DO_0 置 1 后 300ms 自动置位 DI_0”）、模拟量 AI/AO（支持白噪声、一阶惯性滤波、断线量程溢出模拟）、绝对值编码器、六维力传感器、气动阀岛。

---

### 维度四：完整邮箱协议簇（CoE + FoE + EoE + SoE + EMCY）

在 Phase 1 跑通基础 CoE SDO 的基础上，Phase 2 引入统一的 `MailboxRouter`，覆盖工业现场所有主流非周期邮箱协议：

| 邮箱协议 | Type 值 | Phase 2 仿真能力 | 解决的真实工程痛点 |
| :--- | :---: | :--- | :--- |
| **CoE (完整版)** | `0x03` | 补齐 **EMCY 紧急报警报文**、完整 SDO Info（ODList / ObjDesc / EntryDesc）、严格访问权限（RO/RW/PreOp-Only）校验与标准 SDO Abort Code | 测全主站报警监听、参数读写异常处理与工具链扫描 |
| **FoE (File over EtherCAT)** | `0x04` | 完整实现 `BOOT` 状态机 + RRQ/WRQ/DATA/ACK/ERROR/BUSY 报文 + 虚拟本地目录映射（含密码校验与进度模拟） | **无真机测试从站固件在线升级（OTA）与配置文件下发流程** |
| **EoE (Ethernet over EtherCAT)** | `0x02` | 分片/重组隧道以太网帧，支持配置虚拟 IP/MAC 并桥接到宿主虚拟网口或内置轻量应答器（ARP/ICMP Ping/HTTP） | 测试带 TCP/IP 透传、视觉相机或网关功能的智能 EtherCAT 从站 |
| **SoE (Servo over EtherCAT)** | `0x05` | 仿真 Sercos IDN 参数读写（`S-0-xxxx` / `P-0-xxxx`）与基础驱动状态机 | 覆盖倍福 AX5000、博世力士乐 IndraDrive 等非 CoE 伺服生态 |

---

### 维度五：开放式插件体系与数字孪生联合仿真生态（C++ ABI / Python / FMU / ROS 2）

要让 `SimuCAT` 成为社区广泛采用的通用平台，绝不能把所有设备模型硬编码在主仓库里，必须提供**三层开放式扩展接口**：

#### 1. C++ 动态库插件 ABI (`IDevicePlugin`)
通过稳定的 C/C++ 插件接口（`.so` / `.dylib`）在运行时加载用户自定义设备模型，实现零重编译扩展：
```cpp
namespace simucat::plugin {

struct DeviceContext {
    uint16_t slave_index;
    const esi::EsiDevice* esi;
    sim::CoeObjectDict* od;          // 允许插件注册自定义对象字典读写回调
    std::span<const uint8_t> rx_pdo; // 主站下发的过程数据
    std::span<uint8_t>       tx_pdo; // 插件回写的过程数据
};

class IDeviceBehavior {
public:
    virtual ~IDeviceBehavior() = default;
    virtual void on_init(const nlohmann::json& config, DeviceContext& ctx) = 0;
    virtual void on_al_state_change(uint8_t old_state, uint8_t new_state) {}
    virtual void on_cycle_step(double dt_sec, DeviceContext& ctx) = 0; // 由 SYNC0 或 PDO 到达触发
    virtual nlohmann::json inspect_state() const = 0;                  // 供监控面板与断言查询
    virtual bool handle_command(const std::string& cmd, const nlohmann::json& args) { return false; }
};

} // namespace simucat::plugin
```

#### 2. Python HIL / 联合仿真 SDK (`simucat-py`)
* 通过轻量 REST/WebSocket（或本地共享内存通道）提供 Python API，让自动化测试和机器人算法工程师在 `pytest` 或仿真脚本里轻松操控整条总线：
  * 读写任意从站 PDO/SDO、监听状态机跳转事件、注入故障剧本；
  * 几十行 Python 即可把虚拟 3 轴/6 轴伺服的位置与力矩实时桥接到 **MuJoCo / PyBullet / Gazebo** 做闭环物理仿真！

#### 3. 工业标准 FMI / FMU（Functional Mock-up Unit）与 ROS 2 桥接插件
* **`plugins/fmu_bridge`**：直接加载 MATLAB/Simulink、OpenModelica 或 PythonFMU 导出的 **FMI 2.0/3.0 Co-Simulation `.fmu`** 文件，通过 YAML 将 EtherCAT RxPDO/TxPDO 字节偏移直接绑定到 FMU 的 Real/Integer/Boolean 变量，同步随 EtherCAT 周期步进——让控制算法工程师的 Simulink 机械臂/热力学模型**瞬间变成 EtherCAT 总线上的虚拟物理从站**！
* **`plugins/ros2_bridge`**（可选构建）：将虚拟总线状态与 PDO 映射为 ROS 2 Topic，方便用 RViz2 / PlotJuggler 实时可视化多轴运动曲线。

---

### 维度六：大规模压测、声明式混沌测试与实时观测台

* **大规模拓扑性能引擎（64~256 从站 @ 1ms 周期）**：
  * 热路径（`VirtualBus::process_frame`）**零堆内存分配（Zero-Allocation）**、连续数组内存布局、SIMD/查表优化；
  * 支持一键生成 64/128/256 个虚拟从站压测拓扑，专门用来检验软PLC主站在大拓扑下的扫描耗时、自动拆帧（Multi-Frame LRW）和实时周期抖动边界。
* **声明式故障剧本引擎 (`ChaosEngine`)**：
  支持用 YAML 或 Python 定义带触发条件的复合故障测试剧本，并自动产出 **JUnit XML 测试报告 + 故障前后 5 秒环形缓冲 `.pcap` 快照**（类似飞机黑匣子！）：
  ```yaml
  # chaos_scenario.yaml 示例：验证多轴运动中复合故障的软PLC安全保护
  scenarios:
    - name: "cable_break_during_csp_motion"
      trigger:
        slave: axis_0
        pdo: "0x6064"          # 当 0 号轴运行超过 1 圈时自动触发
        condition: "> 8388608"
      actions:
        - { type: "link_down", slave: 1, port: 1 }           # 模拟 1 号轴下游网线松脱
        - { type: "inject_jitter", mean_us: 200, max_us: 800 }
      expect_within_ms: 10
        - { slave: axis_0, pdo: "0x6041", mask: "0x006F", equals: "0x0007" } # 必须在 10ms 内进入 QuickStop/急停
  ```
* **开箱即用的实时监控台（Terminal TUI / 轻量只读 Web 看板）**：
  * 运行 `simucat run --tui` 即可在终端（macOS/WSL2 通用，零 GUI 依赖）实时看到：拓扑连接图、每个从站的 AL 状态（`INIT`/`PREOP`/`SAFEOP`/`OP`）、周期 WKC、DC 同步偏差（ns）、3 轴位置/速度曲线、以及快捷键手动拨动虚拟限位开关或一键拔网线！

---

## 6. Phase 3 详细设计：`SimuCAT Studio`（图形化组态与 ENI/代码生成器）

在 Phase 1 & Phase 2 将 `libecat_core`（ESI/SII/ENI/MDP）与通用虚拟总线引擎打磨到工业级成熟之后，Phase 3 水到渠成地生长出**开源版 EC-Engineer**，彻底打通商业级闭环：

1. **ENI 正向编译器 5 步管线 (`ecat_eni::EniCompiler`)**：
   * 树形拓扑与站址/DC 传播延迟自动计算；
   * 多品牌/MDP 槽位 PDO 勾选合并与 `0x1C12`/`0x1C13`/`0x1600`/`0x1A00` 动态 `InitCmds` 生成；
   * 位级逻辑过程映像打包（Bit-packing）、FMMU 布局与超 MTU 1486B 自动拆帧；
   * 状态机转换序列（`IP`/`PS`/`SO`/`SP`/`PI`）编排；
   * **多目标代码导出**：标准 **ETG.2100 ENI XML** + **IgH C 结构体/偏移量头文件** + **SOEM `PO2SOconfig` C 代码** + **ethercrab Rust 绑定**。
2. **前后端分离架构**：复用 C++ 核心的 `simucat_studio_server`（HTTP + WebSocket）+ React/TypeScript + React Flow 拓扑画布（浏览器直连，macOS/WSL2/远端工控机全通用）。
3. **商业级终极闭环**：画布拖拽任意拓扑 → 一键编译 ENI / 代码 → 点击**“虚拟试运行”**直接拉起 Phase 2 虚拟总线引擎验证所有从站切入 `OP` 并执行混沌测试，彻底告别“先盲配、到现场上电炸机”的痛点！

---

## 7. 三阶段研发里程碑与验收标准

| 阶段 | 里程碑 | 核心交付物 | 本地无真机验收标准（DoD） |
| :--- | :--- | :--- | :--- |
| **Phase 1**<br>*核心引擎 &<br>3 轴 Lexium 18ME MVP* | **M1**（W1–W3）<br>*macOS 原生* | CMake 跨平台工程 + `ecat_proto` + `PcapRecorder` + `EscCore` 基础寄存器 + `InMemoryTransport` + `MiniMaster` | macOS `ctest` 全绿；`MiniMaster` 完成 3 从站扫描、分配站址、进 `OP`；生成的 `.pcap` 在 Wireshark 中零畸形包 |
| | **M2**（W4–W6）<br>*macOS + Docker* | `ecat_esi` + `ecat_sii` + `CoeEngine`(含 Complete Access) + `FmmuEngine` + `DcEmulator`(SYNC0) + `Tap`/`VethRaw` | 加载 `devices/esi/lexium18me_reference.xml`；Docker 内未修改的 **SOEM `slaveinfo`** 正确识别 3 台 Lexium 18ME 与完整 PDO |
| | **M3**（W7–W9）<br>*WSL2 Ubuntu* | `Cia402ServoDevice`（23 位 CSP + 跟随误差/限位/抱闸）+ SOEM 3 轴 CSP+DC 示例主站 | WSL2 上通过 `veth`，真实 SOEM 锁定 1ms DC SYNC0，完成 3 台虚拟 Lexium 18ME 同步使能、轨迹跟踪与急停，发布 **v0.1.0** |
| **Phase 2**<br>*通用普适化<br>虚拟总线平台* | **M4**（W10–W12）<br>*拓扑与零配置* | `EniLoader`（ENI 一键还原总线）+ `GenericReflectiveDevice` + **4 端口树形拓扑 / 热插拔 HotConnect / 双口环网冗余** | 扔进任意复杂拓扑 ENI 直接启动；验证树形分支、动态热插拔组上线/离线、以及环网单点断线后主站不宕机 |
| | **M5**（W13–W15）<br>*全设备与全协议* | `MdpModularDevice`（ETG.5001 耦合器+刀片 IO）+ 全模式多轴 CiA402 + IO/传感器库 + **`MailboxRouter`（FoE / EoE / SoE / EMCY）** | 验证 EK1100 + 混合 DI/DO/AI + 多品牌伺服混合产线；测通 FoE 虚拟固件升级、EoE 隧道与 EMCY 报警上报 |
| | **M6**（W16–W18）<br>*生态与企业级测试* | C++ `IDevicePlugin` ABI + Python HIL SDK + **FMU 联合仿真插件** + `ChaosEngine` 故障剧本 + 终端 TUI + 128 从站压测 + **IgH (`ec_generic`)** 验收 | `pytest` 跑通复合混沌剧本并产出 JUnit + 黑匣子 PCAP；128 从站 @ 1ms 稳定运行；Linux VM 下 IgH 全绿；发布 **v0.5.0（通用虚拟总线完整版）** |
| **Phase 3**<br>*图形化组态闭环* | **M7**（W19–W24）<br>*SimuCAT Studio* | `EniCompiler`（位打包/FMMU/DC/拆帧）+ IgH/SOEM 代码导出 + Web/React Flow 组态画布 + 一键虚拟试运行联动 | 浏览器拖出任意混合产线 → 导出 ENI 与 IgH/SOEM C 代码 → 一键在 Phase 2 虚拟总线上验证全线进 `OP`，发布 **v1.0.0** |
