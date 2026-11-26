# SimuCAT

Open-Source Universal EtherCAT Virtual Bus & Configuration Engine (C++20).

See [simucat_design_manual.md](simucat_design_manual.md) for the full 3-phase architecture and roadmap.

## Phase 1 Implemented Capabilities

- **`libs/ecat_proto`**: Zero-copy EtherCAT (`0x88A4`) frame/datagram codec supporting all 15 commands (`NOP`, `AP*`, `FP*`, `BR*`, `LR*`, `ARMW`, `FRMW`), exact ETG.1000.4 WKC rules, and a zero-dependency native `.pcap` writer (`PcapRecorder`).
- **`libs/ecat_esi`**: Self-contained ETG.2000 ESI XML DOM parser supporting `#x` hex literals, `<Vendor>`, `<Device>`, `<Sm>`, `<Fmmu>`, `<RxPdo>`/`<TxPdo>`, `<Mailbox><CoE>`, `<Dc><OpMode>`, `<Profile><Dictionary>`, and `<Eeprom>`.
- **`libs/ecat_sii`**: ESI → SII EEPROM binary compiler with ET1100 CRC-8 (Word `0x0007`), fixed identity/mailbox headers, and TLV categories (`STRINGS`, `GENERAL`, `FMMU`, `SyncM`, `TXPDO`, `RXPDO`, `DC`), plus round-trip `SiiCompiler::parse()`.
- **`libs/ecat_sim`**:
  - `EscCore`: 64 KB ET1100 register/DPRAM model, station address & alias, DL Status, AL State Machine (`INIT`/`PREOP`/`SAFEOP`/`OP`) with standard AL Status Codes, Process Data Watchdog (`0x0400..0x0443`), SII EEPROM controller (`0x0502..0x050F`), 8-channel bit-level FMMU (`0x0600..0x067F`), 8-channel SyncManager (`0x0800..0x083F`), and Distributed Clocks (`0x0900..0x09FF`, `BWR 0x0900` port timestamping, `FRMW 0x0910` PLL drift compensation, `SYNC0`).
  - `MailboxRouter` & `CoeEngine`: CoE SDO Expedited, Segmented, Complete Access (`sub0` 16-bit padded & `sub1`), SDO Information Service (OD List / ObjDesc / EntryDesc), and dynamic PDO mapping (`0x1C12`/`0x1C13`/`0x1600`/`0x1A00`).
  - `Cia402ServoDevice`: Schneider Lexium 18ME 23-bit optical encoder (`8,388,608` counts/rev) CSP drive with full CiA 402 state machine, electronic gear ratio (`0x6091`) & feed constant (`0x6092`), deadbeat critically-damped CSP physics, enable jump protection, following error window/timeout (`0x603F = 0x8611`), soft limits (`0x607D`), virtual hardware limits (`0x60FD`), and Z-axis holding brake release/engage delays.
  - `TopologyGraph` & `TopologyLoader`: 4-port ET1100 forwarding graph with cycle guard, FreeRun + DC SYNC0 stepping, and YAML topology loader (`devices/topologies/lexium18me_3axis_csp.yaml`).
  - `ITransport`: `InMemoryTransport`, `LockstepTransport`, `UnixSocketTransport`, `UdpTransport` (EtherCAT-over-UDP `0x88A4`), plus Linux `TapTransport` and `VethRawTransport` (`#ifdef __linux__`).
  - `MiniMaster`: Lightweight C++ EtherCAT master for deterministic L1/L2 testing.
- **`apps/simucat_cli`**: `simucat` CLI (`demo-lexium3`, `run`, `sii-compile`, `inspect-esi`).

## Build & Local Verification (macOS / Linux)

Zero-dependency offline Makefile (works with `clang++` or `g++`, no CMake required):

```bash
make -j4 check           # Debug build + all 6 L1 test suites + CLI demo + L2 Python PCAP audit
make -j4 check-ubsan     # UndefinedBehaviorSanitizer (-fno-sanitize-recover=all) verification
make -j4 check-release   # Optimized -O2 verification
```

CMake presets (when CMake >= 3.22 is installed):

```bash
cmake --preset macos-debug && cmake --build --preset macos-debug && ctest --preset macos-debug
```

## L3 SOEM + tshark Integration (Docker / WSL2 / Linux)

```bash
docker compose -f docker/docker-compose.ci.yml up --build --abort-on-container-exit
```
