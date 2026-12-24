# SimuCAT

Open-source EtherCAT virtual bus and configuration engine (C++20).

Phase 1 is a **Linux / WSL2 / macOS 3-axis Schneider Lexium 18ME CSP** virtual-bus
prototype.  The repository ships an independently authored, MIT-licensed
reference ESI fixture at
[`devices/esi/lexium18me_reference.xml`](devices/esi/lexium18me_reference.xml)
(40 dictionary objects, 4 SyncManagers, 6 RxPDOs, 5 TxPDOs).  It models the
same wire-level identities and PDO shapes observed on the real drive; it is
**not** the vendor's official ESI document and the vendor document is not
shipped in this repository.  Users who hold the vendor's official
`LXM18ME_V001.xml` ESI can also load and compile it directly with `inspect-esi`
and `sii-compile`.

The reference target uses:

- SM0 `0x1000/256` MBoxOut, SM1 `0x1400/256` MBoxIn
- SM2 `0x1800/12` outputs: `1701h` (`6040h`, `607Ah`, `60B8h`, `60FEh:1`)
- SM3 `0x1C00/28` inputs: `1B01h` (`603Fh`, `6041h`, `6064h`, `6077h`,
  `60F4h`, `60B9h`, `60BAh`, `60BCh`, `60FDh`)
- DC SYNC0, 1 ms; Vendor `0x00000BC6`, Product `0x00096041`,
  Revision `0x00000001`

Phase 2 features such as FoE/EoE/SoE, MDP, hot-connect, cable redundancy,
arbitrary-device reflection, TUI/Web dashboards, FMU/ROS2 bridges, ENI
generation, and multi-mode CiA 402 remain roadmap items and are not claimed
here.

## Implemented Phase 1 capabilities

- **`libs/ecat_proto`** — EtherCAT `0x88A4` Ethernet/datagram codec for all 15
  command bytes, WKC semantics, command-specific data-size checks, reserved-bit
  validation, bounds-safe parsing, and a dependency-free streaming PCAP writer.
  The CLI uses an atomic, mode-0600, quota-limited PCAP writer that refuses
  overwrites unless `--force` is supplied and never follows symlinks.
- **`libs/ecat_esi`** — self-contained ETG.2000 XML parser.  It parses the
  complete reference fixture including sub-item types, bit sizes, access
  flags, PDO flags, DC factors, mailbox flags, PDOs and EEPROM metadata.  The
  XML parser is strict about malformed markup, entities and numeric values.
  CLI/library capability checks reject a device without Phase 1's mailbox,
  FMMU, process-data and DC requirements.
- **`libs/ecat_sii`** — ESI → SII EEPROM compiler with CRC-8, fixed identity
  and mailbox headers, STRINGS/GENERAL/FMMU/SyncM/TXPDO/RXPDO/DC TLV
  categories, strict bounds checks and parse-side validation.  Incomplete or
  malformed images are rejected rather than reported as valid.
- **`libs/ecat_sim`**
  - `EscCore`: 64 KiB address space, ET1100 information registers, AL state
    machine with standard error codes, bounded mailbox queues, process-data
    SyncManagers, byte- and bit-level FMMU mapping, process-data watchdog, SII
    read/write/reload, DC port timestamps, FRMW drift correction and SYNC0.
    SM/FMMU configuration is immutable in SAFEOP/OP, ranges and aliases are
    validated, and Reload is blocked while process data is active.
  - `MailboxRouter` / `CoeEngine`: CoE SDO Expedited, Normal and Segmented
    transfers, Complete Access, SDO Information (ODList/ObjDesc/EntryDesc),
    dynamic PDO assignment/mapping validation and standard SDO aborts.
    Direction/access rules are enforced for RxPDOs and TxPDOs; PDO writes use
    the same per-object validators as SDO writes.  Object/entry names that do
    not fit one mailbox frame return an SDO Info error (fragmentation of
    ObjDesc/EntryDesc is not part of this release).
  - `Cia402ServoDevice`: LXM18ME-style CSP model with the CiA 402 power state
    machine, user-unit position/velocity/following-error telemetry, gear-ratio
    scaling from YAML, soft/hard limits, following error window/timeout,
    first-enable jump protection and brake release/engage delays.
    `6502h` advertises only CSP (`0x80`, CiA 402 bit 7); only mode 8 is
    implemented.  Invalid
    mode requests via SDO abort or PDO fail closed through the configured
    0x6085 fault ramp.  Quick-stop and fault-reaction option **2** are the only
    option codes accepted; option 2 uses the 6085 ramp.  `6091h` gear ratio is
    a start-up configuration and is read-only at runtime.  `1C32h`/`1C33h`
    SyncManager sync objects, `2013h:06` (`C13.05`), and `203Fh` (`uint16`
    manufacturer error code) are exposed so real-hardware masters such as
    `soem_lexium3_probe.c` can drive the simulator without code changes.  This
    is a kinematic model with an acceleration-based torque proxy, not a
    motor/inertia physics model.
  - `TopologyGraph` / `TopologyLoader`: strict, transactional 3-axis
    daisy-chain loader, 4-port forwarding graph with an iterative (stack-safe)
    traversal, cycle guards, DC propagation delay, wire delays and Fail-safe
    error handling.  Unknown/duplicate YAML keys, bad numbers, non-finite
    values, duplicate names/aliases and unsafe nesting are errors.  The loader
    enforces a 256-node ceiling and caches repeated ESI files.
  - Transports: `InMemory`, `Lockstep`, `UnixSocket`, `UdpTransport`, and Linux
    `TapTransport` / `VethRawTransport`.  On Linux Unix sockets use
    `SO_PASSCRED`/`SCM_CREDENTIALS` and accept only same-effective-UID peers,
    pin the source path, enforce mode 0600, refuse other owners' stale sockets,
    and remove only the inode they created.  UDP binds exclusively (no
    `SO_REUSEADDR`), pins the first/configured peer and drops other sources.
    Oversize receives are rejected rather than silently truncated.
  - `MiniMaster`: deterministic L1/L2 test master.  Its SDO mailbox layout is
    read from SII automatically and malicious/oversized SDO replies, OD lists,
    fragment counts and lack-of-progress loops are bounded.
- **`apps/simucat_cli`** — `demo-lexium3`, `run`, `sii-compile`, `inspect-esi`,
  `--version` and per-command `--help`.  Unknown/inapplicable/double options
  and missing values fail (exit code 2).  `demo-lexium3` uses fixed acceptance
  tolerances independent of user-editable following-error windows and requires
  complete motion, healthy status, released brakes and SYNC0 counts.
- **L3 integration** — `tests/integration/soem_lexium3_csp.c` runs real
  unmodified SOEM v1.4.0 over veth with the factory PDO mapping, adaptive
  CiA 402 enable, DC sync and a quick-stop assertion.  `verify_pcap.py`
  performs independent structural, SDO-framing and traffic-marker checks
  (including control-plane, paired-WKC and changing process-data markers);
  tshark `_ws.malformed` must be zero.  These capture checks are supplementary
  structural evidence, not proof of provenance or of a completed scenario.
  Functional acceptance comes from the live simulator/master assertions and
  their non-zero-on-failure exit status.
- **Hardware probe** — `tests/integration/soem_lexium3_probe.c` is a safe
  three-drive probe (default: hold current position; optional `--step N` with
  N limited to ±10000 counts).  See `docs/hardware-verification.md`.

### Deliberate Phase 1 limits

- The `60B8h`/`60B9h`/`60BAh`/`60BCh` touch-probe fields and `60FEh:1`
  physical-output field are carried as PDO-compatible storage; no mechanical
  touch-probe edge capture or physical output bridge is claimed.
- SDO Info object/entry names must fit in the configured mailbox frame.  There
  is no ObjDesc/EntryDesc multi-fragment support.  CoE mailbox SyncManagers
  must be at least 24 bytes so a complete SDO Info response fits its frame.
- CoE/SDO peers that ignore WKC=0 for a mailbox write do not implement the
  simulator's explicit busy/backpressure signal; the default single-request
  path never triggers it.
- No real-time hard guarantee is claimed.  `run` uses a poll loop and
  `RealTimeClock`; the deterministic core is suitable for CI, HIL development
  and protocol validation, not hard-real-time plant simulation.
- The SM2 process-data watchdog is modeled in SAFEOP/OP.  The PDI watchdog
  registers (`0x0410`/`0x0441`) are present as register state but no separate
  PDI task/PDI watchdog is modeled.
- The single-threaded topology/ESC API is not safe for concurrent callers.
- Phase 1 supports only mode 8 (CSP), CiA 402 stopping option 2, and the
  Lexium 18ME-style servo model.

## Prerequisites

- CMake **≥ 3.25** (the presets use CMakePresets schema version 6), or GNU Make.
- A C++20 compiler with `<span>`; tested with Ubuntu 24.04 GCC 13.3 and macOS
  Apple Clang.
- Python 3 and tshark for the full L2 capture audit (`make check`); use
  `make check-local` on macOS/offline hosts without `tshark`.
- Optional for L3: Docker with `NET_ADMIN`/`NET_RAW`, or WSL2 with SOEM v1.4.0
  and veth.  The Dockerfile pins the SOEM commit and the base-image digest.

Ubuntu 20.04's default GCC 9/libstdc++ 9 do not provide C++20 `<span>`; install
a newer toolchain or use the Ubuntu 24.04 Docker environment.

## Build and run

```bash
cmake --preset linux-release
cmake --build --preset linux-release -j4
ctest --preset linux-release --output-on-failure

# Zero-dependency offline Makefile path
make -j4 check            # unit/CLI tests + CLI demo + Wireshark PCAP audit
make -j4 check-asan       # Debug + ASan/UBSan
make -j4 check-ubsan
```

Build output paths:

- CMake: `build/linux-release/apps/simucat_cli/simucat`
- Make: `build/make-debug/simucat` (or `build/make-release/simucat`)
- Installed: `simucat` from `cmake --install build/linux-release --prefix ...`

Examples:

```bash
simucat inspect-esi --esi devices/esi/lexium18me_reference.xml
simucat sii-compile --esi devices/esi/lexium18me_reference.xml --out lxm18me.bin --alias 101
simucat demo-lexium3 --topology devices/topologies/lexium18me_3axis_csp.yaml \
    --cycles 60 --pcap lexium3.pcap
simucat run --topology devices/topologies/lexium18me_3axis_csp.yaml \
    --transport udp --bind 127.0.0.1 --port 34980 --pcap run.pcap
```

`--cycles` is the number of motion cycles after the 60-cycle enable/brake
lead-in; it accepts **50..500** (default 50).  The reference demo requires the
three axes to finish within a fixed 131,072-count tolerance of the commanded
trajectory and raises its own follow-up checks; relaxing the YAML
`following_error_window` cannot make a non-tracking run succeed.

`--pcap` never truncates an existing file unless `--force` is supplied.  PCAP
output is written to a private temporary file and atomically published only on
successful finalization.  Symlinks, FIFOs and directories are rejected.
`sii-compile --out` uses the same exclusive default and `--force` behavior.

Exit codes are **0** (success), **1** (runtime/data/output failure) and **2**
(command-line usage error).  `SIMUCAT_TOPOLOGY` overrides the default topology
path; after installation the default is also resolved from `share/simucat`.

### Network exposure

The CLI default UDP binding is `127.0.0.1`.  EtherCAT has no authentication in
this simulator: binding `0.0.0.0` is refused unless an explicit
`--allow-unauthenticated` flag is supplied.  Do **not** use that flag or raw
TAP/veth interfaces on a host reachable by untrusted users.
`run --transport tap|veth` requires the corresponding network capabilities.
Unix sockets are restricted to the same effective UID on Linux and are not a
substitute for host access control.

## Consumer installation

```bash
cmake --build build/linux-release -j4
cmake --install build/linux-release --prefix /opt/simucat
cd build/linux-release && cpack -G TGZ
```

Installed CMake consumers can use:

```cmake
find_package(SimuCAT CONFIG REQUIRED)
target_link_libraries(my_tool PRIVATE simucat::ecat_sim)
```

The package exports `simucat::ecat_proto`, `simucat::ecat_esi`,
`simucat::ecat_sii` and `simucat::ecat_sim`, plus headers, the `simucat`
executable, the reference ESI/topology data, README and license files.  The
default topology resolves relative to the installed executable.

## L3 SOEM/tshark integration

```bash
docker compose -f docker/docker-compose.ci.yml up --build --abort-on-container-exit
```

This builds SOEM v1.4.0 in Ubuntu 24.04, runs unmodified `slaveinfo
-map -sdo`, runs the 3-axis CSP master, cleans up the veth pair, and audits the
PCAP with both `verify_pcap.py` and tshark.  The scripts assert expected LRW and
FRMW working counters and required structural traffic markers; the live
simulator and master exit non-zero on their own functional/state assertions.
No unsigned capture is claimed to be cryptographically authentic or standalone
proof that a scenario really ran.

## Hardware verification (RK3588 + 3 × Lexium 18ME)

The board `rk3588-4eth` (Linux 5.10 PREEMPT_RT) with three real Lexium 18ME
drives was used for read-only discovery and a safe SOEM probe:

- Real drive identity: vendor `0x00000BC6`, product `0x00096041`, revision
  `0x00000001`; 4 SMs at `0x1000/256`, `0x1400/256`, `0x1800/12`, `0x1C00/28`;
  factory PDO assignment `1701h` / `1B01h`.  SOEM `slaveinfo -map -sdo`
  recognised all three drives and the full 96-bit / 224-bit process images.
- The probe uses the factory PDOs, sets vendor `C13.05` (`2013h:06`) to 2 for
  a non-real-time host, writes one common SYNC0 start time to all three ESCs
  while deactivated, and handles workable DC sequencing and fault reset.
- With those settings the three drives entered OPERATIONAL and reported
  `SW=0x1637` (OperationEnabled, no error) while holding position and during a
  limited ±1000-count CSP step.  The probe restores `C13.05` to factory value 1
  on exit.
- The real drive reports `6502h = 0x3AD`, which sets bit 7 (`0x80` = CSP,
  per IEC 61800-7-201 where mode `N` maps to bit `N - 1`) along with PP/PV/TQ/
  HM/CSV/CST while leaving bit 6 (`0x40` = IP) clear.  The Phase 1 simulator
  reports `0x80` (CSP only).

See `docs/hardware-verification.md` for the full observed values and safety
procedure.  The probe source is
`tests/integration/soem_lexium3_probe.c`.

## Repository layout and licensing

See `simucat_design_manual.md` for the long-term three-phase design (roadmap
material is clearly marked as Phase 2/3).  This README and `NOTICE` are
authoritative for the shipped scope and licensing.  The original pre-
implementation review is retained at `PHASE1_AUDIT_REPORT.md` for traceability.

SimuCAT source, the synthetic reference ESI and documentation are MIT licensed
(see `LICENSE`).  No Schneider Electric vendor ESI/document is redistributed.
SOEM, Wireshark/tshark and Docker base components are development/test tools
and are not linked into the shipped SimuCAT binary; see
`THIRD_PARTY_NOTICES.md`.
