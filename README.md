# SimuCAT

Open-source EtherCAT virtual bus and configuration engine (C++20).

Phase 1 is a **Linux / WSL2 / macOS 3-axis Schneider Lexium 18ME CSP** virtual-bus
prototype.  The repository ships an independently authored, MIT-licensed
reference ESI fixture at `devices/esi/lexium18me_reference.xml`
(40 dictionary objects, 4 SyncManagers, 6 RxPDOs, 5 TxPDOs); installed copies
live under `share/simucat/devices/`.  It models the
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
arbitrary-device reflection, Web dashboards, FMU/ROS2 bridges, ENI
generation, and multi-mode CiA 402 remain roadmap items and are not claimed
here (Phase 1 ships a read-only terminal monitor, \`run --tui\`).

## Quick start (5 minutes)

From an ESI file to a passing 3-axis run.  Commands run from the repository
root; the binary is `build/linux-release/apps/simucat_cli/simucat` after a CMake
build.

**Toolchain constraint.**  The CMake presets need C++20 `<span>` and
floating-point `std::from_chars`.  A stock Ubuntu 20.04 host ships GCC 9.4 with
libstdc++ 9 and **fails at configure time** - a toolchain limit, not a preset
defect.  Install GCC 11+/Clang 14+, or use the supported container (Ubuntu
24.04, GCC 13, SOEM and tshark preinstalled):

```bash
docker build -f docker/Dockerfile.dev -t simucat-dev .
docker run --rm --cap-add=NET_ADMIN -it -v "$(pwd)":/workspace simucat-dev
# inside the container, in /workspace:
cmake --preset linux-release && cmake --build --preset linux-release -j4
```

On a stock Ubuntu 20.04 host, run steps 1-4 **in that same container shell**
(`cd /workspace`; prefix `simucat` with `build/linux-release/apps/simucat_cli/`).
The container-built binary links glibc 2.38 and does not start on the 20.04
host (`GLIBC_2.38 not found`).

| Step | Command | What you should see |
| --- | --- | --- |
| 1. Check the ESI | `simucat inspect-esi --esi devices/esi/lexium18me_reference.xml` | `Vendor: 0x00000bc6 (Schneider Electric)`, `Device: LXM18ME_EtherCAT (LXM18ME_EtherCAT)`, `ProductCode=0x96041 Revision=0x1 Physics=YY Profile=402`, the counts `SMs=4 ... RxPDOs=6 TxPDOs=5 ... Objects=40`, and `Phase1Capable=yes`.  `--require-phase1` makes an unsupported device exit 1 (script-friendly). |
| 2. Compile the SII | `simucat sii-compile --esi devices/esi/lexium18me_reference.xml --out lxm18me.bin --alias 101` | `Compiled SII image -> lxm18me.bin (<N> bytes)`, `CRC-8: 0x<nn> (OK)`, then a `Device: LXM18ME_EtherCAT` line with the `Strings=`, `SMs=4`, `RxPDOs=6` and `TxPDOs=5` counts.  An existing `--out` file is never overwritten without `--force`. |
| 3. Run the 3-axis demo | `simucat demo-lexium3 --topology devices/topologies/lexium18me_3axis_csp.yaml --cycles 60 --pcap lexium3.pcap` | `[SimuCAT] Discovered 3 slaves on virtual bus (Lexium 18ME 3-Axis CSP + DC SYNC0)`, three `Slave <n> (0x100<n>): Vendor=... Product=... Serial=...` lines, then `[SimuCAT] Completed 60 DC SYNC0 cycles (1 ms):` and the per-axis result summary below. |
| 4. Read the result | the last lines of step 3 | One summary line per axis plus a PASS/FAIL verdict block - see below. |

### Reading the demo result

The demo ends with a per-axis summary carrying `SW`, `Err`, `Pos`, `Cmd`,
`FErr`, `FErrPeak`, `SYNC0` and a working-counter (`WKC`) line, followed by
per-assertion `PASS`/`FAIL` lines and the overall verdict.  The token names are
the stable part; exact spelling of surrounding text, spacing and column layout
are not.

A `PASS` means all three axes reached OperationEnabled without error, released
their brakes, counted their SYNC0 pulses, reported consistent telemetry, moved,
and tracked the commanded trajectory inside the fixed 65,536-count tolerance
(positions and following errors are reported in drive counts).  That tolerance
is independent of the YAML `following_error_window`, so relaxing that setting
cannot turn a non-tracking run into a pass.

**These are simulation values.**  The CiA 402 servo is a kinematic model with an
acceleration-based torque proxy: there is no motor inertia and no motor or
power-stage physics.  `FErr`, `FErrPeak`, overshoot and gain behaviour describe
the simulated control loop and are **not** measurements of a real Lexium 18ME
drive.

`simucat run` serves the same three-axis bus to an external master over
`--transport udp|unix|tap|veth`; see Build and run for the network-exposure
rules.  Exit codes for every command: **0** success, **1** runtime/data/output
failure (including a FAILing demo, an SII CRC mismatch, or `--require-phase1` on
an unsupported ESI), **2** command-line usage error; `run` and `demo` also
return 128+signal when interrupted.

## Implemented Phase 1 capabilities

- **`libs/ecat_proto`** — EtherCAT `0x88A4` Ethernet/datagram codec for all 15
  command bytes, WKC semantics, command-specific data-size checks, reserved-bit
  validation, bounds-safe parsing, and a dependency-free streaming PCAP writer.
  The CLI uses atomic, mode-0600 PCAP output with an explicit byte quota,
  fsync-backed publication, no symlink following and no overwrite without
  `--force`.  Capture timestamps use Unix epoch time from the live clock.
  Reaching the quota stops capture gracefully and publishes the complete
  prefix; it does not stop the simulator service.
- **`libs/ecat_esi`** — self-contained ETG.2000 XML parser with strict UTF-8
  and XML structure checks, checked numeric ranges, `BaseType`/`ArrayInfo`
  expansion and `SubIdx`/name-based dictionary overrides.  It parses the
  reference fixture and the vendor-provided LXM18ME V001 document (105
  objects, 53 data types and 599 sub-indices; the vendor file is not
  redistributed).  The capability check validates SM direction/control/range,
  mailbox sizing, FMMU/PDO/DC requirements and does not sum alternative PDOs
  that share a SyncManager.
- **`libs/ecat_sii`** — ESI → SII EEPROM compiler with CRC-8, fixed identity
  and mailbox headers, STRINGS/GENERAL/FMMU/SyncM/TXPDO/RXPDO/DC TLV
  categories, checked bounds, complete structural/reference validation,
  `PdoDefault` flags and compile-then-parse self-validation.  Incomplete or
  malformed images are rejected rather than reported as valid.
- **`libs/ecat_sim`**
  - `EscCore`: 64 KiB address space, ET1100 information registers, AL state
    machine with standard ETG status codes, bounded mailbox queues,
    process-data SyncManagers, byte- and bit-level FMMU mapping, process-data
    watchdog, PDI watchdog, SII read/write/reload, DC port timestamps, FRMW
    drift correction, SYNC0 and SYNC1.  FreeRun events are coalesced at frame
    boundary; active FMMUs are revalidated before every logical access.  A
    SyncManager's Start/Length/Control bytes are write-protected while that
    SyncManager is enabled (disable -> edit -> enable is supported); FMMU
    configuration remains immutable in SAFEOP/OP, ranges and aliases are
    validated, and Reload (0x0400, not the reserved 0x0300) is blocked while
    process data is active.  0x0900 timestamp latching through FPWR/APWR and
    direct 0x0910 time writes are accepted; 0x0990 / 0x0984 reflect the live
    SYNC0 schedule/first-pulse state.
  - `MailboxRouter` / `CoeEngine`: CoE SDO Expedited, Normal and Segmented
    transfers, Complete Access, SDO Information (ODList/ObjDesc/EntryDesc)
    with multi-fragment responses, dynamic PDO assignment/mapping validation
    and standard SDO aborts.  Complete Access enforces the same RO/WO and
    PreOP rules as ordinary SDO access, and sparse/bit-packed records without
    a complete-byte image are rejected with 06040043 rather than a truncated
    success.  Direction/access rules are enforced for RxPDOs and TxPDOs.  PDO
    writes use the same per-object validators; rejected cyclic values are
    rolled back and latched as faults, except vendor-defined ignore cases such
    as an unsupported 6060h mode written through PDO.
  - `Cia402ServoDevice`: LXM18ME-style CSP model with the CiA 402 power state
    machine, user-unit position/velocity/following-error telemetry, gear-ratio
    scaling for position, velocity, acceleration/deceleration and limits,
    soft/hard limits (soft-limit violation faults by default; hard limits are
    directional warnings and clamp only that direction), following-error
    window/timeout, first-enable jump protection and brake release/engage
    delays.  CSP acceleration limits come from the YAML servo configuration and
    are gear-scaled; 60C5h/60C6h remain exposed as UDINT compatibility objects
    for unimplemented profile modes.  605Ch disable-operation option -4 uses
    the 6085h ramp; -3/-1/0 stop immediately.  -2/+1 (which need the unmodeled
    6084h/609Ah ramp) are rejected with 06090030.  60B0h position offset and
    the 607Eh bit-7 CSP position polarity are applied.  60B1h velocity
    feedforward is active only when C01.13 (2001h:14) = 5 and C01.14
    (2001h:15) > 0 (607Eh bit6 is its polarity); 60B2h torque offset is
    gated by C01.16 (2001h:17)=5 and C01.17 (2001h:18)>0, per manual.
    Directional/absolute torque limits (60E0h/60E1h/6072h), 60FEh logical
    digital outputs (DO1..DO3 bits, gated by manual extension 2004h:5Ah == 2),
    implemented quick-stop/fault-reaction option codes and two-channel touch
    probes (60B8h..60BDh, 60D5h..60D8h with injectable DI4/DI5 edges, also
    visible at 60FDh bits 19/20) are modeled.  6062h/6063h/60FCh/6074h are
    coherent demand/actual feedback objects.  `6502h` advertises only CSP
    (`0x80`, CiA 402 bit 7); other drive modes remain Phase 2.  `1C32h`/`1C33h`
    expose the configured cycle time and DC sync mode, `2013h:06` (`C13.05`)
    and `203Fh` (32-bit manufacturer diagnostic code, plus 603Fh/1001h) are
    available to real masters.  This remains a kinematic model with an
    acceleration-based torque proxy, not a motor/inertia physics model.
  - `TopologyGraph` / `TopologyLoader`: strict, transactional 3-axis
    daisy-chain loader, 4-port forwarding graph with an iterative (stack-safe)
    traversal, cycle guards, DC path-specific propagation delay, wire delays
    and Fail-safe error handling.  Unknown/duplicate YAML keys, bad numbers,
    non-finite values, duplicate names/aliases, out-of-range serials/limits
    and unsafe nesting are errors.  The loader enforces a 256-node ceiling,
    makes no partial changes on a failed build and caches repeated ESI files.
  - Transports: `InMemory`, `Lockstep`, `UnixSocket`, `UdpTransport`, and Linux
    `TapTransport` / `VethRawTransport`.  On Linux Unix sockets use
    `SO_PASSCRED`/`SCM_CREDENTIALS`, accept only same-effective-UID peers, pin
    peer dev/inode/UID, enforce mode 0600, use a per-UID default path and remove
    only the inode they created.  UDP binds exclusively and is fail-closed:
    there is no implicit first-packet identity.  A fixed peer is required, or
    `--allow-unauthenticated` explicitly opts into unauthenticated discovery;
    non-loopback binds always require that opt-in.  TAP uses the character-device
    read path correctly; veth has per-interface exclusion and does not discard
    same-interface local master requests.
  - `MiniMaster`: deterministic L1/L2 test master.  Its SDO mailbox layout is
    read from SII automatically, empty SDO downloads take the Normal path,
    ODList type 0 is decoded as counts, and malicious/oversized SDO replies,
    fragment counts, missing progress and malformed mailbox headers are bounded
    and rejected.
- **`apps/simucat_cli`** — `demo-lexium3`, `run`, `sii-compile`, `inspect-esi`,
  `--version` and per-command `--help`, plus explicit `--peer-ip/--peer-port`,
  `--pcap-max-bytes`, `--require-phase1`, the read-only `run --tui` monitor, a
  per-axis result summary (demo and run), unified `[SimuCAT][DIAG]` error lines
  and safe signal cleanup.  Unknown/
  inapplicable/double options and missing values fail (exit code 2).
  `demo-lexium3` uses fixed acceptance tolerances independent of user-editable
  following-error windows and requires complete motion, healthy status,
  released brakes and SYNC0 counts.  Installed data lookup now prefers the
  executable-relative location (including macOS) over the current directory.
- **L3 integration** — `tests/integration/soem_lexium3_csp.c` runs real
  unmodified SOEM v1.4.0 over veth with the factory PDO mapping, adaptive
  CiA 402 enable, DC sync and a quick-stop assertion.  `verify_pcap.py`
  performs independent structural, SDO-framing and traffic-marker checks
  (including control-plane, paired-WKC and changing process-data markers);
  tshark `_ws.malformed` must be zero.  These capture checks are supplementary
  structural evidence, not proof of provenance or of a completed scenario.
  Functional acceptance comes from the live simulator/master assertions and
  their non-zero-on-failure exit status.
- **Hardware probe** — `tests/integration/soem_lexium3_probe.c` performs
  no-enable discovery by default (SOEM may configure addresses/mailboxes and
  request PREOP, but no axis is enabled and no process data is written).
  Enabling requires exactly three verified
  LXM18ME axes, checked 12 B RxPDO / 28 B TxPDO layout, CSP mode confirmation,
  `--confirm-enable`, and either `--hold` or bounded `--step N` (±10000
  counts checked against 607Dh limits).  The probe verifies the quick stop,
  runs the stop ramp on an absolute 1 ms schedule, reads back and verifies the
  restored per-axis C13.05/sync settings, and handles SIGINT/SIGTERM/SIGHUP/SIGQUIT.  See
  `docs/hardware-verification.md`.

### Deliberate Phase 1 limits

- Touch probes and 60FEh outputs are logical models driven by injected DI4/DI5
  edges and mask/command bits; no physical terminal or power-stage bridge is
  claimed.  The kinematic servo model does not model motor inertia or real
  torque physics.
- CoE/SDO peers that ignore WKC=0 for a mailbox write do not implement the
  simulator's explicit busy/backpressure signal; the default single-request
  path never triggers it.
- No real-time hard guarantee is claimed.  `run` uses a poll loop and a
  monotonic, epoch-anchored clock; the deterministic core is suitable for CI,
  HIL development and protocol validation, not hard-real-time plant simulation.
- The SM2 process-data and PDI watchdogs are modeled in SAFEOP/OP using the
  0x0410 timeout, 0x0440..0x0443 status/counters and DL Status 0x0110.1;
  there is no separate real PDI task.  The single-threaded topology/ESC API is
  not safe for concurrent callers.
- Quick-stop 605Ah supports 0/2/3/6/7; fault-reaction 605Eh supports -5..4.
  Options needing the unmodeled 6084/609A HM ramp (605A 1/5, 605E -2/1) and
  other unsupported codes are rejected with 06090030.  Complete Access on
  sparse/bit-packed 1C32h/1C33h is rejected with 06040043; 2013h is now a
  dense 19-subitem record, so its Complete Access image is accepted and its
  sub0 count is exact.  Ordinary single-subindex SDO access works.
- 605Dh (halt option) is not modeled because the manual's mode/table wording
  conflicts with the CSP register description; CSP controlword bit8 is not used.
  `607Eh` implements the CSP position bit7 and bit6 for 60B1 feedforward
  polarity; mode-specific bit5 is outside Phase 1.  Soft-limit code 8612h has
  no documented manufacturer equivalent in this manual revision and is marked
  as a SimuCAT extension; 203Fh supplies the documented manufacturer diagnostic.
- The manual p.178 lists 2013:1A/1B/1E (newer diagnostics) absent from the
  official V001 ESI; the record retains the ESI-defined 0..19 shape with count
  19.  2013:04 is exposed RW following the manual, although the ESI marks it
  ro.  These two source conflicts are documented rather than silently guessed.
- Phase 1 supports only mode 8 (CSP), the Lexium 18ME-style servo model and the
  stop-option subset above; PP/PV/PT/HM/CSV/CST and topology features listed
  as Phase 2 remain roadmap items.
- `TopologyLoader` applies `bus.cycle_time_us` to every ESC during `on_init`
  (1C32/1C33 and the DC timebase share this value).  After `build_bus` a master
  therefore need not write 0x09A0 again to pass the `require_dc_sync0` OP gate;
  it still owns start/offset/activation through its normal DC sequence.
- The SII parser validates the Phase 1 Lexium 18ME profile: standard
  0x1600..0x17FF RxPDO / 0x1A00..0x1BFF TxPDO indices, enabled process SMs in
  0x1000..0x5000, and a non-zero SM default size.  Generic EtherCAT devices
  with fixed I/O below 0x1000, zero-length SMs whose capacity is inferred only
  from PDOs, or vendor-range PDO indices are out of Phase 1 scope and are
  rejected rather than mis-applied to this ESC model.

## Prerequisites

- CMake **≥ 3.25** (the presets use CMakePresets schema version 6), or GNU Make.
- A C++20 compiler with `<span>` and floating-point `std::from_chars`
  (GCC 11+/Clang 14+); tested with Ubuntu 24.04 GCC 13.3 and macOS Apple Clang.
  GCC 10 is rejected at configure time.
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
    --transport udp --bind 127.0.0.1 --port 34980 \
    --peer-ip 127.0.0.1 --peer-port 34981 --pcap run.pcap
simucat run --topology devices/topologies/lexium18me_3axis_csp.yaml \
    --transport unix --tui            # read-only live monitor; q quits with exit 0
```

`--cycles` is the number of motion cycles after the enable/brake lead-in
(60 cycles at 1 ms; the lead-in is time-scaled for shorter legal cycles); it
accepts **50..500** (default 50).  The reference demo requires the three axes
to finish within a fixed 65,536-count tolerance of the commanded trajectory
and raises its own follow-up checks; relaxing the YAML `following_error_window`
cannot make a non-tracking run succeed.  Sub-ms legal cycles (for example the
125 us multiple) use an acceleration-time-bounded lower reference speed so the
same three-axis acceptance is meaningful; the 1 ms reference trajectory stays
unchanged.

`--pcap` never truncates an existing file unless `--force` is supplied.  PCAP
output is written to a private temporary file, fsynced and atomically published
only on successful finalization.  Symlinks, FIFOs and directories are rejected.
The default capture quota is 256 MiB (`--pcap-max-bytes N`, `0` = unlimited);
reaching it stops recording but keeps the bus service running and publishes
the valid prefix.  `sii-compile --out` uses the same exclusive default,
`--force`, fsync and atomic-publish behavior.

Normal exit codes are **0** (success), **1** (runtime/data/output failure) and
**2** (command-line usage error).  `run` and `demo` handle SIGINT, SIGTERM,
SIGHUP and SIGQUIT by cleaning up and returning the shell convention
**128+signal** (130/143/129/131); other fatal signals follow the OS default.
`SIMUCAT_TOPOLOGY` overrides the default topology path; after installation the
default is also resolved from `share/simucat`.

### Live monitor (`run --tui`) and result summary

`simucat run --tui` draws a read-only terminal panel while the bus is served:
the bus chain with each slave's AL state (INIT/PREOP/SAFEOP/OP), a row per
axis with `SW`, `Err`, `Pos`, `Vel`, `FErr`, brake state, `SYNC0` and the DC
delay, and an event log of AL transitions, AL status-code changes, 603Fh
errors and brake changes.  It is strictly read-only: the panel samples through
const accessors and never writes bus state.  `q` stops the service cleanly
with exit code **0** (signal-delivered interrupts keep the documented
128+signal status), and warnings emitted while the panel owned the screen are
replayed afterwards.  `--tui` needs an interactive terminal (stdout is a
TTY); without one it is a usage error (exit 2).

Both `demo-lexium3` and `run` end with a result summary.  Per axis it carries
`SW`, `Err`, `Pos`, `Cmd`, `FErr`, `FErrPeak` (peak |following error|
sampled over the run), `SYNC0` and the DC delay; a `WKC=` line reports the
working-counter totals; the demo prints per-assertion `PASS`/`FAIL` lines and
an overall `RESULT: PASS|FAIL` verdict.  In `run`, `FErrPeak` is sampled
every 100 ms while the service is up and `Cmd` is the 607Ah target position
last written by the master.

### Diagnostics

Every runtime failure (exit code 1) is one machine-greppable line on stderr
with the same five fields:

```
[SimuCAT][DIAG] code=<code> slave=<n|-> name=<name|-> object=<0xIIII[:S]|->
                abort=<0xCCCCCCCC|-> expected='<...>' actual='<...>' detail='<...>'
```

`slave`, `object` and `abort` are `-` when the failure has no slave, object or
SDO abort code; SDO failures fill all three (`object=0x6060:0
abort=0x06090030`).  Every interpolated value passes through the same
terminal-safe filter as the rest of the CLI output, so untrusted topology/ESI
text cannot inject terminal control sequences.

### Network exposure

The CLI default UDP binding is `127.0.0.1`.  EtherCAT has no authentication in
this simulator, so UDP is fail-closed: provide both `--peer-ip` and `--peer-port`
or explicitly supply `--allow-unauthenticated` for unauthenticated first-packet
discovery.  Any bind outside the `127.0.0.0/8` loopback network always requires
the explicit flag and emits a warning.  Do not use that flag or raw TAP/veth
interfaces on a host reachable by untrusted users.  `run --transport tap|veth`
requires the corresponding network capabilities.  Unix sockets use a private
per-user default path and are restricted to the same effective UID on Linux;
they are not a substitute for host access control.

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

The exported targets propagate the C++20 requirement, so the `find_package` +
`target_link_libraries` snippet above is sufficient.  The package includes
`simucat::ecat_proto`, `simucat::ecat_esi`, `simucat::ecat_sii` and
`simucat::ecat_sim`, headers, the `simucat` executable, the reference
ESI/topology data, README, hardware-verification notes, design manual and
license files.  The default topology resolves relative to the installed
executable on Linux and macOS.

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
drives was used for no-enable discovery and a safe SOEM probe:

- Real drive identity: vendor `0x00000BC6`, product `0x00096041`, revision
  `0x00000001`; 4 SMs at `0x1000/256`, `0x1400/256`, `0x1800/12`, `0x1C00/28`;
  factory PDO assignment `1701h` / `1B01h`.  SOEM `slaveinfo -map -sdo`
  recognised all three drives and the full 96-bit / 224-bit process images.
- The probe uses the factory PDOs, sets vendor `C13.05` (`2013h:06`) to 2 for
  a non-real-time host, writes one common SYNC0 start time to all three ESCs
  while deactivated, and handles workable DC sequencing and fault reset.
- With those settings the three drives entered OPERATIONAL and reported
  `SW=0x1637` (OperationEnabled, no error) while holding position and during a
  limited ±1000-count CSP step.  The hardened 2026-12-25 run additionally
  verified the quick-stop result (`SW=0x1650`, error `0x0000`), ran the stop
  ramp on an absolute 1 ms schedule, and restored (with readback) the original
  per-axis C13.05/sync settings.  The complete probe outputs and shell-recorded
  exit statuses are preserved in
  `docs/real-probe-hold-2026-12-25.log` and
  `docs/real-probe-step1000-2026-12-25.log`.
- The probe performs no-enable discovery unless `--hold` or `--step N` is combined with
  `--confirm-enable`; it refuses mismatched identity/layout and optionally
  accepts an explicit `--allow-mode-quirk` only after checking the 6061h mode
  display.  See the updated `docs/hardware-verification.md` for the safety
  sequence.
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
