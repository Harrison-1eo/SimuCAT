# RK3588 / Lexium 18ME hardware verification notes

Date: 2026-12-23.  Board: `topeet` (RK3588), Linux 5.10.198 PREEMPT_RT aarch64,
EtherCAT interface `eth2`, IgH EtherCAT master 1.6.0, three Schneider Electric
Lexium 18ME drives (`LXM18ME_EtherCAT`).

## Read-only discovery

With the IgH master active, `ethercat slaves` showed three PREOP slaves.  The
identity and SII values were:

- Vendor `0x00000BC6`, product `0x00096041`, revision `0x00000001`.
- SM0 `0x1000/256`, SM1 `0x1400/256`, SM2 `0x1800/12`, SM3 `0x1C00/28`.
- `1C12:1 = 1701h`, `1C13:1 = 1B01h`.
- `1C32:4 = 4`, `1C33:4 = 4` (DC sync supported).
- `C13.05` (`2013h:06`) = 1 (vendor "sync 1", strict host-jitter mode).

After stopping `ethercat.service` and loading SOEM v1.4.0 on `eth2`, the
unmodified `slaveinfo -map -sdo` command found the same three drives and
reported the exact 96-bit output / 224-bit input process images, SMs and PDO
names.  This matches the project-authored reference fixture
`devices/esi/lexium18me_reference.xml` (not a redistributed vendor document).

## Real LP/PDO and DC quirks found during the probe

The first SOEM attempts entered OP but failed on the first cyclic step with
`AL status 0x0027` (Freerun not supported), then `0x8700` (sync error) after
changing sync parameters.  The following settings/sequence were required on
the real drives:

1. `1C32:1 = 2` and `1C33:1 = 2` (DC SYNC mode rather than SM/free-run).
   These were written in PREOP.  With `1C32:1=2`, leaving PREOP without an
   already-active DC caused `AL 0x0030` (invalid DC sync configuration).
2. Vendor parameter `C13.05` (`2013h:06`) = 2 for the non-real-time Linux
   test host.  The manual defines 1 as strict sync for <1 µs host jitter and 2
   as sync for >1 µs host jitter.  The probe restores the factory value 1 at
   exit.
3. Arm DC before `SOEM ec_config_map()` requests SAFEOP, then re-apply the
   alignment in SAFEOP.  The three slaves need one **common** SYNC0 start
   time; SOEM `ec_dcsync0()` computes starts from sequentially read clocks and
   can otherwise leave them one millisecond apart.  The probe disables the
   comparators (`0x0981`), writes the common `0x0990` start and cycle, and
   re-enables `0x0981=3`.
4. A drive left in a fault by an earlier run must receive a controlword bit 7
   rising edge (0x0080 then 0x0000) before the 0x0006→0x0007→0x000F enable
   sequence.  Otherwise the old `0x8700` persists and is easy to mistake for
   a new error.
5. Use an absolute 1 ms timer (`clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME)`)
   for the cycle loop and wait until SYNC0 is active before asking for OP.

`tests/integration/soem_lexium3_probe.c` implements these rules and default
behavior is **hold current position** (`--step` is limited to ±10000 counts; the
probe was exercised with `--step 1000`).

## Successful result

With the above sequence, all three real drives reached OPERATIONAL and enabled:

```
initial positions: 827 831 485
final: axis0[sw=0x1637 pos=1023 err=0x0000]
       axis1[sw=0x1637 pos=957  err=0x0000]
       axis2[sw=0x1637 pos=444  err=0x0000]
```

All three reported statusword `0x1637` (OperationEnabled, no error) while DC
SYNC0 was running at 1 ms.  A bounded ±1000-count CSP step was exercised and
all axes remained at `0x1637` with `Err=0x0000`; the preserved logs are
`docs/real-probe-hold20.log`, `docs/real-probe-hold-2026-12-23.log` and
`docs/real-probe-step1000-2026-12-23.log`.

On the 2026-12-23 revalidation the freshly compiled current probe returned
exit 0 for both a pure hold and `--step 1000`.  In the step log the initial
positions were `2818/1226/564` and the end-of-cycle positions
`3005/1431/637`; these logs demonstrate CSP motion with no fault, not an
exact return-to-origin.  After testing the IgH service was restarted and the
three slaves again enumerated as PREOP.

## Hardening revalidation

After the protocol/CLI hardening changes, the current probe source was rebuilt
on the board against the pinned SOEM v1.4.0 source.  The safe hold run reported
initial `2722/1218/564`, final `2797/1284/514`, all `SW=0x1637`, `Err=0x0000`,
and exited 0.  The bounded step run also exited 0 with all axes at `0x1637`
and `Err=0x0000`.  Its complete output is stored in the repository logs above.
The board was then returned to the original IgH service with three PREOP
slaves.  These are bench observations on one unit, not a statistical or
production qualification.

## Capability word (`6502h`) and cleanup

The real drive reports `6502h Supported drive modes = 0x3AD`
(`0x0200|0x0100|0x0080|0x0020|0x0008|0x0004|0x0001`).  Per IEC 61800-7-201 /
CiA 402-2, bit `N - 1` corresponds to mode `N`, so bit 7 (`0x80`) is CSP
(mode 8) and is properly set on the real drive (bit 6 = `0x40` is IP mode 7,
which the Lexium 18ME does not support).  Accordingly, the Phase 1 simulator
declares `6502h = 0x80` (CSP only).  The real drive also returns `203Fh` as a
16-bit unsigned integer (`uint16`) rather than 32-bit, which the simulator and
probe both match.

After hardware testing, `C13.05` was restored to factory value 1.  IgH was
started again and `ethercat slaves` / a bus rescan reported the original three
`LXM18ME_EtherCAT` slaves in PREOP.  No motion test was run against a loaded
machine; the probe only held position or applied a tiny ±1000-count command on
the bench.
