# RK3588 / Lexium 18ME hardware verification notes

Board: `rk3588-4eth` (topeet), Linux 5.10.198 PREEMPT_RT aarch64, EtherCAT NIC
`eth2`, IgH EtherCAT Master 1.6.0 and three Schneider Electric Lexium 18ME
drives.  The final verification was re-run on 2026-12-25 against the hardened
probe in this repository.

## Safe procedure

1. Keep the machine in a known safe state and keep the machine's STO/safety
   circuit authoritative.  The probe is a bench tool, not a safety device.
2. No-enable discovery is the default: `simucat_probe eth2`.  SOEM configures
   station addresses/mailboxes and requests PREOP so SDO reads are possible;
   it never enables an axis or writes process data.  Discovery is not a claim
   of zero register writes.
3. An enabling run requires `--hold` or `--step N` **and**
   `--confirm-enable`.  The probe verifies exactly three LXM18ME
   identities (vendor/product/revision), a 12 B RxPDO / 28 B TxPDO layout,
   the 6502h CSP bit and the 6061h CSP mode display before any enable.
4. `--step N` is limited to ±10000 counts and is checked against the drive's
   607Dh software limits before enabling.  It is not a general-purpose motion
   utility.
5. The probe restores each axis's original C13.05, 1C32:1 and 1C33:1 values.
   Keep the emergency-stop accessible throughout the bench run.

The probe is built against the pinned SOEM v1.4.0 source.  For the board used
here it was cross-built with `aarch64-linux-gnu-gcc` and the static SOEM
library; it requires no real-time patches, but it is not a hard-real-time
master.

## No-enable discovery

With IgH active, `ethercat slaves` / `ethercat slaves -v` reported the three
drives in PREOP with the same identities and process images.  After stopping
IgH, bringing `eth2` up and running the SOEM probe in no-enable discovery mode:

- Vendor `0x00000BC6`, product `0x00096041`, revision `0x00000001`.
- Three slaves, 12-byte outputs and 28-byte inputs per drive.
- SM0 `0x1000/256`, SM1 `0x1400/256`, SM2 `0x1800/12`, SM3 `0x1C00/28`.
- 1C32:1 and 1C33:1 were `2` (DC SYNC0); C13.05 (2013h:06) was `1` on all
  three drives.
- All three returned `6502h = 0x3AD`; bit 7 (`0x80`) is CSP per
  IEC 61800-7-201 (mode N maps to bit N-1), along with PP/PV/TQ/HM/CSV/CST
  while IP (bit 6) is clear.  The simulator advertises only CSP (`0x80`).

One transient read during earlier bus resets returned `6502h = 0x00000002`
on axis 0.  Repeated reads and a full re-scan returned `0x3AD` on all axes.
The probe therefore fails closed by default.  For a known drive-firmware
quirk an operator can pass the explicit `--allow-mode-quirk`; it still checks
the 6061h displayed mode after selecting CSP before enabling.

## Successful hold run (2026-12-25)

Command:

```text
simucat_probe eth2 --hold --confirm-enable
```

The probe runs its fault-reset sequence before enabling; all three then
reported `SW=0x1637` (OperationEnabled, no error).  Reported positions changed
only slightly while holding.  The final pre-stop snapshot was:

```text
axis0[sw=0x1637 pos=3260 err=0x0000]
axis1[sw=0x1637 pos=1345 err=0x0000]
axis2[sw=0x1637 pos=0548 err=0x0000]
```

After a DC-aligned quick stop, every axis reported `SW=0x1650` and error
`0x0000`; the process exit code was 0.
The complete probe output, shell-recorded exit status and post-run readback
metadata are in [`real-probe-hold-2026-12-25.log`](real-probe-hold-2026-12-25.log).

## Bounded CSP step (2026-12-25)

Command:

```text
simucat_probe eth2 --step 1000 --confirm-enable
```

Initial positions were `3304 / 1294 / 612`; the pre-command step baseline was
`3335 / 1353 / 543`, observed ranges from that baseline were `3332..3494`,
`1352..1508`, `538..701`, and the final held positions were `3453 / 1461 / 669`
(`SW=0x1637`, error `0x0000`).  The probe anchors its acceptance window at the
first step-command cycle and requires a directional excursion of at least
`max(1, |N|/10)` counts (100 counts for this run); the observed peaks were
159/155/158.  This is a small observed excursion, not a claim that the
mechanical axis reached the exact commanded offset or returned to the initial
position.  The quick-stop result
was again `SW=0x1650`, error `0x0000` and exit code 0.  Its complete probe
output, shell-recorded exit status and post-run readback are in
[`real-probe-step1000-2026-12-25.log`](real-probe-step1000-2026-12-25.log).
Both logs contain a direct readback confirmation that C13.05 and sync settings
on all axes were restored, and the shell-recorded process exit status.

After the run, the probe read back and verified `C13.05=1`, `1C32:1=2` and
`1C33:1=2` on all three axes.  IgH was restarted, independently read the same
values, and enumerated all three slaves as PREOP `LXM18ME_EtherCAT`; the board
was left in its original service state.

## Latest-source no-enable recheck (2026-12-25, after round-two fixes)

`soem_lexium3_probe.c` from commit `5a55a0b` was compiled on the board against
the existing SOEM tree.  IgH was stopped, `eth2` was brought up, and the probe
was run in its default no-enable/discovery mode (exit 0):

- three LXM18ME devices: vendor `0x00000BC6`, product `0x00096041`, revision
  `0x00000001`, supported modes `0x000003AD` (CSP bit7 set on all three);
- sync-mode reads: `1C32:1 = 2`, `1C33:1 = 4`, `C13.05 (2013:6) = 1` on all
  three drives;
- the probe reported "no axis enable or process-data writes; PREOP setup only".

IgH was restarted and, after its normal scan, again enumerated three PREOP
`LXM18ME_EtherCAT` slaves.  This recheck did not re-run the enabling hold/step
sequences; their evidence is above from the same-day successful runs.

## Process timing lesson from the verification

An SDO read or blocking print between cyclic frames can miss the next SYNC0
and cause a real `Er74.1` / 0x8700 synchronization fault.  The probe snapshots
the final feedback inside the cycle, performs the quick-stop ramp on an
absolute 1 ms schedule, and only then prints diagnostics and restores
configuration.  A failed first attempt showed exactly this effect; the final
logs above are from the corrected probe.

The older `real-probe-*.log` files dated 2026-12-23 were produced by an
earlier probe revision and include an obsolete `6502 bit=no` interpretation.
They are retained for traceability only and are not evidence for the current
probe.

## Limits

This is a single bench unit with three drives, not production qualification.
The probe does not model STO, a real torque loop, motor inertia, brake holding
torque or a safety-rated controller.  It does not claim hard real-time
performance.  A few attempts on this non-real-time host produced a 0x8700
synchronization error; the probe correctly failed closed (exit 1), and those
attempts were not counted as success.  The final success was captured after
separately re-running the probe.
