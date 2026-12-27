# SimuCAT runbook — install, run as a service, health check, rollback

Scope: this runbook covers a **Phase 1 SimuCAT virtual bus** (`simucat run`,
3-axis Lexium 18ME CSP).  It does not cover the real-hardware probe; that is
`docs/hardware-verification.md` (SOEM bench probe, IgH must be stopped before
the probe claims `eth2`).  SimuCAT is not a hard-real-time plant, not a safety
device and not a substitute for the IgH master.

Exit codes used everywhere below: `0` success / clean stop, `1` runtime or
data/output failure, `2` command-line usage error, `128+signal` when a handled
signal (INT/TERM/HUP/QUIT) stopped `run` or `demo-lexium3`.

## 1. Build and install

On a host with GCC 11+/Clang 14+ (for example the `docker/Dockerfile.dev`
image, Ubuntu 24.04 + GCC 13).  Ubuntu 20.04's GCC 9 cannot build this tree.

```bash
cmake --preset linux-release
cmake --build --preset linux-release -j4
ctest --preset linux-release --output-on-failure
sudo cmake --install build/linux-release --prefix /opt/simucat
cd build/linux-release && cpack -G TGZ        # optional release archive
```

Installed layout under `/opt/simucat`:

- `bin/simucat`
- `share/simucat/devices/esi/`, `share/simucat/devices/topologies/`
- `share/doc/SimuCAT/` (README, design manual, this runbook, hardware notes)

Check the deployed binary carries the commit it was built from:

```bash
/opt/simucat/bin/simucat --version
# e.g.  SimuCAT v0.1.0+6aa8201 (built 2026-12-27T10:30:00Z) - ...
```

`+<git-sha> (built <UTC>)` is recorded by CMake at configure time.  A tree
without git metadata shows `+unknown`; record the sha in release notes and
evidence logs so a runtime can be matched to a commit.

## 2. First run without systemd

```bash
/opt/simucat/bin/simucat inspect-esi --esi /opt/simucat/share/simucat/devices/esi/lexium18me_reference.xml
/opt/simucat/bin/simucat demo-lexium3 --cycles 60 --pcap /tmp/lexium3.pcap --force
/opt/simucat/bin/simucat run \
    --topology /opt/simucat/share/simucat/devices/topologies/lexium18me_3axis_csp.yaml \
    --transport unix --socket /tmp/simucat.sock \
    --pcap /tmp/run.pcap
```

Pick **one** transport per service (`simucat run --help`):

| transport | arguments | notes |
|---|---|---|
| `unix` | `--socket /run/simucat/simucat.sock` | Linux only, same effective UID peers, mode 0600. Needs `RuntimeDirectory=simucat` (already in the unit). |
| `udp` | `--bind 127.0.0.1 --port 34980 --peer-ip 127.0.0.1 --peer-port 34981` | Fail-closed: a fixed peer is required. Any bind outside `127.0.0.0/8` needs `--allow-unauthenticated` and emits a warning. |
| `tap` / `veth` | `--interface <ifname>` | Raw L2. Needs `CAP_NET_ADMIN`/`CAP_NET_RAW` (uncomment `AmbientCapabilities` in the unit) and a trusted isolated network. |

`--pcap` never overwrites without `--force`.  Capture stops gracefully at the
quota (`--pcap-max-bytes`, default 256 MiB) and publishes the complete prefix
while the bus service keeps running.

## 3. Run as a service

`deploy/simucat.service` in the source tree is a **template**; CMake does not
install or enable it.  Steps on the target host:

```bash
sudo useradd --system --home /var/lib/simucat --shell /usr/sbin/nologin simucat
sudo install -d -o simucat -g simucat -m 0750 /var/lib/simucat
sudo cp deploy/simucat.service /etc/systemd/system/simucat.service
sudo $EDITOR /etc/systemd/system/simucat.service    # replace <SIMUCAT_BIN>, <TOPOLOGY_YAML>, <TRANSPORT_ARGS>
sudo systemctl daemon-reload
sudo systemctl enable --now simucat
```

Before starting, `systemd-analyze verify /etc/systemd/system/simucat.service`
catches leftover `<PLACEHOLDER>` tokens (a still-placeholder `ExecStart` fails
at start with exit 2).

The unit: `Restart=on-failure` with `RestartPreventExitStatus=2` (a usage
error cannot fix itself), `KillSignal=SIGTERM` so the PCAP prefix is finalized
on stop, journald-only logging, unprivileged user `simucat`,
`ProtectSystem=strict` with `ReadWritePaths=/var/lib/simucat`.

## 4. Health check

```bash
systemctl is-active simucat                     # active / activating / failed
journalctl -u simucat -n 50 --no-pager          # startup line + any exit reason
systemctl show simucat -p NRestarts -p ExecMainStatus
```

Transport-specific liveness:

- `unix`: `ss -xl | grep simucat` or `test -S /run/simucat/simucat.sock`.
- `udp`: `ss -lunp | grep <port>`; the process should be the `simucat` user.
- `tap`/`veth`: `ip -s link show <ifname>` shows traffic; the ESC keeps its AL
  state only while the master keeps feeding it (SM2/PDI watchdogs), so a
  master that stops talking makes the slave fall back — that is expected, not
  a service restart trigger.

While running, confirm it actually serves the bus (not just that the process
exists):

```bash
/opt/simucat/bin/simucat demo-lexium3 --cycles 50 --pcap /tmp/smoke.pcap --force
# or, against the running service over unix socket / udp: attach the intended
# master (SOEM over veth, see README "L3 SOEM/tshark integration")
```

A quick functional smoke that must end in `exit 0`: `simucat --version`
answers, `demo-lexium3` reports `Completed N DC SYNC0 cycles`, WKC 9/9, all
three axes healthy and brakes released.

PCAP sanity when a capture was requested: `ls -l` the file under
`/var/lib/simucat`, and run `python3 tests/integration/verify_pcap.py <file>`
for the structural check (tshark `_ws.malformed` must be 0).

## 5. Rollback

```bash
sudo systemctl stop simucat                    # SIGTERM -> exit 0, PCAP prefix published
sudo cp /etc/systemd/system/simucat.service.bak /etc/systemd/system/simucat.service
sudo systemctl daemon-reload && sudo systemctl start simucat
```

If a new binary misbehaves: keep the previous TGZ (`cpack -G TGZ` output) and
re-install it over the prefix, then restart.  There is no on-disk state to
migrate — the bus is recreated from the topology YAML and the ESI on each
start, so rollback is "previous binary + previous unit file".

Uninstall: `systemctl disable --now simucat`, remove
`/etc/systemd/system/simucat.service`, `daemon-reload`, then remove
`/opt/simucat` and (optionally) `/var/lib/simucat`.

## 6. Known failure modes

| symptom | cause | action |
|---|---|---|
| start exits 2 immediately | usage error: leftover `<PLACEHOLDER>`, missing `--peer-ip/--peer-port`, `--pcap-max-bytes` without `--pcap`, empty `--bind` | fix `ExecStart`; `simucat run --help` |
| exits 1 with a bind message | UDP bind non-loopback without `--allow-unauthenticated`, or socket path not writable by user `simucat` | correct transport args / directory ownership |
| repeated restarts, `NRestarts` growing | runtime failure (topology/ESI parse, transport unreachable) | `journalctl -u simucat -n 100`; the failing exit code is in `ExecMainStatus` |
| `systemctl stop` hangs > 20 s | master still attached / socket busy | `TimeoutStopSec=20` then SIGKILL; check `ss -xl` for stale socket users |
| pcap missing after stop | quota reached mid-run (valid prefix published) or `--pcap` path not under `ReadWritePaths` | check journal line, raise `--pcap-max-bytes` or use `--force` on the next run |
| configure fails with "C++20 `<span>`" | GCC 9 on Ubuntu 20.04 | build in `docker/Dockerfile.dev` |

## 7. Hardware bench (separate from this service)

The real-drive probe (`tests/integration/soem_lexium3_probe.c`) needs the
EtherCAT NIC exclusively: **stop IgH first** (`systemctl stop ethercat`), bring
`eth2` up, run the no-enable discovery by default, and only add `--hold` or
`--step N --confirm-enable` under the safety rules in
`docs/hardware-verification.md`.  Afterwards restore IgH and confirm the three
drives re-enumerate in PREOP.  Record the probe's binary sha (same
`--version` idea) alongside the log.
