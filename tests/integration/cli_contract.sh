#!/usr/bin/env bash
# CLI contract / release-gate regression tests.  Usage: cli_contract.sh <simucat> <repo-root>
set -euo pipefail
umask 077

BIN="$1"
ROOT="$2"
TMP="$(mktemp -d)"
chmod 700 "$TMP"
SERVICE_PID=""
cleanup() {
    if [ -n "$SERVICE_PID" ]; then
        kill "$SERVICE_PID" 2>/dev/null || true
        wait "$SERVICE_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP" 2>/dev/null || true
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

expect_status() {
    local expected="$1"
    shift
    set +e
    "$@" >"$TMP/stdout" 2>"$TMP/stderr"
    local rc=$?
    set -e
    if [ "$rc" -ne "$expected" ]; then
        echo "command: $*" >&2
        cat "$TMP/stdout" >&2
        cat "$TMP/stderr" >&2
        fail "expected exit $expected, got $rc"
    fi
}

expect_status 0 "$BIN" --help
expect_status 0 "$BIN" demo-lexium3 --help
expect_status 0 "$BIN" run --help
expect_status 2 "$BIN" --version extra
expect_status 2 "$BIN" demo-lexium3 --does-not-exist --help
expect_status 2 "$BIN" run --transport udp --interface lo
expect_status 2 "$BIN" run --transport udp --bind 0.0.0.0
expect_status 2 "$BIN" run --transport unix --port 123
expect_status 2 "$BIN" demo-lexium3 --cycles 49
expect_status 2 "$BIN" demo-lexium3 --cycles 50 --cycles 60
expect_status 2 "$BIN" demo-lexium3 --pcap-max-bytes nope
expect_status 2 "$BIN" demo-lexium3 --cycles 0x32
expect_status 2 "$BIN" demo-lexium3 --cycles ' 50'
expect_status 2 "$BIN" demo-lexium3 --pcap-max-bytes 100
expect_status 2 "$BIN" run --transport udp --bind '' --allow-unauthenticated --topology "$TMP/missing.yaml"
expect_status 0 "$BIN" run --help
grep -q -- '--peer-ip' "$TMP/stdout" || fail "run --help does not document --peer-ip"
grep -q -- '--pcap-max-bytes' "$TMP/stdout" || fail "run --help does not document --pcap-max-bytes"

# UDP is fail-closed: no implicit first-packet trust or LAN bind.
expect_status 2 "$BIN" run --transport udp --topology "$TMP/missing.yaml"
expect_status 2 "$BIN" run --transport udp --peer-ip 127.0.0.1 --topology "$TMP/missing.yaml"
expect_status 2 "$BIN" run --transport udp --peer-port 34980 --topology "$TMP/missing.yaml"
expect_status 2 "$BIN" run --transport udp --bind 127.0.0.1 --peer-ip 127.0.0.1 --topology "$TMP/missing.yaml"
expect_status 2 "$BIN" run --transport udp --bind 127.0.0.1 --peer-ip 127.0.0.1 --peer-port 0 --topology "$TMP/missing.yaml"
expect_status 2 "$BIN" run --transport udp --bind 192.0.2.10 --peer-ip 127.0.0.1 --peer-port 34980 --topology "$TMP/missing.yaml"
expect_status 2 "$BIN" run --transport udp --bind 0.0.0.0 --peer-ip 127.0.0.1 --peer-port 34980 --topology "$TMP/missing.yaml"
expect_status 2 "$BIN" run --transport udp --bind 127.0.0.1 --peer-ip bad --peer-port 34980 --topology "$TMP/missing.yaml"
expect_status 2 "$BIN" run --transport udp --bind 127.0.0.1 --peer-ip 127.0.0.1 --peer-port 9 --allow-unauthenticated=1 --topology "$TMP/missing.yaml"
# Valid gate combinations proceed past argument parsing (then fail on missing topology with 1).
expect_status 1 "$BIN" run --transport udp --bind 127.0.0.1 --peer-ip 127.0.0.1 --peer-port 9 --topology "$TMP/missing.yaml"
# All of 127/8 is loopback, not only 127.0.0.1.
expect_status 1 "$BIN" run --transport udp --bind 127.0.0.2 --peer-ip 127.0.0.1 --peer-port 9 --topology "$TMP/missing.yaml"
expect_status 1 "$BIN" run --transport udp --allow-unauthenticated --topology "$TMP/missing.yaml"
expect_status 1 "$BIN" run --transport udp --bind 192.0.2.10 --allow-unauthenticated --topology "$TMP/missing.yaml"

# Invalid transport must not touch an existing capture and is a usage error.
printf 'OLD-CAPTURE' >"$TMP/victim.pcap"
expect_status 2 "$BIN" run --transport bogus --pcap "$TMP/victim.pcap"
[ "$(cat "$TMP/victim.pcap")" = "OLD-CAPTURE" ] || fail "usage error truncated existing capture"

# Invalid topology must fail before the capture is opened.
expect_status 1 "$BIN" demo-lexium3 --topology "$TMP/missing.yaml" --pcap "$TMP/victim.pcap"
[ "$(cat "$TMP/victim.pcap")" = "OLD-CAPTURE" ] || fail "build error truncated existing capture"

# Existing capture is refused unless --force is supplied; --force replaces atomically.
expect_status 1 "$BIN" demo-lexium3 --topology "$ROOT/devices/topologies/lexium18me_3axis_csp.yaml" \
    --pcap "$TMP/victim.pcap" --cycles 50
[ "$(cat "$TMP/victim.pcap")" = "OLD-CAPTURE" ] || fail "no-force overwrote capture"
expect_status 0 "$BIN" demo-lexium3 --topology "$ROOT/devices/topologies/lexium18me_3axis_csp.yaml" \
    --pcap "$TMP/victim.pcap" --force --cycles 50
[ "$(wc -c < "$TMP/victim.pcap" | tr -d '[:space:]')" -gt 24 ] || fail "forced capture missing"
# Result summary: per-axis SW/Err/Pos/Cmd/FErr/FErrPeak/SYNC0, a WKC line,
# per-assertion PASS lines and the overall verdict.  Missing any token fails.
for summary_field in 'SW=' 'Err=' 'Pos=' 'Cmd=' 'FErr=' 'FErrPeak=' 'SYNC0='; do
    grep -q "$summary_field" "$TMP/stdout" || fail "demo summary missing $summary_field"
done
grep -q '^\[SimuCAT\] WKC=' "$TMP/stdout" || fail "demo summary missing the WKC line"
grep -q '^  PASS  ' "$TMP/stdout" || fail "demo summary has no PASS assertion lines"
grep -q '^\[SimuCAT\] RESULT: PASS' "$TMP/stdout" || fail "demo summary has no PASS verdict"
python3 "$ROOT/tests/integration/verify_pcap.py" "$TMP/victim.pcap" \
    --expected-lrw-wkc 9 --expected-frmw-wkc 3 --min-lrw 40 --min-coe 1 >/dev/null \
    || fail "updated structural PCAP auditor rejected real demo capture"
python3 - "$TMP/victim.pcap" <<'PY'
import struct, sys
data = open(sys.argv[1], "rb").read(40)
magic, major, minor, _, _, _, link = struct.unpack("<IHHiIII", data[:24])
ts_sec = struct.unpack_from("<I", data, 24)[0]
assert (magic, major, minor, link) == (0xA1B2C3D4, 2, 4, 1)
assert ts_sec > 1_600_000_000, f"demo PCAP timestamp is not Unix epoch: {ts_sec}"
PY

# Symlink targets are never followed/replaced by a forced write.
printf 'TARGET-KEEP' >"$TMP/target"
ln -s "$TMP/target" "$TMP/link.pcap"
expect_status 1 "$BIN" demo-lexium3 --topology "$ROOT/devices/topologies/lexium18me_3axis_csp.yaml" \
    --pcap "$TMP/link.pcap" --force --cycles 50
[ "$(cat "$TMP/target")" = "TARGET-KEEP" ] || fail "symlink target changed"

# The shortest legal cycle (125 us) must complete the same three-axis demo.
# The trajectory time/lead-in is scaled so brake release and acceleration fit.
sed -e "s#esi: \"../esi/lexium18me_reference.xml\"#esi: \"$ROOT/devices/esi/lexium18me_reference.xml\"#g" \
    -e 's/cycle_time_us: 1000/cycle_time_us: 125/' \
    "$ROOT/devices/topologies/lexium18me_3axis_csp.yaml" >"$TMP/cycle125.yaml"
expect_status 0 "$BIN" demo-lexium3 --topology "$TMP/cycle125.yaml" --cycles 50
grep -q '0.125 ms' "$TMP/stdout" || fail "125 us demo did not report its cycle time"
# The slower sub-ms reference must still fail when the drive is not allowed
# to move: a within-tolerance but zero-displacement result is not healthy.
sed -e 's/max_velocity_cps: 104857600/max_velocity_cps: 1/g' \
    "$TMP/cycle125.yaml" >"$TMP/cycle125-lowvel.yaml"
expect_status 1 "$BIN" demo-lexium3 --topology "$TMP/cycle125-lowvel.yaml" --cycles 50

# A topology with relaxed safety limits must not make the reference demo pass.
sed -e "s#esi: \"../esi/lexium18me_reference.xml\"#esi: \"$ROOT/devices/esi/lexium18me_reference.xml\"#g" \
    -e 's/max_velocity_cps: 104857600/max_velocity_cps: 1/g' \
    -e 's/max_acceleration_cps2: [0-9]*/max_acceleration_cps2: 1/g' \
    -e 's/following_error_window: 1048576/following_error_window: 4294967295/g' \
    "$ROOT/devices/topologies/lexium18me_3axis_csp.yaml" >"$TMP/relaxed.yaml"
expect_status 1 "$BIN" demo-lexium3 --topology "$TMP/relaxed.yaml" --cycles 50
grep -q '^  FAIL  ' "$TMP/stdout" || fail "failing demo printed no FAIL assertion line"
grep -q '^\[SimuCAT\] RESULT: FAIL' "$TMP/stdout" || fail "failing demo printed no FAIL verdict"
grep -q '^\[SimuCAT\]\[DIAG\] code=demo_acceptance ' "$TMP/stderr" \
    || fail "failing demo printed no acceptance diagnostic"

# A failure after the capture was opened must not replace an existing file.
printf 'OLD-FAIL' >"$TMP/failvictim.pcap"
expect_status 1 "$BIN" demo-lexium3 --topology "$TMP/relaxed.yaml" --cycles 50 \
    --pcap "$TMP/failvictim.pcap" --force
[ "$(cat "$TMP/failvictim.pcap")" = "OLD-FAIL" ] || fail "failed demo published a partial capture"

# Reaching the PCAP quota is a clean stop: the demo completes, the service is
# not treated as having an I/O failure, and only a valid complete prefix is
# published (never the old file, never a truncated packet).
set +e
"$BIN" demo-lexium3 --topology "$ROOT/devices/topologies/lexium18me_3axis_csp.yaml" \
    --pcap "$TMP/quota.pcap" --force --cycles 50 --pcap-max-bytes 100 \
    >"$TMP/quota.log" 2>&1
QUOTA_RC=$?
set -e
[ "$QUOTA_RC" -eq 0 ] || { cat "$TMP/quota.log" >&2; fail "quota demo exited $QUOTA_RC"; }
grep -q 'quota' "$TMP/quota.log" || fail "quota stop was not logged"
[ "$(wc -c < "$TMP/quota.pcap" | tr -d '[:space:]')" -eq 100 ] \
    || fail "quota capture is not exactly the one-packet valid prefix"
python3 - "$TMP/quota.pcap" <<'PY'
import struct, sys
data = open(sys.argv[1], "rb").read()
magic, major, minor, _, _, _, link = struct.unpack("<IHHiIII", data[:24])
sec, usec, incl, orig = struct.unpack_from("<IIII", data, 24)
assert (magic, major, minor, link) == (0xA1B2C3D4, 2, 4, 1)
assert len(data) == 100 and incl == 60 and orig == 60
assert sec > 1_600_000_000 and usec < 1_000_000
PY

# SII compilation is exclusive by default and atomic with --force.
expect_status 0 "$BIN" inspect-esi --esi "$ROOT/devices/esi/lexium18me_reference.xml"
expect_status 0 "$BIN" inspect-esi --esi "$ROOT/devices/esi/lexium18me_reference.xml" --require-phase1
expect_status 0 "$BIN" sii-compile --esi "$ROOT/devices/esi/lexium18me_reference.xml" \
    --out "$TMP/lxm.bin" --alias 101
printf 'KEEP' >"$TMP/existing.bin"
expect_status 1 "$BIN" sii-compile --esi "$ROOT/devices/esi/lexium18me_reference.xml" \
    --out "$TMP/existing.bin"
[ "$(cat "$TMP/existing.bin")" = "KEEP" ] || fail "sii-compile overwrote existing output"

# Even explicit --force must not overwrite the input file (aliases/hardlinks
# resolve to the same inode).
cp "$ROOT/devices/esi/lexium18me_reference.xml" "$TMP/self-source.xml"
expect_status 1 "$BIN" sii-compile --esi "$TMP/self-source.xml" \
    --out "$TMP/self-source.xml" --force
grep -q '<EtherCATInfo' "$TMP/self-source.xml" || fail "self-output destroyed ESI input"
cp "$ROOT/devices/topologies/lexium18me_3axis_csp.yaml" "$TMP/self-topology.yaml"
expect_status 2 "$BIN" demo-lexium3 --topology "$TMP/self-topology.yaml" \
    --pcap "$TMP/self-topology.yaml" --force --cycles 50
grep -q '^name:' "$TMP/self-topology.yaml" || fail "pcap output destroyed topology input"
cp "$ROOT/devices/esi/lexium18me_reference.xml" "$TMP/victim-esi.xml"
sed -e "s#esi: \"../esi/lexium18me_reference.xml\"#esi: \"$TMP/victim-esi.xml\"#g" \
    "$ROOT/devices/topologies/lexium18me_3axis_csp.yaml" >"$TMP/esi-conflict.yaml"
expect_status 1 "$BIN" demo-lexium3 --topology "$TMP/esi-conflict.yaml" \
    --pcap "$TMP/victim-esi.xml" --force --cycles 50
grep -q '<EtherCATInfo' "$TMP/victim-esi.xml" || fail "pcap output destroyed referenced ESI"

# A 255-byte final basename must work; the atomic temp name stays short.
LONGDIR="$TMP/longnames"
mkdir "$LONGDIR"
LONGNAME="$(python3 -c 'print("a" * 250 + ".bin")')"
expect_status 0 "$BIN" sii-compile --esi "$ROOT/devices/esi/lexium18me_reference.xml" \
    --out "$LONGDIR/$LONGNAME"
[ -s "$LONGDIR/$LONGNAME" ] || fail "255-byte SII output basename was not published"

# Publication succeeded means exit 0 even if post-publication durability or
# temp cleanup fails.  Inject those failures with a test-only LD_PRELOAD shim
# (no fault environment hook is compiled into the shipped binary).
if [ "$(uname -s)" = "Linux" ]; then
SII_FAULT_DIR="$TMP/sii-faults"
mkdir "$SII_FAULT_DIR"
SII_FAULT_SRC="$TMP/sii_post_publish_fault.c"
SII_FAULT_SO="$TMP/sii_post_publish_fault.so"
cat >"$SII_FAULT_SRC" <<'C'
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int selected(const char* name) {
    const char* value = getenv("SIMUCAT_SII_TEST_FAULT");
    return value != NULL && strcmp(value, name) == 0;
}

int unlink(const char* path) {
    static int (*real_unlink)(const char*) = NULL;
    if (real_unlink == NULL) {
        real_unlink = (int (*)(const char*))dlsym(RTLD_NEXT, "unlink");
    }
    if (selected("unlink-temp") && path != NULL &&
        strstr(path, ".simucat-sii-") != NULL) {
        errno = EIO;
        return -1;
    }
    return real_unlink(path);
}

int fsync(int fd) {
    static int (*real_fsync)(int) = NULL;
    if (real_fsync == NULL) {
        real_fsync = (int (*)(int))dlsym(RTLD_NEXT, "fsync");
    }
    struct stat st;
    if (selected("fsync-parent") && fstat(fd, &st) == 0 && S_ISDIR(st.st_mode)) {
        errno = EIO;
        return -1;
    }
    return real_fsync(fd);
}
C
cc -shared -fPIC -O2 -o "$SII_FAULT_SO" "$SII_FAULT_SRC" -ldl
SII_PRELOAD="$SII_FAULT_SO"
# ASan requires its runtime to precede an injected interposer.
if ldd "$BIN" 2>/dev/null | grep -q 'libasan'; then
    ASAN_RUNTIME="$(cc -print-file-name=libasan.so)"
    if [ -f "$ASAN_RUNTIME" ]; then SII_PRELOAD="$ASAN_RUNTIME:$SII_FAULT_SO"; fi
fi
for SII_FAULT in unlink-temp fsync-parent; do
    SII_FAULT_OUT="$SII_FAULT_DIR/$SII_FAULT.bin"
    set +e
    LD_PRELOAD="$SII_PRELOAD" SIMUCAT_SII_TEST_FAULT="$SII_FAULT" \
        "$BIN" sii-compile --esi "$ROOT/devices/esi/lexium18me_reference.xml" \
        --out "$SII_FAULT_OUT" >"$TMP/sii-fault.stdout" 2>"$TMP/sii-fault.stderr"
    SII_FAULT_RC=$?
    set -e
    if [ "$SII_FAULT_RC" -ne 0 ]; then
        cat "$TMP/sii-fault.stdout" >&2
        cat "$TMP/sii-fault.stderr" >&2
        fail "post-publication SII fault '$SII_FAULT' returned $SII_FAULT_RC"
    fi
    [ -s "$SII_FAULT_OUT" ] || fail "SII output missing after '$SII_FAULT'"
    grep -q 'Warning:' "$TMP/sii-fault.stderr" \
        || fail "post-publication SII fault '$SII_FAULT' produced no warning"
    if [ "$SII_FAULT" = "unlink-temp" ]; then
        grep -q 'temporary file cleanup' "$TMP/sii-fault.stderr" \
            || fail "SII temp-cleanup warning missing"
        find "$SII_FAULT_DIR" -maxdepth 1 -name '.simucat-sii-*' -print | grep -q . \
            || fail "unlink-temp fault did not leave the injected temporary file"
    else
        grep -q 'directory fsync' "$TMP/sii-fault.stderr" \
            || fail "SII directory-fsync warning missing"
    fi
done
fi

# inspect-esi reports capability for every device and succeeds by default.  A
# mixed file must only fail when the old all-Phase1 gate is explicitly asked for.
python3 - "$ROOT/devices/esi/lexium18me_reference.xml" "$TMP/mixed.xml" <<'PY'
import copy, sys
import xml.etree.ElementTree as ET
tree = ET.parse(sys.argv[1])
root = tree.getroot()
devices = root.find("Descriptions/Devices")
original = devices.find("Device")
legacy = copy.deepcopy(original)
legacy.find("Type").text = "LegacyNonPhase1"
legacy.find("Name").text = "LegacyNonPhase1"
legacy.find("Type").set("ProductCode", "#x00096042")
# Keep a parseable device but leave only one SyncManager: the parser accepts
# it, while the Phase 1 capability gate must report/reject it.
for child in list(legacy.findall("Sm"))[1:]:
    legacy.remove(child)
devices.append(legacy)
tree.write(sys.argv[2], encoding="utf-8", xml_declaration=True)
PY
expect_status 0 "$BIN" inspect-esi --esi "$TMP/mixed.xml"
grep -q 'Phase1Capable=yes' "$TMP/stdout" || fail "inspect-esi omitted capable device status"
grep -q 'Phase1Capable=no' "$TMP/stdout" || fail "inspect-esi omitted non-capable device status"
expect_status 1 "$BIN" inspect-esi --esi "$TMP/mixed.xml" --require-phase1
grep -q 'not Phase 1 capable' "$TMP/stderr" || fail "explicit Phase 1 gate did not explain failure"
# Untrusted names may use Unicode bidi controls even though they are not C0/C1.
# inspect-esi must neutralize them rather than visually reordering the output.
python3 - "$ROOT/devices/esi/lexium18me_reference.xml" "$TMP/bidi.xml" <<'PY'
import sys
text = open(sys.argv[1], encoding="utf-8").read()
text = text.replace("Schneider Electric", "Evil\u202eElectric", 1)
open(sys.argv[2], "w", encoding="utf-8").write(text)
PY
expect_status 0 "$BIN" inspect-esi --esi "$TMP/bidi.xml"
python3 - "$TMP/stdout" <<'PY' || fail "bidi control reached terminal output"
import sys
data = open(sys.argv[1], "rb").read()
assert b"\xe2\x80\xae" not in data
PY
expect_status 1 "$BIN" sii-compile --esi "$TMP/mixed.xml" --out "$TMP/mixed-no-device.bin"
[ ! -e "$TMP/mixed-no-device.bin" ] || fail "ambiguous multi-device compile wrote output"
expect_status 1 "$BIN" sii-compile --esi "$TMP/mixed.xml" --out "$TMP/mixed-legacy.bin" \
    --device LegacyNonPhase1
[ ! -e "$TMP/mixed-legacy.bin" ] || fail "non-capable selected device wrote output"

# Default Unix socket is in the per-user private runtime directory; SIGTERM is
# handled, outputs are finalized/cleaned up, and the signal-specific status is
# returned rather than hidden as a generic success.
XDG="$TMP/xdg-runtime"
mkdir -m 700 "$XDG"
SERVICE_LOG="$TMP/unix-default.log"
SERVE_PCAP="$TMP/serve-quota.pcap"
env -u SIMUCAT_TOPOLOGY XDG_RUNTIME_DIR="$XDG" "$BIN" run \
    --transport unix --topology "$ROOT/devices/topologies/lexium18me_3axis_csp.yaml" \
    --pcap "$SERVE_PCAP" --pcap-max-bytes 100     >"$SERVICE_LOG" 2>&1 &
SERVICE_PID=$!
READY=0
for _ in $(seq 1 100); do
    if grep -q 'Serving' "$SERVICE_LOG" 2>/dev/null; then READY=1; break; fi
    if ! kill -0 "$SERVICE_PID" 2>/dev/null; then break; fi
    sleep 0.05
done
if [ "$READY" -ne 1 ] || ! kill -0 "$SERVICE_PID" 2>/dev/null; then
    cat "$SERVICE_LOG" >&2 || true
    fail "Unix service did not become ready"
fi
grep -q "unix://$XDG/simucat.sock" "$SERVICE_LOG" \
    || fail "default Unix socket was not placed in the private runtime directory"
[ -S "$XDG/simucat.sock" ] || fail "default Unix socket was not created"

# Send one real captured EtherCAT request through the live Unix service.  The
# first captured request fills the 100-byte quota; the process must stay alive
# (this specifically covers topology serve's old fail-fast behavior).
python3 - "$TMP/victim.pcap" "$XDG/simucat.sock" "$TMP/client.sock" <<'PY'
import socket, struct, sys
blob = open(sys.argv[1], "rb").read()
off = 24
incl = struct.unpack_from("<I", blob, off + 8)[0]
frame = blob[off + 16:off + 16 + incl]
client = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
client.bind(sys.argv[3])
client.settimeout(2.0)
client.sendto(frame, sys.argv[2])
reply = client.recv(4096)
assert len(reply) >= 14
client.close()
PY
QUOTA_LOGGED=0
for _ in $(seq 1 100); do
    if grep -q 'quota' "$SERVICE_LOG" 2>/dev/null; then QUOTA_LOGGED=1; break; fi
    sleep 0.05
done
[ "$QUOTA_LOGGED" -eq 1 ] || { cat "$SERVICE_LOG" >&2; fail "run did not log its capture quota"; }
kill -0 "$SERVICE_PID" 2>/dev/null || { cat "$SERVICE_LOG" >&2; fail "run service stopped at pcap quota"; }
kill -TERM "$SERVICE_PID"
set +e
wait "$SERVICE_PID"
SERVICE_RC=$?
set -e
SERVICE_PID=""
[ "$SERVICE_RC" -eq 143 ] || { cat "$SERVICE_LOG" >&2; fail "SIGTERM exit status was $SERVICE_RC, expected 143"; }
[ ! -e "$XDG/simucat.sock" ] || fail "default Unix socket was not removed after shutdown"
grep -q 'Received signal 15' "$SERVICE_LOG" || fail "signal shutdown was not explicit in the log"
grep -q 'tx_frames=' "$SERVICE_LOG" || fail "serve diagnostic frame/WKC counters were not printed"
# The stopped service prints a result summary with the same per-axis tokens
# as the demo, including the sampled following-error peak.
grep -q 'Result summary (run)' "$SERVICE_LOG" || fail "run did not print its result summary"
for summary_field in 'SW=' 'Err=' 'Pos=' 'Cmd=' 'FErr=' 'FErrPeak=' 'SYNC0='; do
    grep -q "$summary_field" "$SERVICE_LOG" || fail "run summary missing $summary_field"
done
grep -q '^\[SimuCAT\] RESULT: PASS' "$SERVICE_LOG" || fail "run summary has no PASS verdict"

# All four documented stop signals use sigaction and return their conventional
# signal-specific status after cleanup.
for spec in INT:130 HUP:129 QUIT:131; do
    SIG="${spec%%:*}"
    EXPECTED_RC="${spec##*:}"
    SIG_LOG="$TMP/signal-${SIG}.log"
    SIG_SOCK="$TMP/signal-${SIG}.sock"
    env -u SIMUCAT_TOPOLOGY "$BIN" run \
        --transport unix --socket "$SIG_SOCK" \
        --topology "$ROOT/devices/topologies/lexium18me_3axis_csp.yaml" \
        >"$SIG_LOG" 2>&1 &
    SERVICE_PID=$!
    SIG_READY=0
    for _ in $(seq 1 100); do
        if grep -q 'Serving' "$SIG_LOG" 2>/dev/null; then SIG_READY=1; break; fi
        if ! kill -0 "$SERVICE_PID" 2>/dev/null; then break; fi
        sleep 0.05
    done
    [ "$SIG_READY" -eq 1 ] || { cat "$SIG_LOG" >&2 || true; fail "service did not become ready for SIG${SIG}"; }
    kill -"$SIG" "$SERVICE_PID"
    set +e
    wait "$SERVICE_PID"
    SIG_RC=$?
    set -e
    SERVICE_PID=""
    [ "$SIG_RC" -eq "$EXPECTED_RC" ] \
        || { cat "$SIG_LOG" >&2; fail "SIG${SIG} exit status was ${SIG_RC}, expected ${EXPECTED_RC}"; }
    [ ! -e "$SIG_SOCK" ] || fail "Unix socket remained after SIG${SIG}"
done
[ "$(wc -c < "$SERVE_PCAP" | tr -d '[:space:]')" -eq 100 ] \
    || fail "shutdown did not publish the complete quota prefix from the live service"
python3 - "$SERVE_PCAP" <<'PY'
import struct, sys
data = open(sys.argv[1], "rb").read()
assert len(data) == 100
assert struct.unpack_from("<I", data, 0)[0] == 0xA1B2C3D4
assert struct.unpack_from("<I", data, 32)[0] == 60
PY

# A 1600-byte UDP datagram is larger than any legal Ethernet frame.  Serving
# must consume/drop it and still answer a following valid EtherCAT request
# (regression for preserving undersized frames without head-of-line blocking).
UDP_PORT="$(python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
)"
UDP_LOG="$TMP/udp-oversized.log"
env -u SIMUCAT_TOPOLOGY "$BIN" run --transport udp --allow-unauthenticated \
    --bind 127.0.0.1 --port "$UDP_PORT" \
    --topology "$ROOT/devices/topologies/lexium18me_3axis_csp.yaml" \
    >"$UDP_LOG" 2>&1 &
SERVICE_PID=$!
UDP_READY=0
for _ in $(seq 1 100); do
    if grep -q 'Serving' "$UDP_LOG" 2>/dev/null; then UDP_READY=1; break; fi
    if ! kill -0 "$SERVICE_PID" 2>/dev/null; then break; fi
    sleep 0.05
done
if [ "$UDP_READY" -ne 1 ] || ! kill -0 "$SERVICE_PID" 2>/dev/null; then
    cat "$UDP_LOG" >&2 || true
    fail "UDP service did not become ready"
fi
python3 - "$TMP/victim.pcap" "$UDP_PORT" <<'PY'
import socket, struct, sys
blob = open(sys.argv[1], "rb").read()
off = 24
incl = struct.unpack_from("<I", blob, off + 8)[0]
valid_request = blob[off + 16:off + 16 + incl]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 0))
s.settimeout(4.0)
s.sendto(b"X" * 1600, ("127.0.0.1", int(sys.argv[2])))
# UDP strip_eth_header mode expects the EtherCAT payload (the pcap frame minus
# its capture-only Ethernet II header).
s.sendto(valid_request[14:], ("127.0.0.1", int(sys.argv[2])))
reply, _ = s.recvfrom(65536)
assert len(reply) > 0
s.close()
PY
kill -TERM "$SERVICE_PID"
set +e
wait "$SERVICE_PID"
UDP_SERVICE_RC=$?
set -e
SERVICE_PID=""
[ "$UDP_SERVICE_RC" -eq 143 ] \
    || { cat "$UDP_LOG" >&2; fail "UDP service exit status $UDP_SERVICE_RC after oversized frame"; }

# Executable-adjacent installed topology data must win over a malicious cwd
# topology; SIMUCAT_TOPOLOGY remains the explicit first-priority override.
PREFIX="$TMP/prefix"
INSTALL_TOPO="$PREFIX/share/simucat/devices/topologies"
INSTALL_ESI="$PREFIX/share/simucat/devices/esi"
mkdir -p "$PREFIX/bin" "$INSTALL_TOPO" "$INSTALL_ESI"
cp "$BIN" "$PREFIX/bin/simucat"
cp "$ROOT/devices/topologies/lexium18me_3axis_csp.yaml" "$INSTALL_TOPO/"
cp "$ROOT/devices/esi/lexium18me_reference.xml" "$INSTALL_ESI/"
mkdir -p "$TMP/hostile/devices/topologies"
printf 'slaves: [ not valid yaml\n' >"$TMP/hostile/devices/topologies/lexium18me_3axis_csp.yaml"
(
    cd "$TMP/hostile"
    env -u SIMUCAT_TOPOLOGY "$PREFIX/bin/simucat" demo-lexium3 --cycles 50 >"$TMP/prefix.log" 2>&1
) || { cat "$TMP/prefix.log" >&2; fail "installed executable-adjacent topology lost to cwd"; }

# Unified diagnostics: every runtime error is one [SimuCAT][DIAG] line with the
# same five fields (slave, object, abort, expected, actual); a field that does
# not apply is printed as '-'.  Free-text errors without those fields fail.
expect_status 1 "$BIN" demo-lexium3 --topology "$TMP/missing.yaml"
grep -q '^\[SimuCAT\]\[DIAG\] ' "$TMP/stderr" || fail "runtime error printed no unified diagnostic line"
for diag_field in ' slave=' ' name=' ' object=' ' abort=' ' expected=' ' actual='; do
    grep -q -- "$diag_field" "$TMP/stderr" || fail "diagnostic line missing '$diag_field'"
done
grep -q 'code=topology_parse' "$TMP/stderr" || fail "diagnostic line missing the failure code"
grep -q "expected='a valid topology YAML'" "$TMP/stderr" || fail "diagnostic expected field is empty"
grep -q "actual='[^']" "$TMP/stderr" || fail "diagnostic actual field is empty"

# Untrusted topology text must stay neutralised on diagnostic lines too: an ESC
# sequence in a slave type is echoed as '?', never as a terminal control byte.
python3 - "$ROOT" "$TMP" <<'PY'
import os, sys
root, tmp = sys.argv[1], sys.argv[2]
path = os.path.join(root, "devices", "topologies", "lexium18me_3axis_csp.yaml")
text = open(path, encoding="utf-8").read()
text = text.replace("../esi/lexium18me_reference.xml",
                    os.path.join(root, "devices", "esi", "lexium18me_reference.xml"))
marker = 'type: "cia402_servo"'
assert marker in text
text = text.replace(marker, 'type: "evil\x1b[31mtype\x1b[2J"', 1)
open(os.path.join(tmp, "inject.yaml"), "w", encoding="utf-8").write(text)
PY
expect_status 1 "$BIN" demo-lexium3 --topology "$TMP/inject.yaml" --cycles 50
grep -q '^\[SimuCAT\]\[DIAG\] ' "$TMP/stderr" || fail "injected failure printed no diagnostic"
grep -q 'evil?\[31mtype' "$TMP/stderr" || fail "diagnostic lost the sanitized untrusted value"
python3 - "$TMP/stderr" <<'PY' || fail "terminal control byte reached a diagnostic line"
import sys
data = open(sys.argv[1], "rb").read()
assert b"\x1b" not in data, "ESC byte reached stderr"
assert b"\xe2\x80\xae" not in data, "bidi control reached stderr"
PY

# run --tui: read-only live panel on a terminal.  It must enter the alternate
# screen, show the bus, quit cleanly on 'q' with exit 0 (not a signal-derived
# status), remove its Unix socket and print the run summary.
if [ "$(uname -s)" = "Linux" ] || [ "$(uname -s)" = "Darwin" ]; then
if ! python3 - "$BIN" "$ROOT/devices/topologies/lexium18me_3axis_csp.yaml" "$TMP" <<'PY'
import os, pty, select, subprocess, sys, time
binary, topology, tmp = sys.argv[1], sys.argv[2], sys.argv[3]
master, slave = pty.openpty()
env = dict(os.environ)
env["XDG_RUNTIME_DIR"] = tmp
sock = os.path.join(tmp, "tui.sock")
proc = subprocess.Popen(
    [binary, "run", "--tui", "--transport", "unix", "--socket", sock,
     "--topology", topology],
    stdin=slave, stdout=slave, stderr=slave, env=env, close_fds=True)
os.close(slave)
buf = b""
sent = False
start = time.time()
while time.time() - start < 10:
    ready, _, _ = select.select([master], [], [], 0.1)
    if ready:
        try:
            chunk = os.read(master, 65536)
        except OSError:
            break
        if not chunk:
            break
        buf += chunk
    if not sent and b"live bus monitor" in buf and time.time() - start > 0.5:
        os.write(master, b"q")
        sent = True
    if proc.poll() is not None:
        break
for _ in range(20):
    ready, _, _ = select.select([master], [], [], 0.05)
    if not ready:
        break
    try:
        chunk = os.read(master, 65536)
    except OSError:
        break
    if not chunk:
        break
    buf += chunk
rc = proc.wait(timeout=5)
text = buf.decode("utf-8", "replace")
assert sent, "TUI panel never rendered the monitor header"
assert rc == 0, "TUI quit returned " + str(rc) + ", expected 0"
assert "\x1b[?1049h" in text, "TUI did not switch to the alternate screen"
assert "read-only" in text, "TUI panel missing the read-only marker"
assert "axis_x" in text, "TUI panel missing the first axis row"
for field in ("SW=", "Err=", "Pos=", "Cmd=", "FErr=", "FErrPeak=", "SYNC0="):
    assert field in text, "run summary after TUI quit missing " + field
assert "[SimuCAT] RESULT: PASS" in text, "run summary after TUI quit missing PASS verdict"
assert not os.path.exists(sock), "TUI shutdown left the Unix socket behind"
PY
then
    fail "run --tui contract failed"
fi
# --tui without a terminal is a usage error, not a silent no-op.
expect_status 2 "$BIN" run --tui --transport unix --socket "$TMP/notty.sock" \
    --topology "$ROOT/devices/topologies/lexium18me_3axis_csp.yaml" </dev/null >/dev/null
grep -q -- '--tui requires an interactive terminal' "$TMP/stderr" \
    || fail "--tui without a TTY did not explain that an interactive terminal is required"
fi

echo "PASS: CLI contract, demo acceptance, atomic output, private IPC, and strict option checks"
