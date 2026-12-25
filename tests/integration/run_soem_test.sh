#!/usr/bin/env bash
# L3 SOEM + tshark End-to-End Integration Test (run on Linux with CAP_NET_ADMIN).
# Every file, capture, log and interface is per-invocation; no predictable /tmp
# paths or fixed interface names are ever reused.
set -euo pipefail
umask 077
export LC_ALL=C

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
SIMUCAT_BIN="${1:-$ROOT/build/linux-release/apps/simucat_cli/simucat}"
WORK="$(mktemp -d)"
chmod 700 "$WORK"
SIM_PID=""
IF_MASTER=""
CREATED_LINK=0

cleanup() {
    local rc=$?
    trap - EXIT INT TERM HUP
    if [ -n "${SIM_PID:-}" ]; then
        kill "$SIM_PID" 2>/dev/null || true
        wait "$SIM_PID" 2>/dev/null || true
    fi
    if [ "$CREATED_LINK" -eq 1 ] && [ -n "$IF_MASTER" ]; then
        ip link del "$IF_MASTER" 2>/dev/null || true
    fi
    rm -rf "$WORK" 2>/dev/null || true
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

FAILED_LINK=1
for _ in 1 2 3 4 5; do
    IF_ID="$(printf '%x%04x' "$$" "$((RANDOM % 65536))")"
    IF_MASTER="m${IF_ID}"
    IF_SIM="s${IF_ID}"
    [ "${#IF_MASTER}" -le 15 ] && [ "${#IF_SIM}" -le 15 ] \
        || { echo "[L3] generated interface name is too long" >&2; exit 1; }
    if ip link add "$IF_MASTER" type veth peer name "$IF_SIM" 2>"$WORK/ip-add.err"; then
        CREATED_LINK=1
        FAILED_LINK=0
        break
    fi
done
if [ "$FAILED_LINK" -ne 0 ]; then
    cat "$WORK/ip-add.err" >&2 || true
    echo "[L3] could not create a unique veth pair" >&2
    exit 1
fi
ip link set "$IF_MASTER" up
ip link set "$IF_SIM" up

PCAP_OUT="$WORK/soem_l3.pcap"
SIM_LOG="$WORK/server.log"
SOEM_BIN="$WORK/soem_lexium3_csp"
PROBE_BIN="$WORK/soem_lexium3_probe"
START_EPOCH="$(date +%s)"
[ ! -e "$PCAP_OUT" ] || { echo "[L3] capture path unexpectedly pre-exists" >&2; exit 1; }

echo "[L3] Created veth pair ${IF_MASTER} <-> ${IF_SIM}"
echo "[L3] Starting SimuCAT on ${IF_SIM}..."
"$SIMUCAT_BIN" run \
    --topology "$ROOT/devices/topologies/lexium18me_3axis_csp.yaml" \
    --transport veth \
    --interface "$IF_SIM" \
    --pcap "$PCAP_OUT" --force >"$SIM_LOG" 2>&1 &
SIM_PID=$!

READY=0
for _ in $(seq 1 100); do
    if grep -q 'Serving' "$SIM_LOG" 2>/dev/null; then
        READY=1
        break
    fi
    if ! kill -0 "$SIM_PID" 2>/dev/null; then
        break
    fi
    sleep 0.05
done
if [ "$READY" -ne 1 ] || ! kill -0 "$SIM_PID" 2>/dev/null; then
    echo "[L3] SimuCAT exited before becoming ready:" >&2
    cat "$SIM_LOG" >&2 || true
    exit 1
fi

SOEM_PREFIX="${SOEM_PREFIX:-/usr/local}"
SOEM_INCLUDE_DIR="${SOEM_INCLUDE_DIR:-$SOEM_PREFIX/include}"
SOEM_LIB_DIR="${SOEM_LIB_DIR:-$SOEM_PREFIX/lib}"
SLAVEINFO="${SLAVEINFO:-$SOEM_PREFIX/bin/slaveinfo}"
CC_BIN="${CC:-gcc}"
if [ ! -f "$SOEM_INCLUDE_DIR/soem/ethercat.h" ]; then
    echo "[L3] SOEM headers not found under SOEM_INCLUDE_DIR=$SOEM_INCLUDE_DIR;" \
         "set SOEM_PREFIX/SOEM_INCLUDE_DIR (SOEM v1.4.0 is tested)." >&2
    exit 1
fi
if [ ! -f "$SOEM_LIB_DIR/libsoem.a" ] && [ ! -f "$SOEM_LIB_DIR/libsoem.so" ]; then
    echo "[L3] libsoem not found under SOEM_LIB_DIR=$SOEM_LIB_DIR;" \
         "set SOEM_LIB_DIR or build/install SOEM v1.4.0." >&2
    exit 1
fi
if [ ! -x "$SLAVEINFO" ]; then
    echo "[L3] slaveinfo not found at $SLAVEINFO;" \
         "set SLAVEINFO or add its directory to PATH." >&2
    exit 1
fi
echo "[L3] Compiling SOEM 3-Axis Lexium 18ME CSP Master..."
$CC_BIN -O2 -I"$SOEM_INCLUDE_DIR" -L"$SOEM_LIB_DIR" "$SCRIPT_DIR/soem_lexium3_csp.c" \
    -lsoem -lpthread -lrt -lm -o "$SOEM_BIN"
echo "[L3] Compiling and smoke-testing the safe hardware probe..."
$CC_BIN -O2 -Wall -Wextra -I"$SOEM_INCLUDE_DIR" -L"$SOEM_LIB_DIR" \
    "$SCRIPT_DIR/soem_lexium3_probe.c" \
    -lsoem -lpthread -lrt -lm -o "$PROBE_BIN"
"$PROBE_BIN" --help >/dev/null

echo "[L3] Running unmodified SOEM slaveinfo..."
"$SLAVEINFO" "$IF_MASTER" -map -sdo

echo "[L3] Running SOEM 3-Axis Lexium 18ME CSP + 1ms DC SYNC0..."
"$SOEM_BIN" "$IF_MASTER"

echo "[L3] Stopping this SimuCAT instance and checking its actual exit status..."
kill -TERM "$SIM_PID"
set +e
wait "$SIM_PID"
SIM_RC=$?
set -e
SIM_PID=""
if [ "$SIM_RC" -ne 143 ]; then
    echo "[L3] SimuCAT exit status was ${SIM_RC}, expected 143 after SIGTERM" >&2
    cat "$SIM_LOG" >&2 || true
    exit 1
fi
if grep -q 'Transport error' "$SIM_LOG"; then
    echo "[L3] transport reported an error during the run" >&2
    cat "$SIM_LOG" >&2 || true
    exit 1
fi
grep -q "Stopped:" "$SIM_LOG" || { echo "[L3] missing final frame/WKC diagnostics" >&2; exit 1; }
grep -q 'tx_frames=' "$SIM_LOG" || { echo "[L3] missing frame counters" >&2; exit 1; }

[ -f "$PCAP_OUT" ] || { echo "[L3] no capture from this run" >&2; exit 1; }
[ -s "$PCAP_OUT" ] || { echo "[L3] capture is empty" >&2; exit 1; }
PCAP_INODE="$(stat -c '%i' "$PCAP_OUT")"
PCAP_MTIME="$(stat -c '%Y' "$PCAP_OUT")"
[ -n "$PCAP_INODE" ] && [ "$PCAP_INODE" -gt 0 ] \
    || { echo "[L3] invalid capture inode" >&2; exit 1; }
[ "$PCAP_MTIME" -ge "$START_EPOCH" ] \
    || { echo "[L3] capture mtime predates this invocation" >&2; exit 1; }
if find "$WORK" -maxdepth 1 -name '.simucat-pcap-*' -print | grep -q .; then
    echo "[L3] uncommitted PCAP temporary file was left behind" >&2
    exit 1
fi
echo "[L3] capture inode=${PCAP_INODE} mtime=${PCAP_MTIME} (start=${START_EPOCH})"

echo "[L3] Auditing captured PCAP with Python auditor and tshark..."
python3 "$ROOT/tests/integration/verify_pcap.py" "$PCAP_OUT" \
    --expected-lrw-wkc 9 --expected-frmw-wkc 3
if ! command -v tshark >/dev/null 2>&1; then
    echo "[L3] ERROR: tshark is required for the L2 audit" >&2
    exit 1
fi
tshark -r "$PCAP_OUT" -Y '_ws.malformed' -T fields -e frame.number \
    >"$WORK/tshark_malformed.txt"
MALFORMED="$(wc -l <"$WORK/tshark_malformed.txt" | tr -d '[:space:]')"
echo "[L3] tshark malformed packets: ${MALFORMED}"
test "$MALFORMED" -eq 0
echo "[L3] ALL SOEM + tshark checks PASSED!"
