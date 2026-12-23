#!/usr/bin/env bash
# L3 SOEM + tshark End-to-End Integration Test (Run on WSL2 / Linux / Docker with CAP_NET_ADMIN)
set -euo pipefail

SIMUCAT_BIN="${1:-build/linux-release/apps/simucat_cli/simucat}"
PCAP_OUT="/tmp/simucat_soem_l3.pcap"
SIM_LOG="/tmp/simucat_soem_l3_server.log"

echo "[L3] Creating Linux veth pair (veth-master <-> veth-sim)..."
ip link del veth-master 2>/dev/null || true
ip link add veth-master type veth peer name veth-sim
ip link set veth-master up
ip link set veth-sim up

cleanup() {
    kill "${SIM_PID:-}" 2>/dev/null || true
    ip link del veth-master 2>/dev/null || true
}
trap cleanup EXIT

echo "[L3] Starting SimuCAT on veth-sim..."
"${SIMUCAT_BIN}" run \
    --topology devices/topologies/lexium18me_3axis_csp.yaml \
    --transport veth \
    --interface veth-sim \
    --pcap "${PCAP_OUT}" --force >"${SIM_LOG}" 2>&1 &
SIM_PID=$!
READY=0
for _ in $(seq 1 50); do
    if grep -q 'Serving' "${SIM_LOG}" 2>/dev/null; then
        READY=1
        break
    fi
    if ! kill -0 "${SIM_PID}" 2>/dev/null; then
        echo "[L3] SimuCAT exited before becoming ready:" >&2
        cat "${SIM_LOG}" >&2 || true
        exit 1
    fi
    sleep 0.1
done
if [ "${READY}" -ne 1 ] || ! kill -0 "${SIM_PID}" 2>/dev/null; then
    echo "[L3] SimuCAT server did not become ready:" >&2
    cat "${SIM_LOG}" >&2 || true
    exit 1
fi

echo "[L3] Compiling SOEM 3-Axis Lexium 18ME CSP Master..."
gcc -O2 -I/usr/local/include/soem tests/integration/soem_lexium3_csp.c -lsoem -lpthread -lrt -lm -o /tmp/soem_lexium3_csp

echo "[L3] Running unmodified SOEM slaveinfo..."
slaveinfo veth-master -map -sdo

echo "[L3] Running SOEM 3-Axis Lexium 18ME CSP + 1ms DC SYNC0..."
/tmp/soem_lexium3_csp veth-master

kill "${SIM_PID}" 2>/dev/null || true
wait "${SIM_PID}" 2>/dev/null || true

echo "[L3] Auditing captured PCAP with Python auditor and tshark..."
python3 tests/integration/verify_pcap.py "${PCAP_OUT}" --expected-lrw-wkc 9 --expected-frmw-wkc 3
if ! command -v tshark >/dev/null 2>&1; then
    echo "[L3] ERROR: tshark is required for the L2 audit" >&2
    exit 1
fi
tshark -r "${PCAP_OUT}" -Y "_ws.malformed" -T fields -e frame.number >/tmp/simucat_tshark_malformed.txt
MALFORMED=$(wc -l </tmp/simucat_tshark_malformed.txt)
echo "[L3] tshark malformed packets: ${MALFORMED}"
test "${MALFORMED}" -eq 0
echo "[L3] ALL SOEM + tshark checks PASSED!"
