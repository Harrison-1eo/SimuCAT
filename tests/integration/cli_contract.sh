#!/usr/bin/env bash
# CLI contract / release-gate regression tests.  Usage: cli_contract.sh <simucat> <repo-root>
set -euo pipefail

BIN="$1"
ROOT="$2"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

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
python3 "$ROOT/tests/integration/verify_pcap.py" "$TMP/victim.pcap" \
    --expected-lrw-wkc 9 --expected-frmw-wkc 3 --min-lrw 40 --min-coe 1 >/dev/null \
    || fail "updated structural PCAP auditor rejected real demo capture"

# Symlink targets are never followed/replaced by a forced write.
printf 'TARGET-KEEP' >"$TMP/target"
ln -s "$TMP/target" "$TMP/link.pcap"
expect_status 1 "$BIN" demo-lexium3 --topology "$ROOT/devices/topologies/lexium18me_3axis_csp.yaml" \
    --pcap "$TMP/link.pcap" --force --cycles 50
[ "$(cat "$TMP/target")" = "TARGET-KEEP" ] || fail "symlink target changed"

# A topology with relaxed safety limits must not make the reference demo pass.
sed -e "s#esi: \"../esi/lexium18me_reference.xml\"#esi: \"$ROOT/devices/esi/lexium18me_reference.xml\"#g" \
    -e 's/max_velocity_cps: 104857600/max_velocity_cps: 1/g' \
    -e 's/max_acceleration_cps2: [0-9]*/max_acceleration_cps2: 1/g' \
    -e 's/following_error_window: 1048576/following_error_window: 4294967295/g' \
    "$ROOT/devices/topologies/lexium18me_3axis_csp.yaml" >"$TMP/relaxed.yaml"
expect_status 1 "$BIN" demo-lexium3 --topology "$TMP/relaxed.yaml" --cycles 50

# A failure after the capture was opened must not replace an existing file.
printf 'OLD-FAIL' >"$TMP/failvictim.pcap"
expect_status 1 "$BIN" demo-lexium3 --topology "$TMP/relaxed.yaml" --cycles 50 \
    --pcap "$TMP/failvictim.pcap" --force
[ "$(cat "$TMP/failvictim.pcap")" = "OLD-FAIL" ] || fail "failed demo published a partial capture"

# SII compilation is exclusive by default and atomic with --force.
expect_status 0 "$BIN" inspect-esi --esi "$ROOT/devices/esi/lexium18me_reference.xml"
expect_status 0 "$BIN" sii-compile --esi "$ROOT/devices/esi/lexium18me_reference.xml" \
    --out "$TMP/lxm.bin" --alias 101
printf 'KEEP' >"$TMP/existing.bin"
expect_status 1 "$BIN" sii-compile --esi "$ROOT/devices/esi/lexium18me_reference.xml" \
    --out "$TMP/existing.bin"
[ "$(cat "$TMP/existing.bin")" = "KEEP" ] || fail "sii-compile overwrote existing output"

echo "PASS: CLI contract, demo acceptance, atomic output and strict option checks"
