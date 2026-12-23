#!/usr/bin/env python3
"""Regression tests for the independent PCAP auditor (Python 3.8 compatible)."""

from __future__ import annotations

import pathlib
import struct
import subprocess
import sys
import tempfile


VERIFIER = pathlib.Path(__file__).with_name("verify_pcap.py")


def ethercat_frame(datagrams):
    parts = []
    for index, (command, address, data, wkc) in enumerate(datagrams):
        more = 0x8000 if index + 1 < len(datagrams) else 0
        len_flags = (len(data) & 0x7FF) | more
        parts.append(struct.pack("<BBIHH", command, index & 0xFF, address, len_flags, 0))
        parts.append(data)
        parts.append(struct.pack("<H", wkc))
    ecat_payload = b"".join(parts)
    ecat_header = struct.pack("<H", 0x1000 | (len(ecat_payload) & 0x7FF))
    return (b"\x02" * 6) + (b"\x04" * 6) + struct.pack(">H", 0x88A4) + ecat_header + ecat_payload


def mailbox(service, sdo):
    body = sdo.ljust(8, b"\x00")
    return struct.pack("<HHBBH", 2 + len(body), 0, 0, 3, (service << 12) & 0xF000) + body


def mailbox_exact(service, sdo):
    return struct.pack("<HHBBH", 2 + len(sdo), 0, 0, 3, (service << 12) & 0xF000) + sdo


def write_pcap(path, frames):
    header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    with open(path, "wb") as output:
        output.write(header)
        for index, frame in enumerate(frames):
            timestamp_us = index * 1000
            output.write(struct.pack("<IIII", 0, timestamp_us, len(frame), len(frame)))
            output.write(frame)


def run_verifier(path, *extra):
    command = [sys.executable, str(VERIFIER), str(path)]
    command.extend(extra)
    return subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def plausible_fake(lrw_mode="alternate", bwr_wkc=1, trailing_zero_lrw=False):
    upload_request = mailbox(2, b"\x40\x08\x10\x00")
    upload_response = mailbox(3, b"\x43\x08\x10\x00FAKE")
    download_request = mailbox_exact(2, b"\x23\x60\x60\x00\x08\x00\x00\x00")
    download_response = mailbox(3, b"\x60\x60\x60\x00")
    frames = [
        ethercat_frame([(0x05, 0x1000 << 16, upload_request, 1)]),
        ethercat_frame([(0x04, 0x1400 << 16, upload_response, 1)]),
        ethercat_frame([(0x05, 0x1000 << 16, download_request, 1)]),
        ethercat_frame([(0x04, 0x1400 << 16, download_response, 1)]),
        ethercat_frame([(0x08, 0x0900 << 16, b"\x00" * 8, bwr_wkc)]),
        ethercat_frame([(0x0E, 0x0910 << 16, b"\x00" * 8, 3)]),
    ]
    for i in range(40):
        if lrw_mode == "alternate":
            payload = bytes([1 + (i & 1)]) * 120
        elif lrw_mode == "same-nonzero":
            payload = b"\x01" * 120
        else:
            payload = b"\x00" * 120
        frames.append(ethercat_frame([(0x0C, 0, payload, 9)]))
    if trailing_zero_lrw:
        frames.append(ethercat_frame([(0x0C, 0, b"\x01" * 120, 0)]))
    return frames


def main():
    with tempfile.TemporaryDirectory() as directory:
        directory = pathlib.Path(directory)

        # 43-frame hollow scenario: one Emergency CoE frame, one DC BWR, one
        # FRMW, and 40 all-zero LRW frames.
        emergency = struct.pack("<HHBBH", 2, 0, 0, 3, 0x1000)
        frames = [
            ethercat_frame([(0x05, 0x1000 << 16, emergency, 1)]),
            ethercat_frame([(0x08, 0x0900 << 16, b"\x00" * 8, 1)]),
            ethercat_frame([(0x0E, 0x0910 << 16, b"\x00" * 8, 3)]),
        ]
        for _ in range(40):
            frames.append(ethercat_frame([(0x0C, 0x0000, b"\x00" * 120, 9)]))
        hollow = directory / "hollow.pcap"
        write_pcap(hollow, frames)
        result = run_verifier(hollow, "--expected-lrw-wkc", "9", "--expected-frmw-wkc", "3",
                              "--min-lrw", "40", "--min-coe", "1")
        if result.returncode == 0 or "required structural traffic markers missing" not in result.stdout:
            print("FAIL: hollow capture unexpectedly passed the traffic-marker auditor")
            print(result.stdout)
            print(result.stderr)
            return 1

        # A structurally plausible 46-frame marker-only capture with SDO
        # bytes, WKC values and changing LRW data but no scan, AL, FMMU or DC
        # configuration must also fail the control-plane acceptance checks.
        plausible = directory / "plausible.pcap"
        write_pcap(plausible, plausible_fake())
        result = run_verifier(plausible, "--expected-lrw-wkc", "9", "--expected-frmw-wkc", "3",
                              "--min-lrw", "40", "--min-coe", "1")
        if result.returncode == 0 or "required structural traffic markers missing" not in result.stdout:
            print("FAIL: marker-only capture unexpectedly passed the traffic-marker auditor")
            print(result.stdout)
            print(result.stderr)
            return 1

        # Non-zero but unchanging LRW data and a stray zero-WKC LRW after the
        # good frames must not be hidden by the aggregate counters.
        unchanged = directory / "unchanged.pcap"
        write_pcap(unchanged, plausible_fake(lrw_mode="same-nonzero"))
        result = run_verifier(unchanged, "--expected-lrw-wkc", "9", "--expected-frmw-wkc", "3",
                              "--min-lrw", "40", "--min-coe", "1")
        if result.returncode == 0:
            print("FAIL: unchanging LRW data was accepted")
            return 1

        bad_wkc = directory / "bad-wkc.pcap"
        write_pcap(bad_wkc, plausible_fake(trailing_zero_lrw=True))
        result = run_verifier(bad_wkc, "--expected-lrw-wkc", "9", "--expected-frmw-wkc", "3",
                              "--min-lrw", "40", "--min-coe", "1")
        if result.returncode == 0 or "unmatched zero-WKC" not in result.stdout:
            print("FAIL: malformed trailing WKC frame was accepted")
            print(result.stdout)
            return 1

        # A CoE SDO Request service with mailbox length=2 has no SDO command
        # byte at all.  The Python auditor must reject it even with optional
        # traffic-marker checks disabled; tshark also flags this shape as malformed.
        malformed_mbx = struct.pack("<HHBBH", 2, 0, 0, 3, 0x2000)
        malformed = directory / "malformed-sdo.pcap"
        write_pcap(malformed, [ethercat_frame([(0x05, 0x1000 << 16, malformed_mbx, 1)])])
        result = run_verifier(malformed, "--no-require-traffic")
        if result.returncode == 0 or "SDO request has no command byte" not in result.stdout:
            print("FAIL: malformed empty SDO request was accepted")
            print(result.stdout)
            print(result.stderr)
            return 1

        # Truncated Download Initiate (only 4 bytes instead of the mandatory
        # 8-byte SDO body) and truncated Upload Initiate response.
        truncated_download = directory / "truncated-download.pcap"
        dl = mailbox_exact(2, b"\x21\x00\x10\x00")
        write_pcap(truncated_download, [ethercat_frame([(0x05, 0x1000 << 16, dl, 1)])])
        result = run_verifier(truncated_download, "--no-require-traffic")
        if result.returncode == 0 or "truncated SDO Download Initiate" not in result.stdout:
            print("FAIL: truncated SDO Download Initiate was accepted")
            print(result.stdout)
            return 1

        truncated_upload = directory / "truncated-upload.pcap"
        ul = mailbox_exact(3, b"\x40\x08\x10\x00")
        write_pcap(truncated_upload, [ethercat_frame([(0x04, 0x1400 << 16, ul, 1)])])
        result = run_verifier(truncated_upload, "--no-require-traffic")
        if result.returncode == 0 or "truncated SDO Upload response" not in result.stdout:
            print("FAIL: truncated SDO Upload response was accepted")
            print(result.stdout)
            return 1

        print("PASS: PCAP auditor rejects hollow, sparse and malformed SDO scenarios")
        return 0


if __name__ == "__main__":
    sys.exit(main())
