#!/usr/bin/env python3
"""Independent L2 PCAP / Ethernet II / EtherCAT (0x88A4) / CoE auditor.

Validates a SimuCAT-generated or virtual-interface capture without importing the
C++ protocol code. Captures from a veth/TAP may contain valid short (unpadded)
requests, so Ethernet's 60-byte wire minimum is intentionally not enforced on
*received captures*; the protocol framing itself must be exact.
"""

import argparse
import os
import stat
import struct
import sys
from collections import Counter

MAX_PCAP_BYTES = 512 * 1024 * 1024

CMD_NAMES = {
    0x00: "NOP",
    0x01: "APRD", 0x02: "APWR", 0x03: "APRW",
    0x04: "FPRD", 0x05: "FPWR", 0x06: "FPRW",
    0x07: "BRD",  0x08: "BWR",  0x09: "BRW",
    0x0A: "LRD",  0x0B: "LWR",  0x0C: "LRW",
    0x0D: "ARMW", 0x0E: "FRMW",
}
MAX_BROADCAST_DATA = 32


def fail(message: str) -> int:
    print(f"FAIL: {message}")
    return 1


def audit_pcap(path: str, args: argparse.Namespace) -> int:
    try:
        st = os.stat(path)
        if not stat.S_ISREG(st.st_mode):
            return fail(f"{path} is not a regular file")
        if st.st_size > MAX_PCAP_BYTES:
            return fail(f"{path} exceeds the {MAX_PCAP_BYTES // (1024 * 1024)} MiB capture limit")
        with open(path, "rb") as f:
            blob = f.read(MAX_PCAP_BYTES + 1)
    except OSError as exc:
        return fail(f"cannot read {path}: {exc}")
    if len(blob) > MAX_PCAP_BYTES:
        return fail(f"{path} exceeds the capture size limit")

    if len(blob) < 24:
        return fail(f"PCAP file too small ({len(blob)} bytes)")

    magic, vmaj, vmin, _tz, _sigfigs, snaplen, linktype = struct.unpack_from("<IHHiIII", blob, 0)
    if magic != 0xA1B2C3D4:
        return fail(f"Invalid PCAP magic 0x{magic:08X}")
    if (vmaj, vmin) != (2, 4):
        return fail(f"Unexpected PCAP version {vmaj}.{vmin}")
    if linktype != 1:
        return fail("Expected LINKTYPE_ETHERNET (1), got %d" % linktype)

    off = 24
    pkt_idx = 0
    cmd_counts = Counter()
    coe_frames = 0
    sdo_requests = 0
    sdo_responses = 0
    sdo_upload_requests = 0
    sdo_download_requests = 0
    sdo_upload_responses = 0
    sdo_download_responses = 0
    dc_bwr_0900 = 0
    dc_bwr_0900_positive = 0
    dc_frmw_0910 = 0
    dc_frmw_0910_positive = 0
    lrw_nonzero = 0
    lrw_nonzero_data = 0
    lrw_distinct_images = set()
    lrw_wkc_mismatch = 0
    frmw_wkc_mismatch = 0
    sdo_upload_targets = set()
    sdo_download_targets = set()
    sdo_unmatched_responses = 0
    expect_lrw_response = False
    lrw_zero_requests = 0
    lrw_paired_responses = 0
    bwr0900_zero_requests = 0
    frmw0910_zero_requests = 0
    al_control_writes = 0
    al_targets = set()
    fmmu_config_writes = 0
    valid_fmmu_writes = 0
    dc_config_writes = 0
    dc_cycle_valid = 0
    dc_start_valid = 0
    dc_activation_valid = 0
    cmd_positive_counts = Counter()
    expect_lrw_response = False
    expect_lrw_address_lengths = set()
    expect_bwr_response = False
    expect_frmw_response = False
    sdo_expedited_upload_responses = 0
    sdo_expedited_download_requests = 0
    prev_ts = -1

    while off < len(blob):
        if off + 16 > len(blob):
            return fail(f"Truncated packet header at offset {off}")
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack_from("<IIII", blob, off)
        off += 16
        if incl_len != orig_len or off + incl_len > len(blob):
            return fail(f"Packet {pkt_idx} invalid length incl={incl_len} orig={orig_len}")
        ts = ts_sec * 1_000_000 + ts_usec
        if ts < prev_ts:
            return fail(f"Packet {pkt_idx} non-monotonic timestamp {ts} < {prev_ts}")
        prev_ts = ts
        frame = blob[off:off + incl_len]
        off += incl_len
        pkt_idx += 1

        if len(frame) < 16:
            return fail(f"Packet {pkt_idx} shorter than Ethernet + EtherCAT headers ({len(frame)})")
        if len(frame) > 1514:
            return fail(f"Packet {pkt_idx} exceeds Ethernet MTU ({len(frame)})")
        if struct.unpack_from(">H", frame, 12)[0] != 0x88A4:
            return fail(f"Packet {pkt_idx} unexpected EtherType")

        ecat_hdr = struct.unpack_from("<H", frame, 14)[0]
        ecat_len = ecat_hdr & 0x07FF
        ecat_res = (ecat_hdr >> 11) & 0x01
        ecat_type = (ecat_hdr >> 12) & 0x0F
        if ecat_type != 0x1 or ecat_res != 0:
            return fail(f"Packet {pkt_idx} invalid EtherCAT header 0x{ecat_hdr:04X}")
        if ecat_len > 1498 or 16 + ecat_len > len(frame):
            return fail(f"Packet {pkt_idx} invalid EtherCAT length {ecat_len}")

        pos = 16
        end = 16 + ecat_len
        expect_more = True
        dgrams = 0
        packet_lrw_zero = False
        packet_lrw_positive = False
        packet_lrw_positive_address_lengths = set()
        packet_lrw_zero_address_lengths = set()
        packet_bwr_zero = False
        packet_bwr_positive = False
        packet_frmw_zero = False
        packet_frmw_positive = False
        while expect_more:
            if pos + 12 > end:
                return fail(f"Packet {pkt_idx} truncated datagram at offset {pos}")
            cmd, _idx, addr, lf, _irq = struct.unpack_from("<BBIHH", frame, pos)
            if cmd not in CMD_NAMES:
                return fail(f"Packet {pkt_idx} invalid EtherCAT command 0x{cmd:02X}")
            dlen = lf & 0x07FF
            reserved_bits = (lf >> 11) & 0x07
            more = (lf & 0x8000) != 0
            if reserved_bits != 0:
                return fail(f"Packet {pkt_idx} non-zero reserved bits in len_flags 0x{lf:04X}")
            if dlen > 32 and cmd in (0x07, 0x08, 0x09, 0x0D, 0x0E):
                return fail(f"Packet {pkt_idx} broadcast/RMW data length exceeds 32")
            if pos + 10 + dlen + 2 > end:
                return fail(f"Packet {pkt_idx} datagram length overflows EtherCAT payload")

            payload = frame[pos + 10:pos + 10 + dlen]
            wkc = struct.unpack_from("<H", frame, pos + 10 + dlen)[0]
            cmd_counts[CMD_NAMES[cmd]] += 1
            if wkc > 0:
                cmd_positive_counts[CMD_NAMES[cmd]] += 1
            ado = (addr >> 16) & 0xFFFF

            if cmd == 0x08 and ado == 0x0900:
                dc_bwr_0900 += 1
                if wkc > 0:
                    dc_bwr_0900_positive += 1
                    packet_bwr_positive = True
                else:
                    bwr0900_zero_requests += 1
                    packet_bwr_zero = True
            if cmd == 0x0E and ado == 0x0910:
                dc_frmw_0910 += 1
                if wkc > 0:
                    dc_frmw_0910_positive += 1
                    packet_frmw_positive = True
                    if args.expected_frmw_wkc is not None and wkc != args.expected_frmw_wkc:
                        frmw_wkc_mismatch += 1
                else:
                    frmw0910_zero_requests += 1
                    packet_frmw_zero = True
            if wkc > 0 and ado == 0x0120 and cmd in (0x02, 0x05, 0x06, 0x08, 0x09, 0x0B):
                al_control_writes += 1
                if dlen >= 2:
                    al_targets.add(struct.unpack_from("<H", payload, 0)[0] & 0x0F)
            if cmd == 0x05 and wkc > 0:
                if 0x0600 <= ado < 0x0680:
                    fmmu_config_writes += 1
                    if dlen >= 16:
                        length = struct.unpack_from("<H", payload, 4)[0]
                        phys = struct.unpack_from("<H", payload, 8)[0]
                        f_type = payload[11]
                        active = payload[12] & 0x01
                        if active and length > 0 and 0x1000 <= phys < 0x5000 \
                                and (f_type & 0x03) != 0:
                            valid_fmmu_writes += 1
                if ado in (0x0920, 0x0981, 0x0990, 0x09A0):
                    dc_config_writes += 1
                    if ado == 0x09A0 and dlen >= 4 and struct.unpack_from("<I", payload, 0)[0] > 0:
                        dc_cycle_valid += 1
                    if ado == 0x0990 and dlen >= 8 and struct.unpack_from("<Q", payload, 0)[0] > 0:
                        dc_start_valid += 1
                    if ado == 0x0981 and dlen >= 1 and (payload[0] & 0x03) == 0x03:
                        dc_activation_valid += 1
            if cmd == 0x0C:
                if wkc == 0:
                    packet_lrw_zero = True
                    packet_lrw_zero_address_lengths.add((addr, dlen))
                    lrw_zero_requests += 1
                else:
                    packet_lrw_positive = True
                    packet_lrw_positive_address_lengths.add((addr, dlen))
                    lrw_nonzero += 1
                    if args.expected_lrw_wkc is not None and wkc != args.expected_lrw_wkc:
                        lrw_wkc_mismatch += 1
                    if dlen >= 8 and any(payload):
                        lrw_nonzero_data += 1
                        lrw_distinct_images.add(payload)

            # Inspect CoE mailbox payloads for SM0 writes (requests) and SM1
            # reads (responses).  A mere CoE Emergency frame is not SDO traffic.
            if cmd in (0x04, 0x05) and ado in (0x1000, 0x1400) and dlen >= 8 and wkc > 0:
                mbx_len, _mbx_addr, _ch_prio, type_cnt = struct.unpack_from("<HHBB", payload, 0)
                mbx_type = type_cnt & 0x0F
                if mbx_type == 0x03:  # CoE
                    if 6 + mbx_len > dlen or mbx_len < 2:
                        return fail(
                            f"Packet {pkt_idx} malformed CoE mailbox length {mbx_len} (dlen={dlen})")
                    coe_hdr = struct.unpack_from("<H", payload, 6)[0]
                    coe_svc = (coe_hdr >> 12) & 0x0F
                    if coe_svc not in (1, 2, 3, 4, 5, 6, 7, 8):
                        return fail(f"Packet {pkt_idx} invalid CoE service {coe_svc}")
                    sdo = payload[8:6 + mbx_len]
                    if coe_svc == 2:  # SDO Request
                        if not sdo:
                            return fail(f"Packet {pkt_idx} SDO request has no command byte")
                        ccs = (sdo[0] >> 5) & 0x07
                        if ccs > 4:
                            return fail(f"Packet {pkt_idx} invalid SDO CCS {ccs}")
                        if len(sdo) < 4:
                            return fail(f"Packet {pkt_idx} truncated SDO request ({len(sdo)} bytes)")
                        if ccs == 1 and len(sdo) != 8:
                            return fail(f"Packet {pkt_idx} truncated SDO Download Initiate")
                        if ccs == 2 and len(sdo) != 8:
                            return fail(f"Packet {pkt_idx} truncated SDO Upload Initiate request")
                        if ccs == 0 and len(sdo) != 8:
                            return fail(f"Packet {pkt_idx} invalid SDO Download Segment length")
                        if ccs == 3 and len(sdo) != 8:
                            return fail(f"Packet {pkt_idx} invalid SDO Upload Segment request length")
                        if ccs == 4 and len(sdo) != 8:
                            return fail(f"Packet {pkt_idx} truncated SDO abort request")
                        sdo_index = struct.unpack_from("<H", sdo, 1)[0]
                        sdo_sub = sdo[3]
                        if ccs in (1, 2) and sdo_index == 0:
                            return fail(f"Packet {pkt_idx} SDO Initiate uses object index zero")
                        if cmd == 0x05 and ado == 0x1000:
                            sdo_requests += 1
                            if ccs == 1:
                                sdo_download_requests += 1
                                sdo_download_targets.add((sdo_index, sdo_sub))
                                if (sdo[0] & 0x02) != 0:
                                    sdo_expedited_download_requests += 1
                            elif ccs == 2:
                                sdo_upload_requests += 1
                                sdo_upload_targets.add((sdo_index, sdo_sub))
                    elif coe_svc == 3:  # SDO Response
                        if not sdo:
                            return fail(f"Packet {pkt_idx} SDO response has no command byte")
                        scs = (sdo[0] >> 5) & 0x07
                        if scs > 4:
                            return fail(f"Packet {pkt_idx} invalid SDO SCS {scs}")
                        if len(sdo) < 4:
                            return fail(f"Packet {pkt_idx} truncated SDO response ({len(sdo)} bytes)")
                        if scs in (0, 2) and len(sdo) < 8:
                            return fail(f"Packet {pkt_idx} truncated SDO Upload response")
                        if scs == 0 and len(sdo) != 8:
                            return fail(f"Packet {pkt_idx} invalid SDO Upload Segment response length")
                        if scs == 3 and len(sdo) < 8:
                            return fail(f"Packet {pkt_idx} truncated SDO Download response")
                        if scs == 4 and len(sdo) < 8:
                            return fail(f"Packet {pkt_idx} truncated SDO abort response")
                        sdo_index = struct.unpack_from("<H", sdo, 1)[0]
                        sdo_sub = sdo[3]
                        if scs in (2, 3) and sdo_index == 0:
                            return fail(f"Packet {pkt_idx} SDO response uses object index zero")
                        if scs == 2:
                            if (sdo_index, sdo_sub) not in sdo_upload_targets:
                                sdo_unmatched_responses += 1
                            expedited = (sdo[0] & 0x02) != 0
                            if not expedited:
                                total_size = struct.unpack_from("<I", sdo, 4)[0]
                                if total_size == 0 or total_size > 65536:
                                    return fail(
                                        f"Packet {pkt_idx} SDO Upload Initiate has invalid size {total_size}")
                        if scs == 4 and struct.unpack_from("<I", sdo, 4)[0] == 0:
                            return fail(f"Packet {pkt_idx} SDO Abort response has zero abort code")
                        if cmd == 0x04 and ado == 0x1400:
                            sdo_responses += 1
                            if scs == 2:
                                sdo_upload_responses += 1
                                if (sdo[0] & 0x02) != 0:
                                    sdo_expedited_upload_responses += 1
                            elif scs == 3:
                                if (sdo_index, sdo_sub) not in sdo_download_targets:
                                    sdo_unmatched_responses += 1
                                sdo_download_responses += 1
                    coe_frames += 1

            pos += 10 + dlen + 2
            dgrams += 1
            expect_more = more

        if pos != end or dgrams == 0:
            return fail(f"Packet {pkt_idx} trailing bytes inside EtherCAT payload")

        # SimuCAT captures both the ingress frame (WKC=0 before the ESC
        # executes it) and the returned frame in adjacent records.  A zero-WKC
        # request must be followed immediately by its processed response with
        # the same address/length; a stray zero-WKC frame after a batch of good
        # frames is not an acceptable capture.
        if expect_lrw_response:
            if not expect_lrw_address_lengths.issubset(
                    packet_lrw_positive_address_lengths):
                return fail(
                    f"Packet {pkt_idx} is not the matched response to a zero-WKC LRW request")
            lrw_paired_responses += 1
            expect_lrw_response = False
            expect_lrw_address_lengths = set()
        if expect_bwr_response:
            if not packet_bwr_positive:
                return fail(f"Packet {pkt_idx} is not the response to a BWR 0x0900 request")
            expect_bwr_response = False
        if expect_frmw_response:
            if not packet_frmw_positive:
                return fail(f"Packet {pkt_idx} is not the response to an FRMW 0x0910 request")
            expect_frmw_response = False
        if packet_lrw_zero:
            expect_lrw_response = True
            expect_lrw_address_lengths = set(packet_lrw_zero_address_lengths)
        if packet_bwr_zero:
            expect_bwr_response = True
        if packet_frmw_zero:
            expect_frmw_response = True

    if pkt_idx == 0:
        return fail("PCAP contains 0 packets")
    if expect_lrw_response or expect_bwr_response or expect_frmw_response:
        return fail("capture ends with an unmatched zero-WKC request frame")
    if sdo_unmatched_responses:
        return fail(f"{sdo_unmatched_responses} SDO response(s) have no matching request index")
    if lrw_wkc_mismatch:
        return fail(f"{lrw_wkc_mismatch} LRW frame(s) have unexpected WKC")
    if frmw_wkc_mismatch:
        return fail(f"{frmw_wkc_mismatch} FRMW 0x0910 frame(s) have unexpected WKC")

    # Structural validity and traffic markers are not evidence that a
    # functional scenario ran, and cannot authenticate capture provenance.
    # Functional assertions come from the live simulator/master exit status.
    if args.require_traffic:
        missing = []
        if coe_frames == 0:
            missing.append("CoE mailbox frames")
        if sdo_requests == 0 or sdo_responses == 0:
            missing.append("valid SDO request/response exchange")
        if sdo_upload_requests == 0 or sdo_download_requests == 0:
            missing.append("SDO upload and download requests")
        if sdo_upload_responses == 0 or sdo_download_responses == 0:
            missing.append("successful SDO upload and download responses")
        if cmd_positive_counts.get("APWR", 0) == 0 or \
                cmd_positive_counts.get("BRD", 0) == 0:
            missing.append("successful master scan/address-assignment traffic (BRD/APWR)")
        if not {0x04, 0x08}.issubset(al_targets):
            missing.append("AL Control requests for SAFEOP and OP")
        if valid_fmmu_writes == 0:
            missing.append("valid active FMMU mapping writes")
        if dc_cycle_valid == 0 or dc_start_valid == 0 or dc_activation_valid == 0:
            missing.append("valid DC cycle, start-time and activation writes")
        if lrw_zero_requests == 0 or lrw_paired_responses == 0:
            missing.append("paired zero-WKC LRW request/response traffic")
        if bwr0900_zero_requests == 0 or frmw0910_zero_requests == 0:
            missing.append("paired DC request traffic (zero-WKC BWR/FRMW frames)")
        if sdo_expedited_download_requests == 0 or sdo_expedited_upload_responses == 0:
            missing.append("completed expedited SDO upload/download exchanges")
        if dc_bwr_0900 == 0 or dc_bwr_0900_positive == 0:
            missing.append("successful DC BWR 0x0900 frames")
        if dc_frmw_0910 == 0 or dc_frmw_0910_positive == 0:
            missing.append("successful DC FRMW 0x0910 frames")
        if lrw_nonzero == 0:
            missing.append("LRW frames with WKC > 0")
        if lrw_nonzero_data == 0:
            missing.append("LRW process data with non-zero payload")
        if len(lrw_distinct_images) < 2:
            missing.append("changing LRW process images (at least two distinct images)")
        if missing:
            return fail("required structural traffic markers missing: " + ", ".join(missing))
    if args.min_lrw is not None and lrw_nonzero < args.min_lrw:
        return fail(f"expected at least {args.min_lrw} LRW frames with WKC > 0, got {lrw_nonzero}")
    if args.min_coe is not None and coe_frames < args.min_coe:
        return fail(f"expected at least {args.min_coe} CoE frames, got {coe_frames}")

    print(f"PASS: Structural audit of {pkt_idx} EtherCAT frames in '{path}' passed frame/SDO checks")
    print(f"  Commands: {dict(sorted(cmd_counts.items()))}")
    print(f"  CoE Mailbox frames verified: {coe_frames} "
          f"(SDO req={sdo_requests}, resp={sdo_responses}, "
          f"upload={sdo_upload_requests}/{sdo_upload_responses}, "
          f"download={sdo_download_requests}/{sdo_download_responses})")
    print(f"  DC BWR 0x0900 frames: {dc_bwr_0900} | DC FRMW 0x0910 frames: {dc_frmw_0910} | "
          f"LRW w/ WKC>0: {lrw_nonzero} | LRW nonzero data: {lrw_nonzero_data} | "
          f"distinct LRW images: {len(lrw_distinct_images)}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate SimuCAT EtherCAT captures")
    parser.add_argument("pcap")
    parser.add_argument("--expected-lrw-wkc", type=int, default=None)
    parser.add_argument("--expected-frmw-wkc", type=int, default=None)
    parser.add_argument("--min-lrw", type=int, default=None)
    parser.add_argument("--min-coe", type=int, default=None)
    parser.add_argument("--require-traffic", dest="require_traffic",
                        action="store_true", default=True,
                        help="require structural traffic markers (not proof of function)")
    parser.add_argument("--no-require-traffic", dest="require_traffic",
                        action="store_false",
                        help="only validate frame/mailbox/SDO structure")
    # Backward-compatible aliases from before the name was clarified.
    parser.add_argument("--require-functional", dest="require_traffic",
                        action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--no-require-functional", dest="require_traffic",
                        action="store_false", help=argparse.SUPPRESS)
    args = parser.parse_args()
    return audit_pcap(args.pcap, args)


if __name__ == "__main__":
    sys.exit(main())
