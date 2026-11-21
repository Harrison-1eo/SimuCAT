#!/usr/bin/env python3
"""
Independent L2 Binary PCAP / Ethernet II / EtherCAT (0x88A4) / Mailbox / CoE Auditor.

Validates SimuCAT-generated .pcap files byte-by-byte independently of the C++ implementation,
mirroring Wireshark's official `ecat` / `ecat_mailbox` / `coe` dissector constraints:
  - Valid libpcap v2.4 global header (LINKTYPE_ETHERNET = 1)
  - Strictly monotonic timestamps & exact packet header lengths
  - Ethernet II frame >= 60 bytes, EtherType == 0x88A4
  - EtherCAT 2-byte header: Type == 0x1, Length matches exact sum of datagram chain
  - Every datagram: valid command (0x00..0x0E), valid MORE flag termination, no truncation
  - CoE mailbox frames: valid 6-byte mailbox header, valid CoE service header
"""

import struct
import sys
from collections import Counter

CMD_NAMES = {
    0x00: "NOP",
    0x01: "APRD", 0x02: "APWR", 0x03: "APRW",
    0x04: "FPRD", 0x05: "FPWR", 0x06: "FPRW",
    0x07: "BRD",  0x08: "BWR",  0x09: "BRW",
    0x0A: "LRD",  0x0B: "LWR",  0x0C: "LRW",
    0x0D: "ARMW", 0x0E: "FRMW",
}


def audit_pcap(path: str) -> int:
    with open(path, "rb") as f:
        blob = f.read()

    if len(blob) < 24:
        print(f"FAIL: PCAP file too small ({len(blob)} bytes)")
        return 1

    magic, vmaj, vmin, tz, sigfigs, snaplen, linktype = struct.unpack_from("<IHHiIII", blob, 0)
    if magic != 0xA1B2C3D4:
        print(f"FAIL: Invalid PCAP magic 0x{magic:08X}")
        return 1
    if (vmaj, vmin) != (2, 4):
        print(f"FAIL: Unexpected PCAP version {vmaj}.{vmin}")
        return 1
    if linktype != 1:
        print(f"FAIL: Expected LINKTYPE_ETHERNET (1), got {linktype}")
        return 1

    off = 24
    pkt_idx = 0
    cmd_counts = Counter()
    coe_frames = 0
    dc_bwr_0900 = 0
    dc_frmw_0910 = 0
    lrw_wkc_nonzero = 0
    prev_ts = -1

    while off < len(blob):
        if off + 16 > len(blob):
            print(f"FAIL: Truncated packet header at offset {off}")
            return 1
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack_from("<IIII", blob, off)
        off += 16
        if incl_len != orig_len or off + incl_len > len(blob):
            print(f"FAIL: Packet {pkt_idx} invalid length incl={incl_len} orig={orig_len}")
            return 1
        ts = ts_sec * 1_000_000 + ts_usec
        if ts < prev_ts:
            print(f"FAIL: Packet {pkt_idx} non-monotonic timestamp {ts} < {prev_ts}")
            return 1
        prev_ts = ts

        frame = blob[off : off + incl_len]
        off += incl_len
        pkt_idx += 1

        if len(frame) < 60:
            print(f"FAIL: Packet {pkt_idx} below Ethernet minimum 60 bytes ({len(frame)})")
            return 1

        eth_type = struct.unpack_from(">H", frame, 12)[0]
        if eth_type != 0x88A4:
            print(f"FAIL: Packet {pkt_idx} unexpected EtherType 0x{eth_type:04X}")
            return 1

        ecat_hdr = struct.unpack_from("<H", frame, 14)[0]
        ecat_len = ecat_hdr & 0x07FF
        ecat_res = (ecat_hdr >> 11) & 0x01
        ecat_type = (ecat_hdr >> 12) & 0x0F
        if ecat_type != 0x1 or ecat_res != 0:
            print(f"FAIL: Packet {pkt_idx} invalid EtherCAT header 0x{ecat_hdr:04X}")
            return 1
        if 16 + ecat_len > len(frame):
            print(f"FAIL: Packet {pkt_idx} EtherCAT length {ecat_len} exceeds frame size {len(frame)}")
            return 1

        pos = 16
        end = 16 + ecat_len
        expect_more = True
        dgrams = 0
        while expect_more:
            if pos + 12 > end:
                print(f"FAIL: Packet {pkt_idx} truncated datagram at offset {pos}")
                return 1
            cmd, idx, addr, lf, irq = struct.unpack_from("<BBIHH", frame, pos)
            if cmd not in CMD_NAMES:
                print(f"FAIL: Packet {pkt_idx} invalid EtherCAT command 0x{cmd:02X}")
                return 1
            dlen = lf & 0x07FF
            reserved_bits = (lf >> 11) & 0x07
            more = (lf & 0x8000) != 0
            if reserved_bits != 0:
                print(f"FAIL: Packet {pkt_idx} non-zero reserved bits in datagram len_flags 0x{lf:04X}")
                return 1
            if pos + 10 + dlen + 2 > end:
                print(f"FAIL: Packet {pkt_idx} datagram len {dlen} overflows EtherCAT payload")
                return 1

            payload = frame[pos + 10 : pos + 10 + dlen]
            wkc = struct.unpack_from("<H", frame, pos + 10 + dlen)[0]
            cmd_counts[CMD_NAMES[cmd]] += 1

            adp = addr & 0xFFFF
            ado = (addr >> 16) & 0xFFFF
            if cmd == 0x08 and ado == 0x0900:
                dc_bwr_0900 += 1
            if cmd == 0x0E and ado == 0x0910:
                dc_frmw_0910 += 1
            if cmd == 0x0C and wkc > 0:
                lrw_wkc_nonzero += 1

            # Inspect SM0 (0x1000) / SM1 (0x1080) CoE mailbox payloads
            if cmd in (0x04, 0x05) and ado in (0x1000, 0x1080) and dlen >= 8 and wkc > 0:
                mbx_len, mbx_addr, ch_prio, type_cnt = struct.unpack_from("<HHBB", payload, 0)
                mbx_type = type_cnt & 0x0F
                if mbx_type == 0x03:  # CoE
                    if 6 + mbx_len > dlen or mbx_len < 2:
                        print(f"FAIL: Packet {pkt_idx} malformed CoE mailbox length {mbx_len} (dlen={dlen})")
                        return 1
                    coe_hdr = struct.unpack_from("<H", payload, 6)[0]
                    coe_svc = (coe_hdr >> 12) & 0x0F
                    if coe_svc not in (1, 2, 3, 4, 5, 6, 7, 8):
                        print(f"FAIL: Packet {pkt_idx} invalid CoE service {coe_svc}")
                        return 1
                    coe_frames += 1

            pos += 10 + dlen + 2
            dgrams += 1
            expect_more = more

        if pos != end or dgrams == 0:
            print(f"FAIL: Packet {pkt_idx} trailing bytes inside EtherCAT payload (pos={pos}, end={end})")
            return 1

    if pkt_idx == 0:
        print("FAIL: PCAP contains 0 packets")
        return 1

    print(f"PASS: Audited {pkt_idx} EtherCAT frames in '{path}' — ZERO malformed packets!")
    print(f"  Commands: {dict(sorted(cmd_counts.items()))}")
    print(f"  CoE Mailbox frames verified: {coe_frames}")
    print(f"  DC BWR 0x0900 frames: {dc_bwr_0900} | DC FRMW 0x0910 frames: {dc_frmw_0910} | LRW w/ WKC>0: {lrw_wkc_nonzero}")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <capture.pcap>")
        sys.exit(2)
    sys.exit(audit_pcap(sys.argv[1]))
