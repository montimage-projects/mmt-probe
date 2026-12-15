#!/usr/bin/env python3
"""Write a deterministic Ethernet/IPv4/TCP SYN+URG one-packet-flow capture.

Usage: gen_pcap.py OUT [PACKETS] [RATE]
"""

import random
import struct
import sys


def _sum16(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    return sum(struct.unpack(f">{len(data) // 2}H", data))


def _fold(total: int) -> int:
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total


def _checksum(data: bytes) -> int:
    return (~_fold(_sum16(data))) & 0xFFFF


def _frame(i: int, rng: random.Random) -> bytes:
    src_ip = 0xC6120000 | rng.randrange(0, 0x20000)  # 198.18.0.0/15
    dst_ip = 0xC6130002
    sport = rng.randrange(1024, 65536)
    seq = rng.randrange(0, 2**32)
    src = struct.pack(">I", src_ip)
    dst = struct.pack(">I", dst_ip)

    tcp_header = struct.pack(">HHIIHHHH", sport, 0, seq, 0, (5 << 12) | 0x22, 8192, 0, 1)
    pseudo = src + dst + struct.pack(">BBH", 0, 6, len(tcp_header))
    tcp_sum = _checksum(pseudo + tcp_header)
    tcp_header = struct.pack(">HHIIHHHH", sport, 0, seq, 0, (5 << 12) | 0x22, 8192, tcp_sum, 1)

    ip_len = 20 + len(tcp_header)
    ip_header = struct.pack(">BBHHHBBH4s4s", 0x45, 0, ip_len, 0, 0, 64, 6, 0, src, dst)
    ip_sum = _checksum(ip_header)
    ip_header = struct.pack(">BBHHHBBH4s4s", 0x45, 0, ip_len, 0, 0, 64, 6, ip_sum, src, dst)

    eth = b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00"
    frame = eth + ip_header + tcp_header
    return frame + bytes(60 - len(frame))


def main() -> None:
    out = sys.argv[1]
    packets = int(sys.argv[2]) if len(sys.argv) > 2 else 12000
    rate = int(sys.argv[3]) if len(sys.argv) > 3 else 2000
    rng = random.Random(64)
    with open(out, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
        for i in range(packets):
            frame = _frame(i, rng)
            offset = (i * 1_000_000) // rate
            f.write(
                struct.pack(
                    "<IIII",
                    1_700_000_000 + offset // 1_000_000,
                    offset % 1_000_000,
                    len(frame),
                    len(frame),
                )
            )
            f.write(frame)


if __name__ == "__main__":
    main()
