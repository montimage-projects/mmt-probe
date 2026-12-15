#!/usr/bin/env python3
"""Write deterministic captures exercising DPI-overload shedding episodes.

Usage: gen_overload_episode_pcap.py OUT [episodes|eof|final-crossing|below-threshold]
"""

import struct
import sys

BASE_TS = 1_700_000_000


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


def tcp_frame(index: int) -> bytes:
    src_ip = 0xC6120000 + (index % 60000)
    dst_ip = 0xC6130002
    sport = 20000 + (index % 40000)
    seq = index * 7919
    src = struct.pack(">I", src_ip)
    dst = struct.pack(">I", dst_ip)

    tcp_header = struct.pack(">HHIIHHHH", sport, 80, seq, 0, (5 << 12) | 0x22, 8192, 0, 1)
    pseudo = src + dst + struct.pack(">BBH", 0, 6, len(tcp_header))
    tcp_sum = _checksum(pseudo + tcp_header)
    tcp_header = struct.pack(">HHIIHHHH", sport, 80, seq, 0, (5 << 12) | 0x22, 8192, tcp_sum, 1)

    ip_len = 20 + len(tcp_header)
    ip_header = struct.pack(">BBHHHBBH4s4s", 0x45, 0, ip_len, index & 0xFFFF, 0, 64, 6, 0, src, dst)
    ip_sum = _checksum(ip_header)
    ip_header = struct.pack(">BBHHHBBH4s4s", 0x45, 0, ip_len, index & 0xFFFF, 0, 64, 6, ip_sum, src, dst)

    eth = b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00"
    frame = eth + ip_header + tcp_header
    return frame + bytes(60 - len(frame))


def arp_frame(index: int) -> bytes:
    sender = 0xC612F000 + (index % 256)
    packet = struct.pack(
        ">HHBBH6s4s6s4s",
        1,
        0x0800,
        6,
        4,
        1,
        b"\x02\x00\x00\x00\x00\x01",
        struct.pack(">I", sender),
        b"\x00" * 6,
        b"\x00" * 4,
    )
    frame = b"\xff" * 6 + b"\x02\x00\x00\x00\x00\x01\x08\x06" + packet
    return frame + bytes(60 - len(frame))


class Writer:
    def __init__(self, path: str):
        self.file = open(path, "wb")
        self.file.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
        self.time_us = 0
        self.tcp_index = 0
        self.arp_index = 0

    def seek(self, time_us: int) -> None:
        self.time_us = max(self.time_us, time_us)

    def packet(self, frame: bytes) -> None:
        self.file.write(
            struct.pack(
                "<IIII",
                BASE_TS + self.time_us // 1_000_000,
                self.time_us % 1_000_000,
                len(frame),
                len(frame),
            )
        )
        self.file.write(frame)

    def tcp(self, count: int, rate: int = 2000) -> None:
        for _ in range(count):
            self.tcp_index += 1
            self.packet(tcp_frame(self.tcp_index))
            self.time_us += 1_000_000 // rate

    def arp(self, count: int, spacing_us: int = 1000) -> None:
        for _ in range(count):
            self.arp_index += 1
            self.packet(arp_frame(self.arp_index))
            self.time_us += spacing_us

    def close(self) -> None:
        self.file.close()


def write_episodes(path: str) -> None:
    out = Writer(path)
    # Ten sessions reach the test threshold. No newer session arrives before
    # they expire, so this first episode starts and ends with zero shed sessions.
    out.tcp(10)
    out.arp(1)
    # Let every one-second session expire. The first ARP lets DPI observe the
    # expiry and the second lets the security handler observe the cleared flag.
    out.seek(2_500_000)
    out.arp(12)
    # In each of the next two episodes, ten sessions reach the threshold and
    # the eleventh is the only new session shed, then session-less ARP traffic
    # follows.
    out.tcp(10)
    out.tcp(1)
    out.arp(5)
    out.seek(4_000_000)
    out.arp(2)
    out.tcp(10)
    out.tcp(1)
    out.seek(6_500_000)
    out.arp(3)
    # Benign post-overload TCP traffic must be verified again.
    out.tcp(5, rate=20)
    out.close()


def write_eof(path: str) -> None:
    out = Writer(path)
    # No tail traffic: the capture ends while the overload episode is active.
    out.tcp(120)
    out.close()


def write_final_crossing(path: str) -> None:
    out = Writer(path)
    # Exactly reach the test threshold of ten on the capture's final packet.
    # No later packet gives the security handler another chance to observe the
    # overload state, so the episode must already have been noticed here.
    out.tcp(10)
    out.close()


def write_below_threshold(path: str) -> None:
    out = Writer(path)
    # Five alert-producing TCP sessions stay below the test threshold of ten,
    # so enabling shedding must not change either alerts or reports.
    out.tcp(5, rate=20)
    out.arp(2)
    out.close()


def main() -> None:
    if len(sys.argv) < 2 or len(sys.argv) > 3:
        raise SystemExit("usage: gen_overload_episode_pcap.py OUT [episodes|eof|final-crossing|below-threshold]")
    mode = sys.argv[2] if len(sys.argv) == 3 else "episodes"
    if mode == "episodes":
        write_episodes(sys.argv[1])
    elif mode == "eof":
        write_eof(sys.argv[1])
    elif mode == "final-crossing":
        write_final_crossing(sys.argv[1])
    elif mode == "below-threshold":
        write_below_threshold(sys.argv[1])
    else:
        raise SystemExit(f"unknown mode: {mode}")


if __name__ == "__main__":
    main()
