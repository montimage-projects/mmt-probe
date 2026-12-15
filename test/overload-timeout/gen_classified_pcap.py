#!/usr/bin/env python3
"""Write a deterministic Ethernet/IPv4/TCP HTTP-flow flood capture.

Each flow has a handshake and a GET (so HTTP classification applies the long
session timeout), followed by an in-flow packet one second later. That final
packet refreshes the timeout milestone after classification, which is the
shape needed by the overload-timeout regression check.

Usage: gen_classified_pcap.py OUT [FLOWS] [RATE]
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


def _frame(
    src_ip: int,
    dst_ip: int,
    sport: int,
    dport: int,
    seq: int,
    ack: int,
    flags: int,
    payload: bytes,
    src_mac: bytes,
    dst_mac: bytes,
) -> bytes:
    src = struct.pack(">I", src_ip)
    dst = struct.pack(">I", dst_ip)

    tcp_header = struct.pack(">HHIIHHHH", sport, dport, seq, ack, (5 << 12) | flags, 8192, 0, 0)
    pseudo = src + dst + struct.pack(">BBH", 0, 6, len(tcp_header) + len(payload))
    tcp_sum = _checksum(pseudo + tcp_header + payload)
    tcp_header = struct.pack(">HHIIHHHH", sport, dport, seq, ack, (5 << 12) | flags, 8192, tcp_sum, 0)

    ip_len = 20 + len(tcp_header) + len(payload)
    ip_header = struct.pack(">BBHHHBBH4s4s", 0x45, 0, ip_len, 0, 0, 64, 6, 0, src, dst)
    ip_sum = _checksum(ip_header)
    ip_header = struct.pack(">BBHHHBBH4s4s", 0x45, 0, ip_len, 0, 0, 64, 6, ip_sum, src, dst)

    frame = dst_mac + src_mac + b"\x08\x00" + ip_header + tcp_header + payload
    return frame + bytes(max(0, 60 - len(frame)))


def main() -> None:
    out = sys.argv[1]
    flows = int(sys.argv[2]) if len(sys.argv) > 2 else 4000
    rate = int(sys.argv[3]) if len(sys.argv) > 3 else 1000
    rng = random.Random(64)
    client_mac = b"\x02\x00\x00\x00\x00\x01"
    server_mac = b"\x02\x00\x00\x00\x00\x02"
    payload = b"GET / HTTP/1.1\r\nHost: example.test\r\nUser-Agent: x\r\n\r\n"
    server_ip = 0xC6130002
    events = []

    for flow in range(flows):
        client_ip = 0xC6120000 | rng.randrange(0, 0x20000)  # 198.18.0.0/15
        sport = rng.randrange(1024, 65536)
        client_seq = rng.randrange(1, 2**31)
        server_seq = rng.randrange(1, 2**31)
        base = (flow * 1_000_000) // rate
        flow_events = [
            (0, 0, _frame(client_ip, server_ip, sport, 80, client_seq, 0, 0x02, b"", client_mac, server_mac)),
            (20, 1, _frame(server_ip, client_ip, 80, sport, server_seq, client_seq + 1, 0x12, b"", server_mac, client_mac)),
            (40, 2, _frame(client_ip, server_ip, sport, 80, client_seq + 1, server_seq + 1, 0x10, b"", client_mac, server_mac)),
            (60, 3, _frame(client_ip, server_ip, sport, 80, client_seq + 1, server_seq + 1, 0x18, payload, client_mac, server_mac)),
            (80, 4, _frame(client_ip, server_ip, sport, 80, client_seq + 1 + len(payload), server_seq + 1, 0x10, b"", client_mac, server_mac)),
            (1000, 5, _frame(client_ip, server_ip, sport, 80, client_seq + 1 + len(payload), server_seq + 1, 0x10, b"", client_mac, server_mac)),
        ]
        events.extend((base + delta * 1000, flow, order, frame) for delta, order, frame in flow_events)

    events.sort()
    with open(out, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
        for offset, _, _, frame in events:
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
