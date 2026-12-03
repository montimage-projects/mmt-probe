#!/usr/bin/env python3
"""Write a small pcap of VLAN-tagged ARP packets that raise rules 4 and 5.

Helper of check_arp_threadnb.sh; needs only the standard library. The
capture replays an ARP-spoofing exchange in which the replies for the same
claimed address carry two different sender MAC addresses, so mmt-security's
rule 4 (request then two different replies) and rule 5 (two different
replies) each raise alerts when one security engine sees the whole
sequence. Issue #60: the frames are 802.1Q-tagged, and the unpatched SMP
hash read their ARP body as if it were an IPv4 source/destination pair,
scattering them over the workers - each of which runs its own engine - so
no engine saw both replies and the rules stayed silent.

The emitted request and the two reply bodies are chosen so that the
*unpatched* hash maps them to different workers at thread-nb = THREADS;
``_worker_index`` mirrors ``_get_packet_hash_number`` of
src/modules/packet_capture/pcap/pcap_capture.c as it was before the fix.
This only picks which frames are written: on the patched probe every
tagged non-IPv4 frame goes to worker 0 whatever the choice is, and the
check compares the alerts of a threaded run with a single-threaded one.

A few IPv4/UDP frames in several flows precede the exchange so that a run
still spreads work over its workers.

Usage: gen_pcap.py OUT
"""

import struct
import sys

T0 = 1700000000  # packet time of the first packet, in seconds
THREADS = 4

MAC_A = bytes.fromhex("02000000000a")  # requester
MAC_B = bytes.fromhex("02000000000b")  # first replier for the claimed IP
MAC_C = bytes.fromhex("02000000000c")  # second replier, same claimed IP
MAC_BC = bytes.fromhex("ffffffffffff")
REQ_IP = bytes([198, 51, 100, 1])  # 198.51.100.1, TEST-NET-2
CLAIMED_IP = bytes([192, 0, 2, 10])  # 192.0.2.10, TEST-NET-1
VLAN_TCI = 100


def _sum16(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    return sum(struct.unpack(f">{len(data) // 2}H", data))


def _fold(total: int) -> int:
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total


def _ipv4(proto: int, src: int, dst: int, payload: bytes) -> bytes:
    ip = struct.pack(
        ">BBHHHBBHII", 0x45, 0, 20 + len(payload), 0, 0x4000, 64, proto, 0, src, dst
    )
    ip = ip[:10] + struct.pack(">H", 0xFFFF - _fold(_sum16(ip))) + ip[12:]
    return ip + payload


def _l4_checksum(proto: int, src: int, dst: int, segment: bytes) -> int:
    pseudo = struct.pack(">IIBBH", src, dst, 0, proto, len(segment))
    return 0xFFFF - _fold(_sum16(pseudo) + _sum16(segment))


def _udp_frame(i: int) -> bytes:
    src = 0xC6120000 | (i % 64)  # 198.18.0.0/16, RFC 2544 benchmark range
    dst = 0xC6130000 | (i % 64)  # 198.19.0.0/16
    payload = struct.pack(">Q", i) + bytes(24)
    udp = struct.pack(">HHHH", 49152 + i % 16000, 9, 8 + len(payload), 0) + payload
    ck = _l4_checksum(17, src, dst, udp) or 0xFFFF
    udp = udp[:6] + struct.pack(">H", ck) + udp[8:]
    eth = b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00"
    return eth + _ipv4(17, src, dst, udp)


def _arp_vlan_frame(dst: bytes, src: bytes, op: int, sha: bytes, sip: bytes,
                    tha: bytes, tip: bytes, tci: int = VLAN_TCI) -> bytes:
    arp = struct.pack(">HHBBH", 1, 0x0800, 6, 4, op) + sha + sip + tha + tip
    frame = dst + src + struct.pack(">HHH", 0x8100, tci, 0x0806) + arp
    return frame + bytes(60 - len(frame))


def _worker_index(frame: bytes) -> int:
    """Index of the worker the unpatched SMP hash sent the frame to."""
    if len(frame) < 38:
        return 0
    ethertype = struct.unpack("!H", frame[12:14])[0]
    if ethertype == 0x0800:
        ip_offset = 26
    elif ethertype == 0x8100:
        ip_offset = 30
    else:
        return 0
    ip_src, ip_dst = struct.unpack_from("<II", frame, ip_offset)
    proto_id = frame[ip_offset - 3]
    if proto_id in (6, 17) and len(frame) >= ip_offset + 12:
        port_src, port_dst = struct.unpack_from("<HH", frame, ip_offset + 8)
    else:
        port_src = port_dst = 0
    x = (ip_src | ip_dst) | (port_src | port_dst)
    x = ((x >> 16) ^ x) * 0x45D9F3B & 0xFFFFFFFF
    x = ((x >> 16) ^ x) * 0x45D9F3B & 0xFFFFFFFF
    x = (x >> 16) ^ x
    return x % THREADS


def _scattered_frames():
    """Build the request and the two conflicting replies so that the
    unpatched hash sends the three bodies to different workers."""
    request = _arp_vlan_frame(MAC_BC, MAC_A, 1, MAC_A, REQ_IP, bytes(6), CLAIMED_IP)
    for last_b in range(256):
        mac_b = MAC_B[:5] + bytes([last_b])
        rep_b = _arp_vlan_frame(MAC_A, mac_b, 2, mac_b, CLAIMED_IP, MAC_A, REQ_IP)
        for last_c in range(256):
            mac_c = MAC_C[:5] + bytes([last_c])
            rep_c = _arp_vlan_frame(MAC_A, mac_c, 2, mac_c, CLAIMED_IP, MAC_A, REQ_IP)
            if len({ _worker_index(request), _worker_index(rep_b), _worker_index(rep_c) }) == 3:
                return request, rep_b, rep_c
    raise RuntimeError("no frame triplet scattered over 3 workers found")


def main() -> None:
    out = sys.argv[1]
    request, rep_b, rep_c = _scattered_frames()
    # 100 ms between the ARP frames: far inside the 4 s correlation window
    # of rules 4 and 5. Each reply is sent twice so that
    # ethernet.packet_count > 1 on the repeat, as rule 4 asks.
    frames = [_udp_frame(i) for i in range(60)]
    frames += [request, rep_b, rep_b, rep_c, rep_c]
    with open(out, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for n, frame in enumerate(frames):
            ts_us = n * 1000 if n < 60 else 60000 + (n - 60) * 100000
            f.write(
                struct.pack(
                    "<IIII", T0 + ts_us // 1000000, ts_us % 1000000, len(frame), len(frame)
                )
            )
            f.write(frame)


if __name__ == "__main__":
    main()
