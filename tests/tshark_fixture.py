"""Synthetic Ethernet frames using documentation addresses. No packet capture."""
import ipaddress
import struct


SECONDS = 1_700_000_000
IP4_SRC = ipaddress.IPv4Address('192.0.2.10').packed
IP4_DST = ipaddress.IPv4Address('198.51.100.20').packed
IP6_SRC = ipaddress.IPv6Address('2001:db8::1').packed
IP6_DST = ipaddress.IPv6Address('2001:db8::2').packed
MAC = bytes.fromhex('020000000002020000000001')


def checksum(raw):
    if len(raw) % 2:
        raw += b'\0'
    total = sum(struct.unpack(f'!{len(raw)//2}H', raw))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return total ^ 65535


def udp(payload, source, destination, port):
    length = len(payload) + 8
    header = struct.pack('!HHHH', 64001, port, length, 0)
    pseudo = (source + destination + struct.pack('!I3xB', length, 17) if len(source) == 16
              else source + destination + struct.pack('!BBH', 0, 17, length))
    return header[:6] + struct.pack('!H', checksum(pseudo + header + payload) or 65535) + payload


def ethernet_ipv4(transport, protocol):
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(transport), 1, 0, 64, protocol, 0, IP4_SRC, IP4_DST)
    ip = ip[:10] + struct.pack('!H', checksum(ip)) + ip[12:]
    return (MAC + b'\x08\x00' + ip + transport).ljust(60, b'\0')


def packets():
    tcp = struct.pack('!HHIIBBHHH', 64002, 65002, 1, 0, 0x50, 2, 4096, 0, 0)
    check = checksum(IP4_SRC + IP4_DST + struct.pack('!BBH', 0, 6, len(tcp)) + tcp)
    tcp = tcp[:16] + struct.pack('!H', check) + tcp[18:]
    v6_udp = udp(b'REA6', IP6_SRC, IP6_DST, 65003)
    ipv6 = struct.pack('!IHBB16s16s', 0x60000000, len(v6_udp), 17, 64, IP6_SRC, IP6_DST)
    return (
        ethernet_ipv4(udp(b'REA4', IP4_SRC, IP4_DST, 65001), 17),
        ethernet_ipv4(tcp, 6),
        MAC + b'\x86\xdd' + ipv6 + v6_udp,
        ethernet_ipv4(udp(b'REA4b', IP4_SRC, IP4_DST, 65004), 17),
    )


def capture(format_name='pcapng', repeats=1):
    frames = packets() * repeats
    if format_name == 'pcap':
        return struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1) + b''.join(
            struct.pack('<IIII', SECONDS, i, len(frame), len(frame)) + frame for i, frame in enumerate(frames))
    if format_name != 'pcapng':
        raise ValueError('Unknown fixture format')
    result = bytearray(struct.pack('<IIIHHqI', 0x0a0d0d0a, 28, 0x1a2b3c4d, 1, 0, -1, 28))
    result.extend(struct.pack('<IIHHII', 1, 20, 1, 0, 65535, 20))
    for index, frame in enumerate(frames):
        timestamp = SECONDS * 10**6 + index
        padded = frame.ljust((len(frame) + 3) & ~3, b'\0')
        size = 32 + len(padded)
        result.extend(struct.pack('<7I', 6, size, 0, timestamp >> 32, timestamp & 0xffffffff, len(frame), len(frame)))
        result.extend(padded + struct.pack('<I', size))
    return bytes(result)
