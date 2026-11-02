"""Bounded framing checks for approved Ethernet PCAP and simple PCAPNG."""
import struct
from dataclasses import dataclass


MAX_BYTES = 16 * 1024**2
MAX_PACKETS = 16384
MAX_FRAME = 65535
PCAP_MAGICS = {
    b'\xd4\xc3\xb2\xa1': ('<', 1000),
    b'\xa1\xb2\xc3\xd4': ('>', 1000),
    b'\x4d\x3c\xb2\xa1': ('<', 1),
    b'\xa1\xb2\x3c\x4d': ('>', 1),
}
SECTION = b'\x0a\x0d\x0d\x0a'


@dataclass(frozen=True)
class Frame:
    epoch_ns: int
    length: int


def inspect_capture(raw, check=lambda: None):
    if len(raw) > MAX_BYTES:
        raise ValueError('Capture byte budget exceeded')
    if raw[:4] in PCAP_MAGICS:
        return 'pcap', _pcap(raw, check)
    if raw[:4] == SECTION:
        return 'pcapng', _pcapng(raw, check)
    raise ValueError('Unsupported capture magic')


def _frame(frames, timestamp, captured, original, snaplen, check):
    if not 14 <= captured == original <= snaplen <= MAX_FRAME:
        raise ValueError('Truncated, invalid or oversized Ethernet frame')
    if len(frames) >= MAX_PACKETS:
        raise ValueError('Capture packet budget exceeded')
    if len(frames) % 256 == 0:
        check()
    frames.append(Frame(timestamp, original))


def _pcap(raw, check):
    endian, scale = PCAP_MAGICS[raw[:4]]
    if len(raw) < 24:
        raise ValueError('Incomplete PCAP header')
    major, minor, _, _, snaplen, network = struct.unpack_from(endian + 'HHIIII', raw, 4)
    if (major, minor, network) != (2, 4, 1) or not 14 <= snaplen <= MAX_FRAME:
        raise ValueError('Only PCAP 2.4 Ethernet with bounded snaplen is approved')
    frames = []
    offset = 24
    while offset < len(raw):
        if offset + 16 > len(raw):
            raise ValueError('Incomplete PCAP record header')
        sec, fraction, captured, original = struct.unpack_from(endian + 'IIII', raw, offset)
        offset += 16
        if fraction * scale >= 10**9 or offset + captured > len(raw):
            raise ValueError('Invalid PCAP timestamp or incomplete record')
        _frame(frames, sec * 10**9 + fraction * scale, captured, original, snaplen, check)
        offset += captured
    return frames


def _pcapng(raw, check):
    if len(raw) < 48:
        raise ValueError('Incomplete PCAPNG headers')
    endian = {b'\x4d\x3c\x2b\x1a': '<', b'\x1a\x2b\x3c\x4d': '>'}.get(raw[8:12])
    if endian is None:
        raise ValueError('Invalid PCAPNG byte order')
    header = struct.unpack_from(endian + 'IIHHqI', raw, 4)
    if header != (28, 0x1a2b3c4d, 1, 0, -1, 28):
        raise ValueError('Only a single option-free PCAPNG 1.0 section is approved')
    block, size, link, reserved, snaplen, trailer = struct.unpack_from(endian + 'IIHHII', raw, 28)
    if (block, size, link, reserved, trailer) != (1, 20, 1, 0, 20) or not 14 <= snaplen <= MAX_FRAME:
        raise ValueError('Only one option-free Ethernet interface is approved')
    frames = []
    offset = 48
    while offset < len(raw):
        if offset + 32 > len(raw):
            raise ValueError('Incomplete PCAPNG packet block')
        block, size, interface, high, low, captured, original = struct.unpack_from(endian + '7I', raw, offset)
        if (block != 6 or interface != 0 or size != 32 + ((captured + 3) & ~3)
                or offset + size > len(raw) or struct.unpack_from(endian + 'I', raw, offset + size - 4)[0] != size):
            raise ValueError('Invalid PCAPNG block or unsupported block/options')
        _frame(frames, ((high << 32) | low) * 1000, captured, original, snaplen, check)
        offset += size
    return frames
