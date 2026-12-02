"""Extract OpenDroneID Wi-Fi Beacon MessagePacks from PCAP and PCAPNG files.

No network access and no third-party Python dependencies. Supports classic PCAP
and PCAPNG Enhanced Packet Blocks for IEEE802_11 and radiotap link types.
Decoded Remote ID payloads are handled separately by OpenDroneID Core C.
"""
from datetime import datetime, timezone
from pathlib import Path
import struct

DLT_IEEE802_11 = 105
DLT_IEEE802_11_RADIO = 127
SUPPORTED_LINK_TYPES = (DLT_IEEE802_11, DLT_IEEE802_11_RADIO)
RID_OUIS = (b'\xfa\x0b\xbc', b'\x90\x3a\xe6')  # ASD-STAN; Parrot
MAX_FRAME = 256 * 1024
MAX_BLOCK = 2 * 1024 * 1024
PCAP_MAGIC = {b'\xd4\xc3\xb2\xa1': ('<', 1e6),
              b'\xa1\xb2\xc3\xd4': ('>', 1e6),
              b'\x4d\x3c\xb2\xa1': ('<', 1e9),
              b'\xa1\xb2\x3c\x4d': ('>', 1e9)}
PCAPNG_SHB = b'\x0a\x0d\x0d\x0a'


def _timestamp(raw_seconds):
    try:
        return datetime.fromtimestamp(raw_seconds, timezone.utc).isoformat().replace('+00:00', 'Z')
    except (OverflowError, OSError, ValueError) as exc:
        raise ValueError('Capture timestamp out of range') from exc


def read_pcap(path, max_packets=100000):
    """Yield (timestamp UTC, transmitter MAC, Remote ID MessagePack).

    max_packets counts captured packets, not discovered RID packs.
    """
    with Path(path).open('rb') as fh:
        magic = fh.read(4)
        fh.seek(0)
        if magic in PCAP_MAGIC:
            yield from _read_classic_pcap(fh, max_packets)
        elif magic == PCAPNG_SHB:
            yield from _read_pcapng(fh, max_packets)
        else:
            lead = fh.read(80).lstrip().lower()
            if (lead.startswith(b'<!doctype html') or lead.startswith(b'<html') or
                    b'<html' in lead or lead.startswith(b'{"message"')):
                raise ValueError('File contains HTML/API text, not a packet capture. Download the RAW .pcap file from GitHub.')
            raise ValueError('Unrecognized capture header (%s); expected PCAP or PCAPNG. Check `file <path>`.' % magic.hex())


def _read_classic_pcap(fh, max_packets):
    hdr = fh.read(24)
    if len(hdr) != 24:
        raise ValueError('Invalid classic PCAP global header')
    endian, scale = PCAP_MAGIC[hdr[:4]]
    major, minor, _, _, snaplen, dlt = struct.unpack(endian + 'HHIIII', hdr[4:])
    if major != 2 or dlt not in SUPPORTED_LINK_TYPES:
        raise ValueError('Unsupported classic PCAP version or link type %d; requires Wi-Fi 802.11/radiotap' % dlt)
    if not 1 <= snaplen <= MAX_FRAME:
        raise ValueError('Unsafe classic PCAP snaplen')
    for _ in range(max_packets):
        header = fh.read(16)
        if not header:
            break
        if len(header) != 16:
            raise ValueError('Truncated classic PCAP packet header')
        sec, fractional, incl_len, _orig_len = struct.unpack(endian + 'IIII', header)
        if incl_len > MAX_FRAME or incl_len > snaplen:
            raise ValueError('Classic PCAP frame exceeds capture limits')
        frame = fh.read(incl_len)
        if len(frame) != incl_len:
            raise ValueError('Truncated classic PCAP frame')
        timestamp = _timestamp(sec + fractional / scale)
        for mac, pack in extract_wifi_beacons(frame, dlt):
            yield timestamp, mac, pack


def _pcapng_options(data, endian):
    """Decode PCAPNG options without retaining untrusted payloads."""
    options = {}
    pos = 0
    while pos + 4 <= len(data):
        code, size = struct.unpack_from(endian + 'HH', data, pos)
        pos += 4
        if code == 0:
            break
        aligned = (size + 3) & ~3
        if pos + aligned > len(data):
            raise ValueError('Truncated PCAPNG interface option')
        options[code] = data[pos:pos + size]
        pos += aligned
    return options


def _read_pcapng(fh, max_packets):
    """Read multiple sections/interfaces and Enhanced Packet Blocks (EPB)."""
    endian = None
    interfaces = []
    packets_seen = 0
    while True:
        header = fh.read(8)
        if not header:
            break
        if len(header) != 8:
            raise ValueError('Truncated PCAPNG block header')
        kind_bytes = header[:4]
        if kind_bytes == PCAPNG_SHB:
            bom = fh.read(4)
            if bom == b'\x4d\x3c\x2b\x1a':
                endian = '<'
            elif bom == b'\x1a\x2b\x3c\x4d':
                endian = '>'
            else:
                raise ValueError('Invalid PCAPNG section byte-order marker')
            total_len = struct.unpack(endian + 'I', header[4:])[0]
            if total_len < 28 or total_len > MAX_BLOCK or total_len % 4:
                raise ValueError('Invalid PCAPNG section length')
            remainder = fh.read(total_len - 12)
            if len(remainder) != total_len - 12:
                raise ValueError('Truncated PCAPNG section')
            if struct.unpack(endian + 'I', remainder[-4:])[0] != total_len:
                raise ValueError('PCAPNG section length footer mismatch')
            major, _minor = struct.unpack_from(endian + 'HH', remainder, 0)
            if major != 1:
                raise ValueError('Unsupported PCAPNG major version %s' % major)
            interfaces = []
            continue
        if endian is None:
            raise ValueError('PCAPNG missing section header')
        block_type, total_len = struct.unpack(endian + 'II', header)
        if total_len < 12 or total_len > MAX_BLOCK or total_len % 4:
            raise ValueError('Invalid PCAPNG block length')
        block = fh.read(total_len - 8)
        if len(block) != total_len - 8:
            raise ValueError('Truncated PCAPNG block')
        if struct.unpack_from(endian + 'I', block, len(block) - 4)[0] != total_len:
            raise ValueError('PCAPNG block length footer mismatch')
        body = block[:-4]
        if block_type == 1:  # Interface Description Block
            if len(body) < 8:
                raise ValueError('Truncated PCAPNG interface description')
            dlt, _reserved, snaplen = struct.unpack_from(endian + 'HHI', body, 0)
            resolution = 1e-6
            opts = _pcapng_options(body[8:], endian)
            if 9 in opts and len(opts[9]) == 1:  # if_tsresol
                val = opts[9][0]
                resolution = (2.0 ** -(val & 0x7f)) if val & 0x80 else (10.0 ** -val)
            offset = 0.0
            if 14 in opts and len(opts[14]) == 8:  # if_tsoffset
                offset = float(struct.unpack(endian + 'q', opts[14])[0])
            interfaces.append((dlt, snaplen, resolution, offset))
        elif block_type == 6:  # Enhanced Packet Block
            packets_seen += 1
            if packets_seen > max_packets:
                break
            if len(body) < 20:
                raise ValueError('Truncated PCAPNG enhanced packet header')
            interface_id, high, low, incl_len, _orig_len = struct.unpack_from(endian + 'IIIII', body, 0)
            if interface_id >= len(interfaces):
                raise ValueError('PCAPNG packet references undefined interface %d' % interface_id)
            dlt, snaplen, resolution, offset = interfaces[interface_id]
            if incl_len > MAX_FRAME or incl_len > snaplen:
                raise ValueError('PCAPNG frame exceeds capture limits')
            if 20 + ((incl_len + 3) & ~3) > len(body):
                raise ValueError('Truncated PCAPNG enhanced packet payload')
            if dlt not in SUPPORTED_LINK_TYPES:
                continue
            frame = body[20:20 + incl_len]
            timestamp = _timestamp(((high << 32) | low) * resolution + offset)
            for mac, pack in extract_wifi_beacons(frame, dlt):
                yield timestamp, mac, pack
        # Simple Packet Blocks have no capture timestamp: skip rather than
        # inventing a timestamp for evidence or tactical observations.


def extract_wifi_beacons(frame, dlt):
    if dlt == DLT_IEEE802_11_RADIO:
        if len(frame) < 8 or frame[0] != 0:
            return
        length = struct.unpack_from('<H', frame, 2)[0]
        if length < 8 or length > len(frame):
            return
        frame = frame[length:]
    if len(frame) < 36:
        return
    fc = struct.unpack_from('<H', frame, 0)[0]
    if (fc & 0x0cfc) != 0x0080:
        return
    mac = ':'.join('%02x' % x for x in frame[10:16])
    pos = 36
    while pos + 2 <= len(frame):
        tag, size = frame[pos], frame[pos + 1]
        pos += 2
        if pos + size > len(frame):
            return
        payload = frame[pos:pos + size]
        pos += size
        if tag != 221 or len(payload) < 8:
            continue
        if payload[:3] not in RID_OUIS or payload[3] != 0x0d:
            continue
        # OUI(3) + type(1) + counter(1) + pack header(3) + 25-byte messages.
        pack = payload[5:]
        if len(pack) < 3 or (pack[0] >> 4) != 0x0f or pack[1] != 25 or not 1 <= pack[2] <= 9:
            continue
        expected = 3 + 25 * pack[2]
        if len(pack) < expected:
            continue
        yield mac, bytes(pack[:expected])
