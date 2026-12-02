"""Incrementally read Airodump-ng's growing classic 802.11 PCAP.

All functions here read local files only. This module never configures a radio or
runs a privileged command. Incomplete records are retried when more bytes arrive.
"""
import os
import struct

from rid_wifi_pcap import (PCAP_MAGIC, MAX_FRAME, SUPPORTED_LINK_TYPES,
                           _timestamp, extract_wifi_beacons)


def _inspect_beacon(frame, dlt):
    """Return (is_beacon, has_our_test_SSID) without trusting arbitrary bytes."""
    if dlt == 127:  # Radiotap
        if len(frame) < 8 or frame[0] != 0:
            return False, False
        skip = struct.unpack_from('<H', frame, 2)[0]
        if not 8 <= skip <= len(frame):
            return False, False
        frame = frame[skip:]
    if len(frame) < 36 or (struct.unpack_from('<H', frame, 0)[0] & 0x0cfc) != 0x0080:
        return False, False
    offset = 36
    while offset + 2 <= len(frame):
        tag, size = frame[offset], frame[offset+1]
        offset += 2
        if offset + size > len(frame):
            break
        if tag == 0 and frame[offset:offset+size] == b'SIM-FISSURE-RID':
            return True, True
        offset += size
    return True, False


class GrowingPcap:
    def __init__(self, path, max_packets=0, maximum_bytes=256 * 1024 * 1024):
        self.path = str(path)
        self.max_packets = int(max_packets)
        self.maximum_bytes = int(maximum_bytes)
        self.offset = 0
        self.endian = None
        self.scale = None
        self.snaplen = None
        self.link_type = None
        self.seen = 0
        self.beacons_seen = 0
        self.synthetic_test_beacons_seen = 0
        self.remote_id_packs_seen = 0
        self._device = None
        self._inode = None

    @property
    def finished(self):
        return bool(self.max_packets and self.seen >= self.max_packets)

    def poll(self):
        """Yield complete Remote ID packs available so far, without blocking."""
        if not os.path.isfile(self.path):
            return []
        result = []
        with open(self.path, 'rb') as fh:
            stat = os.fstat(fh.fileno())
            if stat.st_size > self.maximum_bytes:
                raise RuntimeError('Wi-Fi PCAP exceeded %d MiB safety limit' %
                                   (self.maximum_bytes // (1024 * 1024)))
            if self._inode is not None and (stat.st_dev, stat.st_ino) != (self._device, self._inode):
                raise RuntimeError('Wi-Fi capture was unexpectedly replaced during capture')
            self._device, self._inode = stat.st_dev, stat.st_ino
            if stat.st_size < self.offset:
                raise RuntimeError('Wi-Fi PCAP unexpectedly shrank during capture')
            if self.endian is None:
                if stat.st_size < 24:
                    return []
                header = fh.read(24)
                if header[:4] not in PCAP_MAGIC:
                    raise RuntimeError('Airodump output is not classic PCAP (magic %s)' %
                                       header[:4].hex())
                self.endian, self.scale = PCAP_MAGIC[header[:4]]
                major, minor, _tz, _sigfig, self.snaplen, self.link_type = struct.unpack(
                    self.endian + 'HHIIII', header[4:])
                if major != 2 or self.link_type not in SUPPORTED_LINK_TYPES:
                    raise RuntimeError('Airodump PCAP link type %s is unsupported (requires 802.11 or radiotap)' %
                                       self.link_type)
                if not (1 <= self.snaplen <= MAX_FRAME):
                    raise RuntimeError('Invalid Wi-Fi capture snap length')
                self.offset = 24
            while stat.st_size - self.offset >= 16 and not self.finished:
                fh.seek(self.offset)
                packet_header = fh.read(16)
                seconds, fraction, length, _original = struct.unpack(self.endian + 'IIII', packet_header)
                if length > self.snaplen or length > MAX_FRAME:
                    raise RuntimeError('Captured Wi-Fi frame exceeds supported size')
                if stat.st_size - self.offset < 16 + length:
                    break
                frame = fh.read(length)
                self.offset += 16 + length
                self.seen += 1
                # Diagnostics only: count the Beacons visible to Airodump, even
                # if none carries a valid OpenDroneID vendor IE. No extra capture.
                beacon, is_test = _inspect_beacon(frame, self.link_type)
                self.beacons_seen += int(beacon)
                self.synthetic_test_beacons_seen += int(is_test)
                packs = list(extract_wifi_beacons(frame, self.link_type))
                self.remote_id_packs_seen += len(packs)
                ts = _timestamp(seconds + fraction / self.scale)
                result.extend((ts, mac, pack) for mac, pack in packs)
        return result
