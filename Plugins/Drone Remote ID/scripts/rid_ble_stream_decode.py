"""Bounded, incremental BLE 1M legacy advertising decoder for live SDR samples.

Receives transient NumPy complex64 arrays; never opens an IQ file.  Only a
CRC-valid advertising packet carrying supported OpenDroneID v2 Basic ID or
Location/Vector generates an event.
The receiver is fixed to one BLE primary advertising channel (37/38/39).
"""
from collections import deque
import struct

import numpy as np

from rid_ble_iq import FREQUENCIES_HZ, bits_lsb, bytes_lsb, crc24_ble, whiten_bytes
from rid_ble_iq_decode import SYNC_BITS, SPS, find_energy_regions

SYNC = SYNC_BITS * 2 - 1
MAX_REGION_SAMPLES = 6000
OVERLAP_SAMPLES = 4096


def decode_advertisement(packet, channel):
    """Validate a legacy advertising CRC, then extract Basic ID or Location/Vector from Service Data.

    This does not handle BLE 5 coded/extended advertising or generic 802.11 RID.
    """
    if packet[:5] != bytes.fromhex('aad6be898e') or len(packet) < 16:
        return None
    clear = whiten_bytes(packet[5:], channel)
    if len(clear) < 5:
        return None
    payload_length = clear[1] & 0x3f
    if not 6 <= payload_length <= 37:
        return None
    needed = 2 + payload_length + 3
    if len(clear) < needed:
        return None
    pdu, crc = clear[:2 + payload_length], clear[2 + payload_length:needed]
    if crc != crc24_ble(pdu):
        return None
    pdu_type = pdu[0] & 0x0f
    if pdu_type not in (0x00, 0x02, 0x06):  # ADV_IND, ADV_NONCONN_IND, ADV_SCAN_IND
        return None
    adv_address = pdu[2:8]
    data = pdu[8:]
    pos = 0
    while pos < len(data):
        length = data[pos]
        if not length or pos + 1 + length > len(data):
            break
        ad_type = data[pos + 1]
        record = data[pos + 2:pos + 1 + length]
        if ad_type == 0x16 and len(record) >= 27 and record[:2] == bytes.fromhex('faff'):
            service = record[2:]
            # A legacy advertisement carries one 25-byte message at the end
            # of the service data (optionally preceded by app code/counter).
            # Do not scan inside a location payload for accidental ID headers.
            if len(service) not in (25, 26, 27):
                pos += length + 1
                continue
            if len(service) == 27 and service[0] != 0x0d:
                pos += length + 1
                continue
            msg = service[-25:]
            common = {'crc_ok': True, 'channel': int(channel),
                      'raw_message_hex': msg.hex(),
                      'advertiser_mac': ':'.join('%02x' % b for b in adv_address[::-1]),
                      'advertiser_address_type': 'random' if pdu[0] & 0x40 else 'public'}
            if msg[:2] == b'\x02\x12':
                raw_id = msg[2:22].rstrip(b'\x00')
                try:
                    uas_id = raw_id.decode('ascii', errors='strict')
                except UnicodeError:
                    uas_id = ''
                if uas_id and uas_id.isprintable():
                    return dict(common, id=uas_id, message_type='basic_id')
            elif msg[0] == 0x12:
                lat, lon = struct.unpack_from('<ii', msg, 5)
                altitude = struct.unpack_from('<H', msg, 15)[0]
                latitude, longitude = lat / 1e7, lon / 1e7
                valid = (-90 <= latitude <= 90 and -180 <= longitude <= 180
                         and (lat != 0 or lon != 0))
                heading = msg[2] + (180 if msg[1] & 2 else 0)
                speed = (msg[3] * .75 + 63.75) if msg[1] & 1 else msg[3] * .25
                vertical = struct.unpack_from('<b', msg, 4)[0] * .5
                return dict(common, message_type='location', position_valid=valid,
                            latitude=latitude if valid else None,
                            longitude=longitude if valid else None,
                            altitude_m=altitude * .5 - 1000 if altitude else None,
                            heading_deg=heading if msg[2] <= 180 and heading < 360 else None,
                            speed_mps=speed if speed <= 254.25 else None,
                            vertical_speed_mps=vertical if abs(vertical) <= 63 else None)
        pos += length + 1
    return None


def decode_burst(samples, channel):
    """Recover candidate BLE packets from an isolated energy region (no file IO)."""
    if channel not in FREQUENCIES_HZ or len(samples) < 16 * SPS:
        return None
    delta = np.angle(samples[1:] * np.conj(samples[:-1])).astype(np.float32)
    for shift in range(SPS):
        length = ((len(delta) - shift) // SPS) * SPS
        if length < 80 * SPS:
            continue
        means = delta[shift:shift + length].reshape(-1, SPS).mean(axis=1)
        center = .5 * (np.percentile(means, 30) + np.percentile(means, 70))
        bits = (means > center).astype(np.int8)
        scores = np.correlate(bits * 2 - 1, SYNC, 'valid')
        for loc in np.flatnonzero(scores >= 36):
            index = int(loc)
            # Maximum legacy payload is 37 bytes. Try the exact length later.
            if index + 7 * 8 > len(bits):
                continue
            remaining = min(len(bits) - index, 47 * 8)
            remaining -= remaining % 8
            raw = bytes_lsb(bits[index:index + remaining])
            decoded = decode_advertisement(raw, channel)
            if decoded:
                decoded.update({'sync_matched_bits': int((int(scores[index]) + 40) // 2),
                                'sample_phase': shift})
                return decoded
    return None


class StreamingBLEDecoder:
    """Small-memory, chunk-by-chunk detector with boundary overlap and dedupe."""
    def __init__(self, channel=38):
        if int(channel) not in FREQUENCIES_HZ:
            raise ValueError('Unsupported BLE channel')
        self.channel = int(channel)
        self.tail = np.empty(0, dtype=np.complex64)
        self.total_samples = 0
        self.candidates = 0
        self.valid_packets = 0
        self.recent_offsets = deque(maxlen=256)

    def reset_boundary(self):
        """Drop overlap when a bounded hardware queue loses samples."""
        self.tail = np.empty(0, dtype=np.complex64)

    def feed(self, samples):
        chunk = np.asarray(samples, dtype=np.complex64).reshape(-1)
        if not len(chunk):
            return []
        base_offset = self.total_samples - len(self.tail)
        combined = np.concatenate((self.tail, chunk)) if len(self.tail) else chunk
        self.total_samples += len(chunk)
        output = []
        for left, right in find_energy_regions(combined):
            # Keep unfinished bursts in the overlap until their final samples arrive.
            if right >= len(combined) - 48:
                continue
            position = base_offset + left
            if any(abs(position - prior) <= 512 for prior in self.recent_offsets):
                continue
            self.recent_offsets.append(position)
            self.candidates += 1
            # Avoid decoding long carrier/noise regions as enormous bitstrings.
            if right - left > MAX_REGION_SAMPLES:
                continue
            segment = combined[max(0, left - 96):min(len(combined), right + 96)]
            decoded = decode_burst(segment, self.channel)
            if decoded is not None:
                decoded['approximate_sample_start'] = int(position)
                output.append(decoded)
                self.valid_packets += 1
        self.tail = np.array(combined[-OVERLAP_SAMPLES:], copy=True)
        return output
