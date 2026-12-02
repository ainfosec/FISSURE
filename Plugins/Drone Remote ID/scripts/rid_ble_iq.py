"""Synthetic Bluetooth LE 1M legacy advertising IQ test stimulus.

The frames contain a marked OpenDroneID Basic ID.  No device is accessed here.
Packet format follows Bluetooth LE and OpenDroneID Core C definitions.  Radio
interoperability still requires an independent hardware receiver validation.
"""
import hashlib
import json
import math
import struct
from pathlib import Path

import numpy as np

from rid_odid_location import location_message

FREQUENCIES_HZ = {37: 2402000000, 38: 2426000000, 39: 2480000000}
SYMBOL_RATE = 1000000
SAMPLES_PER_SYMBOL = 4
SAMPLE_RATE_HZ = SYMBOL_RATE * SAMPLES_PER_SYMBOL
MAX_FILE_BYTES = 64 * 1024 * 1024
# Static random advertiser address: transmission byte order. The high two
# bits in the most-significant address byte are 1 as required for static random.
TEST_ADVA = bytes.fromhex('021435789ac6')
ACCESS_ADDRESS_ON_AIR = bytes.fromhex('d6be898e')


def bits_lsb(data):
    return [((octet >> bit) & 1) for octet in data for bit in range(8)]


def bytes_lsb(bits):
    if len(bits) % 8:
        raise ValueError('Bit count must be byte aligned')
    return bytes(sum((int(bits[i + bit]) & 1) << bit for bit in range(8))
                 for i in range(0, len(bits), 8))


def reverse24(value):
    return int(format(value & 0xffffff, '024b')[::-1], 2)


def crc24_ble(data):
    """CRC-24/BLE (RevEng check 0xC25A56 for ASCII 123456789)."""
    crc = 0x555555
    for bit in bits_lsb(data):
        feedback = ((crc >> 23) & 1) ^ bit
        crc = (crc << 1) & 0xffffff
        if feedback:
            crc ^= 0x00065b
    return reverse24(crc).to_bytes(3, 'little')


def whiten_bytes(data, channel):
    """LE 7-bit whitening LFSR; matches Bluetooth Core whitening test vectors."""
    if channel not in FREQUENCIES_HZ:
        raise ValueError('BLE advertising channel must be 37, 38 or 39')
    state = 0x40 | channel
    output = []
    for bit in bits_lsb(data):
        mask = state & 1
        output.append(bit ^ mask)
        state >>= 1
        if mask:
            state ^= 0x44
    return bytes_lsb(output)


def basic_id_message(uas_id):
    """25-byte OpenDroneID protocol v2 Basic ID, serial-type, multirotor."""
    name = str(uas_id).strip().encode('ascii', errors='strict')
    if not 1 <= len(name) <= 20 or not name.startswith(b'SIM'):
        raise ValueError('Use a 1-20 byte ASCII synthetic ID starting with SIM')
    return bytes([0x02, 0x12]) + name.ljust(20, b'\x00') + (b'\x00' * 3)



def legacy_advertisement(uas_id, channel=38, counter=0, message=None):
    """Build one complete BLE 1M packet, optionally carrying Location/Vector."""
    message = basic_id_message(uas_id) if message is None else bytes(message)
    if len(message) != 25 or message[0] not in (0x02, 0x12):
        raise ValueError('Expected a 25-byte OpenDroneID Basic ID or Location message')
    ad_structure = bytes([0x1e, 0x16, 0xfa, 0xff, 0x0d, counter & 255]) + message
    assert len(ad_structure) == 31
    payload = TEST_ADVA + ad_structure
    # ADV_NONCONN_IND, static random address, same MAC associates Location to Basic ID.
    pdu = bytes([0x42, len(payload)]) + payload
    assert len(payload) == 37
    crc = crc24_ble(pdu)
    whitened = whiten_bytes(pdu + crc, channel)
    return bytes.fromhex('aa') + ACCESS_ADDRESS_ON_AIR + whitened


def inspect_advertisement(packet, channel):
    """Validate on-air CRC and unpack Basic ID or Location/Vector."""
    if packet[:5] != bytes.fromhex('aad6be898e'):
        raise ValueError('LE advertising preamble/access address mismatch')
    clear = whiten_bytes(packet[5:], channel)
    pdu, crc = clear[:-3], clear[-3:]
    if len(pdu) != 39 or pdu[:2] != b'\x42\x25' or crc != crc24_ble(pdu):
        raise ValueError('BLE PDU, length, or CRC invalid')
    if pdu[2:8] != TEST_ADVA or pdu[8:13] != bytes.fromhex('1e16faff0d'):
        raise ValueError('Unexpected advertisement payload')
    msg = pdu[14:39]
    if len(msg) != 25:
        raise ValueError('Invalid OpenDroneID message length')
    result = {'crc_ok': True, 'channel': channel, 'raw_message_hex': msg.hex()}
    if msg[:2] == b'\x02\x12':
        result.update({'id': msg[2:22].rstrip(b'\x00').decode('ascii'),
                       'message_type': 'basic_id'})
    elif msg[0] == 0x12:
        latitude, longitude = struct.unpack_from('<ii', msg, 5)
        altitude = struct.unpack_from('<H', msg, 15)[0]
        result.update({'message_type': 'location', 'latitude': latitude / 1e7,
                       'longitude': longitude / 1e7,
                       'altitude_m': altitude * .5 - 1000,
                       'heading_deg': msg[2] + (180 if msg[1] & 2 else 0),
                       'speed_mps': (msg[3] * .75 + 63.75) if msg[1] & 1 else msg[3] * .25,
                       'vertical_speed_mps': struct.unpack_from('<b', msg, 4)[0] * .5})
    else:
        raise ValueError('Not a Basic ID or Location/Vector Remote ID message')
    return result


def gfsk_iq(packet, samples_per_symbol=4, bt=0.5, modulation_index=0.5):
    """Continuous-phase Gaussian FSK with 1 Msymbol/s and nominal h=.5."""
    if samples_per_symbol != 4 or bt != 0.5 or modulation_index != 0.5:
        raise ValueError('Current test waveform fixes BLE 1M GFSK parameters')
    data = np.asarray(bits_lsb(packet), dtype=np.float64) * 2 - 1
    # Gaussian pulse shape with BT=0.5, discrete-time unit-area filter.
    sps = samples_per_symbol
    sigma = (math.sqrt(math.log(2.0)) / (2.0 * math.pi * bt)) * sps
    ticks = np.arange(-4 * sps, 4 * sps + 1, dtype=np.float64)
    taps = np.exp(-0.5 * (ticks / sigma) ** 2)
    taps /= taps.sum()
    upsampled = np.repeat(data, sps)
    shaped = np.convolve(upsampled, taps, mode='same')
    phase = np.cumsum((math.pi * modulation_index / sps) * shaped)
    # BLE GFSK is constant-envelope. Generate peak-normalized 0 dBFS complex IQ;
    # RF output amplitude is configured by the transmit hardware, not reduced here.
    iq = np.exp(1j * phase).astype(np.complex64)
    return iq


def generate(path, manifest_path, uas_id='SIM-FISSURE-01', channel=38,
             frames=4, gap_ms=25, include_location=False, latitude=40.722,
             longitude=-74.020, altitude_m=35.0, speed_mps=4.0, heading_deg=90.0):
    """Generate bounded synthetic cf32 IQ; optional Basic ID/Location alternation."""
    channel, frames, gap_ms = int(channel), int(frames), int(gap_ms)
    if channel not in FREQUENCIES_HZ or not 1 <= frames <= 20 or not 5 <= gap_ms <= 100:
        raise ValueError('Unsupported channel, frame count, or inter-frame gap')
    if include_location and frames < 2:
        raise ValueError('Location TX requires at least two frames (Basic ID + Location)')
    basic = basic_id_message(uas_id)
    location = (location_message(latitude, longitude, altitude_m, speed_mps, heading_deg)
                if include_location else None)
    messages = [basic, location] if include_location else [basic]
    packets = [legacy_advertisement(uas_id, channel, 0, msg) for msg in messages]
    validations = [inspect_advertisement(packet, channel) for packet in packets]
    waveforms = [gfsk_iq(packet) for packet in packets]
    assert all(len(waveform) == len(waveforms[0]) for waveform in waveforms)
    packet_samples = len(waveforms[0])
    gap_samples = int(gap_ms * SAMPLE_RATE_HZ / 1000)
    samples = frames * packet_samples + (frames - 1) * gap_samples
    if samples * 8 > MAX_FILE_BYTES:
        raise ValueError('Generated IQ exceeds safe 64 MiB limit')
    path, manifest_path = Path(path), Path(manifest_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    silence = np.zeros(min(gap_samples, 65536), np.complex64)
    annotations = []
    with path.open('wb') as fh:
        for index in range(frames):
            msgidx = index % len(messages)
            fh.write(waveforms[msgidx].tobytes())
            annotations.append({'core:sample_start': index * (packet_samples + gap_samples),
                                'core:sample_count': packet_samples,
                                'core:label': 'SYNTHETIC BLE OpenDroneID %s' % (
                                    'Location/Vector' if msgidx else 'Basic ID')})
            if index < frames - 1:
                remain = gap_samples
                while remain:
                    count = min(remain, len(silence))
                    fh.write(silence[:count].tobytes())
                    remain -= count
    digest = hashlib.sha256()
    with path.open('rb') as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b''):
            digest.update(chunk)
    sha256 = digest.hexdigest()
    sigmf_path = path.with_suffix('.sigmf-meta')
    sigmf = {'global': {'core:datatype': 'cf32_le', 'core:sample_rate': SAMPLE_RATE_HZ,
                       'core:dataset': path.name,
                       'core:version': '1.2.0',
                       'core:description': 'SYNTHETIC BLE 1M OpenDroneID Basic ID%s lab stimulus' % (
                           ' + Location/Vector' if include_location else ''),
                       'core:hw': 'software-only synthetic test, never received from RF'},
             'captures': [{'core:sample_start': 0, 'core:frequency': FREQUENCIES_HZ[channel]}],
             'annotations': annotations}
    sigmf_path.write_text(json.dumps(sigmf, indent=2), encoding='utf-8')
    manifest = {'schema': 'fissure.drone_remote_id.ble_iq_stimulus.v1', 'simulated': True,
                'rf_transmitted': False, 'rf_received': False,
                'transport': 'ble_4_legacy', 'ble_channel': channel,
                'center_frequency_hz': FREQUENCIES_HZ[channel],
                'sample_rate_hz': SAMPLE_RATE_HZ, 'format': 'cf32_le',
                'frame_count': frames, 'gap_ms': gap_ms, 'iq_samples': samples,
                'iq_bytes': samples * 8, 'sha256': sha256,
                'uas_id': str(uas_id), 'message_hex': basic.hex(),
                'on_air_packet_hex': packets[0].hex(), 'packet_validation': validations[0],
                'include_location': bool(include_location),
                'message_counts': {'basic_id': frames if not include_location else (frames + 1) // 2,
                                   'location': frames // 2 if include_location else 0},
                'location_message_hex': location.hex() if location else None,
                'location_on_air_packet_hex': packets[1].hex() if location else None,
                'location_packet_validation': validations[1] if location else None,
                'location_is_static_synthetic_self_report': bool(include_location),
                'note': 'Offline synthetic BLE packets; hardware interoperability must be independently tested.'}
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding='utf-8')
    return manifest, sigmf_path
