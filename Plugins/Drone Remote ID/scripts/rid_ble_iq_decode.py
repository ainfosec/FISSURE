"""Offline, independent BLE 1M packet recovery from captured complex64 IQ.

This is an intentionally constrained laboratory decoder for short B210 loopback
captures of legacy advertising. It does not claim general-purpose BLE scanning,
extended advertising support, RF geolocation, or OTA interoperability.
"""
import argparse
import hashlib
import json
from pathlib import Path

import numpy as np

from rid_ble_iq import (SAMPLE_RATE_HZ, FREQUENCIES_HZ, bits_lsb,
                        bytes_lsb, inspect_advertisement)

SYNC_BITS = np.asarray(bits_lsb(bytes.fromhex('aad6be898e')), dtype=np.int8)
PACKET_BITS = 47 * 8
SPS = 4
WINDOW_SAMPLES = 262144
OVERLAP = 4096


def sha256_file(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def find_energy_regions(samples, baseline_factor=6.0):
    """Identify candidate RF impulses; require ~200 samples of elevated power."""
    if len(samples) < 800:
        return []
    power = np.abs(samples).astype(np.float64) ** 2
    baseline = max(float(np.median(power)), 1e-12)
    # Smooth across 16 samples, suppressing individual USB/noise spikes.
    prefix = np.concatenate(([0.], np.cumsum(power)))
    moving = (prefix[16:] - prefix[:-16]) / 16.0
    active = np.flatnonzero(moving > baseline * baseline_factor)
    if not len(active):
        return []
    splits = np.flatnonzero(np.diff(active) > 32) + 1
    regions = []
    for part in np.split(active, splits):
        left, right = int(part[0]), int(part[-1] + 16)
        if right - left >= 200:
            regions.append((max(0, left-64), min(len(samples), right+64)))
    return regions


def try_decode_burst(samples, channel):
    """Search 4 symbol phases and every bit alignment; verify BLE CRC independently."""
    if channel not in FREQUENCIES_HZ or len(samples) < PACKET_BITS * SPS:
        return None
    phase_delta = np.angle(samples[1:] * np.conj(samples[:-1])).astype(np.float32)
    # For each 4-sample symbol alignment, search the full 40-bit BLE sync.
    # Bit scores are differential phases; a DC offset estimates receiver CFO.
    for shift in range(SPS):
        usable = ((len(phase_delta) - shift) // SPS) * SPS
        if usable < PACKET_BITS * SPS:
            continue
        mean_delta = phase_delta[shift:shift+usable].reshape(-1, SPS).mean(axis=1)
        center = 0.5 * (np.percentile(mean_delta, 30) + np.percentile(mean_delta, 70))
        bits = (mean_delta > center).astype(np.int8)
        if len(bits) < PACKET_BITS:
            continue
        sync_scores = np.correlate(bits * 2 - 1, SYNC_BITS * 2 - 1, mode='valid')
        # Permit a small number of synchronization errors in noisy captures.
        for index in np.flatnonzero(sync_scores >= 34):
            index = int(index)
            if index + PACKET_BITS > len(bits):
                continue
            raw_packet = bytes_lsb(bits[index:index+PACKET_BITS])
            try:
                decoded = inspect_advertisement(raw_packet, channel)
            except (ValueError, UnicodeError):
                continue
            decoded['bit_offset'] = index
            decoded['sample_phase'] = shift
            decoded['sync_matched_bits'] = int((int(sync_scores[index]) + 40) // 2)
            return decoded
    return None


def analyze_iq(path, channel=38, sample_rate=SAMPLE_RATE_HZ, max_packets=100):
    path = Path(path)
    if channel not in FREQUENCIES_HZ or int(sample_rate) != SAMPLE_RATE_HZ:
        raise ValueError('Lab decoder supports BLE 1M channels 37-39 at exactly 4 MS/s')
    if not path.is_file() or path.stat().st_size % 8:
        raise ValueError('Capture is missing or not interleaved cf32 IQ')
    if not 1 <= int(max_packets) <= 1000:
        raise ValueError('Invalid packet limit')
    size = path.stat().st_size // 8
    if size < 1504:
        raise ValueError('RF capture is too short for one BLE 1M advertisement')
    iq = np.memmap(str(path), dtype=np.complex64, mode='r')
    result = {'schema': 'fissure.rid.b210_ble_rx_decode.v1', 'capture_iq_path': str(path),
              'capture_sha256': sha256_file(path), 'sample_rate_hz': int(sample_rate),
              'ble_channel': int(channel), 'rf_frequency_hz': FREQUENCIES_HZ[channel],
              'capture_samples': int(size), 'candidate_bursts': 0,
              'crc_valid_packets': 0, 'decoded': [], 'decoder': 'ble1m_legacy_lab',
              'source': 'captured_iq_not_source_stimulus'}
    seen_offsets = set()
    begin = 0
    while begin < size and result['crc_valid_packets'] < max_packets:
        end = min(begin + WINDOW_SAMPLES, size)
        left = max(0, begin - OVERLAP)
        right = min(size, end + OVERLAP)
        segment = np.asarray(iq[left:right])
        for start, stop in find_energy_regions(segment):
            absolute = left + start
            # Remove duplicate regions from chunk overlaps, preserving repeated packets.
            if any(abs(absolute - existing) < 300 for existing in seen_offsets):
                continue
            seen_offsets.add(absolute)
            result['candidate_bursts'] += 1
            if len(seen_offsets) > 10000:
                break
            # Region may not contain enough IQ if near a chunk boundary; extend.
            high = min(size, max(left+stop+128, absolute + 2000))
            low = max(0, absolute - 32)
            decoded = try_decode_burst(np.asarray(iq[low:high]), channel)
            if decoded is None:
                continue
            decoded['approximate_sample_start'] = int(absolute)
            result['decoded'].append(decoded)
            result['crc_valid_packets'] += 1
            if result['crc_valid_packets'] >= max_packets:
                break
        begin = end
    result['unique_ids'] = sorted(set(item['id'] for item in result['decoded']))
    result['status'] = 'crc_valid' if result['crc_valid_packets'] else 'no_crc_valid_packet'
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--input', required=True)
    parser.add_argument('--output', required=True)
    parser.add_argument('--channel', type=int, default=38)
    parser.add_argument('--max-packets', type=int, default=100)
    args = parser.parse_args()
    report = analyze_iq(args.input, args.channel, max_packets=args.max_packets)
    Path(args.output).write_text(json.dumps(report, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    print('BLE lab IQ: %d candidate bursts, %d CRC-valid packets' % (
        report['candidate_bursts'], report['crc_valid_packets']), flush=True)


if __name__ == '__main__':
    main()
