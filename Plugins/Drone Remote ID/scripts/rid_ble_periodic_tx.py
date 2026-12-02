"""Create bounded periodic BLE 1M Basic ID and optional Location/Vector IQ.

The existing GNU Radio file source repeats a cycle containing one Basic ID
and optionally one Location frame, with silence for the rest of the cycle.
"""
import hashlib
import json
from pathlib import Path

from rid_ble_iq import generate, SAMPLE_RATE_HZ


def generate_periodic(path, manifest_path, uas_id='SIM-FISSURE-01', channel=38,
                      interval_ms=1000, include_location=False, latitude=40.722,
                      longitude=-74.020, altitude_m=35.0, speed_mps=4.0, heading_deg=90.0):
    interval_ms = int(interval_ms)
    if not 500 <= interval_ms <= 2000:
        raise ValueError('TX repeat interval must be 500..2000 ms')
    path, manifest_path = Path(path), Path(manifest_path)
    manifest, sigmf_path = generate(path, manifest_path, uas_id, channel,
                                    2 if include_location else 1, 25,
                                    include_location, latitude, longitude, altitude_m,
                                    speed_mps, heading_deg)
    packet_samples = path.stat().st_size // 8
    cycle_samples = int(SAMPLE_RATE_HZ * interval_ms / 1000)
    if cycle_samples <= packet_samples or cycle_samples * 8 > 64 * 1024 * 1024:
        raise ValueError('TX cycle is invalid or exceeds bounded file size')
    metadata = json.loads(sigmf_path.read_text())
    active_samples = sum(item['core:sample_count'] for item in metadata['annotations'])
    # Write in bounded chunks instead of allocating 32-64 MB of zeros at once.
    remaining = cycle_samples - packet_samples
    zero_chunk = b'\x00' * (8 * 32768)
    with path.open('ab') as fh:
        while remaining:
            n = min(remaining, 32768)
            fh.write(zero_chunk[:n * 8])
            remaining -= n
    sha = hashlib.sha256()
    with path.open('rb') as fh:
        for part in iter(lambda: fh.read(1024 * 1024), b''):
            sha.update(part)
    manifest.update({'iq_samples': cycle_samples, 'iq_bytes': cycle_samples * 8,
                     'sha256': sha.hexdigest(),
                     'transmit_repeat_interval_ms': interval_ms,
                     'advertising_packets_per_cycle': 2 if include_location else 1,
                     'active_iq_samples_per_cycle': active_samples,
                     'zero_iq_samples_per_cycle': cycle_samples - active_samples,
                     'packet_duration_us': round(1e6 * (active_samples // (2 if include_location else 1)) / SAMPLE_RATE_HZ, 3),
                     'zero_iq_duration_ms': round(1000 * (cycle_samples - active_samples) / SAMPLE_RATE_HZ, 3),
                     'nominal_basic_id_packets_per_second': round(1000 / interval_ms, 3),
                     'nominal_location_packets_per_second': round(1000 / interval_ms, 3) if include_location else 0,
                     'cycle_is_repeated_by_tx_file_source': True,
                     'note': 'Synthetic lab waveform; repeating cycle has one Basic ID%s; radio interoperability must be independently tested.' % (
                         ' and one Location/Vector' if include_location else '')})
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + '\n')
    metadata['global']['core:description'] += '; %d frames per %d ms repeated TX cycle' % (
        2 if include_location else 1, interval_ms)
    sigmf_path.write_text(json.dumps(metadata, indent=2) + '\n')
    return manifest, sigmf_path
