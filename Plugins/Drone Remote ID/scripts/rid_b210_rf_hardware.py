#!/usr/bin/env python3
"""Finite, conducted-only B210 BLE 1M IQ TX/RX laboratory loopback.

Requires TX/RX -> suitable external attenuator -> RX2; NO ANTENNAS.
This code cannot inspect the physical RF power budget or prove the connection.
GNU Radio/UHD are imported only when a hardware test is explicitly invoked.
"""
import argparse
import json
import math
import signal
import sys
import tempfile
import time
from pathlib import Path

from rid_ble_iq import FREQUENCIES_HZ, SAMPLE_RATE_HZ
from rid_rf_metrics import iq_stats

MAX_RECEIVE_BYTES = 128 * 1024 * 1024


def validate_settings(iq_path, channel, tx_gain, rx_gain, device_args='type=b200'):
    if int(channel) not in FREQUENCIES_HZ:
        raise ValueError('B210 BLE 1M loopback supports advertising channels 37, 38 or 39')
    if any(x in str(device_args) for x in ('\n', '\r', '\x00')):
        raise ValueError('Invalid UHD device arguments')
    tx_gain, rx_gain = float(tx_gain), float(rx_gain)
    if not (math.isfinite(tx_gain) and 0 <= tx_gain <= 60 and
            math.isfinite(rx_gain) and 0 <= rx_gain <= 60):
        raise ValueError('B210 TX/RX gains must be finite in the 0-60 dB test range')
    iq_path = Path(iq_path).expanduser().resolve()
    if not iq_path.is_file() or not 4096 <= iq_path.stat().st_size <= 64 * 1024 * 1024:
        raise ValueError('Missing or invalid bounded BLE IQ stimulus')
    if iq_path.stat().st_size % 8:
        raise ValueError('Expected interleaved 32-bit complex IQ samples')
    return iq_path


def probe():
    from gnuradio import gr, blocks, uhd
    if not callable(getattr(uhd, 'usrp_source', None)) or not callable(getattr(uhd, 'usrp_sink', None)):
        raise RuntimeError('GNU Radio UHD Source/Sink unavailable')
    return gr, blocks, uhd


def write_padding(destination, sample_count):
    buffer = b'\x00' * (65536 * 8)
    remaining = sample_count * 8
    while remaining:
        size = min(remaining, len(buffer))
        destination.write(buffer[:size])
        remaining -= size


def prepare_tx_file(source, dest, lead_s=1.0, tail_s=0.35):
    lead = int(round(lead_s * SAMPLE_RATE_HZ))
    tail = int(round(tail_s * SAMPLE_RATE_HZ))
    with Path(dest).open('wb') as out:
        write_padding(out, lead)
        with Path(source).open('rb') as src:
            for chunk in iter(lambda: src.read(1024 * 1024), b''):
                out.write(chunk)
        write_padding(out, tail)
    return lead, tail, Path(dest).stat().st_size // 8


def make_top_block(tx_file, rx_file, capture_samples, channel, device_args, tx_gain, rx_gain, runtime):
    gr, blocks, uhd = runtime
    stream_args = uhd.stream_args(cpu_format='fc32', channels=[0])
    tx = uhd.usrp_sink(device_args, stream_args)
    rx = uhd.usrp_source(device_args, stream_args)
    tx.set_samp_rate(SAMPLE_RATE_HZ)
    rx.set_samp_rate(SAMPLE_RATE_HZ)
    if abs(float(tx.get_samp_rate()) - SAMPLE_RATE_HZ) > 1 or abs(float(rx.get_samp_rate()) - SAMPLE_RATE_HZ) > 1:
        raise RuntimeError('B210 did not accept requested 4 MS/s rate')
    rf_frequency = FREQUENCIES_HZ[channel]
    tx.set_center_freq(rf_frequency, 0)
    rx.set_center_freq(rf_frequency, 0)
    tx.set_gain(float(tx_gain), 0)
    rx.set_gain(float(rx_gain), 0)
    tx.set_antenna('TX/RX', 0)
    rx.set_antenna('RX2', 0)
    source = blocks.file_source(gr.sizeof_gr_complex, str(tx_file), False)
    limited = blocks.head(gr.sizeof_gr_complex, int(capture_samples))
    sink = blocks.file_sink(gr.sizeof_gr_complex, str(rx_file), False)
    graph = gr.top_block('FISSURE Drone Remote ID conducted B210 BLE TX/RX')
    graph.connect((source, 0), (tx, 0))
    graph.connect((rx, 0), (limited, 0), (sink, 0))
    return graph, sink


def run(iq_path, output, manifest, channel=38, device_args='type=b200', tx_gain=50, rx_gain=55):
    iq_path = validate_settings(iq_path, channel, tx_gain, rx_gain, device_args)
    runtime = probe()  # GNU Radio dependency check before opening hardware.
    output, manifest = Path(output).expanduser().resolve(), Path(manifest).expanduser().resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    manifest.parent.mkdir(parents=True, exist_ok=True)
    tmp_output = output.with_suffix(output.suffix + '.partial')
    for path in (tmp_output, output, manifest):
        path.unlink(missing_ok=True)
    graph = sink = None
    started = False
    previous = None
    with tempfile.TemporaryDirectory(prefix='fissure_rid_b210_') as tmpdir:
        tx_padded = Path(tmpdir) / 'tx_padded.cf32'
        lead, tail, tx_samples = prepare_tx_file(iq_path, tx_padded)
        capture_samples = tx_samples + int(0.4 * SAMPLE_RATE_HZ)
        if capture_samples * 8 > MAX_RECEIVE_BYTES:
            raise ValueError('Requested BLE RF RX capture exceeds 128 MiB cap')
        print('Remote ID B210: conducted TX/RX -> attenuator -> RX2, NO ANTENNAS', flush=True)
        try:
            graph, sink = make_top_block(tx_padded, tmp_output, capture_samples,
                                         int(channel), str(device_args), tx_gain, rx_gain, runtime)
            def shutdown(signum, frame):
                if started:
                    graph.stop()
                raise KeyboardInterrupt('B210 loopback interrupted')
            previous = signal.signal(signal.SIGTERM, shutdown)
            begin = time.monotonic()
            graph.start()
            started = True
            # Always stop the finite test. A UHD RX source may be unbounded even
            # when a finite TX file reaches EOF.
            time.sleep((tx_samples / SAMPLE_RATE_HZ) + 0.9)
            graph.stop()
            graph.wait()
            elapsed = time.monotonic() - begin
        finally:
            if previous is not None:
                signal.signal(signal.SIGTERM, previous)
            if graph is not None and started:
                graph.stop()
                graph.wait()
            if sink is not None:
                try:
                    sink.close()
                except Exception:
                    pass
        if not tmp_output.is_file() or tmp_output.stat().st_size < 4096 or tmp_output.stat().st_size % 8:
            raise RuntimeError('UHD did not write valid RX complex64 IQ')
        tmp_output.replace(output)
        details = {'schema': 'fissure.rid.b210_rf_capture.v1',
                   'rf_transmitted': True, 'rf_received_iq': True,
                   'rf_link': 'conducted_cabled_attenuated_test',
                   'physical_attenuation_verified_by_software': False,
                   'radio': 'USRP B210', 'tx_port': 'TX/RX', 'rx_port': 'RX2',
                   'sample_rate_hz': SAMPLE_RATE_HZ, 'ble_channel': int(channel),
                   'center_frequency_hz': FREQUENCIES_HZ[int(channel)],
                   'device_args': str(device_args), 'tx_gain_db': float(tx_gain),
                   'rx_gain_db': float(rx_gain), 'baseband_scale': 1.0,
                   'tx_lead_samples': lead, 'tx_tail_samples': tail,
                   'tx_samples': tx_samples, 'rx_samples': output.stat().st_size // 8,
                   'rx_bytes': output.stat().st_size, 'elapsed_s': elapsed,
                   'iq_stats': iq_stats(output)}
        manifest.write_text(json.dumps(details, indent=2, sort_keys=True) + '\n', encoding='utf-8')
        print('B210 RX capture complete: %d bytes' % details['rx_bytes'], flush=True)
        return details


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--probe', action='store_true', help='Dependency check only, never opens SDR')
    parser.add_argument('--input')
    parser.add_argument('--output')
    parser.add_argument('--manifest')
    parser.add_argument('--channel', type=int, default=38)
    parser.add_argument('--device-args', default='type=b200')
    parser.add_argument('--tx-gain', type=float, default=30)
    parser.add_argument('--rx-gain', type=float, default=35)
    args = parser.parse_args()
    if args.probe:
        probe()
        print('GNU Radio UHD TX/RX Python blocks available (no hardware opened)')
        return
    if not (args.input and args.output and args.manifest):
        parser.error('--input, --output and --manifest are required for loopback')
    run(args.input, args.output, args.manifest, args.channel,
        args.device_args, args.tx_gain, args.rx_gain)


if __name__ == '__main__':
    main()
