#!/usr/bin/env python3
"""Independent BLE 1M TX or RX for USRP B210 and HackRF.

This module intentionally has no connection to a second SDR. GNU Radio is
imported only inside a hardware run or a non-RF dependency probe.
TX is for authorized, attenuated/shielded laboratory testing only.
"""
import argparse
import json
import math
from pathlib import Path
import signal
import time

from rid_ble_iq import FREQUENCIES_HZ, SAMPLE_RATE_HZ
from rid_rf_metrics import iq_stats



# Put HackRF's unavoidable TX LO leakage away from the advertised BLE channel.
# Hardware is tuned below the target and a unity-gain complex rotator shifts
# the packet upward by precisely the same amount. This is NOT RF muting.
DEFAULT_HACKRF_TX_LO_OFFSET_KHZ = 1000
ALLOWED_HACKRF_TX_LO_OFFSETS_KHZ = (0, 250, 500, 750, 1000)


def validate_options(radio, mode, channel, b210_args, hackrf_args, tx_gain,
                     rx_gain, hackrf_lna_gain, hackrf_vga_gain, rx_antenna, duration_s,
                     tx_lo_offset_khz=DEFAULT_HACKRF_TX_LO_OFFSET_KHZ):
    if radio not in ('b210', 'hackrf') or mode not in ('tx', 'rx'):
        raise ValueError('Select B210 or HackRF and transmit or receive')
    if int(channel) not in FREQUENCIES_HZ:
        raise ValueError('BLE advertising channel must be 37, 38 or 39')
    if any(x in str(b210_args) for x in ('\n', '\r', '\x00')):
        raise ValueError('Invalid B210 UHD device arguments')
    if any(x in str(hackrf_args) for x in ('\n', '\r', '\x00')):
        raise ValueError('Invalid HackRF device arguments')
    if str(hackrf_args).strip() and not str(hackrf_args).strip().startswith('hackrf='):
        raise ValueError('HackRF selector must begin with hackrf=')
    if rx_antenna not in ('TX/RX', 'RX2'):
        raise ValueError('B210 receive antenna must be TX/RX or RX2')
    values = [float(v) for v in (tx_gain, rx_gain, hackrf_lna_gain, hackrf_vga_gain, duration_s)]
    if not all(math.isfinite(v) for v in values):
        raise ValueError('Gains and duration must be finite')
    if not 0 <= values[2] <= 40 or not 0 <= values[3] <= 62:
        raise ValueError('HackRF receive gain outside supported bounds')
    if mode == 'rx' and radio == 'b210' and not 0 <= values[1] <= 76:
        raise ValueError('B210 receive gain outside configured bounds')
    if radio == 'hackrf' and mode == 'tx':
        # Reject fractional, out-of-band, and unexpectedly large LO offsets.
        if (not math.isfinite(float(tx_lo_offset_khz)) or
                float(tx_lo_offset_khz) not in ALLOWED_HACKRF_TX_LO_OFFSETS_KHZ):
            raise ValueError('HackRF TX LO offset must be 0, 250, 500, 750, or 1000 kHz')
    max_tx = 47 if radio == 'hackrf' else 60
    if mode == 'tx' and not 0 <= values[0] <= max_tx:
        raise ValueError('Transmit gain outside supported bounds')
    if mode == 'rx' and not 0 <= values[4] <= 86400:
        raise ValueError('RX duration must be 0 (until Stop) or at most 86400 s')
    if mode == 'tx' and not 0 <= values[4] <= 86400:
        raise ValueError('TX duration must be 0 (until Stop) or at most 86400 s')
    return True


def probe(radio):
    from gnuradio import gr, blocks
    if radio == 'b210':
        from gnuradio import uhd
        if not callable(getattr(uhd, 'usrp_source', None)) or not callable(getattr(uhd, 'usrp_sink', None)):
            raise RuntimeError('GNU Radio UHD Source/Sink unavailable')
        return gr, blocks, uhd
    try:
        import osmosdr
    except (ImportError, OSError) as exc:
        raise RuntimeError('GNU Radio gr-osmosdr is required for HackRF') from exc
    if not callable(getattr(osmosdr, 'source', None)) or not callable(getattr(osmosdr, 'sink', None)):
        raise RuntimeError('gr-osmosdr Source/Sink unavailable')
    return gr, blocks, osmosdr


def make_graph(radio, mode, path, channel, b210_args, hackrf_args, tx_gain, rx_gain,
               hackrf_lna_gain, hackrf_vga_gain, rx_antenna, runtime,
               tx_lo_offset_khz=DEFAULT_HACKRF_TX_LO_OFFSET_KHZ, trajectory_plan=None):
    """TX only. Live RX graph lives in rid_ble_live_hardware.py."""
    if mode != 'tx':
        raise ValueError('Use continuous in-memory BLE receive, not file_sink')
    gr, blocks, driver = runtime
    frequency = FREQUENCIES_HZ[int(channel)]
    lo_offset_hz = (int(tx_lo_offset_khz) * 1000) if radio == 'hackrf' else 0
    if radio == 'b210':
        device = driver.usrp_sink(b210_args, driver.stream_args(cpu_format='fc32', channels=[0]))
        device.set_samp_rate(SAMPLE_RATE_HZ)
        if abs(float(device.get_samp_rate()) - SAMPLE_RATE_HZ) > 1:
            raise RuntimeError('B210 did not accept 4 MS/s')
        device.set_center_freq(frequency, 0)
        device.set_gain(float(tx_gain), 0)
        device.set_antenna('TX/RX', 0)
    else:
        selector = str(hackrf_args).strip() or 'hackrf=0'
        device = driver.sink(args='numchan=1 ' + selector)
        device.set_sample_rate(SAMPLE_RATE_HZ)
        read_rate = getattr(device, 'get_sample_rate', None)
        if callable(read_rate) and abs(float(read_rate()) - SAMPLE_RATE_HZ) > 1:
            raise RuntimeError('HackRF did not accept 4 MS/s; BLE packet timing would be wrong')
        device.set_center_freq(frequency - lo_offset_hz, 0)
        device.set_gain(0, 0)  # Never enable HackRF amplifier for laboratory TX.
        device.set_if_gain(float(tx_gain), 0)
    graph = gr.top_block('FISSURE Drone Remote ID BLE 1M %s TX' % radio)
    if trajectory_plan is not None:
        import numpy as np
        from rid_ble_trajectory import TrajectoryIQSource

        class FlightIQBlock(gr.sync_block):
            def __init__(self):
                gr.sync_block.__init__(self, name='FISSURE synthetic BLE flight',
                                       in_sig=None, out_sig=[np.complex64])
                self.waveform = TrajectoryIQSource(trajectory_plan)

            def work(self, input_items, output_items):
                return self.waveform.fill(output_items[0])

        src = FlightIQBlock()
    else:
        src = blocks.file_source(gr.sizeof_gr_complex, str(path), True)
    if lo_offset_hz:
        # Pure complex rotation has unit magnitude, including the active packet.
        # Zero-valued idle samples remain exactly zero after this block.
        phase_inc = 2.0 * math.pi * lo_offset_hz / SAMPLE_RATE_HZ
        mixer = blocks.rotator_cc(phase_inc)
        graph.connect((src, 0), (mixer, 0))
        graph.connect((mixer, 0), (device, 0))
    else:
        graph.connect((src, 0), (device, 0))
    return graph, None


def run(radio, mode, path, manifest, channel=38, b210_args='type=b200', hackrf_args='',
        tx_gain=50, rx_gain=55, hackrf_lna_gain=24, hackrf_vga_gain=24,
        rx_antenna='TX/RX', duration_s=2,
        tx_lo_offset_khz=DEFAULT_HACKRF_TX_LO_OFFSET_KHZ, trajectory_plan_path=''):
    validate_options(radio, mode, channel, b210_args, hackrf_args, tx_gain,
                     rx_gain, hackrf_lna_gain, hackrf_vga_gain, rx_antenna, duration_s,
                     tx_lo_offset_khz)
    path = Path(path).expanduser().resolve() if path else None
    trajectory_plan = None
    if trajectory_plan_path:
        from rid_ble_trajectory import validate_plan
        original = json.loads(Path(trajectory_plan_path).expanduser().read_text(encoding='utf-8'))
        trajectory_plan = validate_plan(**{
            'mode': original['mode'], 'latitude': original['latitude'],
            'longitude': original['longitude'], 'altitude_m': original['altitude_m'],
            'speed_mps': original['speed_mps'], 'heading_deg': original['heading_deg'],
            'circle_radius_m': original['circle_radius_m'],
            'waypoints': ';'.join('%s,%s,%s' % (p['latitude'], p['longitude'], p['altitude_m'])
                                  for p in original.get('waypoints', [])),
            'uas_id': original['uas_id'], 'ble_channel': original['ble_channel']})
        if trajectory_plan['mode'] == 'static' or trajectory_plan['ble_channel'] != int(channel):
            raise ValueError('Trajectory file mode/channel is invalid')
    manifest = Path(manifest).expanduser().resolve()
    manifest.parent.mkdir(parents=True, exist_ok=True)
    if mode == 'rx':
        raise RuntimeError('Use rid_ble_live_hardware.py for memory-only continuous BLE reception')
    if mode == 'tx':
        if trajectory_plan is None:
            if path is None or not path.is_file() or path.stat().st_size % 8 or path.stat().st_size < 4096:
                raise ValueError('Transmit stimulus must be a nonempty cf32 IQ file')
            if path.stat().st_size > 64 * 1024 * 1024:
                raise ValueError('Transmit stimulus exceeds 64 MiB cap')
        print('Authorized conducted/shielded BLE laboratory TX ONLY; no antennas.', flush=True)
    runtime = probe(radio)
    graph = sink = None
    started = False
    old_sigterm = None
    began = None
    stopped_by_signal = False
    try:
        graph, sink = make_graph(radio, mode, path, channel, b210_args, hackrf_args,
                                 tx_gain, rx_gain, hackrf_lna_gain, hackrf_vga_gain,
                                 rx_antenna, runtime, tx_lo_offset_khz, trajectory_plan)
        if radio == 'hackrf':
            print('HackRF TX LO %.3f MHz; intended BLE channel %.3f MHz; IQ offset +%d kHz' %
                  ((FREQUENCIES_HZ[int(channel)] - int(tx_lo_offset_khz) * 1000) / 1e6,
                   FREQUENCIES_HZ[int(channel)] / 1e6, int(tx_lo_offset_khz)), flush=True)
        def shutdown(signum, frame):
            nonlocal stopped_by_signal
            stopped_by_signal = True
        old_sigterm = signal.signal(signal.SIGTERM, shutdown)
        graph.start()
        started = True
        began = time.monotonic()
        if mode == 'tx' and float(duration_s) == 0:
            while not stopped_by_signal:
                time.sleep(0.1)
        else:
            deadline = began + float(duration_s)
            while time.monotonic() < deadline and not stopped_by_signal:
                time.sleep(min(0.1, max(0.0, deadline - time.monotonic())))
    finally:
        if graph is not None and started:
            graph.stop()
            graph.wait()
        if sink is not None:
            try:
                sink.close()
            except Exception:
                pass
        if old_sigterm is not None:
            signal.signal(signal.SIGTERM, old_sigterm)
    elapsed = time.monotonic() - (began or time.monotonic())
    details = {
        'schema': 'fissure.rid.ble_independent_radio.v1', 'radio': radio.upper(),
        'mode': mode, 'ble_channel': int(channel), 'center_frequency_hz': FREQUENCIES_HZ[int(channel)],
        'sample_rate_hz': SAMPLE_RATE_HZ, 'duration_actual_s': elapsed,
        'requested_duration_s': float(duration_s), 'stopped_by_signal': stopped_by_signal,
        'tx_gain_db': float(tx_gain) if mode == 'tx' else None,
        'tx_baseband_scale': 1.0 if mode == 'tx' else None,
        'tx_lo_offset_khz': int(tx_lo_offset_khz) if radio == 'hackrf' and mode == 'tx' else 0,
        'tx_radio_lo_frequency_hz': (FREQUENCIES_HZ[int(channel)] - int(tx_lo_offset_khz) * 1000)
                                 if radio == 'hackrf' and mode == 'tx' else FREQUENCIES_HZ[int(channel)],
        'tx_ble_advertisement_frequency_hz': FREQUENCIES_HZ[int(channel)],
        'zero_iq_mutes_rf_hardware': False if radio == 'hackrf' and mode == 'tx' else None,
        'rx_gain_db': float(rx_gain) if mode == 'rx' and radio == 'b210' else None,
        'hackrf_lna_gain_db': float(hackrf_lna_gain) if mode == 'rx' and radio == 'hackrf' else None,
        'hackrf_vga_gain_db': float(hackrf_vga_gain) if mode == 'rx' and radio == 'hackrf' else None,
        'rx_antenna': rx_antenna if mode == 'rx' and radio == 'b210' else None,
        'rf_transmission_attempted': mode == 'tx',
        'rf_received_iq': False,
        'transmitted_message_verification': 'not_measured_tx_only' if mode == 'tx' else None,
        'rf_amplifier_hackrf_enabled': False if radio == 'hackrf' else None,
        'iq_file_bytes': path.stat().st_size if path is not None and path.exists() else 0,
        'streaming_trajectory': trajectory_plan is not None,
        'trajectory_mode': trajectory_plan['mode'] if trajectory_plan else 'static',
        'location_update_interval_ms': 1000 if trajectory_plan is not None else None,
        'iq_stats': None,
    }
    manifest.write_text(json.dumps(details, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    print('FISSURE BLE %s %s finished (%.2fs)' % (radio.upper(), mode.upper(), elapsed), flush=True)
    return details


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--probe', action='store_true')
    p.add_argument('--radio', choices=('b210', 'hackrf'), required=True)
    p.add_argument('--mode', choices=('tx', 'rx'), required=True)
    p.add_argument('--input', default='')
    p.add_argument('--trajectory-plan', default='')
    p.add_argument('--output', default='')
    p.add_argument('--manifest', default='')
    p.add_argument('--channel', type=int, default=38)
    p.add_argument('--b210-args', default='type=b200')
    p.add_argument('--hackrf-args', default='')
    p.add_argument('--tx-gain', type=float, default=50)
    p.add_argument('--tx-lo-offset-khz', type=int, default=DEFAULT_HACKRF_TX_LO_OFFSET_KHZ)
    p.add_argument('--rx-gain', type=float, default=55)
    p.add_argument('--hackrf-lna-gain', type=float, default=24)
    p.add_argument('--hackrf-vga-gain', type=float, default=24)
    p.add_argument('--rx-antenna', default='TX/RX')
    p.add_argument('--duration', type=float, default=2)
    a = p.parse_args()
    if a.probe:
        probe(a.radio)
        print('%s GNU Radio dependency probe passed (no radio opened)' % a.radio.upper())
        return
    if not a.manifest or not (a.input or a.trajectory_plan):
        p.error('TX requires --manifest and --input or --trajectory-plan')
    run(a.radio, a.mode, a.input if a.mode == 'tx' else a.output,
        a.manifest, a.channel, a.b210_args, a.hackrf_args,
        a.tx_gain, a.rx_gain, a.hackrf_lna_gain, a.hackrf_vga_gain,
        a.rx_antenna, a.duration, a.tx_lo_offset_khz, a.trajectory_plan)


if __name__ == '__main__':
    main()
