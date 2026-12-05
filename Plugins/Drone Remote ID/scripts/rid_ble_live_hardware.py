#!/usr/bin/env python3
"""Headless streaming BLE 1M RX. Never records IQ; emits JSON observations.

B210 uses GNU Radio/UHD and HackRF uses native hackrf_transfer stdout,
avoiding gr-osmosdr ABI mismatches on Ubuntu 20.04. A bounded in-memory queue
decodes packets and emits small JSON records to the FISSURE 3.8 Operation.
"""
import argparse
import collections
import json
import os
import queue
import select
import shutil
import signal
import subprocess
import threading
import time

import numpy as np

from rid_ble_iq import FREQUENCIES_HZ, SAMPLE_RATE_HZ
from rid_ble_single_sdr_hardware import probe, validate_options
from rid_ble_stream_decode import StreamingBLEDecoder

# Keep a short bounded SDR buffer without making GNU Radio callback processing
# depend on a Python BLE decoder keeping up with the hardware scheduler.
# 32 * 65,536 complex64 samples = 16 MiB maximum queued IQ, in RAM only.
QUEUE_BLOCKS = 32
MAX_BLOCK_SAMPLES = 65536
MAX_QUEUE_IQ_BYTES = QUEUE_BLOCKS * MAX_BLOCK_SAMPLES * 8


def emit(data):
    print(json.dumps(data, separators=(',', ':'), sort_keys=True), flush=True)


class LiveReceiver:
    """Manage bounded sample transport and streaming packet decode without files."""
    def __init__(self, channel=38, queue_blocks=QUEUE_BLOCKS, emit_event=emit):
        self.decoder = StreamingBLEDecoder(channel)
        self.queue = queue.Queue(maxsize=queue_blocks)
        self.stop_event = threading.Event()
        self.worker = None
        self.emit_event = emit_event
        self.dropped_sample_blocks = 0
        self.dropped_events = 0
        self.valid_packets = 0
        self.seen_ids = set()
        self.error = None
        self._next_input_offset = 0
        self.iq_samples_seen = 0
        self.iq_samples_dropped = 0
        self.iq_samples_decoded = 0
        self.queue_peak_blocks = 0
        self.discontinuities = 0
        self._power_sum = 0.0
        self._metric_samples = 0
        self._peak = 0.0

    def submit(self, samples):
        """RX callbacks must return quickly, even when the decoder falls behind."""
        if self.stop_event.is_set():
            return
        view = np.asarray(samples, dtype=np.complex64).reshape(-1)
        input_offset = self._next_input_offset
        self._next_input_offset += len(view)
        self.iq_samples_seen += len(view)
        # Measure only one sample per 256 to keep telemetry cheap at 4 MS/s.
        if len(view):
            probe = view[::256]
            self._power_sum += float(np.vdot(probe, probe).real)
            self._metric_samples += len(probe)
            self._peak = max(self._peak, float(np.max(np.abs(probe))))
        for index in range(0, len(view), MAX_BLOCK_SAMPLES):
            block = view[index:index + MAX_BLOCK_SAMPLES]
            try:
                # The sample offset travels WITH the accepted buffer. A boolean
                # "gap happened" flag could reset decoder overlap too early,
                # while contiguous data already in the queue is still pending.
                self.queue.put_nowait((input_offset + index, block.copy()))
                self.queue_peak_blocks = max(self.queue_peak_blocks, self.queue.qsize())
            except queue.Full:
                self.dropped_sample_blocks += 1
                self.iq_samples_dropped += len(block)

    def start(self):
        self.worker = threading.Thread(target=self._process, name='RID-BLE-Decoder', daemon=True)
        self.worker.start()

    def _process(self):
        next_expected_offset = None
        try:
            while not self.stop_event.is_set() or not self.queue.empty():
                try:
                    input_offset, samples = self.queue.get(timeout=0.1)
                except queue.Empty:
                    continue
                if next_expected_offset is not None and input_offset != next_expected_offset:
                    self.decoder.reset_boundary()
                    self.discontinuities += 1
                next_expected_offset = input_offset + len(samples)
                self.iq_samples_decoded += len(samples)
                for event in self.decoder.feed(samples):
                    self.valid_packets += 1
                    if event.get('id'):
                        self.seen_ids.add(event['id'])
                    self.emit_event({'kind': 'packet', 'source': 'live_sdr',
                                     'transport': 'ble_legacy_sdr',
                                     'rx_time_unix': time.time(), 'packet': event})
        except Exception as exc:
            self.error = '%s: %s' % (type(exc).__name__, exc)
            self.emit_event({'kind': 'error', 'error': self.error})
            self.stop_event.set()

    def stop(self):
        self.stop_event.set()
        if self.worker is not None:
            self.worker.join(timeout=3)
            if self.worker.is_alive():
                raise RuntimeError('Live BLE worker did not terminate')

    def summary(self):
        return {'kind': 'summary', 'state': 'error' if self.error else 'finished',
                'valid_crc_packets': self.valid_packets,
                'unique_ids': sorted(self.seen_ids),
                'candidate_bursts': self.decoder.candidates,
                'sample_blocks_dropped': self.dropped_sample_blocks,
                'iq_samples_dropped': int(self.iq_samples_dropped),
                'iq_samples_decoded': int(self.iq_samples_decoded),
                'queue_peak_blocks': int(self.queue_peak_blocks),
                'queue_capacity_blocks': self.queue.maxsize,
                'queue_block_samples': MAX_BLOCK_SAMPLES,
                'stream_discontinuities': int(self.discontinuities),
                'iq_saved': False, 'error': self.error or '',
                'iq_samples_seen': int(self.iq_samples_seen),
                'rx_rms_estimate': round(float(np.sqrt(self._power_sum / self._metric_samples)), 7) if self._metric_samples else 0.0,
                'rx_peak_estimate': round(self._peak, 7)}


def make_live_graph(radio, channel, b210_args, hackrf_args, rx_gain,
                    hackrf_lna_gain, hackrf_vga_gain, rx_antenna, receiver,
                    runtime=None):
    gr, _, driver = runtime or probe(radio)
    frequency = FREQUENCIES_HZ[channel]
    if radio == 'b210':
        dev = driver.usrp_source(b210_args, driver.stream_args(cpu_format='fc32', channels=[0]))
        dev.set_samp_rate(SAMPLE_RATE_HZ)
        if abs(float(dev.get_samp_rate()) - SAMPLE_RATE_HZ) > 1:
            raise RuntimeError('B210 rejected 4 MS/s')
        dev.set_center_freq(frequency, 0)
        dev.set_gain(float(rx_gain), 0)
        dev.set_antenna(rx_antenna, 0)
    else:
        selector = str(hackrf_args).strip() or 'hackrf=0'
        dev = driver.source(args='numchan=1 ' + selector)
        dev.set_sample_rate(SAMPLE_RATE_HZ)
        dev.set_center_freq(frequency, 0)
        dev.set_gain_mode(False, 0)
        dev.set_gain(0, 0)
        dev.set_if_gain(float(hackrf_lna_gain), 0)
        dev.set_bb_gain(float(hackrf_vga_gain), 0)

    class RealtimeSink(gr.sync_block):
        def __init__(self):
            gr.sync_block.__init__(self, name='FISSURE BLE memory-only decoder input',
                                   in_sig=[np.complex64], out_sig=None)
        def work(self, input_items, output_items):
            receiver.submit(input_items[0])
            return len(input_items[0])

    sink = RealtimeSink()
    graph = gr.top_block('FISSURE BLE Live %s' % radio)
    graph.connect((dev, 0), (sink, 0))
    return graph



def hackrf_cs8_to_complex64(raw):
    """Convert signed interleaved I/Q bytes to complex64, only in RAM.

    `hackrf_transfer` emits two int8 values (I,Q) for each complex sample.
    """
    if len(raw) % 2:
        raise ValueError('HackRF raw I/Q stream has an unmatched trailing byte')
    if not raw:
        return np.empty(0, dtype=np.complex64)
    floats = np.frombuffer(raw, dtype=np.int8).astype(np.float32) / 128.0
    return floats.view(np.complex64).reshape(-1)


def native_hackrf_command(channel, lna_gain, vga_gain, hackrf_args='', executable=None):
    """Use libhackrf's own CLI, avoiding a potentially mismatched gr-osmosdr.

    The Ubuntu 20.04 tool accepts /dev/stdout as a binary output file.
    No IQ samples are written to a persistent file.
    """
    tool = executable or shutil.which('hackrf_transfer')
    if not tool:
        raise RuntimeError('hackrf_transfer not found; install hackrf-tools or configure PATH')
    selector = str(hackrf_args or '').strip()
    if selector not in ('', 'hackrf=0'):
        raise RuntimeError('Native HackRF RX currently supports the default HackRF only; leave Device Args blank')
    if channel not in FREQUENCIES_HZ:
        raise ValueError('Invalid BLE advertising channel')
    return [tool, '-r', '/dev/stdout', '-f', str(FREQUENCIES_HZ[channel]),
            '-s', str(SAMPLE_RATE_HZ), '-a', '0',
            '-l', str(int(lna_gain)), '-g', str(int(vga_gain))]


def receive_native_hackrf(receiver, channel, hackrf_args, lna_gain, vga_gain,
                          duration_s, stop_flag, emit_event=emit, executable=None):
    """Incrementally decode a native HackRF RX stream; no IQ recording.

    The child has a dedicated process group so Stop cannot kill unrelated
    applications. Calls that read its pipe are time-bounded with select().
    """
    argv = native_hackrf_command(channel, lna_gain, vga_gain, hackrf_args, executable)
    child = None
    diagnostics = collections.deque(maxlen=20)
    stderr_worker = None
    began = time.monotonic()
    received_bytes = 0
    odd_tail = b''
    became_ready = False
    try:
        child = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 stdin=subprocess.DEVNULL, bufsize=0, start_new_session=True)

        def drain_stderr():
            for line in iter(child.stderr.readline, b''):
                diagnostics.append(line.decode('utf-8', 'replace').strip())
        stderr_worker = threading.Thread(target=drain_stderr, daemon=True, name='RID-HackRF-stderr')
        stderr_worker.start()
        while not stop_flag[0] and not receiver.stop_event.is_set():
            if duration_s > 0 and time.monotonic() - began >= duration_s:
                break
            try:
                readable, _, _ = select.select([child.stdout], [], [], 0.1)
            except (OSError, ValueError) as exc:
                raise RuntimeError('HackRF RX pipe select failed: %s' % exc) from exc
            if not readable:
                if child.poll() is not None:
                    break
                continue
            chunk = os.read(child.stdout.fileno(), MAX_BLOCK_SAMPLES * 2)
            if not chunk:
                break
            received_bytes += len(chunk)
            if not became_ready:
                became_ready = True
                emit_event({'kind': 'ready', 'radio': 'hackrf', 'ble_channel': int(channel),
                            'duration_s': float(duration_s), 'iq_saved': False,
                            'backend': 'hackrf_transfer_stdout'})
            combined = odd_tail + chunk
            complete = (len(combined) // 2) * 2
            odd_tail = combined[complete:]
            if complete:
                receiver.submit(hackrf_cs8_to_complex64(combined[:complete]))
        if not stop_flag[0] and not receiver.stop_event.is_set() and child.poll() is not None:
            if child.returncode != 0:
                raise RuntimeError('HackRF RX exited %s: %s' %
                                   (child.returncode, '; '.join(diagnostics)[-800:]))
            if duration_s == 0:
                raise RuntimeError('HackRF RX ended unexpectedly during continuous monitoring')
        if not became_ready and not stop_flag[0]:
            raise RuntimeError('HackRF RX produced no IQ samples: %s' % '; '.join(diagnostics)[-800:])
    finally:
        if child is not None:
            if child.poll() is None:
                try:
                    os.killpg(child.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(child.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    child.wait(timeout=3)
            for pipe in (child.stdout, child.stderr):
                if pipe is not None:
                    pipe.close()
            if stderr_worker is not None:
                stderr_worker.join(timeout=1)
    return {'backend': 'hackrf_transfer_stdout', 'hackrf_bytes_received': received_bytes,
            'hackrf_error_tail': '; '.join(diagnostics)[-800:]}


def receive(radio, channel, b210_args='type=b200', hackrf_args='', rx_gain=55,
            hackrf_lna_gain=24, hackrf_vga_gain=24, rx_antenna='TX/RX',
            duration_s=0):
    validate_options(radio, 'rx', channel, b210_args, hackrf_args, 0, rx_gain,
                     hackrf_lna_gain, hackrf_vga_gain, rx_antenna, duration_s)
    receiver = LiveReceiver(channel)
    graph = None
    started = False
    stop = [False]
    previous = signal.getsignal(signal.SIGTERM)
    previous_int = signal.getsignal(signal.SIGINT)
    def stop_signal(signum, frame):
        stop[0] = True
    signal.signal(signal.SIGTERM, stop_signal)
    signal.signal(signal.SIGINT, stop_signal)
    began = time.monotonic()
    native_meta = {}
    try:
        if radio == 'hackrf':
            receiver.start()
            native_meta = receive_native_hackrf(receiver, int(channel), hackrf_args,
                                                hackrf_lna_gain, hackrf_vga_gain,
                                                duration_s, stop)
        else:
            graph = make_live_graph(radio, channel, b210_args, hackrf_args, rx_gain,
                                    hackrf_lna_gain, hackrf_vga_gain, rx_antenna, receiver)
            receiver.start()
            graph.start()
            started = True
            emit({'kind': 'ready', 'radio': radio, 'ble_channel': int(channel),
                  'duration_s': float(duration_s), 'iq_saved': False})
            while not stop[0] and not receiver.stop_event.is_set():
                if duration_s > 0 and time.monotonic() - began >= duration_s:
                    break
                time.sleep(0.1)
    except Exception as exc:
        if not receiver.error:
            receiver.error = '%s: %s' % (type(exc).__name__, exc)
        raise
    finally:
        if graph is not None and started:
            graph.stop()
            graph.wait()
        receiver.stop()
        signal.signal(signal.SIGTERM, previous)
        signal.signal(signal.SIGINT, previous_int)
        outcome = receiver.summary()
        outcome.update(native_meta)
        outcome.update({'duration_actual_s': round(time.monotonic() - began, 3),
                        'stopped_by_signal': bool(stop[0]),
                        'radio': radio, 'ble_channel': channel})
        emit(outcome)
    if receiver.error:
        raise RuntimeError(receiver.error)


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--radio', choices=['b210', 'hackrf'], required=True)
    p.add_argument('--channel', type=int, default=38, choices=[37, 38, 39])
    p.add_argument('--duration', type=float, default=0)
    p.add_argument('--b210-args', default='type=b200')
    p.add_argument('--hackrf-args', default='')
    p.add_argument('--rx-gain', type=float, default=55)
    p.add_argument('--rx-antenna', default='TX/RX')
    p.add_argument('--hackrf-lna-gain', type=float, default=24)
    p.add_argument('--hackrf-vga-gain', type=float, default=24)
    args = p.parse_args()
    receive(args.radio, args.channel, args.b210_args, args.hackrf_args,
            args.rx_gain, args.hackrf_lna_gain, args.hackrf_vga_gain,
            args.rx_antenna, args.duration)


if __name__ == '__main__':
    main()
