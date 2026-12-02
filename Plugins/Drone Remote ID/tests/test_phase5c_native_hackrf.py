"""No-device regression tests for HackRF stdout IQ streaming and RX status."""
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
import numpy as np

from test_phase1 import ROOT
from rid_ble_iq import generate
from rid_ble_live_hardware import (
    LiveReceiver, hackrf_cs8_to_complex64, native_hackrf_command,
    receive_native_hackrf)
from rid_ble_stream_decode import StreamingBLEDecoder


class HackRFNativeTests(unittest.TestCase):
    def test_cli_uses_stdout_and_keeps_amp_off(self):
        cmd = native_hackrf_command(38, 24, 24, '', '/usr/bin/hackrf_transfer')
        self.assertEqual(cmd[:3], ['/usr/bin/hackrf_transfer', '-r', '/dev/stdout'])
        self.assertIn('2426000000', cmd)
        self.assertEqual(cmd[cmd.index('-a') + 1], '0')
        with self.assertRaisesRegex(RuntimeError, 'default HackRF'):
            native_hackrf_command(38, 24, 24, 'hackrf=1', '/usr/bin/hackrf_transfer')

    def test_cs8_conversion_exact_and_odd_byte_rejected(self):
        binary = bytes([128, 127, 0, 1, 255, 255])
        result = hackrf_cs8_to_complex64(binary)
        self.assertEqual(len(result), 3)
        self.assertAlmostEqual(result[0].real, -1)
        self.assertAlmostEqual(result[0].imag, 127 / 128)
        self.assertAlmostEqual(result[1].imag, 1 / 128)
        with self.assertRaises(ValueError):
            hackrf_cs8_to_complex64(b'abc')

    def test_decode_quantized_ble_packets(self):
        with tempfile.TemporaryDirectory() as td:
            iq_path = Path(td) / 'stimulus.cf32'
            generate(iq_path, Path(td) / 'manifest.json', frames=4)
            iq = np.fromfile(iq_path, dtype=np.complex64)
        iq = np.concatenate((np.zeros(3000, np.complex64), iq, np.zeros(8000, np.complex64)))
        values = np.empty(2 * len(iq), dtype=np.int8)
        values[0::2] = np.clip(np.round(iq.real * 128), -128, 127).astype(np.int8)
        values[1::2] = np.clip(np.round(iq.imag * 128), -128, 127).astype(np.int8)
        byte_stream = values.tobytes()
        # Odd-size pipe reads must preserve framing between successive reads.
        cache = b''
        restored = []
        for i in range(0, len(byte_stream), 21331):
            data = cache + byte_stream[i:i + 21331]
            n = len(data) // 2 * 2
            cache = data[n:]
            restored.append(hackrf_cs8_to_complex64(data[:n]))
        self.assertFalse(cache)
        stream = np.concatenate(restored)
        decoder = StreamingBLEDecoder(38)
        results = []
        for i in range(0, len(stream), 16384):
            results.extend(decoder.feed(stream[i:i + 16384]))
        self.assertTrue(any(v['id'] == 'SIM-FISSURE-01' for v in results))

    def test_native_process_lifecycle_no_rf_no_iq_files(self):
        with tempfile.TemporaryDirectory() as td:
            exe = Path(td) / 'fake-hackrf-transfer'
            exe.write_text('#!' + sys.executable + '\nimport os,signal,time\n'
                           'data = bytes([4, 1])*4096\n'
                           'while True:\n'
                           '  os.write(1, data)\n'
                           '  time.sleep(.008)\n')
            exe.chmod(0o755)
            emitted = []
            receiver = LiveReceiver(38, emit_event=emitted.append)
            receiver.start()
            try:
                result = receive_native_hackrf(receiver, 38, '', 24, 24, 3.0,
                                               [False], emitted.append, str(exe))
            finally:
                receiver.stop()
            self.assertGreater(result['hackrf_bytes_received'], 0)
            self.assertGreater(receiver.summary()['iq_samples_seen'], 0)
            self.assertTrue(any(x.get('kind') == 'ready' for x in emitted))
            self.assertFalse(any(p.name.endswith('.cf32') for p in Path(td).iterdir()))

    def test_native_bridge_produces_valid_ble_event_from_fake_radio(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            stimulus = root / 'stim.cf32'
            generate(stimulus, root / 'manifest.json', frames=4)
            samples = np.fromfile(stimulus, dtype=np.complex64)
            samples = np.concatenate((np.zeros(3000, np.complex64), samples,
                                      np.zeros(8000, np.complex64)))
            pairs = np.empty(2 * len(samples), dtype=np.int8)
            pairs[0::2] = np.clip(np.round(samples.real * 128), -128, 127).astype(np.int8)
            pairs[1::2] = np.clip(np.round(samples.imag * 128), -128, 127).astype(np.int8)
            source = root / 'fake-radio.cs8'
            source.write_bytes(pairs.tobytes())
            exe = root / 'fake-hackrf-transfer'
            exe.write_text('#!' + sys.executable + '\nimport os,time\n'
                           'with open(' + repr(str(source)) + ', "rb") as inp:\n'
                           '  while True:\n'
                           '    chunk = inp.read(4096)\n'
                           '    if not chunk: break\n'
                           '    os.write(1, chunk)\n'
                           '    time.sleep(.004)\n'
                           'time.sleep(4)\n')
            exe.chmod(0o755)
            events = []
            receiver = LiveReceiver(38, queue_blocks=32, emit_event=events.append)
            receiver.start()
            try:
                receive_native_hackrf(receiver, 38, '', 24, 24, 3.3,
                                      [False], events.append, str(exe))
            finally:
                receiver.stop()
            packets = [e for e in events if e.get('kind') == 'packet']
            self.assertTrue(any(e['packet']['id'] == 'SIM-FISSURE-01' for e in packets))
            self.assertGreater(receiver.summary()['iq_samples_seen'], 0)

    def test_live_receiver_reports_signal_health(self):
        rx = LiveReceiver(38)
        rx.submit(np.full(16384, .12 + .05j, dtype=np.complex64))
        summary = rx.summary()
        self.assertEqual(summary['iq_samples_seen'], 16384)
        self.assertGreater(summary['rx_peak_estimate'], .12)
        self.assertGreater(summary['rx_rms_estimate'], .12)


if __name__ == '__main__':
    unittest.main()
