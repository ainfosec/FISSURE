"""Live BLE receive regression tests. No SDR, kernel interfaces, or RF used."""
import ast
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest

import numpy as np

from test_phase1 import ROOT
from rid_ble_iq import basic_id_message, generate, legacy_advertisement, gfsk_iq, crc24_ble, whiten_bytes
from rid_ble_live_hardware import LiveReceiver, make_live_graph, MAX_BLOCK_SAMPLES
from rid_ble_stream_decode import StreamingBLEDecoder, decode_advertisement


class StreamDecodeTests(unittest.TestCase):
    def test_crc_valid_synthetic_packet_and_modified_advertiser(self):
        packet = legacy_advertisement('SIM-FISSURE-01', channel=38)
        item = decode_advertisement(packet, 38)
        self.assertIsNotNone(item)
        self.assertEqual(item['id'], 'SIM-FISSURE-01')
        self.assertIsNone(decode_advertisement(packet, 37))
        broken = bytearray(packet)
        broken[-2] ^= 0x40
        self.assertIsNone(decode_advertisement(broken, 38))

    def test_stream_decoder_processes_small_memory_chunks(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'test_fixture.cf32'
            generate(path, Path(td) / 'fixture.json', frames=4)
            samples = np.fromfile(str(path), dtype=np.complex64)
        # A live radio has noise before and after packets, unlike a lab file
        # whose first sample may be the very first symbol of an advertisement.
        samples = np.concatenate((np.zeros(2000, dtype=np.complex64), samples,
                                  np.zeros(5000, dtype=np.complex64)))
        for chunk_size in (4096, 16384, 32768):
            decoder = StreamingBLEDecoder(38)
            matches = []
            for i in range(0, len(samples), chunk_size):
                matches += decoder.feed(samples[i:i+chunk_size])
            self.assertGreaterEqual(len(matches), 2)
            self.assertTrue(all(x['crc_ok'] and x['id'] == 'SIM-FISSURE-01' for x in matches))
            self.assertLessEqual(decoder.tail.nbytes, 4096 * 8)

    def test_no_false_packets_on_noise(self):
        rng = np.random.RandomState(43)
        decoder = StreamingBLEDecoder(38)
        for _ in range(6):
            noise = (rng.randn(16000) + 1j*rng.randn(16000)).astype(np.complex64) * 0.0003
            self.assertEqual(decoder.feed(noise), [])
        self.assertEqual(decoder.valid_packets, 0)

    def test_queue_is_memory_bounded_under_overload(self):
        receiver = LiveReceiver(38, queue_blocks=2, emit_event=lambda x: None)
        huge = np.ones(3 * MAX_BLOCK_SAMPLES, dtype=np.complex64)
        receiver.submit(huge)
        self.assertEqual(receiver.queue.qsize(), 2)
        self.assertEqual(receiver.dropped_sample_blocks, 1)
        self.assertLessEqual(sum(samples.nbytes for _, samples in list(receiver.queue.queue)),
                             2 * MAX_BLOCK_SAMPLES * 8)
        self.assertEqual(receiver.iq_samples_dropped, MAX_BLOCK_SAMPLES)
        self.assertEqual(receiver.queue_peak_blocks, 2)
        self.assertEqual(receiver.iq_samples_seen, 3 * MAX_BLOCK_SAMPLES)

    def test_decoder_gap_reset_is_attached_to_actual_sample_offset(self):
        # Inject an overload before starting the worker, then resume. The
        # accepted contiguous buffers must NOT trigger an early overlap reset.
        receiver = LiveReceiver(38, queue_blocks=2, emit_event=lambda x: None)
        class SpyDecoder:
            def __init__(self):
                self.resets = 0
                self.feeds = 0
                self.candidates = 0
            def reset_boundary(self):
                self.resets += 1
            def feed(self, block):
                self.feeds += 1
                return []
        spy = SpyDecoder()
        receiver.decoder = spy
        receiver.submit(np.zeros(MAX_BLOCK_SAMPLES * 3, dtype=np.complex64))
        # Drop only the third block while the queue is full.
        self.assertEqual(receiver.iq_samples_dropped, MAX_BLOCK_SAMPLES)
        receiver.start()
        deadline = time.monotonic() + 3
        while spy.feeds < 2 and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertEqual(spy.feeds, 2)
        self.assertEqual(spy.resets, 0)
        # The next accepted block is discontinuous with the previous buffer.
        receiver.submit(np.zeros(MAX_BLOCK_SAMPLES, dtype=np.complex64))
        receiver.stop()
        self.assertEqual(spy.resets, 1)
        self.assertEqual(receiver.discontinuities, 1)
        self.assertEqual(receiver.iq_samples_decoded, 3 * MAX_BLOCK_SAMPLES)
        self.assertEqual(receiver.iq_samples_seen,
                         receiver.iq_samples_decoded + receiver.iq_samples_dropped)
        summary = receiver.summary()
        self.assertEqual(summary['queue_capacity_blocks'], 2)
        self.assertEqual(summary['queue_block_samples'], MAX_BLOCK_SAMPLES)

    def test_worker_emits_events_without_writing_iq(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'fixture.cf32'
            generate(path, Path(td) / 'fixture.json', frames=4)
            samples = np.fromfile(str(path), dtype=np.complex64)
        samples = np.concatenate((np.zeros(5000, np.complex64), samples,
                                  np.zeros(5000, np.complex64)))
        events = []
        receiver = LiveReceiver(38, queue_blocks=32, emit_event=events.append)
        receiver.start()
        for start in range(0, len(samples), 16384):
            receiver.submit(samples[start:start+16384])
            # Simulate backpressure: decoder thread gets CPU between blocks.
            time.sleep(.002)
        receiver.stop()
        self.assertTrue(any(event.get('kind') == 'packet' for event in events))
        self.assertGreater(receiver.valid_packets, 0)
        self.assertFalse(receiver.summary()['iq_saved'])

    def test_gnuradio_graph_uses_memory_sink_not_file_sink(self):
        class GR:
            class sync_block:
                def __init__(self, **kw): self.params = kw
            def top_block(self, name):
                class TB:
                    def connect(self, *args): self.connected = args
                return TB()
        class Dev:
            def __getattr__(self, name):
                if name == 'get_samp_rate': return lambda: 4000000
                if name.startswith('set_'): return lambda *args: None
                raise AttributeError(name)
        class UHD:
            def stream_args(self, **kw): return kw
            def usrp_source(self, *args): return Dev()
        class OSMO:
            def source(self, **kw): return Dev()
        receiver = LiveReceiver(38, emit_event=lambda event: None)
        for radio, driver in [('b210', UHD()), ('hackrf', OSMO())]:
            graph = make_live_graph(radio, 38, 'type=b200', '', 55, 24, 24,
                                    'TX/RX', receiver, runtime=(GR(), None, driver))
            sink = graph.connected[1][0]
            self.assertIn('memory-only', sink.params['name'])
            self.assertIsNone(sink.params['out_sig'])
            self.assertEqual(sink.work([np.zeros(10, dtype=np.complex64)], []), 10)

    def test_action_schemas_are_continuous_and_zero_iq(self):
        source = (ROOT / 'actions.py').read_text()
        for name in ('rid_bluetooth_le_b210_receive_schema', 'rid_bluetooth_le_hackrf_receive_schema'):
            chunk = source.split(name + ' = ')[1].split('async def ')[0]
            self.assertIn("'default': 0", chunk)
            self.assertIn('no IQ file is recorded', chunk)
            self.assertNotIn('Capture Duration', chunk)
        self.assertIn('rid_ble_live_hardware.py', (ROOT / 'operations/rid_ble_single_sdr.py').read_text())
        self.assertNotIn("'--output', str(capture)", (ROOT / 'operations/rid_ble_single_sdr.py').read_text())

    def test_python38_parse(self):
        for file in ('scripts/rid_ble_live_hardware.py', 'scripts/rid_ble_stream_decode.py',
                     'operations/rid_ble_single_sdr.py', 'actions.py'):
            ast.parse((ROOT / file).read_text(), feature_version=(3,8))


if __name__ == '__main__':
    unittest.main()
