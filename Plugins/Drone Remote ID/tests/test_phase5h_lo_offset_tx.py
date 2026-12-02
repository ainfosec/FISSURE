"""Phase 5H TX LO-offset regression tests: hardware objects are mocked."""
import ast
import json
import math
from pathlib import Path
import tempfile
import unittest

import numpy as np

from test_phase1 import ROOT
from rid_ble_iq import FREQUENCIES_HZ, SAMPLE_RATE_HZ
from rid_ble_periodic_tx import generate_periodic
from rid_ble_single_sdr_hardware import make_graph, validate_options


class TxOffsetTests(unittest.TestCase):
    class FakeRadio:
        def __init__(self, sample_rate=SAMPLE_RATE_HZ):
            self.settings = {}
            self.actual_rate = sample_rate
        def __getattr__(self, name):
            if name.startswith('set_'):
                return lambda *args: self.settings.__setitem__(name, args)
            raise AttributeError(name)
        def get_sample_rate(self):
            return self.actual_rate

    class FakeDriver:
        def __init__(self, sample_rate=SAMPLE_RATE_HZ):
            self.radio = TxOffsetTests.FakeRadio(sample_rate)
        def sink(self, **kwargs):
            return self.radio

    class FakeGR:
        sizeof_gr_complex = 8
        @staticmethod
        def top_block(*args):
            class Graph:
                def __init__(self):
                    self.connections = []
                def connect(self, *args):
                    self.connections.append(args)
            return Graph()

    class FakeBlocks:
        def __init__(self):
            self.source = object()
            self.rotator = object()
            self.increment = None
        def file_source(self, *args):
            return self.source
        def rotator_cc(self, increment):
            self.increment = increment
            return self.rotator

    def _graph(self, channel=38, offset=1000, sample_rate=SAMPLE_RATE_HZ):
        driver = self.FakeDriver(sample_rate)
        blocks = self.FakeBlocks()
        graph, _ = make_graph('hackrf', 'tx', '/tmp/test.cf32', channel,
                              'type=b200', '', 40, 55, 24, 24, 'TX/RX',
                              (self.FakeGR(), blocks, driver), offset)
        return graph, blocks, driver.radio

    def test_default_frequency_translation_preserves_ble_channel(self):
        for channel, freq in FREQUENCIES_HZ.items():
            graph, blocks, radio = self._graph(channel)
            self.assertEqual(radio.settings['set_center_freq'], (freq - 1000000, 0))
            self.assertEqual(radio.settings['set_sample_rate'], (SAMPLE_RATE_HZ,))
            self.assertEqual(radio.settings['set_gain'], (0, 0))
            self.assertEqual(graph.connections,
                             [((blocks.source, 0), (blocks.rotator, 0)),
                              ((blocks.rotator, 0), (radio, 0))])
            self.assertAlmostEqual(blocks.increment, math.pi / 2)
            self.assertEqual(radio.settings['set_if_gain'], (40., 0))

    def test_legacy_offset_zero_bypasses_rotation(self):
        graph, blocks, radio = self._graph(offset=0)
        self.assertEqual(radio.settings['set_center_freq'], (2426000000, 0))
        self.assertIsNone(blocks.increment)
        self.assertEqual(graph.connections, [((blocks.source, 0), (radio, 0))])

    def test_rate_readback_is_required_when_available(self):
        with self.assertRaisesRegex(RuntimeError, 'did not accept 4 MS/s'):
            self._graph(sample_rate=3000000)

    def test_validation_bounds_and_non_integer_offsets(self):
        args = ('hackrf', 'tx', 38, 'type=b200', '', 40, 55, 24, 24, 'TX/RX', 30)
        for offset in (0, 250, 500, 750, 1000):
            self.assertTrue(validate_options(*args, tx_lo_offset_khz=offset))
        for offset in (-250, 250.5, 1001, float('nan'), float('inf')):
            with self.assertRaises(ValueError):
                validate_options(*args, tx_lo_offset_khz=offset)

    def test_rotation_keeps_digital_silence_zero_and_packet_amplitude_one(self):
        # Equivalent mathematical operation to the GNU Radio rotator.
        values = np.r_[np.ones(512, dtype=np.complex64), np.zeros(8192, dtype=np.complex64)]
        n = np.arange(values.size)
        out = values * np.exp(1j * (math.pi / 2) * n)
        np.testing.assert_allclose(np.abs(out[:512]), 1.0, atol=1e-6)
        self.assertTrue(np.all(out[512:] == 0))

    def test_periodic_manifest_reports_burst_and_zero_durations(self):
        with tempfile.TemporaryDirectory() as tmp:
            m, _ = generate_periodic(Path(tmp) / 'stimulus.cf32',
                                     Path(tmp) / 'manifest.json', interval_ms=500)
            self.assertEqual(m['advertising_packets_per_cycle'], 1)
            self.assertEqual(m['active_iq_samples_per_cycle'], 1504)
            self.assertEqual(m['zero_iq_samples_per_cycle'], SAMPLE_RATE_HZ // 2 - 1504)
            self.assertEqual(m['packet_duration_us'], 376.0)
            self.assertAlmostEqual(m['zero_iq_duration_ms'], 499.624)

    def test_action_wires_gui_offset_through_operation_and_helper(self):
        action = (ROOT / 'actions.py').read_text()
        section = action.split('rid_bluetooth_le_hackrf_transmit_schema = ')[1].split('async def ')[0]
        self.assertIn("'name': 'tx_lo_offset_khz'", section)
        self.assertIn("'default': 1000", section)
        op = (ROOT / 'operations/rid_bluetooth_le_hackrf_transmit.py').read_text()
        self.assertIn('tx_lo_offset_khz=tx_lo_offset_khz', op)
        bridge = (ROOT / 'operations/rid_ble_single_sdr.py').read_text()
        self.assertIn("'--tx-lo-offset-khz', str(self.tx_lo_offset_khz)", bridge)
        helper = (ROOT / 'scripts/rid_ble_single_sdr_hardware.py').read_text()
        self.assertIn("p.add_argument('--tx-lo-offset-khz'", helper)

    def test_python38_parser(self):
        for file in ('scripts/rid_ble_single_sdr_hardware.py',
                     'operations/rid_ble_single_sdr.py',
                     'operations/rid_bluetooth_le_hackrf_transmit.py',
                     'scripts/rid_ble_periodic_tx.py', 'tests/test_phase5h_lo_offset_tx.py',
                     'actions.py'):
            ast.parse((ROOT / file).read_text(), feature_version=(3, 8))


if __name__ == '__main__':
    unittest.main()
