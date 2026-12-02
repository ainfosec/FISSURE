"""Offline validation that BLE TX has unit-normalized IQ and no hidden scaling.

All hardware objects are fake; these tests do not transmit RF.
"""
import ast
from pathlib import Path
import tempfile
import unittest

import numpy as np

from test_phase1 import ROOT
from rid_ble_iq import FREQUENCIES_HZ, gfsk_iq, legacy_advertisement, SAMPLE_RATE_HZ
from rid_ble_periodic_tx import generate_periodic
from rid_ble_single_sdr_hardware import make_graph as make_independent_graph
from rid_b210_rf_hardware import make_top_block as make_loopback_graph


class NormalizedIQTests(unittest.TestCase):
    def test_gfsk_is_constant_envelope_unit_peak_on_all_advertising_channels(self):
        for ch in FREQUENCIES_HZ:
            packet = legacy_advertisement('SIM-FISSURE-01', ch)
            iq = gfsk_iq(packet)
            self.assertEqual(iq.dtype, np.dtype('complex64'))
            self.assertAlmostEqual(float(np.max(np.abs(iq))), 1.0, places=6)
            np.testing.assert_allclose(np.abs(iq), 1.0, rtol=1e-6, atol=1e-6)
            self.assertGreater(float(np.max(np.abs(iq))), 0.99)

    def test_periodic_tx_active_samples_are_normalized_and_gap_is_silent(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'periodic.cf32'
            metadata = Path(tmp) / 'periodic.json'
            generate_periodic(path, metadata, interval_ms=1000)
            count = 47 * 8 * 4
            with path.open('rb') as f:
                active = np.fromfile(f, dtype=np.complex64, count=count)
                gap = np.fromfile(f, dtype=np.complex64, count=4000)
            self.assertEqual(path.stat().st_size, SAMPLE_RATE_HZ * 8)
            self.assertAlmostEqual(float(np.max(np.abs(active))), 1.0, places=6)
            np.testing.assert_allclose(np.abs(active), 1.0, atol=1e-6)
            self.assertTrue(np.all(gap == 0))


class MockTxGraphTests(unittest.TestCase):
    class Radio:
        def __init__(self):
            self.settings = {}
        def __getattr__(self, name):
            if name.startswith('set_'):
                return lambda *args: self.settings.__setitem__(name, args)
            if name == 'get_samp_rate':
                return lambda: SAMPLE_RATE_HZ
            raise AttributeError(name)

    class Blocks:
        def __init__(self):
            self.source = object()
            self.head_block = object()
            self.sink = object()
            self.rotator = object()
            self.rotator_phase_inc = None
        def file_source(self, *args):
            return self.source
        def rotator_cc(self, phase_inc):
            self.rotator_phase_inc = phase_inc
            return self.rotator
        def file_sink(self, *args):
            return self.sink
        def head(self, *args):
            return self.head_block
        def multiply_const_cc(self, *args):
            raise AssertionError('Unexpected digital TX attenuation block')

    class GR:
        sizeof_gr_complex = 8
        @staticmethod
        def top_block(*args):
            class Graph:
                def __init__(self):
                    self.connections = []
                def connect(self, *args):
                    self.connections.append(args)
            return Graph()

    class UHD:
        def __init__(self):
            self.tx = MockTxGraphTests.Radio()
            self.rx = MockTxGraphTests.Radio()
        @staticmethod
        def stream_args(**kwargs):
            return kwargs
        def usrp_sink(self, *args):
            return self.tx
        def usrp_source(self, *args):
            return self.rx

    class Osmo:
        def __init__(self):
            self.tx = MockTxGraphTests.Radio()
        def sink(self, *args, **kwargs):
            return self.tx

    def test_independent_hackrf_and_b210_connect_source_directly_to_tx(self):
        for radio in ('hackrf', 'b210'):
            blocks = self.Blocks()
            driver = self.UHD() if radio == 'b210' else self.Osmo()
            graph, _ = make_independent_graph(radio, 'tx', 'fake.cf32', 38,
                                              'type=b200', '', 40, 55, 24, 24,
                                              'TX/RX', (self.GR(), blocks, driver))
            if radio == 'hackrf':
                self.assertEqual(graph.connections,
                                 [((blocks.source, 0), (blocks.rotator, 0)),
                                  ((blocks.rotator, 0), (driver.tx, 0))])
                self.assertAlmostEqual(blocks.rotator_phase_inc, 3.141592653589793 / 2)
            else:
                self.assertEqual(graph.connections,
                                 [((blocks.source, 0), (driver.tx, 0))])

    def test_conducted_b210_loopback_connects_source_directly_to_tx(self):
        blocks, driver = self.Blocks(), self.UHD()
        graph, sink = make_loopback_graph('tx.cf32', 'rx.cf32', 1000, 38,
                                           'type=b200', 20, 30,
                                           (self.GR(), blocks, driver))
        self.assertIs(sink, blocks.sink)
        self.assertEqual(graph.connections[0],
                         ((blocks.source, 0), (driver.tx, 0)))
        self.assertEqual(len(graph.connections), 2)

    def test_changed_modules_parse_with_python38_syntax(self):
        for relative in ('scripts/rid_ble_iq.py',
                         'scripts/rid_ble_single_sdr_hardware.py',
                         'scripts/rid_b210_rf_hardware.py'):
            ast.parse((ROOT / relative).read_text(encoding='utf-8'),
                      feature_version=(3, 8))


if __name__ == '__main__':
    unittest.main()
