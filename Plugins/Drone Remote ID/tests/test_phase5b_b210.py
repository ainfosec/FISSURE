"""Phase 5B tests are offline mocks; NO UHD radio is opened."""
import asyncio
import json
import numpy as np
from pathlib import Path
import tempfile
import unittest

from test_phase1 import Phase1Tests, load_operation
from rid_ble_iq import generate, SAMPLE_RATE_HZ, FREQUENCIES_HZ
from rid_ble_iq_decode import analyze_iq, find_energy_regions, sha256_file
from rid_b210_rf_hardware import validate_settings, prepare_tx_file, make_top_block
from rid_node_hardware import configured_b210_parameters

Loopback = load_operation('rid_b210_loopback.py', 'rid_b210_loopback_mock_test')


class B210LabTests(unittest.TestCase):
    setUp = Phase1Tests.setUp
    tearDown = Phase1Tests.tearDown
    kwargs = Phase1Tests.kwargs
    detection = Phase1Tests.detection
    target = Phase1Tests.target
    status = Phase1Tests.status

    def test_offline_capture_decode_crc(self):
        path = self.root / 'stim.cf32'
        manifest, _ = generate(path, self.root / 'gen.json', frames=5)
        tx = np.fromfile(str(path), dtype=np.complex64)
        rng = np.random.default_rng(150)
        total = len(tx) + 4500
        rx = ((rng.standard_normal(total) + 1j * rng.standard_normal(total)) * 0.004).astype('complex64')
        frequency_offset = 18000
        shifted = tx * np.exp(1j * (2*np.pi*frequency_offset/SAMPLE_RATE_HZ) * np.arange(len(tx)))
        rx[1300:1300+len(tx)] += shifted.astype('complex64') * 0.8
        file = self.root / 'capture.cf32'
        rx.tofile(str(file))
        decoded = analyze_iq(file)
        self.assertGreaterEqual(decoded['crc_valid_packets'], 3)
        self.assertEqual(decoded['unique_ids'], ['SIM-FISSURE-01'])
        self.assertEqual(decoded['capture_sha256'], sha256_file(file))
        self.assertEqual(manifest['sample_rate_hz'], SAMPLE_RATE_HZ)

    def test_noise_is_not_falsely_decoded(self):
        rng = np.random.default_rng(29)
        noise = ((rng.standard_normal(30000) + 1j*rng.standard_normal(30000))*.007).astype('complex64')
        path = self.root / 'noise.cf32'
        noise.tofile(str(path))
        report = analyze_iq(path)
        self.assertEqual(report['crc_valid_packets'], 0)
        self.assertEqual(report['status'], 'no_crc_valid_packet')
        self.assertFalse(find_energy_regions(noise))

    def test_refuse_wrong_capture_settings(self):
        path = self.root / 'stim.cf32'
        generate(path, self.root / 'gen.json')
        with self.assertRaises(ValueError):
            validate_settings(path, 36, 30, 35)
        with self.assertRaises(ValueError):
            validate_settings(path, 38, -1, 35)
        with self.assertRaises(ValueError):
            validate_settings(path, 38, 30, 35, 'type=b200\nfoo')
        with self.assertRaises(ValueError):
            analyze_iq(path, sample_rate=2000000)

    def test_short_padded_tx_format(self):
        path = self.root / 'stim.cf32'
        generate(path, self.root / 'gen.json')
        target = self.root / 'padded.cf32'
        lead, tail, total = prepare_tx_file(path, target, lead_s=0.001, tail_s=0.001)
        self.assertEqual(lead, 4000)
        self.assertEqual(tail, 4000)
        self.assertEqual(total*8, target.stat().st_size)
        self.assertEqual(target.read_bytes()[:64], b'\0'*64)

    def test_starts_with_node_configured_b210(self):
        class Node:
            settings_dict = {'Sensor Node': {'hardware': {'defaults': {'sdr': 'usb-b210'},
                            'sdrs': {'usb-b210': {'type': 'USRP B2x0', 'serial': '3099ABC'}}}}}
            logger = None
        selected = configured_b210_parameters(Node(), {'device_args': 'type=b200'})
        self.assertEqual(selected['device_args'], 'type=b200,serial=3099ABC')
        selected = configured_b210_parameters(Node(), {'device_args': 'type=b200,serial=EXPLICIT'})
        self.assertEqual(selected['device_args'], 'type=b200,serial=EXPLICIT')

    def test_stop_before_any_rf(self):
        operation = Loopback(**self.kwargs())
        operation._stop = True
        asyncio.run(operation.run())
        self.assertEqual(len(self.artifacts.created), 0)

    def test_full_operation_with_fake_hardware_capture(self):
        operation = Loopback(**self.kwargs())
        phases = []

        async def fake_exec(argv, phase, limit_s):
            phases.append(phase)
            if 'finite B210' in phase:
                rx = Path(argv[argv.index('--output')+1])
                manifest = Path(argv[argv.index('--manifest')+1])
                stimulus = Path(argv[argv.index('--input')+1])
                tx = np.fromfile(str(stimulus), dtype=np.complex64)
                # Simulated capture ONLY for unit testing; no real RF assertions.
                out = np.zeros(len(tx)+2000, dtype=np.complex64)
                out[1000:1000+len(tx)] = tx
                out.tofile(str(rx))
                manifest.write_text(json.dumps({'rf_transmitted': True, 'rx_bytes': rx.stat().st_size}))
            elif 'offline BLE' in phase:
                from rid_ble_iq_decode import analyze_iq
                capture = Path(argv[argv.index('--input')+1])
                decoded = Path(argv[argv.index('--output')+1])
                decoded.write_text(json.dumps(analyze_iq(capture)))

        operation._exec = fake_exec
        asyncio.run(operation.run())
        self.assertEqual(phases, ['finite B210 RF TX/RX', 'offline BLE IQ decode'])
        self.assertEqual(len(self.artifacts.created), 3)
        state = json.loads((self.root / operation.opid / 'rid_b210_validation.json').read_text())
        self.assertEqual(state['state'], 'rf_crc_verified')
        self.assertEqual(self.detections, [])
        self.assertEqual(self.targets, [])
        self.assertEqual(self.artifacts.created[0][3]['rf_transmitted'], False)

    def test_hardware_subprocess_failure_preserves_stimulus_and_validation(self):
        operation = Loopback(**self.kwargs())
        async def fail(argv, phase, limit_s):
            raise RuntimeError('UHD not available (mock)')
        operation._exec = fail
        with self.assertRaisesRegex(RuntimeError, 'UHD not available'):
            asyncio.run(operation.run())
        self.assertEqual(len(self.artifacts.created), 2)
        metadata = self.artifacts.created[-1][3]
        self.assertEqual(metadata['state'], 'error')
        self.assertTrue(metadata['rf_tx_attempted'])


if __name__ == '__main__':
    unittest.main()

class FakeUHDTests(unittest.TestCase):
    def test_constructs_one_b210_uhd_flowgraph_with_expected_ports(self):
        from rid_b210_rf_hardware import make_top_block
        class Radio:
            def __init__(self):
                self.rate = None
                self.frequency = None
                self.gain = None
                self.antenna = None
            def set_samp_rate(self, x): self.rate = x
            def get_samp_rate(self): return self.rate
            def set_center_freq(self, x, ch): self.frequency = (x, ch)
            def set_gain(self, x, ch): self.gain = (x, ch)
            def set_antenna(self, x, ch): self.antenna = (x, ch)
        class FakeUHD:
            def __init__(self): self.tx = Radio(); self.rx = Radio()
            def stream_args(self, **kwargs): return kwargs
            def usrp_sink(self, *args): return self.tx
            def usrp_source(self, *args): return self.rx
        class FakeBlocks:
            def file_source(self, *args): return object()
            def multiply_const_cc(self, *args): return object()
            def head(self, *args): return object()
            def file_sink(self, *args): return object()
        class FakeGraph:
            def __init__(self, *args): self.connections = []
            def connect(self, *args): self.connections.append(args)
        class FakeGR:
            sizeof_gr_complex = 8
            def top_block(self, *args): return FakeGraph()
        uhd = FakeUHD()
        graph, sink = make_top_block('x.cf32','rx.cf32', 1000, 38, 'type=b200',30,35,
                                     (FakeGR(),FakeBlocks(),uhd))
        self.assertEqual(uhd.tx.antenna, ('TX/RX', 0))
        self.assertEqual(uhd.rx.antenna, ('RX2', 0))
        self.assertEqual(uhd.tx.rate, 4_000_000)
        self.assertEqual(uhd.rx.frequency, (FREQUENCIES_HZ[38],0))
        self.assertEqual(len(graph.connections), 2)

    def test_python38_syntax_for_new_plugin_scripts(self):
        import ast
        root = Path(__file__).resolve().parents[1]
        for filename in ['operations/rid_b210_loopback.py', 'scripts/rid_ble_iq_decode.py',
                         'scripts/rid_b210_rf_hardware.py', 'scripts/rid_node_hardware.py',
                         'actions.py']:
            source = (root / filename).read_text(encoding='utf-8')
            ast.parse(source, feature_version=(3,8))

class B210ProcessStopTests(unittest.TestCase):
    def test_stop_interrupts_managed_non_rf_child(self):
        # Real process cancellation check, but child is a sleeping Python test,
        # never GNU Radio or a USRP device.
        import sys
        class Op:
            pass
        op = Loopback()
        async def exercise():
            task = asyncio.create_task(op._exec(
                [sys.executable, '-c', 'import time; time.sleep(30)'],
                'fake sleep', 40))
            await asyncio.sleep(0.3)
            pid = op._proc.pid
            op._stop = True
            with self.assertRaises(asyncio.CancelledError):
                await asyncio.wait_for(task, timeout=6)
            self.assertIsNone(op._proc)
        asyncio.run(exercise())
