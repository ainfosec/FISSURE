"""Offline/mocked validation of four independent SDR Actions; no RF emitted."""
import asyncio
import ast
import json
from pathlib import Path
import sys
import unittest

import numpy as np

from test_phase1 import Phase1Tests, ROOT, load_operation
from rid_ble_iq import generate
from rid_ble_iq_decode import analyze_iq
from rid_ble_single_sdr_hardware import validate_options, make_graph

ACTIONS = {
    'b210_tx': load_operation('rid_bluetooth_le_b210_transmit.py', 'rid_indep_b210_tx'),
    'b210_rx': load_operation('rid_bluetooth_le_b210_receive.py', 'rid_indep_b210_rx'),
    'hackrf_tx': load_operation('rid_bluetooth_le_hackrf_transmit.py', 'rid_indep_hackrf_tx'),
    'hackrf_rx': load_operation('rid_bluetooth_le_hackrf_receive.py', 'rid_indep_hackrf_rx'),
}


class IndependentActionsTest(unittest.TestCase):
    setUp = Phase1Tests.setUp
    tearDown = Phase1Tests.tearDown
    kwargs = Phase1Tests.kwargs
    detection = Phase1Tests.detection
    target = Phase1Tests.target
    status = Phase1Tests.status

    def test_hardware_actions_do_not_require_other_sdr(self):
        src = (ROOT / 'actions.py').read_text()
        tree = ast.parse(src)
        names = [n.name for n in tree.body if isinstance(n, ast.AsyncFunctionDef)]
        self.assertEqual(len(names), 12)
        self.assertFalse(any('hackrf_rx' in x and 'b210_tx' in x for x in names))
        self.assertFalse(any('b210_rx' in x and 'hackrf_tx' in x for x in names))
        for n, kind in [('rid_bluetooth_le_b210_transmit', 'USRP B2x0'),
                        ('rid_bluetooth_le_b210_receive', 'USRP B2x0'),
                        ('rid_bluetooth_le_hackrf_transmit', 'HackRF'),
                        ('rid_bluetooth_le_hackrf_receive', 'HackRF')]:
            self.assertIn("ACTION_HARDWARE['%s'] = ['%s']" % (n, kind), src)
        self.assertNotIn('require_both_radios(component)', src)

    def test_four_leaf_operations_bind_selected_radio_only(self):
        for key, cls in ACTIONS.items():
            op = cls(**self.kwargs())
            self.assertEqual(op.radio, key.split('_')[0])
            self.assertEqual(op.mode, 'tx' if key.endswith('tx') else 'rx')
            self.assertEqual(op._proc, None)
            self.assertEqual(op._lock, None)

    def test_all_four_stop_before_touching_hardware(self):
        for cls in ACTIONS.values():
            op = cls(**self.kwargs())
            op._stop = True
            asyncio.run(op.run())
        self.assertEqual(self.artifacts.created, [])

    def test_independent_tx_stimulus_and_only_one_hardware_device(self):
        for kind in ('b210_tx', 'hackrf_tx'):
            op = ACTIONS[kind](**self.kwargs())
            phases = []
            async def mock_rf(argv, phase, limit_s):
                self.assertIn('--radio', argv)
                self.assertEqual(argv[argv.index('--radio')+1], op.radio)
                self.assertEqual(argv[argv.index('--mode')+1], 'tx')
                self.assertNotIn('--output', argv)
                manifest = Path(argv[argv.index('--manifest')+1])
                manifest.write_text(json.dumps({'rf_transmission_attempted': True, 'mode': 'tx'}))
                phases.append(phase)
            op._exec = mock_rf
            asyncio.run(op.run())
            self.assertEqual(len(phases), 1)
            summary = json.loads((self.root / op.opid /
                                  ('rid_ble_%s_tx_summary.json' % op.radio)).read_text())
            self.assertEqual(summary['state'], 'transmit_finished_unverified_by_receiver')
            self.assertTrue(summary['rf_transmitted'])
            self.assertFalse(summary['rf_captured'])
            self.assertEqual(self.detections, [])
            self.assertEqual(self.targets, [])
            self.artifacts.created.clear()

    def test_independent_rx_streams_json_without_iq_artifacts(self):
        from unittest.mock import patch
        op = ACTIONS['b210_rx'](**self.kwargs())
        source = [
            {'kind': 'ready', 'radio': 'b210', 'ble_channel': 38},
            {'kind': 'packet', 'packet': {'id': 'SIM-FISSURE-01', 'crc_ok': True}},
            {'kind': 'packet', 'packet': {'id': 'SIM-FISSURE-01', 'crc_ok': True}},
            {'kind': 'summary', 'valid_crc_packets': 2, 'candidate_bursts': 4,
             'sample_blocks_dropped': 0, 'unique_ids': ['SIM-FISSURE-01']},
        ]
        script = 'import json,time\nfor obj in ' + repr(source) + ':\n print(json.dumps(obj),flush=True)\n time.sleep(.01)'
        original = asyncio.create_subprocess_exec
        async def fake_launch(*args, **kwargs):
            self.assertNotIn('--output', args)
            self.assertNotIn('--input', args)
            self.assertIn('rid_ble_live_hardware.py', ' '.join(args))
            return await original(sys.executable, '-u', '-c', script, **kwargs)
        with patch('asyncio.create_subprocess_exec', fake_launch):
            asyncio.run(op.run())
        self.assertEqual(len(self.detections), 1)
        self.assertEqual(len(self.targets), 1)
        self.assertNotIn('location', self.targets[0]['patch'])
        self.assertFalse(self.detections[0]['location_valid'])
        summary = json.loads((self.root / op.opid / 'rid_ble_b210_rx_summary.json').read_text())
        self.assertEqual(summary['state'], 'complete')
        self.assertEqual(summary['valid_crc_packets'], 2)
        self.assertEqual(summary['detections_published'], 1)
        self.assertFalse(summary['iq_recording'])
        self.assertFalse(list((self.root / op.opid).glob('*.cf32')))

    def test_receive_failure_still_registers_error_summary(self):
        from unittest.mock import patch
        op = ACTIONS['hackrf_rx'](**self.kwargs())
        original = asyncio.create_subprocess_exec
        async def fake_launch(*args, **kwargs):
            return await original(sys.executable, '-u', '-c',
                                  'import sys;sys.stderr.write("fake HackRF missing\\n");sys.exit(4)',
                                  **kwargs)
        with patch('asyncio.create_subprocess_exec', fake_launch):
            with self.assertRaisesRegex(RuntimeError,'fake HackRF missing'):
                asyncio.run(op.run())
        report = json.loads((self.root / op.opid / 'rid_ble_hackrf_rx_summary.json').read_text())
        self.assertEqual(report['state'], 'error')
        self.assertFalse(report['iq_recording'])

    def test_live_receive_stop_without_waiting_for_capture_duration(self):
        from unittest.mock import patch
        op = ACTIONS['hackrf_rx'](duration_s=0, **self.kwargs())
        original = asyncio.create_subprocess_exec
        async def fake_launch(*args, **kwargs):
            return await original(sys.executable, '-u', '-c',
                                  'import time;print("{\"kind\": \"ready\"}",flush=True);time.sleep(60)',
                                  **kwargs)
        async def run_and_stop():
            task = asyncio.create_task(op.run())
            await asyncio.sleep(.35)
            op._stop = True
            await asyncio.wait_for(task, timeout=7)
        with patch('asyncio.create_subprocess_exec', fake_launch):
            asyncio.run(run_and_stop())
        report = json.loads((self.root / op.opid / 'rid_ble_hackrf_rx_summary.json').read_text())
        self.assertEqual(report['state'], 'stopped')
        self.assertFalse(list((self.root / op.opid).glob('*.cf32')))

    def test_validation_rejects_bad_settings_before_rf(self):
        good = dict(radio='hackrf',mode='rx',channel=38,b210_args='type=b200',
                    hackrf_args='',tx_gain=40,rx_gain=55,hackrf_lna_gain=24,
                    hackrf_vga_gain=24,rx_antenna='TX/RX',duration_s=2)
        self.assertTrue(validate_options(**good))
        for wrong in ({'channel':40},{'duration_s':-1},{'duration_s':86401},{'hackrf_args':'type=foo'},
                      {'rx_antenna':'INVALID'}, {'hackrf_lna_gain':200},
                      {'radio':'not_registered'}):
            with self.assertRaises(ValueError):
                validate_options(**dict(good, **wrong))
        self.assertTrue(validate_options(**dict(good,mode='tx',duration_s=0)))
        self.assertTrue(validate_options(**dict(good,mode='rx',duration_s=0)))
        self.assertTrue(validate_options(**dict(good,mode='rx',duration_s=30)))

    def test_b210_independent_receive_supports_full_76db_gain(self):
        base = dict(radio='b210', mode='rx', channel=38,
                    b210_args='type=b200', hackrf_args='',
                    tx_gain=50, rx_gain=55, hackrf_lna_gain=24,
                    hackrf_vga_gain=24, rx_antenna='TX/RX', duration_s=0)
        for gain in (0, 60, 70, 76):
            self.assertTrue(validate_options(**dict(base, rx_gain=gain)))
        for gain in (-1, 77, 80):
            with self.assertRaises(ValueError):
                validate_options(**dict(base, rx_gain=gain))
        source = (ROOT / 'actions.py').read_text()
        schema = source.split('rid_bluetooth_le_b210_receive_schema = ')[1].split('async def ')[0]
        self.assertIn("'name': 'rx_gain'", schema)
        self.assertIn("'max': 76", schema)
        self.assertIn("'default': 55", schema)
        # Independent TX and the conducted B210 loopback retain their previous caps.
        tx_schema = source.split('rid_bluetooth_le_b210_transmit_schema = ')[1].split('async def ')[0]
        loopback_schema = source.split('rid_bluetooth_le_b210_loopback_schema = ')[1].split('async def ')[0]
        self.assertIn("'max': 60", tx_schema)
        self.assertIn("'max': 60", loopback_schema)

    def test_python38_parses_every_new_script(self):
        for filename in ['actions.py', 'scripts/rid_ble_single_sdr_hardware.py',
                         'operations/rid_ble_single_sdr.py'] + [
                         'operations/rid_bluetooth_le_%s_%s.py' % (radio, mode)
                         for radio in ('b210','hackrf') for mode in ('transmit','receive')]:
            ast.parse((ROOT / filename).read_text(), feature_version=(3, 8))


class HardwareGraphTests(unittest.TestCase):
    def test_fake_graph_uses_one_radio_per_action(self):
        class FakeRadio:
            def __init__(self): self.settings={}
            def __getattr__(self, name):
                if name.startswith('set_'):
                    return lambda *args: self.settings.__setitem__(name,args)
                if name=='get_samp_rate': return lambda: 4000000
                raise AttributeError(name)
        class GR:
            sizeof_gr_complex=8
            def top_block(self,*args):
                class TB:
                    def connect(self,*args): pass
                return TB()
        class BLOCKS:
            def file_source(self,*args): return object()
            def rotator_cc(self,*args): return object()
            def file_sink(self,*args): return object()
            def multiply_const_cc(self,*args): return object()
        class UHD:
            def __init__(self): self.rx=FakeRadio(); self.tx=FakeRadio();self.opens=[]
            def stream_args(self,**kwargs):return kwargs
            def usrp_source(self,*args):self.opens.append('RX');return self.rx
            def usrp_sink(self,*args):self.opens.append('TX');return self.tx
        class OSMO:
            def __init__(self):self.rx=FakeRadio();self.tx=FakeRadio();self.opens=[]
            def source(self,*args,**kwargs):self.opens.append('RX');return self.rx
            def sink(self,*args,**kwargs):self.opens.append('TX');return self.tx
        for radio in ('b210','hackrf'):
            for mode in ('tx',):
                driver = UHD() if radio=='b210' else OSMO()
                graph, sink = make_graph(radio,mode,'fake.cf32',38,'type=b200','',50,
                                         55,24,24,'TX/RX',(GR(),BLOCKS(),driver))
                self.assertEqual(driver.opens,[mode.upper()], (radio,mode))
                device = driver.tx if mode=='tx' else driver.rx
                self.assertIn('set_center_freq', device.settings)
                if radio=='hackrf':
                    self.assertEqual(device.settings['set_gain'][0],0)
                if radio=='b210' and mode=='rx':
                    self.assertEqual(driver.rx.settings['set_antenna'],('TX/RX',0))
