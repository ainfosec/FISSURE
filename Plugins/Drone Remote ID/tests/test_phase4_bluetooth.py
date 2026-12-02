"""Bluetooth phase unit/subprocess checks. No actual Bluetooth radio used."""
import asyncio
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest

from test_phase1 import ROOT, load_operation

BRIDGE_FILE = ROOT / 'scripts' / 'rid_ble_bridge.py'
MODULE_SPEC = importlib.util.spec_from_file_location('rid_ble_bridge_tests', BRIDGE_FILE)
BRIDGE = importlib.util.module_from_spec(MODULE_SPEC)
MODULE_SPEC.loader.exec_module(BRIDGE)
BLEOp = load_operation('rid_bluetooth_receive.py', 'rid_ble_operation_unit_tests')


class BluetoothPhaseTests(unittest.TestCase):
    def test_converts_feed_units_to_si(self):
        row = {'id': 'EXAMPLE001', 'rid_source': 'ble', 'id_type': 'serial', 'lat': 40.2,
               'lon': -73.3, 'alt_geom_ft': 328.084, 'gs': 19.43844, 'track': 123,
               'rssi': -62, 'operator': {'lat': 40.21, 'lon': -73.31}}
        obj = BRIDGE.feed_row_to_observation(row, 'hci0')
        self.assertFalse(obj['simulated'])
        self.assertEqual(obj['capture_origin'], 'live')
        self.assertEqual(obj['transport'], 'ble_legacy')
        self.assertAlmostEqual(obj['drone']['altitude_m'], 100, places=4)
        self.assertAlmostEqual(obj['drone']['speed_mps'], 10, places=4)
        self.assertEqual(obj['radio']['rssi_dbm'], -62)
        from rid_observations import normalize
        self.assertEqual(normalize(obj)['uas_id'], 'EXAMPLE001')

    def test_ble5_and_missing_coordinates(self):
        obj = BRIDGE.feed_row_to_observation({'id': 'EXAMPLE002', 'rid_source': 'ble5'}, 'hci1')
        self.assertEqual(obj['transport'], 'ble_extended')
        from rid_observations import normalize
        self.assertFalse(normalize(obj)['position_valid'])
        self.assertIsNone(BRIDGE.feed_row_to_observation({'id': 'X', 'rid_source': 'wifi_beacon'}, 'hci0'))
        self.assertIsNone(BRIDGE.feed_row_to_observation({}, 'hci0'))

    def test_parameter_validation_and_hardware_availability(self):
        obj = BLEOp(adapter='hci2', duration_s=15, emit_targets=False, save_artifact=False)
        self.assertEqual(obj.get_resources(), {})
        for adapter in ('', 'not-a-device', 'wlan1', 'hci0;kill', '../hci1'):
            if adapter == '':
                self.assertEqual(BLEOp(adapter=adapter, save_artifact=False).adapter, 'hci0')
            else:
                with self.assertRaises(ValueError):
                    BLEOp(adapter=adapter, save_artifact=False)
        with self.assertRaises(ValueError):
            BLEOp(duration_s=-1, save_artifact=False)
        src = (ROOT / 'actions.py').read_text()
        self.assertIn('ACTION_HARDWARE["rid_bluetooth_receive"] = ["Computer"]', src)
        self.assertNotIn('sudo', (ROOT / 'operations' / 'rid_bluetooth_receive.py').read_text())
        self.assertNotIn('wifi_feeder', BRIDGE_FILE.read_text())

    def test_default_paths_are_plugin_specific(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            self.assertEqual(str(BLEOp.run.__globals__['resolve_dump3411'](home=p)),
                             str(p / '.local/share/fissure/drone_remote_id/dump3411'))
            self.assertEqual(str(BLEOp.run.__globals__['resolve_ble_python'](home=p)), '/usr/bin/python3')

    def test_graceful_unprivileged_stop_of_child_process(self):
        async def scenario():
            p = await asyncio.create_subprocess_exec(sys.executable, '-c', 'import time;time.sleep(60)',
                                                     start_new_session=True)
            await asyncio.sleep(0.05)
            await BLEOp.run.__globals__['_stop_child'](p, __import__('logging').getLogger('test'))
            self.assertIsNotNone(p.returncode)
        asyncio.run(scenario())

    def test_standalone_bridge_check_and_stream_with_mock_modules(self):
        """Exercise JSONL wire contract with stand-in dump3411/Bleak, not radio."""
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / 'dump3411'
            source.mkdir()
            (source / 'tracker.py').write_text('''\nclass Tracker:\n    def __init__(self, on_change=None):\n        self.on_change = on_change\n''')
            (source / 'ble_feeder.py').write_text('''\nclass BLEFeeder:\n    def __init__(self, adapter='hci0', tracker=None, verbose=False):\n        self.tracker = tracker\n    def on_advertisement(self, device, adv):\n        self.tracker.on_change('SIM-TEST-ONLY', {'id':'SIM-TEST-ONLY','id_type':'serial','rid_source':'ble','lat':43.2,'lon':-73.1,'rssi':-45})\n''')
            modules = Path(tmp) / 'modules'
            modules.mkdir()
            (modules / 'bleak.py').write_text('''\nclass BleakScanner:\n    def __init__(self, detection_callback=None, bluez=None):\n        assert bluez == {'adapter': 'hci0', 'filters': {'Transport': 'le', 'Pattern': '', 'DuplicateData': True}}, bluez\n        self.callback=detection_callback\n    async def __aenter__(self):\n        self.callback(None,None)\n        return self\n    async def __aexit__(self, *args):\n        return False\n''')
            env = os.environ.copy()
            env['PYTHONPATH'] = str(modules)
            args = [sys.executable, str(BRIDGE_FILE), '--adapter', 'hci0', '--dump3411-dir', str(source)]
            check = subprocess.run(args + ['--check'], env=env, capture_output=True, text=True, timeout=4)
            self.assertEqual(check.returncode, 0, check.stderr)
            self.assertEqual(json.loads(check.stdout)['kind'], 'check')
            proc = subprocess.Popen(args, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    text=True, start_new_session=True)
            try:
                import time
                time.sleep(1.5)
            finally:
                if proc.poll() is None:
                    os.killpg(proc.pid, signal.SIGTERM)
                stdout, stderr = proc.communicate(timeout=4)
            results = [json.loads(s) for s in stdout.splitlines() if s.strip()]
            self.assertGreaterEqual(len(results), 2, stderr)
            self.assertEqual(results[0]['kind'], 'ready')
            self.assertEqual(results[1]['kind'], 'observation')
            self.assertEqual(results[1]['observation']['drone']['uas_id'], 'SIM-TEST-ONLY')
            self.assertNotIn('C6:9A:78:35:14:02', BRIDGE_FILE.read_text())


class BluetoothOperationIntegrationTests(unittest.TestCase):
    """Actual Operation/bridge process with synthetic BLE modules, no radio."""
    def test_fissure_operation_ingests_bridge_and_exits_on_limit(self):
        from test_phase1 import ArtifactManager
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            upstream = root / 'dump3411'
            upstream.mkdir()
            (upstream / 'tracker.py').write_text('''
class Tracker:
    def __init__(self, on_change=None):
        self.on_change = on_change
''')
            (upstream / 'ble_feeder.py').write_text('''
class BLEFeeder:
    def __init__(self, adapter='hci0', tracker=None, verbose=False):
        self.tracker = tracker
    def on_advertisement(self, device, adv):
        self.tracker.on_change('TEST', {'id':'TEST','id_type':'serial','rid_source':'ble','lat':45.1,'lon':-75.2,'rssi':-41})
''')
            modules = root / 'modules'
            modules.mkdir()
            (modules / 'bleak.py').write_text('''
class BleakScanner:
    def __init__(self, detection_callback=None, bluez=None):
        assert bluez == {'adapter': 'hci1', 'filters': {'Transport': 'le', 'Pattern': '', 'DuplicateData': True}}, bluez
        self.cb = detection_callback
    async def __aenter__(self):
        self.cb(None, None)
        return self
    async def __aexit__(self, *args):
        return False
''')
            from test_phase1 import ArtifactManager
            old_path = os.environ.get('PYTHONPATH')
            os.environ['PYTHONPATH'] = str(modules)
            det = []
            targets = []
            statuses = []
            async def detect(row): det.append(row)
            async def target(**kwargs): targets.append(kwargs)
            async def status_cb(node,opid,msg): statuses.append(msg)
            try:
                op = BLEOp(adapter='hci1', ble_python=sys.executable,
                           dump3411_dir=str(upstream), duration_s=15,
                           max_observations=1, node_uid='mock-node',
                           detection_callback=detect, target_callback=target,
                           status_callback=status_cb, artifact_manager=ArtifactManager(root))
                asyncio.run(asyncio.wait_for(op.run(), timeout=9.0))
                self.assertEqual(op.reporter.total, 1)
                self.assertEqual(op.reporter.unique, 1)
                self.assertEqual(len(det), 1)
                self.assertFalse(det[0]['simulated'])
                self.assertTrue(any('scanner running' in s for s in statuses))
                self.assertTrue(any('observation_limit' in s for s in statuses))
                self.assertEqual(op.reporter.mode, 'rid_bluetooth_receive')
            finally:
                if old_path is None:
                    os.environ.pop('PYTHONPATH', None)
                else:
                    os.environ['PYTHONPATH'] = old_path


if __name__ == '__main__':
    unittest.main()
