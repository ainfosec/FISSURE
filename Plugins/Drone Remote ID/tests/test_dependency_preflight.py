"""Read-only failure-path tests: no physical adapters or privilege escalation."""
import asyncio
import sys
from pathlib import Path
import unittest
from unittest.mock import patch, AsyncMock
import test_phase1
from test_phase1 import load_operation
import rid_preflight

RX = load_operation('rid_wifi_beacon_receive.py', 'rid_preflight_rx_test')
TX = load_operation('rid_wifi_beacon_transmit.py', 'rid_preflight_tx_test')
BLE = load_operation('rid_bluetooth_receive.py', 'rid_preflight_ble_test')

class DependencyPreflightTests(unittest.TestCase):
    setUp = test_phase1.Phase1Tests.setUp
    tearDown = test_phase1.Phase1Tests.tearDown
    kwargs = test_phase1.Phase1Tests.kwargs
    detection = test_phase1.Phase1Tests.detection
    target = test_phase1.Phase1Tests.target
    status = test_phase1.Phase1Tests.status

    def test_blank_or_missing_wifi_rejected_before_any_subprocess(self):
        for operation in (RX, TX):
            for interface in ('', 'ridabsent0'):
                with self.subTest(operation=operation, interface=interface):
                    op = operation(wifi_interface=interface, **self.kwargs())
                    with patch.object(rid_preflight.socket, 'if_nametoindex', side_effect=OSError('missing')), \
                         patch.object(asyncio, 'create_subprocess_exec', new_callable=AsyncMock) as launch:
                        with self.assertRaisesRegex((ValueError, FileNotFoundError), 'Wi-Fi interface'):
                            asyncio.run(op.run())
                        launch.assert_not_called()
                    self.assertIsNone(op._monitor)
                    self.assertIsNone(op._interface_lock)
        self.assertTrue(any('does not exist on this Sensor Node' in s for s in self.statuses))
        self.assertFalse(self.detections)
        self.assertFalse(self.targets)

    def test_missing_tools_fail_before_interface_changes(self):
        op = RX(wifi_interface='wlan1', **self.kwargs())
        with patch.object(rid_preflight.socket, 'if_nametoindex', return_value=4), \
             patch.object(rid_preflight.shutil, 'which', return_value=None), \
             patch.object(asyncio, 'create_subprocess_exec', new_callable=AsyncMock) as launch:
            with self.assertRaisesRegex(FileNotFoundError, 'Missing required Sensor Node tools'):
                asyncio.run(op.run())
            launch.assert_not_called()
        self.assertIsNone(op._monitor)
        self.assertIsNone(op._interface_lock)

    def test_broken_decoder_fails_before_monitor_mode(self):
        decoder = self.root / 'broken'
        decoder.write_text('#!'+sys.executable+'\nimport sys\nsys.stderr.write("libopendroneid.so missing")\nsys.exit(127)\n')
        decoder.chmod(0o755)
        op = RX(wifi_interface='wlan1', decoder_path=str(decoder), **self.kwargs())
        with patch.object(rid_preflight.socket, 'if_nametoindex', return_value=4), \
             patch.object(rid_preflight.shutil, 'which', return_value='/bin/mock'):
            with self.assertRaisesRegex(RuntimeError, 'libopendroneid.so'):
                asyncio.run(op.run())
        self.assertIsNone(op._monitor)
        self.assertIsNone(op._interface_lock)

    def test_missing_scapy_fails_before_monitor_mode(self):
        op = TX(wifi_interface='wlan1', **self.kwargs())
        calls = []
        async def command(*args, **kwargs):
            calls.append(args)
            if '-c' in args:
                return (1, '', 'ModuleNotFoundError: scapy')
            return (0, '', '')
        with patch.object(rid_preflight.socket, 'if_nametoindex', return_value=4), \
             patch.object(rid_preflight.shutil, 'which', return_value='/bin/mock'), \
             patch.dict(op.run.__globals__, {'_command': command}):
            with self.assertRaisesRegex(RuntimeError, 'Scapy unavailable'):
                asyncio.run(op.run())
        self.assertIsNone(op._monitor)
        self.assertIsNone(op._interface_lock)
        self.assertTrue(all(c[:2] == ('sudo', '-n') for c in calls))

    def test_missing_bluetooth_source_publishes_failure(self):
        op = BLE(ble_python=sys.executable, dump3411_dir=str(self.root/'missing'), **self.kwargs())
        with patch.object(asyncio, 'create_subprocess_exec', new_callable=AsyncMock) as launch:
            with self.assertRaisesRegex(FileNotFoundError, 'dump3411'):
                asyncio.run(op.run())
            launch.assert_not_called()
        self.assertTrue(any('Bluetooth Remote ID failed' in s and 'dump3411' in s for s in self.statuses))
