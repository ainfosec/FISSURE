"""Phase 5I offline 802.11 Beacon framing, adapter ownership, and lifecycle checks.

No USB adapters, privilege escalation, RF transmission, or interface commands.
"""
import asyncio
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

from test_phase1 import ROOT, Phase1Tests, load_operation

sys.path.insert(0, str(ROOT / 'scripts'))
from rid_wifi_beacon_frames import (beacon_frame, basic_id_message, message_pack,
                                    validate_channel, validate_id, TEST_MAC)
from rid_wifi_interface_lock import WiFiInterfaceLock
from rid_wifi_pcap import extract_wifi_beacons, DLT_IEEE802_11_RADIO
from rid_wifi_beacon_send import send_loop

TX = load_operation('rid_wifi_beacon_transmit.py', 'rid_wifi_beacon_tx_test')


class Phase5IWiFiTXTests(unittest.TestCase):
    setUp = Phase1Tests.setUp
    tearDown = Phase1Tests.tearDown
    kwargs = Phase1Tests.kwargs
    detection = Phase1Tests.detection
    target = Phase1Tests.target
    status = Phase1Tests.status

    def test_full_radiotap_beacon_extracts_valid_odid_messagepack(self):
        frame = beacon_frame('SIM-FISSURE-01', 6, sequence=23, counter=9)
        self.assertEqual(frame[:4], b'\x00\x00\x08\x00')
        self.assertEqual(frame[8:10], b'\x80\x00')
        self.assertEqual(frame[18:24], TEST_MAC)  # source address
        self.assertEqual(int.from_bytes(frame[30:32], 'little'), 23 << 4)
        self.assertEqual(list(extract_wifi_beacons(frame, DLT_IEEE802_11_RADIO)),
                         [('02:52:49:44:00:01', message_pack('SIM-FISSURE-01'))])
        self.assertEqual(len(message_pack('SIM-FISSURE-01')), 28)
        self.assertEqual(len(basic_id_message('SIM-FISSURE-01')), 25)
        self.assertEqual(message_pack('SIM-FISSURE-01')[:3], b'\xf2\x19\x01')
        self.assertIn(b'\x03\x01\x06', frame)
        self.assertIn(b'\xfa\x0b\xbc\x0d\x09', frame)

    def test_beacon_sequence_and_vendor_counter_advance_without_identity_change(self):
        one = beacon_frame(sequence=0, counter=0)
        two = beacon_frame(sequence=1, counter=1)
        self.assertNotEqual(one, two)
        self.assertEqual(list(extract_wifi_beacons(one, 127)),
                         list(extract_wifi_beacons(two, 127)))
        self.assertEqual(one[30:32], b'\x00\x00')
        self.assertEqual(two[30:32], b'\x10\x00')
        self.assertIn(b'\xfa\x0b\xbc\x0d\x01', two)

    def test_rejects_bad_identity_channel_interface_and_parameters(self):
        for value in ('REAL-DRONE', 'SIM' + 'x' * 24, 'SIM-🚁', ''):
            with self.assertRaises(ValueError):
                validate_id(value)
        for value in (0, 12, 36, -1):
            with self.assertRaises(ValueError):
                validate_channel(value)
        with self.assertRaises(ValueError):
            TX(wifi_interface='wlan0; rm -rf /', **self.kwargs())
        with self.assertRaises(ValueError):
            TX(interval_s=.02, **self.kwargs())
        with self.assertRaises(ValueError):
            TX(duration_s=-2, **self.kwargs())
        with self.assertRaises(ValueError):
            beacon_frame(sequence=4096)

    def test_independent_adapter_locks_and_same_interface_refusal(self):
        first = WiFiInterfaceLock('wlan0').acquire()
        second = None
        try:
            with self.assertRaisesRegex(RuntimeError, 'already used'):
                WiFiInterfaceLock('wlan0').acquire()
            with self.assertRaisesRegex(RuntimeError, 'already used'):
                WiFiInterfaceLock('wlan0mon').acquire()
            second = WiFiInterfaceLock('wlan1').acquire()
        finally:
            if second:
                second.release()
            first.release()
        again = WiFiInterfaceLock('wlan0').acquire()
        again.release()

    def test_sender_increments_and_respects_count(self):
        frames = []
        fake = types.SimpleNamespace(interface='wlan1mon', channel=6,
             uas_id='SIM-FISSURE-01', interval_s=1., duration_s=0., count=3,
             stop_file='/nonexistent/fissure-stop')
        now = [0.]
        out = io.StringIO()
        def send(frame, interface):
            self.assertEqual(interface, 'wlan1mon')
            frames.append(frame)
        with contextlib.redirect_stdout(out):
            rc = send_loop(fake, send, clock=lambda: now[0], sleeper=lambda s: now.__setitem__(0, now[0]+s))
        self.assertEqual(rc, 0)
        self.assertEqual(len(frames), 3)
        self.assertEqual([int.from_bytes(frame[30:32], 'little') for frame in frames],
                         [0, 16, 32])
        self.assertIn('DONE\t3', out.getvalue())

    def test_sender_stop_file_checked_before_any_injection(self):
        with tempfile.TemporaryDirectory() as d:
            stop = Path(d) / 'STOP'
            stop.touch()
            fake = types.SimpleNamespace(interface='wlan1', channel=6,
                uas_id='SIM-FISSURE-01', interval_s=1., duration_s=30.,
                count=0, stop_file=str(stop))
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(send_loop(fake, lambda *a: self.fail('unexpected send')), 0)

    def test_transmit_uses_selected_interface_without_touching_second_adapter(self):
        called = []
        class DummyMonitor:
            def __init__(self, interface, logger):
                called.append(('monitor', interface))
                self.capture_interface = interface
            async def start(self):
                called.append(('start', self.capture_interface))
                return self.capture_interface
            async def tune(self, channel):
                called.append(('tune', channel))
            async def close(self):
                called.append(('close', self.capture_interface))
            def mark_unsafe(self, reason):
                self.fail_if_called = reason
        class DummyProc:
            def __init__(self):
                self.returncode = 0
                self.stdout = asyncio.StreamReader()
                self.stdout.feed_data(b'READY\twlan1\nSENT\t1\nDONE\t1\n')
                self.stdout.feed_eof()
                self.stderr = asyncio.StreamReader()
                self.stderr.feed_eof()
            async def wait(self):
                return 0
        async def preflight():
            called.append(('preflight',))
        async def launch(*args, **kwargs):
            called.append(('launch', args))
            return DummyProc()
        async def safe_stop(*args, **kwargs):
            return True
        async def scenario():
            op = TX(wifi_interface='wlan1', duration_s=1, **self.kwargs())
            namespace = op.run.__globals__
            with patch.dict(namespace, {'require_wifi_interface': lambda value: value, '_preflight_sender': preflight,
                                        'WiFiMonitorSession': DummyMonitor,
                                        '_stop_sender': safe_stop}), \
                 patch.object(asyncio, 'create_subprocess_exec', new=launch):
                await op.run()
            self.assertEqual(op._send_count, 1)
            summary = json.loads((self.root / op.opid / 'rid_wifi_beacon_tx_summary.json').read_text())
            self.assertEqual(summary['transmissions_reported'], 1)
            self.assertTrue(summary['synthetic'])
            self.assertTrue(summary['sender_ready'])
            self.assertEqual(summary['sender_exit_code'], 0)
            self.assertEqual(summary['helper_error'], '')
            self.assertEqual(summary['monitor_interface'], 'wlan1')
            self.assertIn('not verified', summary['transmissions_meaning'])
        asyncio.run(scenario())
        self.assertEqual(called[:3], [('preflight',), ('monitor', 'wlan1'), ('start', 'wlan1')])
        self.assertIn(('tune', 6), called)
        self.assertIn(('close', 'wlan1'), called)
        cmd = next(c[1] for c in called if c[0] == 'launch')
        self.assertEqual(cmd[:3], ('sudo', '-n', '/usr/bin/python3'))
        self.assertIn('wlan1', cmd)
        self.assertNotIn('wlan0', cmd)

    def test_preflight_failure_never_configures_adapter(self):
        called = []
        async def rejected():
            called.append('preflight')
            raise RuntimeError('sudoers exemption missing')
        class BadMonitor:
            def __init__(self, *args):
                called.append('monitor (must not happen)')
        async def scenario():
            op = TX(wifi_interface='wlan2', **self.kwargs())
            with patch.dict(op.run.__globals__, {'require_wifi_interface': lambda value: value, '_preflight_sender': rejected,
                                                  'WiFiMonitorSession': BadMonitor}):
                with self.assertRaisesRegex(RuntimeError, 'sudoers'):
                    await op.run()
        asyncio.run(scenario())
        self.assertEqual(called, ['preflight'])


if __name__ == '__main__':
    unittest.main()
