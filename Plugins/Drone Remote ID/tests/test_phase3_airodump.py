"""Offline-only tests of FISSURE WiFi-style Airodump-ng PCAP backend."""
import asyncio
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

from test_phase1 import load_operation
from test_phase2 import frame_with_pack, make_pcap
from rid_wifi_cap_tail import GrowingPcap

Receive = load_operation('rid_wifi_beacon_receive.py', 'rid_airodump_cmd_test')
BUILD = Receive.run.__globals__['build_airodump_command']
PREFLIGHT = Receive.run.__globals__['_preflight_capture']


class AirodumpPcapTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.cap = self.root / 'rid-01.cap'
        self.pack = bytes([0xf2, 25, 1]) + bytes([0x02, 0x12]) + b'DRONE-TEST' + bytes(13)
        make_pcap(self.cap, frame_with_pack(self.pack, radiotap=False), linktype=105, count=3)
        self.content = self.cap.read_bytes()

    def tearDown(self):
        self.tmp.cleanup()

    def test_wifi_source_backend_is_airodump_and_full_beacons(self):
        cmd = BUILD('/tmp/fissure-rid-test/rid', 'wlan1mon', [6], '/sbin/airodump-ng')
        self.assertEqual(cmd[:3], ['sudo', '-n', '/sbin/airodump-ng'])
        self.assertIn('--beacons', cmd)
        self.assertEqual(cmd[cmd.index('--output-format') + 1], 'pcap')
        self.assertEqual(cmd[cmd.index('--channel') + 1], '6')
        self.assertEqual(cmd[cmd.index('--write') + 1], '/tmp/fissure-rid-test/rid')
        self.assertEqual(cmd[-1], 'wlan1mon')
        self.assertFalse(any('tcpdump' in str(item) or 'tshark' in str(item) for item in cmd))

    def test_multi_channel_uses_airodump_native_hopping(self):
        cmd = BUILD('/tmp/test/rid', 'wlan1', [1, 6, 11], '/sbin/airodump-ng')
        self.assertEqual(cmd[cmd.index('--channel') + 1], '1,6,11')

    def test_all_repeated_beacons_delivered_exactly_once(self):
        tail = GrowingPcap(self.cap, max_packets=3)
        records = tail.poll()
        self.assertEqual(len(records), 3)
        self.assertEqual(records[0][1], '12:34:56:78:9a:bc')
        self.assertEqual(tail.poll(), [])
        self.assertTrue(tail.finished)

    def test_diagnostics_count_non_rid_and_test_beacons(self):
        from rid_wifi_beacon_frames import beacon_frame
        from test_phase2 import make_pcap
        capture = self.root / 'diagnostics.cap'
        frame = beacon_frame('SIM-FISSURE-01', 6)
        make_pcap(capture, frame, linktype=127, count=2)
        tail = GrowingPcap(capture)
        self.assertEqual(len(tail.poll()), 2)
        self.assertEqual(tail.seen, 2)
        self.assertEqual(tail.beacons_seen, 2)
        self.assertEqual(tail.synthetic_test_beacons_seen, 2)
        self.assertEqual(tail.remote_id_packs_seen, 2)
        self.assertEqual(tail.poll(), [])
        self.assertEqual(tail.beacons_seen, 2)  # no double-counting

    def test_unrelated_beacon_does_not_count_as_remote_id(self):
        from rid_wifi_beacon_frames import beacon_frame
        from test_phase2 import make_pcap
        capture = self.root / 'ordinary.cap'
        frame = beacon_frame('SIM-FISSURE-01', 6).replace(b'\xfa\x0b\xbc\x0d', b'\xaa\xbb\xcc\xdd')
        make_pcap(capture, frame, linktype=127, count=1)
        tail = GrowingPcap(capture)
        self.assertEqual(tail.poll(), [])
        self.assertEqual(tail.seen, 1)
        self.assertEqual(tail.beacons_seen, 1)
        self.assertEqual(tail.synthetic_test_beacons_seen, 1)
        self.assertEqual(tail.remote_id_packs_seen, 0)

    def test_partial_pcap_header_and_frame_are_not_lost(self):
        data = self.content
        self.cap.write_bytes(data[:14])
        tail = GrowingPcap(self.cap)
        self.assertEqual(tail.poll(), [])
        self.cap.write_bytes(data[:24])
        self.assertEqual(tail.poll(), [])
        self.cap.write_bytes(data[:48])
        self.assertEqual(tail.poll(), [])
        self.cap.write_bytes(data)
        self.assertEqual(len(tail.poll()), 3)
        self.assertEqual(tail.poll(), [])

    def test_rejects_unrelated_link_type(self):
        data = bytearray(self.content)
        struct.pack_into('<I', data, 20, 1)
        self.cap.write_bytes(data)
        with self.assertRaisesRegex(RuntimeError, 'link type'):
            GrowingPcap(self.cap).poll()

    def test_rejects_replaced_capture(self):
        tail = GrowingPcap(self.cap)
        self.assertEqual(len(tail.poll()), 3)
        replacement = self.root / 'new-capture.cap'
        replacement.write_bytes(self.content)
        replacement.replace(self.cap)
        with self.assertRaisesRegex(RuntimeError, 'replaced'):
            tail.poll()

    def test_preflight_checks_airodump_and_pkill_before_any_mode_change(self):
        async def scenario():
            commands=[]
            async def fake(*cmd, **kwargs):
                commands.append(cmd)
                return (0, 'allowed')
            with patch.dict(Receive.run.__globals__, {'_command': fake}):
                await PREFLIGHT('/sbin/airodump-ng', '/usr/bin/pkill')
            self.assertEqual(commands, [('sudo','-n','-l','/sbin/airodump-ng'),
                                        ('sudo','-n','-l','/usr/bin/pkill')])
        asyncio.run(scenario())

    def test_preflight_denial_raises_before_second_command(self):
        async def scenario():
            commands=[]
            async def fake(*cmd, **kwargs):
                commands.append(cmd)
                return (1, 'password required')
            with patch.dict(Receive.run.__globals__, {'_command': fake}):
                with self.assertRaisesRegex(RuntimeError,'password-prompt exemption'):
                    await PREFLIGHT('/sbin/airodump-ng', '/usr/bin/pkill')
            self.assertEqual(len(commands), 1)
        asyncio.run(scenario())

    def test_stop_checks_actual_capture_child_not_only_sudo_parent(self):
        class ParentExited:
            returncode = 0
        stop = Receive.run.__globals__['_stop_airodump']
        async def scenario():
            commands = []
            async def child_still_running(*cmd, **kwargs):
                commands.append(cmd)
                return (0, '4242')
            with patch.dict(Receive.run.__globals__, {'_command': child_still_running}):
                ok = await stop(ParentExited(), '/usr/bin/pkill', Path('/tmp/rid-unique'),
                                Receive.run.__globals__['logging'].getLogger('test'))
            self.assertFalse(ok)
            self.assertEqual(len(commands), 1)
            self.assertEqual(commands[0][0:2], ('pgrep', '-f'))
        asyncio.run(scenario())

    def test_stop_passes_only_after_capture_absent(self):
        class ParentExited:
            returncode = 0
        stop = Receive.run.__globals__['_stop_airodump']
        async def scenario():
            async def child_absent(*cmd, **kwargs):
                return (1, '')
            with patch.dict(Receive.run.__globals__, {'_command': child_absent}):
                ok = await stop(ParentExited(), '/usr/bin/pkill', Path('/tmp/rid-unique'),
                                Receive.run.__globals__['logging'].getLogger('test'))
            self.assertTrue(ok)
        asyncio.run(scenario())


    def test_posix_process_pattern_matches_real_airodump_command(self):
        """Catch PCRE-only tokens that GNU pgrep/pkill reject."""
        import subprocess
        import re as regex
        import shutil
        self.assertTrue(shutil.which('pgrep'), 'Requires Linux pgrep for native ERE check')
        prefix = str(self.root / 'rid-2026_11_17')
        pattern = Receive.run.__globals__['_capture_process_pattern'](prefix)
        command = 'sudo -n /sbin/airodump-ng --beacons --output-format pcap --write %s wlx0' % prefix
        own_wrapper = 'sudo -n /usr/bin/pkill -TERM -f ' + pattern
        # POSIX regex syntax validation with actual native pgrep, not Python re.
        result = subprocess.run(['pgrep', '-f', pattern], stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, universal_newlines=True)
        self.assertNotEqual(result.returncode, 2, result.stderr)
        self.assertNotEqual(result.returncode, 3, result.stderr)
        # The pattern must NOT select the very sudo/pkill wrapper that contains it.
        own = subprocess.run(['grep', '-E', '-q', pattern], input=own_wrapper,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             universal_newlines=True)
        self.assertEqual(own.returncode, 1, own.stderr)
        target = subprocess.run(['grep', '-E', '-q', pattern], input=command,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                universal_newlines=True)
        self.assertEqual(target.returncode, 0, target.stderr)
        changed = Receive.run.__globals__['_capture_process_pattern'](prefix + '-other')
        other = subprocess.run(['grep', '-E', '-q', pattern],
                               input='airodump-ng --write %s wlan0' % (prefix + '-other'),
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               universal_newlines=True)
        self.assertEqual(other.returncode, 1, other.stderr)
        self.assertIn('[a]irodump-ng', pattern)
        self.assertNotIn('(?:', pattern)
        self.assertNotIn(r'\s', pattern)

    def test_native_pkill_terminates_only_matching_test_process(self):
        """Offline Linux process test: no radio, privileges or system tools changed."""
        import subprocess
        import shutil
        import time
        self.assertTrue(shutil.which('pkill') and shutil.which('pgrep'))
        prefix = str(self.root / 'rid-native-process-test')
        pattern = Receive.run.__globals__['_capture_process_pattern'](prefix)
        target = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)',
                                   'airodump-ng', '--write', prefix, 'wlan0'],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                  start_new_session=True)
        other = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)',
                                  'airodump-ng', '--write', prefix+'-other', 'wlan0'],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                 start_new_session=True)
        try:
            time.sleep(0.12)
            found = subprocess.run(['pgrep', '-f', pattern], stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, universal_newlines=True)
            self.assertEqual(found.returncode, 0, found.stderr)
            self.assertIn(str(target.pid), found.stdout.split())
            self.assertNotIn(str(other.pid), found.stdout.split())
            stopped = subprocess.run(['pkill', '-TERM', '-f', pattern], stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, universal_newlines=True)
            self.assertEqual(stopped.returncode, 0, stopped.stderr)
            self.assertEqual(target.wait(timeout=2), -15)
            self.assertIsNone(other.poll(), 'Unrelated process must remain alive')
            gone = subprocess.run(['pgrep', '-f', pattern], stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, universal_newlines=True)
            self.assertEqual(gone.returncode, 1, gone.stderr)
        finally:
            for proc in (target, other):
                if proc.poll() is None:
                    proc.terminate()
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2)

    def test_invalid_prefix_is_rejected_before_stop_commands(self):
        pattern_fn = Receive.run.__globals__['_capture_process_pattern']
        with self.assertRaises(ValueError):
            pattern_fn(None)



if __name__ == '__main__':
    unittest.main()
