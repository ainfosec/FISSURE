"""Phase 5O: Wi-Fi Beacon full synthetic Basic ID + Location flight tracks.

No root, RF, airodump, USB hardware, or sudo access required.
"""
import asyncio
import contextlib
import io
import json
import math
import struct
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from test_phase1 import ROOT, Phase1Tests, load_operation

sys.path.insert(0, str(ROOT / 'scripts'))
from rid_odid_location import location_message
from rid_flight_path import FlightPath, validate_flight_plan
from rid_ble_iq import location_message as ble_location_message
from rid_ble_trajectory import FlightPath as BLEFlightPath, validate_plan as ble_validate_plan
from rid_wifi_beacon_frames import beacon_frame, message_pack, TEST_MAC
from rid_wifi_beacon_send import send_loop, _flight
from rid_wifi_pcap import extract_wifi_beacons, read_pcap

TX = load_operation('rid_wifi_beacon_transmit.py', 'rid_wifi_beacon_phase5o_test')


def loc_in_pack(frame):
    packs = list(extract_wifi_beacons(frame, 127))
    assert len(packs) == 1
    pack = packs[0][1]
    assert pack[:3] == b'\xf2\x19\x02'
    assert pack[3] == 0x02
    assert pack[28] == 0x12
    msg = pack[28:53]
    lat, lon = struct.unpack_from('<ii', msg, 5)
    altitude_encoded = struct.unpack_from('<H', msg, 15)[0]
    return (lat / 1e7, lon / 1e7, altitude_encoded / 2 - 1000), packs[0][0]


class WiFiTrajectoryTests(unittest.TestCase):
    setUp = Phase1Tests.setUp
    tearDown = Phase1Tests.tearDown
    kwargs = Phase1Tests.kwargs
    detection = Phase1Tests.detection
    target = Phase1Tests.target
    status = Phase1Tests.status

    def test_location_encoder_is_identical_between_wifi_and_ble(self):
        for args in ((40.722, -74.02, 35, 4, 90),
                     (40.7223, -74.0196, 45, 7.25, 188),
                     (-33.86, 151.21, 100, 0, 270)):
            self.assertEqual(location_message(*args), ble_location_message(*args))
            self.assertEqual(len(location_message(*args)), 25)

    def test_vendor_ie_contains_two_v2_messages_and_extracts_to_same_pack(self):
        msg = location_message(40.722, -74.02, 35, 4, 90)
        frame = beacon_frame(sequence=37, counter=12, location=msg)
        pack = message_pack('SIM-FISSURE-01', location=msg)
        self.assertEqual(pack, b'\xf2\x19\x02' + message_pack('SIM-FISSURE-01')[3:] + msg)
        self.assertEqual(len(pack), 53)
        self.assertEqual(list(extract_wifi_beacons(frame, 127)),
                         [('02:52:49:44:00:01', pack)])
        pos, mac = loc_in_pack(frame)
        self.assertEqual(pos, (40.722, -74.02, 35.0))
        self.assertEqual(mac, '02:52:49:44:00:01')
        self.assertEqual(frame[18:24], TEST_MAC)
        self.assertIn(b'\xfa\x0b\xbc\x0d\x0c\xf2\x19\x02', frame)

    def test_basic_only_remains_explicit_optout(self):
        frame = beacon_frame()
        pack = list(extract_wifi_beacons(frame, 127))[0][1]
        self.assertEqual(pack[:3], b'\xf2\x19\x01')
        self.assertEqual(len(pack), 28)
        with self.assertRaises(ValueError):
            message_pack('SIM-FISSURE-01', location=b'bad')
        with self.assertRaises(ValueError):
            message_pack('SIM-FISSURE-01', location=b'\x02' + b'\x00'*24)

    def test_action_defaults_to_basic_and_location_and_rejects_bad_routes(self):
        op = TX(wifi_interface='wlan1', **self.kwargs())
        self.assertTrue(op.include_location)
        self.assertEqual(op.trajectory_mode, 'static')
        self.assertEqual(op.flight_plan['latitude'], 40.722)
        self.assertEqual(op.flight_plan['longitude'], -74.020)
        self.assertFalse(TX(wifi_interface='wlan1', include_location='false', **self.kwargs()).include_location)
        with self.assertRaisesRegex(ValueError, 'Transmit Location/Vector'):
            TX(wifi_interface='wlan1', include_location='false', trajectory_mode='circle', **self.kwargs())
        with self.assertRaises(ValueError):
            TX(wifi_interface='wlan1', trajectory_mode='waypoints', waypoints='', **self.kwargs())
        with self.assertRaises(ValueError):
            TX(wifi_interface='wlan1', latitude=1000, **self.kwargs())

    def test_pure_python_sender_outputs_evolving_straight_positions(self):
        args = SimpleNamespace(interface='wlan1mon', channel=6, uas_id='SIM-FISSURE-01',
            interval_s=1.0, duration_s=0.0, count=4,
            include_location='true', trajectory_mode='straight',
            latitude=40.722, longitude=-74.020, altitude_m=35,
            speed_mps=4, heading_deg=90, circle_radius_m=60, waypoints='',
            stop_file='/nonexistent/phase5o_stop')
        now = [0.0]
        frames = []
        with contextlib.redirect_stdout(io.StringIO()) as stdout:
            rc = send_loop(args, lambda frame, iface: frames.append(frame),
                           clock=lambda: now[0], sleeper=lambda t: now.__setitem__(0, now[0] + t))
        self.assertEqual(rc, 0)
        self.assertEqual(len(frames), 4)
        positions = [loc_in_pack(frame)[0] for frame in frames]
        self.assertEqual(len(set(p[1] for p in positions)), 4)
        self.assertTrue(all(positions[n][1] < positions[n+1][1] for n in range(3)))
        self.assertAlmostEqual(positions[0][0], 40.722, places=6)
        self.assertEqual([int.from_bytes(frame[30:32], 'little') for frame in frames], [0,16,32,48])
        self.assertIn('DONE\t4', stdout.getvalue())

    def test_pure_python_sender_follows_circle_and_waypoints_and_holds(self):
        circle = validate_flight_plan('circle', circle_radius_m=60, speed_mps=4)
        self.assertEqual(FlightPath(circle).at(0), BLEFlightPath(ble_validate_plan('circle')).at(0))
        first = FlightPath(circle).at(0)
        quarter = FlightPath(circle).at(math.pi * 60 / 2 / 4)
        self.assertGreater(first['latitude'], circle['latitude'])
        self.assertGreater(quarter['longitude'], circle['longitude'])
        route = '40.7223,-74.0200,45;40.7223,-74.0196,35;40.7220,-74.0196,35'
        path = FlightPath(validate_flight_plan('waypoints', waypoints=route, speed_mps=4))
        start = path.at(0)
        end = path.at(999)
        self.assertAlmostEqual(start['latitude'], 40.722)
        self.assertAlmostEqual(end['latitude'], 40.7220)
        self.assertAlmostEqual(end['longitude'], -74.0196)
        self.assertEqual(end['speed_mps'], 0)
        self.assertEqual(end['altitude_m'], 35)
        self.assertEqual(len(path.segments), 3)

    def test_generated_full_message_pack_survives_classic_pcap_reader(self):
        msg = location_message(40.7223, -74.0196, 45, 4, 90)
        frame = beacon_frame(location=msg)
        with tempfile.TemporaryDirectory() as td:
            capture = Path(td) / 'test_rid_beacon.pcap'
            header = struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 127)
            record = struct.pack('<IIII', 100, 0, len(frame), len(frame))
            capture.write_bytes(header + record + frame)
            output = list(read_pcap(capture))
        self.assertEqual(len(output), 1)
        self.assertEqual(output[0][1], '02:52:49:44:00:01')
        self.assertEqual(output[0][2], message_pack('SIM-FISSURE-01', msg))
        self.assertEqual(output[0][2][:3], b'\xf2\x19\x02')

    def test_waypoint_sender_climbs_and_hovers_at_final_destination(self):
        now = [0.0]
        args = SimpleNamespace(interface='wlan1mon', channel=6, uas_id='SIM-FISSURE-01',
            interval_s=10., duration_s=0., count=5, stop_file='/nonexistent/phase5o_stop',
            include_location='true', trajectory_mode='waypoints', latitude=40.722,
            longitude=-74.020, altitude_m=35., speed_mps=4., heading_deg=90.,
            circle_radius_m=60.,
            waypoints='40.7223,-74.0200,45;40.7223,-74.0196,35;40.7220,-74.0196,35')
        frames = []
        with contextlib.redirect_stdout(io.StringIO()):
            rc = send_loop(args, lambda frame, iface: frames.append(frame),
                clock=lambda: now[0], sleeper=lambda t: now.__setitem__(0, now[0] + t))
        self.assertEqual(rc, 0)
        positions = [loc_in_pack(frame)[0] for frame in frames]
        self.assertEqual(len(positions), 5)
        self.assertEqual(positions[0][2], 35.)
        self.assertGreater(positions[1][2], 35.)
        self.assertAlmostEqual(positions[-1][0], 40.722, places=6)
        self.assertAlmostEqual(positions[-1][1], -74.0196, places=6)
        self.assertEqual(positions[-1], positions[-2])

    def test_action_launch_passes_flight_fields_preserves_adapter_and_writes_summary(self):
        seen = []
        class FakeMonitor:
            def __init__(self, interface, logger):
                seen.append(('monitor', interface))
            async def start(self):
                seen.append(('start',))
                return 'wlan1mon'
            async def tune(self, channel):
                seen.append(('tune', channel))
            async def close(self):
                seen.append(('close',))
            def mark_unsafe(self, reason):
                raise AssertionError(reason)
        class FakeProc:
            returncode = 0
            def __init__(self):
                self.pid = 10000
                self.stdout = asyncio.StreamReader()
                self.stdout.feed_data(b'READY\twlan1mon\nSENT\t1\nDONE\t1\n')
                self.stdout.feed_eof()
                self.stderr = asyncio.StreamReader()
                self.stderr.feed_eof()
            async def wait(self):
                return 0
        async def preflight():
            seen.append(('preflight',))
        async def launch(*argv, **kw):
            seen.append(('argv', argv))
            return FakeProc()
        async def safe_stop(*args, **kw):
            seen.append(('stop',))
            return True
        async def run():
            op = TX(wifi_interface='wlan1', trajectory_mode='circle', circle_radius_m=75,
                    duration_s=1, **self.kwargs())
            with patch.dict(op.run.__globals__, {'require_wifi_interface': lambda value: value, '_preflight_sender': preflight,
                          'WiFiMonitorSession': FakeMonitor, '_stop_sender': safe_stop}), \
                 patch.object(asyncio, 'create_subprocess_exec', new=launch):
                await op.run()
            report = json.loads((self.root/op.opid/'rid_wifi_beacon_tx_summary.json').read_text())
            self.assertTrue(report['include_location'])
            self.assertEqual(report['messages_per_beacon'], 2)
            self.assertEqual(report['trajectory_mode'], 'circle')
            self.assertEqual(report['flight_plan']['circle_radius_m'], 75)
        asyncio.run(run())
        argv = next(item[1] for item in seen if item[0] == 'argv')
        self.assertEqual(argv[:3], ('sudo','-n','/usr/bin/python3'))
        self.assertEqual(argv[argv.index('--include-location') + 1], 'true')
        self.assertEqual(argv[argv.index('--trajectory-mode') + 1], 'circle')
        self.assertEqual(argv[argv.index('--circle-radius-m') + 1], '75.0')
        self.assertIn(('tune', 6), seen)
        self.assertIn(('stop',), seen)
        self.assertIn(('close',), seen)

    def test_privileged_sender_modules_import_with_stock_python(self):
        result = subprocess.run(['/usr/bin/python3', '-c',
            'import sys; sys.path.insert(0, ' + repr(str(ROOT/'scripts')) + '); '
            'import rid_wifi_beacon_frames, rid_wifi_beacon_send, rid_flight_path, rid_odid_location'],
            text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == '__main__':
    unittest.main()
