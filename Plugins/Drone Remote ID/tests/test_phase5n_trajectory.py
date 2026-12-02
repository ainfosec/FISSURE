"""Phase 5N: moving synthetic BLE flight trajectories (no radio required)."""
import asyncio
import json
import math
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

import numpy as np

import test_phase1
from rid_ble_iq import (SAMPLE_RATE_HZ, gfsk_iq, legacy_advertisement,
                        inspect_advertisement, location_message)
from rid_ble_trajectory import (FlightPath, TrajectoryIQSource, validate_plan,
                                _distance_and_heading)
from rid_ble_single_sdr_hardware import make_graph, run

B210TX = test_phase1.load_operation('rid_bluetooth_le_b210_transmit.py', 'phase5n_b210_tx')
HackRFTX = test_phase1.load_operation('rid_bluetooth_le_hackrf_transmit.py', 'phase5n_hackrf_tx')


class TrajectoryTests(unittest.TestCase):
    setUp = test_phase1.Phase1Tests.setUp
    tearDown = test_phase1.Phase1Tests.tearDown
    kwargs = test_phase1.Phase1Tests.kwargs
    detection = test_phase1.Phase1Tests.detection
    target = test_phase1.Phase1Tests.target
    status = test_phase1.Phase1Tests.status

    def plan(self, mode='straight', **kw):
        return validate_plan(mode=mode, **kw)

    def test_straight_motion_moves_one_meter_per_second_and_heads_east(self):
        flight = FlightPath(self.plan(speed_mps=4, heading_deg=90))
        a, b = flight.at(0), flight.at(15)
        dist, _ = _distance_and_heading((a['latitude'], a['longitude'], a['altitude_m']),
                                        (b['latitude'], b['longitude'], b['altitude_m']))
        self.assertAlmostEqual(dist, 60, delta=.03)
        self.assertAlmostEqual(b['heading_deg'], 90)
        self.assertAlmostEqual(b['speed_mps'], 4)

    def test_circle_is_clockwise_with_correct_radius_and_return(self):
        plan = self.plan(mode='circle', circle_radius_m=60, speed_mps=4)
        track = FlightPath(plan)
        first = track.at(0)
        quarter = track.at(math.pi * 60 / (2 * 4))
        last = track.at(2 * math.pi * 60 / 4)
        for p in (first, quarter, last):
            dist, _ = _distance_and_heading((plan['latitude'], plan['longitude'], plan['altitude_m']),
                                            (p['latitude'], p['longitude'], p['altitude_m']))
            self.assertAlmostEqual(dist, 60, delta=.03)
        self.assertAlmostEqual(first['heading_deg'], 90, delta=.01)
        self.assertAlmostEqual(quarter['heading_deg'], 180, delta=.01)
        self.assertAlmostEqual(first['latitude'], last['latitude'], delta=1e-7)
        self.assertAlmostEqual(first['longitude'], last['longitude'], delta=1e-7)

    def test_waypoints_interpolate_altitude_and_stop_at_final_point(self):
        plan = self.plan(mode='waypoints', speed_mps=4, waypoints='40.7222,-74.02,45;40.7222,-74.0198,35')
        track = FlightPath(plan)
        a, b = track.at(0), track.at(1)
        self.assertTrue(a['vertical_speed_mps'] > 0)
        self.assertTrue(b['altitude_m'] > 35)
        finished = track.at(9999)
        self.assertAlmostEqual(finished['latitude'], 40.7222)
        self.assertAlmostEqual(finished['longitude'], -74.0198)
        self.assertEqual(finished['speed_mps'], 0)
        self.assertEqual(finished['vertical_speed_mps'], 0)

    def test_vertical_speed_packed_and_ble_crc_valid(self):
        pos = FlightPath(self.plan('waypoints', waypoints='40.7222,-74.02,45')).at(1)
        msg = location_message(pos['latitude'], pos['longitude'], pos['altitude_m'],
                               pos['speed_mps'], pos['heading_deg'], pos['vertical_speed_mps'])
        for channel in (37, 38, 39):
            row = inspect_advertisement(legacy_advertisement('SIM-FISSURE-01', channel, message=msg), channel)
            self.assertTrue(row['crc_ok'])
            self.assertEqual(row['message_type'], 'location')
            self.assertAlmostEqual(row['vertical_speed_mps'], round(pos['vertical_speed_mps'] * 2) / 2, delta=.5)
        with self.assertRaises(ValueError):
            location_message(40.722, -74.02, vertical_speed_mps=80)

    def test_iq_source_packet_and_idle_boundaries_are_sample_paced(self):
        plan = self.plan('straight')
        src = TrajectoryIQSource(plan)
        assert src.cycle_samples == SAMPLE_RATE_HZ
        out = np.empty(200000, dtype=np.complex64)
        src.fill(out)
        basic = gfsk_iq(legacy_advertisement('SIM-FISSURE-01', 37))
        self.assertTrue(np.array_equal(out[:len(basic)], basic))
        self.assertEqual(np.count_nonzero(out[len(basic):src.location_offset_samples]), 0)
        self.assertGreater(np.count_nonzero(out[src.location_offset_samples:src.location_offset_samples + len(basic)]), 0)
        self.assertEqual(np.count_nonzero(out[120000:]), 0)
        self.assertEqual(src.cursor, 200000)
        # Cross 1-second boundary in a single work call, with no pre-rendered 32 MiB cycle.
        src.cursor = SAMPLE_RATE_HZ - 3000
        across = np.empty(110000, dtype=np.complex64)
        src.fill(across)
        self.assertEqual(src._cycle, 1)
        self.assertEqual(np.count_nonzero(across[:3000]), 0)
        self.assertTrue(np.array_equal(across[3000:3000 + len(basic)], basic))
        self.assertEqual(src.cursor, SAMPLE_RATE_HZ + 107000)
        self.assertGreater(src._position['longitude'], plan['longitude'])
        self.assertLess(len(src._location), 4096)  # no route IQ file

    def test_waypoint_validation_and_bad_modes(self):
        for kwargs in (
            {'mode': 'teleport'},
            {'mode': 'circle', 'circle_radius_m': 0},
            {'mode': 'straight', 'speed_mps': 0},
            {'mode': 'waypoints', 'waypoints': ''},
            {'mode': 'waypoints', 'waypoints': '40.722,-74.020'},
            {'mode': 'waypoints', 'waypoints': 'bad,-74.019'},
            {'mode': 'waypoints', 'waypoints': '40.723,not-a-number'},
            {'mode': 'waypoints', 'waypoints': '40.723,-74.02,999999'},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                validate_plan(**kwargs)
        with self.assertRaises(ValueError):
            self.plan('waypoints', speed_mps=200, waypoints='40.72201,-74.02,500')

    def test_both_wrapper_actions_accept_patterns_and_default_static(self):
        for cls in (B210TX, HackRFTX):
            op = cls(include_location='true', trajectory_mode='circle',
                     circle_radius_m=80, **self.kwargs())
            self.assertEqual(op.trajectory_mode, 'circle')
            self.assertEqual(op.circle_radius_m, 80)
            self.assertEqual(cls(**self.kwargs()).trajectory_mode, 'static')

    def test_dynamic_action_generates_small_plan_and_preserves_hardware_args(self):
        async def check(cls):
            op = cls(include_location='true', trajectory_mode='straight',
                     duration_s=2, **self.kwargs())
            commands = []
            op._acquire_lock = lambda: None
            op._release_lock = lambda: None

            async def fake_exec(argv, phase, limit_s):
                commands.append(argv)
                Path(argv[argv.index('--manifest') + 1]).write_text('{}')

            op._exec = fake_exec
            await op.run()
            self.assertEqual(len(commands), 1)
            self.assertIn('--trajectory-plan', commands[0])
            self.assertNotIn('--input', commands[0])
            plan_path = Path(commands[0][commands[0].index('--trajectory-plan') + 1])
            self.assertTrue(plan_path.exists())
            self.assertLess(plan_path.stat().st_size, 15000)
            self.assertEqual(json.loads(plan_path.read_text())['mode'], 'straight')
            self.assertTrue(any(meta[2] == 'remote_id_ble_trajectory_plan'
                                for meta in self.artifacts.created))

        asyncio.run(check(B210TX))
        asyncio.run(check(HackRFTX))

    def test_refuses_moving_without_location_before_radio_initialization(self):
        async def check():
            op = B210TX(trajectory_mode='straight', include_location=False, **self.kwargs())
            with self.assertRaisesRegex(ValueError, 'Transmit Location/Vector'):
                await op.run()
        asyncio.run(check())

    def test_gnuradio_graph_connections_use_dynamic_source_for_both_sdrs(self):
        # Test the actual TX graph wiring without UHD/gr-osmosdr or physical radios.
        from types import SimpleNamespace

        class FakeDevice:
            def __getattr__(self, name):
                if name.startswith('set_'):
                    return lambda *args: None
                raise AttributeError(name)

            def get_samp_rate(self):
                return SAMPLE_RATE_HZ

            def get_sample_rate(self):
                return SAMPLE_RATE_HZ

        class FakeBlock:
            def __init__(self, *args, **kwargs):
                self.kwargs = kwargs

        class FakeGraph:
            def __init__(self, name):
                self.links = []

            def connect(self, left, right):
                self.links.append((left, right))

        gr = SimpleNamespace(sync_block=FakeBlock, top_block=FakeGraph,
                             sizeof_gr_complex=8)
        blocks = SimpleNamespace(file_source=lambda *args: ('old_file_source', args),
                                 rotator_cc=lambda offset: ('rotator', offset))
        plan = self.plan('circle')
        uhd = SimpleNamespace(usrp_sink=lambda *args: FakeDevice(),
                              stream_args=lambda **kw: 'fake_args')
        graph, _ = make_graph('b210', 'tx', None, 37, 'type=b200', '', 50, 55,
                              24, 24, 'TX/RX', (gr, blocks, uhd),
                              trajectory_plan=plan)
        src = graph.links[0][0][0]
        self.assertTrue(hasattr(src, 'work'))
        self.assertEqual(src.waveform.plan['mode'], 'circle')
        output = np.empty(110000, dtype=np.complex64)
        self.assertEqual(src.work([], [output]), len(output))
        self.assertGreater(np.count_nonzero(output), 0)
        hackrf = SimpleNamespace(sink=lambda **kw: FakeDevice())
        graph, _ = make_graph('hackrf', 'tx', None, 37, '', '', 40, 55,
                              24, 24, 'TX/RX', (gr, blocks, hackrf), 1000, plan)
        self.assertEqual(len(graph.links), 2)
        self.assertTrue(hasattr(graph.links[0][0][0], 'work'))
        self.assertEqual(graph.links[0][1][0][0], 'rotator')

    def test_hardware_helper_requires_plan_or_cf32_and_validates_mode(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            plan = self.plan('straight')
            p = root / 'plan.json'
            p.write_text(json.dumps(plan))
            # An invalid plan must fail before importing any GNU Radio device.
            bad = dict(plan, ble_channel=39)
            p.write_text(json.dumps(bad))
            with self.assertRaisesRegex(ValueError, 'mode/channel'):
                run('b210', 'tx', '', root / 'run.json', channel=37,
                    trajectory_plan_path=str(p))


if __name__ == '__main__':
    unittest.main()
