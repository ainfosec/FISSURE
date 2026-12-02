"""Phase 5M: BLE 4 Basic ID + Location/Vector payloads and FISSURE reporting."""
import asyncio
import json
import math
import struct
import unittest

import numpy as np

import test_phase1
from rid_ble_iq import (location_message, basic_id_message, legacy_advertisement,
                        inspect_advertisement, generate, gfsk_iq, FREQUENCIES_HZ,
                        SAMPLE_RATE_HZ)
from rid_ble_periodic_tx import generate_periodic
from rid_ble_bridge import feed_row_to_observation
from rid_reporting import ObservationReporter

B210TX = test_phase1.load_operation('rid_bluetooth_le_b210_transmit.py', 'phase5m_b210_tx')
HackRFTX = test_phase1.load_operation('rid_bluetooth_le_hackrf_transmit.py', 'phase5m_hackrf_tx')


class LocationTests(unittest.TestCase):
    setUp = test_phase1.Phase1Tests.setUp
    tearDown = test_phase1.Phase1Tests.tearDown
    kwargs = test_phase1.Phase1Tests.kwargs
    detection = test_phase1.Phase1Tests.detection
    target = test_phase1.Phase1Tests.target
    status = test_phase1.Phase1Tests.status

    def test_layout_and_reference_fields(self):
        msg = location_message(40.722, -74.02, 35, 4, 90)
        self.assertEqual(len(msg), 25)
        self.assertEqual(msg[0], 0x12)  # ASTM Location/Vector, protocol version 2
        self.assertEqual((msg[1] >> 4) & 15, 2)  # airborne test status
        self.assertEqual(msg[2:5], bytes([90, 16, 0]))  # heading, m/s*4, vertical speed
        self.assertEqual(struct.unpack_from('<ii', msg, 5), (407220000, -740200000))
        self.assertEqual(struct.unpack_from('<HHH', msg, 13), (0, 2070, 0))
        self.assertEqual(struct.unpack_from('<H', msg, 21)[0], 0xFFFF)  # unknown timestamp
        self.assertEqual(msg[19:21], b'\x00\x00')  # no invented accuracy
        self.assertEqual(msg[23:25], b'\x00\x00')

    def test_roundtrip_with_gfsk_and_crc_on_three_channels(self):
        loc = location_message(-33.86882, 151.2093, 120.5, 6.25, 275)
        for channel in FREQUENCIES_HZ:
            packet = legacy_advertisement('SIM-FISSURE-01', channel=channel, message=loc)
            result = inspect_advertisement(packet, channel)
            self.assertEqual(result['message_type'], 'location')
            self.assertTrue(result['crc_ok'])
            self.assertEqual(result['latitude'], -33.86882)
            self.assertEqual(result['longitude'], 151.2093)
            self.assertEqual(result['altitude_m'], 120.5)
            self.assertEqual(result['heading_deg'], 275)
            self.assertEqual(result['speed_mps'], 6.25)
            self.assertEqual(len(gfsk_iq(packet)), 47 * 8 * 4)
        self.assertNotEqual(basic_id_message('SIM-FISSURE-01'), loc)

    def test_high_speed_code_and_rounding(self):
        m = location_message(51.5, -0.1, 20, 67.5, 225)
        self.assertEqual(m[1] & 3, 3)  # speed multiplier and EW flag
        self.assertEqual(m[2], 45)
        self.assertEqual(m[3], 5)  # 63.75 + 5*0.75 = 67.5

    def test_rejects_bad_or_ambiguous_coordinates(self):
        for values in ((0, 0, 35, 4, 90), (91, 0, 35, 4, 90),
                       (0, -181, 35, 4, 90), (40, -70, float('nan'), 4, 90),
                       (40, -70, 35, 300, 90), (40, -70, 35, 4, 361)):
            with self.assertRaises(ValueError):
                location_message(*values)
        with self.assertRaises(ValueError):
            generate(self.root / 'bad.cf32', self.root / 'bad.json',
                     frames=1, include_location=True)

    def test_generate_alternating_frames_and_manifest(self):
        path = self.root / 'alternating.cf32'
        info, sigmf = generate(path, self.root / 'alternating.json',
                              channel=37, frames=4, gap_ms=25,
                              include_location=True, latitude=40.722,
                              longitude=-74.02, altitude_m=35,
                              speed_mps=4, heading_deg=90)
        self.assertEqual(info['message_counts'], {'basic_id': 2, 'location': 2})
        self.assertEqual(info['location_packet_validation']['message_type'], 'location')
        annotations = json.loads(sigmf.read_text())['annotations']
        self.assertEqual(len(annotations), 4)
        self.assertIn('Location/Vector', annotations[1]['core:label'])
        frame_samples = 47 * 8 * 4
        gap = 25 * SAMPLE_RATE_HZ // 1000
        packets = [legacy_advertisement('SIM-FISSURE-01', 37),
                   legacy_advertisement('SIM-FISSURE-01', 37,
                                        message=location_message(40.722, -74.02, 35, 4, 90))]
        data = np.memmap(path, dtype=np.complex64)
        for i in range(4):
            start = i * (frame_samples + gap)
            self.assertTrue(np.array_equal(data[start:start + frame_samples], gfsk_iq(packets[i % 2])))
        self.assertEqual(len(data), info['iq_samples'])
        del data

    def test_periodic_cycle_includes_both_messages(self):
        path = self.root / 'periodic.cf32'
        info, sigmf = generate_periodic(path, self.root / 'periodic.json',
                                        channel=37, interval_ms=1000,
                                        include_location=True)
        self.assertEqual(info['advertising_packets_per_cycle'], 2)
        self.assertEqual(info['message_counts']['location'], 1)
        self.assertEqual(info['nominal_basic_id_packets_per_second'], 1)
        self.assertEqual(info['nominal_location_packets_per_second'], 1)
        self.assertEqual(info['iq_samples'], SAMPLE_RATE_HZ)
        self.assertEqual(info['iq_bytes'], SAMPLE_RATE_HZ * 8)
        self.assertTrue(info['cycle_is_repeated_by_tx_file_source'])

    def test_wrappers_accept_optional_location(self):
        for cls in (B210TX, HackRFTX):
            op = cls(include_location='true', latitude=40.722, longitude=-74.02,
                     altitude_m=35, speed_mps=4, heading_deg=90, **self.kwargs())
            self.assertTrue(op.include_location)
            self.assertEqual(op.latitude, 40.722)
            self.assertEqual(op.longitude, -74.02)
        self.assertFalse(B210TX(**self.kwargs()).include_location)

    def test_live_tracker_row_drives_existing_target_location(self):
        targets, detections = [], []

        async def target_callback(**kwargs):
            targets.append(kwargs)

        async def detection_callback(detection):
            detections.append(detection)

        class FakeOperation:
            opid = 'op-phase5m'
            node_uid = 'test-node'
            _stop = False
            target_callback = None
            detection_callback = None
            artifact_manager = None
            logger = None

        FakeOperation.target_callback = staticmethod(target_callback)
        FakeOperation.detection_callback = staticmethod(detection_callback)

        # Basic ID is heard first; dump3411 associates subsequent location
        # frames via the same transmitter MAC. It reports a single UAS ID.
        basic_row = {'id': 'SIM-FISSURE-01', 'id_type': 'serial',
                     'rid_source': 'ble', 'rssi': -75}
        location_row = dict(basic_row, lat=40.722, lon=-74.02,
                            gs=4 * 1.943844, alt_geom_ft=35 * 3.28084,
                            track=90)
        basic = feed_row_to_observation(basic_row, 'hci1')
        loc = feed_row_to_observation(location_row, 'hci1')
        self.assertFalse(basic['simulated'])  # transmitted live test signal
        self.assertEqual(loc['drone']['latitude'], 40.722)
        async def verify():
            r = ObservationReporter(FakeOperation(), emit_targets=True,
                                    save_artifact=False, mode='rid_bluetooth_receive')
            await r.ingest(basic)
            await r.ingest(loc)
            await r.flush_targets()
        asyncio.run(verify())
        self.assertEqual(len(detections), 1)
        self.assertEqual(len(targets), 2)
        self.assertEqual(targets[0]['target_id'], targets[1]['target_id'])
        self.assertNotIn('location', targets[0]['patch'])
        self.assertEqual(targets[1]['patch']['location']['lat'], 40.722)
        self.assertEqual(targets[1]['patch']['location']['lon'], -74.02)
        self.assertAlmostEqual(targets[1]['patch']['location']['alt'], 35)


if __name__ == '__main__':
    unittest.main()
