"""Offline regression for the shared live SDR receive path."""
import asyncio
import json
import struct
import sys
import unittest
from unittest.mock import patch

import numpy as np

import test_phase1
from test_phase5c_independent_sdr import ACTIONS
from rid_ble_iq import legacy_advertisement, location_message, gfsk_iq
from rid_ble_live_hardware import LiveReceiver
from rid_ble_stream_decode import decode_advertisement, StreamingBLEDecoder
from rid_ble_live_reporting_v1 import LiveBLEReporter
import test_phase5d_live_reporting


class LocationReceiveTests(unittest.TestCase):
    @staticmethod
    def packets(channel=38):
        basic = legacy_advertisement('SIM-FISSURE-01', channel)
        location = legacy_advertisement('SIM-FISSURE-01', channel, message=location_message(
            -33.86882, 151.2093, 120.5, 67.5, 275, -2.5))
        return basic, location

    def test_location_decode_all_legacy_channels(self):
        for channel in (37, 38, 39):
            basic, loc = self.packets(channel)
            a, b = decode_advertisement(basic, channel), decode_advertisement(loc, channel)
            self.assertEqual(a['id'], 'SIM-FISSURE-01')
            self.assertNotIn('id', b)
            self.assertEqual(a['advertiser_mac'], b['advertiser_mac'])
            self.assertTrue(b['position_valid'])
            self.assertEqual(b['latitude'], -33.86882)
            self.assertEqual(b['longitude'], 151.2093)
            self.assertEqual(b['altitude_m'], 120.5)
            self.assertEqual(b['speed_mps'], 67.5)
            self.assertEqual(b['heading_deg'], 275)
            self.assertEqual(b['vertical_speed_mps'], -2.5)
            bad = bytearray(loc)
            bad[-1] ^= 1
            self.assertIsNone(decode_advertisement(bad, channel))

    def test_unknown_position_does_not_become_zero_marker(self):
        msg = bytearray(location_message(40, -74))
        struct.pack_into('<ii', msg, 5, 0, 0)
        pkt = legacy_advertisement('SIM-FISSURE-01', message=msg)
        result = decode_advertisement(pkt, 38)
        self.assertFalse(result['position_valid'])
        self.assertIsNone(result['latitude'])
        self.assertIsNone(result['longitude'])

    def test_stream_and_worker_forward_location_without_id(self):
        basic, loc = self.packets()
        samples = np.concatenate((np.zeros(4000, np.complex64), gfsk_iq(basic),
                                  np.zeros(5000, np.complex64), gfsk_iq(loc),
                                  np.zeros(8000, np.complex64)))
        decoder = StreamingBLEDecoder(38)
        packets = []
        for start in range(0, len(samples), 4096):
            packets.extend(decoder.feed(samples[start:start + 4096]))
        self.assertEqual([p['message_type'] for p in packets], ['basic_id', 'location'])
        events = []
        receiver = LiveReceiver(38, emit_event=events.append)
        receiver.start()
        receiver.submit(samples)
        receiver.stop()
        self.assertIsNone(receiver.error)
        self.assertEqual([e['packet']['message_type'] for e in events], ['basic_id', 'location'])
        self.assertEqual(receiver.summary()['unique_ids'], ['SIM-FISSURE-01'])
        self.assertEqual(receiver.summary()['valid_crc_packets'], 2)

    def test_same_target_first_location_and_throttled_updates(self):
        targets = []
        async def target(**kwargs): targets.append(kwargs)
        reporter = LiveBLEReporter(test_phase5d_live_reporting.ReporterTests().operation(target=target))
        a, b = (decode_advertisement(pkt, 38) for pkt in self.packets())
        async def exercise():
            await reporter.ingest({'packet': a})
            await reporter.ingest({'packet': b})
            await reporter.ingest({'packet': dict(b, latitude=-33.87)})
            reporter.ids[a['id']]['last_location_publish_mono'] -= 2
            await reporter.ingest({'packet': dict(b, latitude=-33.88)})
        asyncio.run(exercise())
        self.assertEqual(len(targets), 3)
        self.assertEqual(len({t['target_id'] for t in targets}), 1)
        self.assertNotIn('location', targets[0]['patch'])
        self.assertEqual(targets[1]['patch']['location']['lat'], -33.86882)
        self.assertEqual(targets[2]['patch']['location']['lat'], -33.88)
        self.assertEqual(reporter.summary()['location_updates_published'], 2)

    def test_unassociated_invalid_and_stale_positions_are_not_plotted(self):
        targets = []
        async def target(**kwargs): targets.append(kwargs)
        reporter = LiveBLEReporter(test_phase5d_live_reporting.ReporterTests().operation(target=target))
        a, b = (decode_advertisement(pkt, 38) for pkt in self.packets())
        async def exercise():
            await reporter.ingest({'packet': b})
            await reporter.ingest({'packet': a})
            await reporter.ingest({'packet': dict(b, advertiser_mac='00:00:00:00:00:01')})
            await reporter.ingest({'packet': dict(b, latitude=0, longitude=0)})
            key = reporter._advertiser(a)
            uid, at = reporter.advertisers[key]
            reporter.advertisers[key] = (uid, at - 61)
            await reporter.ingest({'packet': b})
        asyncio.run(exercise())
        self.assertEqual(len(targets), 1)
        self.assertNotIn('location', targets[0]['patch'])
        self.assertEqual(reporter.summary()['location_unassociated'], 3)
        self.assertEqual(reporter.summary()['location_invalid'], 1)


class LocationActionTests(unittest.TestCase):
    setUp = test_phase1.Phase1Tests.setUp
    tearDown = test_phase1.Phase1Tests.tearDown
    kwargs = test_phase1.Phase1Tests.kwargs
    detection = test_phase1.Phase1Tests.detection
    target = test_phase1.Phase1Tests.target
    status = test_phase1.Phase1Tests.status

    def test_both_receive_actions_publish_location_without_iq_artifacts(self):
        a, b = (decode_advertisement(pkt, 38) for pkt in LocationReceiveTests.packets())
        for radio in ('b210', 'hackrf'):
            self.targets.clear()
            op = ACTIONS[radio + '_rx'](**self.kwargs())
            source = [{'kind': 'ready'}, {'kind': 'packet', 'packet': a},
                      {'kind': 'packet', 'packet': b},
                      {'kind': 'summary', 'valid_crc_packets': 2}]
            script = 'import json\nfor obj in ' + repr(source) + ':\n print(json.dumps(obj),flush=True)'
            original = asyncio.create_subprocess_exec
            async def launch(*args, **kwargs):
                return await original(sys.executable, '-u', '-c', script, **kwargs)
            with patch('asyncio.create_subprocess_exec', launch):
                asyncio.run(op.run())
            self.assertEqual(len(self.targets), 2)
            self.assertEqual(self.targets[0]['target_id'], self.targets[1]['target_id'])
            self.assertEqual(self.targets[1]['patch']['location']['lat'], -33.86882)
            summary = json.loads((self.root / op.opid / ('rid_ble_%s_rx_summary.json' % radio)).read_text())
            self.assertEqual(summary['location_updates_published'], 1)
            self.assertEqual(summary['state'], 'complete')
            self.assertFalse(list((self.root / op.opid).glob('*.cf32')))
