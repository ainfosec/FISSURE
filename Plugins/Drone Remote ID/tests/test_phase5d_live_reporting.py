"""CPU-only, no device and no RF transmission tests for live BLE reporting."""
import asyncio
import ast
import json
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace

from test_phase1 import ROOT
from rid_ble_live_reporting_v1 import LiveBLEReporter
from rid_ble_periodic_tx import generate_periodic


class ReporterTests(unittest.TestCase):
    def operation(self, detection=None, target=None):
        return SimpleNamespace(detection_callback=detection, target_callback=target,
                               _stop=False, opid='unit-rid', node_uid='unit-node', ble_channel=38,
                               radio='b210', logger=__import__('logging').getLogger(__name__))

    @staticmethod
    def packet(timestamp=1780000000):
        return {'kind': 'packet', 'rx_time_unix': timestamp, 'packet': {'id': 'SIM-FISSURE-01',
                'crc_ok': True, 'raw_message_hex': '0212abcd',
                'advertiser_mac': 'aa:bb:cc:dd:ee:ff'}}

    def test_publish_detection_and_unlocated_target(self):
        detections, targets = [], []
        async def det(row): detections.append(row)
        async def tgt(**kw): targets.append(kw)
        reporter = LiveBLEReporter(self.operation(det, tgt))
        asyncio.run(reporter.ingest(self.packet()))
        self.assertEqual(len(detections), 1)
        self.assertEqual(len(targets), 1)
        self.assertFalse(detections[0]['location_valid'])
        self.assertEqual(detections[0]['frequency_hz'], 2426000000)
        self.assertNotIn('latitude', detections[0])
        self.assertNotIn('location', targets[0]['patch'])
        self.assertEqual(targets[0]['patch']['classification']['display_label'], 'SIM-FISSURE-01')
        result = reporter.summary()
        self.assertEqual(result['detections_published'], 1)
        self.assertEqual(result['target_updates_published'], 1)
        self.assertEqual(result['observations'][0]['count'], 1)

    def test_rate_limits_both_channels_of_reporting(self):
        detections, targets = [], []
        async def det(row): detections.append(row)
        async def tgt(**kw): targets.append(kw)
        reporter = LiveBLEReporter(self.operation(det, tgt))
        async def run():
            for i in range(100):
                await reporter.ingest(self.packet(1780000000 + i / 1000))
        asyncio.run(run())
        self.assertEqual(len(detections), 1)
        self.assertEqual(len(targets), 1)
        self.assertEqual(reporter.summary()['observations'][0]['count'], 100)
        self.assertEqual(reporter.summary()['detections_throttled'], 99)
        self.assertEqual(reporter.summary()['targets_throttled'], 99)

    def test_failed_callbacks_are_not_counted_as_published_or_throttled(self):
        async def failing(*args, **kwargs): raise RuntimeError('unavailable')
        reporter = LiveBLEReporter(self.operation(failing, failing))
        async def run():
            await reporter.ingest(self.packet())
            await reporter.ingest(self.packet())
        asyncio.run(run())
        r = reporter.summary()
        self.assertEqual(r['detection_callback_succeeded'], 0)
        self.assertEqual(r['target_callback_succeeded'], 0)
        self.assertEqual(r['detection_callback_failed'], 2)
        self.assertEqual(r['target_callback_failed'], 2)
        self.assertEqual(r['detections_throttled'], 0)

    def test_missing_callbacks_are_not_counted_as_published(self):
        reporter = LiveBLEReporter(self.operation())
        asyncio.run(reporter.ingest(self.packet()))
        r = reporter.summary()
        self.assertEqual(r['detections_published'], 0)
        self.assertEqual(r['target_updates_published'], 0)
        self.assertEqual(r['detection_callback_missing'], 1)
        self.assertEqual(r['target_callback_missing'], 1)

    def test_other_identifiers_do_not_collide_and_invalid_are_ignored(self):
        detected = []
        async def det(d): detected.append(d)
        reporter = LiveBLEReporter(self.operation(det))
        p = self.packet()
        p['packet']['crc_ok'] = False
        asyncio.run(reporter.ingest(p))
        p['packet']['crc_ok'] = True
        p['packet']['id'] = 'OTHER-DRONE'
        asyncio.run(reporter.ingest(p))
        self.assertEqual(reporter.summary()['unique_ids'], ['OTHER-DRONE'])
        self.assertFalse(detected[0]['simulated'])
        self.assertEqual(detected[0]['label'], 'RID OTHER-DRONE')

    def test_periodic_hackrf_tx_cycle(self):
        with tempfile.TemporaryDirectory() as td:
            iq = Path(td) / 'tx.cf32'
            manifest = Path(td) / 'tx.json'
            info, sigmf = generate_periodic(iq, manifest, interval_ms=1000)
            self.assertEqual(iq.stat().st_size, 4000000 * 8)
            self.assertEqual(info['advertising_packets_per_cycle'], 1)
            self.assertEqual(info['iq_bytes'], iq.stat().st_size)
            self.assertEqual(info['iq_samples'], 4000000)
            self.assertEqual(info['nominal_basic_id_packets_per_second'], 1)
            self.assertEqual(info['sha256'], __import__('hashlib').sha256(iq.read_bytes()).hexdigest())
            self.assertTrue(json.loads(sigmf.read_text())['annotations'])
            self.assertEqual(iq.read_bytes()[-4096:], bytes(4096))

    def test_python38_parse(self):
        for file in ('scripts/rid_ble_live_reporting_v1.py', 'scripts/rid_ble_periodic_tx.py',
                     'operations/rid_ble_single_sdr.py', 'operations/rid_bluetooth_le_b210_receive.py'):
            ast.parse((ROOT / file).read_text(), feature_version=(3, 8))

if __name__ == '__main__':
    unittest.main()
