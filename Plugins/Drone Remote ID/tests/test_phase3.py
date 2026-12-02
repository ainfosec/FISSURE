"""Phase 3 simulated live-packet stream tests; no physical NIC or RF needed."""
import asyncio
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

from test_phase1 import Phase1Tests, load_operation
from test_phase2 import frame_with_pack, make_pcap
from rid_wifi_stream import read_live_pcap
from rid_observations import normalize

Receive = load_operation('rid_wifi_beacon_receive.py', 'rid_wifi_live_test')


class FakeReader:
    def __init__(self, data):
        self.reader = asyncio.StreamReader()
        self.reader.feed_data(data)
        self.reader.feed_eof()


class Phase3StreamTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.pack = bytes([0xf2,25,1])+bytes([0x02,0x12])+b'DRONE-TEST'+bytes(13)
        self.cap = self.root/'wifi.pcap'
        make_pcap(self.cap, frame_with_pack(self.pack, radiotap=True), linktype=127, count=2)

    def tearDown(self):
        self.temp.cleanup()

    def test_stream_extracts_beacons(self):
        async def scenario():
            got=[]
            async for row in read_live_pcap(FakeReader(self.cap.read_bytes()).reader, lambda: False, 2):
                got.append(row)
            self.assertEqual(len(got), 2)
            self.assertEqual(got[0][1], '12:34:56:78:9a:bc')
        asyncio.run(scenario())

    def test_chunked_stream_preserves_partial_frame_during_timeouts(self):
        async def scenario():
            reader = asyncio.StreamReader()
            blob = self.cap.read_bytes()
            async def feeder():
                reader.feed_data(blob[:18])
                await asyncio.sleep(0.28)  # cross the parser's 250 ms poll timeout
                reader.feed_data(blob[18:42])
                await asyncio.sleep(0.28)
                reader.feed_data(blob[42:])
                reader.feed_eof()
            feeding = asyncio.create_task(feeder())
            got = []
            async for row in read_live_pcap(reader, lambda: False, 2):
                got.append(row)
            await feeding
            self.assertEqual(len(got), 2)
        asyncio.run(asyncio.wait_for(scenario(), timeout=3))

    def test_stream_rejects_ethernet_linktype(self):
        async def scenario():
            blob = bytearray(self.cap.read_bytes())
            struct.pack_into('<I', blob, 20, 1)
            with self.assertRaisesRegex(ValueError, 'link type'):
                async for _ in read_live_pcap(FakeReader(bytes(blob)).reader, lambda: False):
                    pass
        asyncio.run(scenario())

    def test_stream_stop_during_idle_wait(self):
        async def scenario():
            reader = asyncio.StreamReader()
            reader.feed_data(self.cap.read_bytes()[:24])
            should_stop = False
            async def stopper():
                nonlocal should_stop
                await asyncio.sleep(0.15)
                should_stop = True
            task=asyncio.create_task(stopper())
            async for _ in read_live_pcap(reader, lambda: should_stop):
                self.fail('Unexpected packet')
            await task
        asyncio.run(asyncio.wait_for(scenario(), timeout=2))

    def test_live_schema_explicit_origin(self):
        row={'schema':'fissure.rid.decoded_observation.v1','simulated':False,
             'replayed':False,'capture_origin':'live','timestamp_utc':'2026-11-17T12:00:00Z',
             'source':'test_live','transport':'wifi_beacon','drone':{'uas_id':'ABC'},'radio':{}}
        decoded=normalize(row)
        self.assertEqual(decoded['capture_origin'], 'live')
        self.assertEqual(decoded['position_semantics'], 'live_self_reported_not_rf_geolocation')
        row.pop('capture_origin')
        with self.assertRaisesRegex(ValueError, 'explicit live'):
            normalize(row)


class Phase3OperationTests(unittest.TestCase):
    detection = Phase1Tests.detection
    target = Phase1Tests.target
    status = Phase1Tests.status
    kwargs = Phase1Tests.kwargs

    def setUp(self):
        import signal
        Phase1Tests.setUp(self)
        self._monitor_instances = []
        instances = self._monitor_instances

        class FakeMonitor:
            def __init__(self, iface, logger):
                self.base = iface
                self.capture_interface = None
                self.closed = False
                self.unsafe = False
                instances.append(self)

            async def start(self):
                self.capture_interface = self.base + 'mon'
                return self.capture_interface

            def mark_unsafe(self, reason):
                self.unsafe = True

            async def close(self):
                self.closed = True

        self._monitor_patch = patch.dict(Receive.run.__globals__, {'WiFiMonitorSession': FakeMonitor, 'require_wifi_interface': lambda value: value})
        self._monitor_patch.start()
        self.bin = self.root / 'bin'
        self.bin.mkdir()
        self.pack = bytes([0xf2, 25, 1]) + bytes([0x02, 0x12]) + b'DRONE-TEST' + bytes(13)
        self.cap = self.root / 'demo.pcap'
        make_pcap(self.cap, frame_with_pack(self.pack, radiotap=True), linktype=127, count=3)
        self.decoder = self.root / 'decoder.py'
        self.decoder.write_text(
            '#!/usr/bin/env python3\nimport sys,json\nfor line in sys.stdin:\n'
            ' print(json.dumps({"ok":True,"uas_id":"LIVE-ABC","latitude":40.2,"longitude":-74.1,"altitude_m":21}), flush=True)\n')
        self.decoder.chmod(0o755)
        self.capture_script = self.bin / 'fake_airodump.py'
        self.capture_script.write_text(
            'import sys,time,os\n'
            'from pathlib import Path\n'
            'out=Path(sys.argv[1] + "-01.cap")\n'
            'src=Path(sys.argv[2])\n'
            'if os.environ.get("RID_TEST_NO_PCAP"):\n time.sleep(20)\n sys.exit(0)\n'
            'if os.environ.get("RID_TEST_CAPTURE_FAIL"):\n sys.stderr.write("capture failed\\n")\n sys.exit(2)\n'
            'out.write_bytes(src.read_bytes())\n'
            'time.sleep(20)\n')
        self._real_launch = asyncio.create_subprocess_exec
        async def fake_launch(*cmd, **kwargs):
            if cmd[:2] == ('sudo', '-n') and 'airodump-ng' in str(cmd[2]):
                prefix = cmd[cmd.index('--write') + 1]
                return await self._real_launch(sys.executable, str(self.capture_script),
                                               prefix, str(self.cap), **kwargs)
            return await self._real_launch(*cmd, **kwargs)
        async def fake_preflight(*args):
            if os.environ.get('RID_TEST_PERMISSION_FAIL'):
                raise RuntimeError('Missing FISSURE password-prompt exemption for airodump-ng')
        async def fake_stop(proc, pkill, prefix, logger):
            if proc is None or proc.returncode is not None:
                return True
            try:
                proc.terminate()
                await asyncio.wait_for(proc.wait(), 1)
                return True
            except asyncio.TimeoutError:
                proc.kill()
                await asyncio.wait_for(proc.wait(), 1)
                return True
        self._impl_patch = patch.dict(Receive.run.__globals__, {
            '_preflight_capture': fake_preflight,
            '_stop_airodump': fake_stop,
        })
        self._impl_patch.start()
        self._launch_patch = patch.object(asyncio, 'create_subprocess_exec', new=fake_launch)
        self._launch_patch.start()
        self._which_patch = patch.object(Receive.run.__globals__['shutil'], 'which',
                                       side_effect=lambda name: '/usr/sbin/airodump-ng' if name == 'airodump-ng' else '/usr/bin/pkill')
        self._which_patch.start()

    def tearDown(self):
        self._which_patch.stop()
        self._launch_patch.stop()
        self._impl_patch.stop()
        self._monitor_patch.stop()
        Phase1Tests.tearDown(self)

    def test_live_monitor_and_artifact(self):
        async def scenario():
            op = Receive(wifi_interface='wlan1', decoder_path=str(self.decoder),
                         duration_s=5, max_packets=3, **self.kwargs())
            await asyncio.wait_for(op.run(), timeout=5)
            self.assertEqual(op.reporter.total, 3)
            self.assertEqual(op.reporter.live_records, 3)
            self.assertEqual(len(self.detections), 1)
            self.assertEqual(self.detections[0]['detector'], 'rid_live_protocol')
            self.assertEqual(self.artifacts.created[0][3]['live_records'], 3)
            self.assertTrue(self.targets)
            self.assertTrue(self._monitor_instances[0].closed)
        asyncio.run(scenario())

    def test_live_stop_interrupts_capture(self):
        async def scenario():
            op = Receive(wifi_interface='wlan1', wifi_channels='1,6,11',
                         decoder_path=str(self.decoder), duration_s=0,
                         max_packets=0, **self.kwargs())
            task = asyncio.create_task(op.run())
            for _ in range(80):
                if op.reporter.total:
                    break
                await asyncio.sleep(.025)
            self.assertGreater(op.reporter.total, 0)
            op._stop = True
            await asyncio.wait_for(task, timeout=4)
            self.assertEqual(self.artifacts.created[0][3]['completion_reason'], 'stopped')
            self.assertTrue(self._monitor_instances[0].closed)
        asyncio.run(scenario())

    def test_empty_live_capture_is_not_mislabeled_simulated(self):
        op = Receive(wifi_interface='wlan1', decoder_path=str(self.decoder),
                     duration_s=0, max_packets=0, **self.kwargs())
        op.reporter.start()
        op.reporter.finish('stopped', diagnostics={'pcap_frames_seen': 0})
        metadata = self.artifacts.created[-1][3]
        self.assertFalse(metadata['simulated'])
        self.assertEqual(metadata['capture_diagnostics']['pcap_frames_seen'], 0)
        summary = (self.root / op.opid / 'rid_summary.txt').read_text()
        self.assertIn('Live Wi-Fi capture; no decoded', summary)

    def test_final_pcap_drain_includes_frames_written_on_capture_exit(self):
        async def scenario():
            # Capture process creates no initial PCAP; airodump's final close
            # reveals the complete file only when its process has exited.
            self.capture_script.write_text('import time\ntime.sleep(20)\n')
            earlier_stop = Receive.run.__globals__['_stop_airodump']
            async def stop_and_flush(proc, pkill, prefix, logger):
                ok = await earlier_stop(proc, pkill, prefix, logger)
                if ok:
                    Path(str(prefix) + '-01.cap').write_bytes(self.cap.read_bytes())
                return ok
            op = Receive(wifi_interface='wlan1', decoder_path=str(self.decoder),
                         duration_s=0, max_packets=0, **self.kwargs())
            with patch.dict(Receive.run.__globals__, {'_stop_airodump': stop_and_flush}):
                task = asyncio.create_task(op.run())
                for _ in range(200):
                    if any("Wi-Fi Remote ID monitoring" in status for status in self.statuses):
                        break
                    await asyncio.sleep(.01)
                self.assertTrue(any("Wi-Fi Remote ID monitoring" in status for status in self.statuses))
                op._stop = True
                await asyncio.wait_for(task, timeout=4)
            self.assertEqual(op.reporter.total, 3)
            metadata = self.artifacts.created[0][3]
            diag = metadata['capture_diagnostics']
            self.assertEqual(diag['pcap_frames_seen'], 3)
            self.assertEqual(diag['beacon_frames_seen'], 3)
            self.assertEqual(diag['remote_id_messagepacks_seen'], 3)
            self.assertEqual(diag['final_drain_messagepacks'], 3)
            self.assertEqual(len(self.detections), 0, 'No new detections after Stop')
        asyncio.run(scenario())

    def test_live_limit_finishes_without_waiting(self):
        async def scenario():
            op = Receive(wifi_interface='wlan1', decoder_path=str(self.decoder),
                         duration_s=0, max_packets=1, **self.kwargs())
            await asyncio.wait_for(op.run(), timeout=4)
            self.assertEqual(op.reporter.total, 1)
            self.assertTrue(self._monitor_instances[0].closed)
        asyncio.run(scenario())

    def test_managed_interface_can_be_prepared_automatically(self):
        async def scenario():
            op = Receive(wifi_interface='wlan1', decoder_path=str(self.decoder),
                         duration_s=1, **self.kwargs())
            await asyncio.wait_for(op.run(), timeout=4)
            self.assertEqual(self._monitor_instances[0].base, 'wlan1')
            self.assertTrue(self._monitor_instances[0].closed)
        asyncio.run(scenario())

    def test_capture_permissions_failure_precedes_monitor_setup(self):
        async def scenario():
            os.environ['RID_TEST_PERMISSION_FAIL'] = '1'
            try:
                op = Receive(wifi_interface='wlan1', decoder_path=str(self.decoder),
                             duration_s=15, **self.kwargs())
                with self.assertRaisesRegex(RuntimeError, 'password-prompt exemption'):
                    await op.run()
                self.assertFalse(self._monitor_instances)
            finally:
                os.environ.pop('RID_TEST_PERMISSION_FAIL', None)
        asyncio.run(scenario())

    def test_missing_decoder_fails_and_frees_resources(self):
        async def scenario():
            op = Receive(wifi_interface='wlan1', decoder_path='/missing/decoder',
                         **self.kwargs())
            with self.assertRaises(FileNotFoundError):
                await op.run()
            self.assertFalse(self._monitor_instances)
        asyncio.run(scenario())

    def test_capture_process_early_failure_is_reported_and_restores(self):
        async def scenario():
            os.environ['RID_TEST_CAPTURE_FAIL'] = '1'
            try:
                op = Receive(wifi_interface='wlan1', decoder_path=str(self.decoder),
                             duration_s=2, **self.kwargs())
                with self.assertRaisesRegex(RuntimeError, 'terminated unexpectedly'):
                    await asyncio.wait_for(op.run(), timeout=4)
                self.assertTrue(self._monitor_instances[0].closed)
            finally:
                os.environ.pop('RID_TEST_CAPTURE_FAIL', None)
        asyncio.run(scenario())


if __name__ == '__main__':
    unittest.main()
