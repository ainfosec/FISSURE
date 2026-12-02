"""Offline PCAP extraction and Operation tests using a MOCK decoder executable.

These tests do not validate upstream OpenDroneID's protocol decoder.
"""
import asyncio
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest

from test_phase1 import Phase1Tests, load_operation
from rid_wifi_pcap import read_pcap, extract_wifi_beacons, DLT_IEEE802_11, DLT_IEEE802_11_RADIO

PCAPReplay = load_operation('rid_wifi_pcap_replay.py', 'rid_pcap_test')


def frame_with_pack(pack, radiotap=False, valid=True):
    # Beacon management frame + fixed parameters + SSID IE + ASD-STAN vendor IE.
    hdr = b'\x80\x00\x00\x00' + b'\xff'*6 + b'\x12\x34\x56\x78\x9a\xbc'*2 + b'\x00\x00'
    hdr += b'\x00'*12
    if valid:
        ie = b'\xdd' + bytes([5+len(pack)]) + b'\xfa\x0b\xbc\x0d\x01' + pack
    else:
        ie = b'\xdd' + bytes([5+len(pack)]) + b'\xfa\x0b\xbc\x01\x01' + pack
    data = hdr + b'\x00\x04TEST' + ie
    return (b'\x00\x00\x08\x00' + b'\x00'*4 + data) if radiotap else data


def make_pcap(path, frame, linktype=105, count=2):
    with Path(path).open('wb') as fh:
        fh.write(b'\xd4\xc3\xb2\xa1' + struct.pack('<HHIIII', 2, 4, 0, 0, 65535, linktype))
        for i in range(count):
            fh.write(struct.pack('<IIII', 1700000000+i, 500000, len(frame), len(frame)))
            fh.write(frame)


class Phase2Tests(unittest.TestCase):
    setUp = Phase1Tests.setUp
    tearDown = Phase1Tests.tearDown
    detection = Phase1Tests.detection
    target = Phase1Tests.target
    status = Phase1Tests.status
    kwargs = Phase1Tests.kwargs
    def test_pcap_parser_matches_vendor_ie_and_excludes_wrong_oui(self):
        pack = bytes([0xf2, 25, 1]) + bytes([0x02, 0x12]) + b'DRONE-TEST' + bytes(13)
        good = frame_with_pack(pack)
        self.assertEqual([(x[0], len(x[1])) for x in extract_wifi_beacons(good, 105)], [('12:34:56:78:9a:bc', 28)])
        self.assertEqual(list(extract_wifi_beacons(frame_with_pack(pack, valid=False), 105)), [])
        self.assertEqual(len(list(extract_wifi_beacons(frame_with_pack(pack, radiotap=True), 127))), 1)

    def test_pcap_iterator_timestamps_and_errors(self):
        pack = bytes([0xf2, 25, 1]) + bytes([0x02, 0x12]) + b'DRONE-TEST' + bytes(13)
        path = self.root / 'demo.pcap'
        make_pcap(path, frame_with_pack(pack))
        items = list(read_pcap(path))
        self.assertEqual(len(items), 2)
        self.assertEqual(items[0][0], '2023-11-14T22:13:20.500000Z')
        path.write_bytes(b'\x0a\x0d\x0d\x0a' + b'\x00'*24)
        with self.assertRaisesRegex(ValueError, 'PCAPNG'):
            list(read_pcap(path))

    def test_pcap_operation_mock_decoder_and_early_stop(self):
        async def scenario():
            pack = bytes([0xf2, 25, 1]) + bytes([0x02, 0x12]) + b'DRONE-TEST' + bytes(13)
            cap = self.root / 'demo.pcap'
            make_pcap(cap, frame_with_pack(pack), count=8)
            decoder = self.root / 'mock_decoder.py'
            decoder.write_text('#!/usr/bin/env python3\nimport sys,json\nfor line in sys.stdin:\n print(json.dumps({"ok":True,"uas_id":"TEST-ABC","id_type":1,"latitude":40.0,"longitude":-74.0,"altitude_m":35,"speed_mps":4,"heading_deg":90}), flush=True)\n')
            decoder.chmod(0o755)
            op = PCAPReplay(pcap_file=str(cap), decoder_path=str(decoder), replay_interval_s=0.2,
                            capture_origin='test', **self.kwargs())
            task = asyncio.create_task(op.run())
            # Wait for an actual decoded observation rather than assuming
            # the dependency preflight and process startup take <50 ms.
            for _ in range(200):
                if op.reporter.total:
                    break
                await asyncio.sleep(0.01)
            self.assertGreater(op.reporter.total, 0)
            op._stop = True
            await asyncio.wait_for(task, timeout=4)
            self.assertTrue(self.artifacts.created)
            self.assertEqual(self.artifacts.created[0][3]['completion_reason'], 'stopped')
            self.assertTrue(self.targets)
            self.assertTrue(self.targets[0]['patch']['simulated'])
            self.assertTrue(self.targets[0]['patch']['replayed'])
        asyncio.run(scenario())

    def test_recorded_capture_classification(self):
        async def scenario():
            pack = bytes([0xf2, 25, 1]) + bytes([0x02, 0x12]) + b'DRONE-TEST' + bytes(13)
            cap = self.root / 'demo.pcap'
            make_pcap(cap, frame_with_pack(pack), count=2)
            decoder = self.root / 'mock_decoder2.py'
            decoder.write_text('#!/usr/bin/env python3\nimport sys,json\nfor line in sys.stdin:\n print(json.dumps({"ok":True,"uas_id":"TEST-ABC","latitude":40,"longitude":-74}), flush=True)\n')
            decoder.chmod(0o755)
            op = PCAPReplay(pcap_file=str(cap), decoder_path=str(decoder), replay_interval_s=0,
                            capture_origin='recorded', **self.kwargs())
            await asyncio.wait_for(op.run(), timeout=4)
            self.assertEqual(self.artifacts.created[0][3]['recorded_records'], 2)
            self.assertFalse(self.targets[0]['patch']['simulated'])
            self.assertTrue(self.targets[0]['patch']['replayed'])
            self.assertEqual(self.detections[0]['detector'], 'rid_recorded_protocol')
        asyncio.run(scenario())


def pcapng_block(block_type, body, endian='<'):
    total = len(body) + 12
    return struct.pack(endian + 'II', block_type, total) + body + struct.pack(endian + 'I', total)


def make_pcapng(path, frame, endian='<', linktype=105, tsresol=6, packet_count=2):
    order = b'\x4d\x3c\x2b\x1a' if endian == '<' else b'\x1a\x2b\x3c\x4d'
    shb = pcapng_block(0x0a0d0d0a, order + struct.pack(endian + 'HHq', 1, 0, -1), endian)
    opt = struct.pack(endian + 'HH', 9, 1) + bytes([tsresol]) + b'\x00'*3 + struct.pack(endian + 'HH', 0, 0)
    idb = pcapng_block(1, struct.pack(endian + 'HHI', linktype, 0, 65535) + opt, endian)
    with Path(path).open('wb') as fh:
        fh.write(shb + idb)
        for i in range(packet_count):
            ticks = (1700000000 + i) * 10**tsresol + 500000
            pad = b'\x00' * ((-len(frame)) % 4)
            body = struct.pack(endian + 'IIIII', 0, ticks >> 32, ticks & 0xffffffff, len(frame), len(frame)) + frame + pad
            fh.write(pcapng_block(6, body, endian))


class Phase2FormatTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.pack = bytes([0xf2, 25, 1]) + bytes([0x02, 0x12]) + b'DRONE-TEST' + bytes(13)

    def tearDown(self):
        self.tmp.cleanup()

    def test_pcapng_little_endian_radiotap(self):
        path = self.root / 'sample.pcapng'
        make_pcapng(path, frame_with_pack(self.pack, radiotap=True), linktype=127)
        decoded = list(read_pcap(path))
        self.assertEqual(len(decoded), 2)
        self.assertEqual(decoded[0][1], '12:34:56:78:9a:bc')
        self.assertEqual(decoded[0][0], '2023-11-14T22:13:20.500000Z')

    def test_pcapng_big_endian(self):
        path = self.root / 'sample.pcapng'
        make_pcapng(path, frame_with_pack(self.pack), endian='>')
        decoded = list(read_pcap(path))
        self.assertEqual(len(decoded), 2)

    def test_pcapng_unsupported_linktype_ignored(self):
        path = self.root / 'sample.pcapng'
        make_pcapng(path, frame_with_pack(self.pack), linktype=1)
        self.assertEqual(list(read_pcap(path)), [])

    def test_pcapng_truncated_block_fails(self):
        path = self.root / 'sample.pcapng'
        make_pcapng(path, frame_with_pack(self.pack))
        path.write_bytes(path.read_bytes()[:-2])
        with self.assertRaisesRegex(ValueError, 'Truncated'):
            list(read_pcap(path))

    def test_pcapng_max_packets(self):
        path = self.root / 'sample.pcapng'
        make_pcapng(path, frame_with_pack(self.pack), packet_count=5)
        self.assertEqual(len(list(read_pcap(path, 2))), 2)

    def test_html_download_detected(self):
        path = self.root / 'bad.pcap'
        path.write_text('<!DOCTYPE html><html><body>GitHub</body></html>')
        with self.assertRaisesRegex(ValueError, 'RAW'):
            list(read_pcap(path))

    def test_old_reporter_cleanup_is_safe(self):
        async def scenario():
            # Force capture file parsing error, with old cached reporter method removed.
            class LegacyReporter:
                def __init__(self, original):
                    self._original = original
                def __getattr__(self, name):
                    if name == 'flush_targets':
                        raise AttributeError(name)
                    return getattr(self._original, name)
            op = PCAPReplay(pcap_file=str(self.root / 'bad.pcap'), decoder_path='/bin/cat', save_artifact=False)
            (self.root / 'bad.pcap').write_text('<!DOCTYPE html>')
            op.reporter = LegacyReporter(op.reporter)
            with self.assertRaisesRegex(ValueError, 'RAW'):
                await op.run()
        asyncio.run(scenario())


class Phase2PCAPNGOperationTests(Phase2Tests):
    def test_pcapng_operation_mock_decoder(self):
        async def scenario():
            pack = bytes([0xf2, 25, 1]) + bytes([0x02, 0x12]) + b'DRONE-TEST' + bytes(13)
            cap = self.root / 'demo.pcapng'
            make_pcapng(cap, frame_with_pack(pack, radiotap=True), linktype=127, packet_count=3)
            decoder = self.root / 'mock_decoder3.py'
            decoder.write_text('#!/usr/bin/env python3\nimport sys,json\nfor line in sys.stdin:\n print(json.dumps({"ok":True,"uas_id":"TEST-ABC","latitude":40.0,"longitude":-74.0}), flush=True)\n')
            decoder.chmod(0o755)
            op = PCAPReplay(pcap_file=str(cap), decoder_path=str(decoder), replay_interval_s=0,
                            capture_origin='test', **self.kwargs())
            await asyncio.wait_for(op.run(), timeout=4)
            self.assertEqual(op.reporter.total, 3)
            self.assertEqual(op.reporter.unique, 1)
            self.assertEqual(self.artifacts.created[0][3]['completion_reason'], 'complete')
        asyncio.run(scenario())


class PersistentDecoderTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.resolve_decoder = PCAPReplay.run.__globals__["resolve_decoder"]

    def tearDown(self):
        self.tmp.cleanup()

    def test_external_decoder_survives_plugin_replacement(self):
        plugin = self.root / "Plugins" / "Drone Remote ID"
        plugin_helper = plugin / "scripts" / "rid_odid_decode"
        plugin_helper.parent.mkdir(parents=True)
        plugin_helper.write_text("legacy")
        persistent = self.root / ".local/share/fissure/drone_remote_id/bin/rid_odid_decode"
        self.assertEqual(self.resolve_decoder("", plugin_root=plugin, home=self.root), plugin_helper)
        persistent.parent.mkdir(parents=True)
        persistent.write_text("persistent")
        self.assertEqual(self.resolve_decoder("", plugin_root=plugin, home=self.root), persistent)
        plugin_helper.unlink()
        self.assertEqual(self.resolve_decoder("", plugin_root=plugin, home=self.root), persistent)

    def test_explicit_override_is_preserved(self):
        other = self.root / "custom_decoder"
        self.assertEqual(self.resolve_decoder(str(other), home=self.root), other)

    def test_missing_helper_is_reported_before_any_processing(self):
        async def scenario():
            op = PCAPReplay(pcap_file=str(self.root / "valid.pcap"),
                            decoder_path=str(self.root / "missing_decoder"),
                            save_artifact=False, status_callback=status_callback)
            (self.root / "valid.pcap").write_bytes(b"any contents")
            with self.assertRaisesRegex(FileNotFoundError, "Remote ID decoder missing"):
                await op.run()
        messages = []
        async def status_callback(node_uid, opid, message):
            messages.append(message)
        asyncio.run(scenario())
        self.assertTrue(any("decoder missing" in message for message in messages))

    def test_decoder_missing_shared_library_message_surfaces(self):
        async def scenario():
            pack = bytes([0xf2, 25, 1]) + bytes([0x02, 0x12]) + b'DRONE-TEST' + bytes(13)
            cap = self.root / "sample.pcap"
            make_pcap(cap, frame_with_pack(pack), count=1)
            failing_decoder = self.root / "broken_decoder.py"
            failing_decoder.write_text('#!/usr/bin/env python3\nimport sys\nsys.stderr.write("error while loading shared libraries: libopendroneid.so\\n")\nsys.exit(127)\n')
            failing_decoder.chmod(0o755)
            op = PCAPReplay(pcap_file=str(cap), decoder_path=str(failing_decoder),
                            save_artifact=False, replay_interval_s=0)
            with self.assertRaisesRegex(RuntimeError, "libopendroneid.so"):
                await asyncio.wait_for(op.run(), timeout=5)
        asyncio.run(scenario())
