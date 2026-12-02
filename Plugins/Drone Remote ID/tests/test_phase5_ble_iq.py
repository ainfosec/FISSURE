"""Offline BLE IQ frame test vectors and FISSURE Operation contract (no RF)."""
import asyncio
import json
import numpy as np
from pathlib import Path
import tempfile
import unittest

from test_phase1 import Phase1Tests, load_operation
from rid_ble_iq import (bits_lsb, bytes_lsb, whiten_bytes, crc24_ble,
                        legacy_advertisement, inspect_advertisement, generate,
                        gfsk_iq, SAMPLE_RATE_HZ, FREQUENCIES_HZ)

IQAction = load_operation('rid_ble_iq_generate.py', 'rid_ble_iq_operation_test')


class BLEIQTests(unittest.TestCase):
    setUp = Phase1Tests.setUp
    tearDown = Phase1Tests.tearDown
    kwargs = Phase1Tests.kwargs
    detection = Phase1Tests.detection
    target = Phase1Tests.target
    status = Phase1Tests.status

    def test_known_crc_check_vector(self):
        self.assertEqual(crc24_ble(b'123456789'), bytes.fromhex('565ac2'))

    def test_official_whitening_reference_first_64_bits(self):
        # Bluetooth Core specification, LE channel-specific whitening vectors.
        expect = {37:'1011000101001011111010101000010110111100111001010110011000001101',
                  38:'0110101110100011001000100000010010011010011110111000011111110001',
                  39:'1111100011101100010100101111101010100001011011110011100101011001'}
        for channel, vector in expect.items():
            got = bits_lsb(whiten_bytes(b'\x00' * 8, channel))
            self.assertEqual(''.join(map(str, got)), vector)

    def test_all_channels_pdu_roundtrip_and_crc(self):
        for channel in FREQUENCIES_HZ:
            packet = legacy_advertisement('SIM-FISSURE-01', channel)
            decoded = inspect_advertisement(packet, channel)
            self.assertEqual(decoded['id'], 'SIM-FISSURE-01')
            self.assertTrue(decoded['crc_ok'])
            self.assertEqual(len(packet), 47)
            self.assertEqual(bytes_lsb(bits_lsb(packet)), packet)
            self.assertEqual(len(gfsk_iq(packet)), 47 * 8 * 4)

    def test_iq_phase_discriminator_recovers_packet_bits(self):
        packet = legacy_advertisement('SIM-FISSURE-01', 38)
        iq = gfsk_iq(packet)
        phase_step = np.angle(iq[1:] * np.conj(iq[:-1]))
        recovered = [int(np.mean(phase_step[k*4:k*4+3]) > 0)
                     for k in range(len(packet)*8)]
        self.assertEqual(recovered, bits_lsb(packet))

    def test_rejects_non_synthetic_and_invalid_parameters(self):
        for uas_id in ('REAL1234', '', 'SIM' + 'A'*20, 'SIM-😺'):
            with self.assertRaises((ValueError,UnicodeEncodeError)):
                legacy_advertisement(uas_id)
        with self.assertRaises(ValueError):
            generate(self.root / 'bad.cf32', self.root / 'bad.json', channel=20)
        with self.assertRaises(ValueError):
            generate(self.root / 'bad.cf32', self.root / 'bad.json', frames=50)

    def test_iq_file_and_manifest_are_consistent(self):
        iq_path = self.root / 'test_iq.cf32'
        info, meta_path = generate(iq_path, self.root / 'test_manifest.json', frames=3)
        self.assertEqual(info['iq_bytes'], iq_path.stat().st_size)
        self.assertEqual(info['iq_samples'] * 8, info['iq_bytes'])
        self.assertFalse(info['rf_transmitted'])
        self.assertTrue(info['simulated'])
        self.assertEqual(json.loads(meta_path.read_text())['global']['core:sample_rate'], SAMPLE_RATE_HZ)

    def test_fissure_operation_creates_iq_artifact_without_detections(self):
        op = IQAction(**self.kwargs())
        asyncio.run(op.run())
        self.assertEqual(len(self.artifacts.created), 1)
        files, name, typ, meta = self.artifacts.created[0]
        self.assertEqual(len(files), 3)
        self.assertEqual(typ, 'remote_id_ble_iq_stimulus')
        self.assertFalse(meta['rf_transmitted'])
        self.assertEqual(self.detections, [])
        self.assertEqual(self.targets, [])

    def test_stop_before_start_does_not_generate_file(self):
        op = IQAction(**self.kwargs())
        op._stop = True
        asyncio.run(op.run())
        self.assertEqual(len(self.artifacts.created), 0)
