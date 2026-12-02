"""Conducted-only B210 BLE 1M Remote ID RF TX/RX with independent IQ decode.

This test uses a synthetic Basic ID and produces no live Drone Target: the
message has no position. No antennas: TX/RX -> suitable attenuator -> RX2.
"""
import asyncio
import fcntl
import json
import logging
import os
from pathlib import Path
import signal
import sys
import tempfile

PLUGIN_ROOT = Path(__file__).resolve().parents[1]
FISSURE_ROOT = PLUGIN_ROOT.parent.parent
for extra in (str(FISSURE_ROOT), str(PLUGIN_ROOT / 'scripts')):
    if extra not in sys.path:
        sys.path.insert(0, extra)

from fissure.utils.plugins.operations import Operation
from rid_ble_iq import generate, basic_id_message, FREQUENCIES_HZ, SAMPLE_RATE_HZ
from rid_ble_iq_decode import sha256_file
from rid_reporting import status


class OperationMain(Operation):
    def __init__(self, uas_id='SIM-FISSURE-01', ble_channel=38, frames=12,
                 gap_ms=25, device_args='type=b200', tx_gain=50, rx_gain=55,
                 node_uid='', logger=logging.getLogger(__name__),
                 detection_callback=None, target_callback=None, status_callback=None,
                 artifact_manager=None):
        super().__init__(node_uid=node_uid, logger=logger,
                         detection_callback=detection_callback, target_callback=target_callback,
                         status_callback=status_callback, artifact_manager=artifact_manager)
        self.uas_id = str(uas_id)
        self.ble_channel = int(ble_channel)
        self.frames = int(frames)
        self.gap_ms = int(gap_ms)
        self.device_args = str(device_args)
        self.tx_gain = float(tx_gain)
        self.rx_gain = float(rx_gain)
        self._proc = None
        self._lock = None
        self._stimulus_artifact_id = ''
        self._rx_artifact_id = ''

    @staticmethod
    def get_resources():
        # As in the AIS B210 loopback: a single UHD device supplies both ports.
        # The advisory lock is scoped to this Action, not unrelated UHD apps.
        return {}

    def _acquire_lock(self):
        path = Path(tempfile.gettempdir()) / 'fissure_rid_b210_loopback.lock'
        self._lock = path.open('a+')
        try:
            fcntl.flock(self._lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            self._lock.close()
            self._lock = None
            raise RuntimeError('Another Remote ID B210 loopback is running')

    def _release_lock(self):
        if self._lock is not None:
            fcntl.flock(self._lock.fileno(), fcntl.LOCK_UN)
            self._lock.close()
            self._lock = None

    async def _stop_child(self):
        proc = self._proc
        if proc is None or proc.returncode is not None:
            return
        for sig in (signal.SIGTERM, signal.SIGKILL):
            try:
                os.killpg(proc.pid, sig)
            except ProcessLookupError:
                return
            try:
                await asyncio.wait_for(proc.wait(), timeout=3)
                return
            except asyncio.TimeoutError:
                continue
        raise RuntimeError('UHD subprocess did not exit after SIGKILL; hardware state uncertain')

    async def _exec(self, argv, phase, limit_s):
        if self._stop:
            raise asyncio.CancelledError('Stop requested before ' + phase)
        proc = await asyncio.create_subprocess_exec(
            *argv, cwd=str(PLUGIN_ROOT), stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            start_new_session=True)
        self._proc = proc
        task = asyncio.create_task(proc.communicate())
        deadline = asyncio.get_running_loop().time() + limit_s
        try:
            while not task.done():
                if self._stop:
                    raise asyncio.CancelledError('Remote ID loopback stopped during ' + phase)
                if asyncio.get_running_loop().time() >= deadline:
                    raise RuntimeError('%s exceeded %ds; hardware process will be terminated' % (phase, limit_s))
                await asyncio.wait({task}, timeout=0.2)
            stdout, stderr = await task
            if proc.returncode != 0:
                raise RuntimeError('%s failed (exit %d): %s' % (
                    phase, proc.returncode,
                    (stderr + b'\n' + stdout).decode('utf-8', 'replace')[-1600:]))
            self.logger.info('Drone Remote ID %s: %s', phase, stdout.decode('utf-8', 'replace')[-600:])
            return stdout.decode('utf-8', 'replace')
        except BaseException:
            await self._stop_child()
            if not task.done():
                try:
                    await asyncio.wait_for(task, timeout=3)
                except asyncio.TimeoutError:
                    task.cancel()
            raise
        finally:
            self._proc = None

    async def run(self):
        if not self.artifact_manager:
            raise RuntimeError('B210 loopback requires FISSURE ArtifactManager')
        basic_id_message(self.uas_id)
        if self.ble_channel not in FREQUENCIES_HZ or not 1 <= self.frames <= 20 or not 5 <= self.gap_ms <= 100:
            raise ValueError('Invalid BLE channel, frame count or gap')
        if not (0 <= self.tx_gain <= 60 and 0 <= self.rx_gain <= 60):
            raise ValueError('Invalid B210 gain')
        if any(x in self.device_args for x in ('\n', '\r', '\x00')):
            raise ValueError('Invalid UHD device arguments')
        _, folder = self.artifact_manager.create_operation_dir(self.opid)
        root = Path(folder)
        self._acquire_lock()
        tx_file = root / 'rid_b210_tx_stimulus.cf32'
        tx_manifest = root / 'rid_b210_tx_manifest.json'
        rx_file = root / 'rid_b210_rx_capture.cf32'
        rx_manifest = root / 'rid_b210_rx_manifest.json'
        decoded_file = root / 'rid_b210_decoded.json'
        outcome = root / 'rid_b210_validation.json'
        state = 'failed'
        reason = ''
        rf_attempted = False
        try:
            await status(self, 'B210: generating synthetic BLE Basic ID (no RF yet)')
            manifest, sigmf = await asyncio.get_running_loop().run_in_executor(
                None, generate, tx_file, tx_manifest, self.uas_id,
                self.ble_channel, self.frames, self.gap_ms)
            if self._stop:
                state = 'stopped_before_rf'
                return
            self._stimulus_artifact_id = str(self.create_artifact(
                files=[str(tx_file), str(tx_manifest), str(sigmf)],
                name='SYNTHETIC B210 BLE Remote ID TX Stimulus',
                artifact_type='remote_id_b210_tx_stimulus',
                metadata={'schema': 'fissure.rid.b210_stimulus.v1', 'synthetic': True,
                          'rf_transmitted': False, 'radio': 'USRP B210',
                          'ble_channel': self.ble_channel, 'uas_id': self.uas_id,
                          'center_frequency_hz': FREQUENCIES_HZ[self.ble_channel],
                          'sample_rate_hz': SAMPLE_RATE_HZ, 'tx_iq_sha256': manifest['sha256']}) or '')
            if not self._stimulus_artifact_id:
                raise RuntimeError('B210 TX stimulus Artifact registration failed')
            if self._stop:
                state = 'stopped_before_rf'
                return
            hardware = PLUGIN_ROOT / 'scripts' / 'rid_b210_rf_hardware.py'
            await status(self, 'B210: conducting finite TX/RX test (TX/RX -> attenuator -> RX2; NO ANTENNAS)')
            rf_attempted = True
            await self._exec([
                sys.executable, '-u', str(hardware), '--input', str(tx_file),
                '--output', str(rx_file), '--manifest', str(rx_manifest),
                '--channel', str(self.ble_channel), '--device-args', self.device_args,
                '--tx-gain', str(self.tx_gain), '--rx-gain', str(self.rx_gain)],
                'finite B210 RF TX/RX', limit_s=45)
            capture = json.loads(rx_manifest.read_text(encoding='utf-8'))
            if capture.get('rf_transmitted') is not True or not rx_file.is_file():
                raise RuntimeError('B210 capture completion not verified')
            self._rx_artifact_id = str(self.create_artifact(
                files=[str(rx_file), str(rx_manifest)],
                name='B210 BLE Remote ID RF RX Capture',
                artifact_type='remote_id_b210_rx_iq',
                metadata={'schema': 'fissure.rid.b210_rx.v1', 'synthetic_stimulus': True,
                          'rf_transmitted': True, 'rf_capture_complete': True,
                          'radio': 'USRP B210', 'ble_channel': self.ble_channel,
                          'center_frequency_hz': FREQUENCIES_HZ[self.ble_channel],
                          'sample_rate_hz': SAMPLE_RATE_HZ,
                          'stimulus_artifact_id': self._stimulus_artifact_id,
                          'rx_iq_sha256': sha256_file(rx_file),
                          'iq_stats': capture.get('iq_stats')}) or '')
            if not self._rx_artifact_id:
                raise RuntimeError('B210 RX IQ Artifact registration failed')
            if self._stop:
                state = 'stopped_after_capture'
                return
            await status(self, 'B210: saved captured RF IQ; searching independently for CRC-valid BLE Basic ID')
            decoder = PLUGIN_ROOT / 'scripts' / 'rid_ble_iq_decode.py'
            await self._exec([
                sys.executable, '-u', str(decoder), '--input', str(rx_file),
                '--output', str(decoded_file), '--channel', str(self.ble_channel),
                '--max-packets', '100'], 'offline BLE IQ decode', limit_s=45)
            decoded = json.loads(decoded_file.read_text(encoding='utf-8'))
            packets = decoded.get('decoded', [])
            valid_expected = sum(1 for item in packets if item.get('id') == self.uas_id and item.get('crc_ok'))
            if valid_expected:
                state = 'rf_crc_verified'
            elif decoded.get('candidate_bursts', 0):
                state = 'rf_burst_only_no_crc'
            else:
                state = 'no_detectable_rf_burst'
            reason = ('%d CRC-valid BLE packets, %d matched synthetic ID' %
                      (len(packets), valid_expected))
            await status(self, 'B210: %s (%s)' % (state, reason))
        except asyncio.CancelledError:
            state = 'stopped'
            reason = 'Operation Stop requested'
            raise
        except Exception as exc:
            state, reason = 'error', '%s: %s' % (type(exc).__name__, exc)
            await status(self, 'B210 loopback failed: %s' % reason[:260])
            self.logger.exception('B210 loopback error')
            raise
        finally:
            if self._proc is not None:
                try:
                    await self._stop_child()
                except Exception as exc:
                    state = 'error_uncertain_hardware'
                    reason = 'Failed to confirm UHD shutdown: %s' % exc
                    self.logger.error(reason)
            self._release_lock()
            report = {'schema': 'fissure.rid.b210_roundtrip.v1', 'state': state,
                      'reason': reason, 'synthetic': True, 'radio': 'USRP B210',
                      'rf_tx_attempted': rf_attempted,
                      'rf_capture_artifact_id': self._rx_artifact_id or None,
                      'stimulus_artifact_id': self._stimulus_artifact_id or None,
                      'uas_id': self.uas_id, 'channel': self.ble_channel,
                      'center_frequency_hz': FREQUENCIES_HZ[self.ble_channel],
                      'packet_decoding_evidence': 'independent_capture_IQ_CRC_check' if decoded_file.is_file() else None}
            outcome.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n', encoding='utf-8')
            validation_files = [str(outcome)]
            if decoded_file.is_file():
                validation_files.append(str(decoded_file))
            if self._stimulus_artifact_id:
                try:
                    self.create_artifact(files=validation_files,
                                         name='B210 BLE Remote ID RF Roundtrip Validation',
                                         artifact_type='remote_id_b210_validation',
                                         metadata=report)
                except Exception:
                    self.logger.exception('Could not register B210 validation Artifact')


if __name__ == '__main__':
    from fissure.utils.plugins.test_operation import run_test
    run_test(OperationMain, {}, {})
