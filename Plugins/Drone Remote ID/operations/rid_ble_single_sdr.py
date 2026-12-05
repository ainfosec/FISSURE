"""Independent B210 or HackRF Bluetooth LE 1M receive / transmit Operation.

The four user-facing Actions select one radio only; they do NOT start a
second radio or create a paired-device loopback. The existing B210 loopback
remains available as a separate lab Action.
"""
import asyncio
import fcntl
import json
import logging
import os
import signal
from pathlib import Path
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
for extra in (str(ROOT / 'scripts'), str(ROOT / 'operations'), str(ROOT.parent.parent)):
    if extra not in sys.path:
        sys.path.insert(0, extra)

from rid_b210_loopback import OperationMain as B210Operation
from rid_ble_iq import generate, basic_id_message, location_message, FREQUENCIES_HZ, SAMPLE_RATE_HZ
from rid_ble_iq_decode import sha256_file
from rid_ble_single_sdr_hardware import validate_options
from rid_reporting import status
from rid_observations import boolean
from rid_ble_live_reporting_v1 import LiveBLEReporter
from rid_ble_periodic_tx import generate_periodic
from rid_ble_trajectory import validate_plan, FlightPath


class IndependentBLEOperation(B210Operation):
    def __init__(self, radio='b210', mode='rx', uas_id='SIM-FISSURE-01',
                 ble_channel=38, frames=12, gap_ms=25, duration_s=2,
                 device_args='type=b200', hackrf_args='', tx_gain=50, rx_gain=55,
                 hackrf_lna_gain=24, hackrf_vga_gain=24, rx_antenna='TX/RX',
                 tx_interval_ms=0, tx_lo_offset_khz=1000,
                 include_location=False, latitude=40.722, longitude=-74.020,
                 altitude_m=35.0, speed_mps=4.0, heading_deg=90.0,
                 trajectory_mode='static', circle_radius_m=60.0, waypoints='',
                 node_uid='', logger=logging.getLogger(__name__),
                 detection_callback=None, target_callback=None, status_callback=None,
                 artifact_manager=None):
        super().__init__(uas_id=uas_id, ble_channel=ble_channel, frames=frames,
                         gap_ms=gap_ms, device_args=device_args, tx_gain=tx_gain,
                         rx_gain=rx_gain, node_uid=node_uid, logger=logger,
                         detection_callback=detection_callback,
                         target_callback=target_callback,
                         status_callback=status_callback,
                         artifact_manager=artifact_manager)
        self.radio = str(radio)
        self.mode = str(mode)
        self.hackrf_args = str(hackrf_args or '')
        self.hackrf_lna_gain = float(hackrf_lna_gain)
        self.hackrf_vga_gain = float(hackrf_vga_gain)
        self.rx_antenna = str(rx_antenna)
        self.duration_s = float(duration_s)
        self.tx_interval_ms = int(tx_interval_ms)
        self.tx_lo_offset_khz = int(tx_lo_offset_khz)
        self.include_location = boolean(include_location)
        self.latitude = float(latitude)
        self.longitude = float(longitude)
        self.altitude_m = float(altitude_m)
        self.speed_mps = float(speed_mps)
        self.heading_deg = float(heading_deg)
        self.trajectory_mode = str(trajectory_mode).strip().lower()
        self.circle_radius_m = float(circle_radius_m)
        self.waypoints = str(waypoints or '')
        self._tx_artifact_id = ''
        self._rx_artifact_id = ''

    @staticmethod
    def get_resources():
        # As with AIS SDR Actions, a radio-specific advisory lock protects
        # concurrent RID operations; no dependency on a second radio.
        return {}

    def _acquire_lock(self):
        if self.radio == 'b210':
            return super()._acquire_lock()
        path = Path(tempfile.gettempdir()) / 'fissure_rid_hackrf_rf.lock'
        self._lock = path.open('a+')
        try:
            fcntl.flock(self._lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except (OSError, BlockingIOError):
            self._lock.close()
            self._lock = None
            raise RuntimeError('Another Drone Remote ID HackRF Action is using this radio')

    async def _run_stream_rx(self):
        """Stream BLE packets live; no IQ capture, offline decoder, or binary Artifact."""
        _, folder = self.artifact_manager.create_operation_dir(self.opid)
        root = Path(folder)
        summary_file = root / ('rid_ble_%s_rx_summary.json' % self.radio)
        helper = ROOT / 'scripts' / 'rid_ble_live_hardware.py'
        result = {'schema': 'fissure.rid.ble_live_rx.v1', 'radio': self.radio,
                  'mode': 'rx', 'state': 'error', 'ble_channel': self.ble_channel,
                  'center_frequency_hz': FREQUENCIES_HZ[self.ble_channel],
                  'sample_rate_hz': SAMPLE_RATE_HZ, 'duration_requested_s': self.duration_s,
                  'iq_recording': False, 'valid_crc_packets': 0,
                  'candidate_bursts': 0, 'sample_blocks_dropped': 0,
                  'iq_samples_seen': 0, 'iq_samples_dropped': 0, 'iq_samples_decoded': 0,
                  'queue_peak_blocks': 0, 'queue_capacity_blocks': 0,
                  'queue_block_samples': 0, 'stream_discontinuities': 0,
                  'duration_actual_s': 0.0,
                  'rx_gain_db': self.rx_gain if self.radio == 'b210' else None,
                  'rx_antenna': self.rx_antenna if self.radio == 'b210' else None,
                  'rx_rms_estimate': 0.0,
                  'rx_peak_estimate': 0.0,
                  'backend': 'hackrf_transfer_stdout' if self.radio == 'hackrf' else 'gnuradio_uhd',
                  'detections_published': 0, 'unique_ids': [], 'error': ''}
        reporter = LiveBLEReporter(self, detection_interval_s=5.0, target_interval_s=30.0)
        stderr_lines = []
        helper_summary = None
        ready = False
        self._acquire_lock()
        try:
            await status(self, '%s BLE live RX: waiting for valid advertisements at %.3f MHz' %
                         (self.radio.upper(), FREQUENCIES_HZ[self.ble_channel] / 1e6))
            argv = [sys.executable, '-u', str(helper), '--radio', self.radio,
                    '--channel', str(self.ble_channel), '--duration', str(self.duration_s),
                    '--b210-args', self.device_args, '--hackrf-args', self.hackrf_args,
                    '--rx-gain', str(self.rx_gain), '--rx-antenna', self.rx_antenna,
                    '--hackrf-lna-gain', str(self.hackrf_lna_gain),
                    '--hackrf-vga-gain', str(self.hackrf_vga_gain)]
            proc = await asyncio.create_subprocess_exec(
                *argv, cwd=str(ROOT), stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                start_new_session=True)
            self._proc = proc

            async def collect_stderr():
                while True:
                    line = await proc.stderr.readline()
                    if not line:
                        return
                    stderr_lines.append(line.decode('utf-8', 'replace').strip())
                    del stderr_lines[:-15]

            stderr_task = asyncio.create_task(collect_stderr())
            started = asyncio.get_running_loop().time()
            stop_sent = False
            stop_deadline = None
            try:
                while True:
                    if self._stop and not stop_sent:
                        result['state'] = 'stopped'
                        stop_sent = True
                        stop_deadline = asyncio.get_running_loop().time() + 4
                        if proc.returncode is None:
                            try:
                                os.killpg(proc.pid, signal.SIGTERM)
                            except ProcessLookupError:
                                pass
                    if stop_sent and asyncio.get_running_loop().time() > stop_deadline:
                        # The normal SIGTERM path was given time to flush its
                        # small JSON summary. Force bounded cleanup if needed.
                        break
                    if not stop_sent and not ready and asyncio.get_running_loop().time() > started + 20:
                        raise RuntimeError('BLE receiver did not initialize within 20 seconds; check SDR and dependencies')
                    if not stop_sent and self.duration_s and asyncio.get_running_loop().time() > started + self.duration_s + 20:
                        raise RuntimeError('BLE receiver did not finish within requested duration')
                    try:
                        line = await asyncio.wait_for(proc.stdout.readline(), timeout=0.25)
                    except asyncio.TimeoutError:
                        if proc.returncode is not None:
                            break
                        continue
                    if not line:
                        break
                    try:
                        event = json.loads(line.decode('utf-8'))
                    except (UnicodeError, ValueError):
                        self.logger.debug('Ignoring non-JSON BLE helper output')
                        continue
                    kind = event.get('kind')
                    if kind == 'ready':
                        ready = True
                        result['backend'] = event.get('backend', result['backend'])
                        result['state'] = 'running'
                        await status(self, '%s BLE live receiver active (no IQ files)' % self.radio.upper())
                    elif kind == 'packet':
                        packet = event.get('packet') or {}
                        if not packet.get('crc_ok') or not (packet.get('id') or
                                packet.get('message_type') == 'location'):
                            continue
                        result['valid_crc_packets'] += 1
                        await reporter.ingest(event)
                    elif kind == 'summary':
                        helper_summary = event
                        result['candidate_bursts'] = int(event.get('candidate_bursts', 0))
                        result['sample_blocks_dropped'] = int(event.get('sample_blocks_dropped', 0))
                        for field in ('iq_samples_seen', 'iq_samples_dropped', 'iq_samples_decoded',
                                      'queue_peak_blocks', 'queue_capacity_blocks',
                                      'queue_block_samples', 'stream_discontinuities'):
                            result[field] = int(event.get(field, 0))
                        result['duration_actual_s'] = float(event.get('duration_actual_s', 0.0))
                        result['rx_rms_estimate'] = float(event.get('rx_rms_estimate', 0))
                        result['rx_peak_estimate'] = float(event.get('rx_peak_estimate', 0))
                        result['backend'] = event.get('backend', result['backend'])
                        result['valid_crc_packets'] = int(event.get('valid_crc_packets', result['valid_crc_packets']))
                        if event.get('error'):
                            raise RuntimeError('Live BLE worker: ' + str(event['error']))
                    elif kind == 'error':
                        raise RuntimeError(str(event.get('error', 'BLE helper error')))
                if result['state'] != 'stopped':
                    await proc.wait()
                    if proc.returncode != 0:
                        raise RuntimeError('BLE receiver exited %s: %s' % (
                            proc.returncode, '; '.join(stderr_lines[-8:])[-1400:]))
                    if not ready or helper_summary is None:
                        raise RuntimeError('BLE receiver exited without ready/summary messages: %s' %
                                           '; '.join(stderr_lines[-8:])[-1400:])
                    result['state'] = 'complete'
                result.update(reporter.summary())
                await status(self, '%s BLE live RX %s: %d valid packets, %d IDs' % (
                    self.radio.upper(), result['state'], result['valid_crc_packets'], len(reporter.ids)))
            finally:
                if proc.returncode is None:
                    await self._stop_child()
                try:
                    await asyncio.wait_for(stderr_task, timeout=2)
                except asyncio.TimeoutError:
                    stderr_task.cancel()
        except asyncio.CancelledError:
            result['state'] = 'stopped'
            raise
        except Exception as exc:
            result['state'] = 'error'
            result['error'] = '%s: %s' % (type(exc).__name__, exc)
            self.logger.exception('BLE live RX failed: %s', result['error'])
            await status(self, 'BLE live RX failed: %s' % result['error'][:200])
            raise
        finally:
            if self._proc is not None and self._proc.returncode is None:
                try:
                    await self._stop_child()
                except Exception as exc:
                    result['state'] = 'hardware_shutdown_unverified'
                    result['error'] = str(exc)
                    self.logger.error('Cannot confirm BLE SDR process shutdown: %s', exc)
            self._proc = None
            self._release_lock()
            result.update(reporter.summary())
            summary_file.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n', encoding='utf-8')
            try:
                self.create_artifact(files=[str(summary_file)],
                                     name='%s Bluetooth LE Live RX Summary' % self.radio.upper(),
                                     artifact_type='remote_id_ble_sdr_result', metadata=result)
            except Exception:
                self.logger.exception('Failed to create BLE receive summary Artifact')

    async def run(self):
        if self._stop:
            return
        if not self.artifact_manager:
            raise RuntimeError('Bluetooth LE SDR Action requires FISSURE ArtifactManager')
        if self.ble_channel not in FREQUENCIES_HZ:
            raise ValueError('BLE channel must be 37, 38 or 39')
        if self.mode == 'tx':
            basic_id_message(self.uas_id)
            if self.trajectory_mode != 'static' and not self.include_location:
                raise ValueError('A moving flight requires Transmit Location/Vector=true')
            if self.include_location:
                location_message(self.latitude, self.longitude, self.altitude_m,
                                 self.speed_mps, self.heading_deg)
                if self.radio == 'b210' and self.frames < 2:
                    raise ValueError('Location TX needs at least two advertising frames')
            if self.tx_interval_ms and not 500 <= self.tx_interval_ms <= 2000:
                raise ValueError('HackRF TX interval must be 500..2000 ms')
            if not (1 <= self.frames <= 20 and 5 <= self.gap_ms <= 100):
                raise ValueError('Invalid synthetic BLE packet settings')
        validate_options(self.radio, self.mode, self.ble_channel, self.device_args,
                         self.hackrf_args, self.tx_gain, self.rx_gain,
                         self.hackrf_lna_gain, self.hackrf_vga_gain,
                         self.rx_antenna, self.duration_s, self.tx_lo_offset_khz)
        if self.mode == 'rx':
            return await self._run_stream_rx()
        _, folder = self.artifact_manager.create_operation_dir(self.opid)
        root = Path(folder)
        suffix = self.radio + '_' + self.mode
        waveform = root / ('rid_ble_%s_tx.cf32' % self.radio)
        waveform_manifest = root / 'rid_ble_tx_manifest.json'
        capture = root / ('rid_ble_%s_rx.cf32' % self.radio)
        capture_manifest = root / 'rid_ble_rx_manifest.json'
        decoded_path = root / 'rid_ble_rx_decoded.json'
        report_file = root / ('rid_ble_%s_summary.json' % suffix)
        helper = ROOT / 'scripts' / 'rid_ble_single_sdr_hardware.py'
        trajectory_path = root / 'rid_ble_trajectory_plan.json'
        decoder = ROOT / 'scripts' / 'rid_ble_iq_decode.py'
        result = {'schema': 'fissure.rid.ble_single_radio.v1', 'radio': self.radio,
                  'mode': self.mode, 'ble_channel': self.ble_channel,
                  'center_frequency_hz': FREQUENCIES_HZ[self.ble_channel],
                  'sample_rate_hz': SAMPLE_RATE_HZ, 'state': 'error',
                  'rf_transmitted': False, 'rf_captured': False,
                  'valid_crc_packets': 0, 'unique_ids': [], 'error': '',
                  'trajectory_mode': self.trajectory_mode if self.mode == 'tx' else None}
        self._acquire_lock()
        try:
            if self.mode == 'tx':
                await status(self, '%s BLE TX: generating synthetic Basic ID%s' % (
                    self.radio.upper(), ' + Location/Vector' if self.include_location else ''))
                dynamic = self.trajectory_mode != 'static'
                if dynamic:
                    # A streaming GNU Radio source synthesizes each 1-second
                    # position update in memory. No enormous recorded IQ route.
                    plan = validate_plan(self.trajectory_mode, self.latitude,
                                         self.longitude, self.altitude_m,
                                         self.speed_mps, self.heading_deg,
                                         self.circle_radius_m, self.waypoints,
                                         self.uas_id, self.ble_channel)
                    plan['duration_requested_s'] = self.duration_s
                    flight = FlightPath(plan)
                    plan['preview'] = [dict(t_s=t, **flight.at(t)) for t in range(
                        min(30, int(self.duration_s) if self.duration_s else 30) + 1)]
                    trajectory_path.write_text(json.dumps(plan, indent=2, sort_keys=True) + '\n',
                                               encoding='utf-8')
                    self._tx_artifact_id = str(self.create_artifact(
                        files=[str(trajectory_path)],
                        name='SYNTHETIC BLE %s Flight Plan' % self.radio.upper(),
                        artifact_type='remote_id_ble_trajectory_plan',
                        metadata={'radio': self.radio, 'uas_id': self.uas_id,
                                  'synthetic': True, 'trajectory_mode': self.trajectory_mode,
                                  'rf_transmitted': False}) or '')
                else:
                    if self.radio == 'hackrf' and self.tx_interval_ms:
                        manifest, sigmf = await asyncio.get_running_loop().run_in_executor(
                            None, generate_periodic, waveform, waveform_manifest,
                            self.uas_id, self.ble_channel, self.tx_interval_ms,
                            self.include_location, self.latitude, self.longitude,
                            self.altitude_m, self.speed_mps, self.heading_deg)
                    else:
                        manifest, sigmf = await asyncio.get_running_loop().run_in_executor(
                            None, generate, waveform, waveform_manifest,
                            self.uas_id, self.ble_channel, self.frames, self.gap_ms,
                            self.include_location, self.latitude, self.longitude,
                            self.altitude_m, self.speed_mps, self.heading_deg)
                    self._tx_artifact_id = str(self.create_artifact(
                        files=[str(waveform), str(waveform_manifest), str(sigmf)],
                        name='SYNTHETIC Bluetooth LE %s TX IQ' % self.radio.upper(),
                        artifact_type='remote_id_ble_tx_iq',
                        metadata={'radio': self.radio, 'mode': 'tx', 'uas_id': self.uas_id,
                                  'synthetic': True, 'rf_transmitted': False,
                                  'sha256': manifest['sha256'],
                                  'include_location': self.include_location}) or '')
                if self._stop:
                    result['state'] = 'stopped_before_rf'
                    return
                if not self._tx_artifact_id:
                    raise RuntimeError('Cannot register TX stimulus Artifact')
                if self._stop:
                    result['state'] = 'stopped_before_rf'
                    return
                await status(self, '%s BLE TX: controlled/shielded RF; no antennas' % self.radio.upper())
                argv = [
                    sys.executable, '-u', str(helper), '--radio', self.radio, '--mode', 'tx',
                    '--manifest', str(capture_manifest),
                    '--channel', str(self.ble_channel), '--duration', str(self.duration_s),
                    '--b210-args', self.device_args, '--hackrf-args', self.hackrf_args,
                    '--tx-gain', str(self.tx_gain),
                    '--tx-lo-offset-khz', str(self.tx_lo_offset_khz)]
                argv += (['--trajectory-plan', str(trajectory_path)] if dynamic else
                         ['--input', str(waveform)])
                await self._exec(argv,
                    '%s BLE independent transmit' % self.radio.upper(),
                    limit_s=(self.duration_s + 25 if self.duration_s else 86400))
                result['rf_transmitted'] = True
                result['state'] = 'transmit_finished_unverified_by_receiver'
                result['tx_artifact_id'] = self._tx_artifact_id
                result['hardware'] = json.loads(capture_manifest.read_text())
        except asyncio.CancelledError:
            result['state'] = 'stopped'
            raise
        except Exception as exc:
            result['state'] = 'error'
            result['error'] = '%s: %s' % (type(exc).__name__, exc)
            self.logger.exception('BLE SDR %s %s failed', self.radio, self.mode)
            await status(self, '%s BLE %s failed: %s' % (self.radio.upper(), self.mode,
                                                         result['error'][:220]))
            raise
        finally:
            if self._proc is not None:
                try:
                    await self._stop_child()
                except Exception as exc:
                    result['state'] = 'hardware_shutdown_unverified'
                    result['error'] = str(exc)
                    self.logger.error('BLE independent SDR shutdown unverified: %s', exc)
            self._release_lock()
            report_file.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n', encoding='utf-8')
            files = [str(report_file)]
            if decoded_path.is_file():
                files.append(str(decoded_path))
            if capture_manifest.is_file() and self.mode == 'tx':
                files.append(str(capture_manifest))
            try:
                self.create_artifact(
                    files=files,
                    name='%s Bluetooth LE %s Result' % (self.radio.upper(), self.mode.upper()),
                    artifact_type='remote_id_ble_sdr_result', metadata=result)
            except Exception:
                self.logger.exception('Could not register BLE SDR result Artifact')
