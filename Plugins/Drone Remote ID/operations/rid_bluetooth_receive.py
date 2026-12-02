"""Receive BLE 4 / BLE 5 OpenDroneID on a specified BlueZ controller.

Launches the upstream dump3411 BLE-only decoder under Python >=3.10 in a
managed child process. FISSURE itself may be running Python 3.8 on other nodes.
No privileged Wi-Fi operations or new system services are started.
"""
import asyncio
import json
import logging
import os
from pathlib import Path
import re
import signal
import sys
import time

PLUGIN_ROOT = Path(__file__).resolve().parents[1]
FISSURE_ROOT = PLUGIN_ROOT.parent.parent
for folder in (str(FISSURE_ROOT), str(PLUGIN_ROOT / 'scripts')):
    if folder not in sys.path:
        sys.path.insert(0, folder)

from fissure.utils.plugins.operations import Operation
from rid_observations import boolean
from rid_reporting import ObservationReporter, status


def resolve_ble_python(configured='', home=None):
    if str(configured or '').strip():
        return Path(str(configured).strip()).expanduser()
    root = Path(home) if home is not None else Path.home()
    local = root / '.local' / 'share' / 'fissure' / 'drone_remote_id' / 'venv' / 'bin' / 'python'
    return local if local.is_file() else Path('/usr/bin/python3')


def resolve_dump3411(configured='', home=None):
    if str(configured or '').strip():
        return Path(str(configured).strip()).expanduser()
    root = Path(home) if home is not None else Path.home()
    return root / '.local' / 'share' / 'fissure' / 'drone_remote_id' / 'dump3411'


async def _stderr_tail(reader):
    data = bytearray()
    while True:
        packet = await reader.read(2048)
        if not packet:
            break
        data.extend(packet)
        if len(data) > 5000:
            del data[:-5000]
    return data.decode('utf-8', 'replace').strip()


async def _stop_child(proc, logger):
    if proc is None or proc.returncode is not None:
        return
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(proc.pid, sig)
        except (ProcessLookupError, PermissionError):
            pass
        try:
            await asyncio.wait_for(proc.wait(), timeout=3.0 if sig == signal.SIGTERM else 1.0)
            return
        except asyncio.TimeoutError:
            continue
    logger.error('Bluetooth receiver subprocess did not terminate within bounded shutdown')


class OperationMain(Operation):
    def __init__(self, adapter='hci0', duration_s=15, max_observations=0,
                 ble_python='', dump3411_dir='', emit_targets=True, save_artifact=True,
                 node_uid='', logger=logging.getLogger(__name__), detection_callback=None,
                 target_callback=None, status_callback=None, artifact_manager=None):
        super().__init__(node_uid=node_uid, logger=logger,
                         detection_callback=detection_callback, target_callback=target_callback,
                         status_callback=status_callback, artifact_manager=artifact_manager)
        self.adapter = str(adapter or 'hci0').strip()
        if not re.fullmatch(r'hci\d{1,3}', self.adapter):
            raise ValueError('Bluetooth Adapter must be a controller such as hci0 or hci1')
        self.duration_s = float(duration_s)
        self.max_observations = int(float(max_observations))
        if not 0 <= self.duration_s <= 86400 or not 0 <= self.max_observations <= 1000000:
            raise ValueError('Invalid Bluetooth duration or observation limit')
        self.ble_python = str(ble_python or '').strip()
        self.dump3411_dir = str(dump3411_dir or '').strip()
        self.reporter = ObservationReporter(self, boolean(emit_targets, True),
                                            boolean(save_artifact, True), 'rid_bluetooth_receive')

    @staticmethod
    def get_resources():
        # The controller is selected by hciX, not represented as a configured
        # FISSURE device type yet. Avoid claiming an unrelated Computer/SDR lock.
        return {}

    async def run(self):
        try:
            executable = resolve_ble_python(self.ble_python)
            upstream = resolve_dump3411(self.dump3411_dir)
            bridge = PLUGIN_ROOT / 'scripts' / 'rid_ble_bridge.py'
            if not executable.is_file() or not os.access(str(executable), os.X_OK):
                raise FileNotFoundError('Bluetooth Python interpreter unavailable: %s (see installation instructions)' % executable)
            if not (upstream / 'ble_feeder.py').is_file() or not (upstream / 'tracker.py').is_file():
                raise FileNotFoundError('dump3411 BLE decoder source missing at %s (see installation instructions)' % upstream)
            if not bridge.is_file():
                raise FileNotFoundError('FISSURE BLE bridge missing: %s' % bridge)

            # Before invoking any radio, confirm Python version and import support.
            check = await asyncio.create_subprocess_exec(
                str(executable), str(bridge), '--check', '--adapter', self.adapter,
                '--dump3411-dir', str(upstream), stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                start_new_session=True)
            try:
                out, err = await asyncio.wait_for(check.communicate(), timeout=8.0)
            except asyncio.TimeoutError:
                await _stop_child(check, self.logger)
                raise RuntimeError('Bluetooth dependency check timed out')
            except asyncio.CancelledError:
                await _stop_child(check, self.logger)
                raise
            if check.returncode:
                raise RuntimeError('Bluetooth dependency check failed: %s' % err.decode('utf-8', 'replace')[-500:])

        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self.logger.error('Bluetooth Remote ID dependency check failed: %s', exc)
            await status(self, 'Bluetooth Remote ID failed: %s' % exc)
            raise
        if self._stop:
            return

        self.reporter.start()
        proc = stderr_task = None
        completion, error = 'complete', ''
        started_at = time.monotonic()
        try:
            proc = await asyncio.create_subprocess_exec(
                str(executable), str(bridge), '--adapter', self.adapter,
                '--dump3411-dir', str(upstream), stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                start_new_session=True)
            stderr_task = asyncio.create_task(_stderr_tail(proc.stderr))
            ready = False
            await status(self, 'Starting Bluetooth Remote ID receive on %s' % self.adapter)
            while not self._stop:
                if self.duration_s and ready and time.monotonic() - started_at >= self.duration_s:
                    completion = 'duration_complete'
                    break
                if self.max_observations and self.reporter.total >= self.max_observations:
                    completion = 'observation_limit'
                    break
                if not ready and time.monotonic() - started_at > 20.0:
                    raise TimeoutError('Bluetooth scanner did not start within 20 seconds')
                try:
                    line = await asyncio.wait_for(proc.stdout.readline(), timeout=0.25)
                except asyncio.TimeoutError:
                    if proc.returncode is not None:
                        raise RuntimeError('Bluetooth receiver exited early: %s' % (await stderr_task)[-500:])
                    continue
                if not line:
                    tail = await stderr_task if stderr_task else ''
                    raise RuntimeError('Bluetooth receiver closed: %s' % (tail[-500:] or 'no diagnostics'))
                try:
                    message = json.loads(line.decode('utf-8', 'replace'))
                except (ValueError, UnicodeDecodeError):
                    self.reporter.invalid += 1
                    continue
                if message.get('kind') == 'ready':
                    ready = True
                    started_at = time.monotonic()
                    await status(self, 'Bluetooth Remote ID scanner running on %s' % self.adapter)
                    continue
                if message.get('kind') != 'observation' or not ready:
                    continue
                try:
                    await self.reporter.ingest(message['observation'])
                except (KeyError, ValueError, TypeError) as exc:
                    self.reporter.invalid += 1
                    self.logger.warning('Bluetooth Remote ID observation rejected: %s', exc)
            if self._stop:
                completion = 'stopped'
        except asyncio.CancelledError:
            completion = 'cancelled'
            raise
        except Exception as exc:
            completion, error = 'error', '%s: %s' % (type(exc).__name__, exc)
            await status(self, 'Bluetooth Remote ID failed: %s' % error[:250])
            raise
        finally:
            await _stop_child(proc, self.logger)
            if stderr_task is not None:
                try:
                    await asyncio.wait_for(stderr_task, timeout=0.8)
                except asyncio.TimeoutError:
                    stderr_task.cancel()
            try:
                await self.reporter.flush_targets()
            except asyncio.CancelledError:
                raise
            except Exception:
                self.logger.exception('Bluetooth Remote ID final Target flush failed')
            artifact_id = self.reporter.finish(completion, error)
            if completion == 'error':
                await status(self, 'Bluetooth Remote ID failed: %s' % error[:250])
            else:
                await status(self, 'Bluetooth Remote ID %s: %d decoded, %d rejected, Artifact %s' % (
                    completion, self.reporter.total, self.reporter.invalid, artifact_id or 'disabled'))


if __name__ == '__main__':
    from fissure.utils.plugins.test_operation import run_test
    run_test(OperationMain, {}, {})
