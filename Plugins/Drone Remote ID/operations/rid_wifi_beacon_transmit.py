"""Independent OpenDroneID Wi-Fi Beacon transmit on a configured 802.11x Adapter.

Reuses rid_wifi_monitor.WiFiMonitorSession (WiFi plugin's iw/ip sequence),
the same passwordless Python + Scapy sendp mechanism as Base, and the
per-interface lock shared with the Drone Remote ID Wi-Fi receive Action.
No airodump modification, no IQ files, and no framework changes.
"""
import asyncio
import json
import logging
import os
from pathlib import Path
import shutil
import signal
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
for extra in (str(ROOT / 'scripts'), str(ROOT.parent.parent)):
    if extra not in sys.path:
        sys.path.insert(0, extra)
from fissure.utils.plugins.operations import Operation
from rid_reporting import status
from rid_wifi_monitor import WiFiMonitorSession, _command
from rid_wifi_beacon_frames import validate_id, validate_interface, validate_channel
from rid_flight_path import validate_flight_plan
from rid_odid_location import location_message
from rid_observations import boolean
from rid_wifi_interface_lock import WiFiInterfaceLock
from rid_preflight import require_wifi_interface


async def _stop_sender(proc, stop_file, logger):
    """Allow cooperative stop; do not restore interface if sender status unknown."""
    if proc is None:
        return True
    try:
        Path(stop_file).touch()
    except OSError as exc:
        logger.error('Could not request Wi-Fi sender Stop: %s', exc)
    if proc.returncode is None:
        try:
            await asyncio.wait_for(proc.wait(), timeout=2.5)
        except asyncio.TimeoutError:
            # An unresponsive driver may trap the root child; never change
            # Wi-Fi mode until process exit can be verified.
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError, OSError):
                pass
            try:
                await asyncio.wait_for(proc.wait(), timeout=1.0)
            except asyncio.TimeoutError:
                logger.error('Wi-Fi Beacon sender did not stop; skipping adapter restoration')
                return False
    # sudo parent may exit while its root helper remains alive: check by the
    # unique stop-file argument, just as the receiver checks airodump by prefix.
    prefix = '[r]id_wifi_beacon_send.py.*--stop-file[[:space:]]+' + str(stop_file)
    try:
        rc, output, err = await _command('pgrep', '-f', prefix, check=False, timeout_s=1.5)
        detail = output + err
        if rc == 1:
            return True
        logger.error('Privileged Wi-Fi Beacon helper still active or uncertain: rc=%s %s', rc, detail[:160])
    except Exception as exc:
        logger.error('Cannot verify Wi-Fi Beacon TX helper exit: %s', exc)
    return False


async def _preflight_sender():
    """Use only tools already on the FISSURE passwordless sudoers list."""
    for name in ('sudo', 'iw', 'ip', 'pgrep'):
        if not shutil.which(name):
            raise FileNotFoundError('Wi-Fi Beacon TX requires existing %s tool' % name)
    if not Path('/usr/bin/python3').exists():
        raise FileNotFoundError('Existing Base Scapy helper requires /usr/bin/python3')
    for executable in ('/usr/bin/python3', shutil.which('iw'), shutil.which('ip')):
        rc, output, err = await _command('sudo', '-n', '-l', executable, check=False, timeout_s=3.0)
        detail = output + err
        if rc:
            raise RuntimeError('Missing FISSURE sudoers exception for %s: %s' %
                               (executable, detail.strip()[:240]))
    # Check the exact interpreter used by the sender, without radio access.
    rc, output, err = await _command('sudo', '-n', '/usr/bin/python3', '-c',
        'from scapy.all import RadioTap, sendp', check=False, timeout_s=8.0)
    if rc:
        raise RuntimeError('Scapy unavailable to Wi-Fi Beacon TX. Install the FISSURE Scapy dependency: %s' % (err or output).strip()[-400:])


class OperationMain(Operation):
    def __init__(self, wifi_interface='', wifi_channel=6, uas_id='SIM-FISSURE-01',
                 interval_s=1.0, duration_s=30.0, count=0,
                 include_location='true', latitude=40.722, longitude=-74.020,
                 altitude_m=35.0, speed_mps=4.0, heading_deg=90.0,
                 trajectory_mode='static', circle_radius_m=60.0, waypoints='',
                 node_uid='', logger=logging.getLogger(__name__),
                 status_callback=None, detection_callback=None, target_callback=None,
                 artifact_manager=None):
        # Operation.prepare_resources() runs inside super().__init__().
        # Resolve the physical adapter beforehand to reserve /tmp/alfa_<iface>.lock,
        # not the generic /tmp/alfa.lock shared by all Alfa operations.
        self.wifi_interface = (validate_interface(wifi_interface)
                               if str(wifi_interface or '').strip() else '')
        # Reject invalid flight values BEFORE the superclass reserves hardware.
        self.wifi_channel = validate_channel(wifi_channel)
        self.uas_id = validate_id(uas_id)
        self.include_location = boolean(include_location, True)
        self.flight_plan = validate_flight_plan(trajectory_mode, latitude, longitude,
                                               altitude_m, speed_mps, heading_deg,
                                               circle_radius_m, waypoints)
        self.trajectory_mode = self.flight_plan['mode']
        self.waypoints = str(waypoints or '')
        if self.trajectory_mode != 'static' and not self.include_location:
            raise ValueError('Moving trajectories require Transmit Location/Vector=true')
        if self.include_location:
            p = self.flight_plan
            location_message(p['latitude'], p['longitude'], p['altitude_m'],
                             p['speed_mps'], p['heading_deg'])
        self.resource_args = {'wifi_interface': self.wifi_interface}
        super().__init__(node_uid=node_uid, logger=logger, status_callback=status_callback,
                         detection_callback=detection_callback, target_callback=target_callback,
                         artifact_manager=artifact_manager)
        self.interval_s = float(interval_s)
        self.duration_s = float(duration_s)
        self.count = int(float(count))
        if not (0.1 <= self.interval_s <= 60 and 0 <= self.duration_s <= 86400
                and 0 <= self.count <= 100000):
            raise ValueError('Invalid Wi-Fi Beacon TX interval/duration/count')
        self._monitor = None
        self._interface_lock = None
        self._proc = None
        self._send_count = 0
        self._sender_ready = False
        self._sender_exit_code = None
        self._monitor_interface = None
        self._helper_error = ''

    @staticmethod
    def get_resources(wifi_interface=''):
        return {'wifi': {'type': 'Alfa', 'model': '', 'serial': str(wifi_interface or ''),
                         'description': 'Selected 802.11 Wi-Fi transmit interface', 'required': True}}

    async def run(self):
        stop_dir = None
        stopped_safely = True
        state, error = 'complete', ''
        try:
            interface = require_wifi_interface(self.wifi_interface)
            sender = ROOT / 'scripts' / 'rid_wifi_beacon_send.py'
            if not sender.is_file():
                raise FileNotFoundError('Wi-Fi Beacon sender script missing: %s' % sender)
            await _preflight_sender()  # Before ANY interface mode change.
            if self._stop:
                state = 'stopped'
                return
            self._interface_lock = WiFiInterfaceLock(interface).acquire()
            self._monitor = WiFiMonitorSession(interface, self.logger)
            mon = await self._monitor.start()
            self._monitor_interface = mon
            await self._monitor.tune(self.wifi_channel)
            stop_dir = tempfile.mkdtemp(prefix='fissure-rid-wifi-tx-')
            stop_file = str(Path(stop_dir) / 'stop')
            args = ['sudo', '-n', '/usr/bin/python3', str(sender),
                    '--interface', mon, '--channel', str(self.wifi_channel),
                    '--uas-id', self.uas_id, '--interval-s', str(self.interval_s),
                    '--include-location', str(self.include_location).lower(),
                    '--trajectory-mode', self.trajectory_mode,
                    '--latitude', str(self.flight_plan['latitude']),
                    '--longitude', str(self.flight_plan['longitude']),
                    '--altitude-m', str(self.flight_plan['altitude_m']),
                    '--speed-mps', str(self.flight_plan['speed_mps']),
                    '--heading-deg', str(self.flight_plan['heading_deg']),
                    '--circle-radius-m', str(self.flight_plan['circle_radius_m']),
                    '--waypoints', self.waypoints,
                    '--duration-s', str(self.duration_s), '--count', str(self.count),
                    '--stop-file', stop_file]
            self._proc = await asyncio.create_subprocess_exec(
                *args, stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                start_new_session=True, close_fds=True)
            await status(self, 'Wi-Fi Beacon TX: %s channel %d (%s) %s + Location/Vector=%s' %
                         (mon, self.wifi_channel, self.uas_id, self.trajectory_mode,
                          self.include_location))
            while True:
                if self._stop:
                    state = 'stopped'
                    Path(stop_file).touch()
                try:
                    line = await asyncio.wait_for(self._proc.stdout.readline(), timeout=0.2)
                except asyncio.TimeoutError:
                    if self._proc.returncode is not None:
                        break
                    continue
                if not line:
                    break
                code, _, value = line.decode('utf-8', 'replace').strip().partition('\t')
                if code == 'READY':
                    self._sender_ready = True
                    self.logger.info('Wi-Fi Beacon sender ready: %s, channel %d', mon, self.wifi_channel)
                elif code == 'SENT':
                    try:
                        self._send_count = int(value)
                        if self._send_count == 1 or self._send_count % 10 == 0:
                            self.logger.info('Wi-Fi Beacon Scapy sendp returned: %d frames (RF delivery unverified)',
                                             self._send_count)
                    except ValueError:
                        pass
                elif code == 'ERROR':
                    error = value
                    self._helper_error = value
                    self.logger.error('Wi-Fi Beacon sender helper: %s', value)
                elif code == 'STOPPED':
                    state = 'stopped'
            result = await self._proc.wait()
            self._sender_exit_code = result
            if result != 0:
                stderr = (await self._proc.stderr.read(4096)).decode('utf-8', 'replace')
                raise RuntimeError('Wi-Fi Beacon TX failed: %s' % (error or stderr or 'exit '+str(result)))
        except asyncio.CancelledError:
            state = 'cancelled'
            raise
        except Exception as exc:
            state, error = 'error', '%s: %s' % (type(exc).__name__, exc)
            await status(self, 'Wi-Fi Beacon TX failed: %s' % error[:200])
            raise
        finally:
            if self._proc is not None:
                stopped_safely = await _stop_sender(self._proc, str(Path(stop_dir) / 'stop') if stop_dir else '', self.logger)
            if self._monitor is not None:
                if not stopped_safely:
                    self._monitor.mark_unsafe('Privileged Wi-Fi Beacon helper still active')
                try:
                    await self._monitor.close()
                except Exception as exc:
                    state, error = 'error', 'Wi-Fi cleanup failed: %s' % exc
                    self.logger.error(error)
            if stop_dir is not None and stopped_safely:
                shutil.rmtree(stop_dir, ignore_errors=True)
            if self._interface_lock is not None:
                self._interface_lock.release()
            try:
                if self.artifact_manager is not None:
                    _, folder = self.artifact_manager.create_operation_dir(self.opid)
                    file = Path(folder) / 'rid_wifi_beacon_tx_summary.json'
                    summary = {'schema': 'fissure.rid.wifi_beacon_tx.v1', 'state': state,
                               'error': error, 'radio': '802.11x Adapter',
                               'interface': self.wifi_interface, 'wifi_channel': self.wifi_channel,
                               'uas_id': self.uas_id, 'synthetic': True,
                               'include_location': self.include_location,
                               'trajectory_mode': self.trajectory_mode,
                               'flight_plan': self.flight_plan if self.include_location else None,
                               'location_source': 'synthetic_self_reported' if self.include_location else None,
                               'messages_per_beacon': 2 if self.include_location else 1,
                               'transmit_interval_s': self.interval_s,
                               'transmit_duration_s': self.duration_s,
                               'transmissions_reported': self._send_count,
                               'transmissions_meaning': 'Scapy sendp returned; over-the-air delivery is not verified',
                               'sender_ready': self._sender_ready,
                               'sender_exit_code': self._sender_exit_code,
                               'helper_error': self._helper_error,
                               'monitor_interface': self._monitor_interface,
                               'no_iq_recording': True}
                    file.write_text(json.dumps(summary, indent=2) + '\n', encoding='utf-8')
                    self.create_artifact([str(file)], 'Remote ID Wi-Fi Beacon TX summary',
                                         'report', {'operation': 'rid_wifi_beacon_transmit',
                                                    'synthetic': True, 'wifi_channel': self.wifi_channel})
            except Exception:
                self.logger.exception('Could not save Wi-Fi Beacon TX summary Artifact')
            if state == 'error':
                await status(self, 'Wi-Fi Beacon TX failed: %s' % error[:250])
            else:
                await status(self, 'Wi-Fi Beacon TX %s: %d frames' % (state, self._send_count))


if __name__ == '__main__':
    from fissure.utils.plugins.test_operation import run_test
    run_test(OperationMain, {}, {})
