"""Passive live Wi-Fi Beacon Remote ID receiver using FISSURE's Airodump-ng path.

The existing WiFi plugin is the reference for privileged capture: ``sudo -n
airodump-ng`` and ``sudo -n pkill``. Unlike WiFi's CSV discovery, this Action
needs full Beacon frames, so Airodump writes PCAP with ``--beacons``.
"""
import asyncio
import json
import logging
import os
from pathlib import Path
import re
import shutil
import signal
import sys
import tempfile
import time

PLUGIN_ROOT = Path(__file__).resolve().parents[1]
FISSURE_ROOT = PLUGIN_ROOT.parent.parent
for directory in (str(FISSURE_ROOT), str(PLUGIN_ROOT / 'scripts'), str(PLUGIN_ROOT / 'operations')):
    if directory not in sys.path:
        sys.path.insert(0, directory)

from fissure.utils.plugins.operations import Operation
from rid_observations import boolean
from rid_reporting import ObservationReporter, status
from rid_wifi_pcap_replay import resolve_decoder
from rid_wifi_cap_tail import GrowingPcap
from rid_wifi_monitor import WiFiMonitorSession, parse_channels
from rid_wifi_interface_lock import WiFiInterfaceLock
from rid_preflight import require_wifi_interface, require_tools, check_decoder


async def _command(*args, timeout=3.0):
    """Run one harmless privilege preflight or cleanup command with a bounded wait."""
    proc = await asyncio.create_subprocess_exec(
        *args, stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        start_new_session=True)
    try:
        output, err = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            pass
        raise RuntimeError('Privileged command did not respond; no further adapter changes are safe')
    return proc.returncode, (output + b'\n' + err).decode('utf-8', 'replace')[-1200:]


async def _preflight_capture(airodump, pkill):
    """Check FISSURE sudoers authorizations before any Wi-Fi mode change."""
    if not shutil.which('pgrep'):
        raise FileNotFoundError('pgrep is required to verify privileged capture shutdown')
    for tool in (airodump, pkill):
        rc, detail = await _command('sudo', '-n', '-l', tool)
        if rc:
            raise RuntimeError(
                'Missing FISSURE password-prompt exemption for %s: %s. '
                'Revisit Installer/password_prompt_exceptions.txt; do not use setcap.' %
                (tool, detail.strip()[:250]))


def _capture_process_pattern(prefix):
    """POSIX ERE for exactly this Action's Airodump capture process.

    pkill/pgrep do not support Python/PCRE constructs such as (?:...) or \\s.
    The [a] prefix keeps the stop command from matching its own sudo wrapper.
    """
    if prefix is None:
        raise ValueError('Missing Airodump capture prefix')
    # Escape all regex metacharacters, but '-' is ordinary outside ERE classes.
    literal_path = re.escape(str(prefix)).replace(r'\-', '-')
    return r'[a]irodump-ng.*--write[[:space:]]+' + literal_path + r'([[:space:]]|$)'


def build_airodump_command(path, interface, channels, airodump):
    """Use the same capture binary/privilege model as FISSURE WiFi Actions."""
    return ['sudo', '-n', airodump,
            '--beacons', '--write-interval', '1',
            '--output-format', 'pcap',
            '--channel', ','.join(str(int(x)) for x in channels),
            '--write', str(path), str(interface)]


async def _stop_airodump(proc, pkill, prefix, logger):
    """Use FISSURE WiFi's privileged pkill path; verify child is actually gone."""
    if proc is None:
        return True
    # Unique per-operation prefix prevents killing another WiFi Action.
    pattern = _capture_process_pattern(prefix)
    if proc.returncode is None:
        try:
            rc, detail = await _command('sudo', '-n', pkill, '-TERM', '-f', pattern, timeout=2.0)
            if rc not in (0, 1):
                logger.error('Failed to stop privileged Airodump-ng: %s', detail.strip()[:300])
                return False
        except Exception as exc:
            logger.error('Uncertain privileged Airodump-ng shutdown: %s', exc)
            return False
        try:
            await asyncio.wait_for(proc.wait(), 2.0)
        except asyncio.TimeoutError:
            logger.error('Airodump-ng supervisor did not exit; refusing Wi-Fi mode cleanup')
            return False
    # sudo can exit before the privileged capture child does. Never restore an
    # interface until the actual command is no longer present in the process list.
    try:
        rc, detail = await _command('pgrep', '-f', pattern, timeout=1.5)
        if rc == 1:
            return True
        logger.error('Airodump-ng still running or process status uncertain (pgrep rc=%s)', rc)
    except Exception as exc:
        logger.error('Could not verify Airodump-ng shutdown: %s', exc)
    return False


async def _stderr_tail(stream):
    data = bytearray()
    while True:
        chunk = await stream.read(2048)
        if not chunk:
            break
        data.extend(chunk)
        if len(data) > 4096:
            del data[:-4096]
    return data.decode('utf-8', 'replace').strip()


async def _stop_decoder(proc, logger):
    if proc is None or proc.returncode is not None:
        return
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(proc.pid, sig)
        except (ProcessLookupError, PermissionError, OSError):
            pass
        try:
            await asyncio.wait_for(proc.wait(), 1.0)
            return
        except asyncio.TimeoutError:
            continue
    logger.warning('Remote ID decoder process did not exit after cleanup')


class OperationMain(Operation):
    def __init__(self, wifi_interface='', wifi_channels='6', decoder_path='', duration_s=15,
                 max_packets=0, emit_targets=True, save_artifact=True,
                 node_uid='', logger=logging.getLogger(__name__), detection_callback=None,
                 target_callback=None, status_callback=None, artifact_manager=None):
        # The FISSURE Operation base class calls prepare_resources() during
        # super().__init__(). Resolve the selected Wi-Fi interface beforehand
        # so native resource locks are named for the actual adapter, not
        # the generic /tmp/alfa.lock shared by all Alfa Actions.
        self.wifi_interface = str(wifi_interface or '').strip()
        self.resource_args = {"wifi_interface": self.wifi_interface}
        super().__init__(node_uid=node_uid, logger=logger, detection_callback=detection_callback,
                         target_callback=target_callback, status_callback=status_callback,
                         artifact_manager=artifact_manager)
        self.wifi_channels = parse_channels(wifi_channels)
        self._monitor = None
        self._interface_lock = None
        self.decoder_path = str(decoder_path or '').strip()
        self.duration_s = float(duration_s)
        self.max_packets = int(float(max_packets))
        if not (0 <= self.duration_s <= 86400 and 0 <= self.max_packets <= 1000000):
            raise ValueError('Invalid Wi-Fi duration or packet limit')
        self.reporter = ObservationReporter(self, boolean(emit_targets, True),
                                            boolean(save_artifact, True), 'rid_wifi_beacon_receive')

    @staticmethod
    def get_resources(wifi_interface=''):
        return {'wifi': {'type': 'Alfa', 'model': '', 'serial': str(wifi_interface or ''),
                         'description': '802.11 monitor-mode Wi-Fi interface', 'required': True}}

    async def run(self):
        capture = decoder = stderr_task = None
        capture_dir = None
        prefix = None
        completion, error = 'complete', ''
        captured_packs = 0
        capture_interface = None
        tail = None
        final_drain_packs = 0
        try:
            interface = require_wifi_interface(self.wifi_interface)
            require_tools('iw', 'ip', 'sudo', 'pgrep')
            executable = resolve_decoder(self.decoder_path)
            await check_decoder(executable)
            if self._stop:
                completion = 'stopped'
                return
            self._interface_lock = WiFiInterfaceLock(interface).acquire()
            airodump = next((p for p in ('/sbin/airodump-ng', '/usr/local/sbin/airodump-ng')
                              if os.path.isfile(p) and os.access(p, os.X_OK)),
                             shutil.which('airodump-ng'))
            pkill = shutil.which('pkill')
            if not airodump or not pkill:
                raise FileNotFoundError('FISSURE WiFi capture requires airodump-ng and pkill')
            # The capture tools are already on the FISSURE installer sudoers list.
            # Check this before changing the adapter, not afterward.
            await _preflight_capture(airodump, pkill)
            self._monitor = WiFiMonitorSession(self.wifi_interface, self.logger)
            interface = await self._monitor.start()
            capture_interface = interface
            # Airodump performs channel control itself. No concurrent iw tuner.
            capture_dir = tempfile.mkdtemp(prefix='fissure-rid-wifi-')
            prefix = Path(capture_dir) / 'rid'
            self.reporter.start()
            decoder = await asyncio.create_subprocess_exec(
                str(executable), stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                start_new_session=True)
            capture = await asyncio.create_subprocess_exec(
                *build_airodump_command(prefix, interface, self.wifi_channels, airodump),
                stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.PIPE, start_new_session=True, close_fds=True)
            stderr_task = asyncio.create_task(_stderr_tail(capture.stderr))
            began = time.monotonic()
            await status(self, 'Wi-Fi Remote ID monitoring %s (channel %s)' %
                         (interface, ','.join(map(str, self.wifi_channels))))
            tail = GrowingPcap(str(prefix) + '-01.cap', self.max_packets)
            warned_no_file = False
            def should_stop():
                return self._stop or (self.duration_s > 0 and time.monotonic() - began >= self.duration_s)

            async def accept_packet(timestamp, mac, pack):
                nonlocal captured_packs
                captured_packs += 1
                decoder.stdin.write(pack.hex().encode('ascii') + b'\n')
                await decoder.stdin.drain()
                line = await asyncio.wait_for(decoder.stdout.readline(), timeout=2.0)
                if not line:
                    detail = (await decoder.stderr.read(1024)).decode('utf-8', 'replace')
                    raise RuntimeError('OpenDroneID C decoder stopped responding: %s' % detail[:300])
                try:
                    msg = json.loads(line.decode('utf-8', 'replace'))
                    if msg.get('ok') is not True:
                        self.reporter.invalid += 1
                        return
                    observation = {
                        'schema': 'fissure.rid.decoded_observation.v1',
                        'simulated': False, 'replayed': False, 'capture_origin': 'live',
                        'timestamp_utc': timestamp, 'transport': 'wifi_beacon',
                        'source': 'opendroneid_core_c_wifi_live',
                        'drone': {
                            'uas_id': msg['uas_id'], 'id_type': str(msg.get('id_type', 'unknown')),
                            'latitude': msg.get('latitude'), 'longitude': msg.get('longitude'),
                            'altitude_m': msg.get('altitude_m'), 'speed_mps': msg.get('speed_mps'),
                            'heading_deg': msg.get('heading_deg'), 'emergency': msg.get('emergency', False),
                            'operator_latitude': msg.get('operator_latitude'),
                            'operator_longitude': msg.get('operator_longitude'),
                        },
                        'radio': {'transmitter_mac': mac},
                    }
                    await self.reporter.ingest(observation)
                except (KeyError, ValueError, TypeError) as exc:
                    self.reporter.invalid += 1
                    self.logger.warning('Remote ID decoder rejected message: %s', exc)
            last_progress = time.monotonic()
            while not should_stop() and not tail.finished:
                if capture.returncode is not None:
                    raise RuntimeError('Airodump-ng terminated unexpectedly (exit %d): %s' %
                                       (capture.returncode,
                                        ((await stderr_task) if stderr_task else '')[-400:]))
                if not os.path.isfile(tail.path) and not warned_no_file and time.monotonic() - began > 5.0:
                    warned_no_file = True
                    self.logger.warning('Airodump-ng is running but has not created a PCAP file yet')
                for timestamp, mac, pack in tail.poll():
                    if should_stop():
                        break
                    await accept_packet(timestamp, mac, pack)
                if time.monotonic() - last_progress >= 10.0:
                    last_progress = time.monotonic()
                    self.logger.info('Wi-Fi Remote ID capture: %d frames, %d Beacons, %d test-SSID Beacons, %d RID packs, %d decoded',
                                     tail.seen, tail.beacons_seen, tail.synthetic_test_beacons_seen,
                                     tail.remote_id_packs_seen, self.reporter.total)
                await asyncio.sleep(0.25)
            if not os.path.isfile(tail.path) and not self._stop:
                completion, error = 'no_capture', 'Airodump-ng produced no PCAP; check adapter, channel and capture output'
            if self._stop:
                completion = 'stopped'
            elif self.duration_s > 0 and time.monotonic() - began >= self.duration_s:
                completion = 'duration_complete'
            elif tail.finished:
                completion = 'packet_limit'
        except asyncio.CancelledError:
            completion = 'cancelled'
            raise
        except Exception as exc:
            completion, error = 'error', '%s: %s' % (type(exc).__name__, exc)
            await status(self, 'Wi-Fi Remote ID monitor failed: %s' % error[:250])
            raise
        finally:
            capture_stopped = await _stop_airodump(capture, pkill if 'pkill' in locals() else 'pkill',
                                                  prefix, self.logger)
            # Airodump may buffer its PCAP writes until process exit. After
            # verifying capture shutdown, consume remaining completed records
            # before the temporary file and decoder are removed. Since Stop was
            # requested, reporter won't emit post-Stop Detections.
            if capture_stopped and tail is not None and decoder is not None:
                try:
                    trailing = tail.poll()
                    final_drain_packs = len(trailing)
                    for timestamp, mac, pack in trailing:
                        await accept_packet(timestamp, mac, pack)
                except Exception as exc:
                    self.logger.warning('Final Airodump PCAP read failed: %s', exc)
            await _stop_decoder(decoder, self.logger)
            if not capture_stopped:
                completion = 'error'
                error = 'Airodump-ng shutdown could not be verified; adapter restoration was skipped for safety'
            if self._monitor is not None:
                if not capture_stopped:
                    self._monitor.mark_unsafe('Privileged Airodump-ng still active; skipping adapter restore')
                try:
                    await self._monitor.close()
                except Exception as exc:
                    self.logger.error('Wi-Fi interface cleanup failed: %s', exc)
                    completion, error = 'error', 'Wi-Fi cleanup failed: %s' % exc
            if stderr_task is not None:
                try:
                    await asyncio.wait_for(stderr_task, timeout=0.6)
                except asyncio.TimeoutError:
                    stderr_task.cancel()
            try:
                await self.reporter.flush_targets()
            except asyncio.CancelledError:
                raise
            except Exception:
                self.logger.exception('Remote ID final Target publish failed')
            if self._interface_lock is not None:
                self._interface_lock.release()
            diagnostics = {
                'configured_interface': self.wifi_interface,
                'capture_interface': capture_interface,
                'wifi_channels': list(self.wifi_channels),
                'pcap_created': bool(tail and os.path.isfile(tail.path)),
                'pcap_bytes': os.path.getsize(tail.path) if tail and os.path.isfile(tail.path) else 0,
                'pcap_frames_seen': tail.seen if tail else 0,
                'beacon_frames_seen': tail.beacons_seen if tail else 0,
                'synthetic_test_beacons_seen': tail.synthetic_test_beacons_seen if tail else 0,
                'remote_id_messagepacks_seen': tail.remote_id_packs_seen if tail else 0,
                'decoder_accepted': self.reporter.total,
                'decoder_rejected': self.reporter.invalid,
                'final_drain_messagepacks': final_drain_packs,
                'capture_shutdown_verified': bool(capture_stopped),
            }
            artifact_id = self.reporter.finish(completion, error, diagnostics=diagnostics)
            if capture_dir is not None and capture_stopped:
                shutil.rmtree(capture_dir, ignore_errors=True)
            self.logger.info('Wi-Fi Remote ID complete: %d raw PCAP frames, %d beacons, %d test Beacons, %d RID packs, %d decoded',
                             diagnostics['pcap_frames_seen'], diagnostics['beacon_frames_seen'],
                             diagnostics['synthetic_test_beacons_seen'],
                             diagnostics['remote_id_messagepacks_seen'], self.reporter.total)
            if completion == 'error':
                await status(self, 'Wi-Fi Remote ID failed: %s' % error[:250])
            else:
                await status(self, 'Live Wi-Fi Remote ID %s: %d decoded, %d rejected, %d packs, Artifact %s' % (
                    completion, self.reporter.total, self.reporter.invalid, captured_packs,
                    artifact_id or 'disabled'))


if __name__ == '__main__':
    from fissure.utils.plugins.test_operation import run_test
    run_test(OperationMain, {}, {})
