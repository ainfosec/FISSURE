"""Configured-Wi-Fi-adapter monitor mode, following FISSURE's WiFi plugin.

Use the Sensor Node adapter, prefer <interface>mon if it is a valid Linux
interface name, and fall back to changing the original interface only after
a *completed* and clearly unsuccessful monitor-interface creation.

Unlike the existing WiFi plugin's synchronous subprocess calls, commands here
have bounded waits and fail closed: a timed-out or cancelled privileged command
marks the adapter state uncertain and prevents additional iw/ip operations.
This matters because a kernel-blocked Wi-Fi driver cannot be fixed with SIGKILL.
"""
import asyncio
import logging
import os
import re
import shutil
import signal
from typing import Optional

INTERFACE_NAME = re.compile(r"^[A-Za-z0-9_.:-]{1,15}$")
MODE = re.compile(r"(?m)^\s*type\s+(\S+)\s*$")
COMMAND_TIMEOUT_S = 8.0


class UncertainWiFiState(RuntimeError):
    """A command might still be in progress: do not issue another iw/ip call."""


async def _bounded_terminate(proc):
    """Best-effort stop of an entire sudo/iw process group; never wait forever."""
    if proc.returncode is not None:
        return True
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(proc.pid, sig)
        except (ProcessLookupError, PermissionError, OSError):
            try:
                if sig == signal.SIGTERM:
                    proc.terminate()
                else:
                    proc.kill()
            except (ProcessLookupError, PermissionError, OSError):
                pass
        try:
            await asyncio.wait_for(proc.wait(), timeout=0.5)
            return True
        except asyncio.TimeoutError:
            pass
    return proc.returncode is not None


async def _command(*argv, check=True, timeout_s=COMMAND_TIMEOUT_S):
    """Run one command, fully reap it before permitting the next command.

    On timeout/cancellation, STOP. Even if the parent exits, its privileged
    child or driver ioctl may be stuck; never infer it is safe to fall back.
    """
    proc = await asyncio.create_subprocess_exec(
        *argv, stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        start_new_session=True,
    )
    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout_s)
    except asyncio.TimeoutError as exc:
        await _bounded_terminate(proc)
        raise UncertainWiFiState(
            "Wi-Fi command timed out; interface state uncertain. "
            "No fallback or cleanup commands will be issued: %s" % ' '.join(argv[:5])
        ) from exc
    except asyncio.CancelledError:
        await _bounded_terminate(proc)
        raise
    if check and proc.returncode:
        raise RuntimeError("%s failed (exit %s): %s" % (
            ' '.join(argv[:5]), proc.returncode,
            stderr.decode('utf-8', 'replace').strip()[:400]))
    return (proc.returncode,
            stdout.decode('utf-8', 'replace'),
            stderr.decode('utf-8', 'replace'))


def parse_channels(value):
    """One fixed Wi-Fi channel or a user-selected comma-separated list."""
    raw = str(value or '6').strip()
    channels = []
    for item in raw.split(','):
        item = item.strip()
        if not item or not item.isdigit():
            raise ValueError('Wi-Fi channels must be integers separated by commas, e.g. 6 or 1,6,11')
        number = int(item)
        if not 1 <= number <= 196:
            raise ValueError('Wi-Fi channel must be between 1 and 196')
        if number not in channels:
            channels.append(number)
    if not channels or len(channels) > 40:
        raise ValueError('Specify between 1 and 40 Wi-Fi channels')
    return channels


class WiFiMonitorSession:
    def __init__(self, configured_interface: str, logger: logging.Logger):
        iface = str(configured_interface or '').strip()
        if not INTERFACE_NAME.fullmatch(iface):
            raise ValueError('No valid Wi-Fi interface from Sensor Node configuration; configure an 802.11x Adapter')
        self.base = iface
        self.logger = logger
        self.capture_interface: Optional[str] = None
        self.created_monitor: Optional[str] = None
        self.modified_base = False
        self.original_mode: Optional[str] = None
        self._last_channel: Optional[int] = None
        self.unsafe = False
        self.unsafe_reason = ''
        self._command_running = False
        self._closed = False

    def mark_unsafe(self, reason):
        self.unsafe = True
        self.unsafe_reason = str(reason)
        self.logger.error('Wi-Fi interface state uncertain on %s: %s. No further interface commands.',
                          self.base, reason)

    async def _run(self, *argv, check=True):
        if self.unsafe:
            raise UncertainWiFiState('Cannot modify %s: %s' % (self.base, self.unsafe_reason))
        if self._command_running:
            self.mark_unsafe('Overlapping Wi-Fi configuration command prevented')
            raise UncertainWiFiState('Overlapping Wi-Fi configuration command prevented')
        self._command_running = True
        try:
            return await _command(*argv, check=check)
        except UncertainWiFiState as exc:
            self.mark_unsafe(exc)
            raise
        except asyncio.CancelledError:
            self.mark_unsafe('Configuration cancelled while an external command could still be running')
            raise
        finally:
            self._command_running = False

    async def _mode(self, iface):
        rc, output, _err = await self._run('iw', 'dev', iface, 'info', check=False)
        if rc:
            return None
        match = MODE.search(output)
        return match.group(1).lower() if match else None

    async def _privileged(self, *args):
        return await self._run('sudo', '-n', *args)

    async def _restore_direct(self):
        """Only after known completed commands; no cleanup after uncertain state."""
        if not self.modified_base or self.unsafe:
            return
        # Same WiFi plugin sequence (down -> managed -> up), but checked.
        await self._privileged('ip', 'link', 'set', self.base, 'down')
        await self._privileged('iw', 'dev', self.base, 'set', 'type', self.original_mode or 'managed')
        await self._privileged('ip', 'link', 'set', self.base, 'up')
        self.modified_base = False

    async def _remove_created_vif(self):
        if not self.created_monitor or self.unsafe:
            return
        mon = self.created_monitor
        await self._privileged('ip', 'link', 'set', mon, 'down')
        await self._privileged('iw', 'dev', mon, 'del')
        self.created_monitor = None

    async def start(self):
        if not all(shutil.which(name) for name in ('iw', 'ip', 'sudo')):
            raise FileNotFoundError('Wi-Fi monitor setup needs iw, ip, and sudo (same as FISSURE WiFi)')
        self.original_mode = await self._mode(self.base)
        if self.original_mode is None:
            raise RuntimeError('Configured Wi-Fi interface %s is not available to iw' % self.base)
        if self.original_mode == 'monitor':
            self.capture_interface = self.base
            self.logger.info('Using already-monitor-mode Wi-Fi interface %s', self.base)
            return self.base
        if self.original_mode != 'managed':
            raise RuntimeError('Unsupported initial Wi-Fi mode %s on %s' % (self.original_mode, self.base))

        # EXACT name convention in Plugins/WiFi/operations/wifi_discovery_edge_light.py
        # Do not synthesize/truncate a different VIF name (this was the bug).
        candidate = self.base + 'mon'
        if len(candidate) <= 15:
            existing = await self._mode(candidate)
            if existing is not None:
                # Do not delete somebody else's monitor VIF.
                self.logger.warning('Monitor interface %s already exists; refusing to modify it', candidate)
                raise RuntimeError('Monitor interface %s already exists; configure it explicitly if intended' % candidate)
            try:
                await self._privileged('iw', 'dev', self.base, 'interface', 'add', candidate, 'type', 'monitor')
            except UncertainWiFiState:
                raise   # NEVER fall back while the command's state is uncertain.
            except RuntimeError as exc:
                failure = str(exc).lower()
                # FISSURE WiFi falls back after a failed VIF add. Do so only
                # for a clear unsupported-VIF response; do not reinterpret a
                # permissions error, EBUSY, or other driver fault as permission
                # to take down the original interface.
                if not any(part in failure for part in (
                    'not supported', 'does not support', 'operation not possible',
                    'invalid argument', 'no space left on device')):
                    raise RuntimeError('Monitor VIF creation failed (no fallback attempted): %s' % exc) from exc
                self.logger.info('WiFi-style monitor VIF unsupported (%s); using base-interface fallback', exc)
            else:
                self.created_monitor = candidate
                try:
                    await self._privileged('ip', 'link', 'set', candidate, 'up')
                    if await self._mode(candidate) != 'monitor':
                        raise RuntimeError('Created monitor VIF %s is not in monitor mode' % candidate)
                except BaseException:
                    # A known partial setup is not permission to switch the base
                    # until the created VIF has been safely removed.
                    if not self.unsafe:
                        try:
                            await self._remove_created_vif()
                        except Exception as cleanup_error:
                            self.mark_unsafe('Partial VIF cleanup failed: %s' % cleanup_error)
                    raise
                self.capture_interface = candidate
                self.logger.info('Created monitor VIF %s; preserved configured interface %s', candidate, self.base)
                return candidate
        else:
            # Existing WiFi constructs <base>mon unchanged; Linux rejects names
            # >15 characters. Avoid an unnecessary privileged command entirely.
            self.logger.info('WiFi-style %smon exceeds Linux name limit; using WiFi base-interface fallback', self.base)

        # WiFi plugin fallback: down -> set type monitor -> up. Strictly
        # sequential and only after a COMPLETED VIF rejection / invalid name.
        await self._privileged('ip', 'link', 'set', self.base, 'down')
        self.modified_base = True
        try:
            await self._privileged('iw', 'dev', self.base, 'set', 'type', 'monitor')
            await self._privileged('ip', 'link', 'set', self.base, 'up')
            if await self._mode(self.base) != 'monitor':
                raise RuntimeError('Adapter did not enter monitor mode')
        except BaseException:
            if not self.unsafe:
                try:
                    await self._restore_direct()
                except Exception as cleanup_error:
                    self.mark_unsafe('Direct interface restoration failed: %s' % cleanup_error)
            raise
        self.capture_interface = self.base
        self.logger.warning('Temporarily switched %s to monitor; base Wi-Fi connectivity may be interrupted', self.base)
        return self.base

    async def tune(self, channel):
        if self.capture_interface is None:
            raise RuntimeError('Wi-Fi monitor session not started')
        if self.unsafe:
            raise UncertainWiFiState('Unsafe Wi-Fi state; tuning forbidden')
        channel = int(channel)
        if self._last_channel == channel:
            return
        await self._privileged('iw', 'dev', self.capture_interface, 'set', 'channel', str(channel))
        self._last_channel = channel

    async def close(self):
        if self._closed:
            return
        if self.unsafe:
            self.logger.error('Skipping Wi-Fi cleanup because a prior command may still be running: %s',
                              self.unsafe_reason)
            return
        if self._command_running:
            self.mark_unsafe('Cleanup attempted during Wi-Fi configuration')
            return
        try:
            if self.created_monitor:
                await self._remove_created_vif()
            if self.modified_base:
                await self._restore_direct()
        except Exception as exc:
            self.mark_unsafe('Wi-Fi cleanup failed: %s' % exc)
            raise
        finally:
            self.capture_interface = None
            self._last_channel = None
        self._closed = True
