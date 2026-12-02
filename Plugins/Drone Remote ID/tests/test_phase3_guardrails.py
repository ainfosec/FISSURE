"""Regression tests for the Wi-Fi driver lockup risk. No radio commands run."""
import asyncio
import logging
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import rid_wifi_monitor


class Fake:
    def __init__(self, mode='managed', fail_on='add', error=None):
        self.calls = []
        self.modes = {'wlan1': mode}
        self.fail_on = fail_on
        self.error = error

    async def __call__(self, *args, check=True, timeout_s=8.0):
        self.calls.append(args)
        if args[:2] == ('iw', 'dev') and args[-1] == 'info':
            mode = self.modes.get(args[2])
            return (0, 'Interface %s\n\ttype %s\n' % (args[2], mode), '') if mode else (1, '', 'missing')
        cmd = args[2:] if args[:2] == ('sudo', '-n') else args
        if self.fail_on == 'add' and cmd[:2] == ('iw', 'dev') and 'add' in cmd:
            raise self.error
        if self.fail_on == 'down' and cmd[:3] == ('ip', 'link', 'set') and cmd[-1] == 'down':
            raise self.error
        if cmd[:2] == ('iw','dev') and 'add' in cmd:
            self.modes[cmd[5]] = 'monitor'
        if cmd[:2] == ('iw','dev') and 'set' in cmd and 'type' in cmd:
            self.modes[cmd[2]] = cmd[-1]
        if cmd[:2] == ('iw','dev') and cmd[-1] == 'del':
            self.modes.pop(cmd[2], None)
        return (0, '', '')


class Guardrails(unittest.TestCase):
    def _run(self, coro):
        return asyncio.run(coro)

    def _case(self, fake):
        return patch.object(rid_wifi_monitor, '_command', new=fake)

    def _tools(self):
        return patch.object(rid_wifi_monitor.shutil, 'which', return_value='/bin/mock')

    def test_timeout_during_vif_add_refuses_fallback_and_cleanup(self):
        async def scenario():
            fake = Fake(error=rid_wifi_monitor.UncertainWiFiState('blocked iw child'))
            with self._case(fake), self._tools():
                session=rid_wifi_monitor.WiFiMonitorSession('wlan1', logging.getLogger('test'))
                with self.assertRaises(rid_wifi_monitor.UncertainWiFiState):
                    await session.start()
                self.assertTrue(session.unsafe)
                commands_before = tuple(fake.calls)
                await session.close()
                self.assertEqual(commands_before, tuple(fake.calls))
                self.assertFalse(any(cmd[-1] == 'down' for cmd in fake.calls))
        self._run(scenario())

    def test_sudo_auth_failure_is_not_permission_to_switch_base(self):
        async def scenario():
            fake = Fake(error=RuntimeError('sudo: a password is required'))
            with self._case(fake), self._tools():
                session=rid_wifi_monitor.WiFiMonitorSession('wlan1', logging.getLogger('test'))
                with self.assertRaisesRegex(RuntimeError, 'no fallback attempted'):
                    await session.start()
                self.assertFalse(any(cmd[-1] == 'down' for cmd in fake.calls))
        self._run(scenario())

    def test_known_unsupported_vif_only_then_base_fallback(self):
        async def scenario():
            fake=Fake(error=RuntimeError('Operation not supported'))
            with self._case(fake), self._tools():
                session=rid_wifi_monitor.WiFiMonitorSession('wlan1', logging.getLogger('test'))
                self.assertEqual(await session.start(), 'wlan1')
                self.assertEqual(fake.modes['wlan1'], 'monitor')
                await session.close()
                self.assertEqual(fake.modes['wlan1'], 'managed')
                add_pos=next(i for i,c in enumerate(fake.calls) if 'add' in c)
                down_pos=next(i for i,c in enumerate(fake.calls) if c[-1]=='down')
                self.assertGreater(down_pos, add_pos)
        self._run(scenario())

    def test_failed_direct_down_does_not_start_restore_sequence(self):
        async def scenario():
            fake=Fake(fail_on='down', error=RuntimeError('Device busy'))
            fake.modes={'wlx00c0caafc930':'managed'}
            with self._case(fake), self._tools():
                session=rid_wifi_monitor.WiFiMonitorSession('wlx00c0caafc930', logging.getLogger('test'))
                with self.assertRaisesRegex(RuntimeError, 'Device busy'):
                    await session.start()
                self.assertEqual(sum(c[-1]=='down' for c in fake.calls), 1)
                self.assertFalse(any('add' in c for c in fake.calls))
                self.assertFalse(any('managed' in c for c in fake.calls))
        self._run(scenario())

    def test_cancel_while_interface_command_in_progress_skips_cleanup(self):
        async def scenario():
            started=asyncio.Event()
            calls=[]
            async def waiting(*args, check=True, timeout_s=8.0):
                calls.append(args)
                if args[:2] == ('iw','dev') and args[-1]=='info':
                    return (0, 'type managed\n','') if args[2] == 'wlan1' else (1, '', '')
                if args[:2] == ('sudo','-n'):
                    started.set()
                    await asyncio.Future()  # cancel this mocked command
            with self._case(waiting), self._tools():
                session=rid_wifi_monitor.WiFiMonitorSession('wlan1',logging.getLogger('test'))
                task=asyncio.create_task(session.start())
                await asyncio.wait_for(started.wait(), 1)
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
                await session.close()
                self.assertTrue(session.unsafe)
                self.assertEqual(sum(c[:2]==('sudo','-n') for c in calls), 1)
        self._run(scenario())

    def test_airodump_cleanup_failure_refuses_adapter_restore(self):
        from test_phase1 import load_operation
        live = load_operation('rid_wifi_beacon_receive.py', 'rid_wifi_cleanup_guard_test')
        class Pending:
            returncode = None
        async def failed_command(*args, **kwargs):
            raise RuntimeError('sudo pkill stuck')
        async def scenario():
            from pathlib import Path
            with patch.dict(live.run.__globals__, {'_command': failed_command}):
                ok = await live.run.__globals__['_stop_airodump'](
                    Pending(), '/usr/bin/pkill', Path('/tmp/rid-unique'), logging.getLogger('test'))
            self.assertFalse(ok)
        self._run(scenario())

    def test_real_subprocess_timeout_is_bounded_without_radio_commands(self):
        async def scenario():
            start=time.monotonic()
            with self.assertRaises(rid_wifi_monitor.UncertainWiFiState):
                await rid_wifi_monitor._command(sys.executable, '-c', 'import time; time.sleep(5)', timeout_s=0.15)
            self.assertLess(time.monotonic()-start, 2.0)
        self._run(scenario())


if __name__ == '__main__':
    unittest.main()
