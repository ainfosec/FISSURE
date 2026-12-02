"""Unit tests for the configured-adapter and WiFi-style monitor lifecycle."""
import asyncio
import logging
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import rid_wifi_monitor


class FakeWiFiCommands:
    def __init__(self, *, initial='managed', allow_vif=True, fail_up=False):
        self.mode = {'wlan1': initial}
        self.allow_vif = allow_vif
        self.fail_up = fail_up
        self.calls = []

    async def __call__(self, *cmd, check=True, timeout_s=4.0):
        self.calls.append(cmd)
        if cmd[:2] == ('iw', 'dev') and cmd[-1] == 'info':
            mode = self.mode.get(cmd[2])
            return (0, 'Interface %s\n\ttype %s\n' % (cmd[2], mode), '') if mode else (1, '', 'No such interface')
        args = cmd[2:] if cmd[:2] == ('sudo', '-n') else cmd
        if args[:2] == ('iw', 'dev') and len(args) >= 8 and args[3] == 'interface' and args[4] == 'add':
            if not self.allow_vif:
                raise RuntimeError('driver does not support virtual interface')
            self.mode[args[5]] = 'monitor'
            return 0, '', ''
        if args[:2] == ('iw', 'dev') and 'set' in args and 'type' in args:
            self.mode[args[2]] = args[-1]
        if args[:2] == ('iw', 'dev') and args[-1] == 'del':
            self.mode.pop(args[2], None)
        if args[:2] == ('ip', 'link') and args[-1] == 'up' and self.fail_up and args[3] != 'wlan1':
            raise RuntimeError('failed to bring up monitor virtual interface')
        return 0, '', ''


class WiFiInterfaceTests(unittest.TestCase):
    def _run(self, scenario):
        return asyncio.run(scenario())

    def _patch(self, fake):
        return patch.object(rid_wifi_monitor, '_command', new=fake)

    def _tools(self):
        return patch.object(rid_wifi_monitor.shutil, 'which', return_value='/usr/bin/test')

    def test_created_monitor_subinterface_and_deletes_on_cleanup(self):
        async def scenario():
            fake = FakeWiFiCommands()
            with self._patch(fake), self._tools():
                session = rid_wifi_monitor.WiFiMonitorSession('wlan1', logging.getLogger('test'))
                self.assertEqual(await session.start(), 'wlan1mon')
                await session.tune(6)
                await session.close()
            self.assertEqual(fake.mode, {'wlan1': 'managed'})
            self.assertTrue(any('add' in command for command in fake.calls))
            self.assertTrue(any(command[-1] == 'del' for command in fake.calls))
            self.assertFalse(any(command[-2:] == ('type','managed') for command in fake.calls))
        self._run(scenario)

    def test_fallback_switches_and_restores_original_interface(self):
        async def scenario():
            fake = FakeWiFiCommands(allow_vif=False)
            with self._patch(fake), self._tools():
                session = rid_wifi_monitor.WiFiMonitorSession('wlan1', logging.getLogger('test'))
                self.assertEqual(await session.start(), 'wlan1')
                self.assertEqual(fake.mode['wlan1'], 'monitor')
                await session.close()
                self.assertEqual(fake.mode['wlan1'], 'managed')
            self.assertEqual(sum(command[-2:] == ('type','managed') for command in fake.calls),1)
        self._run(scenario)

    def test_existing_monitor_is_not_modified_or_reset(self):
        async def scenario():
            fake = FakeWiFiCommands(initial='monitor')
            with self._patch(fake), self._tools():
                session = rid_wifi_monitor.WiFiMonitorSession('wlan1', logging.getLogger('test'))
                self.assertEqual(await session.start(), 'wlan1')
                await session.close()
            self.assertEqual(fake.mode['wlan1'], 'monitor')
            self.assertFalse(any(command[:2] == ('sudo','-n') for command in fake.calls))
        self._run(scenario)

    def test_partial_vif_failure_does_not_modify_original_interface(self):
        async def scenario():
            fake = FakeWiFiCommands(fail_up=True)
            with self._patch(fake), self._tools():
                session = rid_wifi_monitor.WiFiMonitorSession('wlan1', logging.getLogger('test'))
                with self.assertRaisesRegex(RuntimeError, 'bring up monitor'):
                    await session.start()
                self.assertEqual(fake.mode, {'wlan1':'managed'})
                await session.close()
            self.assertEqual(fake.mode, {'wlan1':'managed'})
        self._run(scenario)

    def test_linux_long_iface_does_not_exceed_15_bytes(self):
        async def scenario():
            name = 'wlx00c0caa744fc'
            fake = FakeWiFiCommands()
            fake.mode = {name: 'managed'}
            with self._patch(fake), self._tools():
                session = rid_wifi_monitor.WiFiMonitorSession(name, logging.getLogger('test'))
                mon = await session.start()
                self.assertEqual(mon, name)  # WiFi's literal name exceeds Linux limit; direct fallback
                self.assertFalse(any('add' in command for command in fake.calls))
                await session.close()
        self._run(scenario)

    def test_invalid_interface_refused_without_privileged_commands(self):
        for name in ('', 'wlan1;rm -rf /', 'w'*16):
            with self.assertRaises(ValueError):
                rid_wifi_monitor.WiFiMonitorSession(name, logging.getLogger('test'))

    def test_channel_selector_and_reject_bad_channel(self):
        self.assertEqual(rid_wifi_monitor.parse_channels('1, 6,11,6'),[1,6,11])
        self.assertEqual(rid_wifi_monitor.parse_channels('36'),[36])
        for bad in ('x', '6;touch /tmp/oops', '0', '1,', '-3'):
            with self.assertRaises(ValueError):
                rid_wifi_monitor.parse_channels(bad)

    def test_no_external_commands_when_start_rejects_interface(self):
        async def scenario():
            fake = FakeWiFiCommands(initial='ap')
            with self._patch(fake), self._tools():
                session = rid_wifi_monitor.WiFiMonitorSession('wlan1', logging.getLogger('test'))
                with self.assertRaisesRegex(RuntimeError, 'Unsupported initial'):
                    await session.start()
                self.assertFalse(any(cmd[:2] == ('sudo','-n') for cmd in fake.calls))
        self._run(scenario)

if __name__ == '__main__':
    unittest.main()
