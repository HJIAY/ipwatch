"""系统代理开关只读检测：所有开关变化均为模拟，不操作真实代理。"""
import importlib.util
import os
from pathlib import Path
import queue
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location('ipwatch_system_test', Path(__file__).resolve().parents[1] / 'ipwatch.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
GOOD = dict(ip='203.0.113.7', ip_ok=True, checked=True, source='ip-api.com', via_proxy=True,
            geo=dict(query='203.0.113.7', countryCode='US', country='United States', city='City'), attempts=[])
BODY = 'ipwatch: 系统代理已关闭，流量可能直连'


class SystemProxyTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.path = Path(self.folder.name)
        self.history = patch.object(m, 'HISTORY_PATH', str(self.path / 'history.log'))
        self.history.start()
        self.mode_mock = patch.object(m, 'read_core_mode', return_value=('global', ''))
        self.mode_mock.start()
        self.tun_mock = patch.object(m, 'tun_present', return_value=True)
        self.tun_mock.start()

    def tearDown(self):
        self.tun_mock.stop()
        self.mode_mock.stop()
        self.history.stop()
        self.folder.cleanup()

    def wait(self, predicate, timeout=2):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if predicate():
                return
            threading.Event().wait(.005)
        self.fail('等待状态超时')

    def stop_monitor(self, monitor):
        monitor.close()
        for thread in monitor.threads:
            thread.join(1)
        self.assertTrue(all(not thread.is_alive() for thread in monitor.threads))

    def test_kde_native_setting_precedes_unrelated_gnome_setting(self):
        p = self.path / 'kioslaverc'
        with patch.dict(os.environ, {'XDG_CURRENT_DESKTOP': 'KDE', 'XDG_CONFIG_HOME': str(self.path)}), \
                patch.object(m.platform, 'system', return_value='Linux'), \
                patch.object(m.subprocess, 'check_output', return_value="'none'") as command:
            for mode in range(5):
                text = '[Proxy Settings]\nProxyType={}\n'.format(mode)
                p.write_text(text)
                self.assertEqual(m.system_proxy_status(), (mode != 0, 'KDE'))
                self.assertEqual(p.read_text(), text)
            command.assert_not_called()

    def test_gnome_mode_and_failures_are_read_only(self):
        with patch.dict(os.environ, {'XDG_CURRENT_DESKTOP': 'GNOME'}), \
                patch.object(m.platform, 'system', return_value='Linux'):
            for mode, expected in [('none', False), ('manual', True), ('auto', True)]:
                with patch.object(m.subprocess, 'check_output', return_value="'{}'\n".format(mode)) as command:
                    self.assertEqual(m.system_proxy_status(), (expected, 'GNOME'))
                    self.assertEqual(command.call_args.args[0], ['gsettings', 'get', 'org.gnome.system.proxy', 'mode'])
                    self.assertEqual(command.call_args.kwargs['timeout'], .5)
            with patch.object(m.subprocess, 'check_output', side_effect=FileNotFoundError()):
                self.assertEqual(m.system_proxy_status(), (None, 'unknown'))

    def test_macos_flags(self):
        cases = [('<dictionary> {\n HTTPEnable : 0\n HTTPSEnable : 0\n}', False),
                 ('<dictionary> {\n HTTPEnable : 1\n}', True),
                 ('<dictionary> {\n ProxyAutoConfigEnable : 1\n}', True),
                 ('<dictionary> {}', False), ('unrecognized', None)]
        with patch.object(m.platform, 'system', return_value='Darwin'):
            for text, expected in cases:
                with patch.object(m.subprocess, 'check_output', return_value=text):
                    self.assertIs(m.system_proxy_status()[0], expected)

    def test_windows_registry_is_opened_for_reading_only(self):
        key = Mock()
        key.__enter__ = Mock(return_value=key)
        key.__exit__ = Mock(return_value=False)
        registry = types.SimpleNamespace(HKEY_CURRENT_USER=object(), OpenKey=Mock(return_value=key), QueryValueEx=Mock())
        for enabled, pac, expected in [(0, '', False), (1, '', True), (0, 'http://example.invalid/proxy.pac', True)]:
            with patch.object(m.platform, 'system', return_value='Windows'), patch.dict(sys.modules, {'winreg': registry}):
                registry.QueryValueEx.side_effect = lambda unused, field: (enabled if field == 'ProxyEnable' else pac, 0)
                self.assertEqual(m.system_proxy_status(), (expected, 'Windows'))
                self.assertEqual(len(registry.OpenKey.call_args.args), 2)
                self.assertFalse(registry.OpenKey.call_args.kwargs)

    def test_on_off_recovery_while_port_and_ip_remain_good(self):
        enabled, read_failure, block = threading.Event(), threading.Event(), threading.Event()
        enabled.set()
        entered, release = threading.Event(), threading.Event()
        sent = []
        connection = Mock(__enter__=Mock(), __exit__=Mock(return_value=False))
        args = types.SimpleNamespace(proxy_port=12345, local_interval=.02, ip_interval=5, expect={'US'})

        def fetch(*unused):
            if block.is_set():
                entered.set()
                release.wait(2)
            return dict(GOOD)

        def setting():
            return (None, 'unknown') if read_failure.is_set() else (enabled.is_set(), 'KDE')

        with patch.object(m, 'system_proxy_status', side_effect=setting), \
                patch.object(m.socket, 'create_connection', return_value=connection), \
                patch.object(m, 'fetch_exit', side_effect=fetch), \
                patch.object(m, 'RequestLimiter', return_value=m.RequestLimiter(gap=0)), \
                patch.object(m, 'notify', side_effect=sent.append):
            monitor = m.Monitor(args)
            try:
                self.wait(lambda: monitor.snapshot()['state'] == 'ok')
                block.set()
                monitor.refresh()
                self.assertTrue(entered.wait(1))
                changed = time.monotonic()
                enabled.clear()
                monitor.local_wake.set()
                self.wait(lambda: monitor.snapshot()['state'] == 'proxy' and len(sent) == 1)
                self.assertLess(time.monotonic() - changed, 1)
                self.assertTrue(monitor.snapshot()['proxy'])
                self.assertEqual(sent, [BODY])
                self.assertEqual(m.proxy_label(monitor.snapshot()), '系统代理已关闭')
                self.assertFalse(release.is_set())
                release.set()
                self.wait(lambda: monitor.snapshot()['checked'])
                self.assertEqual(monitor.snapshot()['state'], 'proxy')
                read_failure.set()
                monitor.local_wake.set()
                threading.Event().wait(.08)
                self.assertEqual(monitor.snapshot()['state'], 'proxy')
                self.assertEqual(sent, [BODY])
                read_failure.clear()
                enabled.set()
                monitor.local_wake.set()
                self.wait(lambda: monitor.snapshot()['state'] == 'ok')
                text = (self.path / 'history.log').read_text()
                self.assertIn('system=off settings=KDE', text)
                self.assertIn('system=on settings=KDE', text)
                self.assertIn('port=12345', text)
            finally:
                release.set()
                self.stop_monitor(monitor)

    def test_settings_wakeup_and_snapshot_are_atomic(self):
        # 强制让设置变化落在 clear 与快照之间，不能把同一次变化查询两遍。
        cleared, published = threading.Event(), threading.Event()
        event = threading.Event()

        class Wake:
            first = True
            def is_set(self):
                return event.is_set()
            def clear(self):
                event.clear()
                if self.first:
                    self.first = False
                    cleared.set()
                    published.wait(.05)
            def set(self):
                event.set()
            def wait(self, timeout):
                return event.wait(timeout)

        monitor = m.Monitor.__new__(m.Monitor)
        monitor.args = types.SimpleNamespace(proxy_port=12345, ip_interval=5, expect={'US'})
        monitor.lock, monitor.stop = threading.RLock(), threading.Event()
        monitor.ip_wake, monitor.epoch = Wake(), 0
        monitor.limiter, monitor.notices = m.RequestLimiter(gap=0), queue.Queue()
        monitor.data = dict(proxy=None, system_proxy=None, system_backend='unknown', paused=False,
                            state='unknown', ip='', geo={}, ip_ok=False, checked=False, source='',
                            via_proxy=None, attempts=[])
        calls = []

        def publish():
            self.assertTrue(cleared.wait(1))
            with monitor.lock:
                monitor.epoch += 1
                monitor.update(proxy=True, system_proxy=True, system_backend='KDE')
                monitor.ip_wake.set()
            published.set()

        def fetch(*unused):
            calls.append(time.monotonic())
            return dict(ip_ok=False, checked=True, geo={}, source='none', attempts=[])

        with patch.object(m, 'fetch_exit', side_effect=fetch), patch.object(m, 'retry_delay', return_value=.5):
            worker = threading.Thread(target=monitor.ip_loop)
            writer = threading.Thread(target=publish)
            writer.start()
            worker.start()
            try:
                self.wait(lambda: len(calls) >= 1)
                threading.Event().wait(.1)
                self.assertEqual(len(calls), 1)
            finally:
                monitor.stop.set()
                monitor.ip_wake.set()
                worker.join(1)
                writer.join(1)
                self.assertFalse(worker.is_alive())
                self.assertFalse(writer.is_alive())

    def test_initial_unreadable_setting_does_not_fake_disabled(self):
        args = types.SimpleNamespace(proxy_port=12345, local_interval=.02, ip_interval=5, expect={'US'})
        connection = Mock(__enter__=Mock(), __exit__=Mock(return_value=False))
        with patch.object(m, 'system_proxy_status', return_value=(None, 'unknown')), \
                patch.object(m.socket, 'create_connection', return_value=connection), \
                patch.object(m, 'fetch_exit', return_value=dict(GOOD)), patch.object(m, 'notify') as notice:
            monitor = m.Monitor(args)
            try:
                self.wait(lambda: monitor.snapshot()['state'] == 'ok')
                self.assertIsNone(monitor.snapshot()['system_proxy'])
                notice.assert_not_called()
            finally:
                self.stop_monitor(monitor)

    def test_port_offline_keeps_original_warning_and_pause_stops_checks(self):
        args = types.SimpleNamespace(proxy_port=12345, local_interval=.02, ip_interval=5, expect={'US'})
        with patch.object(m, 'system_proxy_status', return_value=(False, 'KDE')) as read, \
                patch.object(m.socket, 'create_connection', side_effect=ConnectionRefusedError()), \
                patch.object(m, 'fetch_exit', return_value=dict(GOOD)), patch.object(m, 'notify') as notice:
            monitor = m.Monitor(args)
            try:
                self.wait(lambda: notice.call_count == 1)
                self.assertEqual(m.proxy_label(monitor.snapshot()), '代理未运行')
                self.assertEqual(notice.call_args.args[0], 'ipwatch: Clash 未运行，流量可能直连')
                monitor.pause(True)
                threading.Event().wait(.05)
                count = read.call_count
                threading.Event().wait(.1)
                self.assertEqual(read.call_count, count)
                self.assertEqual(monitor.snapshot()['state'], 'paused')
            finally:
                self.stop_monitor(monitor)


if __name__ == '__main__':
    unittest.main(verbosity=2)
