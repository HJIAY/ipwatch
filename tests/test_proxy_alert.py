"""代理断开警报回归；不改动真实代理或系统网络设置。"""
import importlib.util
import os
from pathlib import Path
import queue
import tempfile
import threading
import time
import types
import unittest
from unittest.mock import Mock, patch

SOURCE = Path(os.environ.get('IPWATCH_TEST_SOURCE', Path(__file__).resolve().parents[1] / 'ipwatch.py'))
spec = importlib.util.spec_from_file_location('ipwatch_alert_test', SOURCE)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
BODY = 'ipwatch: Clash 未运行，流量可能直连'
GOOD = dict(ip='203.0.113.7', ip_ok=True, checked=True, source='ip-api.com', via_proxy=True,
            geo=dict(query='203.0.113.7', countryCode='US', country='United States', city='City'), attempts=[])
FAIL = dict(ip_ok=False, checked=True, source='none', geo={}, attempts=[])


def bare():
    monitor = m.Monitor.__new__(m.Monitor)
    monitor.args = types.SimpleNamespace(ip_interval=5, expect={'US'})
    monitor.lock, monitor.notices = threading.RLock(), queue.Queue()
    monitor.data = dict(state='unknown', proxy=None, checked=False, ip_ok=False, ip='', geo={},
                        paused=False, source='', via_proxy=None, attempts=[])
    return monitor


class ProxyAlertTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.path = Path(self.folder.name) / 'history.log'
        self.history = patch.object(m, 'HISTORY_PATH', str(self.path))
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

    def test_offline_precedes_request_failure_but_pause_is_explicit(self):
        monitor = bare()
        monitor.update(proxy=False, **FAIL)
        self.assertEqual(monitor.snapshot()['state'], 'proxy')
        self.assertIn('PROXY', self.path.read_text())
        self.assertEqual(monitor.notices.get_nowait(), BODY)
        monitor.update(**FAIL)
        self.assertTrue(monitor.notices.empty())
        monitor.update(proxy=True, **FAIL)
        self.assertEqual(monitor.snapshot()['state'], 'unknown')
        monitor.update(proxy=False, paused=True, **FAIL)
        self.assertEqual(monitor.snapshot()['state'], 'paused')

    def test_recovery_then_new_failure_notifies_once_per_transition(self):
        monitor = bare()
        monitor.update(proxy=True, **GOOD)
        self.assertEqual(monitor.snapshot()['state'], 'ok')
        for _ in range(3):
            monitor.update(proxy=False, **FAIL)
            monitor.update(**FAIL)
            self.assertEqual(monitor.notices.get_nowait(), BODY)
            self.assertTrue(monitor.notices.empty())
            monitor.update(proxy=True, **GOOD)
            self.assertEqual(monitor.snapshot()['state'], 'ok')
        self.assertEqual(sum('PROXY' in row for row in self.path.read_text().splitlines()), 3)

    def test_live_threads_offline_result_stays_proxy_then_recovers(self):
        up, sent = threading.Event(), []
        args = types.SimpleNamespace(proxy_port=9999, local_interval=.02, ip_interval=.05, expect={'US'})
        connection = Mock()
        connection.__enter__ = Mock(return_value=connection)
        connection.__exit__ = Mock(return_value=False)

        def connect(*unused, **kwargs):
            if not up.is_set():
                raise ConnectionRefusedError()
            return connection

        def wait(predicate):
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline:
                if predicate():
                    return
                threading.Event().wait(.005)
            self.fail('等待状态超时')

        with patch.object(m, 'system_proxy_status', return_value=(True, 'test')), \
                patch.object(m.socket, 'create_connection', side_effect=connect), \
                patch.object(m, 'fetch_exit', side_effect=lambda *args: dict(GOOD if up.is_set() else FAIL)), \
                patch.object(m, 'notify', side_effect=sent.append):
            monitor = m.Monitor(args)
            try:
                wait(lambda: monitor.snapshot()['checked'] and len(sent) == 1)
                self.assertEqual(monitor.snapshot()['state'], 'proxy')
                monitor.refresh()
                threading.Event().wait(.1)
                self.assertEqual(sent, [BODY])
                up.set()
                monitor.local_wake.set()
                wait(lambda: monitor.snapshot()['state'] == 'ok')
            finally:
                monitor.close()
                for thread in monitor.threads:
                    thread.join(1)
                self.assertTrue(all(not thread.is_alive() for thread in monitor.threads))

    def test_notification_failures_logged_and_success_is_quiet(self):
        cases = [(Mock(returncode=7), 'rc=7'), (FileNotFoundError(), 'command unavailable'),
                 (m.subprocess.TimeoutExpired('notify-send', 10), 'timeout=10s'),
                 (PermissionError(), 'PermissionError')]
        for outcome, expected in cases:
            with self.subTest(expected=expected):
                self.path.unlink(missing_ok=True)
                run = Mock(side_effect=outcome) if isinstance(outcome, Exception) else Mock(return_value=outcome)
                with patch.object(m.platform, 'system', return_value='Linux'), patch.object(m.subprocess, 'run', run):
                    m.notify(BODY)
                self.assertIn('notify failed ({})'.format(expected), self.path.read_text())
                self.assertEqual(len(self.path.read_text().splitlines()), 1)
        self.path.unlink()
        with patch.object(m.platform, 'system', return_value='Linux'), \
                patch.object(m.subprocess, 'run', return_value=Mock(returncode=0)):
            m.notify(BODY)
        self.assertFalse(self.path.exists())

    def test_each_platform_keeps_body_and_checks_return_code(self):
        for system, executable in [('Linux', 'notify-send'), ('Darwin', 'osascript'), ('Windows', 'powershell.exe')]:
            with self.subTest(system=system), patch.object(m.platform, 'system', return_value=system), \
                    patch.object(m.subprocess, 'run', return_value=Mock(returncode=8)) as run:
                m.notify(BODY)
                command = run.call_args.args[0]
                self.assertEqual(command[0], executable)
                self.assertIn(BODY, ' '.join(command))
                self.assertEqual(run.call_args.kwargs['timeout'], 10)
        self.assertEqual(self.path.read_text().count('notify failed (rc=8)'), 3)

    def test_shared_log_rotation_preserves_parallel_appends(self):
        self.path.write_text(('old ' + 'x' * 400 + '\n') * 700)
        threads = [threading.Thread(target=lambda n=n: [m.notify_failed('test-{}-{}'.format(n, i))
                                                        for i in range(20)]) for n in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(2)
        rows = self.path.read_text().splitlines()
        self.assertEqual(sum('notify failed' in row for row in rows), 80)
        self.assertTrue(all(not thread.is_alive() for thread in threads))
        if os.name == 'posix':
            self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)


if __name__ == '__main__':
    unittest.main(verbosity=2)
