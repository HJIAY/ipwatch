"""TUN 缺失报警测试；所有网卡变化均模拟，不修改真实网络。"""
import importlib.util
import io
from pathlib import Path
import queue
import tempfile
import threading
import time
import types
import unittest
from contextlib import redirect_stderr
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location('ipwatch_tun_test', Path(__file__).resolve().parents[1] / 'ipwatch.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
GOOD = dict(ip='203.0.113.7', ip_ok=True, checked=True, source='ip-api.com', via_proxy=True,
            geo=dict(query='203.0.113.7', countryCode='US', country='United States', city='City'), attempts=[])


class TunTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.path = Path(self.folder.name) / 'history.log'
        self.history = patch.object(m, 'HISTORY_PATH', str(self.path))
        self.history.start()
        self.mode_mock = patch.object(m, 'read_core_mode', return_value=('global', ''))
        self.mode_mock.start()

    def tearDown(self):
        self.mode_mock.stop()
        self.history.stop()
        self.folder.cleanup()

    def wait(self, predicate):
        end = time.monotonic() + 2
        while time.monotonic() < end:
            if predicate():
                return
            threading.Event().wait(.005)
        self.fail('等待状态超时')

    def bare(self):
        a = m.Monitor.__new__(m.Monitor)
        a.args = types.SimpleNamespace(ip_interval=5, expect={'US'})
        a.lock, a.notices = threading.RLock(), queue.Queue()
        a.data = dict(state='unknown', proxy=True, system_proxy=True, ip='', ip_ok=False, checked=False,
                      geo={}, source='', via_proxy=None, paused=False, tun=None, tun_checked=False, tun_interface='Meta')
        return a

    def test_linux_only_checks_requested_sysfs_path(self):
        with patch.object(m.platform, 'system', return_value='Linux'), patch.object(m.os.path, 'exists') as exists:
            for value in (True, False):
                exists.return_value = value
                self.assertIs(m.tun_present(), value)
                self.assertEqual(exists.call_args.args[0], '/sys/class/net/Meta')
            exists.side_effect = OSError()
            self.assertIsNone(m.tun_present())

    def test_other_platforms_check_explicit_name_without_commands(self):
        with patch.object(m.platform, 'system', return_value='Windows'), \
                patch.object(m.socket, 'if_nameindex', return_value=[(1, 'Ethernet'), (2, 'Meta')]), \
                patch.object(m.subprocess, 'run') as command:
            self.assertTrue(m.tun_present())
            self.assertFalse(m.tun_present('Other'))
            command.assert_not_called()
        with patch.object(m.platform, 'system', return_value='Darwin'), \
                patch.object(m.socket, 'if_nameindex', side_effect=OSError()):
            self.assertIsNone(m.tun_present())

    def test_missing_tun_warns_once_even_with_good_ip_and_recovers(self):
        a = self.bare()
        a.update(tun=True, tun_checked=True, **GOOD)
        self.assertEqual(a.snapshot()['state'], 'ok')
        a.update(tun=False)
        self.assertEqual(a.snapshot()['state'], 'tun')
        self.assertIn('TUN 未开启', a.notices.get_nowait())
        a.update(**GOOD)
        self.assertEqual(a.snapshot()['state'], 'tun')
        self.assertTrue(a.notices.empty())
        a.update(tun=True)
        self.assertEqual(a.snapshot()['state'], 'ok')
        a.update(tun=False)
        self.assertIn('TUN 未开启', a.notices.get_nowait())
        self.assertIn('tun=off interface=Meta', self.path.read_text())

    def test_unknown_tun_cannot_be_green_and_other_priorities_remain(self):
        a = self.bare()
        a.update(tun=None, tun_checked=True, **GOOD)
        self.assertEqual(a.snapshot()['state'], 'tun')
        self.assertEqual(m.tun_label(a.snapshot()), 'TUN 状态未知')
        self.assertIn('无法确认', a.notices.get_nowait())
        a.update(proxy=False)
        self.assertEqual(a.snapshot()['state'], 'proxy')
        self.assertIn('Clash 未运行', a.notices.get_nowait())
        a.update(proxy=True, system_proxy=False)
        self.assertEqual(a.snapshot()['state'], 'proxy')
        a.update(paused=True)
        self.assertEqual(a.snapshot()['state'], 'paused')

    def test_location_bad_is_still_bad_when_tun_present(self):
        a = self.bare()
        bad = dict(GOOD)
        bad['geo'] = dict(query='203.0.113.7', countryCode='CN', country='China', city='City')
        a.update(tun=True, tun_checked=True, **bad)
        self.assertEqual(a.snapshot()['state'], 'bad')
        self.assertIn('China (CN)', a.notices.get_nowait())

    def test_tun_change_is_detected_during_slow_ip_request(self):
        present, block, entered, release = [True], threading.Event(), threading.Event(), threading.Event()
        sent = []
        connection = Mock(__enter__=Mock(), __exit__=Mock(return_value=False))
        args = types.SimpleNamespace(proxy_port=12345, tun_interface='Meta', local_interval=.02, ip_interval=5, expect={'US'})

        def fetch(*unused):
            if block.is_set():
                entered.set()
                release.wait(2)
            return dict(GOOD)

        with patch.object(m, 'tun_present', side_effect=lambda name: present[0]), \
                patch.object(m, 'system_proxy_status', return_value=(True, 'test')), \
                patch.object(m.socket, 'create_connection', return_value=connection), \
                patch.object(m, 'fetch_exit', side_effect=fetch), \
                patch.object(m, 'RequestLimiter', return_value=m.RequestLimiter(gap=0)), \
                patch.object(m, 'notify', side_effect=sent.append):
            a = m.Monitor(args)
            try:
                self.wait(lambda: a.snapshot()['state'] == 'ok')
                block.set()
                a.refresh()
                self.assertTrue(entered.wait(1))
                present[0] = False
                a.local_wake.set()
                self.wait(lambda: a.snapshot()['state'] == 'tun' and len(sent) == 1)
                self.assertFalse(release.is_set())
                release.set()
                self.wait(lambda: a.snapshot()['checked'])
                self.assertEqual(a.snapshot()['state'], 'tun')
                present[0] = True
                a.local_wake.set()
                self.wait(lambda: a.snapshot()['state'] == 'ok')
            finally:
                release.set()
                a.close()
                for thread in a.threads:
                    thread.join(1)
                self.assertTrue(all(not thread.is_alive() for thread in a.threads))

    def test_interface_argument_and_no_control_api(self):
        with patch.object(m, 'read_config', return_value={}), patch.object(m, 'detect_port', return_value=12345):
            self.assertEqual(m.parse_args([]).tun_interface, 'Meta')
            self.assertEqual(m.parse_args(['--tun-interface', 'MyTun']).tun_interface, 'MyTun')
            for name in ('', '../Meta', 'a/b', 'a\\b', 'a\nb'):
                with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                    m.parse_args(['--tun-interface', name])
        text = Path(m.__file__).read_text()
        self.assertNotIn('9097', text)
        self.assertIn("connection.request('GET', '/configs'", text)
        self.assertIn('socket.AF_UNIX', text)
        self.assertEqual(len(m.ALLOWED_URLS), 4)


if __name__ == '__main__':
    unittest.main(verbosity=2)
