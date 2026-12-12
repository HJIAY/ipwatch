"""模式检查只读已有 Unix socket；不启用端口，不切换真实代理。"""
import importlib.util
import io
import json
from pathlib import Path
import queue
import tempfile
import threading
import time
import types
import unittest
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location('ipwatch_mode_test', Path(__file__).resolve().parents[1] / 'ipwatch.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
GOOD = dict(ip='203.0.113.7', ip_ok=True, checked=True, source='ip-api.com', via_proxy=True,
            geo=dict(query='203.0.113.7', countryCode='US', country='United States', city='City'), attempts=[])


class ModeTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.path = Path(self.folder.name)
        self.history = patch.object(m, 'HISTORY_PATH', str(self.path / 'history.log'))
        self.history.start()

    def tearDown(self):
        self.history.stop()
        self.folder.cleanup()

    def bare(self):
        a = m.Monitor.__new__(m.Monitor)
        a.args = types.SimpleNamespace(ip_interval=5, local_interval=1, expect={'US'})
        a.lock, a.notices = threading.RLock(), queue.Queue()
        a.data = dict(state='unknown', proxy=True, system_proxy=True, tun=True, tun_checked=True,
                      paused=False, ip='', ip_ok=False, geo={}, source='', via_proxy=None, mode=None,
                      mode_checked=False, mode_at=None, mode_stale=False)
        return a

    def test_only_global_passes_even_when_us_ip_is_unchanged(self):
        a = self.bare()
        a.update(**GOOD)
        self.assertEqual(a.snapshot()['state'], 'unknown')
        a.update(mode='global', mode_checked=True, mode_at=time.monotonic())
        self.assertEqual(a.snapshot()['state'], 'ok')
        self.assertTrue(a.notices.empty())
        for mode, label in [('rule', '规则'), ('direct', '直连')]:
            a.update(mode=mode)
            self.assertEqual(a.snapshot()['state'], 'mode')
            self.assertIn(label, a.notices.get_nowait())
            a.update(**GOOD)
            a.update(mode=mode)
            self.assertEqual(a.snapshot()['state'], 'mode')
            self.assertTrue(a.notices.empty())
        a.update(mode='global')
        self.assertEqual(a.snapshot()['state'], 'ok')
        rows = (self.path / 'history.log').read_text()
        self.assertIn('mode=rule', rows)
        self.assertIn('mode=direct', rows)

    def test_missing_stale_or_failed_mode_is_never_green(self):
        a = self.bare()
        a.update(**GOOD)
        a.update(mode=None, mode_checked=True, mode_error='本机接口无法连接')
        self.assertEqual(a.snapshot()['state'], 'mode')
        self.assertIn('无法确认', a.notices.get_nowait())
        a.update(mode='global', mode_error='', mode_at=time.monotonic())
        self.assertEqual(a.snapshot()['state'], 'ok')
        a.update(mode_at=time.monotonic()-4)
        self.assertEqual(a.snapshot()['state'], 'mode')
        self.assertTrue(a.snapshot()['mode_stale'])
        self.assertEqual(m.mode_label(a.snapshot()), '模式无法确认')
        a.update(proxy=False)
        self.assertEqual(a.snapshot()['state'], 'proxy')
        a.update(proxy=True, system_proxy=False)
        self.assertEqual(a.snapshot()['state'], 'proxy')
        a.update(system_proxy=True, tun=False)
        self.assertEqual(a.snapshot()['state'], 'tun')
        a.update(paused=True)
        self.assertEqual(a.snapshot()['state'], 'paused')

    def test_ipc_transport_is_unix_only(self):
        sock = Mock()
        with patch.object(m.socket, 'socket', return_value=sock) as create, \
                patch.object(m.socket, 'create_connection') as tcp:
            connection = m.CoreIPC('/tmp/already-existing.sock', .3)
            connection.connect()
            create.assert_called_once_with(m.socket.AF_UNIX, m.socket.SOCK_STREAM)
            sock.connect.assert_called_once_with('/tmp/already-existing.sock')
            tcp.assert_not_called()
            connection.close()
        with patch.object(m.socket, 'socket') as create:
            with self.assertRaises(ValueError):
                m.CoreIPC('http://example.invalid', .3).connect()
            create.assert_not_called()

    def test_read_get_configs_modes_errors_and_cleanup(self):
        for mode in ('Global', 'rule', 'direct', 'invalid'):
            response = Mock(status=200)
            response.read.return_value = json.dumps({'mode': mode}).encode()
            connection = Mock()
            connection.getresponse.return_value = response
            with patch.object(m, 'core_candidates', return_value=[('/tmp/core.sock','test-token')]), \
                    patch.object(m, 'CoreIPC', return_value=connection):
                value, reason = m.read_core_mode(object())
            self.assertEqual(value, mode.lower() if mode != 'invalid' else None)
            self.assertEqual(connection.request.call_args.args, ('GET', '/configs'))
            self.assertEqual(connection.request.call_args.kwargs['headers']['Authorization'], 'Bearer test-token')
            connection.close.assert_called_once()
        for outcome, expected in [(401, '认证失败'), (302, '响应失败'), (TimeoutError(), '超时'),
                                  (ConnectionRefusedError(), '无法连接'), (b'not json', '格式无效')]:
            response = Mock(status=outcome if isinstance(outcome,int) else 200)
            response.read.return_value = outcome if isinstance(outcome,bytes) else b'{}'
            connection = Mock()
            if isinstance(outcome,Exception):
                connection.request.side_effect = outcome
            connection.getresponse.return_value = response
            with patch.object(m, 'core_candidates', return_value=[('/tmp/core.sock','test-token')]), \
                    patch.object(m, 'CoreIPC', return_value=connection):
                mode, reason = m.read_core_mode(object())
            self.assertIsNone(mode)
            self.assertIn(expected, reason)
            self.assertNotIn('test-token', reason)
            connection.close.assert_called_once()

    def test_metadata_never_uses_disk_mode_and_never_saves_token(self):
        p = self.path / 'core.yaml'
        text = 'mode: global\nsecret: "test-token" # comment\nexternal-controller-unix: "/tmp/core.sock"\n'
        p.write_text(text)
        values = m.core_metadata(str(p))
        self.assertNotIn('mode', values)
        self.assertEqual(values['secret'], 'test-token')
        self.assertEqual(p.read_text(), text)
        a = self.bare()
        a.update(**GOOD, mode='rule', mode_checked=True, mode_error='')
        self.assertNotIn('test-token', (self.path/'history.log').read_text())
        p.write_text('secret: "test\\r\\ntoken"\n')
        with self.assertRaises(ValueError):
            m.core_metadata(str(p))

    def test_mode_worker_does_not_delay_tcp_or_tun_and_discards_paused_result(self):
        entered, release = threading.Event(), threading.Event()
        local, sent = [], []
        args = types.SimpleNamespace(proxy_port=12345, tun_interface='Meta', local_interval=.02, ip_interval=5, expect={'US'})
        connection = Mock(__enter__=Mock(), __exit__=Mock(return_value=False))
        def connect(*a, **kw):
            local.append(time.monotonic())
            return connection
        def read(*unused):
            entered.set()
            release.wait(2)
            return 'global', ''
        def wait(predicate):
            end = time.monotonic()+2
            while time.monotonic()<end:
                if predicate():return
                threading.Event().wait(.005)
            self.fail('等待超时')
        with patch.object(m, 'read_core_mode', side_effect=read), \
                patch.object(m.socket, 'create_connection', side_effect=connect), \
                patch.object(m, 'system_proxy_status', return_value=(True,'test')), \
                patch.object(m, 'tun_present', return_value=True), \
                patch.object(m, 'fetch_exit', return_value=dict(GOOD)), patch.object(m, 'notify', side_effect=sent.append):
            a = m.Monitor(args)
            try:
                self.assertTrue(entered.wait(1))
                wait(lambda: len(local)>=5)
                self.assertNotEqual(a.snapshot()['state'], 'ok')
                a.pause(True)
                release.set()
                threading.Event().wait(.05)
                self.assertFalse(a.snapshot()['mode_checked'])
                self.assertEqual(a.snapshot()['state'], 'paused')
                self.assertFalse(sent)
                a.pause(False)
                wait(lambda: a.snapshot()['state']=='ok')
            finally:
                release.set()
                a.close()
                for thread in a.threads:thread.join(1)
                self.assertTrue(all(not thread.is_alive() for thread in a.threads))


if __name__ == '__main__':
    unittest.main(verbosity=2)
