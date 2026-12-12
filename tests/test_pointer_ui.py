"""Tk 输入回归：固定窗口、快速连点后的拖动、圆球输入区域；不连接代理。"""
import ctypes
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import time
import types
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('ipwatch_pointer_test', Path(__file__).resolve().parents[1] / 'ipwatch.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class FakeMonitor:
    args = types.SimpleNamespace(proxy_port=10808, local_interval=1, ip_interval=5, expect={'US'})

    def snapshot(self):
        return dict(proxy=True, ip='', ip_ok=False, geo={}, changed='—', state='unknown',
                    paused=False, source='', checked=False, via_proxy=None, attempts=[],
                    mode_checked=False, system_proxy=True, tun=True)

    def close(self):
        pass

    def refresh(self):
        pass


@unittest.skipUnless(os.environ.get('DISPLAY') or os.name == 'nt' or m.platform.system() == 'Darwin', '需要图形显示服务')
class PointerUITests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.config = patch.object(m, 'CONFIG_PATH', self.folder.name + '/config.json')
        self.history = patch.object(m, 'HISTORY_PATH', self.folder.name + '/history.log')
        self.config.start()
        self.history.start()
        Path(m.CONFIG_PATH).write_text(json.dumps({'window': {'x': 200, 'y': 150}}))
        self.w = None
        try:
            self.w = m.Window(FakeMonitor())
        except ImportError:
            self.tearDown()
            self.skipTest('未安装可用的 Tk')
        self.pump(100)

    def tearDown(self):
        if self.w is not None and not self.w.closed:
            self.w.close()
            self.assertFalse(self.w.jobs)
            self.assertFalse(self.w.anim)
        self.history.stop()
        self.config.stop()
        self.folder.cleanup()

    def pump(self, ms):
        self.w.orb_root.after(ms, self.w.orb_root.quit)
        self.w.orb_root.mainloop()

    def test_fixed_native_windows_survive_repeated_round_trips(self):
        w = self.w
        ids = w.orb_root.winfo_id(), w.detail_root.winfo_id()
        with patch.object(w, 'shape_window', side_effect=AssertionError('切换不得重新裁剪窗口')):
            for _ in range(8):
                w.set_compact(False)
                self.pump(30)
                self.assertEqual(w.orb_root.state(), 'withdrawn')
                self.assertFalse(w.detail_root.overrideredirect())
                w.set_compact(True)
                self.pump(30)
                self.assertEqual(w.detail_root.state(), 'withdrawn')
                self.assertTrue(w.orb_root.overrideredirect())
                self.assertEqual((w.orb_root.winfo_id(), w.detail_root.winfo_id()), ids)
        self.pump(400)
        self.assertLessEqual(len(w.jobs), 2)

    def test_fast_second_press_after_collapse_still_starts_drag(self):
        w = self.w
        stamp = int(time.monotonic() * 1000) & 0x7fffffff
        w.c.event_generate('<ButtonPress-1>', x=28, y=28, time=stamp)
        w.c.event_generate('<ButtonRelease-1>', x=28, y=28, time=stamp + 20)
        self.pump(300)
        self.assertFalse(w.compact)
        w.set_compact(True)
        self.pump(300)
        start = w.position()
        # 时间戳刻意保持在双击范围内，不能用长间隔绕过这条回归路径。
        w.c.event_generate('<ButtonPress-1>', x=28, y=28, time=stamp + 100)
        self.assertIsNotNone(w.drag)
        w.c.event_generate('<B1-Motion>', x=58, y=43, rootx=start[0] + 58,
                           rooty=start[1] + 43, state=256, time=stamp + 120)
        w.c.event_generate('<ButtonRelease-1>', x=28, y=28, time=stamp + 150)
        self.pump(300)
        self.assertTrue(w.compact)
        self.assertEqual(w.position(), (start[0] + 30, start[1] + 15))

    def test_orb_input_region_matches_circle_on_client_and_wrapper(self):
        w = self.w
        if not w.shape_backend or not w.shape_has_input:
            self.skipTest('需要 X11 Shape 1.1')
        x11, ext, display, rectangle = w.shape_backend
        ext.XShapeGetRectangles.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int,
                                           ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int)]
        ext.XShapeGetRectangles.restype = ctypes.POINTER(rectangle)
        self.assertGreaterEqual(len(w.shaped_windows), 2)
        for window in w.shaped_windows:
            count, ordering = ctypes.c_int(), ctypes.c_int()
            rows = ext.XShapeGetRectangles(display, window, 2, ctypes.byref(count), ctypes.byref(ordering))
            try:
                rects = [(rows[i].x, rows[i].y, rows[i].width, rows[i].height) for i in range(count.value)]
            finally:
                x11.XFree(rows)
            def contains(x, y):
                return any(rx <= x < rx + width and ry <= y < ry + height for rx, ry, width, height in rects)
            self.assertTrue(contains(28, 28))
            self.assertFalse(contains(0, 0))


if __name__ == '__main__':
    unittest.main(verbosity=2)
