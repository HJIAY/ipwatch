import ast,errno,importlib.util,io,json,os,queue,stat,tempfile,threading,types,unittest
from contextlib import redirect_stdout,redirect_stderr
from pathlib import Path
from unittest.mock import patch,Mock
spec=importlib.util.spec_from_file_location('ipwatch',Path(__file__).resolve().parents[1]/'ipwatch.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class Tests(unittest.TestCase):
    def test_source_and_lock_constant(self):
        s=Path(m.__file__).read_text();ast.parse(s,feature_version=(3,8))
        self.assertEqual(m.INSTANCE_PORT,21873);self.assertEqual(s.count('7897'),1)
        for text in ('47821','clash_api','nodes','learn','claude.ai','anthropic.com','openai.com','chatgpt.com','gemini.google.com','aistudio.google.com'):
            self.assertFalse(text in s,text)
    def test_honest_ua_and_five_second_timeout(self):
        class Response:
            def __enter__(self):return self
            def __exit__(self,*a):pass
            def read(self,n):return b'203.0.113.7'
        opener=types.SimpleNamespace(open=Mock(return_value=Response()))
        with patch.object(m.urllib.request,'build_opener',return_value=opener):
            self.assertEqual(m.request(m.FALLBACK_URLS[2],10808),'203.0.113.7')
        req=opener.open.call_args.args[0]
        self.assertEqual(req.get_header('User-agent'),'ipwatch/1.0');self.assertIsNone(req.get_header('Cookie'))
        self.assertEqual(opener.open.call_args.kwargs['timeout'],5)
    def test_origin_host_survives_proxy_and_http_preprocessing(self):
        class Response:
            def __enter__(self):return self
            def __exit__(self,*a):pass
            def read(self,n):return b'203.0.113.7'
        for url in m.ALLOWED_URLS:
            for port in (None,10808):
                with self.subTest(url=url,port=port):
                    opener=types.SimpleNamespace(open=Mock(return_value=Response()))
                    with patch.object(m.urllib.request,'build_opener',return_value=opener):m.request(url,port)
                    req=opener.open.call_args.args[0];req.timeout=5
                    handler=m.urllib.request.AbstractHTTPHandler();handler.parent=types.SimpleNamespace(addheaders=[])
                    handler.do_request_(req)
                    self.assertEqual(req.get_header('Host'),m.urllib.parse.urlsplit(url).netloc)
                    self.assertEqual(req.get_header('User-agent'),m.USER_AGENT)
                    if port is not None and url.startswith('https:'):
                        self.assertEqual(req._tunnel_host,m.urllib.parse.urlsplit(url).netloc)
    def test_lock_errors_are_distinguished(self):
        for code,expected in ((errno.EADDRINUSE,'已在运行'),(errno.EACCES,'无法取得单实例锁')):
            sock=Mock();sock.bind.side_effect=OSError(code,'test failure');out=io.StringIO();err=io.StringIO()
            with patch.object(m,'parse_args',return_value=object()),patch.object(m.socket,'socket',return_value=sock),redirect_stdout(out),redirect_stderr(err):
                self.assertEqual(m.main(),1)
            self.assertIn(expected,out.getvalue()+err.getvalue());sock.close.assert_called_once()
            if code==errno.EACCES:self.assertNotIn('已在运行',out.getvalue()+err.getvalue())
    def test_clean_config_defaults_and_preservation(self):
        old=m.CONFIG_PATH
        with tempfile.TemporaryDirectory() as folder:
            m.CONFIG_PATH=str(Path(folder)/'config.json')
            try:
                m.save_position((123,45));p=Path(m.CONFIG_PATH);r=json.loads(p.read_text())
                self.assertEqual(set(r),{'proxy_port','window'});self.assertEqual(r['window'],dict(x=123,y=45))
                self.assertEqual(stat.S_IMODE(p.stat().st_mode),0o600)
                r.update(proxy_port=10808,extra='keep');p.write_text(json.dumps(r));m.save_position((44,55))
                r=json.loads(p.read_text());self.assertEqual(r['extra'],'keep');self.assertEqual(r['proxy_port'],10808)
            finally:m.CONFIG_PATH=old
    def test_history_new_existing_and_rotated_are_private(self):
        old=m.HISTORY_PATH
        with tempfile.TemporaryDirectory() as folder:
            m.HISTORY_PATH=str(Path(folder)/'history.log');p=Path(m.HISTORY_PATH)
            d=dict(ip='203.0.113.7',geo={},state='unknown',ip_ok=False,source='none',via_proxy=False,attempts=[])
            umask=os.umask(0)
            try:
                m.write_history(d);self.assertEqual(stat.S_IMODE(p.stat().st_mode),0o600)
                p.chmod(0o664);m.write_history(d);self.assertEqual(stat.S_IMODE(p.stat().st_mode),0o600)
                with p.open('w') as f:
                    for i in range(1000):f.write(str(i)+' '+'long '*100+'\n')
                m.write_history(d);self.assertEqual(stat.S_IMODE(p.stat().st_mode),0o600)
                self.assertEqual(len(p.read_text().splitlines()),500)
            finally:os.umask(umask);m.HISTORY_PATH=old
if __name__=='__main__':unittest.main(verbosity=2)
