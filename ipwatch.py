#!/usr/bin/env python3
# ipwatch — 常驻窗口的 IP 位置监控
# 开发方式：OpenAI Codex 辅助实现，人工审查与测试
# 需求文档：docs/SPEC.md
# 许可证：MIT
"""Python 3.8+；仅标准库。作者：HJIAY。"""
import argparse
import configparser
import errno
import http.client
import json
import os
import platform
import queue
import re
import socket
import ssl
from collections import deque
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.error
import urllib.request

DEFAULT_PORT = 7897
INSTANCE_PORT = 21873
USER_AGENT = 'ipwatch/1.0'
GEO_URL = 'http://ip-api.com/json/?fields=status,country,countryCode,city,query'
FALLBACK_URLS = ('https://icanhazip.com', 'https://ifconfig.me/ip', 'https://api.ip.sb/ip')
ALLOWED_URLS = (GEO_URL,) + FALLBACK_URLS
PRIMARY_LIMIT, LIMIT_WINDOW, MIN_GAP = 40, 60, 1.5
APP_DIR = os.path.dirname(os.path.realpath(sys.executable if getattr(sys, 'frozen', False) else __file__))
ASSET_DIR = os.path.join(getattr(sys, '_MEIPASS', APP_DIR), 'assets')
CONFIG_PATH = os.path.join(APP_DIR, 'config.json')
DATA_DIR = (os.path.join(os.environ.get('LOCALAPPDATA', os.path.expanduser('~/AppData/Local')), 'ipwatch')
            if platform.system() == 'Windows' else os.path.expanduser('~/.local/share/ipwatch'))
HISTORY_PATH = os.path.join(DATA_DIR, 'history.log')
HISTORY_LOCK = threading.Lock()
BASE, CARD = '#1e1e1e', '#25282e'
COLORS = dict(ok='#3ddc97', bad='#ff5555', proxy='#ffb454', tun='#ffb454', mode='#ffb454', unknown='#888888', paused='#888888', unlocated='#ffb454')
NAMES = dict(ok='正常', bad='位置异常', proxy='代理离线', tun='TUN 未开启', mode='模式异常', unknown='无法获取', paused='已暂停', unlocated='位置未知')
FACES = dict(ok='●', bad='⚠️', proxy='🔌', tun='🔌', mode='⚠️', unknown='?', paused='Ⅱ', unlocated='?')


def prepare_tk():
    """本机可选的发行版 Tk 标准库；其他机器直接使用自己的 tkinter。"""
    runtime = os.path.join(APP_DIR, '.runtime', 'usr')
    library = os.path.join(runtime, 'lib', 'x86_64-linux-gnu', 'libtk8.6.so.0')
    python_dir = os.path.join(runtime, 'lib', 'python{}.{}'.format(*sys.version_info[:2]))
    if platform.system() != 'Linux' or not os.path.isfile(library) or not os.path.isdir(python_dir):
        return
    if 'tkinter' in sys.modules:
        return
    try:
        import ctypes
        ctypes.CDLL(library, mode=ctypes.RTLD_GLOBAL)
        sys.path[:0] = [python_dir, os.path.join(python_dir, 'lib-dynload')]
        os.environ['TK_LIBRARY'] = os.path.join(runtime, 'share', 'tcltk', 'tk8.6')
        os.environ.setdefault('TCL_LIBRARY', '/usr/share/tcltk/tcl8.6')
    except (OSError, ImportError):
        pass


def read_config():
    try:
        with open(CONFIG_PATH, encoding='utf-8') as f:
            value = json.load(f)
        return value if isinstance(value, dict) else {}
    except Exception:
        return {}


def private_write(path, mode='w'):
    """状态文件创建即为 600，已有文件也收紧权限；Windows 使用其本机 ACL。"""
    flags = os.O_WRONLY | os.O_CREAT | (os.O_APPEND if mode == 'a' else os.O_TRUNC)
    fd = os.open(path, flags, 0o600)
    try:
        if os.name == 'posix':
            os.fchmod(fd, 0o600)
        return os.fdopen(fd, mode, encoding='utf-8')
    except Exception:
        os.close(fd)
        raise


def save_position(position):
    """保留用户已有字段；损坏、只读配置均不覆盖。"""
    temporary = CONFIG_PATH + '.tmp.' + str(os.getpid())
    try:
        config = dict(proxy_port=None)
        if os.path.exists(CONFIG_PATH):
            with open(CONFIG_PATH, encoding='utf-8') as f:
                existing = json.load(f)
            if not isinstance(existing, dict):
                return
            config.update(existing)
        config['window'] = dict(zip(('x', 'y'), position))
        with private_write(temporary) as f:
            json.dump(config, f, ensure_ascii=False, indent=2)
        os.replace(temporary, CONFIG_PATH)
    except Exception:
        try:
            os.remove(temporary)
        except OSError:
            pass


def detect_port(cli, config):
    """按优先级解析设置；不靠访问网站、也不靠端口存活决定优先级。"""
    def port_of(text):
        return urllib.parse.urlsplit(text if '://' in text else 'http://' + text).port

    def system():
        if platform.system() == 'Linux':
            return subprocess.check_output(['gsettings', 'get', 'org.gnome.system.proxy.http', 'port'],
                                           timeout=1, text=True, stderr=subprocess.DEVNULL).strip()
        if platform.system() == 'Darwin':
            text = subprocess.check_output(['scutil', '--proxy'], timeout=1, text=True, stderr=subprocess.DEVNULL)
            return next(line.rsplit(':', 1)[1].strip() for line in text.splitlines() if line.strip().startswith('HTTPPort'))
        if platform.system() == 'Windows':
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r'Software\Microsoft\Windows\CurrentVersion\Internet Settings') as key:
                text = winreg.QueryValueEx(key, 'ProxyServer')[0]
            value = next((v for v in text.split(';') if v.startswith('http=')), text.split(';')[0])
            return port_of(value.split('=', 1)[-1])

    probes = (lambda: cli, lambda: config.get('proxy_port'),
              lambda: port_of(os.environ.get('HTTP_PROXY', '')),
              lambda: port_of(os.environ.get('HTTPS_PROXY', '')), system)
    for probe in probes:
        try:
            value = probe()
            port = int(value)
            if isinstance(value, float) and value != port:
                continue
            if not isinstance(value, bool) and 1 <= port <= 65535:
                return port
        except Exception:
            pass
    return DEFAULT_PORT


def system_proxy_status():
    """只读系统代理开关，返回 (是否开启/无法识别, 设置来源)；绝不修改设置。"""
    system = platform.system()
    try:
        if system == 'Linux':
            if 'KDE' in os.environ.get('XDG_CURRENT_DESKTOP', '').upper():
                # KDE 的有效设置优先，不能把 GNOME 的默认 none 当作 KDE 已关闭。
                try:
                    path = os.path.join(os.environ.get('XDG_CONFIG_HOME', os.path.expanduser('~/.config')), 'kioslaverc')
                    config = configparser.ConfigParser(interpolation=None, strict=False)
                    with open(path, encoding='utf-8') as f:
                        config.read_file(f)
                    mode = config.getint('Proxy Settings', 'ProxyType')
                    if mode in (0, 1, 2, 3, 4):
                        return mode != 0, 'KDE'
                except Exception:
                    pass
            mode = subprocess.check_output(['gsettings', 'get', 'org.gnome.system.proxy', 'mode'],
                                          timeout=.5, text=True, stderr=subprocess.DEVNULL).strip().strip("'\"")
            if mode in ('none', 'manual', 'auto'):
                return mode != 'none', 'GNOME'
        elif system == 'Darwin':
            text = subprocess.check_output(['scutil', '--proxy'], timeout=.5, text=True, stderr=subprocess.DEVNULL)
            flags = re.findall(r'^\s*(?:HTTPEnable|HTTPSEnable|SOCKSEnable|ProxyAutoConfigEnable|ProxyAutoDiscoveryEnable)\s*:\s*([01])\s*$', text, re.M)
            if flags or '<dictionary>' in text:
                return '1' in flags, 'macOS'
        elif system == 'Windows':
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r'Software\Microsoft\Windows\CurrentVersion\Internet Settings') as key:
                try:
                    enabled = winreg.QueryValueEx(key, 'ProxyEnable')[0]
                except FileNotFoundError:
                    enabled = 0
                try:
                    pac = winreg.QueryValueEx(key, 'AutoConfigURL')[0]
                except FileNotFoundError:
                    pac = ''
            return bool(enabled or str(pac or '').strip()), 'Windows'
    except Exception:
        pass
    return None, 'unknown'  # 读取失败只注明未知，不把失败当作开关关闭。


def tun_present(name='Meta'):
    """只检查指定网卡是否存在，不改网络、不把存在等同于全部流量已被接管。"""
    try:
        if platform.system() == 'Linux':
            return os.path.exists(os.path.join('/sys/class/net', name))
        return any(interface == name for index, interface in socket.if_nameindex())
    except Exception:
        return None


def tun_label(data):
    return 'TUN 未开启' if data.get('tun') is False else 'TUN 状态未知'


def proxy_label(data):
    return '系统代理已关闭' if data['proxy'] is not False and data.get('system_proxy') is False else '代理未运行'


class CoreIPC(http.client.HTTPConnection):
    """只连接已有 Unix socket；继承的 HTTP 编解码不用于 TCP、DNS 或代理。"""
    def __init__(self, path, timeout):
        super().__init__('localhost', timeout=timeout)
        self.path = path

    def connect(self):
        if not os.path.isabs(self.path):
            raise ValueError('需要本机 socket 绝对路径')
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        try:
            self.sock.connect(self.path)
        except Exception:
            self.sock.close()
            self.sock = None
            raise


def core_metadata(path):
    """仅解析 YAML 顶层的认证/socket 字段，绝不用磁盘上的 mode 判断运行模式。"""
    result = {}
    with open(path, encoding='utf-8') as f:
        text = f.read(65536)
    for line in text.splitlines():
        if not line or line[0].isspace() or line.startswith('#'):
            continue
        key, separator, raw = line.partition(':')
        if not separator or key not in ('secret', 'external-controller-unix'):
            continue
        raw = raw.strip()
        if raw.startswith('"'):
            value, end = json.JSONDecoder().raw_decode(raw)
            if raw[end:].strip() and not raw[end:].lstrip().startswith('#'):
                raise ValueError('不支持的配置格式')
        elif raw.startswith("'"):
            match = re.fullmatch(r"'((?:[^']|'')*)'\s*(?:#.*)?", raw)
            if not match:
                raise ValueError('不支持的配置格式')
            value = match.group(1).replace("''", "'")
        else:
            value = raw.split(' #', 1)[0].strip()
            if value in ('|', '>', '*', '&') or value.startswith(('*', '&')):
                raise ValueError('不支持的配置格式')
        if not isinstance(value, str) or len(value) > 4096 or '\r' in value or '\n' in value:
            raise ValueError('无效的本机接口设置')
        result[key] = value
    return result


def core_candidates(args):
    """自动找当前用户的 Verge socket；路径/密钥不进日志，不创建或启用接口。"""
    base = os.environ.get('XDG_DATA_HOME', os.path.expanduser('~/.local/share'))
    if platform.system() == 'Darwin':
        base = os.path.expanduser('~/Library/Application Support')
    if platform.system() == 'Windows':
        base = os.environ.get('LOCALAPPDATA', os.path.expanduser('~/AppData/Local'))
    folder = os.path.join(base, 'io.github.clash-verge-rev.clash-verge-rev')
    explicit = getattr(args, 'core_config', None)
    files = [explicit] if explicit else [os.path.join(folder, n) for n in ('clash-verge.yaml', 'config.yaml')]
    credentials, paths = [], []
    for path in files:
        try:
            values = core_metadata(path)
            token = values.get('secret', '')
            if token not in credentials:
                credentials.append(token)
            candidate = values.get('external-controller-unix')
            if candidate and os.path.isabs(candidate) and candidate not in paths:
                paths.append(candidate)
        except Exception:
            continue
    selected = getattr(args, 'mode_socket', None)
    if selected:
        paths = [selected]
    elif platform.system() == 'Linux':
        paths.insert(0, '/run/clash-verge-service/users/{}/verge-mihomo.sock'.format(os.getuid()))
    return [(path, token) for path in dict.fromkeys(paths) for token in (credentials or [''])]


def read_core_mode(args):
    """仅发 GET /configs 到本机现有 IPC；不允许 TCP、重定向或任何写操作。"""
    if not hasattr(socket, 'AF_UNIX'):
        return None, '不支持本机 Unix 通信'
    deadline, reason = time.monotonic() + .8, '未找到本机通信接口'
    for path, token in core_candidates(args):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        connection = CoreIPC(path, timeout=min(.3, remaining))
        try:
            headers = {'User-Agent': USER_AGENT}
            if token:
                headers['Authorization'] = 'Bearer ' + token
            connection.request('GET', '/configs', headers=headers)
            response = connection.getresponse()
            if response.status != 200:
                reason = '本机接口认证失败' if response.status in (401, 403) else '本机接口响应失败'
                continue
            body = response.read(65537)
            if len(body) > 65536:
                raise ValueError('本机响应过大')
            data = json.loads(body)
            mode = data.get('mode') if isinstance(data, dict) else None
            if isinstance(mode, str) and mode.lower() in ('global', 'rule', 'direct'):
                return mode.lower(), ''
            reason = '模式响应无效'
        except (TimeoutError, socket.timeout):
            reason = '本机接口读取超时'
        except (ValueError, UnicodeError):
            reason = '本机响应格式无效'
        except Exception:
            reason = '本机接口无法连接'
        finally:
            connection.close()
    return None, reason


def mode_expired(data, interval, now=None):
    checked_at = data.get('mode_at')
    return (checked_at is not None and (time.monotonic() if now is None else now) - checked_at >= max(3, interval * 3))


def mode_label(data):
    if data.get('mode_stale'):
        return '模式无法确认'
    return {'rule': '当前为规则模式', 'direct': '当前为直连模式'}.get(data.get('mode'), '模式无法确认')


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # 转为 HTTPError，由 request 统一关闭响应，禁止跳转。


def request(url, port=None):
    # 精确白名单；port=None 明确直连，不继承环境代理，不携带 Cookie。
    if url not in ALLOWED_URLS:
        raise ValueError('不允许的请求地址')
    req = urllib.request.Request(url)
    req.add_header('User-Agent', USER_AGENT)  # 真实程序身份，不伪装浏览器、不携带个人信息。
    # 在切换连接目标前保留网站 Host；HTTPS 的 selector 不含域名，不能让其变成本机代理。
    req.add_unredirected_header('Host', urllib.parse.urlsplit(url).netloc)
    if port is not None:
        req.set_proxy('127.0.0.1:{}'.format(port), 'http')
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    try:
        with opener.open(req, timeout=5) as response:
            body = response.read(16385)
    except urllib.error.HTTPError as error:
        error.close()
        raise
    if len(body) > 16384:
        raise ValueError('响应过大')
    return body.decode('utf-8').strip()


def valid_ip(ip):
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.inet_pton(family, ip)
            return True
        except (OSError, ValueError, TypeError):
            pass
    return False


def error_reason(error):
    """归类错误，不把服务返回的 HTML 或凭据写入日志。"""
    if isinstance(error, urllib.error.HTTPError):
        label = ('重定向被拒绝' if 300 <= error.code < 400 else
                 {401: '需要认证', 403: '拒绝访问', 407: '代理认证失败', 429: '请求过频',
                  500: '服务错误', 502: '网关错误', 503: '服务不可用'}.get(error.code, '接口错误'))
        return 'HTTP {} {}'.format(error.code, label)
    reason = error.reason if isinstance(error, urllib.error.URLError) else error
    if isinstance(reason, ssl.SSLCertVerificationError):
        return '证书验证失败'
    if isinstance(reason, ssl.SSLError):
        return '安全连接失败'
    if isinstance(reason, socket.gaierror):
        return 'DNS 解析失败'
    if isinstance(reason, (TimeoutError, socket.timeout)):
        return '请求超时'
    if isinstance(reason, ConnectionRefusedError):
        return '连接被拒绝'
    if isinstance(reason, ConnectionResetError):
        return '连接被重置'
    if isinstance(reason, json.JSONDecodeError):
        return '响应不是有效 JSON'
    if isinstance(reason, UnicodeError):
        return '响应编码无效'
    if isinstance(reason, (AttributeError, TypeError)):
        return '响应格式无效'
    if isinstance(reason, ValueError):
        return clean(reason) or '响应内容无效'
    return '网络连接失败' if isinstance(reason, OSError) else '请求失败'


class RequestLimiter:
    """主接口滚动窗口限流；手动刷新、自动刷新共用，不在 UI 里等待。"""
    def __init__(self, limit=PRIMARY_LIMIT, window=LIMIT_WINDOW, gap=MIN_GAP, clock=None):
        self.limit, self.window, self.gap = limit, window, gap
        self.clock, self.times, self.lock = clock or time.monotonic, deque(), threading.Lock()

    def take(self):
        with self.lock:
            now = self.clock()
            while self.times and now - self.times[0] >= self.window:
                self.times.popleft()
            wait = max(0, self.times[-1] + self.gap - now) if self.times else 0
            if len(self.times) >= self.limit:
                wait = max(wait, self.times[0] + self.window - now)
            if wait <= 0:
                self.times.append(now)
            return wait


def retry_delay(interval, failures):
    return min(max(60, interval), max(5, interval) * 2 ** min(failures, 6))


def data_stale(data, interval, now=None):
    last = data.get('last_success_at')
    return last is not None and (time.monotonic() if now is None else now) - last >= max(30, interval * 3)


def response_time_text(data):
    """复用现有成功 IP 请求耗时；不新增探测，不把旧值或失败当成当前速度。"""
    if data.get('ip_ok'):
        for attempt in reversed(data.get('attempts', [])):
            elapsed = attempt.get('elapsed')
            if (attempt.get('source') == data.get('source') and not attempt.get('error')
                    and type(elapsed) in (int, float) and 0 <= elapsed <= 86400):
                value = '<1 ms' if elapsed < .001 else '{} ms'.format(round(elapsed * 1000))
                prefix = '上次' if data.get('paused') or data.get('stale') else '响应'
                return '{} {}'.format(prefix, value)
    return '响应 --'


def fetch_exit(port, cancelled=lambda: False):
    """记录每个实际尝试源的耗时、失败原因；成功立即停止兜底。"""
    attempts = []
    for url in ALLOWED_URLS:
        if cancelled():
            return None
        source, started = urllib.parse.urlsplit(url).hostname, time.monotonic()
        try:
            body = request(url, port)
            geo = {}
            if url == GEO_URL:
                value = json.loads(body)
                ip = value.get('query', '').strip()
                if value.get('status') != 'success' or not valid_ip(ip):
                    raise ValueError('主接口未返回有效 IP')
                code = clean(value.get('countryCode')).upper()
                if len(code) == 2 and code.isascii() and code.isalpha():
                    geo = dict(query=ip, countryCode=code, country=clean(value.get('country')) or code,
                               city=clean(value.get('city')) or '未知')
            else:
                ip = body.strip()
                if not valid_ip(ip):
                    raise ValueError('兜底源未返回有效 IP')
            attempts.append(dict(source=source, error='', elapsed=round(time.monotonic() - started, 3)))
            return dict(ip=ip, geo=geo, source=source, attempts=attempts,
                        ip_ok=True, checked=True, via_proxy=port is not None)
        except Exception as error:
            attempts.append(dict(source=source, error=error_reason(error), elapsed=round(time.monotonic() - started, 3)))
    return dict(geo={}, source='none', attempts=attempts, ip_ok=False, checked=True, via_proxy=port is not None)


def clean(value):
    return ''.join(c for c in str(value or '') if c.isprintable())[:80]


def history_tail():
    try:
        with open(HISTORY_PATH, 'rb') as f:
            f.seek(max(0, os.fstat(f.fileno()).st_size - 256 * 1024))
            return f.read().decode('utf-8', errors='replace')
    except OSError:
        return ''


def append_history(line):
    """状态线程与通知线程共用写锁，避免追加与轮转相互覆盖。"""
    try:
        with HISTORY_LOCK:
            os.makedirs(os.path.dirname(HISTORY_PATH), exist_ok=True)
            with private_write(HISTORY_PATH, 'a') as f:
                f.write(line)
            if os.path.getsize(HISTORY_PATH) > 256 * 1024:
                with open(HISTORY_PATH, encoding='utf-8', errors='replace') as f:
                    lines = deque(f, maxlen=500)
                with private_write(HISTORY_PATH) as f:
                    f.writelines(lines)
    except Exception:
        pass  # 日志目录只读或磁盘已满，不应导致监控退出。


def write_history(data):
    """状态/来源/错误原因变化才记录；耗时变化不刷日志。"""
    try:
        geo = data['geo'] if data['geo'].get('query') == data['ip'] else {}
        line = '{}  {:9}  {}  {}  {}  source={} route={} stale={} checks=[{}]\n'.format(time.strftime('%Y-%m-%d %H:%M:%S'),
                data['state'].upper(), geo.get('countryCode', '--'), data['ip'] if data['ip_ok'] else '--',
                ' / '.join(filter(None, (geo.get('country'), geo.get('city')))), data.get('source') or '--',
                'proxy' if data.get('via_proxy') is True else 'direct' if data.get('via_proxy') is False else '--',
                'yes' if data.get('stale') else 'no', '; '.join('{} {} {:.0f}ms'.format(
                    a['source'], a['error'] or '成功', a['elapsed'] * 1000) for a in data.get('attempts', [])))
        line = line.rstrip('\n') + ' port={} system={} settings={}\n'.format(
            data.get('proxy_port', '--'), {True: 'on', False: 'off', None: 'unknown'}[data.get('system_proxy')],
            data.get('system_backend', 'unknown'))
        line = line.rstrip('\n') + ' tun={} interface={}\n'.format(
            {True: 'on', False: 'off', None: 'unknown'}[data.get('tun')], data.get('tun_interface', '--'))
        line = line.rstrip('\n') + ' mode={} mode_check={}\n'.format(
            data.get('mode') or 'unknown', '已过期' if data.get('mode_stale') else data.get('mode_error') or '成功')
        append_history(line)
    except Exception:
        pass


def notify_failed(reason):
    # 失败不触发新的通知，避免循环；不记录可能含隐私的命令输出。
    append_history('{}  notify failed ({})\n'.format(time.strftime('%Y-%m-%d %H:%M:%S'), reason))


def notify(body):
    # 通知仅调用本机系统命令；失败写日志，运行在独立通知线程。
    try:
        system = platform.system()
        if system == 'Linux':
            command = ['notify-send', 'ipwatch', body]
        elif system == 'Darwin':
            command = ['osascript', '-e', 'display notification {} with title "ipwatch"'.format(json.dumps(body, ensure_ascii=False))]
        elif system == 'Windows':
            script = "Add-Type -AssemblyName PresentationFramework; [System.Windows.MessageBox]::Show('{}','ipwatch') | Out-Null".format(body.replace("'", "''"))
            command = ['powershell.exe', '-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-Command', script]
        else:
            notify_failed('unsupported platform')
            return
        result = subprocess.run(command, timeout=10, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        if result.returncode != 0:
            notify_failed('rc={}'.format(result.returncode))
    except FileNotFoundError:
        notify_failed('command unavailable')
    except subprocess.TimeoutExpired:
        notify_failed('timeout=10s')
    except Exception as error:
        notify_failed(type(error).__name__)


class Monitor:
    def __init__(self, args):
        self.args, self.lock = args, threading.RLock()
        self.stop = threading.Event()
        self.local_wake, self.ip_wake = threading.Event(), threading.Event()
        self.notices, self.epoch = queue.Queue(maxsize=16), 0
        self.limiter = RequestLimiter()
        self.data = dict(proxy=None, ip='', ip_ok=False, geo={}, changed='—', state='unknown',
                         paused=False, version=0, source='', checked=False, via_proxy=None, attempts=[],
                         last_success_at=None, last_success_time='—', stale=False, retry_at=None, retry_kind='',
                         proxy_port=args.proxy_port, system_proxy=None, system_backend='unknown',
                         tun=None, tun_checked=False, tun_interface=getattr(args, 'tun_interface', 'Meta'),
                         mode=None, mode_checked=False, mode_at=None, mode_stale=False, mode_error='等待检测')
        self.threads = [threading.Thread(target=f, daemon=True)
                        for f in (self.local_loop, self.ip_loop, self.notice_loop, self.mode_loop)]
        for thread in self.threads:
            thread.start()

    def snapshot(self):
        with self.lock:
            return self.data.copy()

    def update(self, **values):
        with self.lock:
            old = self.data['state']
            old_mode = self.data.get('mode')
            def signature(d):
                return (d['state'], d['source'], d['via_proxy'], d.get('stale', False),
                        d.get('system_proxy'), d.get('system_backend'), d.get('tun'), d.get('tun_checked'),
                        d.get('mode'), d.get('mode_checked'), d.get('mode_error'), d.get('mode_stale', False),
                        tuple((a['source'], a['error']) for a in d.get('attempts', []) if a['error']))
            previous = signature(self.data)
            self.data.update(values)
            d, g = self.data, self.data['geo']
            if not d['paused']:
                d['stale'] = data_stale(d, self.args.ip_interval)
                d['mode_stale'] = mode_expired(d, getattr(self.args, 'local_interval', 1))
            if d['paused']:
                state = 'paused'
            elif d['proxy'] is False:
                state = 'proxy'  # 本机端口离线优先；后续取 IP 失败不能覆盖警报。
            elif d.get('system_proxy') is False:
                state = 'proxy'  # 系统开关关闭时，端口仍可能在线，不能据此继续显示正常。
            elif d.get('tun_checked') and d.get('tun') is not True:
                state = 'tun'  # 不能被成功的代理 IP 查询覆盖；读取失败也不能继续显示绿色。
            elif d['proxy'] is True and d.get('mode_checked') is True and (d.get('mode') != 'global' or d.get('mode_stale')):
                state = 'mode'  # 规则/直连以及无法确认的模式，都不能显示正常。
            elif d.get('mode_checked') is False:
                state = 'unknown'  # 初次读取尚未完成，不提前放行绿色、不提前发送失败通知。
            elif d['checked'] and not d['ip_ok']:
                state = 'unknown'
            elif not d['ip_ok'] or d['stale']:
                state = 'unknown'
            elif g.get('query') != d['ip'] or not g.get('countryCode'):
                state = 'unlocated'  # 有 IP 无位置：琥珀色，不误报正常/位置异常。
            else:
                state = 'ok' if g['countryCode'] in self.args.expect else 'bad'
            d['state'] = state
            if signature(d) != previous:
                write_history(d)
            same_alert = state == old and (state != 'mode' or d.get('mode') == old_mode)
            if same_alert or state not in ('proxy', 'tun', 'mode', 'bad'):
                return
            if state == 'proxy':
                body = ('ipwatch: 系统代理已关闭，流量可能直连' if proxy_label(d) == '系统代理已关闭' else
                        'ipwatch: Clash 未运行，流量可能直连')
            elif state == 'tun':
                body = ('ipwatch: TUN 未开启，未检测到 {} 网卡'.format(d.get('tun_interface', 'Meta'))
                        if d.get('tun') is False else 'ipwatch: 无法确认 TUN 状态，请检查网卡名称')
            elif state == 'mode':
                body = ('ipwatch: {}，预期全局模式（Global）'.format(mode_label(d))
                        if d.get('mode') in ('rule', 'direct') and not d.get('mode_stale') else
                        'ipwatch: 无法确认代理模式，请检查本机通信接口')
            else:
                body = 'ipwatch: 出口不是预期地区 —— 当前 {} ({}) {}'.format(g['country'], g['countryCode'], d['ip'])
            try:
                self.notices.put_nowait(body)
            except queue.Full:
                pass

    def refresh(self):
        if not self.snapshot()['paused']:
            self.local_wake.set()
            self.ip_wake.set()

    def pause(self, paused):
        with self.lock:
            self.epoch += 1
            self.update(paused=paused, retry_at=None, retry_kind='')
        self.local_wake.set()
        self.ip_wake.set()

    def local_loop(self):
        # 本机 TCP 独立计时；数据源请求不参与端口连通性判断。
        while not self.stop.is_set():
            started = time.monotonic()
            self.local_wake.clear()
            if not self.snapshot()['paused']:
                try:
                    with socket.create_connection(('127.0.0.1', self.args.proxy_port), timeout=1):
                        up = True
                except OSError:
                    up = False
                enabled, backend = system_proxy_status()
                tun = tun_present(getattr(self.args, 'tun_interface', 'Meta'))
                with self.lock:
                    # 暂时读不到设置时保留已知开关值，避免离线警报被读取失败清除。
                    if enabled is None and self.data.get('system_proxy') is not None:
                        enabled, backend = self.data['system_proxy'], self.data['system_backend']
                    if not self.data['paused'] and (up != self.data['proxy'] or enabled != self.data.get('system_proxy')
                                                    or backend != self.data.get('system_backend')
                                                    or tun != self.data.get('tun') or not self.data.get('tun_checked')):
                        self.epoch += 1
                        self.update(proxy=up, system_proxy=enabled, system_backend=backend, tun=tun, tun_checked=True, ip_ok=False, geo={}, source='', checked=False, via_proxy=None, attempts=[],
                                    retry_at=None, retry_kind='')
                        self.ip_wake.set()  # 端口、开关或网卡变化立即查；仅端口离线时使用直连。
                    elif not self.data['paused']:
                        self.update()  # 即使网络请求未返回，也按 TCP 周期检查数据过期。
            self.local_wake.wait(max(.01, self.args.local_interval - (time.monotonic() - started)))

    def ip_loop(self):
        due, failures, last_epoch = 0, 0, -1
        while not self.stop.is_set():
            with self.lock:
                # 将唤醒信号与端口/开关快照一起读取，避免启动时把同一次变化刷新两遍。
                requested = self.ip_wake.is_set()
                self.ip_wake.clear()
                ready = self.data['proxy'] is not None and not self.data['paused']
                epoch = self.epoch
                port = self.args.proxy_port if self.data['proxy'] else None
            if epoch != last_epoch:
                due, failures, last_epoch = 0, 0, epoch
            if requested:
                due = 0  # 手动刷新可提前结束退避，但不能绕过限流。
            now = time.monotonic()
            if ready and now >= due:
                wait = self.limiter.take()
                if wait > 0:
                    due = now + wait
                    with self.lock:
                        if epoch == self.epoch and not self.data['paused']:
                            self.update(retry_at=due, retry_kind='rate')
                else:
                    def cancelled():
                        with self.lock:
                            return self.stop.is_set() or epoch != self.epoch or self.data['paused']
                    with self.lock:
                        if not cancelled():
                            self.update(retry_at=None, retry_kind='')
                    result = fetch_exit(port, cancelled)
                    with self.lock:
                        if result is not None and not cancelled():
                            finished = time.monotonic()
                            if result['ip_ok']:
                                failures = 0
                                result.update(last_success_at=finished, last_success_time=time.strftime('%H:%M:%S'))
                                if result['ip'] != self.data['ip']:
                                    result.update(changed=time.strftime('%H:%M:%S'), version=self.data['version'] + 1)
                                due = max(now + self.args.ip_interval, finished + .05)
                                result.update(retry_at=None, retry_kind='')
                            else:
                                failures += 1
                                due = finished + retry_delay(self.args.ip_interval, failures)
                                result.update(retry_at=due, retry_kind='backoff')
                            self.update(**result)
            self.ip_wake.wait(min(1, max(.05, due - time.monotonic())) if ready else 1)

    def mode_loop(self):
        # 独立线程：IPC 卡住不能拖慢 TCP/TUN 检查，也不能阻塞 Tk。
        while not self.stop.is_set():
            started = time.monotonic()
            with self.lock:
                epoch, paused = self.epoch, self.data['paused']
            if not paused:
                mode, error = read_core_mode(self.args)
                with self.lock:
                    if not self.stop.is_set() and not self.data['paused'] and epoch == self.epoch:
                        self.update(mode=mode, mode_error=error, mode_checked=True, mode_at=time.monotonic())
            self.stop.wait(max(.01, self.args.local_interval - (time.monotonic() - started)))

    def notice_loop(self):
        while not self.stop.is_set():
            try:
                body = self.notices.get(timeout=.5)
            except queue.Empty:
                continue
            if not self.stop.is_set() and not self.snapshot()['paused']:
                notify(body)

    def close(self):
        self.stop.set()
        self.local_wake.set()
        self.ip_wake.set()


class Window:
    def __init__(self, monitor):
        prepare_tk()
        import tkinter as tk
        from tkinter import font
        self.font = font
        self.tk, self.monitor, self.root = tk, monitor, tk.Tk(className='ipwatch')
        self.jobs, self.anim, self.closed = set(), set(), False
        self.origin, self.offset, self.drag, self.last, self.known = None, 0, None, None, None
        self.frame_offset, self.initial_position = (0, 0), None
        self.log_window = None
        # 每次启动都先显示悬浮球；旧配置中的详情视图不能覆盖这个默认行为。
        self.compact = True
        self.orb_anchor, self.dragged = None, False
        self.view_serial, self.drag_serial = 0, 0
        self.shape_backend, self.shaped_windows = None, set()
        self.shape_has_input = False
        self.surface = BASE
        self.toast, self.toast_until = '', 0
        r = self.root
        r.withdraw()
        families = {name.lower(): name for name in font.families(r)}
        self.sans = next((families[n.lower()] for n in ('Segoe UI', 'PingFang SC', 'Droid Sans Fallback', 'Noto Sans CJK SC', 'Helvetica', 'Arial')
                          if n.lower() in families), font.nametofont('TkDefaultFont').actual('family'))
        self.mono = next((families[n.lower()] for n in ('Consolas', 'Menlo', 'DejaVu Sans Mono', 'Liberation Mono', 'Courier')
                          if n.lower() in families), self.sans)
        r.geometry('56x56' if self.compact else '280x188')
        r.overrideredirect(self.compact)
        r.resizable(False, False)
        r.configure(bg=BASE)
        r.attributes('-topmost', True)
        self.c = tk.Canvas(r, width=56, height=56, bg=BASE, highlightthickness=0)
        self.c.pack(fill='both', expand=True)
        # 两个原生窗口保持各自的边框和输入区域，避免反复切换后失去鼠标响应。
        self.orb_root, self.orb_canvas = r, self.c
        self.detail_root = tk.Toplevel(r)
        self.detail_root.withdraw()
        self.detail_root.geometry('280x188')
        self.detail_root.resizable(False, False)
        self.detail_root.configure(bg=BASE)
        self.detail_root.attributes('-topmost', True)
        self.detail_canvas = tk.Canvas(self.detail_root, width=280, height=188, bg=BASE, highlightthickness=0)
        self.detail_canvas.pack(fill='both', expand=True)
        # 按钮作为 Canvas 子控件，不会被数据重绘时的 delete('all') 删除。
        self.refresh_button = tk.Button(self.detail_canvas, text='刷新', command=self.manual_refresh,
                                        font=(self.sans, 9), bg='#30353d', fg='#e1e6ee',
                                        activebackground='#38444c', activeforeground='white',
                                        disabledforeground='#778292', relief='flat', bd=0,
                                        highlightthickness=1, highlightbackground='#434b58',
                                        highlightcolor=COLORS['ok'], padx=4, pady=0,
                                        cursor='hand2', takefocus=True)
        self.refresh_button.place(x=224, y=162, width=40, height=20)
        self.collapse_button = tk.Button(self.detail_canvas, text='收起圆球', command=lambda: self.set_compact(True),
                                         font=(self.sans, 9), bg='#2d4039', fg='#b9f5d8',
                                         activebackground='#395b49', activeforeground='white',
                                         relief='flat', bd=0, highlightthickness=1,
                                         highlightbackground='#4d6a5a', highlightcolor=COLORS['ok'],
                                         padx=2, pady=0, cursor='hand2', takefocus=True)
        self.icon = self.logo = None
        try:
            self.icon = tk.PhotoImage(file=os.path.join(ASSET_DIR, 'icon-64.png'))
            r.iconphoto(True, self.icon)
            self.logo = tk.PhotoImage(file=os.path.join(ASSET_DIR, 'icon-16.png'))
        except (tk.TclError, OSError):
            pass
        self.initial_position = self.restore_position()
        for window in (self.orb_root, self.detail_root):
            window.bind('<Configure>', lambda e: self.calibrate_position() if e.widget is self.root else None, add='+')
            window.bind('<Escape>', lambda e: self.set_compact(True))
            window.protocol('WM_DELETE_WINDOW', self.close)
        self.menu = tk.Menu(r, tearoff=False, bg=CARD, fg='#e1e6ee', font=(self.sans,10),
                            activebackground='#38444c', activeforeground='white')
        for label, command in (('立即刷新', self.manual_refresh), ('暂停监控', self.toggle_pause),
                               ('复制 IP', self.copy_ip), ('打开日志', self.open_log), ('退出', self.close)):
            self.menu.add_command(label=label, command=command)
        self.menu.add_separator()
        self.menu.add_command(label='展开详情', command=lambda: self.set_compact(not self.compact))
        for canvas in (self.orb_canvas, self.detail_canvas):
            for event in ('<Button-3>', '<Button-2>', '<Control-Button-1>'):
                canvas.bind(event, self.popup)
            canvas.bind('<Double-Button-1>', self.double_click)
            canvas.bind('<Button-1>', self.start_drag)
            canvas.bind('<B1-Motion>', self.drag_move)
            canvas.bind('<ButtonRelease-1>', self.release_drag)
        self.poll()
        self.configure_surface()
        r.deiconify()
        r.update_idletasks()
        self.shape_window(self.compact)

    def manual_refresh(self):
        """按钮、双击及菜单共用；只唤醒后台检查，不在 UI 线程联网。"""
        if self.closed or self.monitor.snapshot()['paused']:
            return
        self.monitor.refresh()
        self.toast, self.toast_until = '已请求刷新', time.monotonic() + 1.5

    def restore_position(self):
        r = self.root
        left, top, width, height = r.winfo_vrootx(), r.winfo_vrooty(), r.winfo_vrootwidth(), r.winfo_vrootheight()
        x, y = left + max(0, width - (76 if self.compact else 300)), top + 40
        try:
            saved = read_config()['window']
            sx, sy = saved['x'], saved['y']
            w, h = (56, 56) if self.compact else (280, 228)
            if (type(sx) is int and type(sy) is int and left <= sx <= left + width - w
                    and top <= sy <= top + height - h):
                x, y = sx, sy
        except Exception:
            pass
        r.geometry('+{}+{}'.format(x, y))
        return x, y

    def configure_surface(self):
        """透明仅用于自己的悬浮窗；不支持的平台保留小型深色底。"""
        self.surface = BASE
        try:
            if platform.system() == 'Windows':
                self.root.attributes('-transparentcolor', BASE if self.compact else '')
            elif platform.system() == 'Darwin':
                self.root.attributes('-transparent', self.compact)
                if self.compact:
                    self.surface = 'systemTransparent'
        except self.tk.TclError:
            self.surface = BASE
        self.root.configure(bg=self.surface)
        self.c.configure(bg=self.surface, cursor='hand2' if self.compact else '')

    def shape_window(self, compact):
        """Linux 用已有 X11 Shape 扩展裁成圆形；缺失时安全退回深色小方底。"""
        if platform.system() != 'Linux' or self.shape_backend is False:
            return
        try:
            import ctypes as ct
            if self.shape_backend is None:
                # Tk 已依赖系统 X11；这里只改变本程序窗口的形状，不引入 Python 包。
                class Rectangle(ct.Structure):
                    _fields_ = [('x', ct.c_short), ('y', ct.c_short),
                                ('width', ct.c_ushort), ('height', ct.c_ushort)]
                x11, ext = ct.CDLL('libX11.so.6'), ct.CDLL('libXext.so.6')
                x11.XOpenDisplay.argtypes, x11.XOpenDisplay.restype = [ct.c_char_p], ct.c_void_p
                x11.XCloseDisplay.argtypes = [ct.c_void_p]
                x11.XSync.argtypes = [ct.c_void_p, ct.c_int]
                x11.XQueryTree.argtypes = [ct.c_void_p, ct.c_ulong, ct.POINTER(ct.c_ulong),
                    ct.POINTER(ct.c_ulong), ct.POINTER(ct.POINTER(ct.c_ulong)), ct.POINTER(ct.c_uint)]
                x11.XFree.argtypes = [ct.c_void_p]
                ext.XShapeQueryExtension.argtypes = [ct.c_void_p, ct.POINTER(ct.c_int), ct.POINTER(ct.c_int)]
                ext.XShapeQueryVersion.argtypes = [ct.c_void_p, ct.POINTER(ct.c_int), ct.POINTER(ct.c_int)]
                ext.XShapeCombineRectangles.argtypes = [ct.c_void_p, ct.c_ulong, ct.c_int, ct.c_int,
                    ct.c_int, ct.POINTER(Rectangle), ct.c_int, ct.c_int, ct.c_int]
                ext.XShapeCombineMask.argtypes = [ct.c_void_p, ct.c_ulong, ct.c_int, ct.c_int,
                                                 ct.c_int, ct.c_ulong, ct.c_int]
                display = x11.XOpenDisplay(None)
                if not display:
                    self.shape_backend = False
                    return
                event, error = ct.c_int(), ct.c_int()
                if not ext.XShapeQueryExtension(display, ct.byref(event), ct.byref(error)):
                    x11.XCloseDisplay(display)
                    self.shape_backend = False
                    return
                major, minor = ct.c_int(), ct.c_int()
                if ext.XShapeQueryVersion(display, ct.byref(major), ct.byref(minor)):
                    self.shape_has_input = (major.value, minor.value) >= (1, 1)
                self.shape_backend = x11, ext, display, Rectangle
            x11, ext, display, Rectangle = self.shape_backend
            if compact:
                self.root.update_idletasks()
                window = self.root.winfo_id()
                windows = {window}
                # 无边框模式下 wm frame 可能仍返回客户区；需要找到 Tk 自己的外层窗口。
                screen, parent, count = ct.c_ulong(), ct.c_ulong(), ct.c_uint()
                children = ct.POINTER(ct.c_ulong)()
                if x11.XQueryTree(display, window, ct.byref(screen), ct.byref(parent), ct.byref(children), ct.byref(count)):
                    if parent.value and parent.value != screen.value:
                        windows.add(parent.value)
                    if children:
                        x11.XFree(children)
                rows = []
                for y in range(2, 54):
                    half = int((26 ** 2 - (y + .5 - 28) ** 2) ** .5)
                    rows.append(Rectangle(28 - half, y, 2 * half, 1))
                rectangles = (Rectangle * len(rows))(*rows)
                for window in windows:
                    if window:
                        ext.XShapeCombineRectangles(display, window, 0, 0, 0, rectangles, len(rows), 0, 0)
                        if self.shape_has_input:
                            ext.XShapeCombineRectangles(display, window, 2, 0, 0, rectangles, len(rows), 0, 0)
                        self.shaped_windows.add(window)
            else:
                # 在撤掉无边框前恢复默认形状，避免详情卡片仍被圆形区域裁掉。
                for window in self.shaped_windows:
                    ext.XShapeCombineMask(display, window, 0, 0, 0, 0, 0)
                    if self.shape_has_input:
                        ext.XShapeCombineMask(display, window, 2, 0, 0, 0, 0)
                self.shaped_windows.clear()
            x11.XSync(display, False)
        except (OSError, AttributeError, ValueError, self.tk.TclError):
            self.shape_backend = False

    def set_compact(self, compact):
        """只切换呈现方式；复用同一个 Monitor，不启动线程、不发起刷新。"""
        if self.closed or self.compact == compact:
            return
        self.freeze_position()
        position = self.cancel_animation()
        self.drag, self.dragged = None, False
        self.root.withdraw()
        if compact:
            position = self.orb_anchor or position
            self.root, self.c = self.orb_root, self.orb_canvas
        else:
            self.orb_anchor = position
            self.root, self.c = self.detail_root, self.detail_canvas
        self.compact = compact
        w, h = (56, 56) if compact else (280, 188)
        r = self.root
        left, top = r.winfo_vrootx(), r.winfo_vrooty()
        right, bottom = left + r.winfo_vrootwidth(), top + r.winfo_vrootheight()
        x = max(left, min(position[0], right - w - 8))
        y = max(top, min(position[1], bottom - h - (8 if compact else 40)))
        self.frame_offset, self.initial_position = (0, 0), (x, y)
        r.geometry('{}x{}+{}+{}'.format(w, h, x, y))
        self.configure_surface()
        self.draw(self.last or self.monitor.snapshot())
        r.deiconify()
        r.attributes('-topmost', True)
        r.update_idletasks()
        if not compact:
            r.focus_set()  # 用户主动展开后，Esc 可以直接返回圆球。
        self.view_serial += 1
        serial, gesture = self.view_serial, self.drag_serial
        def settle():
            # 只校准当前窗口；旧视图的回调不得影响新视图或用户拖动。
            if serial != self.view_serial:
                return
            target = self.origin if gesture != self.drag_serial and self.origin else (x, y)
            self.initial_position = target
            r.update_idletasks()
            self.calibrate_position()
            if not compact:
                r.focus_set()
            self.later(150, lambda: self.freeze_position() if serial == self.view_serial else None)
        self.later(100, settle)

    def calibrate_position(self):
        # 某些窗口管理器以内容区坐标报告位置，却以外框坐标接受 geometry。
        if self.initial_position is not None:
            raw = self.raw_position()
            dx, dy = raw[0] - self.initial_position[0], raw[1] - self.initial_position[1]
            if abs(dx) <= 32 and abs(dy) <= 80:
                self.frame_offset = dx, dy

    def freeze_position(self):
        self.calibrate_position()
        self.initial_position = None

    def raw_position(self):
        match = re.search(r'([+-]\d+)([+-]\d+)$', self.root.wm_geometry())
        return tuple(map(int, match.groups())) if match else (0, 0)

    def position(self):
        # 使用窗口管理器的框架坐标，避免把标题栏高度重复累加到抖动位置。
        self.calibrate_position()
        raw = self.raw_position()
        return raw[0] - self.frame_offset[0], raw[1] - self.frame_offset[1]

    def popup(self, event):
        paused = self.monitor.snapshot()['paused']
        self.menu.entryconfigure(0, state='disabled' if paused else 'normal')
        self.menu.entryconfigure(1, label='恢复监控' if paused else '暂停监控')
        data = self.monitor.snapshot()
        old = not data['ip_ok'] or data_stale(data, self.monitor.args.ip_interval)
        self.menu.entryconfigure(2, state='normal' if valid_ip(data['ip']) else 'disabled',
                                 label='复制 IP（上次成功）' if old else '复制 IP')
        self.menu.entryconfigure(6, label='展开详情' if self.compact else '收起为悬浮球')
        try:
            self.menu.tk_popup(event.x_root, event.y_root)
        finally:
            self.menu.grab_release()

    def toggle_pause(self):
        self.monitor.pause(not self.monitor.snapshot()['paused'])

    def copy_ip(self):
        data = self.monitor.snapshot()
        if not valid_ip(data['ip']):
            return
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(data['ip'])  # 使用原始值，不能复制卡片上的省略文本。
            self.root.update_idletasks()
            old = not data['ip_ok'] or data_stale(data, self.monitor.args.ip_interval)
            self.toast = '已复制上次成功的 IP' if old else '已复制完整 IP'
        except self.tk.TclError:
            self.toast = '复制失败，请重试'
        self.toast_until = time.monotonic() + 1.5

    def open_log(self):
        # 使用应用内只读查看器，既不调用浏览器，也不依赖外部编辑器。
        if self.log_window is not None and self.log_window.winfo_exists():
            self.log_window.transient(self.root)
            self.log_window.deiconify()
            self.log_window.lift()
            return
        tk = self.tk
        viewer = self.log_window = tk.Toplevel(self.orb_root)
        viewer.title('ipwatch · 状态日志')
        viewer.configure(bg=BASE)
        viewer.transient(self.root)
        if self.icon:
            viewer.iconphoto(True, self.icon)
        text = tk.Text(viewer, width=86, height=20, bg=CARD, fg='#dce4ed', font=(self.sans, 10), wrap='none')
        scroll = tk.Scrollbar(viewer, command=text.yview)
        text.configure(yscrollcommand=scroll.set)
        scroll.pack(side='right', fill='y')
        text.pack(fill='both', expand=True)
        text.insert('1.0', history_tail() or '尚无状态日志。')
        text.configure(state='disabled')
        text.see('end')
        tk.Label(viewer, text=HISTORY_PATH, bg=BASE, fg='#a4adbb', font=(self.sans,9)).pack(padx=10, pady=8)

    def later(self, ms, callback, animate=False):
        # 统一登记所有 after id，执行后移除，关闭时取消剩余回调。
        def run():
            self.jobs.discard(job)
            self.anim.discard(job)
            if not self.closed:
                callback()
        job = self.root.after(ms, run)
        self.jobs.add(job)
        if animate:
            self.anim.add(job)

    def move(self, offset):
        if self.origin is not None:
            actual = self.position()
            if actual != (self.origin[0] + self.offset, self.origin[1]):
                self.origin = (actual[0] - self.offset, actual[1])
            self.offset = offset
            self.root.geometry('+{}+{}'.format(self.origin[0] + offset, self.origin[1]))

    def drag_move(self, event):
        if self.drag:
            x, y, wx, wy = self.drag
            if not self.dragged and max(abs(event.x_root - x), abs(event.y_root - y)) < 5:
                return
            self.dragged = True
            self.origin, self.offset = (wx + event.x_root - x, wy + event.y_root - y), 0
            self.root.geometry('+{}+{}'.format(*self.origin))
            if not self.compact:
                self.orb_anchor = self.origin

    def start_drag(self, event):
        self.cancel_animation()  # 抖动停止后，以当前窗口位置开始新的手势。
        self.freeze_position()
        self.drag_serial += 1
        self.dragged = False
        self.drag = (event.x_root, event.y_root, *self.position())

    def double_click(self, event):
        # Tk 的双击绑定会替代普通按下绑定；每次按下都必须重新建立拖动起点。
        self.start_drag(event)
        if not self.compact and event.y > 36:
            self.manual_refresh()

    def release_drag(self, event):
        # 小于阈值才视为单击；拖动和右键不会意外展开详情。
        clicked = self.drag is not None and not self.dragged
        self.drag = None
        if clicked:
            if self.compact:
                self.set_compact(False)
            elif 8 <= event.y <= 36:
                self.set_compact(True)  # 详情顶部也可收起，正文仍支持双击刷新。

    def paint(self, color=BASE):
        self.root.configure(bg=self.surface if self.compact else color)
        self.c.configure(bg=self.surface if self.compact else color)
        self.c.itemconfigure('orb-core', fill=CARD if color == BASE else color)
        self.c.itemconfigure('panel', fill=CARD if color == BASE else color)

    def symbol(self, value, x, y, size, color, tag):
        """用矢量图形画状态图标，不依赖系统是否安装 Emoji 字体。"""
        c, r = self.c, size / 2
        c.delete(tag)
        options = dict(tags=tag)
        stroke = dict(fill=color, width=max(2, size / 8), capstyle='round', tags=tag)
        if value == '✅':
            c.create_line(x-r*.7,y,x-r*.15,y+r*.55,x+r*.8,y-r*.6, **stroke)
        elif value == '❌':
            c.create_line(x-r*.65,y-r*.65,x+r*.65,y+r*.65, **stroke)
            c.create_line(x-r*.65,y+r*.65,x+r*.65,y-r*.65, **stroke)
        elif value == '⚠️':
            c.create_polygon(x,y-r,x+r,y+r*.8,x-r,y+r*.8,fill=color,outline='', **options)
            c.create_text(x,y+r*.15,text='!',fill=BASE,font=(self.sans,max(8,int(size*.6)),'bold'), **options)
        elif value == '🔥':
            c.create_polygon(x,y-r,x+r*.2,y-r*.1,x+r*.7,y-r*.5,x+r,y+r*.7,
                             x,y+r,x-r,y+r*.4,x-r*.5,y-r*.4,smooth=True,fill='#ff884d',outline='', **options)
            c.create_polygon(x,y,x+r*.4,y+r*.7,x-r*.4,y+r*.7,fill='#ffd166',outline='', **options)
        elif value == '😱':
            c.create_oval(x-r,y-r,x+r,y+r,fill='#ffd166',outline='', **options)
            for dx in (-.35,.35):
                c.create_oval(x+r*dx-1,y-r*.4-1,x+r*dx+1,y-r*.4+1,fill=BASE,outline='', **options)
            c.create_oval(x-r*.25,y,x+r*.25,y+r*.7,fill=BASE,outline='', **options)
        elif value == '🔌':
            c.create_rectangle(x-r*.55,y-r*.3,x+r*.55,y+r*.5,fill=color,outline='', **options)
            for dx in (-.3,.3):
                c.create_line(x+r*dx,y-r*.8,x+r*dx,y-r*.2, **stroke)
            c.create_line(x,y+r*.4,x,y+r, **stroke)
        elif value == 'Ⅱ':
            for dx in (-.35,.35):
                c.create_line(x+r*dx,y-r*.7,x+r*dx,y+r*.7, **stroke)
        elif value == '●':
            c.create_oval(x-r*.55,y-r*.55,x+r*.55,y+r*.55,fill=color,outline='', **options)
        else:
            c.create_text(x,y,text='?',fill=color,font=(self.sans,max(9,int(size*.65)),'bold'), **options)

    def set_face(self, value, color=None):
        self.face_value = value
        color = color or COLORS[self.last['state'] if self.last else 'unknown']
        if self.compact:
            self.symbol('✅' if value == '●' else value, 28, 28, 21, color, 'face')
        else:
            self.symbol(value, 184, 22, 14, color, 'face')

    def cancel_animation(self):
        for job in tuple(self.anim):
            self.root.after_cancel(job)
            self.jobs.discard(job)
        self.anim.clear()
        self.move(0)
        position = self.origin or self.position()
        self.origin, self.offset = None, 0
        self.paint()
        if self.last:
            self.set_face(FACES[self.last['state']])
        return position

    def animate(self, state, old):
        self.cancel_animation()
        if state == 'ok' and old is not None:
            self.paint('#164d38')
            self.set_face('✅')
            self.later(200, self.paint, True)
            self.later(1000, lambda: self.set_face(FACES['ok']), True)
        elif old == 'ok' and state in ('bad', 'proxy', 'tun', 'mode'):
            self.freeze_position()
            self.origin = self.position()
            distance, step = (8, 60) if state == 'bad' else (3, 120)
            for i in range(10):
                self.later(i * step, lambda i=i: self.move(distance if i % 2 == 0 else -distance) if not self.drag else None, True)
            self.later(10 * step, lambda: self.move(0), True)
            for i in range(20):
                self.later(i * 150, lambda i=i: self.paint(('#7a1f1a' if state == 'bad' else '#66401d') if i % 2 == 0 else BASE), True)
            for i in range(15):
                self.later(i * 200, lambda i=i: self.set_face(('😱', '⚠️', '🔥')[i % 3] if state == 'bad' else '🔌'), True)
            self.later(3000, self.cancel_animation, True)

    def draw(self, d):
        c, state, args = self.c, d['state'], self.monitor.args
        self.refresh_button.configure(state='disabled' if d['paused'] else 'normal',
                                      cursor='arrow' if d['paused'] else 'hand2')
        color, geo = COLORS[state], d['geo']
        c.delete('all')
        if self.compact:
            self.refresh_button.place_forget()
            self.collapse_button.place_forget()
            c.create_oval(2,2,54,54,fill='#171b22',outline='#404854',width=1)
            c.create_oval(7,7,49,49,fill=CARD,outline=color,width=2,tags='orb-core')
            self.set_face(FACES[state], color)
            self.root.title('ipwatch · ' + NAMES[state] + ' · 点击展开详情')
            return
        self.refresh_button.place(x=224, y=162, width=40, height=20)
        self.collapse_button.place(x=98, y=9, width=64, height=26)
        self.collapse_button.lift()
        c.create_polygon(16,5,264,5,275,5,275,16,275,172,275,183,264,183,16,183,5,183,5,172,5,16,5,5,
                         smooth=True, fill=CARD, outline='#373b43', tags='panel')
        if self.logo:
            c.create_image(22,22,image=self.logo)
        c.create_text(36 if self.logo else 16,22,text='ipwatch',anchor='w',fill='#dce4ed',font=(self.sans,10,'bold'))
        c.create_polygon(178,11,255,11,265,11,265,22,265,33,255,33,178,33,170,33,170,22,170,11,
                         smooth=True,fill='#30353d',outline='')
        self.set_face(FACES[state], color)
        badge = ('系统关闭' if state == 'proxy' and proxy_label(d) == '系统代理已关闭' else
                 tun_label(d) if state == 'tun' else '模式未知' if state == 'mode' and mode_label(d) == '模式无法确认' else NAMES[state])
        c.create_text(199,22,text=badge,anchor='w',fill=color,font=(self.sans,9))
        if state == 'ok':
            hero, detail = '✅ ' + d['ip'], geo.get('country','') + ' / ' + geo.get('city','未知')
        elif state == 'bad':
            hero, detail = '❌ {} ({})'.format(geo.get('country',''),geo.get('countryCode','')), d['ip']
        elif state == 'proxy':
            hero = '⚠️ ' + proxy_label(d)
            detail = ('Clash 端口在线 · 流量可能直连' if proxy_label(d) == '系统代理已关闭' else
                      d['ip'] if d['ip_ok'] else 'Clash · 127.0.0.1:{}'.format(args.proxy_port))
        elif state == 'tun':
            hero = '⚠️ ' + tun_label(d)
            detail = ('未检测到 {} 网卡'.format(d.get('tun_interface', 'Meta')) if d.get('tun') is False else
                      '无法读取网卡，请检查接口名称')
        elif state == 'mode':
            hero, detail = '⚠️ ' + mode_label(d), '仅 Global（全局）模式符合预期'
        elif state == 'unlocated':
            hero, detail = '? ' + d['ip'], '位置未知 · ' + d['source']
        elif state == 'paused':
            hero, detail = 'Ⅱ 已暂停', '右键恢复，继续监测出口'
        else:
            if d.get('mode_checked') is False:
                hero, detail = '? 检测中', '正在读取代理模式'
            elif d.get('stale') and d['ip_ok']:
                hero, detail = '? 数据已过期', '上次 ' + d['ip']
            else:
                hero, detail = ('? 无法获取', '所有数据源均未返回有效 IP') if d.get('checked') else ('? 检测中', '正在获取公网 IP')
        hint = ('来源 {} · {}'.format(d['source'], '代理' if d['via_proxy'] else '直连') if d.get('source') not in ('', 'none', None)
                else '流量可能直连' if state == 'proxy' else '右键打开菜单' if state == 'paused' else '双击刷新 · 拖动移动')
        failures = [a for a in d.get('attempts', []) if a['error']]
        if failures:
            hint = '{} · {}'.format(failures[0]['source'], failures[0]['error'])
        if d.get('retry_kind') == 'rate' and d.get('retry_seconds', 0):
            hint = '请求限流，{} 秒后继续'.format(d['retry_seconds'])
        if d.get('toast'):
            hint = d['toast']
        marker, text = hero.split(' ', 1)
        self.symbol(marker, 26, 57, 20, color, 'hero-symbol')
        family, size = (self.mono if state in ('ok', 'unlocated') else self.sans), (14 if len(hero)>18 else 17)
        display_font = self.font.Font(root=self.root, family=family, size=size, weight='bold')
        while display_font.measure(text) > 214 and size > 10:
            size -= 1
            display_font.configure(size=size)
        # 极长 IPv6/国家名在卡片内省略，完整 IP 仍保留在标题及日志中。
        while display_font.measure(text) > 214 and len(text) > 3:
            text = text[:-2] + '…'
        c.create_text(44,57,text=text,anchor='w',fill=color,font=(family,size,'bold'))
        c.create_text(17,89,text=detail,anchor='w',fill='#e1e6ee',font=(self.sans,10),width=246)
        hint_font = self.font.Font(root=self.root, family=self.sans, size=9)
        response_text = response_time_text(d)
        hint_width = max(40, 236 - hint_font.measure(response_text))
        while hint_font.measure(hint) > hint_width and len(hint) > 3:
            hint = hint[:-2] + '…'
        c.create_text(17,108,text=hint,anchor='w',fill=COLORS['ok'] if d.get('toast') else '#a4adbb',font=(self.sans,9),tags='source-hint')
        c.create_text(263,108,text=response_text,anchor='e',fill='#c3cedd',font=(self.sans,9),tags='response-time')
        c.create_line(16,120,264,120,fill='#373b43')
        pace = 'PAUSED' if d['paused'] else 'retry {}s'.format(d['retry_seconds']) if d.get('retry_seconds', 0) else '{:g}s'.format(args.ip_interval)
        c.create_text(17,134,text='{} {} | SYS {} | TUN {} | {}'.format(args.proxy_port,
                      '✓' if d['proxy'] else '×' if d['proxy'] is False else '…',
                      {True: 'ON', False: 'OFF', None: '?'}[d.get('system_proxy')],
                      {True: 'ON', False: 'OFF', None: '?'}[d.get('tun')], pace),
                      anchor='w',fill='#a4adbb',font=(self.mono,9))
        mode_text = '?' if d.get('mode_stale') else (d.get('mode') or '?').upper()
        c.create_text(17,149,text='IP 于 {} 变化 · {}'.format(d['changed'], mode_text),anchor='w',fill='#778292',font=(self.sans,9))
        freshness = 'IP 更新 {}{}'.format(d.get('last_success_time', '—'), ' · 已过期' if d.get('stale') else '')
        c.create_text(17,172,text=freshness,anchor='w',fill=COLORS['proxy'] if d.get('stale') else '#a4adbb',font=(self.sans,9))
        # 标题栏由系统绘制，使用国家代码，避免其 Emoji 字体缺字。
        title = '{} [{}]'.format(d['ip'],geo.get('countryCode','')) if state == 'ok' else (
                '不在预期地区！' if state == 'bad' else proxy_label(d) if state == 'proxy' else
                tun_label(d) if state == 'tun' else mode_label(d) if state == 'mode' else '位置未知 · ' + d['ip'] if state == 'unlocated' else NAMES[state])
        self.root.title('ipwatch · ' + title)

    def poll(self):
        data = self.monitor.snapshot()
        now = time.monotonic()
        data['stale'] = data_stale(data, self.monitor.args.ip_interval, now)
        if data['stale'] and data['state'] in ('ok', 'bad', 'unlocated'):
            data['state'] = 'unknown'
        data['retry_seconds'] = max(0, int((data.get('retry_at') or now) - now + .999)) if not data['paused'] else 0
        data['toast'] = self.toast if now < self.toast_until else ''
        if data != self.last:
            old = self.last['state'] if self.last else None
            if old != data['state']:
                self.cancel_animation()
            self.draw(data)
            self.last = data
            if old != data['state']:
                self.animate(data['state'], self.known if data['state'] in ('bad', 'proxy', 'tun', 'mode') else old)
                if data['state'] not in ('unknown', 'paused', 'unlocated'):
                    self.known = data['state']
        self.later(100, self.poll)

    def close(self):
        if self.closed:
            return
        self.freeze_position()
        position = self.cancel_animation()
        self.closed = True
        for job in tuple(self.jobs):
            self.root.after_cancel(job)
        self.jobs.clear()
        self.monitor.close()
        save_position(position)
        self.orb_root.destroy()  # 详情与日志是其子窗口，一并销毁。
        if self.shape_backend:
            x11, _, display, _ = self.shape_backend
            x11.XCloseDisplay(display)
            self.shape_backend = False


def parse_args(argv=None):
    p = argparse.ArgumentParser(description='ipwatch · Clash 出口位置监控')
    for name, default in (('local',1),('ip',5)):
        p.add_argument('--'+name+'-interval',type=float,default=default,help='检测间隔秒数，默认 %(default)s')
    p.add_argument('--geo-interval',type=float,default=300,help='兼容旧参数；主接口已随 IP 周期同时返回位置')
    p.add_argument('--expect',default='US',help='预期国家代码，如 US,CA')
    p.add_argument('--proxy-port',type=int,help='本地代理端口；不填则自动探测')
    p.add_argument('--tun-interface', help='TUN 网卡名，默认 Meta；只读检查是否存在')
    p.add_argument('--mode-socket', help='已有 Clash Unix socket 路径；仅只读获取模式')
    p.add_argument('--core-config', help='已有 Clash YAML 路径；仅读取 IPC 路径与认证，不修改')
    p.add_argument('--no-window',action='store_true',help='无窗口，仅系统通知')
    a = p.parse_args(argv)
    config = read_config()
    a.proxy_port = detect_port(a.proxy_port, config)
    for key in ('mode_socket', 'core_config'):
        value = getattr(a, key) or config.get(key)
        if value is not None:
            if not isinstance(value, str) or not value or not value.isprintable():
                p.error('--' + key.replace('_', '-') + ' 需要本机文件绝对路径')
            value = os.path.expanduser(value)
            if not os.path.isabs(value):
                p.error('--' + key.replace('_', '-') + ' 需要本机文件绝对路径')
        setattr(a, key, value)
    a.tun_interface = a.tun_interface if a.tun_interface is not None else config.get('tun_interface', 'Meta')
    if (not isinstance(a.tun_interface, str) or not a.tun_interface.strip() or len(a.tun_interface) > 128
            or not a.tun_interface.isprintable() or any(c in a.tun_interface for c in '/\\\r\n') or a.tun_interface in ('.', '..')):
        p.error('--tun-interface 需要有效的本机网卡名称')
    a.expect = {c.strip().upper() for c in a.expect.split(',')}
    if not all(len(c)==2 and c.isascii() and c.isalpha() for c in a.expect):
        p.error('--expect 需要两个英文字母的国家代码')
    if not all(minimum <= getattr(a,n+'_interval') <= 86400 for n,minimum in (('local',1),('ip',1),('geo',10))):
        p.error('local/ip 至少 1 秒，geo 至少 10 秒；最大 86400 秒')
    return a


def main():
    args = parse_args()
    instance = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        instance.bind(('127.0.0.1', INSTANCE_PORT))
    except OSError as exc:
        instance.close()
        if exc.errno == errno.EADDRINUSE:
            print('ipwatch 已在运行，或单实例锁端口 {} 被其他程序占用'.format(INSTANCE_PORT))
        else:
            print('ipwatch: 无法取得单实例锁：{}'.format(exc), file=sys.stderr)
        return 1
    monitor = Monitor(args)
    try:
        if args.no_window:
            while not monitor.stop.wait(1):
                pass
        else:
            Window(monitor).root.mainloop()
    except KeyboardInterrupt:
        pass
    except Exception as exc:
        print('ipwatch: {}'.format(exc),file=sys.stderr)
        return 1
    finally:
        monitor.close()
        instance.close()
    return 0


if __name__ == '__main__':
    sys.exit(main())
