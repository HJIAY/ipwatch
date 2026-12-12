![ipwatch](assets/icon-512.png)

# ipwatch

一个置顶的小型出口监控窗口。本地代理、TUN 网卡和 Global 模式检测，IP 源自动兜底、短时警报动画；仅 Python 3.8+ 标准库，无 pip 依赖。作者：HJIAY。许可证：MIT。


当前主要面向 **Linux / Clash Verge**，已验证该环境的 TUN 与 Unix IPC 模式读取。macOS / Windows 仅部分路径做了模拟检查；Windows 命名管道未实现，无法读取实时模式时会提示“模式无法确认”。本工具仅监控和提醒，不阻断网络，不保证阻止 IP 泄漏。

## 使用

```bash
python3 ipwatch.py
python3 ipwatch.py --expect US,CA
python3 ipwatch.py --proxy-port 7890
python3 ipwatch.py --tun-interface Meta
python3 ipwatch.py --local-interval 1 --ip-interval 5
python3 ipwatch.py --no-window
```

- 每 1 秒 TCP 检查一次本机代理端口，连接超时 1 秒；同一后台周期只读检查系统代理开关及指定 TUN 网卡是否存在。网站请求不参与端口连通性判断。
- 每 5 秒先请求 `http://ip-api.com/json/?fields=status,country,countryCode,city,query`，直接使用 `query` 作为公网 IP，同一响应同时提供位置。不再请求原来的独立 IP 接口。
- 只有主接口失败时才依次尝试 `https://icanhazip.com`、`https://ifconfig.me/ip`、`https://api.ip.sb/ip`，成功即停止。
- 每个源分别设置 5 秒超时、16 KiB 响应上限，并独立处理异常；代理在线且全部失败才显示“无法获取”。完整失败链可能需要约 20 秒，始终在后台运行。
- 代理端口在线时，所有源通过选中的本机 HTTP / mixed 代理访问；端口离线时，立即尝试应用层直连，明确禁用环境变量代理。不会关闭 Clash、修改配置或切换节点。

绿色表示国家符合预期；红色表示国家不符；橙色“代理未运行”表示本机端口离线，同时保留直连查到的 IP。兜底只拿到 IP、无法确认国家时，显示琥珀色“位置未知”和 IP，既不误报绿色，也不把旧 IP 的位置配到新 IP。未暂停时，端口离线的优先级最高，即使所有 IP 源失败也持续橙色报警；端口在线但系统代理开关关闭时，也持续橙色显示“系统代理已关闭”。指定 TUN 网卡不存在时显示橙色“TUN 未开启”；读取网卡失败时显示橙色“TUN 状态未知”。端口、系统开关与 TUN 均未报警、但无法获取 IP 时才显示灰色“无法获取”。首次尚未完成查询时显示“检测中”。

`--geo-interval` 保留为旧命令的兼容参数；现在 IP 和位置来自同一响应，不再单独调度 300 秒位置查询。

窗口约 280×188，深色、置顶。右下角“刷新”按钮可手动刷新，双击或右键“立即刷新”也可；点击后短暂显示“已请求刷新”。暂停时刷新按钮禁用；继续沿用后台请求和限流。按住内容区拖动移动。轮询时保留内容，只有数据发生变化才重绘。右键菜单提供“立即刷新 / 暂停监控 / 复制 IP / 打开日志 / 退出”；暂停后变灰，不再开始新的检测请求。在途请求可能完成，其结果会被丢弃。恢复会立即重新检查。关闭窗口退出；无窗口模式按 Ctrl+C 退出。

正常变位置异常时抖动 ±8px、红色脉冲并轮换表情，最多 3 秒；正常变代理离线时轻摇 ±3px、橙色脉冲和插头图标。恢复正常时绿色闪 200ms、显示勾号 1 秒。无法获取无动画。所有动画由 `after` 驱动，状态切换和关闭时取消旧回调。图标由 Canvas 绘制，避免系统缺少 Emoji 字体出现方框；定位针使用随附 PNG。

标题栏同步显示状态；正常时使用 `ipwatch · IP [US]` 这样的国家代码，避免系统标题栏缺少国旗字体。正文、右键菜单和日志查看器统一选择本机可用中文字体。


## 响应耗时（ms）

窗口来源行右侧显示“响应 642 ms”，复用最近一次成功 IP 来源请求的已有耗时，不新增网络请求、测速网址、ping 或下载测试。数值包含网络及该服务处理时间，反映这次请求的响应快慢，不代表下载带宽或所有网站的通用延迟。来源切换时数值对应新的成功来源。

尚无有效结果或本次获取失败显示“响应 --”；暂停或数据过期时明确标为“上次”，避免将旧值当作当前测量。响应数值只用于显示，不改变代理、模式、TUN 或位置警报。

## 仅监控与提醒：TUN 检查的含义

本工具仅监控、显示、记录日志及发送通知。**不具有阻断、重连网络、修改防火墙、切换节点、切换模式或开关代理的功能。** 通知可能晚于应用实际发出的请求，不承诺防止真实 IP 泄漏或平台风控。

每个本地检测周期，Linux 用 `os.path.exists('/sys/class/net/Meta')` 检查默认网卡。不存在则橙色“TUN 未开启”，通知一次；IP 查询仍返回预期国家也不能覆盖 TUN 缺失警报。恢复接口且出口位置正常后恢复绿色。检查只读，不创建、删除、启停网卡，TUN 网卡检查本身不读取控制接口；模式检查另按下节只读已有 IPC。

`--tun-interface NAME` 可指定实际接口名，也可在自身 `config.json` 中设置 `tun_interface`；默认 `Meta`。macOS / Windows 用标准库枚举接口并按指定名称精确匹配，名称与本机实际 TUN 名称不符会提示缺失；无法枚举则提示状态未知。仅 Linux Meta 路径与本机界面完成当前实测，其他平台以模拟检查为准。

**接口存在只表示接口对象存在，不能证明路由接管、隧道可用或所有流量均走代理。** 最新要求仅接受 Global（全局）模式，Rule（规则）和 Direct（直连）都报警，即使 IP 查询仍返回美国。出口国家不符合预期仍单独触发位置异常。单个出口检测不能证明其他应用都走相同线路；模式状态也不能证明全部流量都已被接管。

底部同时显示端口、`SYS ON/OFF/?`、`TUN ON/OFF/?` 和检查周期；日志增加 `tun=on/off/unknown interface=名称`。TUN 缺失沿用轻摇和橙色脉冲。没有新增控制端口或外网地址，所有异常验证均模拟，不关闭用户正在使用的代理。

## 仅 Global 模式符合预期

按当前要求，只有实时模式为 `global` 且端口、系统代理、TUN 和出口位置等检查正常时才显示绿色：

- `rule`：橙色“当前为规则模式”，通知预期 Global。
- `direct`：橙色“当前为直连模式”，通知预期 Global。
- 模式无法读取、认证失败或结果过期：橙色“模式无法确认”，不沿用旧绿色。

规则和直连即使取得美国 IP 也不会被判为正常。同一异常模式持续不重复通知；Rule 切换成 Direct 会提示新的模式异常。正常转模式异常沿用最多 3 秒的轻摇、橙色脉冲。IP 变化时间一行同时显示 `GLOBAL` / `RULE` / `DIRECT` / `?`；日志含 `mode` 和模式检查结果。

程序仅连接**已有 Unix socket**，固定执行只读 `GET /configs`，不创建或开启 TCP 控制端口、不发送修改请求。Linux Clash Verge 服务优先使用 `/run/clash-verge-service/users/<当前 UID>/verge-mihomo.sock`，其次使用用户运行配置中已有的 Unix socket。认证字段只从本机 Clash YAML 顶层读取，磁盘 `mode` 不作为实时模式依据，认证值不写日志、不保存到 ipwatch 配置、不发送到外网 IP 接口。

默认尝试 Clash Verge 的本机运行配置；其他路径可以显式指定：

```bash
python3 ipwatch.py --mode-socket /absolute/path/core.sock --core-config /absolute/path/core.yaml
```

自身 `config.json` 的 `mode_socket` / `core_config` 也可指定，命令行优先；默认空值自动探测。YAML 只支持相关顶层普通/引号标量，不是完整 YAML 解析器；不支持的配置格式会提示无法确认，不猜测全局状态。

模式检查有独立后台线程，连接/读取设置短超时，每周期尝试预算约 0.8 秒；TCP/TUN 检查和窗口不等待它。已有模式结果超过 `max(3 秒, 3 × 本地周期)` 未更新即失效。暂停丢弃在途模式结果，停止发起新查询。未支持的 IPC 或客户端不能显示已确认的 Global；特别是 Windows 命名管道未实现，不把仍可运行窗口与出口查询等同于完成模式监控。当前只完成本机 Linux / Clash Verge 实时读取验证，其他平台未实机验收。

## 系统代理开关

关闭 Clash 的“系统代理”开关，通常不会停止本机端口。ipwatch 的 IP 查询会显式经过该端口，因此查询仍成功不能证明系统代理开关开启。现在分别观察端口与系统开关：

- 端口停止监听：橙色“代理未运行”，通知仍为 `ipwatch: Clash 未运行，流量可能直连`。
- 端口在线、系统开关关闭：橙色“系统代理已关闭”，通知为 `ipwatch: 系统代理已关闭，流量可能直连`。IP 查询结果不能覆盖此警报。
- 开关恢复且取得符合预期的位置：恢复绿色。正常转异常沿用警报动画，同状态不重复通知。

底部显示 `端口 ✓ | SYS ON/OFF/? | TUN ON/OFF/? | 周期`。日志另含 `port=实际端口 system=on/off/unknown settings=设置来源`。这些只是系统设置和本机 TCP 检查，不增加外网检测域名。

Linux KDE 优先只读 `kioslaverc` 的 `ProxyType`，其他 Linux 或 KDE 设置不可读时尝试 GNOME 的 `gsettings get ... mode`；macOS 只读 `scutil --proxy` 的启用标志；Windows 只读当前用户 Internet Settings 的手动代理/PAC 设置。首次无法识别时显示 `SYS ?`，不把读取失败当成关闭；已有开关值的读取暂时失败时保留最后结果。设置检查也在后台，暂停后停止新检查。

此功能读取桌面系统代理设置，不读取 Clash 私有 API，不切换开关，不识别所有第三方软件的独立代理或 TUN 状态。PAC/自动代理显示开启也不能证明每个目标都走代理。测试只用模拟设置；不得为验证关闭用户正在使用的 Clash、TUN 或系统代理。

## 失败原因、数据时效与复制

窗口保留“IP 于 HH:MM:SS 变化”，另增“上次成功 HH:MM:SS”。一次有效 IP 响应才更新成功时间；位置未知的有效 IP 也算成功。超过 30 秒或三个配置的 IP 周期（取较长者）没有成功结果，明确标为“已过期”，在线出口不再显示旧绿色。代理离线仍保留橙色警告，过期标记照常显示。暂停时不会发请求，但旧数据仍可在界面上标为过期。

失败提示区分 HTTP 403、429、超时、DNS 解析、证书验证、连接被拒绝等。主窗口显示简短原因；右键“打开日志”可查看整条来源链各次尝试的错误和耗时。不会记录服务返回的 HTML、Cookie 或代理密钥。

主接口在本进程中按滚动 60 秒最多 40 次、两次完整查询起始至少间隔 1.5 秒限流，自动与手动刷新共用；等待时不会跳过主源直接请求兜底，也不阻塞窗口。配置更短周期或连续双击时，界面会显示限流倒计时。

只有全部源失败才增加重试退避：默认失败后分别等待 10、20、40、60 秒，随后维持 60 秒；配置周期本身长于 60 秒时尊重该周期。任一源成功后恢复配置的 IP 周期。本机 TCP 检测保持原周期；手动刷新、端口状态变化或恢复监控可提前重试，但仍不能绕过主接口限流。倒计时显示在底部。

右键“复制 IP”复制最近一次成功取得的完整 IPv4 / IPv6，而非卡片中的省略文字。复制后有短暂提示；没有有效 IP 时禁用。有历史 IP 但本次失败或已经过期时，菜单明确写“复制 IP（上次成功）”。

## 端口自动探测

启动时依次取第一个有效端口：

1. `--proxy-port`。
2. 脚本旁 `config.json` 的 `proxy_port`。
3. `HTTP_PROXY`、`HTTPS_PROXY` 中的端口。
4. Linux 的 `gsettings` HTTP 代理端口、macOS 的 `scutil --proxy` / `HTTPPort`、Windows 的 Internet Settings / `ProxyServer`。
5. 程序默认值。

每一步失败均跳过。选择完成后不会自动换端口；例如显式指定 `9999` 就检查它，即使其他端口可用，也仍显示橙色。环境变量只提供端口，所有连接的代理主机固定为 `127.0.0.1`。界面底部显示实际端口。

可复制 `config.example.json` 为 `config.json`。`proxy_port: null` 表示继续自动探测；整数表示固定端口，并优先于环境变量。示例配置包含端口、TUN 名称与窗口位置；模式 IPC 路径可按需设置。关闭窗口时只更新自身 `window.x/y`，保留其他字段；不会把自动探测结果偷偷固定到配置中。损坏或只读的配置不会导致崩溃，损坏文件不会被窗口位置保存覆盖。

## 日志和单实例

状态、实际来源、连接方式、过期标记或失败原因变化时追加一行；相同结果持续不重复记录，单纯耗时变化不刷日志。包含时间、状态、国家代码、IP、实际端口和系统开关状态、`source=实际域名`、`route=proxy/direct`、`stale=yes/no` 及各源的结果和耗时（毫秒）。所有源失败记 `source=none`，尚在检测记 `source=--`。状态包括 `OK` / `BAD` / `PROXY` / `TUN` / `MODE` / `UNLOCATED` / `UNKNOWN` / `PAUSED`。进入代理离线、TUN 缺失/无法确认、非全局/模式无法确认或位置异常状态时发送一次通知，同状态持续不重复。代理离线文案保持“ipwatch: Clash 未运行，流量可能直连”。命令返回非零时写入 `notify failed (rc=N)`；命令缺失、超时或其他调用异常也写入同一日志，不因通知失败退出。状态与通知共用日志写锁，避免轮转覆盖。

- Linux / macOS：`~/.local/share/ipwatch/history.log`。
- Windows：`%LOCALAPPDATA%\ipwatch\history.log`。

超过 256 KiB 后保留最后 500 行。POSIX 平台日志与配置以 600 权限创建或更新，仅当前用户可读写。右键“打开日志”使用应用内只读查看器，不启动浏览器。窗口位置保存在脚本旁 `config.json`；重启恢复，坐标超出当前虚拟屏幕范围时回退到右上角。

程序启动绑定 `127.0.0.1:21873` 并保持 socket 打开作为单实例锁；第二次启动提示“ipwatch 已在运行”，退出码 1。该端口避开本机默认临时端口范围。若被其他程序占用，会明确提示锁端口冲突；其他绑定错误单独报错。强制退出后 socket 自动释放，无过期锁文件。自定义系统临时端口范围仍可能覆盖此端口。

## Linux

使用带 Tkinter 的 Python：

```bash
python3 -c 'import tkinter; print(tkinter.TkVersion)'
python3 ipwatch.py --expect US
```

Tkinter 是标准库组件，部分发行版单独提供 `python3-tk` 系统包。仅支持 X11 位图字体的 Tk 构建会让中文不清晰；建议使用启用 Xft/FreeType 的发行版 Tk 和已有中文字体。无需 pip 包。无窗口模式不加载 Tkinter。公开版本不包含本机运行环境；请使用自己系统提供的 Python / Tk。

可把整个项目目录放到固定位置，给 `ipwatch.py` 加执行权限，把桌面模板中的 `/ABSOLUTE/PATH/ipwatch` 替换为克隆目录的绝对路径，再复制到 `~/Desktop/` 或 `~/.local/share/applications/`。`TryExec` 使用本机的 `python3`。`Icon` 指向 `assets/icon-256.png`。桌面文件不会展开 `~`。某些桌面需右键选择“允许启动”；模板不自动更改桌面信任设置。系统通知使用 `notify-send`，不可用时记录通知失败。

## macOS

使用包含 Tcl/Tk 的 Python 3.8+，终端执行相同命令。系统通知通过内置 `osascript` 发送。检查通知权限与专注模式；可用“快捷指令”或“自动操作”制作执行命令的启动器。`.desktop` 仅适用于 Linux。

## Windows

使用包含 Tcl/Tk 的 Python 3.8+：

```powershell
py -3 ipwatch.py --expect US --proxy-port 7890
py -3 ipwatch.py --no-window
```

创建指向 `pythonw.exe` 的快捷方式，参数填写 `"C:\实际路径\ipwatch.py"` 可隐藏控制台。通知通过本机 PowerShell 调用 .NET 消息框，失败写入日志；不需要第三方 Python 库。macOS / Windows 的通知和系统端口探测会做模拟检查，是否完成实机验收以 `SELFTEST.md` 为准。

## 图标与打包

图标目录为脚本旁的 `assets/`；从任何工作目录启动均按脚本的真实位置查找。窗口使用 `icon-64.png`，品牌标记用 `icon-16.png`，缺失时跳过。原始 `ipwatch-*.png` / SVG 文件也完整保留。

可选打包时，图标参数为 `--icon assets/icon-512.png`，并把整个 `assets/` 作为资源加入包。单文件打包资源查找兼容 `sys._MEIPASS`；仅设置 `--icon` 不会自动包含运行时 PNG。配置文件放在可执行文件旁。当前未安装打包工具、未实际打包。

## Screenshot

（截图待补充；尚未附带 `assets/screenshot.png`。）

## What it does NOT do

ipwatch 只观察网络，不修改 Clash 或系统网络配置：

- 不会自动切换节点。
- 不会修改 Clash 设置。
- 不会阻断或重连网络。

仅保存 ipwatch 自身的窗口位置和状态日志。端口存活只能说明有人监听，不能证明该进程一定是 Clash。代理在线时观察所选本机代理的查询出口；端口离线时尝试应用层直连查询。操作系统的 VPN / TUN 路由仍可能影响实际出口，工具不能证明其他应用的所有流量都走同一出口。

## 网络边界与已知限制

外网 HTTP 请求精确限制为上述一个主接口和三个兜底 URL；本机模式读取仅通过已有 Unix socket 执行固定 GET，不使用 TCP 控制接口。此次新增域名已由用户明确授权，替代前版两域名白名单。禁止重定向和 Cookie，使用真实程序身份 `User-Agent: ipwatch/1.0`，不携带个人信息、不伪装浏览器。代理连接保留目标网站的 Host，防止 HTTPS 请求错误携带本机代理地址，不使用浏览器，也不把配置里的地址作为网络目标。端口检测和实例锁均只绑定/连接本机回环地址。

切换节点后通常在一个 IP 周期内发现变化，随即查询位置；外部接口延迟、超时、DNS 和系统调度使“5 秒内获取 IP、再 1 秒内定位”无法作为硬实时保证。主接口的有效 `query` 就是当前公网 IP，国家与城市仅使用同一个响应；兜底结果没有位置时不复用旧位置。窗口底部显示实际端口、系统代理开关、TUN 网卡存在状态和 IP 周期，提示行显示实际来源；连接方式仍记录在日志的 `route` 中。IPv4 / IPv6 均可识别；过长文字在卡片内省略，完整 IP 保留在标题或日志中。

默认每 5 秒请求一次主接口，约每分钟 12 次，低于其免费 45 次/分钟额度；30 分钟约 360 次，原先“定位请求少于 10 次”的指标已被当前取 IP 方案替代。失败时额外调用兜底源，频繁手动刷新或缩短周期会增加请求量。地理数据可能有误差，HTTP 位置接口不能抵御结果篡改；本工具不构成安全边界。CPU / RSS 实测值和测试条件见 `SELFTEST.md`。

## Development

This project was built with **OpenAI Codex** (AI pair programming) from a
written specification, then reviewed, tested, and refined by hand.

The original spec is kept in [`docs/SPEC.md`](docs/SPEC.md) so the design
decisions and known limitations are transparent.

Issues and pull requests are welcome.
