# GeoShield v1.2.0 浏览器维护模块

本交付为基于 v1.1.0 的独立模块源码候选。浏览器行为已通过本地 Chromium 受控验收。Linux 原生绑定、三条 VPS 公网路径、systemd 运行及旧 Go 核心回归受当前执行环境限制，仍待验收。当前包尚不具备经验证的无人值守部署结论。

## 开发前确定的范围

| 功能 | 实现范围 |
|---|---|
| 20 分钟维护 | 默认 1200 秒持久化调度，systemd timer 唤醒，错过轮次不集中补发 |
| IPv4/IPv6 | 每任务指定源 IP、网卡、地址族、同族 DNS，专用认证代理传输 |
| 设备与视口 | Playwright 设备配置、触摸参数、缩放比例、桌面与移动视口 |
| User-Agent | 可选明确配置，记录实际请求 UA 与页面 navigator 值 |
| Cookie | 每任务、每 Google/Trust 分组分别保存 Cookie 和 localStorage |
| Referer/导航 | 浏览器真实导航和链接点击，可选入口 Referer |
| 语言/搜索 | locale、关键词、公开页面步骤 |
| Maps | 地图 URL 中心、缩放、视口调整及可配置点击/滚动 |
| 行为 | 实际 locator.click、mouse.wheel、页面停留 |
| 后置探测 | 浏览器结束后调用既有 recovery research-sample |
| 请求记录 | request/response/requestfailed 事件、HTTP 拒绝、挑战、完整错误、时间 |
| 常驻控制 | tick/status/report/pause/resume，SQLite 跨进程锁，独立 timer |

## 组成与证据含义

`trial/browser-maintenance/maintenance.cjs` 使用 Node 24 和 Playwright。`native_proxy.py` 使用 Python 3.10+ 与 dnspython。代理仅监听本机随机端口，随机口令通过子进程 stdin 传递。每轮停止后退出。生产代理选路代码保持原样。

浏览器只通过这条专用代理访问页面。Chromium 禁用 QUIC 和非代理 WebRTC UDP，显式取消 loopback 隐式代理绕过。代理支持 HTTPS CONNECT 443、公开 HTTP GET/HEAD 80。DNS 查询与 TCP 连接分别绑定源地址、接口及地址族。UDP DNS 截断后通过同一绑定的 TCP 查询。浏览器会话不支持通用 UDP 流量。

请求证据分为浏览器发起事件、浏览器收到的 HTTP 响应、代理实际 TCP 连接和独立后置探测。发起数包含可能取消的请求。HTTPS 代理仅能记录隧道连接，真实服务器收到的应用请求数量需目标端日志。受控测试同时保存了 fixture 服务端日志。

请求错误记录含原始异常文本、UTC、阶段和类别。遇到 HTTP 401/403/429 或已识别的挑战，关闭页面并暂停该原生任务，后续同路径请求停止。`resume` 显式恢复。挑战识别覆盖已有文本和 iframe 特征，无法保证发现所有站点变体。普通网络/选择器错误保留原因，继续其他独立步骤或任务。拒绝路径跳过后置探测并标记 `SKIPPED_PATH_REFUSED`。

Google 与 Trust 使用不同的分组记录和会话文件。Trust 组仅记录正常公开访问，其日志不生成信用分、Google 信任分或恢复概率。评分观测可继续使用 v1.1 现有 research score 台账，必须标明提供方、时间、IP、口径和来源。没有可配对评分时保持未测量。

## 配置

从 `examples/browser-maintenance.json` 创建三份独立配置，各含一条任务，分别为 `jp-v4`、`jp-v6`、`panstar-v6`。每份使用独立 state_dir。样例的 IP 和 task ID 是占位符，须用现场核验值填写。IPv6 配置同时设置 IPv6 源地址、expected_ip、family=6 及 IPv6 DNS。保持 Panstar 原有 IPv6 DNS 与 IPv4 禁出 drop-in。正常 Panstar IPv4 不加入配置。

运行前比对现有 native/direct 出口和原有恢复任务的地址、网卡、节点、地址族及历史异常。已暂停或已恢复的恢复任务会停止本模块维护。浏览器前后回显必须与任务 IP 一致。目标页面自身所见来源 IP 仍取决于目标是否提供该证据。

`device` 选用 Playwright 已有设备名。`user_agent` 为可选覆盖值。配置仿真设备用于兼容性验收。Maps 坐标表示查看的地图中心。页面选择器随公开网页变化，失败会保留原文；样例中的公网选择器尚未现场核验。

### UA 与 Maps 查询坐标漂移

UA 使用任务级 `user_agent` 字符串独立配置，未指定时使用所选 `device` 的浏览器参数。每次执行记录请求头 UA 和页面 navigator.userAgent。地图漂移参数独立于 UA。

```json
{
  "action": "maps",
  "query": "東京駅",
  "latitude": 35.6812,
  "longitude": 139.7671,
  "zoom": 14,
  "drift_radius_meters": 300
}
```

`query` 为可选 Maps 搜索关键词。`drift_radius_meters` 是以配置中心为圆心的随机范围，单位为米。每次 Maps 动作独立采样，在该球面圆域内按面积均匀分布。实际执行值存入 `actions[].map_query`，对应 URL 存入 `requested_url`，浏览器请求事件另行保存。半径省略或为0时沿用既有固定坐标行为，交付样例已启用300米漂移。300米为示例值，用户可自行配置。

这些坐标用于 Maps HTTP URL 中的搜索及地图视口参数。浏览器设备定位遥测是独立的数据通道，本功能没有使用 Geolocation API 或设置设备定位权限，记录不能作为实际设备位置证据。设备 UA 仿真、网页坐标、原生出口归因及地域探测分别记录。实际Google页面如何解释URL及其长期地域效果仍需公网观测。

本次补齐新增 `coordinate-test.cjs`，通过真实Chromium和受控Maps响应验证随机坐标、独立UA、请求记录及429停止。执行命令为 `node --test coordinate-test.cjs`。原有核心测试结果保留，补齐阶段仅运行相关增量与兼容回归。

## 本机受控验收

```sh
cd trial/browser-maintenance
npm install --ignore-scripts
CHROMIUM=/usr/bin/chromium node --test test.cjs
```

本轮实际运行环境为 Windows Node 24.19.0、Chromium 158.0.8127.37、已有 Playwright-core 1.65.1。测试通过 NODE_PATH 复用工作区已有依赖。Linux 使用系统 Chromium，安装运行环境需在授权范围内执行。依赖声明使用固定版本。Python 传输组件本轮无法运行，因此部署前必须验收其 DNS、TCP、网卡绑定和权限。

## 安装前现场检查与回滚准备

当前环境尚无法完成此节操作。以下为待执行操作说明，执行记录必须另行保留。

1. 通过已有 `ssh jp`、`ssh panstar` 重新核对 hostname、系统架构、已有身份记录及 native 源地址。保存本次生产服务、路由、DNS、GeoShield timer 和运行进程基线。
2. 确定运行账号 `geoshield-browser` 为本模块专用、无交互登录。确认 Node 24、Python 3.10+、Chromium 正常 Linux 沙箱可用。不要使用 `--no-sandbox` 解决启动失败。
3. 将模块放入 `/opt/geoshield-browser`，由管理员持有且普通运行账号不可修改。在独立 venv 安装 requirements.txt，在模块目录安装 package.json 声明依赖。部署样例期望 PATH 中的 python3 来自该 venv。
4. 创建私有 `/etc/geoshield-browser` 配置目录及独立状态目录。运行账号需要读取原生配置和 bbolt 恢复数据库。现有配置若含其他路径的秘密，先生成专用原生配置副本。对必须读取的现有数据库及父目录，事先记录 `getfacl -p`，仅授予专用账号所需的只读/遍历权限，回滚使用 `setfacl --restore`。本轮未执行这些权限变更。维护本身只读原生数据库，台账写入独立目录。
5. 记录对应旧 `geoshield-public@TASK.timer`、service 以及其他既有维护单元是否启用、是否运行。先停止对应旧 timer 和 active service，确认旧单元 cgroup 为空。保留旧程序和配置。仅暂停重复维护，保留既有低频恢复和业务服务。
6. 安装本包的 `geoshield-browser@.service/.timer`。Panstar 必须在该实例 service.d 放入 `browser-panstar-ipv6.conf`，核对已有 resolv 文件路径和其中的 IPv6 nameserver。`systemd-analyze verify` 通过后仍须实测隔离。
7. 先单次启动并收集前后回显、所有代理 connection/dns 记录、浏览器动作、后置探测。抓包或内核连接记录核对指定源 IP/接口、IPv6 DNS 和 IPv4 禁出。通过用户实际入口复查手机、WARP、Google 分流及生产代理业务。
8. 上述现场验收通过后启用独立 timer。每地址独立进程、状态库和锁，单路径超时不占用另一条任务的锁。每个单元有 12 分钟整体上限，systemd 使用 control-group 清理子进程。

## 操作命令

```sh
# 管理员读取状态。tick 应通过带既定隔离与权限的 systemd 单元执行。
node /opt/geoshield-browser/maintenance.cjs status /etc/geoshield-browser/jp-v4.json
node /opt/geoshield-browser/maintenance.cjs report /etc/geoshield-browser/jp-v4.json
node /opt/geoshield-browser/maintenance.cjs pause /etc/geoshield-browser/jp-v4.json jp-v4
node /opt/geoshield-browser/maintenance.cjs resume /etc/geoshield-browser/jp-v4.json jp-v4
systemctl start geoshield-browser@jp-v4.service
systemctl enable --now geoshield-browser@jp-v4.timer
journalctl -u geoshield-browser@jp-v4.service --since today
```

pause 持久化停止后续轮次。正在运行的一轮需要立即停止时，同时使用 `systemctl stop geoshield-browser@jp-v4.service`。手动 tick 与 timer 使用同一 state_dir 时共用执行锁。状态库在浏览器之外保持独立，CLI pause 不等待整轮锁。运行中异常退出后，下一次到期才重跑；中断记录保留 `INTERRUPTED_OR_RUNNING`。

台账默认保留最近 500 轮，SQLite 重用删除行的空间。浏览器 storageState 每轮原子替换，不输出 Cookie。日志进入系统 journal，遵循宿主既有 journal 留存设置，安装时需核对实际磁盘上限。私有原始证据可能包含公网 IP 和 URL，公开前脱敏。

## 停止、回滚及卸载

```sh
systemctl disable --now geoshield-browser@jp-v4.timer
systemctl stop geoshield-browser@jp-v4.service
# jp-v6、panstar-v6 在各自机器按相同顺序操作。
```

停止后检查专用 cgroup 为空、临时代理端口关闭。导出 report 并保留私有会话/台账备份。按安装前记录恢复旧维护 timer 的 enabled 状态及启动状态，避免同时运行两代维护。撤销本次只读 ACL，卸载本次 unit、实例 drop-in、专用程序和已确认属于本模块的配置目录，执行 daemon-reload。需要删除状态时先核对绝对路径在 `/var/lib/geoshield-browser/` 内。原有恢复数据库和业务服务不属于卸载对象。

## 上游与实现来源

IP-Sentinel 的 Google/Trust 脚本使用 curl、Cookie 文件、UA、语言、关键词、Maps URL、Referer 和访问间隔。参考脚本本身没有完整 Chromium DOM 点击/滚动实现。本模块采用 Playwright 的实际浏览器动作。本次独立编写代码，GeoShield 保持 MIT。参考仓库采用 AGPL，未引入其代码、词库或脚本。浏览器组件使用 Playwright-core 的 Apache-2.0 许可，DNS 组件使用 dnspython 的 ISC 许可，部署依赖需保留对应许可。[Google 模块](https://github.com/hotyue/IP-Sentinel/blob/main/core/mod_google.sh) [Trust 模块](https://github.com/hotyue/IP-Sentinel/blob/main/core/mod_trust.sh) [Playwright](https://playwright.dev/docs/network) [dnspython](https://dnspython.readthedocs.io/en/latest/query.html)

本实现具备所需的普通访问、UA、语言、Cookie、Referer、地图中心和定时间隔能力。尚未验证公网选择器、长期效果以及参考项目的全功能等价性。参考项目中的设备定位注入、UA 随机轮换、Telegram 控制、地域冷数据自动同步、养护评分及默认路由回退没有作为本次实现内容。用户要求的 Maps 地图视口操作已包含。缺失对地域恢复的影响目前没有可量化证据。
