# 核心审查记录（本轮，一轮为限）

审查对象：`trial/browser-maintenance/maintenance.cjs`、`native_proxy.py`、
`test.cjs`、`coordinate-test.cjs`，以及本轮部署的 systemd 单元与 drop-in。

## 1. 原始需求是否被缩减

| 需求 | 位置 | 结论 |
|---|---|---|
| 20 分钟维护 | `validate()` 强制 `period_seconds >= 1200`；timer `OnUnitActiveSec=20min` | 保留 |
| 每任务指定源 IP / 接口 / 地址族 / 同族 DNS | `validate()` 校验 `net.isIP(source)===family`、`net.isIP(dns)===family`；`native_proxy.bound_socket()` 用 `SO_BINDTODEVICE` + `bind(source)` | 保留 |
| 设备与视口 | `devices[job.device]`、`viewport`、`devicePixelRatio`、`maxTouchPoints` | 保留 |
| UA 独立配置 | `job.user_agent` 覆盖 + 记录请求头 UA 与 `navigator.userAgent` | 保留 |
| Cookie 分组隔离 | `state_dir/<id>-<group>.json`，每轮原子替换，0600 | 保留 |
| Maps 坐标漂移 | `mapCenter()` 球面圆域均匀采样，采样一次后按同一坐标导航 | 保留 |
| 浏览器动作与导航 | `navigate/search/maps/click/scroll/read/viewport` | 保留 |
| 后置地域探测 | `nativeSample()` 调 `recovery research-sample`，身份不符即报错 | 保留 |
| 429/挑战识别与暂停 | `response` 监听 401/403/429 + `checkChallenge()`；`paused=1` | 保留 |

本轮未删除或关闭上述任一功能。

## 2. 实际网络出口

`native_proxy.py`：`asyncio.start_server('::1' | '127.0.0.1', 0)`，随机口令经 stdin 传入，
`hmac.compare_digest` 校验 `Proxy-Authorization`；`connect()` 只接受
`ip.is_global` 且非组播的目标；`resolve()` 用 `dns.query.udp/tcp` 经同一绑定套接字，
仅按配置族查询 AAAA/A。浏览器侧 `--proxy-bypass-list=<-loopback>` 取消隐式绕过，
`context.route()` 对非 http(s) 直接 abort。

实测（两轮）：所有 `connection` 事件 `family=6`，`local` 首段即任务源地址，
`peer` 为公网 IPv6:443；`dns` 事件 `resolver` 为配置的 IPv6 解析器。

## 3. IPv4 泄漏

第一轮（无 drop-in）发现漏洞：Chromium 系统解析器走 `1.1.1.1:53`，
uid 归属下 18 个 IPv4 包。归因实验（仅启动 Chromium、不发公网请求）复现 13 个
UDP→`1.1.1.1:53`，确认来源为浏览器解析器而非传输代理。

修正：`RestrictAddressFamilies=AF_INET6 AF_UNIX AF_NETLINK` +
`IPAddressDeny=0.0.0.0/0` + IPv6-only `resolv.conf` 覆盖。第二轮同 uid 计数
**0 包 / 0 字节**，IPv6 325 包。

## 4. 定时器是否实际触发

`geoshield-browser@.timer`：`OnBootSec=1min`（已过则立即可触发一次）、
`OnUnitActiveSec=20min`、`AccuracySec=1s`。以 `systemctl list-timers` 的 LAST/NEXT
与 `journalctl` 的 `Starting`/`Finished` 时间戳为准，不采信配置推算值。

同 unit 不并发：systemd 对同一 oneshot 不会并行启动；程序侧另有
`execution.db` 的 `BEGIN IMMEDIATE` 跨进程锁，冲突返回 `BUSY`，测试已覆盖。

## 5. 暂停机制

`jobs.paused` 持久化在 SQLite。`tick()` 在 `paused` 时 `continue`，不写 round、
不启动代理、不发请求；timer 仍按时触发并留下 journal 记录（本轮已实测）。
`post_probe` 在路径被拒时置 `SKIPPED_PATH_REFUSED`，不发起探测。

## 6. 生产服务影响

本实验只新增独立单元、独立账号、独立状态目录与只读配置副本；未改
`3x-ui` / Xray 配置、未改防火墙策略（仅在验证窗口内临时加按 uid 的计数规则，
随后删除并核对回原始 6 行）。实测 `3x-ui`、443/8443/2053/2096 监听、
`cloudflared` 均在实验前后一致。

## 结论

未发现需要补丁的阻断缺陷。本轮不提交代码补丁（0 处修改）。

已知限制（不属缺陷）：

- `ipv6-only.conf` 移除 `AF_INET`，只能用于 family=6 的实例。
- Chromium 的 DoH 仍会建立 TLS 连接（走 IPv6 出口），不计入 IPv4 泄漏。
- 站点侧 429 由外部服务决定，程序只负责识别并暂停。
