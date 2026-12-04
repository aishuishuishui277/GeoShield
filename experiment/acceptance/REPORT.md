# 实测报告 — Akile 原生 IPv6 浏览器维护（脱敏）

所有时间均为 UTC。真实公网地址以 `[AKILE_NATIVE_V6]` / `[AKILE_V4]` 代替，
原始抓包、Cookie、machine-id 与 SSH 材料不随本分支发布。

## 1. 环境

| 项 | 值 |
|---|---|
| 系统 | Debian 12 (bookworm)，kernel 6.1.0-54-cloud-amd64，KVM，x86_64 |
| 规格 | 1 vCPU / 973 MB |
| 目标出口 | 单条原生 IPv6 `[AKILE_NATIVE_V6]`，接口 `eth0` |
| 云侧回显 | `loc=JP`，`colo=NRT` |
| 既有生产 | 3x-ui（面板 127.0.0.1）、Xray（443/8443/2053）、cloudflared 全部 active |

## 2. 制品校验

| 制品 | 校验 |
|---|---|
| 候选源码 ZIP | `CC71EF9E6304814CB08F72951429B55A586E52F8FA8F8303567912A49E7E703E`（197 756 B） |
| 目录 125 文件清单哈希（逐文件 SHA-256 后按序拼接） | `cd6ce3425ecda635c40552fa6dcbc49520fe0ca0bb8b31332b07301517dd051f` |
| 上传后远端重算 | 同值，一致 |
| Node v24.22.3 `.tar.gz` | `061ec3e3…09acc2`，与官方 `SHASUMS256.txt` 一致 |
| Go 1.26.11 | `9849f4e0…c710ec`，与 `go.dev/dl` JSON 一致 |
| Chromium | 156.0.8078.114（Debian 官方包） |
| Playwright-core | 1.65.1（`npm ci` 锁定） |
| 构建产物 | `GeoShield 1.1.0` |

## 3. 单轮公网试跑（两次）

### Round A — 未加 IPv6-only 隔离

- 窗口：`07:02:11.177Z → 07:02:21.953Z`
- 浏览器事件：6 请求 / 6 响应 / 1 失败 / 1×429
- 回显：`ip=[AKILE_NATIVE_V6]`，`loc=JP`，`colo=NRT`
- **IPv4 泄漏：uid 归属下 18 包 / 1 143 B**，全部为 UDP→`1.1.1.1:53`
- 判定：不通过（IPv4 DNS 回落）

### 归因实验

仅启动 Chromium 打开 `about:blank`（不发任何公网维护请求），按 uid 记录：

```
13  SRC=[AKILE_V4]  DST=1.1.1.1  PROTO=UDP  DPT=53
```

结论：IPv4 回落来自 Chromium 的系统解析器，不是传输代理。

### Round B — 加 IPv6-only drop-in 后

- 窗口：`07:06:47.780Z → 07:06:56.701Z`
- 浏览器事件：6 请求 / 6 响应 / 1 失败 / 1×429
- **uid 归属 IPv4：0 包 / 0 B**；IPv6：325 包 / 139 KB
- 传输事件（节选）：

| 类型 | local | peer | family |
|---|---|---|---|
| dns | `[AKILE_NATIVE_V6]:40617` | resolver `2606:4700:4700::1111` | 6 |
| conn | `[AKILE_NATIVE_V6]:57895` | `2606:4700::6810:7c60:443` | 6 |
| dns | `[AKILE_NATIVE_V6]:55094` | resolver `2606:4700:4700::1111` | 6 |
| conn | `[AKILE_NATIVE_V6]:34619` | `2001:4860:482c:7700::443` | 6 |
| dns | `[AKILE_NATIVE_V6]:60757` | resolver `2606:4700:4700::1111` | 6 |
| conn | `[AKILE_NATIVE_V6]:59735` | `2404:6800:400b:c005::5e:443` | 6 |

- 抓包 SYN 时间：`07:06:50.428Z` / `07:06:51.378Z` / `07:06:51.797Z`
- 判定：源地址、DNS、地址族全部正确，IPv4 零泄漏

## 4. 外部响应

两轮一致：

```
GET https://www.google.com/search?...                            → 302
GET https://www.google.com.hk/url?...hl=zh-CN&pref=hkredirect    → 302
GET https://www.google.com.hk/search?...                         → 302
GET https://www.google.com/sorry/index?...                       → 429
```

`blocked` 记录 429，任务持久 `paused=1`，`post_probe=SKIPPED_PATH_REFUSED`。
未 resume、未换出口、未做任何绕过。

## 5. 定时调度（本轮验证）

| 项 | 值 |
|---|---|
| timer | `geoshield-browser@jp-v6.timer`，`OnUnitActiveSec=20min`，`AccuracySec=1s` |
| 间隔 | 1200 秒（与 `period_seconds` 一致） |
| 防重叠 | systemd 同 unit 不并发 + `execution.db` 跨进程锁（返回 `BUSY`） |
| 暂停期行为 | 仍记录触发，但 `rounds: []`，不向已拒绝站点发包 |

自然触发记录（取自 `journalctl` 与 `systemctl show`，非配置推算）：

| 次序 | 实际启动 | 实际结束 | 退出 | rounds | 下一轮（timer 自报） |
|---|---|---|---|---|---|
| T1 | 07:12:51Z | 07:12:52Z | 0 | `[]`（paused） | 07:32:51Z |
| T2 | 07:32:52Z | 07:32:53Z | 0 | `[]`（paused） | 07:52:52Z |

间隔 T2−T1 = 1201 秒（20 分 01 秒，`AccuracySec=1s` 内），T2 的 NEXT 再报 20 分钟，
周期成立。两次触发均 `Result=success`、`rounds: []`，即暂停期间只记录触发、
未向已拒绝的服务重复发包。

## 6. 受控验证（本地 fixture，无公网请求）

`node --test test.cjs`：**10/10 通过**，耗时 38.1 s。

覆盖：真实 Chromium 导航/UA/点击/滚动/停留/视口/Cookie 隔离、IPv6 受控回环与
Pixel 7 设备、429 与可见挑战停止后续导航、1200 秒调度与后置探测顺序、
暂停/恢复、SQLite 跨进程锁、被拒路径隔离、Maps URL 与 IPv6 规范化、
`file://` 与内嵌凭据拒绝、认证代理与无直连回退。

## 7. 生产回归

| 检查 | 结果 |
|---|---|
| 3x-ui | active（未重启） |
| 443 / 8443 / 2053 / 2096 | 监听不变，TCP 连通 |
| cloudflared | active |
| Xray 配置 | SHA-256 与修改时间均未变 |
| 防火墙 | 验证窗口内的计数规则已删除，恢复原始 6 行 |

## 8. 结论分级

| 项目 | 状态 |
|---|---|
| 真实公网请求发送 | 已验证（两轮，共 12 个浏览器请求） |
| 原生 IPv6 绑定 | 已验证（回显与连接事件一致） |
| IPv4 零泄漏 | 已验证（Round B：0 包） |
| 20 分钟定时触发 | 本轮已验证（T1、T2） |
| 公网持续维护 | 因 429 暂停，未持续 |
| 长期地域恢复 | 未知（无对照数据） |

## 9. 计数

| 类别 | 次数 |
|---|---|
| 公开维护请求 | 12（2 轮 × 6） |
| 独立地域探测 | 0（被拒路径按设计跳过） |
| 正式纠偏提交 | 0 |

## 10. IP-Sentinel Google 纠偏复刻（本轮新增）

| 项 | 结果 |
|---|---|
| 来源 | `hotyue/IP-Sentinel` `core/mod_google.sh` v4.2.3（430 行） |
| 逐条对照 | `docs/IP-SENTINEL-GOOGLE-CORRECTION.md`，34 个行为点全部保留，1 处标注不适用 |
| 数据资产 | 原样复制：UA 池 4000 行、关键词 32 个池、地区 69 个 JSON |
| 哈希锚定 | 自实现 POSIX `cksum`，与系统 `cksum` 对 4 个向量逐一致 |
| 受控验证 | `google_correction.test.cjs` **12/12 通过**（专用账号 + 真实 Chromium + 本地 fixture） |
| 线上状态 | **未启用**：出口 429 暂停中，挂载会立即产生 5-8 次站点请求与 3 次探针 |
