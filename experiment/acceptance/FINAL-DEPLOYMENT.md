# 最终部署与长期观察 — 验收报告

分支：`experiment/v1.2.0-akile-ipv6` @ `2e31135`
主机：AkileCloud 日本 VPS（Debian 12，KVM，x86_64，1 vCPU / 973 MB）
公网地址在本文以 `[AKILE_V4]` / `[AKILE_V6]` 代替。

## 1. 版本与依赖

| 组件 | 实测 |
|---|---|
| GeoShield 二进制 | `GeoShield 1.1.0`（由候选包 Go 核心构建） |
| 浏览器维护模块 | `maintenance.cjs`（20 分钟调度、挑战暂停、后置探测） |
| IP-Sentinel 纠偏模块 | `google_correction.cjs`（已复刻，未挂载） |
| Node | v24.22.3 |
| Chromium | 156.0.8078.114（Debian 官方包，正常沙箱） |
| dnspython | 2.8.0（venv） |
| playwright-core | 1.65.1 |
| 数据资产 | UA 4000 行、关键词 32 池、地区 69 JSON |

## 2. 双栈拓扑（两套独立任务）

| 项 | jp-v4 | jp-v6 |
|---|---|---|
| 源地址 | `[AKILE_V4]` | `[AKILE_V6]` |
| 地址族 | 4 | 6 |
| 接口 | eth0 | eth0 |
| DNS | 1.1.1.1 | 2606:4700:4700::1111 |
| 状态目录 | `/var/lib/geoshield-browser/jp-v4` | `/var/lib/geoshield-browser/jp-v6` |
| 恢复任务 ID | `0c41848e66447b07c2164573` | `2bcf6968a11ded01488eff31` |
| 地址族隔离 | `RestrictAddressFamilies=AF_INET`、`IPAddressDeny=::/0`、`resolv-v4.conf` 覆盖 | `AF_INET6`、`IPAddressDeny=0.0.0.0/0`、`resolv-v6.conf` 覆盖 |
| 周期 | 1200 秒 | 1200 秒 |

两个任务的配置、状态库、浏览器会话文件、执行锁完全独立，互不占用。

## 3. 双栈出口与 DNS 验收

| 项目 | jp-v4 | jp-v6 |
|---|---|---|
| 代理 DNS 事件 | `1.1.1.1`，本地 socket `[AKILE_V4]` | `2606:4700:4700::1111`，本地 socket `[AKILE_V6]` |
| 连接事件 | `[AKILE_V4] → 104.16.124.96:443`（family 4） | `[AKILE_V6] → 2606:4700::6810:7c60:443`（family 6） |
| 浏览器回显 | `ip=[AKILE_V4]`、`colo=NRT`、`loc=JP` | `ip=[AKILE_V6]`、`colo=NRT`、`loc=JP` |
| uid 归属出站 | IPv4 265 包 / 115 KB | IPv6 325 包 / 139 KB |
| 跨族泄漏 | **IPv6 0 包 / 0 B** | **IPv4 0 包 / 0 B** |

结论：两侧各自绑定本族原生出口，DNS 与 TCP 均在本族内，无跨族回退。

## 4. 外部响应与暂停

| 轮次 | 时间（UTC） | 浏览器事件 | 结果 |
|---|---|---|---|
| jp-v4 首次 | 2026-12-04 09:50:49 → 09:50:57 | 4 发起 / 4 响应 / 0 失败 / 1×429 | `google.com/sorry/index` 429，`paused=1` |
| jp-v6 已记录 | 2026-11-30 07:06:47 → 07:06:56 | 6 发起 / 6 响应 / 1 失败 / 1×429 | 同上，`paused=1` |

两个地址族都被 Google 以异常流量挑战页拒绝。按设计自动暂停，未重试、未换出口、未绕过。

## 5. 定时调度

| 事件 | 实测（EST / UTC） |
|---|---|
| 重启后首次双栈触发 | 04:52:49 / 09:52:49（v4 与 v6 同秒启动） |
| 第二次双栈触发 | 05:12:50 / 10:12:50（v4）、05:12:51 / 10:12:51（v6） |
| 第三次（timer 自报） | 05:32:50 / 10:32:50（v4）、05:32:51 / 10:32:51（v6） |
| 间隔 | 1200 秒（`OnUnitActiveSec=20min`，`AccuracySec=1s`，实测 20 分 01 秒） |
| 单轮耗时 | 3–4 秒（暂停状态，仅计划判断） |
| 暂停期行为 | 每次触发 `rounds: []`、`Result=success`、退出码 0，不发包 |

## 6. 重启恢复

`systemctl reboot` 后 10 秒内恢复 SSH。恢复后实测：

| 项 | 结果 |
|---|---|
| 生产服务 | `x-ui`、`cloudflared`、`ssh` 均 active；443 / 8443 / 2096 / 2053 监听恢复 |
| 定时器 | 两个 browser timer 在启动后 1 分钟自动触发，NEXT 正常推进 |
| 状态持久化 | jp-v4 `rounds=1`、`paused=1`；jp-v6 `rounds=2`、`paused=1`；会话文件与执行锁保留 |
| 到期单元 | `geoshield-expiry.timer` enabled + active，未被重启影响 |

## 7. 资源占用

| 项 | 实测 |
|---|---|
| cgroup 限制 | `MemoryHigh=400M`、`MemoryMax=600M`、`CPUQuota=80%`、`TasksMax=256`、`Nice=10` |
| 真实轮次 CPU | 7.6 s（v4）、9.3 s（v6） |
| 暂停轮次 CPU | ≈ 1.0 s（仅 node 启动与计划判断） |
| 内存 | 总 973 MB，已用 329 MB，可用 643 MB |
| 磁盘 | 9.9 GB，已用 6.1 GB，可用 3.4 GB |
| 状态目录 | jp-v4 144 KB、jp-v6 192 KB |
| journal | 上限 `SystemMaxUse=300M`、`SystemMaxFileSize=50M`，当前 278.7 MB，自动轮转 |

## 8. 实验截止

| 项 | 值 |
|---|---|
| 到期时间（用户提供） | 2027-01-11 02:03:19 |
| 系统时区 | EST（UTC-5），即 2027-01-11 07:03:19Z |
| 自动停止 | `geoshield-expiry.timer` → `geoshield-expiry.service` |
| 停止动作 | `disable --now` 两个 timer、`stop` 两个 service、写 `/var/lib/geoshield-browser/EXPIRED` |
| 续费 / 迁移 | 不自动续费、不购买新资源、不迁移 |

## 9. 结论分级

| 项目 | 状态 |
|---|---|
| 程序运行（双栈实例） | 正常 |
| 20 分钟定时触发 | 正常（双栈同秒触发，重启后自恢复） |
| 原生地址绑定与同族 DNS | 已验证（两族各自） |
| 跨族泄漏 | 0 |
| 公网请求已发出 | 是（v4 4 次、v6 6 次） |
| 外部请求成功 | 否（两族均 429 挑战） |
| 公网持续维护 | 暂停，仅保留触发记录 |
| 地域实际恢复 | 未知，无证据 |
