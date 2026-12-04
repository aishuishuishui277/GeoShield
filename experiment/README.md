# GeoShield v1.2.0 — Akile native IPv6 experiment

本目录是 `experiment/v1.2.0-akile-ipv6` 分支的实验交付物。分支保留 `main` 的 Go 核心
不变，新增候选包中的浏览器维护模块（`trial/browser-maintenance/`）与本目录。

## 实验对象

单条异常原生 IPv6 出口上的浏览器维护任务，运行在真实 Debian 12 KVM VPS（Akile）。

本实验**没有**修改 `main` 上的 Go 主动维护引擎（`recovery_maintain.go`），也没有改动
任何既有生产代理服务（3x-ui / Xray / cloudflared）。

## 目录

| 路径 | 内容 |
|---|---|
| `deploy/geoshield-browser@.service` | oneshot 服务模板（专用账号、12 分钟整体上限、cgroup 清理） |
| `deploy/geoshield-browser@.timer` | 1200 秒调度（`OnUnitActiveSec=20min`，`AccuracySec=1s`） |
| `deploy/ipv6-only.conf` | 实例 drop-in：仅 IPv6 套接字族 + 禁止 IPv4 出站 + IPv6-only 解析器 |
| `deploy/resolv-v6.conf` | 仅含 IPv6 nameserver 的解析器文件，覆盖挂载到 `/etc/resolv.conf` |
| `deploy/jp-v6.example.json` | 任务配置模板（地址与任务 ID 为占位符） |
| `acceptance/REPORT.md` | 脱敏实测报告（触发时间、请求、源地址、响应对照） |
| `acceptance/RUNBOOK.md` | 部署、验证、暂停、回滚操作手册 |
| `REVIEW.md` | 本轮核心代码审查记录与结论 |

## IP-Sentinel Google 纠偏

`trial/browser-maintenance/google_correction.cjs` 完整复刻
`hotyue/IP-Sentinel` 的 `core/mod_google.sh` v4.2.3（430 行），数据资产原样随包：
UA 池 4000 行、关键词 32 个池、地区 69 个 JSON。逐条对照见
[`docs/IP-SENTINEL-GOOGLE-CORRECTION.md`](../docs/IP-SENTINEL-GOOGLE-CORRECTION.md)，
受控用例见 `google_correction.test.cjs`（12/12）。

## 复现实验二进制

本分支的 `main.go` 等 Go 文件取自 `main`（v1.2.0）。本次实测的 `geoshield` 二进制
由候选源码包（v1.1.0 核心 + 浏览器模块）构建，二者在 `recovery report` /
`research-sample` 子命令上兼容。复现命令：

```sh
GOFLAGS=-trimpath go build -trimpath -o bin/geoshield-linux-amd64 .
```

## 边界

- 公开维护请求、独立地域探测、正式纠偏提交分别计数，本实验未提交任何纠偏表单。
- 外部 429 属站点响应，不代表程序未发出请求；"请求已发出"不等于"地域已恢复"。
- 长期地域恢复效果尚无对照数据。
