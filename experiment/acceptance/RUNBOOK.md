# 操作手册 — 单条原生 IPv6 的浏览器维护实例

以下命令以 Debian 12 为目标，`<TASK>` 为任务实例名（本实验为 `jp-v6`），
`<NATIVE_V6>` 为现场核验的原生 IPv6，`<RECOVERY_TASK_ID>` 为既有恢复任务 ID。

## 0. 前置检查（先看现状再动手）

```sh
hostname; cat /etc/machine-id; uname -m; systemd-detect-virt
ip -6 -o addr show scope global
ip -6 route show default
curl -6 -s https://www.cloudflare.com/cdn-cgi/trace | egrep '^(ip|loc|colo)='
systemctl list-units --all 'geoshield*'; systemctl list-timers --all
```

判断标准：IPv6 必须是全局地址且默认路由在该接口；`loc=` 与预期部署地一致；
不得存在第二套已在跑的维护 timer（否则先停旧的再装新的）。

## 1. 专用账号与目录

```sh
useradd --system --no-create-home --shell /usr/sbin/nologin --home-dir /nonexistent geoshield-browser
install -d -m 0755 -o root -g root /opt/geoshield-browser
install -d -m 0750 -o root -g geoshield-browser /etc/geoshield-browser
install -d -m 0750 -o geoshield-browser -g geoshield-browser /var/lib/geoshield-browser
install -d -m 0750 -o geoshield-browser -g geoshield-browser /var/lib/geoshield-browser/native-db
```

模块由管理员持有：`chown -R root:root /opt/geoshield-browser && chmod -R go-w /opt/geoshield-browser`。

## 2. 运行时（不写入宿主 PATH）

```sh
# Node：优先 .tar.gz（xz 缺失时 .tar.xz 会失败），必须核对官方校验和
curl -fLO https://nodejs.org/dist/v24.22.3/node-v24.22.3-linux-x64.tar.gz
curl -fLO https://nodejs.org/dist/v24.22.3/SHASUMS256.txt
grep ' node-v24.22.3-linux-x64.tar.gz$' SHASUMS256.txt
sha256sum node-v24.22.3-linux-x64.tar.gz
mkdir -p /opt/geoshield-browser/node
tar -xzf node-v24.22.3-linux-x64.tar.gz -C /opt/geoshield-browser/node --strip-components=1

# Python 传输组件
apt-get install -y --no-install-recommends python3.11-venv
python3 -m venv /opt/geoshield-browser/venv
/opt/geoshield-browser/venv/bin/pip install -r /opt/geoshield-browser/requirements.txt

# Chromium：使用发行版包，保留正常沙箱，禁止 --no-sandbox
apt-get update && apt-get install -y --no-install-recommends chromium
chromium --version

# Playwright-core（锁定版本）
cd /opt/geoshield-browser && PATH=/opt/geoshield-browser/node/bin:$PATH npm ci --omit=dev --ignore-scripts
```

沙箱自检（必须以运行账号通过）：

```sh
runuser -u geoshield-browser -- env HOME=/var/lib/geoshield-browser/<TASK> \
  /opt/geoshield-browser/node/bin/node -e "
const {chromium}=require('/opt/geoshield-browser/node_modules/playwright-core');
(async()=>{const b=await chromium.launch({executablePath:'/usr/bin/chromium',headless:true,chromiumSandbox:true});
const p=await b.newPage();await p.goto('about:blank');await b.close();console.log('sandbox ok')})()"
```

## 3. 配置

```sh
# 原生配置与恢复库使用只读副本，不写生产库
cp <现有原生配置> /etc/geoshield-browser/native.json
cp <现有 native.db> /var/lib/geoshield-browser/native-db/native.db
chown root:geoshield-browser /etc/geoshield-browser/native.json && chmod 0640 /etc/geoshield-browser/native.json
chown geoshield-browser:geoshield-browser /var/lib/geoshield-browser/native-db/native.db && chmod 0640 /var/lib/geoshield-browser/native-db/native.db

# 任务配置（示例见 deploy/jp-v6.example.json），必须满足：
#   family=6、source/expected_ip=<NATIVE_V6>、interface=<接口>、dns=同族 IPv6 解析器
#   period_seconds>=1200、recovery_task=<RECOVERY_TASK_ID>
install -m 0640 -o root -g geoshield-browser deploy/jp-v6.example.json /etc/geoshield-browser/<TASK>.json

# IPv6-only 解析器与单元
install -m 0644 deploy/resolv-v6.conf /etc/geoshield-browser/resolv-v6.conf
install -m 0644 deploy/geoshield-browser@.service /etc/systemd/system/
install -m 0644 deploy/geoshield-browser@.timer  /etc/systemd/system/
install -d -m 0755 /etc/systemd/system/geoshield-browser@<TASK>.service.d
install -m 0644 deploy/ipv6-only.conf /etc/systemd/system/geoshield-browser@<TASK>.service.d/ipv6-only.conf
systemctl daemon-reload
systemd-analyze verify geoshield-browser@<TASK>.service geoshield-browser@<TASK>.timer
```

## 4. 单轮验证（抓包 + 计数，缺一不可）

```sh
E=/var/lib/geoshield-browser/evidence
# 按 uid 归因：先计数，再启动
iptables  -I OUTPUT 1 -m owner --uid-owner $(id -u geoshield-browser) -j ACCEPT
ip6tables -I OUTPUT 1 -m owner --uid-owner $(id -u geoshield-browser) -j ACCEPT
timeout 300 tcpdump -i <接口> -n -s 96 -w $E/round.pcap "ip6 and host <NATIVE_V6>" &
systemctl start geoshield-browser@<TASK>.service
runuser -u geoshield-browser -- /opt/geoshield-browser/node/bin/node \
  /opt/geoshield-browser/maintenance.cjs report /etc/geoshield-browser/<TASK>.json
iptables  -L OUTPUT -n -v --line-numbers | head -3
ip6tables -L OUTPUT -n -v --line-numbers | head -3
```

判断标准：

- IPv4 计数必须为 **0 包**；IPv6 计数为正。
- 轮次报告 `echo_before.observed` / `echo_after.observed` 必须等于 `<NATIVE_V6>`。
- 传输事件中 `dns` 与 `connection` 的 `family` 均为 6，`local` 首段为 `<NATIVE_V6>`，
  `resolver` 为配置的 IPv6 DNS。
- 若出现 401/403/429 或可见挑战：`blocked` 非空、该任务 `paused=1`、
  `post_probe=SKIPPED_PATH_REFUSED`。**不要 resume、不要换身份重试**。

## 5. 定时

```sh
systemctl enable --now geoshield-browser@<TASK>.timer
systemctl list-timers geoshield-browser@<TASK>.timer
journalctl -u geoshield-browser@<TASK>.service -o short-iso
```

每 20 分钟一次 `Starting … Finished`。任务处于 paused 时仍会记录触发，
但不会有 `rounds`（不向已拒绝的服务重复发包）。这是预期行为。

## 6. 暂停 / 恢复

```sh
runuser -u geoshield-browser -- /opt/geoshield-browser/node/bin/node \
  /opt/geoshield-browser/maintenance.cjs pause  /etc/geoshield-browser/<TASK>.json <TASK>
runuser -u geoshield-browser -- /opt/geoshield-browser/node/bin/node \
  /opt/geoshield-browser/maintenance.cjs resume /etc/geoshield-browser/<TASK>.json <TASK>
```

需要立即终止在跑的一轮：`systemctl stop geoshield-browser@<TASK>.service`。

## 7. 回滚

```sh
systemctl disable --now geoshield-browser@<TASK>.timer
systemctl stop geoshield-browser@<TASK>.service
rm -f /etc/systemd/system/geoshield-browser@.service /etc/systemd/system/geoshield-browser@.timer
rm -rf /etc/systemd/system/geoshield-browser@<TASK>.service.d
systemctl daemon-reload
ps aux | grep -E 'maintenance.cjs|native_proxy' | grep -v grep
```

再核对生产代理（3x-ui / Xray / cloudflared）监听与连接未变。状态目录
`/var/lib/geoshield-browser/<TASK>` 与 `/opt/geoshield-browser` 按需保留或删除。

## 8. 常见故障

| 现象 | 检查 |
|---|---|
| Chromium 启动失败 | 审计日志里的 `chromiumSandbox`；确认 `kernel.unprivileged_userns_clone=1`，不要加 `--no-sandbox` |
| 出现 IPv4 包 | 缺少 `ipv6-only.conf`；用 `-m owner --uid-owner` 计数按 uid 归因，不要只看整机抓包 |
| DNS 走 IPv4 | `resolv-v6.conf` 覆盖未生效；确认 drop-in 里 `BindReadOnlyPaths` 指向的文件存在且为 0644 |
| 每轮 429 | 站点挑战。按设计暂停该出口；记录后停止，不做绕过 |
| 触发了但没有 rounds | 任务 `paused=1`。属预期，不是故障 |
