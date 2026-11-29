# GeoShield 周期性主动维护（v1.2.0）

`geoshield recovery maintain` 是 GeoShield 内置的 Go 洁净室主动维护模块（MIT 许可），用于在原生 IPv4 / IPv6 被误判地域期间，按 **20 分钟（1200 秒）** 周期自动通过严格绑定的原生出口发起区域公开活跃访问，并独立执行后置地域探测。

## 工作机制

1. **严格原生出口绑定（无回退泄露）**
   - 每轮先通过绑定了 `Source`、`Interface`、`Family` 的原生路径执行 `echo-before`；若本地源地址或公网回显与任务 IP 不符，直接中止本轮并记 `verified: false`，**绝不清空绑定或回退默认路由**。
   - 活动请求开启重定向跟随（默认最多 3 跳），每一跳同样强制走同一原生绑定路径，遇到 `accounts.google.com` 登录跳转自动停止。
2. **双模块加权调度与随机化**
   - 默认每 **20 分钟**一个时隙，配合 **0–180 秒随机抖动**和 **Linux `flock` 防重叠文件锁**，避免机械整点发包或并发碰撞。
   - 同时启用 Google 与 Trust 模块时，默认约 **70% 执行 Google 模块、30% 执行 Trust 模块**（可通过 `GoogleWeight` 或 `--module google|trust|auto` 调整）。
   - **Google 模块**：每轮随机发送 **5–8 次**公开 HTTP 访问，涵盖围绕配置部署城市中心（默认按目标国家自动预设，如 `JP` 为东京 `35.681236, 139.767125`）带随机经纬度偏移（默认 `±0.04°`）的 Google Maps 查询、多条当地语言 Google Search、当地 Google News、区域主页 / About 以及 `generate_204` 连通性检查，轮换常见移动/桌面浏览器 UA 与目标地区 `Accept-Language`。
   - **Trust 模块**：每轮从公开白名单网站中随机选 **3–6 个**独立站点发起普通 GET 访问，统计成功响应次数。
   - **限流熔断**：遇到 HTTP `429` 或异常流量提示（`unusual traffic` / `verify you are human`）时立即停止本轮剩余活跃请求，记录 `rate_limited: true` / `challenge_detected: true`。
3. **物理隔离的后置地域探测**
   - 活跃请求结束后，使用干净的独立探针头（不沿用活动 UA、不带跨轮 Cookie）执行配置中的 `variations-country`、`youtube-music`、`youtube-region` 探测及 `echo-after`，并在输出 JSON 的 `probe_summary` 中汇总 `target_matched` 结果。
   - 维护模块对恢复数据库只读，不与 `recovery run` 抢占 bbolt 写锁，也不会擅自覆盖生产路由或将任务强行置为 `RECOVERED`。

## 命令行用法

常驻 20 分钟守护进程（自动维护本节点所有未暂停、未恢复的异常原生任务）：

```sh
geoshield recovery maintain \
  --config /opt/geoshield-trial/config.json \
  --db /var/lib/geoshield-trial/native.db \
  --interval 1200 \
  --jitter 180
```

单轮执行（指定任务 ID、强制 Google 模块、立即执行）：

```sh
geoshield recovery maintain \
  --config /opt/geoshield-trial/config.json \
  --db /var/lib/geoshield-trial/native.db \
  --id TASK_ID \
  --module google \
  --once --no-jitter
```

## Systemd 部署与管理

仓库提供两种模板（可任选其一，不要与同地址的旧版维护脚本同时跑）：

1. **常驻守护服务**（推荐，一个服务自动管本机所有异常原生任务）：`examples/geoshield-maintain.service`
   ```sh
   install -m 0755 bin/geoshield-linux-amd64 /opt/geoshield/geoshield
   cp examples/geoshield-maintain.service /etc/systemd/system/
   systemctl daemon-reload
   systemctl enable --now geoshield-maintain.service
   journalctl --utc -u geoshield-maintain.service -o cat -f
   ```
2. **按任务拆分的 20 分钟 Timer**：`examples/geoshield-maintain@.service` + `examples/geoshield-maintain@.timer`（内置 `RandomizedDelaySec=120`）
   ```sh
   cp examples/geoshield-maintain@.service examples/geoshield-maintain@.timer /etc/systemd/system/
   systemctl daemon-reload
   systemctl enable --now "geoshield-maintain@${TASK_ID}.timer"
   ```

对于仅 IPv6 主机，请在对应 service 的 systemd drop-in 中保留原有的 IPv6 DNS、地址族限制与 IPv4 禁出规则。

## 暂停、恢复与边界说明

- 暂停单个任务的主动维护：`geoshield recovery pause --config ... --db ... --id TASK_ID --experiment B`
- 恢复：`geoshield recovery resume --config ... --db ... --id TASK_ID --experiment B`
- **边界说明**：本模块仅发送公开 HTTP 访问与独立探测，不涉及底层 GPS 遥测伪装、不绕过验证码、也不代表 Google 官方 IP 归属写入接口；长期运行能否缩短恢复时间取决于 Google 服务端算法。正式申诉请继续配合 `docs/GOOGLE-CORRECTION.md`。
