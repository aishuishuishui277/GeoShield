# Google 地域公开访问实验

`geoshield recovery public-activity --config /opt/geoshield-trial/config.json --db /var/lib/geoshield-trial/native.db --id TASK_ID` 对已有 JP 原生异常任务执行一轮，向标准输出写 JSON。沿用原生出口的源地址、接口、地址族和前后双回显；第一个回显与绑定不符时，结束本轮并保留失败记录。针对仅 IPv6 的主机，启动前须沿用其原生恢复单元的 IPv6 DNS 及 IPv4 禁出设置，手工验收同样在此隔离内执行。

公开访问与地域探测依次执行。公开访问选择五个固定目标：东京站的 Search 和 Maps 搜索、日本版 Google News、Google About、连通性检查。Maps 使用公开地点名称，News 使用日本版内容参数。每次 GET 间隔五秒，标识为 GeoShield，遇到 HTTP 429 或已识别的 Google 异常流量提示，结束该轮公开访问。记录首跳，包括重定向本身。随后单独运行配置中的 Variations 和 Music 观察以及最终回显。没有账号、模拟坐标、随机设备身份、共享 Cookie 或 Trust 白名单任务。

每项包含 UTC 时间、目标、已写请求标记、连接本地地址、状态码、有限响应的摘要、字节数及挑战提示。written_by_category 分别统计实际写入的 public_visit、observation 和 correction，本操作的 correction 始终是零。收到 429 时，该 GET 已发出，public_visit 会加一，逐项状态为 RATE_LIMITED，后续公开访问停止。判断服务端是否限流请查看 requests 中的 code、status 和 challenge_signal；systemd 执行成功表示本轮已结束并输出记录。网络错误和缺失回显保留在 requests 及 verified 字段。只读使用已有恢复数据库，公开访问成功不会设置 RECOVERED，也不会修改生产路由或业务出口。Google 是否据此更新长期地域需要另外的证据。

## 定时运行与停用

独立 systemd 模板为 examples/geoshield-public@.service 和 .timer。模板使用 /opt/geoshield-public/geoshield，须按本机配置调整路径。每个实例名为一个指定任务 ID。间隔 20 分钟，同一实例的 oneshot 在运行时 systemd 不会并发启动第二份。不要与同地址的旧养护程序重复长期运行。正式部署使用三个开机启用的 timer 实例。使用 UTC 日历时间，在每小时 00、20、40 分自动触发，间隔 1200 秒。开机或重载后等待下一个时刻，停机期间不补发。三条原生路径均已产生自动调用的真实请求记录。

在获许运行实验的机器安装单元时，先检查上一段的路径和任务授权。仅 IPv6 主机必须先将现有 IPv6 隔离 drop-in 复制到 geoshield-public@.service.d/（含私有 IPv6 resolv.conf、RestrictAddressFamilies、IPAddressDeny），核对其生效。重新加载单元后，可使用以下命令。暂停实验也可通过已有恢复 CLI 将该任务的实验 B 置为暂停。

~~~sh
systemctl enable --now "geoshield-public@${TASK_ID}.timer"
systemctl list-timers "geoshield-public@${TASK_ID}.timer"
journalctl --utc -u "geoshield-public@${TASK_ID}.service" -o cat
systemctl disable --now "geoshield-public@${TASK_ID}.timer"
systemctl stop "geoshield-public@${TASK_ID}.service"
~~~

恢复使用上述 enable --now 命令。卸载先 disable --now 所有已启用的本项目公开访问 timer，再停止对应的 service，移除仅供本实验的单元、drop-in 和专用二进制，执行 systemctl daemon-reload。原始台账、IP-Sentinel、代理及 DNS 均不需要修改。

部署到已有 GeoShield 节点时，将 Release 压缩包中的 geoshield 安装为 /opt/geoshield-public/geoshield（0755），两个同名模板安装至 /etc/systemd/system/。从 recovery report 的任务中选定异常地址及地址族，令 TASK_ID 等于该条任务 ID。IPv6 专用主机先完成上述隔离设置，再执行 systemctl daemon-reload 并启用实例。journalctl 加 --all -o cat 可读完整 JSON。首次回显失败或公网不匹配时，written_by_category 和 verified 反映当轮实际情况。

原 IP-Sentinel 与此模块的共同范围为定期公开访问和随后独立复查。GeoShield 使用自身客户端标识、固定公开地点及首跳响应记录，未迁移旧项目的 Trust、设备模拟、随机坐标、跨轮 Cookie 或旧项目自更新器。需要回滚时先停止对应 GeoShield 公开访问实例，再从本机私有备份恢复旧程序、专用单元及原有启用状态，避免双重维护。
