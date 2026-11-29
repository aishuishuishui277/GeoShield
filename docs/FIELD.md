# 脱敏现场摘要

2026-11-29，两台自有日本 Linux VPS。系统和备用路径的部署状态分开记录。

| 路径 | 绑定且核对的原生地址族 | 现场产品结果 |
|---|---|---|
| 主节点 | IPv4、IPv6，分别发起连接、核对来源及回显 | 两条路径的 Chrome Variations 返回 CN，YouTube Music 区域页面受限 |
| 恢复节点 | IPv6，恢复服务只使用 IPv6 DNS 和原生连接 | Variations 为 CN，Music 区域页面受限 |
| 恢复节点的正常参考路径 | IPv4，变更前后各一次独立验收 | 公网回显一致，Variations 为 JP，Music 页面可用，GitHub 返回 200；生产 IPv4 默认路由及服务 PID 保持一致 |

主节点的正式独立入口在本轮实测中将 Gemini 交给 WARP IPv6，将 GitHub 交给原生 IPv4。两个真实出口均完成过连接验证。使用相同配置的隔离控制器移除候选后，受保护的 Gemini CONNECT 返回 503，GitHub 仍从原生 IPv4 建连。正式 WARP 保持运行。正常节点的自动备用 peer、发送端 socket、SSH master 和重试定时器已停用。

早期真实 WARP 试验记录过双栈都受限，另一次则为 IPv4 的 Music 受限而 IPv6 可用。v0.6 当时启用跨机备用，在隔离故障中观察到 WARP 到备用 IPv4 为 80.3 秒，备用到 WARP IPv6 为 73.5 秒。故障发生在测试资源，实际请求经过选定出口；这些时间不构成长期 SLA。

域名库包含 840 条后缀、125 条精确和 2 条正则。Android FlClash 实机访问 Google Search 和 AI Studio 时，手机对加密入口的实际 CONNECT 显示 WARP IPv6；GitHub 显示原生 IPv4。Android 串行复验成功，首轮并发曾有超时。Gemini、AI Studio 各一次已登录生成来自用户现场证据；目标没有报告它看到的源 IP。

历次 DeepSeek Flash 独立审查覆盖传输、候选选择、恢复状态、部署及最终分流。受控测试、用户操作与自然恢复各自记录。至最终核查三条异常路径仍有产品级异常，官方提交记录为零；阶段交付没有验证长期恢复效果。
