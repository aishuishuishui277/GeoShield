# GeoShield

**v1.2.0** 内置了 Go 洁净室实现的 **20 分钟周期性主动维护引擎**（`geoshield recovery maintain`，MIT 许可）：支持常驻守护进程或 systemd 20 分钟定时器、Linux `flock` 防重叠锁、0–180 秒随机时隙抖动、严格原生 IPv4/IPv6 源地址绑定（失配立即中止，绝不回退默认路由）、70/30 加权 Google / Trust 公开活跃访问（含部署城市坐标随机偏移的 Maps 查询、本地 Search/News/204、重定向跟随、浏览器 UA 与区域语言轮换及 429/异常流量熔断），以及物理隔离的后置 Variations / YouTube Music / YouTube 地域探测。[主动维护配置与部署](docs/ACTIVE-MAINTENANCE.md) · [示例配置](examples/maintenance.json)

**v1.1.0** 保留原有独立的 `public-activity` 公开访问任务与独立申诉工作流。[公开访问实验说明](docs/PUBLIC-ACTIVITY.md) · [纠偏工作流](docs/GOOGLE-CORRECTION.md)

GeoShield 帮助 VPS 用户在 Google 产品把原生 IP 判断为错误地区时继续使用受影响的服务，同时按地址族跟踪原生 IP 的变化。v1.0.0 已在两台日本 Linux VPS 上运行，并用 Android FlClash 验证了独立入口。[English](README.en.md)

| 使用模式 | 适用场景 | 运行方式 |
|---|---|---|
| 完整防护 | 原生 IPv4、IPv6 的具体业务均出现地域限制 | Google 生态连接交给严格 JP 会话组；普通网站从 VPS 原生出口连接。WARP 或已授权的自有 VPS 可作为候选。 |
| 仅恢复 | 只有一个地址族出现异常，需要保留另一条生产路径 | 只配置异常原生地址、接口和地址族；权威查询也使用同一出口。无需代理入口、WARP 或跨机 peer。 |

完全正常的 VPS 可以继续使用原生网络。部署示例采用文档保留地址，需要替换为本机的接口及源地址。

## 工作方式

- 探测器分别绑定 IPv4、IPv6，核对实际公网回显，分别记录 Chrome Variations、YouTube Music 等产品证据、网络故障和业务操作结果。
- 独立 HTTPS CONNECT 入口先认证，再匹配随程序嵌入的 967 条 Google 生态规则。搜索、Gemini、AI Studio、YouTube、Gmail 等默认共享已验证的 JP 出口，支持精确主机例外。GitHub 等未匹配站点走服务器原生路径。
- 动态出口池预检候选、保持健康出口与会话组，验证通过后为新连接切换。支持有限候选维护、自有 VPS 备用和失败回滚。WARP 共享地址也可能发生地域异常、变化或重复；重连不能保证取得新 IP。全部候选失效且原生仍不合格时，受保护的新连接可能返回 503；已选出口拨号失败可能返回 502。
- 恢复进程根据原生公网 IP 建立独立任务，在 bbolt 中保存证据、提交记录与稳定观察窗口。支持生成 Google 官方纠偏草稿、核查 RDAP/Geofeed，并在产品复验及稳定条件满足后按策略回切。实际提交由用户完成。当前现场维护执行低频基线观察和权威数据核验。
- Linux 使用 systemd。桌面可通过 SSH 转发；手机可直连双向 TLS 专用入口，导入的文件包含客户端私钥和代理凭据，需私下管理。

## 实测结果与边界

两台日本 VPS 上观察到原生双栈和同一 WARP 不同地址族的产品结果可以不同。早期试验也出现 WARP 双栈均受限。开启自有 VPS 备用的 v0.6 受控实验中，两次重新建立业务连接分别耗时 80.3 秒与 73.5 秒。最终部署默认停用跨机备用，以保护正常 IPv4；历史切换结果有此配置前提。更多记录见[现场验收](docs/FIELD.md)。

用户分别完成过一次 Gemini Web 和 AI Studio 生成。AI Studio 曾要求额外设备验证，用户报告遇到异常流量提示，手机验证后成功。共享 WARP 出口可能遇到验证码或账号验证，无法由单次记录确定触发原因；GeoShield 不会自动绕过这些检查。

- 各产品独立判断地域。系统无法保证防止错误归类、恢复原生 IP，或缩短异常时间。尚无长期对照数据证明维护降低了发生率。
- 当前核心实测为带目标域名的 HTTPS/TCP 443。已建立的 TCP 连接可能需要重连。一般 UDP、QUIC、HTTP/3 和全机任意应用未完整验收；客户端模板拒绝 UDP。
- 原有生产 3x-ui、Reality、HY2 不会自动接入。Android 实机和桌面代理核心的证据分别记录。浏览器页面可达、账号生成和目标所见 IP 是不同证据。
- Linux AMD64 完成 VPS 实测。ARM64 已构建并通过 QEMU 启动验证，尚缺 ARM64 实机全面验收。

## 使用

从 Release 下载源码及对应架构的二进制，按 SHA256SUMS 核验，将二进制放入源码根目录下的 bin/。也可在 Linux 用 Go 1.26 或更高版本构建。

~~~sh
mkdir -p bin
go build -trimpath -o bin/geoshield-linux-$(go env GOARCH) .
bin/geoshield-linux-$(go env GOARCH) version
~~~

[安装、客户端与回滚](docs/OPERATIONS.md) · [示例配置](examples) · [Google 规则来源与更新](rules/README.md) · [MIT 许可证](LICENSE) · [第三方声明](licenses)
