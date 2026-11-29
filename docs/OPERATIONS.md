# 安装、日常操作及回滚

在专用 Linux 目录解包源码，把对应 Release 二进制放到 bin/geoshield-linux-amd64 或 bin/geoshield-linux-arm64 并 chmod 755。命令在源码根目录执行。systemd、Python 3 和 iproute2 为现场使用环境。文档中的 /private 是操作员的私有目录示例。

## 完整防护

1. 将 examples/trial-jp.json 复制到 /private/full.json。替换每个原生出口的 Interface、Source 和 ExpectedIP，核对目标国和主机标识。默认不包含跨机备用；受保护的产品在没有健康候选时会失败。
2. 使用 WARP 时准备 /var/lib/geoshield-trial/warp/（所有者 root，0700）。其中放置已授权的 warp-identity.json（0600）、warp/outlet.py 和适配当前架构的 usque 可执行文件（0700）。现场使用 usque v4.2.1，由上游单独分发。复用现有身份。安装器不注册身份。[usque 发行版](https://github.com/Diniboy1123/usque/releases/tag/v4.2.1)
3. 运行以下命令。完整扫描、活跃出口健康检测和恢复任务的周期分别在 Sandbox.Health 和 Recovery 中调整。有限重试不能保证获得另一个健康地址。Pool.Spare 是可选配置，默认现场没有开启主动获取新身份或地址。
~~~sh
sudo bin/geoshield-linux-$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/') validate /private/full.json
sudo python3 trial/manage.py install --config /private/full.json --entry --warp
sudo python3 /opt/geoshield-trial/manage.py enable
sudo python3 /opt/geoshield-trial/manage.py start
~~~

## 仅 IPv6 恢复

从 examples/trial-panstar.json 创建 /private/v6.json，填入真实原生 IPv6 源地址、接口和绑定公网地址。Outlets 只列该 IPv6，AuthorityOutlet 同名。启用 A（基线）、D（权威数据）；无手机入口、WARP 或 peer。通过宿主机现有 IPv6 路径先验证选用的 IPv6 DNS 可达。
~~~sh
sudo python3 trial/manage.py install --config /private/v6.json
sudo install -m 600 examples/recovery-v6-resolv.conf /var/lib/geoshield-trial/recovery-v6-resolv.conf
sudo install -D -m 644 examples/recovery-v6-systemd.conf /etc/systemd/system/geoshield-trial-recovery.service.d/70-geoshield-native6.conf
sudo systemctl daemon-reload
sudo systemctl enable --now geoshield-trial-recovery
~~~
该单元覆盖只对恢复进程生效，单独挂载 resolv.conf，强制 Go DNS，限定 AF_INET6、AF_UNIX、AF_NETLINK 并拒绝 IPv4。若单元已在运行，应用配置需 restart。检查服务主进程可见的 /proc/<PID>/root/etc/resolv.conf 和 systemctl show 的 RestrictAddressFamilies、IPAddressDeny。IPv6 连接或 DNS 失败时应保留失败记录。

## 客户端

| 客户端或节点 | 接入方法及证据 |
|---|---|
| Android FlClash | 手机独立 TLS 入口已真机验证。已导入的配置可继续使用，无须重新签发。保持规则模式，关闭局域网代理。 |
| FlClash 桌面、mihomo | 先用自己的 jp 管理 SSH 别名执行 python3 trial/connect.py entry --port 18760。复制 examples/clients/flclash.yaml，私下填写本地与远端口令；各自核心通过真实 HTTPS 测试。 |
| v2rayN、Xray | 同一 SSH 转发，使用 examples/clients/v2rayN-xray.json 独立运行。Xray 核心实测；GUI 导入及用户各自的订阅组合未全量验证。 |
| 原有 Reality、HY2、XHTTP/CDN | 现场现有 Xray 的业务出站为 freedom，未配置指向 GeoShield 的出站。沿用原节点及 YAML。CDN 入口本身不决定目标端所见地址。未逐个重做生产协议的端到端测试。 |

手机可选安装命令为 sudo sh trial/mobile-install.sh <本机原生IPv4>。需要 socat（OpenSSL 支持）和 openssl，TCP 28443 已能从客户端到达。用 sudo python3 trial/mobile-profile.py <本机原生IPv4> /private/GeoShield-JP-mobile.yaml 导出到新文件，私下传到手机，从 FlClash 导入、选中后移除传输副本。真实文件包含口令和客户端私钥，证书有效期 730 天。手机端同时验证固定的服务端证书，服务端要求客户端证书和 CONNECT 认证。

不同协议生产接入如确有需要，应单独备份生产配置、增加只匹配授权入站的 HTTPS 出站、验证 DNS 和新建连接、预留恢复原规则的窗口。发布版本没有自动执行这些变更。模板支持域名 TCP 443，拒绝 UDP；切换后应用可重试建立新连接。

## 观察、暂停与撤回

~~~sh
sudo python3 /opt/geoshield-trial/manage.py status
sudo journalctl -u geoshield-trial-recovery -n 30
sudo /opt/geoshield-trial/geoshield recovery report --config /opt/geoshield-trial/config.json --db /var/lib/geoshield-trial/native.db --json
~~~

下一轮正常调度为最近 round complete 加 Recovery.IntervalSeconds。重启也会运行一轮；最小观察间隔内的样本不重复累计稳定次数。数据库中 A 的 Bytes 不统计基线传输总流量，D 的 Bytes 按证据内容计算。

生成最新指定任务草稿可用 recovery prepare --id TASK --kind google --out /private/correction.txt 加上前述 --config 和 --db。prepare 会登记本地生成次数。仅在用户确实提交后才使用 recovery submitted --id TASK --date YYYY-MM-DD，并先查已有历史。RDAP 登记国家与机房物理位置是不同证据；缺少运营商确认时如实注明。[Google 官方纠偏入口](https://support.google.com/maps/workflow/9308722?hl=en)

- 手机紧急停止用 sudo systemctl disable --now geoshield-mobile；恢复用 enable --now。桌面可关闭 SSH 转发，选回原节点。暂停恢复角色用 sudo systemctl stop geoshield-trial-recovery，不涉及业务入口。只暂停一项任务可在 recovery pause 后指定 --id、--config、--db；恢复用 resume。
- 更新前保存完整配置、旧二进制和数据库的可用一致备份。已有 v0.6 入口可运行 sudo python3 trial/upgrade.py upgrade，回退用 rollback。已有早期窄范围 v1.0 使用 refresh-google，撤回用 rollback-google。两者均只适用于该工具支持的版本及备份；当前现场角色收敛的回退应恢复该变更前的配置。不要在仅恢复节点启用全部历史角色。
- 卸载手机入口用 sudo sh trial/mobile-install.sh uninstall。需要卸载恢复单元的 IPv6 私有覆盖时，先停止恢复，只移除自己安装的 70-geoshield-native6.conf 并 daemon-reload，再执行 sudo python3 /opt/geoshield-trial/manage.py uninstall。完整卸载会中断所有本项目角色。WARP 身份、数据库、备份和手机私有证书保留在受限目录。已有独立 peer 账号及授权应事先核对归属，保留其他管理员的授权。
