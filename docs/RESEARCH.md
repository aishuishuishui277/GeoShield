# GeoShield v1.1 原生研究与纠偏台账

Linux 管理员可在 v1.0 独立运行的恢复服务旁使用 v1.1 工具。将对应架构的二进制安装为 /opt/geoshield-research/geoshield，将 trial/research.py 安装在同目录。两者限管理员修改。沿用本机私有配置及原生恢复数据库，研究数据另存于权限受限的 SQLite。保留生产服务和已有 WARP 身份。数据包括公网地址、产品证据和支持回复，备份与导出按私有材料处理。

~~~bash
research() {
  python3 /opt/geoshield-research/research.py "$1" \
    --config /opt/geoshield-trial/config.json \
    --native-db /var/lib/geoshield-trial/native.db \
    --binary /opt/geoshield-research/geoshield \
    --ledger /var/lib/geoshield-research/research.db "${@:2}"
}
# 在本机列出现有任务
/opt/geoshield-research/geoshield recovery status --config /opt/geoshield-trial/config.json --db /var/lib/geoshield-trial/native.db
# TASK 设为对应原生地址的现有异常任务 ID
research schedule --task "$TASK" --period 21600
research tick
research report
research pause --task "$TASK"
~~~

周期单位为秒，1200、3600、21600 分别对应 20 分钟、1 小时和 6 小时。每次 tick 只处理已到期任务；SQLite 保存占用的时隙，操作系统文件锁串行处理同一台账。中断会留下一条未完成的轮次。暂停影响下次调度，正在执行的单次网络操作有超时上限。低频实验默认由管理员按需启用；独立计时器每分钟检查到期时间。根据需要将 examples/research.service 和 examples/research.timer 分别安装为 geoshield-research.service 和 geoshield-research.timer。在 IPv6 专用机器上**先**将 examples/research-ipv6-only.conf 安装到 geoshield-research.service.d/ 并检查私有 IPv6 resolv.conf 存在，沿用生产恢复单元的相同隔离；手动 tick 或 handoff 也必须位于该隔离环境。只有管理员决定长期运行时才 enable --now 该 timer。停止用 systemctl disable --now geoshield-research.timer，正在运行的样本可停止专用 oneshot 单元。保留台账即可回读历史；撤销工具无需更换生产服务程序。

每个样本校验 native/direct、地址族、源地址、接口和首次回显，随后访问配置中公开的 Variations 与 Music，结束时复核实际 IP 与 WARP off。双回显不能证明第三方目标看到哪一个 IP。独立研究结果不会直接设置恢复、触发回切或重启出口。报告按目标记录尝试、已写 HTTP 请求、403、429、挑战文本特征、错误和读取的响应体字节。挑战识别只覆盖已定义的文本；无法得出完整验证码率。传输层重发、TLS 和网络总流量没有计入。score 记录同渠道同口径数据，score-note 保存不可配对的口述线索。

~~~bash
research score-note --provider IPLark --note "Prior reading reported without date or address family"
# ADDR、STAMP、VALUE 使用同一次实际测量，STAMP 带时区，VERSION 采用当次可查版号或标识版本未知
research score --provider IPLark --metric quality --direction higher_better --version "$VERSION" --ip "$ADDR" --at "$STAMP" --value "$VALUE" --source "$EVIDENCE"
research reported --task "$TASK" --channel google --note "Previously submitted by operator; no receipt available"
# 尚未提交的地址方可发起 handoff
research handoff --task "$TASK" --channel google
research receipt --task "$TASK" --channel google --note "Operator checked confirmation" --file /private/confirmation
research reply --task "$TASK" --channel akile --note "Provider response" --file /private/provider-response
research history --task "$TASK"
~~~

Google 的官方表单需要由操作员登录并完成交互。根据入口显示核对异常原生 IP 和期望国家，必要时在表单支持的地址字段填入对应地址。如果入口只识别浏览器当前 IP，应先验证该次 Google 连接确实使用任务绑定的原生出口；默认经 WARP 的 Google 浏览器会话不合适。表单允许的字段由实时页面决定。留存回执或提交后确认页，记录实际时间。同一旧申请只跟踪产品变化。Google 不保证单独回复。[Google 官方入口](https://support.google.com/maps/workflow/9308722?hl=en)

服务商工单中可请求核对前缀、部署国家、可发布的 Geofeed，并附产品证据。没有服务商证明时，明确记录尚待确认。Akile 的工单需已有账户权限；Panstar 的支持入口需选择相应云服务器。现有两台 SSH 权限不能替代客户中心的工单授权。已提交的跨地址族工单在两条任务上关联同一事实。操作员可保存实际回执或后续回复的私有文件，台账记录其名称、摘要和说明。[Akile 工单](https://akile.io/console/workticket) · [Akile API 文档](https://api.akile.io/swagger/ui/index.html) · [Panstar 工单](https://panstar.ai/console/support/create)

具备专门写权限的服务商可在 handoff 后通过 submit --channel akile 或 panstar --adapter /private/authorized-ticket-client 调用本地授权适配器。适配器从 stdin 接收 JSON 材料，只有实际服务端受理才可在 stdout 返回 {"status":"accepted","ticket_id":"...","receipt":"..."}。明确未发出可返回 {"status":"not_sent","reason":"..."}，仅允许再显式执行一次。超时、非法返回、未收到回执或发送时崩溃都需要人工对账。此版本不附带供应商写凭据，真实服务商写接口未验收；适配器本身的真实性与网络边界由其操作者验证。Google 发送适配器使用官方可见表单。匿名登录门槛及已验证的发送方式见[Google 纠错工作流](GOOGLE-CORRECTION.md)。上传 Geofeed 由地址资源管理方完成。[RFC 8805](https://www.rfc-editor.org/rfc/rfc8805) · [RFC 9632](https://www.rfc-editor.org/rfc/rfc9632)
