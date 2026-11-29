# Google IP 纠错工作流

每个恢复任务对应一个实际原生地址。调度器每 1200 秒检查一次。先匹配本机、接口、源地址和地址族，再验证公网回显，读取 Variations 和 YouTube Music。两端回显相同能支持原生路径归因。Google 表单允许填入一个地址，Google 没有在本次确认页返回提交者来源 IP。获授权管理的前缀只用于本地限定任务范围，每次只提交其中一个经实测异常的单地址。

### 实际发送

走 Google 官方交互表单。填入 Japan 及单一原生地址，核对两项字段，触发 Continue。只有页面明确返回 Report submitted 才记 FORM_SUBMITTED。提交序列在点击前持久化。点击后超时或崩溃需要对账；不会自动重发。可确认点击前失败的任务最多尝试两次。受理编号与地域变化需另有证据。运营商工单由用户自行处理。[Google 官方表单](https://support.google.com/maps/workflow/9308722?hl=en)

**服务器可全程免登录运行。** 默认执行原生复查、现有申诉去重及台账记录。有合格新任务时可使用无账号浏览器检查表单；实测 Google 的匿名入口要求先 Sign in，IP 输入框尚未出现。此时记录 AUTH_REQUIRED，后续普通轮次只跟踪。用户可在自己已有会话的电脑完成该单的官方交互。无需在 VPS 保存账号。Google 如更改表单，先以一次只读 check 确认当前字段与页面；不能用网页加载或匿名 HTTP 200 作为提交回执。

### 调度和部署

复制 `trial/google_workflow.py`、`trial/google_form.py`、`trial/research.py` 和当前 Linux 二进制到 `/opt/geoshield-research/official/`，二进制名为 `geoshield`。示例配置为 `examples/google-correction.json`，用已有异常恢复任务的真实授权地址替换文档地址。继续使用同一台账以保留已提交记录。配置和数据库只给服务管理者读写。查阅实验结果前备份旧台账和单元。已知由人工提交的地址先用 research reported 登记。[台账用法](RESEARCH.md)

如需启用，安装示例 service 和 timer 到 /etc/systemd/system/，保留同名文件的备份。IPv6 专用机先把现有恢复单元的 IPv6 DNS 绑定、RestrictAddressFamilies 和 IPv4 禁出设置一并应用到 google-correction.service，再用 systemctl cat 检查有效设置。手动出网检查也须遵守该隔离。避免为相同任务同时开启旧研究用的周期采样。

~~~sh
systemctl daemon-reload
systemctl start google-correction.timer
systemctl list-timers google-correction.timer
journalctl -u google-correction.service --utc
python3 /opt/geoshield-research/official/google_workflow.py report --settings /var/lib/geoshield-research/google-settings.json
~~~

长期启用可执行 `systemctl enable google-correction.timer`。暂停或回滚用 `systemctl disable --now google-correction.timer`，等待正在执行的一轮结束；需要紧急停止时再停止该专用 service。恢复原单元和程序文件后执行 daemon-reload，保留台账供核对中断的发送。已有代理、WARP 和原生恢复服务独立运行。

### 浏览器与记录

仅运行观察模式时使用 Python 标准库。可选匿名表单适配器需要运行在专用非 root 用户下的 Chromium/Chrome、Playwright 和正常浏览器沙箱。只读测试为 `python3 google_form.py check --executable /usr/bin/chromium`。不指定 profile 时每次建立空会话。要将适配器接入调度，配置 browser_command 为本机既有隔离执行器及参数的数组；执行器从标准输入读取任务并调用 google_form.py submit，标准输出返回 JSON。直接在已配置非特权浏览器环境中运行调度器时也可用 anonymous_form 与 browser_executable。默认配置不启用浏览器。服务器无账号时不能承诺无人值守首单成功。

在已有登录的桌面处理一条新任务时，先用 google_workflow.py claim --settings 配置路径 --task 任务ID 预留发送，在官方表单确认确切地址、国家及回执，再用 finish --settings 配置路径 --token 预留标识 从标准输入读取实际证据 JSON。form、address、country 对应预留任务；outcome、observed_text 和 confirmation 记录真实页面结果。未能核实发送结果就保留原记录待核对。源站确认文本不包含工单号时留空。台账、浏览器资料、带真实地址的表单证据不公开。
