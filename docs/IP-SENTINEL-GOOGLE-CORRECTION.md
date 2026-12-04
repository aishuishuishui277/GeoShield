# IP-Sentinel Google 区域纠偏 — 完整复刻说明

来源：<https://github.com/hotyue/IP-Sentinel> `core/mod_google.sh`（v4.2.3，430 行）
复刻目标：GeoShield v1.2.0 `trial/browser-maintenance/google_correction.cjs`

本复刻保留 `mod_google.sh` 的全部决策与数据分支，只把传输层从 `curl` 换成
Playwright + GeoShield 既有的认证代理（原生地址/接口/地址族绑定不变）。

## 1. 逐条对照

| mod_google.sh | 行为 | 复刻位置 | 是否保留 |
|---|---|---|---|
| L40-52 | 载入 UA 池与 `kw_<REGION>.txt` 关键词池，空池终止 | `loadPools` / `loadKeywords` | 保留 |
| L54-58 | 关键词池为空直接退出 | `correction()` 抛 `关键词池为空，终止执行。` | 保留 |
| L61-66 | `offset=((RANDOM%(range*2))-range)/10000` 坐标抖动 | `jitter()` | 保留（同样式、同精度） |
| L70-89 | `cksum(IP)` 作种子，取 3 个 UA，再随机取 1 | `persona()`，POSIX `cksum` 自实现 | 保留（同 IP 同结果） |
| L88 | UA 池为空时的兜底 UA | `FALLBACK_UA` | 保留（逐字相同） |
| L92-104 | 平台推断 android/ios/macos/linux/windows | `platformOf()` | 保留（同判定顺序） |
| L107-111 | 坐标缺失/非法则终止 | `correction()` 抛 `区域坐标缺失或非法...` | 保留 |
| L114-115 | 270 单位基准抖动 | `jitter(base, 270)` | 保留 |
| L118 | 动作数 `5 + RANDOM%4` | `5 + floor(random*4)`（可用 `actions_min/max` 覆盖） | 保留 |
| L126-133 | Cookie 目录 + `google_<cksum(IP)>.txt` | `cookie_dir` + `google_${cksum}` | 保留（同命名） |
| L135-141 | 会话互斥（`flock -n`） | `execution.db` 排他锁 + 任务锁 | 等价（跨进程、崩溃自动释放） |
| L143-144 | 清理 14 天前的 Cookie | `readdirSync` + `mtimeMs` 判定 | 保留 |
| L149-171 | 出口族自适应与绑定，IPv6 时 `-6` | `family`/`source`/`interface` + `native_proxy.py` | 保留（GeoShield 统一绑定） |
| L159-160 | 绑定地址丢失时降级为默认路由 | —— | **不适用**：GeoShield 以 `expected_ip` 强校验，地址漂移直接失败而非静默降级 |
| L173-178 | 四类 Referer 池初始化 | `refs = {Search, News, Maps, EcoRoam, NetTest}` | 保留 |
| L181-184 | 每动作再抖动 ±1/10000 | 循环内 `jitter(base, 1)` | 保留 |
| L186-194 | 随机关键词 + `jq @uri` 编码 | `uriEncode()`（补 `!'()*`，与 jq 一致） | 保留 |
| L201-215 | Android 轮盘 25/55/85 + connectivitycheck | `pickAction('android')` | 保留（阈值逐字） |
| L216-230 | iOS/macOS 轮盘 30/65/90 + captive.apple.com | `pickAction('ios'|'macos')` | 保留 |
| L231-248 | 桌面轮盘 20/60/80 + 三选一生态池 | `pickAction('windows'|'linux')` + `eco[]` | 保留 |
| L250-257 | 按业务取对应 Referer | `refs[action.kind]` | 保留 |
| L259-266 | 70% 概率携带同业务 Referer，`-L` 跟随重定向 | `Math.floor(random*100) < 70` + `goto` | 保留 |
| L267-279 | curl 退出码→`ERR_DNS/ERR_CONN/ERR_TIMEOUT/ERR_TLS/ERR_RESET/ERR_n` | `mapError()` 映射 Chromium 错误串 | 保留（同分类） |
| L281-287 | 失败清空该业务 Referer | `refs[kind] = ''` | 保留 |
| L289-299 | 2xx/3xx 更新该业务 Referer | `code >= 200 && code < 400` | 保留 |
| L302-309 | 动作间 45-75 秒停留，最后一个不休眠 | `45 + floor(random*31)`，末轮跳过 | 保留 |
| L313-359 | JUMP 三核之一：`http://www.google.com/` Location→国家，含 `.google.cn`/`gl=CN` 判定与 17 项域名表 | `runProbes()` + `jumpCountry()` | 保留（同表、同兜底 `US`） |
| L361-371 | 探针剥离身份，固定桌面 UA，`extract_yt_gl` 正则 | `PROBE_UA` + `extractYtGl()` | 保留（同 UA、同正则集合） |
| L373-380 | YT Premium 区域嗅探，`www.google.cn` → CN | `runProbes()` premium 分支 | 保留 |
| L382-389 | YT Music 区域嗅探，同上 | `runProbes()` music 分支 | 保留 |
| L391-393 | 目标国别规整，UK→GB | `targetCc`，UK→GB | 保留 |
| L395-427 | 三核有效性计数、CN 判定、YT 主导仲裁、四类裁决文案 | `decideStatus()` | 保留（文案逐字，含 emoji） |

## 2. 数据资产（原样复制，未裁剪）

| 文件 | 数量 | 说明 |
|---|---|---|
| `ip-sentinel-data/user_agents.txt` | 4000 行 | 与上游同文件逐字节一致 |
| `ip-sentinel-data/keywords/kw_*.txt` | 32 个 | 全部地区关键词池 |
| `ip-sentinel-data/regions/**` | 69 个 JSON | 全部国家/州/城市坐标与语言参数 |

校验：`cksum` 自实现与系统 `cksum` 对 `""`、`abc`、`a`、`123456789` 的输出逐一致
（4294967295 / 1219131554 / 1220704766 / 930766865），保证同一 IP 得到与上游相同的 UA 三元组。

## 3. 传输层差异（唯一替换点）

| 上游 | 复刻 | 理由 |
|---|---|---|
| `curl --interface <IP> -6 -b/-c <cookiefile> -A <UA> -H Referer` | Playwright context（UA/locale/viewport/isMobile/storageState）+ GeoShield 认证代理 | GeoShield 的出口绑定与 IPv4 禁出已在 systemd 层强制，浏览器必须走同一代理 |
| Netscape Cookie 文件 | Playwright `storageState` JSON（仍命名 `google_<hash>.txt`，0600） | 同一持久化语义，格式随运行时而定 |
| `curl -m 15 -L` | `page.goto({ waitUntil:'domcontentloaded', timeout })` | 同样跟随重定向，超时默认 15 秒 |
| `curl -sI` 取 Location | `context.request.get(..., { maxRedirects: 0 })` | 同样读取原始 3xx 头 |

未引入上游没有的行为：没有随机点击、滚动、停留之外的额外动作，也没有 UA 轮换
（同一轮内 UA 固定，与上游一致）。

## 4. 配置映射（config.conf → JSON）

| config.conf | JSON 字段 |
|---|---|
| `REGION_CODE` | `region_code` |
| `REGION_NAME` / `BASE_LAT` / `BASE_LON` / `LANG_PARAMS` | 由 `regions/<CC>/<STATE>/<CITY>.json` 读取（`state_id` / `city_id` 选择） |
| `BIND_IP` / `IP_PREF` | `source` / `family` / `interface` |
| `PUBLIC_IP` | `public_ip`（用于 cksum 种子与日志） |
| `INSTALL_DIR/data` | `data_dir`（默认随模块） |
| `LOG_FILE` | `log_file` |
| `ENABLE_GOOGLE` | 是否挂到 job 的 `correction` 字段 |

## 5. 运行

```sh
# 只生成一轮计划（不发请求），用于核对 UA/坐标/动作序列
node google_correction.cjs plan /etc/geoshield-browser/google-correction-jp.json

# 真实执行（需 root 或有 CAP_NET_RAW 的专用账号；出口由 source/interface 绑定）
node google_correction.cjs run /etc/geoshield-browser/google-correction-jp.json
```

也可以挂到维护轮：在 `jp-v6.json` 的 job 里加

```json
"correction": { "region_code": "JP", "state_id": "Default", "city_id": "Tokyo",
  "data_dir": "/opt/geoshield-browser/ip-sentinel-data",
  "sleep_min": 45, "sleep_max": 75 }
```

`tick` 会在两个浏览组之后执行一轮纠偏，结果写入 `round.correction`；
若三核裁决为"送中"（`❌`），任务自动 `paused=1`。

## 6. 受控验证

`node --test google_correction.test.cjs`：**12/12 通过**（专用账号 + 真实 Chromium + 本地 fixture，
不产生公网请求），覆盖 cksum 向量、抖动区间、平台分支、轮盘阈值、JUMP 映射、GL 提取、
裁决四分支、IP 种子稳定性、地区数据加载、5-8 动作与 Referer 同域约束、validate 拒绝、
动作链（200/500/Referer 清空/状态码/Cookie 落盘）、tick 集成与送中暂停。

## 7. 当前未启用

线上 `jp-v6` 任务因 Google 429 处于暂停，纠偏一旦挂上会立即产生 5-8 次搜索/地图/新闻
请求与 3 次探针，属于"重复制造相同挑战"。因此本模块只交付源码与受控验证，
配置示例保留但未写入运行配置。
