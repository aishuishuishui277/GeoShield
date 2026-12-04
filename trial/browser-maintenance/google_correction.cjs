'use strict';
// Google 区域纠偏 — IP-Sentinel mod_google.sh 的完整复刻（Playwright 版）
//
// 对照来源: https://github.com/hotyue/IP-Sentinel  core/mod_google.sh (v4.2.3)
// 逐条保留: UA 哈希锚定、平台画像、LBS 抖动、动作轮盘、Referer 链、
//           45-75 秒停留、Cookie 持久化与 14 天清理、三核探测与裁决文案。
// 传输层改用 Playwright + 本模块原有认证代理，出口仍由 source/interface/family 绑定。

const fs = require('node:fs');
const path = require('node:path');
const net = require('node:net');
const { spawn } = require('node:child_process');
const { chromium, devices } = require('playwright-core');

const MODULE_NAME = 'Google';
// v4.2.3 修复 - 剥离探测身份：探针固定使用干净桌面 UA
const PROBE_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36';
const FALLBACK_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36';

// ----------------------------------------------------------
// POSIX cksum（与 bash `cksum` 一致，用于 IP 哈希锚定）
// ----------------------------------------------------------
const CKSUM_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i << 24;
    for (let k = 0; k < 8; k++) c = (c & 0x80000000) ? ((c << 1) ^ 0x04c11db7) : (c << 1);
    table[i] = c >>> 0;
  }
  return table;
})();

function cksum(value) {
  const buf = Buffer.isBuffer(value) ? value : Buffer.from(String(value), 'utf8');
  let crc = 0;
  for (const byte of buf) crc = (((crc << 8) ^ CKSUM_TABLE[((crc >>> 24) ^ byte) & 0xff]) >>> 0);
  for (let n = buf.length; n !== 0; n >>>= 8) {
    crc = (((crc << 8) ^ CKSUM_TABLE[((crc >>> 24) ^ (n & 0xff)) & 0xff]) >>> 0);
  }
  return (~crc) >>> 0;
}

// ----------------------------------------------------------
// jq @uri 等价编码（jq 会编码 !'()* ，encodeURIComponent 不会）
// ----------------------------------------------------------
function uriEncode(value) {
  return encodeURIComponent(String(value)).replace(/[!'()*]/g, c =>
    '%' + c.charCodeAt(0).toString(16).toUpperCase());
}

// ----------------------------------------------------------
// 数据装配
// ----------------------------------------------------------
function readLines(file) {
  return fs.readFileSync(file, 'utf8').split('\n').map(l => l.replace(/\r$/, '')).filter(l => l.trim().length > 0);
}

function loadPools(dataDir) {
  const uaFile = path.join(dataDir, 'user_agents.txt');
  const ua = readLines(uaFile);
  return { ua, keywords: {} };
}

function loadKeywords(dataDir, regionCode) {
  const file = path.join(dataDir, 'keywords', 'kw_' + regionCode + '.txt');
  return readLines(file);
}

function loadRegion(dataDir, countryId, stateId, cityId) {
  const base = path.join(dataDir, 'regions', countryId);
  const state = stateId || 'Default';
  const dir = path.join(base, state);
  if (!fs.existsSync(dir)) throw Error('region state directory missing: ' + countryId + '/' + state);
  const cities = fs.readdirSync(dir).filter(f => f.endsWith('.json'));
  if (!cities.length) throw Error('region city data missing: ' + countryId + '/' + state);
  const file = cityId ? path.join(dir, cityId + '.json') : path.join(dir, cities[0]);
  if (!fs.existsSync(file)) throw Error('region city missing: ' + file);
  const doc = JSON.parse(fs.readFileSync(file, 'utf8'));
  const g = doc.google_module || {};
  return {
    region_name: doc.region_name,
    base_lat: Number(g.base_lat),
    base_lon: Number(g.base_lon),
    lang_params: g.lang_params,
    valid_url_suffix: g.valid_url_suffix
  };
}

// ----------------------------------------------------------
// 身份画像
// ----------------------------------------------------------
function persona(uaPool, currentIp, random = Math.random) {
  if (!uaPool.length) return { ua: FALLBACK_UA, pool: [] };
  const seed = cksum(currentIp);
  const total = uaPool.length;
  const idx = [seed % total, (seed * 17) % total, (seed * 31) % total];
  const pool = idx.map(i => uaPool[i]);
  return { ua: pool[Math.floor(random() * 3) % 3], pool, seed };
}

function platformOf(ua) {
  if (ua.includes('Android')) return 'android';
  if (ua.includes('iPhone') || ua.includes('iPad')) return 'ios';
  if (ua.includes('Macintosh')) return 'macos';
  if (ua.includes('Linux')) return 'linux';
  return 'windows';
}

// ----------------------------------------------------------
// LBS 抖动：offset = ((RANDOM % (range*2)) - range) / 10000
// ----------------------------------------------------------
function jitter(base, range, random = Math.random) {
  const offset = ((Math.floor(random() * (range * 2)) - range) / 10000);
  return Number((base + offset).toFixed(10));
}

// ----------------------------------------------------------
// 平台级动作轮盘（阈值与 mod_google.sh 完全一致）
// ----------------------------------------------------------
function pickAction(platform, keyword, lat, lon, langParams, langAccept, random = Math.random) {
  const encoded = uriEncode(keyword);
  const dice = Math.floor(random() * 100);
  if (platform === 'android') {
    if (dice < 25) return { url: `https://www.google.com/search?q=${encoded}&${langParams}`, kind: 'Search' };
    if (dice < 55) return { url: `https://news.google.com/home?${langParams}`, kind: 'News' };
    if (dice < 85) return { url: `https://www.google.com/maps/search/${encoded}/@${lat},${lon},17z?${langParams}`, kind: 'Maps' };
    return { url: 'https://connectivitycheck.gstatic.com/generate_204', kind: 'NetTest' };
  }
  if (platform === 'ios' || platform === 'macos') {
    if (dice < 30) return { url: `https://www.google.com/search?q=${encoded}&${langParams}`, kind: 'Search' };
    if (dice < 65) return { url: `https://news.google.com/home?${langParams}`, kind: 'News' };
    if (dice < 90) return { url: `https://www.google.com/maps/search/${encoded}/@${lat},${lon},17z?${langParams}`, kind: 'Maps' };
    return { url: 'https://captive.apple.com/hotspot-detect.html', kind: 'NetTest' };
  }
  const eco = ['https://about.google/', 'https://safety.google/',
    `https://support.google.com/?hl=${(langAccept || '').split(',')[0]}`];
  if (dice < 20) return { url: `https://www.google.com/search?q=${encoded}&${langParams}`, kind: 'Search' };
  if (dice < 60) return { url: `https://news.google.com/home?${langParams}`, kind: 'News' };
  if (dice < 80) return { url: eco[Math.floor(random() * eco.length) % eco.length], kind: 'EcoRoam' };
  return { url: `https://www.google.com/maps/search/${encoded}/@${lat},${lon},17z?${langParams}`, kind: 'Maps' };
}

// ----------------------------------------------------------
// 三核裁决（文案与权重仲裁逐字保留）
// ----------------------------------------------------------
function jumpCountry(location) {
  if (!location) return 'US';
  const loc = String(location);
  if (loc.includes('.google.cn') || loc.includes('gl=CN')) return 'CN';
  const gl = /gl=([A-Za-z]{2})/.exec(loc);
  if (gl) return gl[1].toUpperCase();
  const domain = /google\.[a-z.]+/.exec(loc);
  const suffix = domain ? domain[0].replace('google.', '') : '';
  const table = {
    com: 'US', 'com.hk': 'HK', 'com.tw': 'TW', 'co.jp': 'JP', 'co.uk': 'GB', 'co.kr': 'KR',
    'co.in': 'IN', 'co.id': 'ID', 'co.th': 'TH', 'com.sg': 'SG', 'com.my': 'MY', 'com.au': 'AU',
    'com.br': 'BR', 'com.mx': 'MX', 'com.ar': 'AR', 'co.za': 'ZA', cn: 'CN', '': ''
  };
  if (Object.prototype.hasOwnProperty.call(table, suffix)) return table[suffix];
  const last = suffix.split('.').pop().toUpperCase();
  return last.length === 2 ? last : 'US';
}

function extractYtGl(html) {
  const m = /"(contentRegion|countryCode|INNERTUBE_CONTEXT_GL|GL)":"([A-Za-z]{2})"/.exec(html || '');
  return m ? m[2].toUpperCase() : '';
}

function decideStatus({ jumpGl, ytPrGl, ytMuGl, targetCc }) {
  let isCn = 0;
  let valid = 0;
  for (const v of [jumpGl, ytPrGl, ytMuGl]) {
    if (v) { valid++; if (v === 'CN') isCn = 1; }
  }
  if (valid === 0) return '🚨 探针失效 (三核全部熔断，可能遭严重风控拦截)';
  if (isCn === 1) return '❌ 严重高危！三核雷达判定 IP 已被中国大陆锁定 (送中)！';
  const match = (ytPrGl === targetCc || ytMuGl === targetCc) ? 1 : 0;
  if (match) {
    if (jumpGl && jumpGl !== targetCc) {
      return `✅ 目标区域达成 (YT主导成功, Jump副雷达漂移至 ${jumpGl}) | Prem: ${ytPrGl || '无'} | Music: ${ytMuGl || '无'}`;
    }
    return `✅ 目标区域达成 (Jump: ${jumpGl || '无'} | Prem: ${ytPrGl || '无'} | Music: ${ytMuGl || '无'})`;
  }
  return `⚠️ 区域发生漂移！目标 ${targetCc}，实际 (Jump: ${jumpGl || '无'} | Prem: ${ytPrGl || '无'} | Music: ${ytMuGl || '无'})`;
}

// ----------------------------------------------------------
// 日志（复刻 log() 的字段布局）
// ----------------------------------------------------------
function logger(logFile, regionCode) {
  return function log(level, message, version = '1.2.0') {
    const coreMsg = `[v${String(version).padEnd(5)}] [${String(level).padEnd(5)}] [${MODULE_NAME.padEnd(7)}] [${regionCode}] ${message}`;
    const line = `[${new Date().toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC')}] ${coreMsg}`;
    if (logFile) {
      fs.mkdirSync(path.dirname(logFile), { recursive: true });
      fs.appendFileSync(logFile, line + '\n');
    }
    return line;
  };
}

// ----------------------------------------------------------
// 传输：临时认证代理（与 maintenance.cjs 同一实现）
// ----------------------------------------------------------
async function nativeProxy(job, records, deps = {}) {
  const crypto = require('node:crypto');
  const password = crypto.randomBytes(24).toString('hex');
  const child = (deps.spawn || spawn)('python3', [path.join(__dirname, 'native_proxy.py')], { stdio: ['pipe', 'pipe', 'pipe'] });
  child.stdin.end(JSON.stringify({ family: job.family, source: job.source, interface: job.interface, dns: job.dns, password }) + '\n');
  let buffer = '';
  let errorText = '';
  child.stderr.on('data', data => { errorText += data; });
  const stop = () => child.kill('SIGTERM');
  const ready = new Promise((resolve, reject) => {
    child.on('error', reject);
    child.on('exit', code => reject(Error(`native proxy exited ${code}: ${errorText}`)));
    child.stdout.on('data', data => {
      buffer += data;
      let end;
      while ((end = buffer.indexOf('\n')) >= 0) {
        const row = JSON.parse(buffer.slice(0, end)); buffer = buffer.slice(end + 1);
        if (row.kind === 'ready') resolve(row.server);
        else records.push(row);
      }
    });
  });
  const timeout = setTimeout(stop, 10000);
  try {
    return { proxy: { server: await ready, username: 'geo', password }, stop };
  } catch (error) { stop(); throw error; } finally { clearTimeout(timeout); }
}

// ----------------------------------------------------------
// 单动作执行（curl -m 15 -L 语义）
// ----------------------------------------------------------
const ERROR_MAP = [
  [/ERR_NAME_NOT_RESOLVED|ERR_NAME_RESOLUTION_FAILED/i, 'ERR_DNS'],
  [/ERR_SSL|ERR_CERT/i, 'ERR_TLS'],
  [/ERR_CONNECTION_RESET|ERR_CONNECTION_CLOSED|ERR_EMPTY_RESPONSE/i, 'ERR_RESET'],
  [/Timeout|ERR_TIMED_OUT/i, 'ERR_TIMEOUT'],
  [/ERR_CONNECTION|ERR_ADDRESS|ERR_INTERNET/i, 'ERR_CONN']
];

function mapError(message) {
  for (const [re, code] of ERROR_MAP) if (re.test(message || '')) return code;
  return 'ERR_UNKNOWN';
}

async function runAction(page, action, referer, timeoutMs) {
  const options = { waitUntil: 'domcontentloaded', timeout: timeoutMs };
  if (referer) options.referer = referer;
  try {
    const response = await page.goto(action.url, options);
    return { code: response ? response.status() : 0, final_url: page.url() };
  } catch (error) {
    return { code: mapError(error.message), error: error.message };
  }
}

// ----------------------------------------------------------
// 三核探测（JUMP / Premium / Music）
// ----------------------------------------------------------
async function runProbes(context, cfg) {
  const detail = {};
  const timeout = cfg.probe_timeout_ms || 12000;
  let jumpGl = '';
  try {
    const res = await context.request.get('http://www.google.com/', {
      maxRedirects: 0, timeout: cfg.jump_timeout_ms || 10000, headers: { 'User-Agent': PROBE_UA }
    });
    jumpGl = jumpCountry(res.headers().location);
    detail.jump_status = res.status();
    detail.jump_location = res.headers().location || '';
  } catch (error) { detail.jump_error = error.message; }
  let ytPrGl = '';
  try {
    const res = await context.request.get('https://www.youtube.com/premium', {
      timeout, headers: { 'User-Agent': PROBE_UA }
    });
    const html = await res.text();
    ytPrGl = html.includes('www.google.cn') ? 'CN' : extractYtGl(html);
    detail.premium_status = res.status();
  } catch (error) { detail.premium_error = error.message; }
  let ytMuGl = '';
  try {
    const res = await context.request.get('https://music.youtube.com/', {
      timeout, headers: { 'User-Agent': PROBE_UA }
    });
    const html = await res.text();
    ytMuGl = html.includes('www.google.cn') ? 'CN' : extractYtGl(html);
    detail.music_status = res.status();
  } catch (error) { detail.music_error = error.message; }
  return { jumpGl, ytPrGl, ytMuGl, detail };
}

// ----------------------------------------------------------
// 主流程
// ----------------------------------------------------------
async function correction(options, deps = {}) {
  const random = deps.random || Math.random;
  const cfg = options || {};
  const dataDir = cfg.data_dir || path.join(__dirname, 'ip-sentinel-data');
  const region = loadRegion(dataDir, cfg.region_code, cfg.state_id, cfg.city_id);
  const keywords = loadKeywords(dataDir, cfg.region_code);
  if (!keywords.length) throw Error('关键词池为空，终止执行。');
  const uaPool = loadPools(dataDir).ua;
  if (!uaPool.length) throw Error('热数据缺失，请检查 data 目录。放弃本次执行。');

  const currentIp = cfg.public_ip || cfg.source;
  const { ua: sessionUa, pool: uaPoolThree, seed } = persona(uaPool, currentIp, random);
  const platform = platformOf(sessionUa);

  if (!Number.isFinite(region.base_lat) || !Number.isFinite(region.base_lon)) {
    throw Error('区域坐标缺失或非法，拒绝执行本轮会话。');
  }
  const baseLat = jitter(region.base_lat, 270, random);
  const baseLon = jitter(region.base_lon, 270, random);
  const totalActions = cfg.actions_min !== undefined
    ? cfg.actions_min + Math.floor(random() * ((cfg.actions_max ?? cfg.actions_min) - cfg.actions_min + 1))
    : 5 + Math.floor(random() * 4);
  const langParams = region.lang_params;
  const langAccept = cfg.lang_accept || '';

  const log = logger(cfg.log_file, cfg.region_code);
  const trace = [];
  const emit = line => { trace.push(line); if (deps.onLog) deps.onLog(line); };

  emit(log('START', `========== 唤醒网络模拟器 [区域: ${region.region_name}] ==========`));
  emit(log('INFO', `当前出网 IP: ${currentIp}`));
  emit(log('INFO', `设备指纹锁定: ${sessionUa.slice(0, 45)}...`));
  emit(log('INFO', `平台推断: [${platform}] `));
  emit(log('INFO', `虚拟驻留坐标: ${baseLat}, ${baseLon}`));

  const cookieDir = cfg.cookie_dir || path.join(cfg.state_dir || '.', 'cookies');
  fs.mkdirSync(cookieDir, { recursive: true, mode: 0o700 });
  const nodeHash = cksum(currentIp);
  const cookieFile = path.join(cookieDir, `google_${nodeHash}.txt`);
  // 定期清理超过 14 天的废弃 Cookie
  for (const name of fs.readdirSync(cookieDir)) {
    if (!/^google_.*\.txt$/.test(name)) continue;
    const full = path.join(cookieDir, name);
    const st = fs.statSync(full);
    if (Date.now() - st.mtimeMs > 14 * 24 * 3600 * 1000) fs.rmSync(full, { force: true });
  }
  emit(log('INFO', `Cookie 身份库已挂载: ${cookieFile}`));

  const plan = { platform, ua: sessionUa, ua_pool: uaPoolThree, seed, base: [baseLat, baseLon],
    total_actions: totalActions, actions: [], region: region.region_name, language: langParams };

  // 预览模式：只产出本轮计划，不发请求
  if (cfg.dry_run || deps.dryRun) {
    const refs = { Search: '', News: '', Maps: '', EcoRoam: '' };
    for (let i = 1; i <= totalActions; i++) {
      const lat = jitter(baseLat, 1, random);
      const lon = jitter(baseLon, 1, random);
      const keyword = keywords[Math.floor(random() * keywords.length) % keywords.length];
      const action = pickAction(platform, keyword, lat, lon, langParams, langAccept, random);
      const withRef = refs[action.kind] && Math.floor(random() * 100) < 70;
      plan.actions.push({ index: i, kind: action.kind, url: action.url, keyword, lat, lon,
        referer: withRef ? refs[action.kind] : null });
      refs[action.kind] = action.url;
    }
    return { plan, trace };
  }

  // 传输与浏览器
  const records = [];
  let transport;
  let browser;
  const started = new Date().toISOString();
  const result = plan;
  result.actions = [];
  result.probes = {};
  result.counts = { ok: 0, failed: 0, referer: 0 };
  try {
    if (deps.proxy) transport = { proxy: deps.proxy, stop: () => {} };
    else transport = await (deps.nativeProxy || nativeProxy)({
      family: cfg.family, source: cfg.source, interface: cfg.interface, dns: cfg.dns
    }, records, deps);

    const session = fs.existsSync(cookieFile) ? cookieFile : undefined;
    const executablePath = cfg.chromium || '/usr/bin/chromium';
    const launchOptions = {
      executablePath,
      headless: cfg.headless !== false,
      chromiumSandbox: process.platform === 'linux',
      proxy: transport.proxy,
      args: ['--disable-quic', '--proxy-bypass-list=<-loopback>', '--force-webrtc-ip-handling-policy=disable_non_proxied_udp']
    };
    browser = deps.launch ? await deps.launch(launchOptions) : await chromium.launch(launchOptions);
    const mobile = platform === 'android' || platform === 'ios';
    const context = await browser.newContext({
      userAgent: sessionUa,
      locale: (langParams.match(/hl=([a-zA-Z-]+)/) || [null, 'en-US'])[1],
      timezoneId: cfg.timezone || 'Asia/Tokyo',
      viewport: cfg.viewport || (mobile ? { width: 412, height: 915 } : { width: 1280, height: 800 }),
      isMobile: mobile,
      hasTouch: mobile,
      storageState: session,
      serviceWorkers: 'block',
      acceptDownloads: false
    });
    const page = await context.newPage();
    page.setDefaultTimeout(cfg.action_timeout_ms || 15000);
    if (deps.setup) await deps.setup(context);
    const refs = { Search: '', News: '', Maps: '', EcoRoam: '', NetTest: '' };

    for (let i = 1; i <= totalActions; i++) {
      const lat = jitter(baseLat, 1, random);
      const lon = jitter(baseLon, 1, random);
      const keyword = keywords[Math.floor(random() * keywords.length) % keywords.length];
      const action = pickAction(platform, keyword, lat, lon, langParams, langAccept, random);
      const ctxRef = refs[action.kind] || '';
      const useRef = ctxRef && Math.floor(random() * 100) < 70;
      const at = new Date().toISOString();
      const out = await runAction(page, action, useRef ? ctxRef : null, cfg.action_timeout_ms || 15000);
      const row = { index: i, total: totalActions, at, kind: action.kind, url: action.url,
        keyword, lat, lon, referer: useRef ? ctxRef : null, code: out.code };
      if (out.error) row.error = out.error;
      if (typeof out.code === 'number' && out.code >= 200 && out.code < 400) {
        refs[action.kind] = action.url;
        result.counts.ok++;
        emit(log('EXEC', `动作[${i}/${totalActions}]完成 | HTTP状态: ${out.code} | 抖动坐标: ${lat}, ${lon}`));
      } else {
        refs[action.kind] = '';
        result.counts.failed++;
        emit(log('WARN', `动作[${i}/${totalActions}]异常 | 底层错误: ${out.code} | 抖动坐标: ${lat}, ${lon}`));
      }
      if (row.referer) result.counts.referer++;
      result.actions.push(row);
      if (i < totalActions) {
        const sleepSeconds = cfg.sleep_min !== undefined
          ? cfg.sleep_min + Math.floor(random() * (cfg.sleep_max - cfg.sleep_min + 1))
          : 45 + Math.floor(random() * 31);
        row.sleep_seconds = sleepSeconds;
        emit(log('WAIT', `阅读当前页面内容，模拟停留 ${sleepSeconds} 秒...`));
        if (!deps.skipSleep) await new Promise(r => setTimeout(r, sleepSeconds * 1000));
      }
    }

    // 三核探测
    emit(log('INFO', '启动三核交叉验证 (URL跳转 + YT Premium + YT Music) 穿透获取 GeoIP...'));
    const probeOut = await (deps.probe || runProbes)(context, cfg);
    const jumpGl = probeOut.jumpGl || '';
    const ytPrGl = probeOut.ytPrGl || '';
    const ytMuGl = probeOut.ytMuGl || '';
    Object.assign(result.probes, probeOut.detail || {});

    let targetCc = String(cfg.region_code).split('-')[0];
    if (targetCc === 'UK') targetCc = 'GB';
    result.probes.jump_gl = jumpGl;
    result.probes.premium_gl = ytPrGl;
    result.probes.music_gl = ytMuGl;
    result.target_cc = targetCc;
    result.status = decideStatus({ jumpGl, ytPrGl, ytMuGl, targetCc });
    emit(log('SCORE', `自检结论: ${result.status}`));

    await context.storageState({ path: cookieFile + '.tmp' });
    fs.chmodSync(cookieFile + '.tmp', 0o600);
    fs.renameSync(cookieFile + '.tmp', cookieFile);
    await context.close().catch(() => {});
  } catch (error) {
    result.error = error.message;
    emit(log('ERROR', error.message));
  } finally {
    await browser?.close().catch(() => {});
    transport?.stop();
  }
  result.started = started;
  result.finished = new Date().toISOString();
  result.cookie_file = cookieFile;
  result.transport = records;
  emit(log('END', '========== 会话结束，释放进程 =========='));
  return { plan: result, trace };
}

async function main() {
  const [action, configFile] = process.argv.slice(2);
  if (!['run', 'plan'].includes(action) || !configFile) {
    console.error('use: node google_correction.cjs run|plan CONFIG.json');
    process.exitCode = 2; return;
  }
  const cfg = JSON.parse(fs.readFileSync(configFile, 'utf8'));
  if (action === 'plan') cfg.dry_run = true;
  const out = await correction(cfg);
  console.log(JSON.stringify(out.plan, null, 2));
}

module.exports = { correction, runProbes, cksum, uriEncode, loadPools, loadKeywords, loadRegion,
  persona, platformOf, jitter, pickAction, jumpCountry, extractYtGl, decideStatus, mapError,
  nativeProxy, PROBE_UA };

if (require.main === module) main().catch(error => { console.error(error.stack); process.exitCode = 1; });
