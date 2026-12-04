'use strict';
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const net = require('node:net');
const { spawn, execFile } = require('node:child_process');
const { promisify } = require('node:util');
const { DatabaseSync } = require('node:sqlite');
const { chromium, devices } = require('playwright-core');
const exec = promisify(execFile);
const stamp = () => new Date().toISOString();

// IP-Sentinel Google 区域纠偏（可选模块，仅在 job.correction 存在时加载）
let correctionModule = null;
function correctionEngine() {
  if (!correctionModule) correctionModule = require('./google_correction.cjs');
  return correctionModule;
}

function database(root) {
  fs.mkdirSync(root, { recursive: true, mode: 0o700 });
  const db = new DatabaseSync(path.join(root, 'maintenance.db'));
  db.exec(`PRAGMA busy_timeout=2000;
    CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY, paused INTEGER DEFAULT 0, last REAL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS rounds(id INTEGER PRIMARY KEY, task TEXT, started TEXT, finished TEXT, data TEXT);`);
  return db;
}

function lock(root) {
  const db = new DatabaseSync(path.join(root, 'execution.db'));
  try { db.exec('BEGIN IMMEDIATE'); } catch (error) {
    db.close();
    if (error.errcode === 5 || error.code === 'ERR_SQLITE_ERROR' && /locked/.test(error.message)) return null;
    throw error;
  }
  return () => { db.exec('ROLLBACK'); db.close(); };
}

function validate(job) {
  if (!/^[a-zA-Z0-9_-]+$/.test(job.id)) throw Error('task id must be a file-safe name');
  if (![4, 6].includes(job.family) || net.isIP(job.source) !== job.family || net.isIP(job.expected_ip) !== job.family) {
    throw Error('source and expected_ip must match the configured family');
  }
  if (!job.interface || !job.recovery_task) throw Error('native interface and recovery_task required');
  if (net.isIP(job.dns) !== job.family) throw Error('DNS resolver must use the native address family');
  if (!(job.period_seconds >= 1200)) throw Error('public maintenance period must be at least 1200 seconds');
  webURL(job.echo_before); webURL(job.echo_after);
  for (const group of job.groups) {
    if (!['google_region', 'trust_observation'].includes(group.name)) throw Error('unknown maintenance group');
    for (const step of group.steps) {
      if (!['navigate', 'search', 'maps', 'click', 'scroll', 'read', 'viewport'].includes(step.action)) throw Error('unknown browser action');
      if (step.action === 'navigate') webURL(step.url);
      if (step.action === 'maps') mapCenter(step, () => 0);
      if (step.referer) webURL(step.referer);
      if (step.action === 'read' && !(step.seconds >= 0 && step.seconds <= 60)) throw Error('reading interval must be 0..60 seconds');
    }
  }
  if (job.correction) {
    const c = job.correction;
    if (!/^[A-Z]{2}$/.test(String(c.region_code || ''))) throw Error('correction region_code must be a two-letter code');
    const dataDir = c.data_dir || path.join(__dirname, 'ip-sentinel-data');
    if (!fs.existsSync(path.join(dataDir, 'user_agents.txt'))) throw Error('correction user agent pool missing');
    if (!fs.existsSync(path.join(dataDir, 'keywords', 'kw_' + c.region_code + '.txt'))) throw Error('correction keyword pool missing');
    if (!fs.existsSync(path.join(dataDir, 'regions', c.region_code))) throw Error('correction region data missing');
    if (c.sleep_min !== undefined || c.sleep_max !== undefined) {
      const lo = c.sleep_min, hi = c.sleep_max;
      if (!(lo >= 0 && hi >= lo && hi <= 600)) throw Error('correction sleep range must be 0..600 seconds');
    }
  }
}

function webURL(value) {
  const url = new URL(value);
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) throw Error('public pages require HTTP(S) without embedded credentials');
  return url.href;
}

function mapCenter(step, random = Math.random) {
  const { latitude, longitude } = step;
  const radius = step.drift_radius_meters ?? 0;
  const earthRadius = 6371008.8;
  if (!Number.isFinite(latitude) || Math.abs(latitude) > 90 || !Number.isFinite(longitude) || Math.abs(longitude) > 180) throw Error('invalid map center');
  if (!Number.isFinite(radius) || radius < 0 || radius > Math.PI * earthRadius) throw Error('invalid map drift radius');
  if (radius === 0) return { latitude, longitude, drift_radius_meters: 0 };
  // Uniform area on the spherical cap around the configured map-query center.
  const angularRadius = radius / earthRadius;
  const distance = 2 * Math.asin(Math.sqrt(random()) * Math.sin(angularRadius / 2));
  const bearing = 2 * Math.PI * random();
  const lat = latitude * Math.PI / 180;
  const lon = longitude * Math.PI / 180;
  const movedLat = Math.asin(Math.max(-1, Math.min(1,
    Math.sin(lat) * Math.cos(distance) + Math.cos(lat) * Math.sin(distance) * Math.cos(bearing))));
  const movedLon = lon + Math.atan2(Math.sin(bearing) * Math.sin(distance) * Math.cos(lat),
    Math.cos(distance) - Math.sin(lat) * Math.sin(movedLat));
  return { latitude: movedLat * 180 / Math.PI,
    longitude: ((movedLon * 180 / Math.PI + 180) % 360 + 360) % 360 - 180,
    drift_radius_meters: radius };
}

function urlFor(step, job) {
  if (step.action === 'search') return 'https://www.google.com/search?' + new URLSearchParams({ q: step.keyword, hl: job.locale || 'ja-JP', gl: 'jp' });
  if (step.action === 'maps') {
    const center = mapCenter(step);
    const queryPath = step.query ? `search/${encodeURIComponent(step.query)}/` : '';
    return `https://www.google.com/maps/${queryPath}@${center.latitude},${center.longitude},${step.zoom || 14}z?hl=${encodeURIComponent(job.locale || 'ja')}`;
  }
  return step.url;
}

async function nativeProxy(job, records) {
  const password = crypto.randomBytes(24).toString('hex');
  const child = spawn('python3', [path.join(__dirname, 'native_proxy.py')], { stdio: ['pipe', 'pipe', 'pipe'] });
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
  } catch (error) { stop(); throw error; }
  finally { clearTimeout(timeout); }
}

async function nativeSample(config, job) {
  const { stdout } = await exec(config.binary, ['recovery', 'research-sample', '--config', config.native_config,
    '--db', config.native_db, '--id', job.recovery_task], { timeout: 180000, maxBuffer: 2 * 1024 * 1024 });
  const sample = JSON.parse(stdout);
  if (sample.task !== job.recovery_task || sample.family !== job.family || !equalIP(sample.ip, job.expected_ip)) throw Error('post-probe task identity mismatch');
  return sample;
}

async function checkNative(config, job) {
  const native = JSON.parse(fs.readFileSync(config.native_config, 'utf8'));
  const outlet = native.Outlets.find(o => o.Role === 'native' && o.Kind === 'direct' && !o.Disabled &&
    o.Source === job.source && o.Interface === job.interface && o.Family === job.family && o.ExpectedIP === job.expected_ip &&
    !o.Proxy && !o.ProxySocket && !o.ProxyEnv && !o.ProxyPasswordFile);
  if (!outlet) throw Error('configured native source/interface/family/IP absent from GeoShield');
  const { stdout } = await exec(config.binary, ['recovery', 'report', '--json', '--config', config.native_config,
    '--db', config.native_db, '--id', job.recovery_task], { timeout: 15000, maxBuffer: 2 * 1024 * 1024 });
  const task = JSON.parse(stdout).tasks?.find(t => t.ID === job.recovery_task);
  if (!task || task.Incidents < 1 || task.Family !== job.family || !equalIP(task.IP, job.expected_ip) ||
      !equalIP(task.Source, job.source) || task.Interface !== job.interface || task.Outlet !== outlet.Name ||
      task.Node !== native.Recovery.Node) throw Error('maintenance is not bound to the existing abnormal native task');
  if (['PAUSED', 'RECOVERED'].includes(task.State)) throw Error('native recovery task is paused or recovered');
}

async function browserGroup(job, group, root, proxy, options = {}) {
  webURL(job.echo_before); webURL(job.echo_after);
  const record = { group: group.name, started: stamp(), requests: [], actions: [], errors: [], blocked: null };
  const session = path.join(root, job.id + '-' + group.name + '.json');
  const browser = await chromium.launch({ executablePath: options.executable || job.chromium,
    headless: true, chromiumSandbox: process.platform === 'linux', proxy,
    args: ['--disable-quic', '--proxy-bypass-list=<-loopback>', '--force-webrtc-ip-handling-policy=disable_non_proxied_udp'] });
  let context;
  let page;
  let lastActivity = '';
  const timeout = setTimeout(() => {
    record.errors.push({ at: stamp(), category: 'technical', stage: 'deadline', raw: 'browser round deadline exceeded' });
    browser.close().catch(() => {});
  }, (job.round_timeout_seconds || 180) * 1000);
  try {
    const device = job.device ? devices[job.device] : {};
    if (!device) throw Error('unknown Playwright device');
    const { defaultBrowserType, ...emulation } = device;
    context = await browser.newContext({ ...emulation, locale: job.locale || 'ja-JP', timezoneId: 'Asia/Tokyo',
      ...(job.viewport ? { viewport: job.viewport } : {}), ...(job.user_agent ? { userAgent: job.user_agent } : {}),
      storageState: fs.existsSync(session) ? session : undefined, serviceWorkers: 'block', acceptDownloads: false });
    const indexes = new Map();
    const pending = [];
    context.on('request', request => {
      const row = { at: stamp(), url: request.url(), method: request.method(), type: request.resourceType(),
        phase: lastActivity, headers: { user_agent: request.headers()['user-agent'], referer: request.headers().referer } };
      indexes.set(request, row); record.requests.push(row);
    });
    context.on('response', response => {
      const row = indexes.get(response.request());
      if (row) { row.status = response.status(); row.responded = stamp(); }
      if ([401, 403, 429].includes(response.status())) {
        record.blocked ||= { at: stamp(), category: 'HTTP', url: response.url(), status: response.status() };
        pending.push(response.body().then(body => {
          record.blocked.raw = body.toString('utf8').slice(0, 4096);
          record.blocked.sha256 = crypto.createHash('sha256').update(body).digest('hex');
        }).catch(error => { record.blocked.body_error = error.message; }));
        // Stop the page promptly on an explicit refusal, including failed subresources.
        if (page) pending.push(page.close().catch(() => {}));
      }
    });
    context.on('requestfailed', request => {
      const row = indexes.get(request);
      if (row) row.error = request.failure()?.errorText;
    });
    await context.route('**/*', route => record.blocked || !/^https?:/.test(route.request().url()) ? route.abort('blockedbyclient') : route.continue());
    if (options.setup) await options.setup(context);
    page = await context.newPage();
    page.setDefaultTimeout(12000);
    const checkChallenge = async () => {
      if (record.blocked || page.isClosed()) return;
      const text = await page.locator('body').innerText({ timeout: 3000 });
      const found = /our systems have detected unusual traffic|verify you are human|unusual traffic from your computer network|私はロボットではありません/i.exec(text);
      const captcha = await page.locator('iframe[src*="recaptcha"], iframe[src*="hcaptcha"], #captcha-form').count();
      if (found || captcha || new URL(page.url()).pathname.startsWith('/sorry/')) {
        record.blocked = { at: stamp(), category: 'challenge', url: page.url(), raw: text.slice(0, 4096), marker: found?.[0] || 'visible challenge page or frame' };
        await page.close();
      }
    };
    const echo = async (url, stage) => {
      lastActivity = stage;
      await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 25000 });
      await checkChallenge();
      if (record.blocked) return;
      const body = await page.locator('body').innerText();
      const value = body.match(/^ip=(.+)$/m)?.[1] || body.trim();
      record[stage] = { observed: value, raw: body, at: stamp(), expected: job.expected_ip };
      if (net.isIP(value) !== job.family || !equalIP(value, job.expected_ip)) throw Error('browser echo differs from native task');
    };
    await echo(job.echo_before, 'echo_before');
    for (const step of group.steps) {
      if (record.blocked) break;
      lastActivity = step.action;
      const action = { at: stamp(), ...step, completed: false };
      record.actions.push(action);
      try {
        if (['navigate', 'search', 'maps'].includes(step.action)) {
          let navigation = step;
          if (step.action === 'maps') {
            action.map_query = mapCenter(step);
            // Sample once. Record and navigate to precisely the same coordinates.
            navigation = { ...step, ...action.map_query, drift_radius_meters: 0 };
          }
          const target = webURL(urlFor(navigation, job));
          action.requested_url = target;
          await page.goto(target, { waitUntil: 'domcontentloaded', timeout: 25000,
            ...(step.referer ? { referer: step.referer } : {}) });
        } else if (step.action === 'click') {
          await page.locator(step.selector).first().click();
        } else if (step.action === 'scroll') {
          await page.mouse.wheel(step.x || 0, step.y || 400);
        } else if (step.action === 'viewport') {
          await page.setViewportSize({ width: step.width, height: step.height });
        } else if (step.action === 'read') {
          const until = Date.now() + step.seconds * 1000;
          while (Date.now() < until && !record.blocked) {
            await page.waitForTimeout(Math.min(500, until - Date.now()));
            await checkChallenge();
          }
        }
        if (!record.blocked) await checkChallenge();
        action.completed = !record.blocked;
        action.finished = stamp();
        if (!page.isClosed()) action.view = await page.evaluate(() => ({ url: location.href, width: innerWidth, height: innerHeight,
          scrollY, userAgent: navigator.userAgent, language: navigator.language,
          devicePixelRatio, maxTouchPoints: navigator.maxTouchPoints }));
      } catch (error) {
        record.errors.push({ at: stamp(), category: record.blocked ? 'site_refusal' : 'technical', stage: step.action, raw: error.message });
      }
    }
    if (!record.blocked) await echo(job.echo_after, 'echo_after');
    await Promise.allSettled(pending);
    await context.storageState({ path: session + '.tmp' });
    fs.chmodSync(session + '.tmp', 0o600);
    fs.renameSync(session + '.tmp', session);
  } catch (error) {
    record.errors.push({ at: stamp(), category: record.blocked ? 'site_refusal' : 'technical', stage: lastActivity || 'browser', raw: error.message });
  } finally {
    clearTimeout(timeout);
    await context?.close().catch(() => {});
    await browser.close();
  }
  record.finished = stamp();
  record.counts = { initiated: record.requests.length, responses: record.requests.filter(r => r.status).length,
    failed: record.requests.filter(r => r.error).length, limited: record.requests.filter(r => r.status === 429).length };
  record.identity_verified = !!record.echo_before && !!record.echo_after &&
    equalIP(record.echo_before.observed, job.expected_ip) && equalIP(record.echo_after.observed, job.expected_ip);
  return record;
}

function equalIP(a, b) {
  if (!net.isIP(a) || net.isIP(a) !== net.isIP(b)) return false;
  return net.isIP(a) === 4 ? a === b : new URL('http://[' + a + ']').hostname === new URL('http://[' + b + ']').hostname;
}

async function tick(config, dependencies = {}) {
  fs.mkdirSync(config.state_dir, { recursive: true, mode: 0o700 });
  const release = lock(config.state_dir);
  if (!release) return { state: 'BUSY' };
  const db = database(config.state_dir);
  const results = [];
  try {
    for (const job of config.jobs) {
      validate(job);
      db.prepare('INSERT OR IGNORE INTO jobs(id) VALUES(?)').run(job.id);
      const schedule = db.prepare('SELECT * FROM jobs WHERE id=?').get(job.id);
      const now = (dependencies.now || Date.now)();
      if (schedule.paused || schedule.last + job.period_seconds * 1000 > now) continue;
      db.prepare('UPDATE jobs SET last=? WHERE id=?').run(now, job.id);
      const row = { task: job.id, source: job.source, expected_ip: job.expected_ip, family: job.family,
        started: stamp(), groups: [], transport: [], errors: [], scope: dependencies.scope || 'native' };
      const id = db.prepare('INSERT INTO rounds(task,started,data) VALUES(?,?,?)').run(job.id, row.started,
        JSON.stringify({ state: 'INTERRUPTED_OR_RUNNING' })).lastInsertRowid;
      let transport;
      try {
        await (dependencies.check || checkNative)(config, job);
        transport = await (dependencies.proxy || nativeProxy)(job, row.transport);
        for (const group of job.groups) {
          const result = await (dependencies.browser || browserGroup)(job, group, config.state_dir, transport.proxy);
          row.groups.push(result);
          if (result.blocked) {
            db.prepare('UPDATE jobs SET paused=1 WHERE id=?').run(job.id);
            break;
          }
        }
        if (job.correction && !row.groups.some(group => group.blocked)) {
          try {
            const engine = dependencies.correction || correctionEngine().correction;
            const { plan } = await engine(Object.assign({}, job.correction, {
              source: job.source, family: job.family, interface: job.interface,
              dns: job.correction.dns || job.dns,
              public_ip: job.correction.public_ip || job.expected_ip,
              state_dir: config.state_dir, chromium: job.chromium
            }), dependencies.correctionDeps || {});
            row.correction = plan;
            if (typeof plan.status === 'string' && plan.status.startsWith('❌')) {
              db.prepare('UPDATE jobs SET paused=1 WHERE id=?').run(job.id);
            }
          } catch (error) {
            row.errors.push({ at: stamp(), category: 'technical', stage: 'correction', raw: error.message });
          }
        }
      } catch (error) { row.errors.push({ at: stamp(), category: 'technical', stage: 'maintenance', raw: error.message }); }
      finally { transport?.stop(); }
      // A refused path remains stopped. Other completed and failed rounds get their independent post-probe.
      if (!row.groups.some(g => g.blocked)) {
        try { row.post_probe = await (dependencies.sample || nativeSample)(config, job); }
        catch (error) { row.errors.push({ at: stamp(), category: 'technical', stage: 'post_probe', raw: error.message }); }
      } else row.post_probe = { state: 'SKIPPED_PATH_REFUSED' };
      row.finished = stamp();
      db.prepare('UPDATE rounds SET finished=?,data=? WHERE id=?').run(row.finished, JSON.stringify(row), id);
      results.push(row);
    }
    db.prepare('DELETE FROM rounds WHERE id NOT IN (SELECT id FROM rounds ORDER BY id DESC LIMIT ?)').run(config.keep_rounds || 500);
    db.exec('PRAGMA wal_checkpoint(TRUNCATE)');
  } finally { db.close(); release(); }
  return { state: 'DONE', rounds: results };
}

async function main() {
  const [action, configFile, id] = process.argv.slice(2);
  const config = JSON.parse(fs.readFileSync(configFile, 'utf8'));
  for (const job of config.jobs) validate(job);
  if (action === 'tick') {
    const result = await tick(config);
    return { state: result.state, rounds: result.rounds?.map(r => ({ task: r.task, started: r.started, finished: r.finished,
      groups: r.groups.map(g => ({ group: g.group, counts: g.counts, blocked: !!g.blocked, errors: g.errors?.length })),
      errors: r.errors.length, post_probe: r.post_probe?.verified ?? r.post_probe?.state })) };
  }
  const db = database(config.state_dir);
  try {
    for (const job of config.jobs) db.prepare('INSERT OR IGNORE INTO jobs(id) VALUES(?)').run(job.id);
    if (action === 'pause' || action === 'resume') {
      if (!config.jobs.some(job => job.id === id)) throw Error('unknown task');
      db.prepare('UPDATE jobs SET paused=? WHERE id=?').run(Number(action === 'pause'), id);
    } else if (action !== 'status' && action !== 'report') throw Error('use tick/status/report/pause/resume CONFIG [TASK]');
    return { jobs: db.prepare('SELECT * FROM jobs').all(),
      ...(action === 'report' ? { rounds: db.prepare('SELECT * FROM rounds ORDER BY id DESC').all().map(r => ({ ...r, data: JSON.parse(r.data) })) } : {}) };
  } finally { db.close(); }
}

module.exports = { browserGroup, tick, database, lock, validate, equalIP, urlFor, mapCenter, correctionEngine };
if (require.main === module) main().then(result => console.log(JSON.stringify(result, null, 2))).catch(error => {
  console.error(JSON.stringify({ at: stamp(), category: 'technical', stage: 'CLI', raw: error.stack })); process.exitCode = 1;
});
