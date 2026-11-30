'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { execFileSync } = require('node:child_process');
const { browserGroup, tick, database, lock, validate, equalIP, urlFor } = require('./maintenance.cjs');
const executable = process.env.CHROMIUM || 'C:/Program Files/Google/Chrome/Application/chrome.exe';
const evidence = [];

async function fixture(family = 4) {
  const requests = [];
  const host = family === 6 ? '::1' : '127.0.0.1';
  const server = http.createServer((req, res) => {
    requests.push({ url: req.url, cookie: req.headers.cookie, referer: req.headers.referer,
      user_agent: req.headers['user-agent'], local: req.socket.localAddress, remote: req.socket.remoteAddress });
    if (req.url === '/echo') return res.end(host);
    if (req.url === '/limited') { res.writeHead(429); return res.end('fixture rate limit'); }
    if (req.url === '/challenge') return res.end('<body>Verify you are human</body>');
    if (req.url === '/page') res.setHeader('Set-Cookie', 'profile=fixture; Path=/; Max-Age=3600');
    res.setHeader('Content-Type', 'text/html');
    res.end('<body style="height:3000px"><a href="/next" id="next">Continue</a><div id="position">Map viewport fixture</div></body>');
  });
  await new Promise(resolve => server.listen(0, host, resolve));
  const url = `http://${family === 6 ? '[::1]' : host}:${server.address().port}`;
  return { url, host, requests, close: () => new Promise(resolve => server.close(resolve)) };
}

function job(f) {
  return { id: 'fixture', family: f.host === '::1' ? 6 : 4, source: f.host, expected_ip: f.host,
    interface: 'loopback', recovery_task: 'fixture', dns: f.host, period_seconds: 1200, chromium: executable,
    locale: 'ja-JP', user_agent: 'GeoShield-Compatibility-Fixture/1.2', viewport: { width: 800, height: 600 },
    echo_before: f.url + '/echo', echo_after: f.url + '/echo', groups: [] };
}

test('real Chromium navigation, headers, click, scroll, dwell, viewport and cookie isolation', { timeout: 40000 }, async () => {
  const f = await fixture();
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'geoshield-browser-'));
  const cfg = job(f);
  const group = { name: 'google_region', steps: [
    { action: 'navigate', url: f.url + '/page', referer: f.url + '/start' },
    { action: 'click', selector: '#next' },
    { action: 'scroll', y: 500 }, { action: 'read', seconds: 0.6 },
    { action: 'viewport', width: 900, height: 650 }] };
  try {
    const first = await browserGroup(cfg, group, root);
    assert.deepEqual(first.errors, []);
    assert.equal(first.identity_verified, true);
    assert.ok(first.actions.every(a => a.completed));
    assert.ok(first.actions[3].view.scrollY > 0);
    assert.ok(Date.parse(first.actions[3].finished) - Date.parse(first.actions[3].at) >= 500);
    assert.equal(first.actions[4].view.width, 900);
    assert.equal(first.actions[0].view.language, 'ja-JP');
    assert.equal(first.actions[0].view.userAgent, cfg.user_agent);
    assert.ok(f.requests.some(r => r.url === '/page' && r.referer === f.url + '/start'));
    assert.ok(f.requests.some(r => r.url === '/next' && r.referer === f.url + '/page'));
    const start = f.requests.length;
    const second = await browserGroup(cfg, { name: 'google_region', steps: [] }, root);
    assert.ok(f.requests.slice(start).some(r => r.url === '/echo' && r.cookie?.includes('profile=fixture')));
    const thirdStart = f.requests.length;
    const third = await browserGroup(cfg, { name: 'trust_observation', steps: [] }, root);
    assert.ok(f.requests.slice(thirdStart).filter(r => r.url === '/echo').every(r => !r.cookie));
    assert.equal(first.counts.initiated, first.requests.length);
    assert.ok(first.requests.some(r => r.url.endsWith('/next') && r.status === 200));
    evidence.push({ test: 'browser', first, second, third, server_requests: f.requests });
  } finally { await f.close(); fs.rmSync(root, { recursive: true, force: true }); }
});

test('real IPv6 fixture and mobile device context', { timeout: 20000 }, async () => {
  const f = await fixture(6);
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'geoshield-v6-'));
  try {
    const cfg = job(f);
    delete cfg.user_agent; delete cfg.viewport;
    cfg.device = 'Pixel 7';
    const result = await browserGroup(cfg, { name: 'google_region', steps: [{ action: 'navigate', url: f.url + '/page' }] }, root);
    assert.deepEqual(result.errors, []);
    assert.equal(result.identity_verified, true);
    assert.match(result.actions[0].view.userAgent, /Android/);
    assert.ok(f.requests.every(r => r.remote === '::1'));
    evidence.push({ test: 'IPv6 controlled loopback', result, server_requests: f.requests });
  } finally { await f.close(); fs.rmSync(root, { recursive: true, force: true }); }
});

test('HTTP 429 and visible challenge stop subsequent real navigation', { timeout: 25000 }, async () => {
  const f = await fixture();
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'geoshield-refusal-'));
  try {
    for (const endpoint of ['/limited', '/challenge']) {
      const result = await browserGroup(job(f), { name: 'google_region', steps: [
        { action: 'navigate', url: f.url + endpoint }, { action: 'navigate', url: f.url + '/never' }] }, root);
      assert.ok(result.blocked);
      assert.ok(!f.requests.some(r => r.url === '/never'));
      assert.equal(result.identity_verified, false);
      evidence.push({ test: endpoint, result });
    }
  } finally { await f.close(); fs.rmSync(root, { recursive: true, force: true }); }
});

test('1200-second persistent schedule, post-probe ordering, restart, pause and resume', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'geoshield-clock-'));
  const cfg = { state_dir: root, jobs: [job({ host: '127.0.0.1', url: 'http://fixture' })], keep_rounds: 2 };
  cfg.jobs[0].groups = [{ name: 'google_region', steps: [] }];
  let now = 2000000;
  const calls = [];
  const deps = { now: () => now, scope: 'controlled', check: async () => {},
    proxy: async () => ({ proxy: {}, stop: () => calls.push('stop') }),
    browser: async () => { calls.push('browser'); return { blocked: null }; },
    sample: async () => { calls.push('post'); return { verified: true, fixture: true }; } };
  try {
    await tick(cfg, deps);
    assert.deepEqual(calls, ['browser', 'stop', 'post']);
    now += 1199999; assert.equal((await tick(cfg, deps)).rounds.length, 0);
    now++; assert.equal((await tick(cfg, deps)).rounds.length, 1);
    const db = database(root);
    db.prepare('UPDATE jobs SET paused=1').run(); now += 1200000;
    assert.equal((await tick(cfg, deps)).rounds.length, 0);
    db.prepare('UPDATE jobs SET paused=0').run();
    assert.equal((await tick(cfg, deps)).rounds.length, 1);
    assert.equal(db.prepare('SELECT count(*) AS n FROM rounds').get().n, 2);
    db.close();
    evidence.push({ test: 'persistent schedule controlled clock', calls });
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('OS-released SQLite lock excludes another process and releases after close', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'geoshield-lock-'));
  try {
    const release = lock(root);
    assert.ok(release);
    const script = `const {lock}=require(${JSON.stringify(__filename.replace('test.cjs', 'maintenance.cjs'))});const release=lock(${JSON.stringify(root)});console.log(release?'ACQUIRED':'BUSY');if(release)release();`;
    assert.equal(execFileSync(process.execPath, ['-e', script], { encoding: 'utf8' }).trim(), 'BUSY');
    release();
    assert.equal(execFileSync(process.execPath, ['-e', script], { encoding: 'utf8' }).trim(), 'ACQUIRED');
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('refused path is durably paused while another path continues', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'geoshield-isolation-'));
  const a = job({ host: '127.0.0.1', url: 'http://fixture' });
  a.groups = [{ name: 'google_region', steps: [] }];
  const b = { ...a, id: 'other' };
  try {
    const result = await tick({ state_dir: root, jobs: [a, b] }, { scope: 'controlled', check: async () => {},
      proxy: async () => ({ proxy: {}, stop() {} }),
      browser: async job => ({ blocked: job.id === a.id ? { status: 429 } : null }),
      sample: async () => ({ fixture: true }) });
    assert.equal(result.rounds[0].post_probe.state, 'SKIPPED_PATH_REFUSED');
    assert.equal(result.rounds[1].post_probe.fixture, true);
    const db = database(root);
    assert.equal(db.prepare('SELECT paused FROM jobs WHERE id=?').get(a.id).paused, 1);
    assert.equal(db.prepare('SELECT paused FROM jobs WHERE id=?').get(b.id).paused, 0);
    db.close();
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('map URL construction and IPv6 identity canonicalization', () => {
  assert.equal(equalIP('2001:db8::1', '2001:0db8:0:0:0:0:0:1'), true);
  assert.match(urlFor({ action: 'maps', latitude: 35.68, longitude: 139.76, zoom: 15 }, {}), /@35.68,139.76,15z/);
  assert.throws(() => urlFor({ action: 'maps', latitude: 99, longitude: 20 }, {}), /invalid map/);
  const cfg = job({ host: '::1', url: 'http://fixture' });
  validate(cfg); cfg.dns = '127.0.0.1'; assert.throws(() => validate(cfg), /DNS/);
});

test('configured file URLs and embedded credentials are rejected before navigation', () => {
  const cfg = job({ host: '127.0.0.1', url: 'http://fixture' });
  cfg.echo_before = 'file:///etc/passwd'; assert.throws(() => validate(cfg), /HTTP/);
  cfg.echo_before = 'http://fixture/echo';
  cfg.groups = [{ name: 'google_region', steps: [{ action: 'navigate', url: 'file:///etc/passwd' }] }];
  assert.throws(() => validate(cfg), /HTTP/);
  cfg.groups[0].steps[0].url = 'https://user:password@example.com/';
  assert.throws(() => validate(cfg), /credentials/);
});

test('map center navigation, map wheel and click execute in a controlled DOM', { timeout: 20000 }, async () => {
  const f = await fixture();
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'geoshield-maps-'));
  try {
    const result = await browserGroup(job(f), { name: 'google_region', steps: [
      { action: 'maps', latitude: 35.68, longitude: 139.76, zoom: 14 },
      { action: 'click', selector: '#zoom' }, { action: 'scroll', y: 200 },
      { action: 'read', seconds: 0.1 }, { action: 'viewport', width: 1000, height: 700 },
      { action: 'maps', latitude: 35.69, longitude: 139.77, zoom: 15 }
    ] }, root, undefined, { setup: async context => {
      await context.route('https://www.google.com/maps/**', route => route.fulfill({ contentType: 'text/html', body:
        '<body style="height:3000px"><button id="zoom" onclick="location.hash=\'zoomed\'">Zoom</button></body>' }));
    } });
    assert.deepEqual(result.errors, []);
    assert.ok(result.actions.every(a => a.completed));
    assert.match(result.actions[1].view.url, /#zoomed/);
    assert.ok(result.actions[3].view.scrollY > 0);
    assert.match(result.actions[5].view.url, /35.69,139.77,15z/);
    evidence.push({ test: 'Maps DOM replay, public Google response unverified', result });
  } finally { await f.close(); fs.rmSync(root, { recursive: true, force: true }); }
});

test('Chromium loopback destinations really use the configured proxy and never fall back', { timeout: 25000 }, async () => {
  const f = await fixture();
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'geoshield-proxy-'));
  const proxyRequests = [];
  const proxy = http.createServer((req, res) => {
    if (req.headers['proxy-authorization'] !== 'Basic ' + Buffer.from('geo:fixture').toString('base64')) {
      res.writeHead(407, { 'Proxy-Authenticate': 'Basic realm="fixture"' }); res.end(); return;
    }
    proxyRequests.push(req.url);
    const target = new URL(req.url);
    const headers = { ...req.headers }; delete headers['proxy-authorization']; delete headers['proxy-connection'];
    const forwarded = http.request(target, { headers, localAddress: '127.0.0.1' }, up => {
      res.writeHead(up.statusCode, up.headers); up.pipe(res);
    });
    forwarded.on('error', () => { res.writeHead(502); res.end(); }); req.pipe(forwarded);
  });
  await new Promise(resolve => proxy.listen(0, '127.0.0.1', resolve));
  const address = { server: 'http://127.0.0.1:' + proxy.address().port, username: 'geo', password: 'fixture' };
  try {
    const result = await browserGroup(job(f), { name: 'google_region', steps: [{ action: 'navigate', url: f.url + '/page' }] }, root, address);
    assert.deepEqual(result.errors, []);
    assert.ok(proxyRequests.some(u => u.endsWith('/page')));
    assert.ok(proxyRequests.filter(u => u.endsWith('/echo')).length >= 2);
    await new Promise(resolve => proxy.close(resolve));
    const before = f.requests.length;
    const failure = await browserGroup(job(f), { name: 'google_region', steps: [] }, root, address);
    assert.ok(failure.errors.length > 0);
    assert.equal(f.requests.length, before);
    evidence.push({ test: 'authenticated controlled proxy and no direct fallback', proxyRequests, result, failure });
  } finally {
    proxy.closeAllConnections(); if (proxy.listening) proxy.close();
    await f.close(); fs.rmSync(root, { recursive: true, force: true });
  }
});

test.after(() => {
  if (process.env.EVIDENCE_DIR) {
    fs.mkdirSync(process.env.EVIDENCE_DIR, { recursive: true });
    fs.writeFileSync(path.join(process.env.EVIDENCE_DIR, 'controlled-browser.json'), JSON.stringify({ scope: 'controlled local HTTP fixtures; no public VPS claims', at: new Date().toISOString(), evidence }, null, 2));
  }
});
