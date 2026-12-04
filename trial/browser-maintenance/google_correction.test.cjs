'use strict';
// IP-Sentinel Google 纠偏复刻的受控验证。本地 fixture + 真实 Chromium，不产生公网请求。
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const engine = require('./google_correction.cjs');
const { tick, validate } = require('./maintenance.cjs');

const CHROMIUM = process.env.CHROMIUM || '/usr/bin/chromium';
const DATA = path.join(__dirname, 'ip-sentinel-data');

test('cksum matches POSIX cksum', () => {
  assert.equal(engine.cksum(''), 4294967295);
  assert.equal(engine.cksum('abc'), 1219131554);
  assert.equal(engine.cksum('a'), 1220704766);
  assert.equal(engine.cksum('123456789'), 930766865);
});

test('jitter stays inside the configured range and keeps precision', () => {
  for (let i = 0; i < 200; i++) {
    const v = engine.jitter(35.6812, 270);
    assert.ok(Math.abs(v - 35.6812) <= 0.0270001);
  }
  assert.equal(engine.jitter(35.6812, 0, () => 0.5), 35.6812);
});

test('platform inference covers android/ios/macos/linux/windows', () => {
  assert.equal(engine.platformOf('Mozilla/5.0 (Linux; Android 13) Chrome/120'), 'android');
  assert.equal(engine.platformOf('Mozilla/5.0 (iPhone; CPU iPhone OS 15_2) Version/15.0'), 'ios');
  assert.equal(engine.platformOf('Mozilla/5.0 (iPad; CPU OS 16_0)'), 'ios');
  assert.equal(engine.platformOf('Mozilla/5.0 (Macintosh; Intel Mac OS X 13_0)'), 'macos');
  assert.equal(engine.platformOf('Mozilla/5.0 (X11; Linux x86_64)'), 'linux');
  assert.equal(engine.platformOf('Mozilla/5.0 (Windows NT 10.0; Win64; x64)'), 'windows');
});

test('action wheel thresholds match mod_google.sh', () => {
  const LP = 'hl=ja&gl=JP';
  const at = (platform, r) => engine.pickAction(platform, '東京駅', 35.0, 139.0, LP, '', () => r).kind;
  assert.equal(at('android', 0.24), 'Search');
  assert.equal(at('android', 0.25), 'News');
  assert.equal(at('android', 0.55), 'Maps');
  assert.equal(at('android', 0.85), 'NetTest');
  assert.equal(at('ios', 0.29), 'Search');
  assert.equal(at('ios', 0.30), 'News');
  assert.equal(at('ios', 0.65), 'Maps');
  assert.equal(at('ios', 0.90), 'NetTest');
  assert.equal(at('macos', 0.90), 'NetTest');
  assert.equal(at('windows', 0.19), 'Search');
  assert.equal(at('windows', 0.20), 'News');
  assert.equal(at('windows', 0.60), 'EcoRoam');
  assert.equal(at('windows', 0.80), 'Maps');
  assert.equal(at('linux', 0.99), 'Maps');
  const search = engine.pickAction('windows', '東京駅 歴史', 35, 139, LP, '', () => 0.1);
  assert.match(search.url, /^https:\/\/www\.google\.com\/search\?q=/);
  assert.ok(search.url.includes('hl=ja&gl=JP'));
  const maps = engine.pickAction('windows', '東京駅', 35.68, 139.76, LP, '', () => 0.9);
  assert.match(maps.url, /\/maps\/search\/.*\/@35\.68,139\.76,17z/);
});

test('jump country mapping and YouTube GL extraction', () => {
  assert.equal(engine.jumpCountry('https://www.google.co.jp/'), 'JP');
  assert.equal(engine.jumpCountry('https://www.google.com.hk/'), 'HK');
  assert.equal(engine.jumpCountry('http://www.google.cn/'), 'CN');
  assert.equal(engine.jumpCountry('https://www.google.com/search?gl=CN&q=x'), 'CN');
  assert.equal(engine.jumpCountry('https://www.google.com/search?gl=jp&q=x'), 'JP');
  assert.equal(engine.jumpCountry(''), 'US');
  assert.equal(engine.jumpCountry(null), 'US');
  assert.equal(engine.jumpCountry('https://www.google.xx/'), 'XX');
  assert.equal(engine.extractYtGl('var x={"contentRegion":"JP"}'), 'JP');
  assert.equal(engine.extractYtGl('{"INNERTUBE_CONTEXT_GL":"us"}'), 'US');
  assert.equal(engine.extractYtGl('{"countryCode":"KR"}'), 'KR');
  assert.equal(engine.extractYtGl('nothing'), '');
});

test('three-probe verdict keeps every branch and wording', () => {
  const base = { targetCc: 'JP' };
  assert.match(engine.decideStatus({ ...base, jumpGl: '', ytPrGl: '', ytMuGl: '' }), /探针失效/);
  assert.match(engine.decideStatus({ ...base, jumpGl: 'CN', ytPrGl: 'JP', ytMuGl: 'JP' }), /严重高危/);
  assert.equal(engine.decideStatus({ ...base, jumpGl: 'JP', ytPrGl: 'JP', ytMuGl: 'JP' }),
    '✅ 目标区域达成 (Jump: JP | Prem: JP | Music: JP)');
  assert.equal(engine.decideStatus({ ...base, jumpGl: 'HK', ytPrGl: 'JP', ytMuGl: 'US' }),
    '✅ 目标区域达成 (YT主导成功, Jump副雷达漂移至 HK) | Prem: JP | Music: US');
  assert.equal(engine.decideStatus({ ...base, jumpGl: 'US', ytPrGl: 'US', ytMuGl: '' }),
    '⚠️ 区域发生漂移！目标 JP，实际 (Jump: US | Prem: US | Music: 无)');
});

test('IP-seeded persona is stable for the same address and pool', () => {
  const pool = fs.readFileSync(path.join(DATA, 'user_agents.txt'), 'utf8').split('\n').filter(Boolean);
  const a = engine.persona(pool, '2001:db8::6', () => 0);
  const b = engine.persona(pool, '2001:db8::6', () => 0);
  const c = engine.persona(pool, '2001:db8::7', () => 0);
  assert.deepEqual(a.pool, b.pool);
  assert.equal(a.seed, engine.cksum('2001:db8::6'));
  assert.equal(a.ua, a.pool[0]);
  assert.notDeepEqual(a.pool, c.pool);
  assert.equal(a.pool.length, 3);
});

test('region and keyword data load from the bundled IP-Sentinel assets', () => {
  const region = engine.loadRegion(DATA, 'JP', 'Default', 'Tokyo');
  assert.equal(region.base_lat, 35.6812);
  assert.equal(region.base_lon, 139.7671);
  assert.equal(region.lang_params, 'hl=ja&gl=JP');
  assert.equal(region.valid_url_suffix, 'com');
  const kw = engine.loadKeywords(DATA, 'JP');
  assert.ok(kw.length > 0);
  assert.ok(kw.every(k => k.trim().length > 0));
  const osaka = engine.loadRegion(DATA, 'JP', 'Default', 'Osaka');
  assert.equal(osaka.base_lat, 34.6937);
});

test('dry-run plan covers 5-8 actions, jitter and same-domain referer chain', async () => {
  for (let round = 0; round < 20; round++) {
    const { plan } = await engine.correction({
      region_code: 'JP', state_id: 'Default', city_id: 'Tokyo',
      public_ip: '2001:db8::6', source: '2001:db8::6', family: 6,
      dry_run: true, data_dir: DATA
    });
    assert.ok(plan.total_actions >= 5 && plan.total_actions <= 8);
    assert.equal(plan.actions.length, plan.total_actions);
    for (const action of plan.actions) {
      assert.ok(Math.abs(action.lat - plan.base[0]) <= 0.0001 + 1e-9);
      assert.ok(Math.abs(action.lon - plan.base[1]) <= 0.0001 + 1e-9);
      assert.ok(action.url.startsWith('https://'));
      if (action.referer) {
        const kindOf = u => /search\?q=/.test(u) ? 'Search'
          : /news\.google\.com/.test(u) ? 'News'
          : /maps\/search/.test(u) ? 'Maps'
          : /youtube\.com|support\.google\.com|about\.google|safety\.google|apple\.com|gstatic/.test(u) ? 'EcoRoam' : 'other';
        assert.equal(kindOf(action.referer), kindOf(action.url));
      }
    }
  }
});

test('validate rejects a correction job with missing data or bad region code', () => {
  const base = {
    id: 'fixture', recovery_task: 'fixture', source: '2001:db8::6', expected_ip: '2001:db8::6',
    interface: 'eth0', family: 6, dns: '2006:db8::1', period_seconds: 1200,
    echo_before: 'https://example.test/a', echo_after: 'https://example.test/b', groups: []
  };
  assert.throws(() => validate({ ...base, correction: { region_code: 'japan' } }), /two-letter/);
  assert.throws(() => validate({ ...base, correction: { region_code: 'ZZ' } }), /pool missing|data missing/);
  assert.throws(() => validate({ ...base, correction: { region_code: 'JP', sleep_min: 100, sleep_max: 10 } }), /sleep range/);
  assert.doesNotThrow(() => validate({ ...base, correction: { region_code: 'JP', data_dir: DATA } }));
});

test('real Chromium executes the action chain, keeps referer, clears it after failure', { timeout: 60000 }, async () => {
  const seen = [];
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'gs-corr-'));
  const cfg = {
    region_code: 'JP', state_id: 'Default', city_id: 'Tokyo',
    public_ip: '2001:db8::6', source: '2001:db8::6', family: 6, dns: '2006:db8::1',
    state_dir: root, cookie_dir: path.join(root, 'cookies'), chromium: CHROMIUM,
    actions_min: 3, actions_max: 3, sleep_min: 0, sleep_max: 0, headless: true
  };
  let calls = 0;
  const deps = {
    random: () => 0.1,
    proxy: { server: 'http://127.0.0.1:9' },
    probe: async () => ({ jumpGl: 'JP', ytPrGl: 'JP', ytMuGl: 'JP', detail: { jump_status: 302 } }),
    setup: async context => {
      await context.route('**/*', route => {
        calls++;
        seen.push({ url: route.request().url(), referer: route.request().headers().referer || null });
        if (calls === 2) return route.fulfill({ status: 500, contentType: 'text/html', body: 'fixture error' });
        return route.fulfill({ status: 200, contentType: 'text/html', body: '<html><body>fixture</body></html>' });
      });
    }
  };
  try {
    const { plan } = await engine.correction(cfg, deps);
    assert.equal(plan.total_actions, 3);
    assert.equal(plan.actions.length, 3);
    assert.equal(plan.counts.ok, 2);
    assert.equal(plan.counts.failed, 1);
    assert.equal(plan.actions[1].code, 500);
    assert.equal(seen[0].referer, null);
    assert.ok(seen[1].referer, 'second action carries same-domain referer');
    assert.equal(seen[2].referer, null, 'failed action clears the referer chain');
    assert.equal(plan.probes.jump_gl, 'JP');
    assert.equal(plan.status, '✅ 目标区域达成 (Jump: JP | Prem: JP | Music: JP)');
    const cookieFile = plan.cookie_file;
    assert.ok(fs.existsSync(cookieFile));
    const saved = JSON.parse(fs.readFileSync(cookieFile, 'utf8'));
    assert.ok(Array.isArray(saved.cookies));
    assert.ok(cookieFile.includes('google_' + engine.cksum('2001:db8::6')));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('tick runs the correction stage once and pauses on the CN verdict', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'gs-corr-tick-'));
  const job = {
    id: 'jp-v6', recovery_task: 'fixture', source: '2001:db8::6', expected_ip: '2001:db8::6',
    interface: 'eth0', family: 6, dns: '2006:db8::1', period_seconds: 1200,
    echo_before: 'https://example.test/a', echo_after: 'https://example.test/b', groups: [{ name: 'google_region', steps: [] }],
    correction: { region_code: 'JP', data_dir: DATA }
  };
  let correctionCalls = 0;
  try {
    const result = await tick({ state_dir: root, jobs: [job] }, {
      scope: 'controlled',
      check: async () => {},
      proxy: async () => ({ proxy: {}, stop() {} }),
      browser: async () => ({ blocked: null, counts: { initiated: 1, responses: 1 } }),
      sample: async () => ({ verified: true }),
      correction: async () => { correctionCalls++; return { plan: { status: '❌ 严重高危！三核雷达判定 IP 已被中国大陆锁定 (送中)！' } }; }
    });
    assert.equal(correctionCalls, 1);
    assert.match(result.rounds[0].correction.status, /严重高危/);
    const { database } = require('./maintenance.cjs');
    const db = database(root);
    assert.equal(db.prepare('SELECT paused FROM jobs WHERE id=?').get('jp-v6').paused, 1);
    db.close();
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
