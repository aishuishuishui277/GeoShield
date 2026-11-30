'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const http = require('node:http');
const { mapCenter, urlFor, browserGroup } = require('./maintenance.cjs');
const records = [];

function distance(a, b) {
  const rad = Math.PI / 180;
  const deltaLat = (b.latitude - a.latitude) * rad;
  const deltaLon = (b.longitude - a.longitude) * rad;
  const halfChord = Math.sin(deltaLat / 2) ** 2 + Math.cos(a.latitude * rad) *
    Math.cos(b.latitude * rad) * Math.sin(deltaLon / 2) ** 2;
  return 2 * 6371008.8 * Math.asin(Math.sqrt(Math.min(1, halfChord)));
}

test('random map query radius, poles, dateline and fixed-coordinate compatibility', () => {
  const rows = [];
  for (const center of [{ latitude: 35.6812, longitude: 139.7671 },
    { latitude: 89.9999, longitude: 179.9999 }, { latitude: -89.9999, longitude: -179.9999 }]) {
    const step = { action: 'maps', ...center, drift_radius_meters: 300 };
    const samples = Array.from({ length: 100 }, () => mapCenter(step));
    assert.ok(samples.every(p => distance(center, p) <= 300.001));
    assert.ok(samples.every(p => p.latitude >= -90 && p.latitude <= 90 && p.longitude >= -180 && p.longitude < 180));
    assert.ok(new Set(samples.map(p => JSON.stringify(p))).size > 1);
    rows.push({ center, samples, max_distance_meters: Math.max(...samples.map(p => distance(center, p))) });
  }
  const fixed = { action: 'maps', latitude: 35, longitude: 139, zoom: 15 };
  assert.deepEqual(mapCenter(fixed, () => { throw Error('fixed map must not draw randomness'); }),
    { latitude: 35, longitude: 139, drift_radius_meters: 0 });
  assert.equal(urlFor(fixed, {}), 'https://www.google.com/maps/@35,139,15z?hl=ja');
  assert.equal(urlFor({ ...fixed, query: 'Tokyo Station' }, { locale: 'ja-JP' }),
    'https://www.google.com/maps/search/Tokyo%20Station/@35,139,15z?hl=ja-JP');
  assert.throws(() => mapCenter({ ...fixed, drift_radius_meters: -1 }), /radius/);
  assert.throws(() => mapCenter({ ...fixed, drift_radius_meters: NaN }), /radius/);
  assert.throws(() => mapCenter({ ...fixed, drift_radius_meters: Infinity }), /radius/);
  records.push({ test: 'coordinate generator', rows });
});

async function browserFixture(run) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'geoshield-drift-'));
  const server = http.createServer((req, res) => res.end('127.0.0.1'));
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const job = { id: 'drift-fixture', family: 4, expected_ip: '127.0.0.1',
    chromium: process.env.CHROMIUM || 'C:/Program Files/Google/Chrome/Application/chrome.exe',
    echo_before: `http://127.0.0.1:${server.address().port}/echo`,
    echo_after: `http://127.0.0.1:${server.address().port}/echo`, locale: 'ja-JP',
    viewport: { width: 900, height: 700 } };
  try { await run(job, root); }
  finally {
    await new Promise(resolve => server.close(resolve));
    fs.rmSync(root, { recursive: true, force: true });
  }
}

test('independent configured UA and random Maps queries execute in Chromium', { timeout: 30000 }, async () => {
  await browserFixture(async (job, root) => {
    const step = { action: 'maps', query: '東京駅', latitude: 35.6812, longitude: 139.7671, zoom: 14, drift_radius_meters: 300 };
    for (const userAgent of ['GeoShield-Desktop-Compatibility/1.2', 'GeoShield-Mobile-Compatibility/1.2']) {
      const requests = [];
      const result = await browserGroup({ ...job, user_agent: userAgent },
        { name: 'google_region', steps: [step, { ...step }, { ...step }] }, root, undefined,
        { setup: async context => {
          await context.route('https://www.google.com/maps/**', route => {
            requests.push({ url: route.request().url(), user_agent: route.request().headers()['user-agent'] });
            return route.fulfill({ contentType: 'text/html', body: '<body>Controlled Maps query response</body>' });
          });
        } });
      assert.deepEqual(result.errors, []);
      assert.equal(result.actions.length, 3);
      assert.equal(requests.length, 3);
      assert.equal(new Set(requests.map(r => r.url)).size, 3);
      for (const [index, action] of result.actions.entries()) {
        assert.equal(action.completed, true);
        assert.equal(action.requested_url, requests[index].url);
        assert.equal(action.view.url, requests[index].url);
        assert.equal(action.view.userAgent, userAgent);
        assert.equal(requests[index].user_agent, userAgent);
        assert.ok(distance(step, action.map_query) <= 300.001);
        assert.ok(action.requested_url.includes(`@${action.map_query.latitude},${action.map_query.longitude},`));
      }
      records.push({ test: 'browser UA and map query drift', scope: 'controlled Maps HTTP responses', result, requests });
    }
  });
});

test('429 on a randomized Maps query stops the next Maps action', { timeout: 15000 }, async () => {
  await browserFixture(async (job, root) => {
    const step = { action: 'maps', latitude: 35.68, longitude: 139.76, drift_radius_meters: 100 };
    const requests = [];
    const result = await browserGroup(job, { name: 'google_region', steps: [step, { ...step }] }, root, undefined,
      { setup: async context => {
        await context.route('https://www.google.com/maps/**', route => {
          requests.push(route.request().url());
          return route.fulfill({ status: 429, contentType: 'text/html', body: 'Controlled Maps refusal' });
        });
      } });
    assert.equal(requests.length, 1);
    assert.equal(result.actions.length, 1);
    assert.equal(result.blocked.status, 429);
    records.push({ test: 'drift path refusal', scope: 'controlled 429', result, requests });
  });
});

test.after(() => {
  if (process.env.EVIDENCE_DIR) {
    fs.mkdirSync(process.env.EVIDENCE_DIR, { recursive: true });
    fs.writeFileSync(path.join(process.env.EVIDENCE_DIR, 'coordinate-evidence.json'),
      JSON.stringify({ at: new Date().toISOString(), scope: 'controlled; HTTP map query parameters', records }, null, 2));
  }
});
