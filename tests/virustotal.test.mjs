import { test } from 'node:test';
import assert from 'node:assert/strict';
import { VirusTotal, QuotaLimiter, ClientLimiter, urlId } from '../worker/virustotal.mjs';

const KEY = 'a'.repeat(64);

function fakeVt(responder, options = {}) {
  const calls = [];
  const vt = new VirusTotal({
    apiKey: KEY,
    ...options,
    fetchImpl: async (url, init) => {
      calls.push({ url, init });
      return responder(url, init);
    },
  });
  return { vt, calls };
}

const report = (id, stats) => Response.json({ data: { id, attributes: { last_analysis_stats: stats, last_analysis_date: 1_700_000_000 } } });

test('urlId is unpadded base64url, as VirusTotal expects', () => {
  assert.equal(urlId('http://www.example.com/'), 'aHR0cDovL3d3dy5leGFtcGxlLmNvbS8');
  assert.doesNotMatch(urlId('https://example.com/?a=1&b=~~~'), /[+/=]/);
});

test('domain lookup returns counts, report link and sends the key only in a header', async () => {
  const { vt, calls } = fakeVt(() => report('example.com', { malicious: 3, suspicious: 1, harmless: 60, undetected: 10 }));
  const r = await vt.domain('example.com', '203.0.113.1');
  assert.equal(r.status, 'available');
  assert.deepEqual(r.stats, { malicious: 3, suspicious: 1, harmless: 60, undetected: 10 });
  assert.equal(r.reportUrl, 'https://www.virustotal.com/gui/domain/example.com');
  assert.equal(r.analyzedAt, '2023-11-14T22:13:20.000Z');
  assert.equal(calls[0].url, 'https://www.virustotal.com/api/v3/domains/example.com');
  assert.equal(calls[0].init.headers['x-apikey'], KEY);
  assert(!JSON.stringify(r).includes(KEY), 'key must never be returned');
});

test('url lookup uses GET /urls/{id} and never submits a scan', async () => {
  const { vt, calls } = fakeVt(() => report('f'.repeat(64), { malicious: 0 }));
  const r = await vt.url('https://example.com/login', '');
  assert.equal(r.status, 'available');
  assert.equal(calls[0].url, 'https://www.virustotal.com/api/v3/urls/' + urlId('https://example.com/login'));
  assert.equal(calls[0].init.method, undefined, 'lookups are GET requests');
  assert.equal(r.reportUrl, 'https://www.virustotal.com/gui/url/' + 'f'.repeat(64));
});

test('results are cached: a repeat lookup makes no second request', async () => {
  const { vt, calls } = fakeVt(() => report('example.com', { harmless: 5 }));
  await vt.domain('example.com');
  const second = await vt.domain('example.com');
  assert.equal(calls.length, 1);
  assert.equal(second.cached, true);
});

test('404 becomes "not-found" (not safe) and is cached', async () => {
  const { vt, calls } = fakeVt(() => new Response('{}', { status: 404 }));
  const r = await vt.file('b'.repeat(64));
  assert.equal(r.status, 'not-found');
  assert.match(r.detail, /not evidence of safety/);
  await vt.file('b'.repeat(64));
  assert.equal(calls.length, 1);
});

test('429 triggers a back-off without further calls', async () => {
  const { vt, calls } = fakeVt(() => new Response('{}', { status: 429 }));
  assert.equal((await vt.domain('one.example')).status, 'rate-limited');
  assert.equal((await vt.domain('two.example')).status, 'rate-limited');
  assert.equal(calls.length, 1);
});

test('auth errors and timeouts are "unavailable" without leaking details', async () => {
  const denied = fakeVt(() => new Response('{}', { status: 401 }));
  assert.match((await denied.vt.domain('example.com')).detail, /rejected the server key/);
  const slow = fakeVt(() => {
    throw Object.assign(new Error('aborted'), { name: 'TimeoutError' });
  });
  const r = await slow.vt.domain('example.com');
  assert.equal(r.status, 'unavailable');
  assert.match(r.detail, /did not answer in time/);
});

test('missing or malformed key reports not-configured and makes no request', async () => {
  for (const apiKey of [undefined, '', 'not-a-key']) {
    let called = false;
    const vt = new VirusTotal({ apiKey, fetchImpl: async () => { called = true; } });
    assert.equal((await vt.domain('example.com')).status, 'not-configured');
    assert.equal(called, false);
  }
});

test('free-tier quota: 4 a minute, 500 a day', () => {
  let now = Date.parse('2026-12-11T12:00:00Z');
  const quota = new QuotaLimiter({ now: () => now });
  for (let i = 0; i < 4; i++) assert.equal(quota.take(), 0);
  assert(quota.take() > 0, 'fifth call in a minute must wait');
  now += 60_000;
  assert.equal(quota.take(), 0);

  const daily = new QuotaLimiter({ perMinute: 1_000, perDay: 2, now: () => now });
  daily.take();
  daily.take();
  assert(daily.take() > 0);
  now = Date.parse('2026-12-12T00:00:01Z');
  assert.equal(daily.take(), 0, 'resets at UTC midnight');
});

test('per-client allowance stops one visitor draining the quota', () => {
  const clients = new ClientLimiter({ perHour: 2 });
  assert(clients.allow('a') && clients.allow('a'));
  assert.equal(clients.allow('a'), false);
  assert(clients.allow('b'));
});

test('a quota-limited lookup does not reach VirusTotal', async () => {
  const { vt, calls } = fakeVt(() => report('x', {}), { perMinute: 1 });
  await vt.domain('one.example');
  const r = await vt.domain('two.example');
  assert.equal(r.status, 'rate-limited');
  assert(r.retryAfterSeconds > 0);
  assert.equal(calls.length, 1);
});
