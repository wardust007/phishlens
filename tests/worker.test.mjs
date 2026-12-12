// Run `node scripts/build.mjs` first: the routing tests use the built bundle.
import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { api, domainCheck, hostname, webUrl } from '../worker/checks.mjs';
import { VirusTotal } from '../worker/virustotal.mjs';
import worker from '../dist/server/index.js';

const KEY = 'c'.repeat(64);
const realFetch = globalThis.fetch;
let requested;

function mockProviders({ vtStatus = 200 } = {}) {
  requested = [];
  globalThis.fetch = async (url, init = {}) => {
    requested.push({ url: String(url), init });
    if (url.includes('dns.google')) return Response.json({ Status: 0, Answer: [{ type: 1, data: '93.184.216.34' }, { type: 16, data: '"v=spf1 -all"' }] });
    if (url.includes('security.cloudflare')) return Response.json({ Status: 0, Answer: [{ data: '0.0.0.0' }] });
    if (url.includes('rdap.verisign.com')) return Response.json({ ldhName: 'example.com', events: [{ eventAction: 'registration', eventDate: '2000-01-01T00:00:00Z' }] });
    if (url.includes('virustotal.com')) {
      if (vtStatus !== 200) return new Response('{}', { status: vtStatus });
      return Response.json({ data: { id: 'example.com', attributes: { last_analysis_stats: { malicious: 3 }, last_analysis_date: 1_700_000_000 } } });
    }
    throw new Error('Unexpected external URL ' + url);
  };
}

beforeEach(() => mockProviders());
afterEach(() => {
  globalThis.fetch = realFetch;
});

const vt = () => new VirusTotal({ apiKey: KEY });

test('domain check combines DNS, RDAP, malware DNS and VirusTotal', async () => {
  const r = await domainCheck('example.com', vt(), '');
  assert.equal(r.threat.status, 'listed');
  assert.equal(r.dns.a.records[0], '93.184.216.34');
  assert.deepEqual(r.dns.spf.records, ['"v=spf1 -all"']);
  assert(r.registration.ageDays > 1000);
  assert.equal(r.virustotal.stats.malicious, 3);
});

test('without a server key VirusTotal is "not-configured" and never called', async () => {
  const r = await domainCheck('example.com', new VirusTotal({}), '');
  assert.equal(r.virustotal.status, 'not-configured');
  assert(!requested.some(({ url }) => url.includes('virustotal')));
});

test('a key sent by the client is ignored', async () => {
  const r = await api('/api/domain', { host: 'example.com', key: KEY }, { vt: new VirusTotal({}), client: '' });
  assert.equal(r.virustotal.status, 'not-configured');
});

test('provider outages are reported as unavailable, never safe', async () => {
  globalThis.fetch = async () => {
    throw new Error('Provider offline');
  };
  const r = await domainCheck('example.com', vt(), '');
  for (const part of [r.threat, r.dns.a, r.registration]) assert.equal(part.status, 'unavailable');
  assert.equal(r.virustotal.status, 'unavailable');
});

test('input validation rejects IPs, paths, credentials and odd schemes', async () => {
  assert.throws(() => hostname('127.0.0.1'));
  assert.throws(() => hostname('example.com/path?secret'));
  assert.throws(() => hostname('localhost'));
  assert.throws(() => webUrl('javascript:alert(1)'));
  assert.throws(() => webUrl('https://user:pass@example.com/'));
  assert.throws(() => webUrl('https://example.com/' + 'a'.repeat(2100)));
  assert.equal(webUrl('https://Example.com/a?b=1#frag'), 'https://example.com/a?b=1');
  await assert.rejects(() => api('/api/hash', { hash: 'bad' }, { vt: vt() }));
  await assert.rejects(() => api('/api/nope', {}, { vt: vt() }));
  await assert.rejects(() => api('/api/domain', ['example.com'], { vt: vt() }));
});

test('hash lookup queries the file report only (no upload endpoint)', async () => {
  const r = await api('/api/hash', { hash: 'A'.repeat(64) }, { vt: vt(), client: '' });
  assert.equal(r.status, 'available');
  assert(requested.every(({ url }) => !url.includes('upload') && !url.endsWith('/urls')));
  assert(requested.some(({ url }) => url.endsWith('/files/' + 'a'.repeat(64))));
});

// ---- Routing (built bundle)

const post = (path, body, headers = {}) =>
  worker.fetch(
    new Request('https://phishlens.test' + path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...headers },
      body: typeof body === 'string' ? body : JSON.stringify(body),
    }),
    { VIRUSTOTAL_API_KEY: KEY },
  );

test('serves the app with a strict CSP', async () => {
  const r = await worker.fetch(new Request('https://phishlens.test/'), {});
  assert.equal(r.status, 200);
  assert.match(r.headers.get('Content-Security-Policy'), /script-src 'self'/);
  const html = await r.text();
  assert(html.includes('Enable live checks'));
  assert(!html.includes('vtKey'), 'no client-side key field');
});

test('serves the extension zip as a download', async () => {
  const r = await worker.fetch(new Request('https://phishlens.test/phishlens-extension.zip'), {});
  assert.equal(r.status, 200);
  assert.equal(r.headers.get('Content-Type'), 'application/zip');
  assert.match(r.headers.get('Content-Disposition'), /attachment/);
});

test('API rejects GET, cross-origin, non-JSON, bad JSON and oversized bodies', async () => {
  assert.equal((await worker.fetch(new Request('https://phishlens.test/api/domain'), {})).status, 405);
  assert.equal((await post('/api/domain', { host: 'example.com' }, { Origin: 'https://evil.example' })).status, 403);
  assert.equal((await post('/api/domain', { host: 'example.com' }, { 'Content-Type': 'text/plain' })).status, 415);
  assert.equal((await post('/api/domain', '{oops')).status, 400);
  assert.equal((await post('/api/domain', { host: 'x'.repeat(13_000) })).status, 413);
  assert.equal((await worker.fetch(new Request('https://phishlens.test/', { method: 'POST' }), {})).status, 405);
});

test('same-origin API call works end to end and never echoes the key', async () => {
  const r = await post('/api/url', { url: 'https://example.com/login' }, { Origin: 'https://phishlens.test' });
  assert.equal(r.status, 200);
  const text = await r.text();
  assert.equal(JSON.parse(text).virustotal.status, 'available');
  assert(!text.includes(KEY));
  assert.equal(r.headers.get('Cache-Control'), 'no-store');
});

test('a DKIM key lookup outage is reported as unavailable', async () => {
  globalThis.fetch = async () => {
    throw new Error('Provider offline');
  };
  const r = await post('/api/dkim-key', { domain: 'example.com', selector: 's1' });
  assert.equal(r.status, 200);
  assert.equal((await r.json()).status, 'unavailable');
  assert.equal((await post('/api/dkim-key', { domain: 'example.com', selector: '../x' })).status, 400);
});
