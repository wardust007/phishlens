import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import { webcrypto } from 'node:crypto';
import { SHARED_FILES, EXTENSION_FILES } from '../scripts/build.mjs';

/** Loads browser scripts into a fresh sandbox with a minimal DOM stub. */
function load(...files) {
  const nodes = new Map();
  const node = () => ({ addEventListener() {}, setAttribute() {}, files: [], append() {}, replaceChildren() {} });
  const context = {
    document: { getElementById: (id) => nodes.get(id) ?? nodes.set(id, node()).get(id), createElement: node },
    crypto: webcrypto,
    URL, TextEncoder, Uint8Array, AbortSignal, atob, btoa, console, setTimeout,
  };
  context.globalThis = context;
  vm.createContext(context);
  for (const file of files) vm.runInContext(fs.readFileSync(file, 'utf8'), context, { filename: file });
  return context;
}

test('engine: all 12 validation cases pass, and the suite catches an always-low detector', () => {
  const { PhishEngine, PhishValidation } = load('web/engine.js', 'web/ui.js', 'web/validation.js');
  const report = PhishValidation.run(PhishEngine);
  assert.equal(report.total, 12);
  assert.equal(report.passed, 12, JSON.stringify(report.results.filter((r) => !r.passed), null, 2));
  const broken = PhishValidation.run({ analyze: () => ({ level: 'low', hosts: ['example.com'], findings: [] }) });
  assert(broken.passed < broken.total);
});

test('engine: language signals match inflected words and avoid "won\'t"', () => {
  const { PhishEngine } = load('web/engine.js');
  const email = (body) => PhishEngine.analyze('email', 'From: a@example.com\n\n' + body).findings;
  assert(email('Your account will be suspended today.').some((f) => f.includes('urgency')));
  assert(!email("Sorry, I won't make it on Tuesday.").some((f) => f.includes('prize')));
  assert(email('Congratulations, you have won a car').some((f) => f.includes('prize')));
});

test('engine: defanged input and duplicate hosts', () => {
  const { PhishEngine } = load('web/engine.js');
  assert.equal(PhishEngine.parse('hxxps://example[.]com/x').hostname, 'example.com');
  const r = PhishEngine.analyze('email', 'From: a@example.com\n\nhttps://example.com/a https://example.com/b');
  assert.deepEqual([...r.hosts], ['example.com']);
  assert.throws(() => PhishEngine.analyze('domain', 'two words'));
});

test('DKIM: valid signatures verify; tampered body or headers fail (both canonicalizations)', async () => {
  const { PhishDKIM: D } = load('web/dkim.js');
  const pair = await webcrypto.subtle.generateKey(
    { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true,
    ['sign', 'verify'],
  );
  const publicKey = Buffer.from(await webcrypto.subtle.exportKey('spki', pair.publicKey)).toString('base64');
  const lookup = async () => ({ records: ['"v=DKIM1; k=rsa; p=' + publicKey + '"'] });

  for (const canon of ['relaxed/relaxed', 'simple/simple']) {
    const relaxed = canon.startsWith('relaxed');
    const from = 'From: Alice <alice@example.com>';
    const subject = 'Subject: Test message';
    const body = 'Hello world\r\n';
    const bh = Buffer.from(await webcrypto.subtle.digest('SHA-256', Buffer.from(D.canonicalBody(body, relaxed)))).toString('base64');
    const header = `DKIM-Signature: v=1; a=rsa-sha256; c=${canon}; d=example.com; s=test; h=from:subject; bh=${bh}; b=`;
    const signed = D.canonicalHeader(from, relaxed) + D.canonicalHeader(subject, relaxed) + D.canonicalHeader(header, relaxed).replace(/\r\n$/, '');
    const b = Buffer.from(await webcrypto.subtle.sign('RSASSA-PKCS1-v1_5', pair.privateKey, Buffer.from(signed))).toString('base64');
    const raw = [from, subject, header + b, '', body].join('\r\n');

    assert.equal((await D.verify(raw, lookup)).status, 'verified', canon);
    assert.equal((await D.verify(raw.replace('Hello world', 'Modified body'), lookup)).status, 'failed', canon);
    assert.equal((await D.verify(raw.replace('Subject: Test message', 'Subject: Forged'), lookup)).status, 'failed', canon);
  }

  assert.equal((await D.verify('From: a@example.com\r\n\r\nHi')).status, 'not-verified');
  const outage = await D.verify(
    'From: a@example.com\r\nDKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=x; h=from; bh=frcCV1k9oG9oKj3dpUqdJg1PxRT2RSN/XKdLCPjaYaY=; b=AA==\r\n\r\n',
    async () => ({ status: 'unavailable', detail: 'Provider offline' }),
  );
  assert.equal(outage.status, 'not-verified');
  assert.match(outage.detail, /unavailable/);
});

test('VirusTotal verdicts: 2+ malicious is a threat, 1 or suspicious is caution, none is not "safe"', () => {
  const { PhishLive } = load('web/engine.js', 'web/ui.js', 'web/live.js');
  const stats = (malicious, suspicious = 0) => ({ status: 'available', stats: { malicious, suspicious, harmless: 50, undetected: 10 } });
  assert.equal(PhishLive.vtVerdict(stats(2)).threat, true);
  assert.equal(PhishLive.vtVerdict(stats(1)).caution, true);
  assert.equal(PhishLive.vtVerdict(stats(0, 1)).caution, true);
  const clean = PhishLive.vtVerdict(stats(0));
  assert(!clean.threat && !clean.caution);
  assert.match(clean.detail, /Not proof of safety/);
  assert.equal(PhishLive.vtVerdict({ status: 'not-found', detail: 'x' }).label, 'No report');
  assert.equal(PhishLive.vtVerdict({ status: 'rate-limited', detail: 'x' }).tone, 'neutral');
});

test('extension: shared files match web/, manifest is minimal, nothing remote', () => {
  for (const name of SHARED_FILES) {
    assert.equal(fs.readFileSync('extension/' + name, 'utf8'), fs.readFileSync('web/' + name, 'utf8'), name + ' is out of sync: run the build');
  }
  for (const name of EXTENSION_FILES) assert(fs.existsSync('extension/' + name), 'missing ' + name);

  const manifest = JSON.parse(fs.readFileSync('extension/manifest.json', 'utf8'));
  assert.equal(manifest.manifest_version, 3);
  assert.deepEqual(manifest.permissions, ['activeTab']);
  assert.equal(manifest.host_permissions, undefined);
  assert.equal(manifest.background, undefined);
  assert.equal(manifest.content_scripts, undefined);

  const popup = fs.readFileSync('extension/popup.html', 'utf8');
  for (const [, src] of popup.matchAll(/<script src="([^"]+)"/g)) assert(fs.existsSync('extension/' + src), src);
  assert(!/<script>(?!<\/script>)/.test(popup), 'no inline scripts (blocked by the extension CSP)');
  for (const file of ['popup.js', 'ui.js', 'engine.js']) {
    const source = fs.readFileSync('extension/' + file, 'utf8');
    assert(!/\bfetch\(|XMLHttpRequest|innerHTML|eval\(/.test(source), file + ' must stay offline and DOM-safe');
  }
});

test('web pages: no inline scripts or handlers, and no innerHTML in any script', () => {
  for (const page of ['web/index.html', 'extension/popup.html']) {
    const html = fs.readFileSync(page, 'utf8');
    assert(!/\son[a-z]+=/i.test(html), page + ' has an inline event handler');
    assert(!/<script(?![^>]*\ssrc=)/i.test(html), page + ' has an inline script');
  }
  for (const file of fs.readdirSync('web').filter((f) => f.endsWith('.js'))) {
    assert(!/innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(/.test(fs.readFileSync('web/' + file, 'utf8')), file);
  }
});
