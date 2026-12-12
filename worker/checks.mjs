// Live checks: DNS, registration age (RDAP), malware DNS and VirusTotal.
// Every provider failure is reported as "unavailable", never as safe.

const PROVIDER_TIMEOUT_MS = 10_000;
const RDAP_TIMEOUT_MS = 7_000;
const MAX_URL_LENGTH = 2_048;
const DNS_TYPES = { A: 1, AAAA: 28, MX: 15, TXT: 16 };
const RDAP_KNOWN = {
  com: 'https://rdap.verisign.com/com/v1/',
  net: 'https://rdap.verisign.com/net/v1/',
};

/** An error whose message is safe to show to the caller (HTTP 400). */
export class ClientError extends Error {}

async function getJson(url, init = {}, timeout = PROVIDER_TIMEOUT_MS) {
  const response = await fetch(url, { ...init, signal: AbortSignal.timeout(timeout) });
  if (!response.ok) throw new Error(`Provider returned HTTP ${response.status}`);
  return response.json();
}

async function attempt(check) {
  try {
    return await check();
  } catch (error) {
    return { status: 'unavailable', detail: error.message };
  }
}

const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;

/** Validates a bare public domain name (no scheme, path, port or IP). */
export function hostname(value) {
  if (typeof value !== 'string' || !/^[a-z0-9.-]{1,253}$/i.test(value)) {
    throw new ClientError('A domain name without a path is required.');
  }
  const host = new URL('https://' + value).hostname;
  const labels = host.split('.');
  if (labels.length < 2 || !labels.every((label) => LABEL.test(label)) || /^\d+(\.\d+){3}$/.test(host)) {
    throw new ClientError('A valid public domain name is required.');
  }
  return host;
}

/** Validates an http(s) link and returns its normalized form. */
export function webUrl(value) {
  if (typeof value !== 'string' || value.length > MAX_URL_LENGTH) {
    throw new ClientError('A web address up to 2,048 characters is required.');
  }
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new ClientError('A valid web address is required.');
  }
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) {
    throw new ClientError('Only plain HTTP or HTTPS web addresses can be looked up.');
  }
  hostname(url.hostname);
  url.hash = '';
  return url.href;
}

export async function dns(name, type) {
  const answer = await getJson(`https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${type}`);
  if (answer.Status !== 0 && answer.Status !== 3) throw new Error(`DNS resolver status ${answer.Status}`);
  return {
    status: answer.Status === 3 ? 'NXDOMAIN' : 'OK',
    records: (answer.Answer ?? []).filter((r) => r.type === DNS_TYPES[type]).map((r) => r.data),
  };
}

async function txt(name, pattern) {
  const result = await dns(name, 'TXT');
  return { ...result, records: result.records.filter((r) => pattern.test(r)) };
}

async function malwareDns(host) {
  const answer = await getJson(
    `https://security.cloudflare-dns.com/dns-query?name=${encodeURIComponent(host)}&type=A`,
    { headers: { accept: 'application/dns-json' } },
  );
  if (answer.Status !== 0 && answer.Status !== 3) throw new Error(`Threat resolver status ${answer.Status}`);
  const blocked = (answer.Answer ?? []).some((r) => r.data === '0.0.0.0' || r.data === '::');
  return {
    status: blocked ? 'listed' : 'not-listed',
    source: 'Cloudflare 1.1.1.2 malware-blocking resolver',
    detail: blocked
      ? 'Blocked by Cloudflare malware DNS intelligence.'
      : 'Not blocked by this malware DNS list. This is not a clean verdict; phishing-only sites can be missed.',
  };
}

let rdapBootstrap;

async function rdapBase(host) {
  const tld = host.split('.').at(-1);
  if (RDAP_KNOWN[tld]) return RDAP_KNOWN[tld];
  rdapBootstrap ??= getJson('https://data.iana.org/rdap/dns.json').catch((error) => {
    rdapBootstrap = undefined;
    throw error;
  });
  const { services = [] } = await rdapBootstrap;
  const base = services.find(([suffixes]) => suffixes.includes(tld))?.[1]?.find((u) => u.startsWith('https://'));
  if (!base) throw new Error('No HTTPS RDAP service for this domain suffix');
  return base.endsWith('/') ? base : base + '/';
}

async function registration(host) {
  const base = await rdapBase(host);
  // Walk up from the full host to the registrable domain (at most 4 steps).
  for (let name = host, step = 0; step < 4 && name.includes('.'); step++) {
    const response = await fetch(`${base}domain/${encodeURIComponent(name)}`, {
      signal: AbortSignal.timeout(RDAP_TIMEOUT_MS),
    });
    if (response.ok) {
      const record = await response.json();
      const domain = record.ldhName || name;
      const event = record.events?.find((e) => e.eventAction === 'registration');
      if (!event) return { status: 'unknown', domain, detail: 'Registry did not supply a registration date.' };
      const date = new Date(event.eventDate);
      if (!Number.isFinite(date.getTime())) throw new Error('Invalid registry date');
      return {
        status: 'available',
        domain,
        registered: date.toISOString(),
        ageDays: Math.max(0, Math.floor((Date.now() - date.getTime()) / 86_400_000)),
        source: 'RDAP registry registration record',
      };
    }
    if (response.status !== 404) throw new Error(`RDAP returned HTTP ${response.status}`);
    name = name.slice(name.indexOf('.') + 1);
  }
  return { status: 'unknown', detail: 'No registration record found. Subdomains do not have separate registration ages.' };
}

export async function domainCheck(value, vt, client) {
  const host = hostname(value);
  const [a, aaaa, mx, spf, dmarc, threat, reg, virustotal] = await Promise.all([
    attempt(() => dns(host, 'A')),
    attempt(() => dns(host, 'AAAA')),
    attempt(() => dns(host, 'MX')),
    attempt(() => txt(host, /v=spf1/i)),
    attempt(() => txt('_dmarc.' + host, /v=DMARC1/i)),
    attempt(() => malwareDns(host)),
    attempt(() => registration(host)),
    attempt(() => vt.domain(host, client)),
  ]);
  return {
    host,
    checkedAt: new Date().toISOString(),
    dns: { a, aaaa, mx, spf, dmarc },
    threat,
    registration: reg,
    virustotal,
  };
}

export async function urlCheck(value, vt, client) {
  const url = webUrl(value);
  return { url, checkedAt: new Date().toISOString(), virustotal: await attempt(() => vt.url(url, client)) };
}

export async function hashCheck(value, vt, client) {
  if (typeof value !== 'string' || !/^[a-f0-9]{64}$/i.test(value)) throw new ClientError('Invalid SHA-256 hash');
  return attempt(() => vt.file(value.toLowerCase(), client));
}

export async function dkimKey(input) {
  const domain = hostname(input.domain);
  if (typeof input.selector !== 'string' || !/^[a-z0-9_-]{1,63}(?:\.[a-z0-9_-]{1,63}){0,3}$/i.test(input.selector)) {
    throw new ClientError('Invalid DKIM selector');
  }
  return attempt(() => dns(`${input.selector}._domainkey.${domain}`, 'TXT'));
}

const ROUTES = {
  '/api/domain': (input, ctx) => domainCheck(input.host, ctx.vt, ctx.client),
  '/api/url': (input, ctx) => urlCheck(input.url, ctx.vt, ctx.client),
  '/api/hash': (input, ctx) => hashCheck(input.hash, ctx.vt, ctx.client),
  '/api/dkim-key': (input) => dkimKey(input),
};

export async function api(path, input, ctx) {
  const route = Object.hasOwn(ROUTES, path) ? ROUTES[path] : null;
  if (!route) throw new ClientError('Unknown API route');
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new ClientError('A JSON object is required.');
  return route(input, ctx);
}
