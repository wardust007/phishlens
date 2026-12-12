// PhishLens Worker: serves the embedded web app and the /api/* live checks.
// `assets` is injected by scripts/build.mjs.
import { api, ClientError } from './checks.mjs';
import { VirusTotal } from './virustotal.mjs';

const MAX_BODY_BYTES = 12_000;

const CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "connect-src 'self'",
  "img-src 'self' data:",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'self' https://chatgpt.com https://*.chatgpt.com",
].join('; ');

const BASE_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Strict-Transport-Security': 'max-age=31536000',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=()',
};

const json = (data, status = 200) =>
  Response.json(data, { status, headers: { ...BASE_HEADERS, 'Cache-Control': 'no-store' } });

// One client per isolate keeps the in-memory cache and quota counters warm.
let vtClient;
function virusTotal(env) {
  const key = env.VIRUSTOTAL_API_KEY ?? '';
  if (vtClient?.configuredWith !== key) {
    vtClient = new VirusTotal({
      apiKey: key,
      perMinute: Number(env.VIRUSTOTAL_PER_MINUTE) || undefined,
      perDay: Number(env.VIRUSTOTAL_PER_DAY) || undefined,
    });
    vtClient.configuredWith = key;
  }
  return vtClient;
}

/** The page's own origin (as seen directly or via the Host header) plus any ALLOWED_ORIGINS. */
function allowedOrigins(request, url, env) {
  const host = request.headers.get('Host');
  const extra = String(env.ALLOWED_ORIGINS ?? '').split(',').map((o) => o.trim()).filter(Boolean);
  return new Set([url.origin, ...(host ? [`https://${host}`] : []), ...extra]);
}

async function handleApi(request, url, env) {
  if (request.method !== 'POST') return json({ error: 'POST required' }, 405);

  // Same-origin JSON only. Rejecting other content types stops cross-site
  // "simple" form posts from spending the shared VirusTotal quota.
  const origin = request.headers.get('Origin');
  if (origin && !allowedOrigins(request, url, env).has(origin)) {
    return json({ error: 'Cross-origin requests are not allowed' }, 403);
  }
  if (!(request.headers.get('Content-Type') ?? '').toLowerCase().startsWith('application/json')) {
    return json({ error: 'Content-Type must be application/json' }, 415);
  }
  if (Number(request.headers.get('Content-Length') ?? 0) > MAX_BODY_BYTES) {
    return json({ error: 'Request too large' }, 413);
  }

  try {
    const raw = await request.text();
    if (raw.length > MAX_BODY_BYTES) return json({ error: 'Request too large' }, 413);
    let input;
    try {
      input = JSON.parse(raw);
    } catch {
      throw new ClientError('Invalid JSON');
    }
    const client = request.headers.get('CF-Connecting-IP') ?? '';
    return json(await api(url.pathname, input, { vt: virusTotal(env), client }));
  } catch (error) {
    if (error instanceof ClientError) return json({ error: error.message }, 400);
    console.error('PhishLens API error', error);
    return json({ error: 'Internal error' }, 500);
  }
}

const decoded = new Map();
function asset(path) {
  const entry = Object.hasOwn(assets, path) ? assets[path] : null;
  if (!entry) return null;
  if (!decoded.has(path)) decoded.set(path, Uint8Array.from(atob(entry.data), (c) => c.charCodeAt(0)));
  return { type: entry.type, bytes: decoded.get(path) };
}

function handleAsset(request, url) {
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    return new Response('Method not allowed', { status: 405, headers: { ...BASE_HEADERS, Allow: 'GET, HEAD' } });
  }
  const found = asset(url.pathname === '/' ? '/index.html' : url.pathname);
  if (!found) return new Response('Not found', { status: 404, headers: BASE_HEADERS });

  const headers = {
    ...BASE_HEADERS,
    'Content-Type': found.type,
    'Cache-Control': 'no-cache',
    'Content-Security-Policy': CSP,
  };
  if (found.type === 'application/zip') headers['Content-Disposition'] = 'attachment; filename="phishlens-extension.zip"';
  return new Response(request.method === 'HEAD' ? null : found.bytes, { headers });
}

export default {
  async fetch(request, env = {}) {
    const url = new URL(request.url);
    return url.pathname.startsWith('/api/') ? handleApi(request, url, env) : handleAsset(request, url);
  },
};
