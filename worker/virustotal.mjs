// VirusTotal API v3 client: looks up EXISTING reports only.
// Nothing is ever uploaded or submitted for a new scan.
//
// The API key comes only from the server environment (VIRUSTOTAL_API_KEY).
// It is never accepted from a request and never returned in a response.

const VT_API = 'https://www.virustotal.com/api/v3';
const VT_GUI = 'https://www.virustotal.com/gui';
const REQUEST_TIMEOUT_MS = 8_000;
const FOUND_TTL_S = 6 * 60 * 60;
const NOT_FOUND_TTL_S = 60 * 60;
const MEMORY_CACHE_MAX = 500;
const RATE_LIMIT_COOLDOWN_MS = 60_000;
const CACHE_ORIGIN = 'https://vt-cache.phishlens.invalid';

// Free public API: 4 lookups a minute, 500 a day. Override for paid tiers.
const DEFAULT_PER_MINUTE = 4;
const DEFAULT_PER_DAY = 500;
// Fair share per visitor, so one client cannot drain the shared daily quota.
const PER_CLIENT_PER_HOUR = 20;

const KEY_PATTERN = /^[a-f0-9]{64}$/i;

/** Sliding one-minute window plus a UTC-day counter. Per Worker isolate: best effort. */
export class QuotaLimiter {
  constructor({ perMinute = DEFAULT_PER_MINUTE, perDay = DEFAULT_PER_DAY, now = Date.now } = {}) {
    this.perMinute = perMinute;
    this.perDay = perDay;
    this.now = now;
    this.minute = [];
    this.day = { key: '', count: 0 };
    this.blockedUntil = 0;
  }

  /** Returns 0 when a request may go out now, else milliseconds to wait. */
  take() {
    const now = this.now();
    if (now < this.blockedUntil) return this.blockedUntil - now;

    const dayKey = new Date(now).toISOString().slice(0, 10);
    if (this.day.key !== dayKey) this.day = { key: dayKey, count: 0 };
    if (this.day.count >= this.perDay) return Date.parse(dayKey + 'T00:00:00Z') + 86_400_000 - now;

    this.minute = this.minute.filter((t) => now - t < 60_000);
    if (this.minute.length >= this.perMinute) return 60_000 - (now - this.minute[0]);

    this.minute.push(now);
    this.day.count += 1;
    return 0;
  }

  /** VirusTotal answered 429: stop calling it for a while. */
  backOff(ms = RATE_LIMIT_COOLDOWN_MS) {
    this.blockedUntil = Math.max(this.blockedUntil, this.now() + ms);
  }
}

/** Per-client hourly allowance, keyed by IP. Bounded memory. */
export class ClientLimiter {
  constructor({ perHour = PER_CLIENT_PER_HOUR, now = Date.now, maxClients = 5_000 } = {}) {
    Object.assign(this, { perHour, now, maxClients, clients: new Map() });
  }

  allow(client) {
    if (!client) return true;
    const now = this.now();
    const entry = this.clients.get(client);
    if (!entry || now - entry.start >= 3_600_000) {
      if (this.clients.size >= this.maxClients) this.clients.clear();
      this.clients.set(client, { start: now, count: 1 });
      return true;
    }
    if (entry.count >= this.perHour) return false;
    entry.count += 1;
    return true;
  }
}

/** Small LRU in front of the platform cache. */
class MemoryCache {
  constructor(max = MEMORY_CACHE_MAX, now = Date.now) {
    Object.assign(this, { max, now, map: new Map() });
  }

  get(key) {
    const hit = this.map.get(key);
    if (!hit) return null;
    this.map.delete(key);
    if (hit.expires <= this.now()) return null;
    this.map.set(key, hit);
    return hit.value;
  }

  set(key, value, ttlSeconds) {
    this.map.delete(key);
    if (this.map.size >= this.max) this.map.delete(this.map.keys().next().value);
    this.map.set(key, { value, expires: this.now() + ttlSeconds * 1000 });
  }
}

const platformCache = () => (typeof caches !== 'undefined' && caches.default) || null;

/** VirusTotal URL identifier: unpadded base64url of the URL. */
export function urlId(url) {
  const bytes = new TextEncoder().encode(url);
  let binary = '';
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function summarize(kind, data) {
  const attributes = data?.attributes ?? {};
  const s = attributes.last_analysis_stats ?? {};
  const count = (n) => (Number.isFinite(n) && n >= 0 ? n : 0);
  const guiPath = { domain: 'domain', url: 'url', file: 'file' }[kind];
  return {
    status: 'available',
    stats: {
      malicious: count(s.malicious),
      suspicious: count(s.suspicious),
      harmless: count(s.harmless),
      undetected: count(s.undetected),
    },
    analyzedAt: attributes.last_analysis_date
      ? new Date(attributes.last_analysis_date * 1000).toISOString()
      : null,
    reportUrl: data?.id ? `${VT_GUI}/${guiPath}/${encodeURIComponent(data.id)}` : null,
  };
}

const NOTES = {
  domain: 'Existing VirusTotal report for this domain. PhishLens never submits anything for scanning.',
  url: 'Existing VirusTotal report for this exact link. PhishLens never submits anything for scanning.',
  file: 'Existing VirusTotal report for this SHA-256 hash. The file itself was never uploaded.',
};

export class VirusTotal {
  constructor({ apiKey, perMinute, perDay, fetchImpl = (...a) => fetch(...a), now = Date.now } = {}) {
    this.apiKey = KEY_PATTERN.test(apiKey ?? '') ? apiKey : null;
    this.misconfigured = Boolean(apiKey) && !this.apiKey;
    this.fetch = fetchImpl;
    this.quota = new QuotaLimiter({ perMinute, perDay, now });
    this.clients = new ClientLimiter({ now });
    this.memory = new MemoryCache(MEMORY_CACHE_MAX, now);
  }

  domain(host, client) {
    return this.#lookup('domain', `domains/${encodeURIComponent(host)}`, client);
  }

  url(url, client) {
    return this.#lookup('url', `urls/${urlId(url)}`, client);
  }

  file(sha256, client) {
    return this.#lookup('file', `files/${sha256}`, client);
  }

  async #lookup(kind, path, client) {
    if (!this.apiKey) {
      return {
        status: 'not-configured',
        detail: this.misconfigured
          ? 'The server VirusTotal key is malformed. Ask the site owner to check it.'
          : 'VirusTotal is not configured on this server.',
      };
    }

    const cacheKey = `${CACHE_ORIGIN}/${path}`;
    const cached = await this.#read(cacheKey);
    if (cached) return { ...cached, cached: true };

    if (!this.clients.allow(client)) {
      return { status: 'rate-limited', detail: 'Hourly VirusTotal lookup allowance reached for your connection. Try again later.' };
    }
    const wait = this.quota.take();
    if (wait > 0) {
      return {
        status: 'rate-limited',
        retryAfterSeconds: Math.ceil(wait / 1000),
        detail: 'The shared VirusTotal quota is busy. Try again in about ' + Math.ceil(wait / 1000) + ' seconds.',
      };
    }

    let response;
    try {
      response = await this.fetch(`${VT_API}/${path}`, {
        headers: { 'x-apikey': this.apiKey, accept: 'application/json' },
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });
    } catch (error) {
      const timedOut = error?.name === 'TimeoutError' || error?.name === 'AbortError';
      return { status: 'unavailable', detail: timedOut ? 'VirusTotal did not answer in time.' : 'VirusTotal could not be reached.' };
    }

    if (response.status === 404) {
      const result = { status: 'not-found', detail: 'VirusTotal has no existing report. That is not evidence of safety.' };
      await this.#write(cacheKey, result, NOT_FOUND_TTL_S);
      return result;
    }
    if (response.status === 429) {
      this.quota.backOff();
      return { status: 'rate-limited', retryAfterSeconds: 60, detail: 'VirusTotal quota reached. Try again in a minute.' };
    }
    if (response.status === 401 || response.status === 403) {
      return { status: 'unavailable', detail: 'VirusTotal rejected the server key. Ask the site owner to check it.' };
    }
    if (!response.ok) {
      return { status: 'unavailable', detail: `VirusTotal returned HTTP ${response.status}.` };
    }

    let body;
    try {
      body = await response.json();
    } catch {
      return { status: 'unavailable', detail: 'VirusTotal returned an unreadable response.' };
    }
    const result = { ...summarize(kind, body?.data), detail: NOTES[kind] };
    await this.#write(cacheKey, result, FOUND_TTL_S);
    return result;
  }

  async #read(key) {
    const hit = this.memory.get(key);
    if (hit) return hit;
    try {
      const stored = await platformCache()?.match(key);
      if (!stored) return null;
      const value = await stored.json();
      this.memory.set(key, value, NOT_FOUND_TTL_S);
      return value;
    } catch {
      return null;
    }
  }

  async #write(key, value, ttlSeconds) {
    this.memory.set(key, value, ttlSeconds);
    try {
      await platformCache()?.put(
        key,
        new Response(JSON.stringify(value), {
          headers: { 'content-type': 'application/json', 'cache-control': `max-age=${ttlSeconds}` },
        }),
      );
    } catch {
      // Platform cache is optional; the in-memory cache still applies.
    }
  }
}
