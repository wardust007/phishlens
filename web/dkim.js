// DKIM verification (RFC 6376) for the first signature of an original .eml.
// Supports complete-body RSA-SHA256 with simple or relaxed canonicalization.
(function (root) {
  'use strict';

  const toBytes = (binary) => Uint8Array.from(binary, (c) => c.charCodeAt(0));
  const toBase64 = (buffer) => btoa(String.fromCharCode(...new Uint8Array(buffer)));
  const stripSpace = (s) => s.replace(/\s/g, '');
  const unfold = (s) => s.replace(/\r\n[ \t]+/g, ' ');

  class DkimError extends Error {}

  /** Splits a raw message into header fields and body (CRLF-normalized). */
  function splitMessage(raw) {
    const normalized = raw.replace(/\r?\n/g, '\r\n');
    const end = normalized.indexOf('\r\n\r\n');
    if (end < 0) throw new DkimError('Original email headers and body are required. Upload the original .eml file.');
    const fields = normalized
      .slice(0, end)
      .split(/\r\n(?![ \t])/)
      .map((raw) => ({ name: raw.slice(0, raw.indexOf(':')).trim().toLowerCase(), raw }));
    return { fields, body: normalized.slice(end + 4) };
  }

  function parseTags(value) {
    const tags = {};
    for (const part of unfold(value).split(';')) {
      const eq = part.indexOf('=');
      if (eq <= 0) continue;
      const key = part.slice(0, eq).trim().toLowerCase();
      if (Object.hasOwn(tags, key)) throw new DkimError('Duplicate DKIM tag');
      tags[key] = part.slice(eq + 1).trim();
    }
    return tags;
  }

  function canonicalHeader(raw, relaxed) {
    if (!relaxed) return raw + '\r\n';
    const colon = raw.indexOf(':');
    return raw.slice(0, colon).trim().toLowerCase() + ':' + unfold(raw.slice(colon + 1)).replace(/[ \t]+/g, ' ').trim() + '\r\n';
  }

  function canonicalBody(body, relaxed) {
    let lines = body.split('\r\n');
    if (relaxed) lines = lines.map((line) => line.replace(/[ \t]+/g, ' ').replace(/ +$/, ''));
    while (lines.length && lines.at(-1) === '') lines.pop();
    if (lines.length) return lines.join('\r\n') + '\r\n';
    return relaxed ? '' : '\r\n';
  }

  /** The signature header with the b= value emptied, as signed. */
  function withoutSignatureValue(raw) {
    const colon = raw.indexOf(':');
    return raw.slice(0, colon + 1) + raw.slice(colon + 1).replace(/(^|;)(\s*b\s*=)[^;]*/i, '$1$2');
  }

  const defaultKeyQuery = async (domain, selector) => {
    const response = await fetch('/api/dkim-key', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain, selector }),
      signal: AbortSignal.timeout(20000),
    });
    const data = await response.json();
    if (!response.ok) throw new DkimError(data.error || 'DKIM key lookup unavailable');
    return data;
  };

  function checkKeyRecord(key, signature) {
    if (key.v && key.v !== 'DKIM1') throw new DkimError('Invalid DKIM key version');
    if (signature.i) {
      const identity = signature.i.slice(signature.i.lastIndexOf('@') + 1).toLowerCase();
      const domain = signature.d.toLowerCase();
      if (identity !== domain && !identity.endsWith('.' + domain)) throw new DkimError('DKIM identity is outside signing domain');
      if (key.t?.split(':').includes('s') && identity !== domain) throw new DkimError('DKIM identity violates strict key constraint');
    }
    if (key.k && key.k.toLowerCase() !== 'rsa') throw new DkimError('DKIM key algorithm is unsupported');
    if (key.h && !key.h.toLowerCase().split(':').includes('sha256')) throw new DkimError('DKIM key does not allow SHA-256');
    if (!key.p) throw new DkimError('DKIM key was revoked');
    if (key.s && !key.s.split(':').some((s) => s === '*' || s === 'email')) throw new DkimError('DKIM key is not authorized for email');
    if (key.t?.split(':').includes('y')) throw new DkimError('DKIM DNS key is in testing mode');
  }

  async function verify(raw, keyQuery = defaultKeyQuery) {
    let message;
    try {
      message = splitMessage(raw);
    } catch (error) {
      return { status: 'not-verified', detail: error.message };
    }

    const signatureField = message.fields.find((f) => f.name === 'dkim-signature');
    if (!signatureField) {
      return { status: 'not-verified', detail: 'No DKIM signature found. Pasted Authentication-Results headers are not trusted.' };
    }

    try {
      const sig = parseTags(signatureField.raw.slice(signatureField.raw.indexOf(':') + 1));
      if (sig.v !== '1' || sig.a?.toLowerCase() !== 'rsa-sha256' || 'l' in sig || !sig.d || !sig.s || !sig.h || !sig.b || !sig.bh) {
        return {
          status: 'unsupported',
          detail: 'Supported verification: complete-body RSA-SHA256 DKIM. Other algorithms and partial-body signatures are not verified.',
        };
      }

      const [headerMode, bodyMode = 'simple'] = (sig.c || 'simple/simple').toLowerCase().split('/');
      if (![headerMode, bodyMode].every((m) => m === 'simple' || m === 'relaxed')) throw new DkimError('Unsupported DKIM canonicalization');
      if (sig.x && (!/^\d+$/.test(sig.x) || Number(sig.x) * 1000 < Date.now())) {
        return { status: 'failed', detail: 'The DKIM signature has expired or has an invalid expiry.' };
      }
      if (sig.t && Number(sig.t) * 1000 > Date.now() + 300000) throw new DkimError('DKIM signature timestamp is in the future');

      const signedNames = sig.h.toLowerCase().split(':').map((s) => s.trim());
      if (!signedNames.includes('from') || message.fields.filter((f) => f.name === 'from').length !== 1) {
        throw new DkimError('DKIM must sign exactly one From header');
      }

      const bodyHash = toBase64(await crypto.subtle.digest('SHA-256', toBytes(canonicalBody(message.body, bodyMode === 'relaxed'))));
      if (bodyHash !== stripSpace(sig.bh)) {
        return { status: 'failed', detail: 'DKIM body hash does not match. The original message may have been modified.' };
      }

      // Signed headers are taken from the bottom up, each instance at most once.
      const relaxed = headerMode === 'relaxed';
      const used = new Set();
      let signed = '';
      for (const name of signedNames) {
        for (let i = message.fields.length - 1; i >= 0; i--) {
          const field = message.fields[i];
          if (!used.has(i) && field.name === name && field !== signatureField) {
            used.add(i);
            signed += canonicalHeader(field.raw, relaxed);
            break;
          }
        }
      }
      signed += canonicalHeader(withoutSignatureValue(signatureField.raw), relaxed).replace(/\r\n$/, '');

      const answer = await keyQuery(sig.d, sig.s);
      if (answer.status === 'unavailable') throw new DkimError('DKIM key lookup unavailable: ' + answer.detail);
      const records = (answer.records || []).map((r) => r.replace(/"\s*"/g, '').replace(/^"|"$/g, ''));
      const keyRecords = records.filter((r) => /(?:^|;)\s*p\s*=/.test(r));
      if (keyRecords.length !== 1) throw new DkimError('DKIM DNS key is missing or ambiguous');
      const keyTags = parseTags(keyRecords[0]);
      checkKeyRecord(keyTags, sig);

      const algorithm = { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' };
      const publicKey = await crypto.subtle.importKey('spki', toBytes(atob(stripSpace(keyTags.p))), algorithm, false, ['verify']);
      if (publicKey.algorithm.modulusLength < 1024) throw new DkimError('DKIM RSA key is too small');
      const valid = await crypto.subtle.verify(algorithm.name, publicKey, toBytes(atob(stripSpace(sig.b))), toBytes(signed));
      if (!valid) return { status: 'failed', detail: 'DKIM cryptographic signature verification failed.' };

      const fromField = unfold(message.fields.find((f) => f.name === 'from').raw);
      const addresses = [...fromField.matchAll(/@([a-z0-9.-]+)/gi)];
      if (addresses.length !== 1) throw new DkimError('From address is ambiguous');
      const aligned = addresses[0][1].toLowerCase() === sig.d.toLowerCase();
      return {
        status: 'verified',
        detail:
          'Valid RSA-SHA256 DKIM signature for ' + sig.d + '. ' +
          (aligned
            ? 'The signing domain exactly matches the From domain.'
            : 'The signing domain does not exactly match the From domain; sender identity is not established.') +
          ' Only the first DKIM signature was checked. SPF and overall DMARC are not verified.',
      };
    } catch (error) {
      return { status: 'not-verified', detail: error.message || 'DKIM verification failed.' };
    }
  }

  root.PhishDKIM = Object.freeze({ verify, splitMessage, canonicalBody, canonicalHeader });
})(globalThis);
