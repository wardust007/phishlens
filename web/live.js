// Live checks in the web app: DNS, registration, malware DNS, VirusTotal,
// attachment hashing and DKIM. The VirusTotal key lives only on the server.
(function (root) {
  'use strict';

  const { el } = root.PhishUI;
  const MAX_HOSTS = 3;
  const MAX_FILES = 5;
  const MAX_FILE_BYTES = 10 * 1024 * 1024;
  const RISKY_EXTENSION = /\.(exe|scr|com|bat|cmd|ps1|vbs|js|jar|msi|lnk|hta|iso|img)$/i;
  const DOUBLE_EXTENSION = /\.[a-z0-9]{2,5}\.(exe|scr|js|lnk|vbs)$/i;
  const MACRO_OFFICE = /\.(docm|xlsm|pptm)$/i;

  async function callApi(path, body) {
    const response = await fetch(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(45000),
    });
    let data;
    try {
      data = await response.json();
    } catch {
      throw new Error('Live service returned an unreadable response.');
    }
    if (!response.ok) throw new Error(data.error || 'Live service unavailable.');
    return data;
  }

  /**
   * Classifies a VirusTotal result. Two or more engines flagging "malicious"
   * counts as a threat; a single engine or "suspicious" votes call for caution,
   * since single-engine hits are often false positives.
   */
  function vtVerdict(result) {
    if (!result || result.status !== 'available') {
      const labels = { 'not-found': 'No report', 'not-configured': 'Not configured', 'rate-limited': 'Busy, try later' };
      return { tone: 'neutral', label: labels[result?.status] || 'Unavailable', detail: result?.detail || '' };
    }
    const { malicious, suspicious, harmless, undetected } = result.stats;
    const counts = `${malicious} malicious · ${suspicious} suspicious · ${harmless} harmless · ${undetected} undetected`;
    if (malicious >= 2) return { tone: 'high', label: 'Flagged malicious', detail: counts, threat: true };
    if (malicious === 1 || suspicious > 0) return { tone: 'medium', label: 'Some engines flagged it', detail: counts, caution: true };
    return { tone: 'low', label: 'No engine flagged it', detail: counts + '. Not proof of safety.' };
  }

  function vtText(result) {
    const verdict = vtVerdict(result);
    if (result?.status !== 'available') return result?.status + ': ' + (result?.detail || '');
    const date = result.analyzedAt ? ' Last analysis: ' + result.analyzedAt.slice(0, 10) + '.' : '';
    return verdict.label + ': ' + verdict.detail + '.' + date + ' ' + result.detail + (result.cached ? ' (cached)' : '');
  }

  function toHex(buffer) {
    return Array.from(new Uint8Array(buffer), (b) => b.toString(16).padStart(2, '0')).join('');
  }

  async function inspectAttachment(file, live) {
    if (file.size > MAX_FILE_BYTES) return { name: file.name, skipped: 'Maximum size is 10 MB per file.' };
    const data = await file.arrayBuffer();
    const head = new Uint8Array(data, 0, Math.min(2, data.byteLength));
    const hash = toHex(await crypto.subtle.digest('SHA-256', data));

    const risks = [];
    if (RISKY_EXTENSION.test(file.name)) risks.push('Executable or script file type.');
    if (DOUBLE_EXTENSION.test(file.name)) risks.push('Double extension can disguise a file type.');
    if (head[0] === 0x4d && head[1] === 0x5a) risks.push('Windows executable signature (MZ), regardless of filename.');
    if (MACRO_OFFICE.test(file.name)) risks.push('Macro-enabled Office format.');
    if (head[0] === 0x50 && head[1] === 0x4b) risks.push('ZIP/container detected. Contents, macros and encrypted files are not unpacked or scanned.');

    let reputation = { status: 'not-checked', detail: 'Live checks are off; hash reputation was not checked.' };
    if (live) {
      try {
        reputation = await callApi('/api/hash', { hash });
      } catch (error) {
        reputation = { status: 'unavailable', detail: error.message };
      }
    }
    return { name: file.name, size: file.size, hash, risks, reputation };
  }

  function registrationText(r) {
    if (r.status !== 'available') return r.status + ': ' + r.detail;
    const caution = r.ageDays < 30 ? 'Recently registered; use extra caution.' : 'Age alone does not establish trust.';
    return `${r.domain} registered ${r.registered.slice(0, 10)} (${r.ageDays} days ago). ${caution}`;
  }

  /**
   * Runs the live checks and writes them into `parent`.
   * Returns { threat, caution, vt } where vt is the headline VirusTotal result.
   */
  async function run(assessment, options, parent) {
    const log = [];
    const outcome = { threat: false, caution: false, vt: null };

    const section = (title, text) => {
      parent.append(el('h3', title), el('p', text, 'deep-detail'));
      log.push(title + ': ' + text);
    };
    // The headline VirusTotal result: the exact-link report when there is one,
    // otherwise the first available domain or file report.
    const rank = (r) => (r?.status === 'available' ? 2 : r ? 1 : 0);
    const noteVt = (result, preferred) => {
      const verdict = vtVerdict(result);
      outcome.threat ||= Boolean(verdict.threat);
      outcome.caution ||= Boolean(verdict.caution);
      const better = preferred ? rank(result) >= rank(outcome.vt) : rank(result) > rank(outcome.vt);
      if (better) outcome.vt = result;
    };

    if (!options.live) {
      section('Live checks', 'Disabled. No domain, link or hash lookups were requested.');
    } else {
      if (options.url) {
        try {
          const { virustotal } = await callApi('/api/url', { url: options.url });
          section('VirusTotal link report', vtText(virustotal));
          noteVt(virustotal, true);
        } catch (error) {
          section('VirusTotal link report', 'unavailable: ' + error.message);
        }
      }

      const hosts = assessment.hosts.slice(0, MAX_HOSTS);
      for (const host of hosts) {
        section('Live checks // ' + host, 'DNS, registration, malware DNS and VirusTotal results follow.');
        try {
          const d = await callApi('/api/domain', { host });
          section('Malware DNS blocklist', d.threat.status + ': ' + (d.threat.detail || ''));
          if (d.threat.status === 'listed') outcome.threat = true;
          section('VirusTotal domain report', vtText(d.virustotal));
          noteVt(d.virustotal, false);
          section('Domain registration', registrationText(d.registration));
          for (const [label, key] of [['A', 'a'], ['AAAA', 'aaaa'], ['MX', 'mx'], ['SPF TXT', 'spf'], ['DMARC TXT', 'dmarc']]) {
            const r = d.dns[key];
            section('DNS ' + label, r.status + ': ' + (r.records?.join(' | ') || r.detail || 'No matching records.'));
          }
          section('Checked at', d.checkedAt);
        } catch (error) {
          section('Live checks unavailable', error.message + ' Offline pattern results still apply.');
        }
      }
      if (assessment.hosts.length > MAX_HOSTS) section('Lookup limit', `Only the first ${MAX_HOSTS} domains were queried.`);
      if (!hosts.length) section('Live checks', 'No domain found to query.');
    }

    if (options.mode === 'email') {
      let dkim = 'Upload the original .eml file for cryptographic verification. Pasted header claims are not trusted.';
      if (options.raw) {
        dkim = options.live
          ? await root.PhishDKIM.verify(options.raw).then((r) => r.status + ': ' + r.detail)
          : 'Enable live checks to retrieve the DKIM public key from DNS.';
      }
      section('DKIM signature', dkim);
      section(
        'SPF / DMARC authenticity',
        'SPF cannot be independently verified without a trusted SMTP client IP and envelope sender. DNS policy records are not authentication passes. This app does not issue an overall DMARC pass.',
      );
    }

    for (const file of options.files.slice(0, MAX_FILES)) {
      const r = await inspectAttachment(file, options.live);
      if (r.skipped) {
        section('Attachment // ' + r.name, r.skipped);
        continue;
      }
      const warnings = r.risks.length ? r.risks.join(' ') : 'No basic file-type warnings; this is not antivirus clearance.';
      section('Attachment // ' + r.name, `SHA-256: ${r.hash} · ${r.size} bytes. ${warnings} Reputation: ${vtText(r.reputation)}`);
      noteVt(r.reputation, false);
    }
    if (options.files.length > MAX_FILES) section('Attachment limit', `Only the first ${MAX_FILES} files were checked.`);

    assessment.findings.push(...log);
    return outcome;
  }

  root.PhishLive = Object.freeze({ run, vtVerdict, inspectAttachment });
})(globalThis);
