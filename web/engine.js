// PhishLens offline pattern engine. Shared by the web app and the extension
// (scripts/build.mjs copies this file into extension/). Pure: no DOM, no network.
(function (root) {
  'use strict';

  const BRANDS = ['paypal', 'google', 'microsoft', 'apple', 'amazon', 'facebook', 'netflix', 'chase', 'outlook', 'dropbox'];
  const OFFICIAL_DOMAINS = {
    google: ['google.com', 'google.co.uk'],
    microsoft: ['microsoft.com', 'microsoftonline.com', 'live.com'],
    apple: ['apple.com', 'icloud.com'],
    amazon: ['amazon.com', 'amazon.co.uk'],
    outlook: ['outlook.com', 'live.com'],
  };
  const SHORTENERS = new Set(['bit.ly', 'tinyurl.com', 't.co', 'is.gd', 'ow.ly']);
  const MAX_LINKS = 50;

  const LANGUAGE_SIGNALS = [
    {
      weight: 20,
      pattern: /\b(urgent|immediately|within \d+ hours|act now|final warning|account.{0,20}(suspend|clos|terminat)\w*)\b/i,
      message: 'The message uses urgency or threatens account restrictions to pressure you into acting.',
    },
    {
      weight: 25,
      pattern: /\b(password|passcode|verification code|one.time code|social security|credit card|bank details|seed phrase)\b/i,
      message: 'The message mentions sensitive credentials or financial information. Do not share them by email or through an unverified link.',
    },
    {
      weight: 20,
      pattern: /\b(gift cards?|wire transfer|bitcoin|crypto(?:currency)?|payment overdue)\b/i,
      message: 'The message includes a payment or money-transfer request that should be verified through a trusted channel.',
    },
    {
      weight: 20,
      pattern: /\b(you(?:'ve| have)? won|lottery|claim your prize|free money)\b/i,
      message: 'The message uses prize or reward language, a common phishing lure.',
    },
  ];

  const NEXT_STEPS = {
    high: 'Avoid the links and do not reply with personal information. Contact the organization using its official app or a known phone number.',
    medium: 'Pause before acting. Verify the sender or destination through an independently trusted website or contact.',
    low: 'Few suspicious patterns were found. Verify unexpected requests independently; this result does not establish that the content is safe.',
  };

  /** Levenshtein edit distance. */
  function distance(a, b) {
    let previous = Array.from({ length: b.length + 1 }, (_, j) => j);
    for (let i = 1; i <= a.length; i++) {
      const current = [i];
      for (let j = 1; j <= b.length; j++) {
        current[j] = Math.min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      }
      previous = current;
    }
    return previous[b.length];
  }

  const VALID_LABEL = /^[a-z\d](?:[a-z\d-]*[a-z\d])?$/i;

  /** Parses a domain or http(s) address, accepting defanged forms like hxxp:// and [.]. */
  function parse(raw) {
    const input = String(raw)
      .trim()
      .replace(/\[\.\]/g, '.')
      .replace(/^hxxps:/i, 'https:')
      .replace(/^hxxp:/i, 'http:');
    if (!input || /\s/.test(input)) throw new Error('Enter a single domain or web address without spaces.');

    let url;
    try {
      url = new URL(/^[a-z][a-z\d+.-]*:\/\//i.test(input) ? input : 'https://' + input);
    } catch {
      throw new Error('Enter a valid domain or web address, such as example.com.');
    }

    const host = url.hostname;
    const isIpv6 = host.includes(':');
    const labelsOk = host.split('.').every((label) => label && label.length <= 63 && (isIpv6 || VALID_LABEL.test(label)));
    if (!['https:', 'http:'].includes(url.protocol) || (!host.includes('.') && !isIpv6) || !labelsOk) {
      throw new Error('Enter a valid domain or HTTP/HTTPS web address.');
    }
    return url;
  }

  function analyze(mode, text, sender = '', expected = '') {
    const findings = [];
    const hosts = new Set();
    let score = 0;

    const add = (weight, message) => {
      if (findings.includes(message)) return;
      score += weight;
      findings.push(message);
    };

    function inspectDomain(raw) {
      const url = parse(raw);
      const host = url.hostname.toLowerCase();
      const labels = host.split('.');
      hosts.add(host);

      if (url.protocol === 'http:') add(15, 'This link uses HTTP, which does not encrypt the connection. HTTPS alone would not prove legitimacy.');
      if (url.username || url.password) add(35, 'The link contains text before an @ sign. The actual destination is ' + host + '.');
      if (/^\d+\.\d+\.\d+\.\d+$/.test(host) || host.includes(':')) add(25, 'The destination is an IP address rather than a named website.');
      if (host.includes('xn--')) add(25, 'The domain uses internationalized encoding (punycode). Check the spelling carefully for lookalike characters.');
      if (labels.length >= 5) add(15, 'The domain has many subdomains, which can make the real destination hard to recognize.');
      if ((host.match(/-/g) || []).length >= 3) add(10, 'The domain contains several hyphens, a pattern sometimes used in imitation websites.');
      if (SHORTENERS.has(host)) add(20, 'This is a shortened link. Its final destination cannot be determined by this offline check.');

      const digitsAsLetters = host.replace(/0/g, 'o').replace(/1/g, 'l').split('.');
      for (const brand of BRANDS) {
        const official = OFFICIAL_DOMAINS[brand] || [brand + '.com'];
        if (official.some((d) => host === d || host.endsWith('.' + d))) continue;
        const resembles =
          labels.some((l) => l.includes(brand)) ||
          digitsAsLetters.includes(brand) ||
          labels.slice(0, -1).some((l) => l.length >= 4 && distance(l, brand) <= 1);
        if (resembles) add(40, 'Possible ' + brand + ' impersonation: the hostname resembles the brand but is outside the recognized domains in this tool.');
      }

      if (expected) {
        const organization = parse(expected).hostname.toLowerCase();
        if (host !== organization && !host.endsWith('.' + organization)) {
          add(30, 'The domain ' + host + ' does not match the expected organization domain ' + organization + '.');
        }
      }
    }

    function inspectEmail() {
      if (!text.trim()) throw new Error('Paste an email message to check.');
      if (expected) parse(expected);
      const unfolded = text.replace(/\r?\n[ \t]+/g, ' ');

      let from = sender.trim();
      if (!from) {
        const header = unfolded.match(/^From:\s*(.+)$/im);
        const address = header && header[1].match(/<?([a-z\d.!#$%&'*+/=?^_`{|}~-]+@[^\s<>]+)>?/i);
        if (address) from = address[1];
      }

      if (from) {
        const match = from.match(/^[^\s@]+@([^\s@]+)$/);
        if (!match) throw new Error('Enter a valid sender email address.');
        inspectDomain(match[1]);
        const replyTo = unfolded.match(/^Reply-To:\s*(.+)$/im);
        const replyDomain = replyTo && replyTo[1].match(/@([^\s>]+)/);
        if (replyDomain && replyDomain[1].toLowerCase() !== match[1].toLowerCase()) {
          add(20, 'The Reply-To domain differs from the sender domain. This can be legitimate, but deserves verification.');
        }
      }

      const links = [...new Set([...text.matchAll(/https?:\/\/[^\s<>"']+/gi)].map((m) => m[0].replace(/[).,;!?]+$/, '')))];
      let unparsable = 0;
      for (const link of links.slice(0, MAX_LINKS)) {
        try {
          inspectDomain(link);
        } catch {
          unparsable++;
        }
      }
      if (unparsable) add(10, 'Some web addresses could not be parsed. Inspect them independently.');
      if (links.length > MAX_LINKS) add(0, 'Only the first ' + MAX_LINKS + ' unique links were checked.');

      for (const signal of LANGUAGE_SIGNALS) if (signal.pattern.test(text)) add(signal.weight, signal.message);

      if (!from) add(0, 'No sender address was provided or found. Sender domain checks could not run.');
      add(0, 'The pattern assessment alone does not verify sender identity.');
    }

    if (mode === 'domain') inspectDomain(text);
    else inspectEmail();

    const level = score >= 55 ? 'high' : score >= 20 ? 'medium' : 'low';
    return { mode, level, score: Math.min(score, 100), hosts: [...hosts], findings, next: NEXT_STEPS[level] };
  }

  root.PhishEngine = Object.freeze({ analyze, parse });
  if (typeof module !== 'undefined') module.exports = root.PhishEngine;
})(typeof globalThis !== 'undefined' ? globalThis : this);
