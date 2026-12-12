// Offline functional validation: runs curated cases through the real engine.
// Not a real-world accuracy benchmark. Works in the browser and in Node (tests).
(function (root) {
  'use strict';

  const has = (r, text) => r.findings.some((f) => f.includes(text));

  const CASES = [
    {
      id: 'ordinary-domain', name: 'Ordinary domain', mode: 'domain', input: 'https://example.com',
      expected: 'No strong pattern warning; destination is example.com.',
      check: (r) => r.level === 'low' && r.hosts[0] === 'example.com',
    },
    {
      id: 'recognized-brand', name: 'Recognized brand domain', mode: 'domain', input: 'https://paypal.com',
      expected: 'No brand-impersonation warning for the recognized domain.',
      check: (r) => !has(r, 'impersonation'),
    },
    {
      id: 'brand-in-subdomain', name: 'Brand hidden in a misleading hostname', mode: 'domain',
      input: 'http://paypal.com.account-verify.example/login',
      expected: 'High concern, brand impersonation, and actual hostname identified.',
      check: (r) => r.level === 'high' && r.hosts[0] === 'paypal.com.account-verify.example' && has(r, 'impersonation'),
    },
    {
      id: 'at-sign', name: 'Misleading text before @', mode: 'domain', input: 'https://trusted.example@destination.example/login',
      expected: 'Identify destination.example as the real host and flag the @ construction.',
      check: (r) => r.hosts[0] === 'destination.example' && has(r, '@ sign'),
    },
    {
      id: 'encoded-domain', name: 'Internationalized domain encoding', mode: 'domain', input: 'https://xn--bcher-kva.example',
      expected: 'Explain punycode as a review signal, without claiming it proves phishing.',
      check: (r) => has(r, 'punycode'),
    },
    {
      id: 'ip-destination', name: 'IP-address destination', mode: 'domain', input: 'https://192.0.2.1',
      expected: 'Flag an IP address instead of a named website.',
      check: (r) => has(r, 'IP address'),
    },
    {
      id: 'shortener', name: 'Shortened link', mode: 'domain', input: 'https://bit.ly/example',
      expected: 'Explain that the final destination is unresolved in the offline check.',
      check: (r) => has(r, 'shortened link'),
    },
    {
      id: 'urgent-credential', name: 'Urgent credential request', mode: 'email',
      input: 'From: Support <help@paypa1.example>\nSubject: Urgent action required\nSend your password immediately at http://paypal.com.account-verify.example/login',
      expected: 'High concern with sensitive-information and urgency findings.',
      check: (r) => r.level === 'high' && has(r, 'sensitive credentials') && has(r, 'urgency'),
    },
    {
      id: 'ordinary-email', name: 'Ordinary meeting message', mode: 'email',
      input: 'From: Alex <alex@example.com>\nSubject: Meeting notes\nHere are the notes. See you on Tuesday.',
      expected: 'Few pattern signals; sender authenticity remains unverified.',
      check: (r) => r.level === 'low' && has(r, 'does not verify sender identity'),
    },
    {
      id: 'reply-to', name: 'Reply-To domain mismatch', mode: 'email',
      input: 'From: Alex <alex@example.com>\nReply-To: alex@different.example\nSubject: Update\nPlease see the notes.',
      expected: 'Warn that the Reply-To domain differs.',
      check: (r) => has(r, 'Reply-To domain differs'),
    },
    {
      id: 'expected-domain', name: 'Expected organization mismatch', mode: 'email',
      sender: 'support@different.example', organization: 'example.com', input: 'Subject: Update\nPlease review your account.',
      expected: 'Warn that the sender domain does not match the supplied organization.',
      check: (r) => has(r, 'does not match the expected'),
    },
    {
      id: 'invalid-scheme', name: 'Unsupported link scheme', mode: 'domain', input: 'javascript://example.com',
      expected: 'Reject the input instead of producing a reassuring assessment.', error: true,
    },
  ];

  function runCase(engine, c) {
    const base = { id: c.id, name: c.name, input: c.input, expected: c.expected };
    try {
      const r = engine.analyze(c.mode, c.input, c.sender || '', c.organization || '');
      return { ...base, passed: !c.error && Boolean(c.check(r)), observed: { level: r.level, domains: r.hosts, findings: r.findings } };
    } catch (error) {
      return { ...base, passed: Boolean(c.error), observed: { error: error.message } };
    }
  }

  function run(engine) {
    const results = CASES.map((c) => runCase(engine, c));
    return {
      suite: 'PhishLens offline functional validation',
      version: 1,
      runAt: new Date().toISOString(),
      passed: results.filter((r) => r.passed).length,
      total: results.length,
      scope: 'Curated functional checks only. No network calls. These results do not measure real-world detection accuracy, false-positive rate, live-provider availability, attachment safety, or DKIM verification.',
      results,
    };
  }

  root.PhishValidation = Object.freeze({ run });

  // Browser wiring (skipped in Node and in the extension).
  if (typeof document === 'undefined' || !document.getElementById('runValidation')) return;

  const { $, el, downloadText } = root.PhishUI;
  const output = $('validationResults');
  const download = $('downloadValidation');
  let report = null;

  function renderCase(result) {
    const details = el('details', null, 'validation-case');
    const observed = result.observed.error || result.observed.level + ' concern; destination(s): ' + result.observed.domains.join(', ');
    details.append(
      el('summary', (result.passed ? 'PASS' : 'FAIL') + ' // ' + result.name),
      el('pre', result.input),
      el('p', 'Expected: ' + result.expected),
      el('p', 'Observed: ' + observed),
    );
    if (result.observed.findings) {
      const list = el('ul');
      for (const finding of result.observed.findings) list.append(el('li', finding));
      details.append(list);
    }
    return details;
  }

  $('runValidation').addEventListener('click', () => {
    try {
      report = run(root.PhishEngine);
      output.replaceChildren(
        el('p', `${report.passed} of ${report.total} functional checks passed. These are curated examples, not a detection-accuracy benchmark.`, 'validation-summary'),
        ...report.results.map(renderCase),
      );
      download.disabled = false;
    } catch (error) {
      report = null;
      download.disabled = true;
      output.replaceChildren(el('p', 'Validation could not run: ' + error.message));
    }
  });

  download.addEventListener('click', () => {
    if (report) downloadText('phishlens-validation.json', JSON.stringify(report, null, 2), 'application/json');
  });
})(globalThis);
