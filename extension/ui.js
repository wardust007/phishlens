// Shared UI for the web app and the extension popup (copied into extension/ by
// scripts/build.mjs). All text is set with textContent, never parsed as HTML.
(function (root) {
  'use strict';

  const $ = (id) => document.getElementById(id);

  function el(tag, text, className) {
    const node = document.createElement(tag);
    if (text != null) node.textContent = text;
    if (className) node.className = className;
    return node;
  }

  const LEVEL_LABELS = { high: 'High concern', medium: 'Needs a closer look', low: 'Few pattern signals' };

  const EXAMPLES = {
    suspicious: {
      domain: 'http://paypal.com.account-verify.example/login',
      email:
        'Subject: Urgent! Your account will be suspended\nFrom: Support <help@paypa1.example>\n\n' +
        'Verify your password immediately at http://paypal.com.account-verify.example/login',
    },
    ordinary: {
      domain: 'https://example.com',
      email: 'From: Alex <alex@example.com>\nSubject: Meeting notes\n\nHi, here are the notes from our meeting. See you on Tuesday.',
    },
  };

  /**
   * Wires the Domain/Email tabs and example buttons.
   * `copy` holds the placeholder and hint text for each mode.
   * Returns a getter for the current mode.
   */
  function setupForm({ copy, onModeChange }) {
    let mode = 'domain';

    function setMode(next) {
      mode = next;
      const email = mode === 'email';
      $('domainTab').setAttribute('aria-selected', String(!email));
      $('emailTab').setAttribute('aria-selected', String(email));
      $('emailFields').hidden = !email;
      $('sender').disabled = !email;
      $('expected').disabled = !email;
      $('input').value = '';
      $('input').placeholder = copy[mode].placeholder;
      $('hint').textContent = copy[mode].hint;
      $('error').textContent = '';
      onModeChange?.(mode);
    }

    function fillExample(kind) {
      $('input').value = EXAMPLES[kind][mode];
      $('sender').value = '';
      $('expected').value = '';
      $('error').textContent = '';
    }

    $('domainTab').addEventListener('click', () => setMode('domain'));
    $('emailTab').addEventListener('click', () => setMode('email'));
    $('suspicious').addEventListener('click', () => fillExample('suspicious'));
    $('ordinary').addEventListener('click', () => fillExample('ordinary'));
    setMode('domain');

    return {
      get mode() {
        return mode;
      },
      setMode,
    };
  }

  /** Renders the offline assessment. Returns handles the caller can update later. */
  function renderAssessment(container, assessment, { intro }) {
    container.className = 'card result filled';
    const badge = el('span', LEVEL_LABELS[assessment.level], 'badge ' + assessment.level);
    const verdicts = el('div', null, 'verdicts');
    const findings = el('ul');
    for (const finding of assessment.findings) findings.append(el('li', finding));
    if (!assessment.findings.length) findings.append(el('li', 'No strong warning patterns found.'));
    const live = el('div', null, 'live');
    const next = el('p', assessment.next, 'next');

    container.replaceChildren(
      badge,
      el('h2', 'Your scan results'),
      el('div', assessment.hosts.length ? 'Domains: ' + assessment.hosts.join(', ') : 'Email content assessment', 'target'),
      verdicts,
      el('p', intro),
      findings,
      live,
      next,
    );
    return { badge, verdicts, live, next };
  }

  /** Builds a verdict tile (PhishLens vs VirusTotal side by side); appends it when a parent is given. */
  function verdictTile(parent, { source, label, detail, tone, link }) {
    const tile = el('div', null, 'verdict ' + (tone || 'neutral'));
    tile.append(el('span', source, 'verdict-source'), el('strong', label));
    if (detail) tile.append(el('span', detail, 'verdict-detail'));
    if (link) {
      const a = el('a', 'Open report ↗');
      a.href = link;
      a.target = '_blank';
      a.rel = 'noopener noreferrer';
      tile.append(a);
    }
    parent?.append(tile);
    return tile;
  }

  function downloadText(filename, text, type = 'text/plain') {
    const url = URL.createObjectURL(new Blob([text], { type }));
    const a = el('a');
    a.href = url;
    a.download = filename;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function reportButton(assessment, limitations) {
    const button = el('button', '↓ Download report', 'download');
    button.type = 'button';
    button.addEventListener('click', () => {
      const lines = [
        'PhishLens scan',
        new Date().toISOString(),
        'Assessment: ' + assessment.level,
        'Domains: ' + (assessment.hosts.join(', ') || 'none'),
        ...assessment.findings,
        assessment.next,
        limitations,
      ];
      downloadText('phishlens-report.txt', lines.join('\n\n'));
    });
    return button;
  }

  root.PhishUI = Object.freeze({ $, el, setupForm, renderAssessment, verdictTile, reportButton, downloadText, LEVEL_LABELS });
})(globalThis);
