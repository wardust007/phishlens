// Web app controller: offline assessment first, then live checks, with the
// PhishLens and VirusTotal verdicts shown side by side.
(function (root) {
  'use strict';

  const { $, el, setupForm, renderAssessment, verdictTile, reportButton, LEVEL_LABELS } = root.PhishUI;
  const { PhishEngine, PhishLive } = root;
  const MAX_EML_BYTES = 2 * 1024 * 1024;
  const LEVEL_TONE = { high: 'high', medium: 'medium', low: 'low' };

  let originalEmail = null;
  let busy = false;

  const form = setupForm({
    copy: {
      domain: { placeholder: 'e.g. example.com or https://example.com/login', hint: 'Paste a domain or a complete web address.' },
      email: {
        placeholder: 'Paste email text, or upload the original .eml for DKIM.',
        hint: 'For DKIM verification, upload the original .eml file without editing it.',
      },
    },
    onModeChange(mode) {
      $('eml').hidden = mode !== 'email';
      $('emlLabel').hidden = mode !== 'email';
      $('eml').value = '';
      originalEmail = null;
    },
  });

  // The .eml is kept byte-for-byte (as a binary string) so DKIM can verify it.
  $('eml').addEventListener('change', async () => {
    const file = $('eml').files[0];
    originalEmail = null;
    if (!file) return;
    if (file.size > MAX_EML_BYTES) {
      $('error').textContent = 'Email file must be 2 MB or smaller.';
      return;
    }
    const bytes = new Uint8Array(await file.arrayBuffer());
    let raw = '';
    for (let i = 0; i < bytes.length; i += 8192) raw += String.fromCharCode(...bytes.subarray(i, i + 8192));
    originalEmail = raw;
    $('input').value = raw;
    $('error').textContent = '';
  });

  /** The exact link to look up on VirusTotal: only for a pasted address with a path or query. */
  function linkToLookUp(mode, input) {
    if (mode !== 'domain') return null;
    const url = PhishEngine.parse(input);
    if (url.username || url.password) return null;
    return url.pathname !== '/' || url.search ? url.href.replace(/#.*$/, '') : null;
  }

  function vtTile(result, live) {
    if (!live) return verdictTile(null, { source: 'VirusTotal', label: 'Live checks off', tone: 'neutral' });
    if (!result) return verdictTile(null, { source: 'VirusTotal', label: 'No lookup made', tone: 'neutral' });
    const verdict = PhishLive.vtVerdict(result);
    return verdictTile(null, {
      source: 'VirusTotal',
      label: verdict.label,
      detail: verdict.detail,
      tone: verdict.tone,
      link: result.reportUrl,
    });
  }

  async function scan(event) {
    event.preventDefault();
    if (busy) return;
    $('error').textContent = '';
    const button = $('scanForm').querySelector('button[type=submit]');

    try {
      const mode = form.mode;
      const input = $('input').value;
      const assessment = PhishEngine.analyze(mode, input, $('sender').value, $('expected').value);
      const options = {
        mode,
        live: $('live').checked,
        url: linkToLookUp(mode, input),
        files: [...$('files').files],
        raw: mode === 'email' && originalEmail && input === originalEmail ? originalEmail : null,
      };

      busy = true;
      button.disabled = true;
      button.textContent = 'Checking…';

      const view = renderAssessment($('result'), assessment, {
        intro: 'Pattern assessment plus the live checks listed below. This is not a probability of phishing.',
      });
      verdictTile(view.verdicts, {
        source: 'PhishLens',
        label: LEVEL_LABELS[assessment.level],
        detail: `Pattern score ${assessment.score}/100`,
        tone: LEVEL_TONE[assessment.level],
      });
      const pending = verdictTile(view.verdicts, { source: 'VirusTotal', label: options.live ? 'Checking…' : 'Live checks off' });

      try {
        const outcome = await PhishLive.run(assessment, options, view.live);
        pending.replaceWith(vtTile(outcome.vt, options.live));
        if (outcome.threat) {
          assessment.level = 'high';
          assessment.next = 'A live threat source flagged this domain, link or file. Do not open it. Verify with your security team.';
          view.badge.className = 'badge high';
          view.badge.textContent = 'Live threat detected';
        } else if (outcome.caution && assessment.level === 'low') {
          assessment.level = 'medium';
          assessment.next = 'A live source raised a flag. Pause and verify the destination independently before acting.';
          view.badge.className = 'badge medium';
          view.badge.textContent = LEVEL_LABELS.medium;
        }
        view.next.textContent = assessment.next;
      } catch (error) {
        pending.replaceWith(vtTile({ status: 'unavailable', detail: error.message }, true));
        const message = 'Additional checks incomplete: ' + error.message;
        view.live.append(el('p', message));
        assessment.findings.push(message);
      }

      $('result').append(
        reportButton(
          assessment,
          'Not a safety guarantee. Existing threat reports and limited attachment checks can miss threats. SPF and overall DMARC are not verified.',
        ),
      );
    } catch (error) {
      $('error').textContent = error.message;
    } finally {
      busy = false;
      button.disabled = false;
      button.replaceChildren(document.createTextNode('Check for phishing '), el('span', '↗'));
    }
  }

  $('scanForm').addEventListener('submit', scan);

  // The extension's "Live checks in web app" link passes ?domain=… to prefill (never auto-scans).
  const incoming = new URL(location.href).searchParams.get('domain');
  if (incoming) {
    try {
      $('input').value = PhishEngine.parse(incoming).hostname;
    } catch {
      // Ignore a malformed prefill.
    }
  }
})(globalThis);
