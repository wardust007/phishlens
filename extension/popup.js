// Extension popup: offline pattern checks only. No network requests.
(function (root) {
  'use strict';

  // The hosted web app that runs live checks. Change this to point at your own deployment.
  const WEB_APP_URL = 'https://phishlens-check.maythamlucky.chatgpt.site/';

  const { $, setupForm, renderAssessment, reportButton } = root.PhishUI;
  const { PhishEngine } = root;

  const form = setupForm({
    copy: {
      domain: { placeholder: 'e.g. example.com or https://example.com/login', hint: 'Paste a domain or a complete web address.' },
      email: {
        placeholder: 'Paste the email message here. Include headers if available.',
        hint: 'Paste the email subject and body. Add sender details for more context.',
      },
    },
  });

  function scan(event) {
    event.preventDefault();
    $('error').textContent = '';
    try {
      const assessment = PhishEngine.analyze(form.mode, $('input').value, $('sender').value, $('expected').value);
      const view = renderAssessment($('result'), assessment, {
        intro: 'Offline pattern assessment. This is not a probability of phishing.',
      });
      view.live.remove();
      view.verdicts.remove();
      $('result').append(
        reportButton(assessment, 'Limitations: offline pattern checks only. No live reputation, DNS, domain age, attachment or sender authentication checks.'),
      );
    } catch (error) {
      $('error').textContent = error.message;
    }
  }

  // activeTab grants the current tab's URL only because the user opened the popup there.
  async function useCurrentPage() {
    $('error').textContent = '';
    try {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (!tab?.url || !/^https?:\/\//i.test(tab.url)) {
        throw new Error('Open a normal HTTP or HTTPS web page, then try again.');
      }
      form.setMode('domain');
      $('input').value = tab.url;
      $('scanForm').requestSubmit();
    } catch (error) {
      $('error').textContent = error.message || 'Unable to read this page. Paste the address instead.';
    }
  }

  // Prefill the web app with the domain only (never the full link) when one is entered.
  function liveCheckUrl() {
    const url = new URL(WEB_APP_URL);
    try {
      url.searchParams.set('domain', PhishEngine.parse($('input').value).hostname);
    } catch {
      // No valid domain entered: open the web app without a prefill.
    }
    return url.href;
  }

  $('scanForm').addEventListener('submit', scan);
  $('currentPage').addEventListener('click', useCurrentPage);
  $('openLive').href = WEB_APP_URL;
  $('openLive').addEventListener('click', (event) => {
    event.currentTarget.href = liveCheckUrl();
  });
})(globalThis);
