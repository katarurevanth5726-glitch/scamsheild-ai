(function () {
  'use strict';
  function initShareButtons() {
    document.querySelectorAll('.share-btn').forEach(function (btn) {
      if (btn.dataset.shareInitialized) return;
      btn.dataset.shareInitialized = 'true';

      btn.addEventListener('click', async function () {
        var url = btn.getAttribute('data-url') || window.location.href;
        var title = btn.getAttribute('data-title') || document.title;
        var isCopy = btn.classList.contains('copy-btn');

        if (!isCopy && navigator.share) {
          try {
            await navigator.share({ title: title, url: url });
            return;
          } catch (err) {
            if (err.name === 'AbortError') return;
          }
        }

        if (navigator.clipboard && navigator.clipboard.writeText) {
          try {
            await navigator.clipboard.writeText(url);
            var span = btn.querySelector('span');
            var originalText = span ? span.textContent : '';
            btn.classList.add('copied');
            if (span) span.textContent = 'Link Copied!';
            setTimeout(function () {
              btn.classList.remove('copied');
              if (span) span.textContent = originalText;
            }, 2500);
          } catch (clipErr) {
            window.prompt('Copy link to share:', url);
          }
        } else {
          window.prompt('Copy link to share:', url);
        }
      });
    });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initShareButtons);
  } else {
    initShareButtons();
  }
})();

