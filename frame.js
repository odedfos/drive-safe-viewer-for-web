// Runs inside frame.html, in an opaque-origin sandbox. See frame.html.
'use strict';

(function () {
  // Never grant these, whatever the viewer asks for.
  const ALLOWED_FLAGS = new Set([
    'allow-scripts',
    'allow-popups',
    'allow-popups-to-escape-sandbox',
  ]);

  // Only the page that embeds us may talk to us.
  if (window.parent === window) {
    document.body.textContent = 'This page only works inside the viewer.';
    return;
  }

  let current = null;

  window.addEventListener('message', (event) => {
    if (event.source !== window.parent) return;
    const msg = event.data;
    if (!msg || msg.type !== 'render' || typeof msg.html !== 'string') return;

    const flags = String(msg.sandbox || '')
      .split(/\s+/)
      .filter((f) => ALLOWED_FLAGS.has(f));

    if (current) current.remove();
    const inner = document.createElement('iframe');
    // Set sandbox before srcdoc so the document never loads unsandboxed.
    inner.setAttribute('sandbox', flags.join(' '));
    inner.setAttribute('referrerpolicy', 'no-referrer');
    inner.setAttribute('title', 'Rendered file');
    inner.srcdoc = msg.html;
    document.body.appendChild(inner);
    current = inner;
  });

  window.parent.postMessage({ type: 'ready' }, '*');
})();
