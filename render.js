// Turns a file's text into a self-contained HTML document for the sandbox.
//
// Nothing here is a security boundary on its own: the boundary is the
// sandboxed, opaque-origin iframe (see frame.html) plus the per-file
// Content-Security-Policy injected below. Parsing with DOMParser is inert:
// scripts don't run and nothing is fetched.

const MARKDOWN_EXT = ['md', 'markdown', 'mdown', 'mkd', 'mkdn', 'mdwn'];
const HTML_EXT = ['html', 'htm', 'xhtml'];
const TEXT_EXT = ['txt', 'text', 'log', 'csv', 'tsv', 'json', 'xml', 'yaml', 'yml'];

/** Decide how to show a file: 'markdown', 'html', 'text', or null. */
export function detectKind(name, mimeType) {
  const ext = String(name || '').toLowerCase().split('.').pop();
  const mime = String(mimeType || '').toLowerCase();
  if (MARKDOWN_EXT.includes(ext)) return 'markdown';
  if (HTML_EXT.includes(ext)) return 'html';
  if (mime === 'text/markdown' || mime === 'text/x-markdown') return 'markdown';
  if (mime === 'text/html' || mime === 'application/xhtml+xml') return 'html';
  if (TEXT_EXT.includes(ext) || mime.startsWith('text/') || mime === 'application/json') {
    return 'text';
  }
  return null;
}

/** Heuristic: NUL bytes in the first 8 KB mean it is not a text file. */
export function looksBinary(bytes) {
  const n = Math.min(bytes.length, 8192);
  for (let i = 0; i < n; i++) if (bytes[i] === 0) return true;
  return false;
}

/** The Content-Security-Policy every rendered file gets. */
export function buildCsp({ allowRemote = false, allowScripts = false } = {}) {
  const d = [];
  if (allowRemote) {
    d.push("default-src https: data: blob:");
    d.push("style-src https: data: 'unsafe-inline'");
  } else {
    d.push("default-src 'none'");
    d.push('img-src data: blob:');
    d.push('media-src data: blob:');
    d.push('font-src data:');
    d.push("style-src 'unsafe-inline'");
  }
  if (allowScripts) {
    d.push("script-src 'unsafe-inline' 'unsafe-eval' data: blob:" + (allowRemote ? ' https:' : ''));
  } else {
    d.push("script-src 'none'");
  }
  d.push("object-src 'none'");
  d.push("base-uri 'none'");
  d.push("form-action 'none'");
  return d.join('; ');
}

/** Sandbox flags for the frame that shows the file. Never allow-same-origin. */
export function sandboxFlags({ allowScripts = false } = {}) {
  const flags = ['allow-popups', 'allow-popups-to-escape-sandbox'];
  if (allowScripts) flags.unshift('allow-scripts');
  return flags.join(' ');
}

const RESOURCE_HINTS = /^(dns-prefetch|preconnect|prefetch|prerender|preload|modulepreload)$/i;

/**
 * Prepare an HTML document for the sandbox: inject the CSP and a no-referrer
 * policy as the very first things in <head>, drop meta refresh and <base>,
 * and make links open in a new tab (in-page "#" links are left alone).
 */
export function prepareHtml(source, options = {}) {
  // Inert: a DOMParser document has no window, so its scripts and inline
  // handlers never run and nothing loads. Chrome may still log "Executing
  // inline event handler violates ... Content Security Policy" for files with
  // onerror= etc. (or "Setting the document's base URI ... base-uri") because
  // it checks the parsed document against the viewer's CSP; nothing ran.
  const doc = new DOMParser().parseFromString(String(source), 'text/html');

  doc.querySelectorAll('meta[http-equiv]').forEach((m) => {
    if (m.getAttribute('http-equiv').trim().toLowerCase() === 'refresh') m.remove();
  });
  doc.querySelectorAll('base').forEach((b) => b.remove());

  if (!options.allowRemote) {
    // Resource hints can leak a DNS lookup or connection even when CSP blocks the fetch.
    doc.querySelectorAll('link[rel]').forEach((l) => {
      const rels = l.getAttribute('rel').split(/\s+/);
      if (rels.some((r) => RESOURCE_HINTS.test(r))) l.remove();
    });
  }

  doc.querySelectorAll('a[href], area[href]').forEach((a) => {
    const href = a.getAttribute('href').trim();
    if (href.startsWith('#')) return;
    a.setAttribute('target', '_blank');
    a.setAttribute('rel', 'noopener noreferrer');
  });

  const csp = doc.createElement('meta');
  csp.setAttribute('http-equiv', 'Content-Security-Policy');
  csp.setAttribute('content', buildCsp(options));
  const referrer = doc.createElement('meta');
  referrer.setAttribute('name', 'referrer');
  referrer.setAttribute('content', 'no-referrer');
  doc.head.prepend(csp, referrer);

  const doctype = doc.doctype ? new XMLSerializer().serializeToString(doc.doctype) + '\n' : '';
  return doctype + doc.documentElement.outerHTML;
}

function escapeHtml(s) {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

const DOC_STYLE = `
  :root { color-scheme: light dark; }
  body {
    margin: 0 auto; max-width: 52rem; padding: 2rem 1.5rem 4rem;
    font: 16px/1.6 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
    color: CanvasText; background: Canvas; overflow-wrap: break-word;
  }
  h1, h2 { border-bottom: 1px solid color-mix(in srgb, CanvasText 15%, transparent); padding-bottom: .3em; }
  h1, h2, h3, h4 { line-height: 1.25; margin: 1.6em 0 .6em; }
  a { color: LinkText; }
  img, video { max-width: 100%; }
  code, pre { font: 0.9em/1.5 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
  code { background: color-mix(in srgb, CanvasText 8%, transparent); padding: .15em .35em; border-radius: 4px; }
  pre { background: color-mix(in srgb, CanvasText 6%, transparent); padding: 1em; border-radius: 6px; overflow: auto; }
  pre code { background: none; padding: 0; }
  blockquote { margin: 0; padding: 0 1em; border-left: 4px solid color-mix(in srgb, CanvasText 20%, transparent); opacity: .85; }
  table { border-collapse: collapse; display: block; overflow: auto; }
  th, td { border: 1px solid color-mix(in srgb, CanvasText 20%, transparent); padding: .4em .8em; }
  hr { border: 0; border-top: 1px solid color-mix(in srgb, CanvasText 20%, transparent); }
  pre.plain { white-space: pre-wrap; background: none; padding: 0; font-size: 14px; }
`;

function wrapDocument(title, bodyHtml) {
  return `<!DOCTYPE html><html><head><meta charset="utf-8"><title>${escapeHtml(title)}</title>` +
    `<style>${DOC_STYLE}</style></head><body>${bodyHtml}</body></html>`;
}

let md = null;
function markdown() {
  if (!md) {
    if (typeof window.markdownit !== 'function') throw new Error('Markdown renderer failed to load.');
    // Raw HTML in Markdown is allowed and kept: it is shown in the same
    // sandbox as an HTML file, with scripts always off.
    md = window.markdownit({ html: true, linkify: true });
  }
  return md;
}

/**
 * Build the document for the sandbox.
 * kind: 'markdown' | 'html' | 'text'. Markdown and text never run scripts.
 */
export function buildDocument(kind, text, name, { allowRemote = false, allowScripts = false } = {}) {
  if (kind === 'html') {
    return prepareHtml(text, { allowRemote, allowScripts });
  }
  let body;
  if (kind === 'markdown') {
    body = markdown().render(text);
  } else {
    body = `<pre class="plain">${escapeHtml(text)}</pre>`;
  }
  return prepareHtml(wrapDocument(name, body), { allowRemote, allowScripts: false });
}
