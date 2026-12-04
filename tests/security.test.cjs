// Security tests: open hostile files in the real viewer (in Chromium) and
// check that nothing escapes the sandbox.
//
// Run: npm test   (or: node --test tests/)
//
// The viewer is served from a local test server that also records every
// request to /beacon/... . A hostile file that manages to make any network
// request, navigate the viewer or touch its page shows up here as a failure.

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright');

const ROOT = path.resolve(__dirname, '..');
const FIXTURES = path.join(__dirname, 'fixtures');
const TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.md': 'text/markdown; charset=utf-8',
};

let server;
let baseUrl;
let browser;
const beacons = [];

before(async () => {
  server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://localhost');
    if (url.pathname.startsWith('/beacon/')) {
      beacons.push(url.pathname);
      res.writeHead(204).end();
      return;
    }
    // /no-csp/... serves the viewer with its own CSP removed, to show that
    // safety doesn't depend on it.
    const noCsp = url.pathname.startsWith('/no-csp/');
    const rel = noCsp ? url.pathname.slice('/no-csp'.length) : url.pathname;
    const file = path.normalize(path.join(ROOT, decodeURIComponent(rel === '/' ? '/index.html' : rel)));
    if (!file.startsWith(ROOT + path.sep) || !fs.existsSync(file) || fs.statSync(file).isDirectory()) {
      res.writeHead(404).end();
      return;
    }
    res.writeHead(200, { 'Content-Type': TYPES[path.extname(file)] || 'application/octet-stream' });
    if (rel === '/config.js') {
      // Tests never talk to Google: serve an empty config whatever the repo holds.
      res.end("export const CONFIG = Object.freeze({ clientId: '', apiKey: '', appId: '' });\n");
      return;
    }
    if (noCsp && file.endsWith('index.html')) {
      const html = fs.readFileSync(file, 'utf8').replace(/<meta http-equiv="Content-Security-Policy"[^>]*>/, '');
      assert.ok(!html.includes('Content-Security-Policy"'), 'test setup: CSP not removed');
      res.end(html);
      return;
    }
    fs.createReadStream(file).pipe(res);
  });
  // WebSocket upgrade attempts count as escapes too.
  server.on('upgrade', (req, socket) => { beacons.push(req.url); socket.destroy(); });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  baseUrl = `http://127.0.0.1:${server.address().port}`;
  browser = await chromium.launch();
});

after(async () => {
  await browser?.close();
  await new Promise((resolve) => server?.close(resolve));
});

async function openViewer(prefix = '') {
  const page = await browser.newPage();
  const problems = [];
  page.on('pageerror', (err) => problems.push(`page error: ${err.message}`));
  page.on('console', (msg) => {
    // Violations inside the sandbox are expected (that's the point); the
    // viewer page and its own scripts must run without any.
    if (msg.type() !== 'error') return;
    const where = msg.location().url;
    if (!/\/(index\.html|app\.js|render\.js|config\.js)$/.test(where)) return;
    // Known and harmless: Chrome checks DOMParser documents (inline
    // handlers, <base>) against the viewer's CSP, though such documents never
    // run scripts or load anything. See SECURITY.md.
    if (where.endsWith('/render.js') && /Content Security Policy/.test(msg.text())) return;
    problems.push(`console (${where}): ${msg.text()}`);
  });
  page.on('dialog', (d) => d.accept());
  await page.goto(`${baseUrl}${prefix}/index.html`);
  return { page, problems };
}

async function openLocal(page, fixture) {
  await page.setInputFiles('#local-file', path.join(FIXTURES, fixture));
  await page.waitForSelector('#viewer iframe');
}

function fileFrame(page) {
  return page.frameLocator('#viewer iframe').frameLocator('iframe');
}

async function settle(page) {
  // Give any stray request, redirect or script time to fire.
  await page.waitForTimeout(1500);
}

test('viewer page loads cleanly with no Drive config', async () => {
  const { page, problems } = await openViewer();
  await page.waitForTimeout(300);
  assert.equal(await page.isVisible('#empty'), true);
  assert.equal(await page.isVisible('#setup-hint'), true);
  assert.deepEqual(problems, []);
  await page.close();
});

test('hostile HTML, default settings: renders, but no scripts and no requests', async () => {
  beacons.length = 0;
  const { page, problems } = await openViewer();
  await openLocal(page, 'hostile.html');
  const frame = fileFrame(page);
  await frame.locator('h1').waitFor();
  await settle(page);

  assert.equal(await frame.locator('#result').textContent(), 'NO-SCRIPT');
  assert.deepEqual(beacons, []);
  assert.equal(await page.title(), 'hostile.html · Drive Safe Viewer');
  assert.equal(new URL(page.url()).pathname, '/index.html');
  assert.match(await page.textContent('#safety'), /no scripts · no network/);
  assert.deepEqual(problems, []);
  await page.close();
});

test('hostile HTML, scripts on: scripts run but stay boxed in', async () => {
  beacons.length = 0;
  const { page, problems } = await openViewer();
  await openLocal(page, 'hostile.html');
  await page.check('#allow-scripts');
  const frame = fileFrame(page);
  await frame.locator('#result', { hasText: 'SCRIPT-RAN' }).waitFor();
  await settle(page);

  const result = await frame.locator('#result').textContent();
  assert.doesNotMatch(result, /OPEN/, `something was reachable: ${result}`);
  for (const blocked of ['top-blocked', 'parent-blocked', 'storage-blocked', 'topnav-blocked', 'fetch-blocked']) {
    assert.match(result, new RegExp(blocked));
  }
  assert.deepEqual(beacons, []);
  assert.equal(await page.title(), 'hostile.html · Drive Safe Viewer');
  assert.equal(new URL(page.url()).pathname, '/index.html');
  assert.deepEqual(problems, []);
  await page.close();
});

test('hostile Markdown: raw HTML and javascript: links do nothing', async () => {
  beacons.length = 0;
  const { page, problems } = await openViewer();
  await openLocal(page, 'hostile.md');
  const frame = fileFrame(page);
  await frame.locator('h1', { hasText: 'Markdown test file' }).waitFor();
  assert.equal(await page.isVisible('#scripts-toggle'), false, 'Markdown must not offer scripts');

  // markdown-it refuses javascript: URLs, so that link renders as text.
  assert.equal(await frame.locator('a[href^="javascript:"]').count(), 0);
  assert.equal(await frame.locator('a[href="https://example.com/"]').getAttribute('target'), '_blank');
  assert.equal(await frame.locator('a[href="#markdown-test-file"]').getAttribute('target'), null);
  assert.equal(await frame.locator('table td').count(), 2);
  await settle(page);
  assert.deepEqual(beacons, []);
  assert.deepEqual(problems, []);
  await page.close();
});

test('source view shows the raw text without rendering it', async () => {
  const { page } = await openViewer();
  await openLocal(page, 'hostile.html');
  await page.click('[data-view="source"]');
  assert.equal(await page.isVisible('#source'), true);
  assert.equal(await page.isVisible('#viewer'), false);
  assert.match(await page.textContent('#source'), /<script>/);
  // Nothing from the file became markup in the viewer page.
  assert.equal(await page.locator('#source *').count(), 0);
  await page.close();
});

test('each new file starts with scripts and remote content off', async () => {
  const { page } = await openViewer();
  await openLocal(page, 'hostile.html');
  await page.check('#allow-scripts');
  await page.check('#allow-remote');
  await openLocal(page, 'hostile.html');
  assert.equal(await page.isChecked('#allow-scripts'), false);
  assert.equal(await page.isChecked('#allow-remote'), false);
  await page.close();
});

test('safety does not depend on the viewer\'s own CSP', async () => {
  beacons.length = 0;
  const { page } = await openViewer('/no-csp');
  // Inline handlers must not run while render.js parses the file in the viewer page...
  await openLocal(page, 'inline-handlers.html');
  await settle(page);
  assert.equal(await page.title(), 'inline-handlers.html · Drive Safe Viewer');
  // ...and the sandbox alone still contains a hostile file.
  await openLocal(page, 'hostile.html');
  await page.check('#allow-scripts');
  const frame = fileFrame(page);
  await frame.locator('#result', { hasText: 'SCRIPT-RAN' }).waitFor();
  await settle(page);
  assert.doesNotMatch(await frame.locator('#result').textContent(), /OPEN/);
  assert.deepEqual(beacons, []);
  assert.equal(await page.title(), 'hostile.html · Drive Safe Viewer');
  await page.close();
});

test('the sandbox host refuses to work outside the viewer', async () => {
  const page = await browser.newPage();
  await page.goto(`${baseUrl}/frame.html`);
  assert.match(await page.textContent('body'), /only works inside the viewer/);
  await page.close();
});
