import { CONFIG } from './config.js';
import { buildDocument, detectKind, looksBinary, sandboxFlags } from './render.js';

// The permission this app uses: files the user picks or opens with it.
const SCOPE = 'https://www.googleapis.com/auth/drive.file';
// Asked for only when you click "Add to Drive's Open with menu". It lets the
// app list itself in Drive's menus; it gives no access to any file.
const INSTALL_SCOPE = 'https://www.googleapis.com/auth/drive.install';
const DRIVE_API = 'https://www.googleapis.com/drive/v3/files/';
const MAX_BYTES = 20 * 1024 * 1024;
const FILE_ID = /^[A-Za-z0-9_-]{10,200}$/;

const $ = (id) => document.getElementById(id);
const ui = {
  openDrive: $('open-drive'),
  localFile: $('local-file'),
  account: $('account'),
  signOut: $('sign-out'),
  addToDrive: $('add-to-drive'),
  addToDriveSep: $('add-to-drive-sep'),
  fileBar: $('file-bar'),
  fileName: $('file-name'),
  fileKind: $('file-kind'),
  viewButtons: document.querySelectorAll('[data-view]'),
  allowRemote: $('allow-remote'),
  allowScripts: $('allow-scripts'),
  scriptsToggle: $('scripts-toggle'),
  openInDrive: $('open-in-drive'),
  safety: $('safety'),
  notice: $('notice'),
  empty: $('empty'),
  setupHint: $('setup-hint'),
  viewer: $('viewer'),
  source: $('source'),
};

const driveConfigured = Boolean(
  CONFIG.clientId && CONFIG.apiKey && /^\d+$/.test(String(CONFIG.appId)),
);

// The access token lives only in this variable: never in storage, the URL or a cookie.
let token = null;
let tokenExpiresAt = 0;
let tokenClient = null;
let tokenWaiters = [];
let installGranted = false;
let loginHint = null;

let current = null; // { name, kind, text, source: 'drive'|'local', webViewLink }
let view = 'rendered';
let frameWindow = null;
let pendingRender = null;

// ---------- small helpers ----------

function showNotice(message, kind = 'info', action = null) {
  ui.notice.replaceChildren();
  ui.notice.className = `notice ${kind}`;
  const text = document.createElement('span');
  text.textContent = message;
  ui.notice.append(text);
  if (action) {
    const b = document.createElement('button');
    b.type = 'button';
    if (action.primary) b.className = 'primary';
    b.textContent = action.label;
    b.addEventListener('click', action.run);
    ui.notice.append(b);
  }
  ui.notice.hidden = false;
}

function clearNotice() {
  ui.notice.hidden = true;
  ui.notice.replaceChildren();
}

function loadScript(src) {
  return new Promise((resolve, reject) => {
    const s = document.createElement('script');
    s.src = src;
    s.async = true;
    s.onload = resolve;
    s.onerror = () => reject(new Error(`Couldn't load ${src}`));
    document.head.append(s);
  });
}

// ---------- Google sign-in (token only, in memory) ----------

let googleReady = null;
function loadGoogle() {
  if (!googleReady) {
    googleReady = Promise.all([
      loadScript('https://accounts.google.com/gsi/client'),
      loadScript('https://apis.google.com/js/api.js').then(
        () => new Promise((resolve, reject) => {
          window.gapi.load('picker', { callback: resolve, onerror: reject });
        }),
      ),
    ]).then(() => {
      tokenClient = window.google.accounts.oauth2.initTokenClient({
        client_id: CONFIG.clientId,
        scope: SCOPE,
        callback: onToken,
        error_callback: onTokenError,
      });
    });
    googleReady.catch(() => { googleReady = null; });
  }
  return googleReady;
}

function onToken(resp) {
  const waiters = tokenWaiters;
  tokenWaiters = [];
  if (resp.error) {
    waiters.forEach((w) => w.reject(new Error(resp.error_description || resp.error)));
    return;
  }
  if (!window.google.accounts.oauth2.hasGrantedAllScopes(resp, SCOPE)) {
    waiters.forEach((w) => w.reject(new Error('Drive access was not granted.')));
    return;
  }
  installGranted = window.google.accounts.oauth2.hasGrantedAllScopes(resp, INSTALL_SCOPE);
  setToken(resp.access_token, resp.expires_in);
  waiters.forEach((w) => w.resolve(token));
}

function setToken(accessToken, expiresIn) {
  token = accessToken;
  // Refresh a minute early.
  tokenExpiresAt = Date.now() + (Number(expiresIn) || 3600) * 1000 - 60_000;
  ui.account.textContent = 'Connected to Drive';
  ui.account.hidden = false;
  ui.signOut.hidden = false;
}

function onTokenError(err) {
  const waiters = tokenWaiters;
  tokenWaiters = [];
  const msg = err && err.type === 'popup_closed' ? 'Sign-in was cancelled.'
    : err && err.type === 'popup_failed_to_open' ? 'The sign-in pop-up was blocked. Allow pop-ups for this site and try again.'
    : 'Sign-in failed.';
  waiters.forEach((w) => w.reject(Object.assign(new Error(msg), { type: err && err.type })));
}

/**
 * Get a valid token. Call it straight from a click handler, before any
 * await, so the browser lets the sign-in pop-up open.
 */
function getToken() {
  if (token && Date.now() < tokenExpiresAt) return Promise.resolve(token);
  if (!tokenClient) return Promise.reject(new Error('Google sign-in is still loading. Try again in a moment.'));
  return new Promise((resolve, reject) => {
    tokenWaiters.push({ resolve, reject });
    // A click always (re)opens the pop-up, even if an earlier no-click attempt
    // is still pending; otherwise one request serves everyone waiting.
    // prompt '' = ask only if you haven't approved yet; otherwise the pop-up closes by itself.
    if (tokenWaiters.length === 1 || navigator.userActivation?.isActive) {
      tokenClient.requestAccessToken(loginHint ? { prompt: '', hint: loginHint } : { prompt: '' });
    }
  });
}

/** One-time: let the app appear in Drive's "Open with" menu. Call from a click. */
function addToDrive() {
  if (!tokenClient) {
    showNotice('Google sign-in is still loading. Try again in a moment.', 'error');
    return;
  }
  new Promise((resolve, reject) => {
    tokenWaiters.push({ resolve, reject });
    tokenClient.requestAccessToken({ scope: `${SCOPE} ${INSTALL_SCOPE}` });
  }).then(() => {
    if (installGranted) {
      showNotice('Added. In Google Drive, right-click an HTML or Markdown file and choose Open with → Drive Safe Viewer. (Reload Drive if it isn\'t there yet.)');
    } else {
      showNotice('Drive didn\'t grant the "Open with" permission, so the app wasn\'t added.', 'error');
    }
  }, (err) => showNotice(err.message, 'error'));
}

/**
 * A file arrived from Drive. Sign-in always goes through Google's pop-up,
 * which hands the token over by message, so it never appears in a URL or
 * in your browser history. (A no-click redirect would leave it in history.)
 *
 * First try the pop-up straight away: if you've allowed pop-ups for this
 * site, the file opens with no click. If the browser blocks it, show a
 * button: a click is always allowed to open a pop-up.
 */
function openFromDrive(fileId) {
  showNotice('Opening the file from Google Drive…');
  let settled = false;
  getToken().then(
    () => { settled = true; openDriveFile(fileId); },
    (err) => { settled = true; offerOpen(fileId, err.type === 'popup_failed_to_open'); },
  );
  // If the browser neither opens nor reports a blocked pop-up, don't leave
  // you waiting: offer the button anyway.
  setTimeout(() => { if (!settled) offerOpen(fileId, false); }, 4000);
}

function offerOpen(fileId, popupWasBlocked) {
  showNotice(
    popupWasBlocked
      ? 'This file was opened from Google Drive. Tip: allow pop-ups for this site in your browser, and next time it opens without this click.'
      : 'This file was opened from Google Drive.',
    'info',
    {
      label: 'Open file',
      primary: true,
      run: () => getToken().then(() => openDriveFile(fileId), (err) => showNotice(err.message, 'error')),
    },
  );
}

function signOut() {
  if (token && window.google) window.google.accounts.oauth2.revoke(token, () => {});
  token = null;
  tokenExpiresAt = 0;
  ui.account.hidden = true;
  ui.signOut.hidden = true;
  if (current && current.source === 'drive') closeFile();
  history.replaceState(null, '', location.pathname);
  showNotice('Signed out. This app\'s access token has been revoked.');
}

// ---------- Picker ----------

function openPicker(accessToken) {
  const picker = window.google.picker;
  const textView = new picker.DocsView(picker.ViewId.DOCS)
    .setMimeTypes('text/html,text/markdown,text/x-markdown,text/plain,application/xhtml+xml')
    .setIncludeFolders(true)
    .setSelectFolderEnabled(false);
  const allView = new picker.DocsView(picker.ViewId.DOCS)
    .setIncludeFolders(true)
    .setSelectFolderEnabled(false);
  if (typeof allView.setLabel === 'function') {
    textView.setLabel('HTML & Markdown');
    allView.setLabel('All files');
  }
  new picker.PickerBuilder()
    .addView(textView)
    .addView(allView)
    .enableFeature(picker.Feature.SUPPORT_DRIVES)
    .setOAuthToken(accessToken)
    .setDeveloperKey(CONFIG.apiKey)
    .setAppId(String(CONFIG.appId))
    .setTitle('Choose a file to view')
    .setCallback((data) => {
      if (data[picker.Response.ACTION] !== picker.Action.PICKED) return;
      const doc = data[picker.Response.DOCUMENTS][0];
      openDriveFile(doc[picker.Document.ID]);
    })
    .build()
    .setVisible(true);
}

// ---------- Drive ----------

async function driveFetch(url) {
  let res = await fetch(url, { headers: { Authorization: `Bearer ${token}` } });
  if (res.status === 401) {
    token = null;
    throw Object.assign(new Error('Your Google session expired.'), { expired: true });
  }
  return res;
}

async function openDriveFile(id) {
  if (!FILE_ID.test(id)) {
    showNotice('That doesn\'t look like a Drive file ID.', 'error');
    return;
  }
  clearNotice();
  showNotice('Opening…');
  try {
    const q = 'supportsAllDrives=true';
    const metaRes = await driveFetch(`${DRIVE_API}${encodeURIComponent(id)}?fields=id,name,mimeType,size,webViewLink&${q}`);
    if (metaRes.status === 404) {
      throw new Error('This app can\'t open that file. Pick it with "Open from Drive" first: the app can only see files you choose.');
    }
    if (!metaRes.ok) throw new Error(`Drive returned an error (${metaRes.status}).`);
    const meta = await metaRes.json();

    const kind = detectKind(meta.name, meta.mimeType);
    if (meta.mimeType && meta.mimeType.startsWith('application/vnd.google-apps.')) {
      throw new Error('Google Docs, Sheets and Slides open in Google\'s own editors. This viewer shows HTML, Markdown and text files.');
    }
    if (!kind) throw new Error(`"${meta.name}" isn't an HTML, Markdown or text file.`);
    if (Number(meta.size) > MAX_BYTES) throw new Error('That file is larger than 20 MB.');

    const bodyRes = await driveFetch(`${DRIVE_API}${encodeURIComponent(id)}?alt=media&${q}`);
    if (!bodyRes.ok) throw new Error(`Couldn't download the file (${bodyRes.status}).`);
    const bytes = new Uint8Array(await bodyRes.arrayBuffer());
    if (bytes.length > MAX_BYTES) throw new Error('That file is larger than 20 MB.');
    if (looksBinary(bytes)) throw new Error(`"${meta.name}" looks like a binary file.`);

    const webViewLink = typeof meta.webViewLink === 'string' && /^https:\/\/(drive|docs)\.google\.com\//.test(meta.webViewLink)
      ? meta.webViewLink : null;
    showFile({ name: meta.name, kind, text: new TextDecoder().decode(bytes), source: 'drive', webViewLink });
    history.replaceState(null, '', `${location.pathname}?file=${encodeURIComponent(id)}`);
  } catch (err) {
    if (err.expired) {
      showNotice('Your Google session expired.', 'error', {
        label: 'Reconnect',
        run: () => getToken().then(() => openDriveFile(id), (e) => showNotice(e.message, 'error')),
      });
    } else {
      showNotice(err.message || 'Something went wrong.', 'error');
    }
  }
}

// ---------- Local files ----------

async function openLocalFile(file) {
  clearNotice();
  try {
    const kind = detectKind(file.name, file.type);
    if (!kind) throw new Error(`"${file.name}" isn't an HTML, Markdown or text file.`);
    if (file.size > MAX_BYTES) throw new Error('That file is larger than 20 MB.');
    const bytes = new Uint8Array(await file.arrayBuffer());
    if (looksBinary(bytes)) throw new Error(`"${file.name}" looks like a binary file.`);
    showFile({ name: file.name, kind, text: new TextDecoder().decode(bytes), source: 'local', webViewLink: null });
    history.replaceState(null, '', location.pathname);
  } catch (err) {
    showNotice(err.message || 'Couldn\'t open that file.', 'error');
  }
}

// ---------- Rendering ----------

function showFile(file) {
  current = file;
  // Every file starts with scripts and remote content off.
  ui.allowRemote.checked = false;
  ui.allowScripts.checked = false;
  view = 'rendered';
  clearNotice();

  ui.fileName.textContent = file.name;
  ui.fileKind.textContent = { html: 'HTML', markdown: 'Markdown', text: 'Text' }[file.kind];
  ui.scriptsToggle.hidden = file.kind !== 'html';
  ui.openInDrive.hidden = !file.webViewLink;
  if (file.webViewLink) ui.openInDrive.href = file.webViewLink;
  else ui.openInDrive.removeAttribute('href');
  document.title = `${file.name} · Drive Safe Viewer`;

  ui.empty.hidden = true;
  ui.fileBar.hidden = false;
  ui.source.textContent = file.text;
  render();
}

function closeFile() {
  current = null;
  ui.viewer.replaceChildren();
  frameWindow = null;
  ui.viewer.hidden = true;
  ui.source.hidden = true;
  ui.source.textContent = '';
  ui.fileBar.hidden = true;
  ui.empty.hidden = false;
  document.title = 'Drive Safe Viewer';
}

function describeSafety() {
  const scripts = current.kind === 'html' && ui.allowScripts.checked;
  const remote = ui.allowRemote.checked;
  const parts = ['Sandboxed', scripts ? 'scripts on' : 'no scripts', remote ? 'remote content on' : 'no network'];
  ui.safety.textContent = parts.join(' · ');
  ui.safety.classList.toggle('relaxed', scripts || remote);
}

function render() {
  if (!current) return;
  ui.viewButtons.forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.view === view)));
  describeSafety();

  if (view === 'source') {
    ui.viewer.hidden = true;
    ui.source.hidden = false;
    return;
  }
  ui.source.hidden = true;
  ui.viewer.hidden = false;

  const options = {
    allowRemote: ui.allowRemote.checked,
    allowScripts: current.kind === 'html' && ui.allowScripts.checked,
  };
  let html;
  try {
    html = buildDocument(current.kind, current.text, current.name, options);
  } catch (err) {
    showNotice(err.message, 'error');
    return;
  }

  // A fresh sandbox per render, so nothing carries over between files or settings.
  const frame = document.createElement('iframe');
  frame.setAttribute('sandbox', 'allow-scripts allow-popups allow-popups-to-escape-sandbox');
  frame.setAttribute('referrerpolicy', 'no-referrer');
  frame.setAttribute('title', current.name);
  frame.src = 'frame.html';
  pendingRender = { html, sandbox: sandboxFlags(options) };
  frameWindow = null;
  ui.viewer.replaceChildren(frame);
  frameWindow = frame.contentWindow;
}

window.addEventListener('message', (event) => {
  // Only the sandbox host we just created may signal; the file itself cannot
  // (it lives one frame deeper and has a different window).
  if (!frameWindow || event.source !== frameWindow) return;
  if (!event.data || event.data.type !== 'ready' || !pendingRender) return;
  // The sandbox has an opaque origin ("null"), so '*' is the only target that
  // reaches it; the source check above pins the recipient.
  frameWindow.postMessage({ type: 'render', ...pendingRender }, '*');
  pendingRender = null;
});

// ---------- Wiring ----------

ui.viewButtons.forEach((b) => b.addEventListener('click', () => {
  view = b.dataset.view;
  render();
}));

ui.allowRemote.addEventListener('change', render);

ui.allowScripts.addEventListener('change', () => {
  if (ui.allowScripts.checked) {
    const ok = window.confirm(
      'Run this file\'s scripts?\n\n' +
      'They run inside the sandbox: they can\'t see this page, your Google account or your other files. ' +
      'But they can do anything a web page can inside that box, and if "Load remote content" is on, they can send data over the internet.\n\n' +
      'Only do this for files you trust.',
    );
    if (!ok) {
      ui.allowScripts.checked = false;
      return;
    }
  }
  render();
});

ui.localFile.addEventListener('change', () => {
  const file = ui.localFile.files && ui.localFile.files[0];
  if (file) openLocalFile(file);
  ui.localFile.value = '';
});

ui.openDrive.addEventListener('click', () => {
  if (!driveConfigured) {
    showNotice('Drive isn\'t configured on this copy of the viewer yet. See "Set up Google Cloud" in the README.', 'error');
    return;
  }
  // getToken() must be called synchronously in the click for the pop-up.
  getToken().then(openPicker, (err) => showNotice(err.message, 'error'));
});

ui.signOut.addEventListener('click', signOut);
ui.addToDrive.addEventListener('click', addToDrive);

// Drag and drop a local file anywhere on the page.
document.addEventListener('dragover', (e) => { e.preventDefault(); });
document.addEventListener('drop', (e) => {
  e.preventDefault();
  const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
  if (file) openLocalFile(file);
});

// ---------- Start-up ----------

/**
 * A file from "Open with" in Drive (?state=...) or from a reload (?file=...).
 * Returns { id, userId } or null.
 */
function fileFromUrl() {
  const params = new URLSearchParams(location.search);
  const state = params.get('state');
  if (state) {
    try {
      const parsed = JSON.parse(state);
      if (parsed && parsed.action === 'open' && Array.isArray(parsed.ids) && FILE_ID.test(parsed.ids[0])) {
        return { id: parsed.ids[0], userId: typeof parsed.userId === 'string' ? parsed.userId : null };
      }
    } catch { /* ignore malformed state */ }
  }
  const id = params.get('file');
  return id && FILE_ID.test(id) ? { id, userId: null } : null;
}

if (!driveConfigured) {
  ui.setupHint.hidden = false;
  ui.openDrive.classList.remove('primary');
} else {
  ui.addToDrive.hidden = false;
  ui.addToDriveSep.hidden = false;
  const googleLoaded = loadGoogle();
  googleLoaded.catch(() => showNotice('Couldn\'t load Google sign-in. Check your connection or content blockers.', 'error'));
  const pending = fileFromUrl();
  // Drive's "Open with" redirect also carries a one-time authorization code
  // (?code=...). This app never uses it, but it shouldn't sit in the address
  // bar: keep only the file ID.
  if (location.search || location.hash) {
    history.replaceState(null, '', pending ? `${location.pathname}?file=${encodeURIComponent(pending.id)}` : location.pathname);
  }
  if (pending) {
    // Suggest the account Drive opened the file from.
    if (pending.userId) loginHint = pending.userId;
    googleLoaded.then(() => openFromDrive(pending.id), () => {});
  }
}

