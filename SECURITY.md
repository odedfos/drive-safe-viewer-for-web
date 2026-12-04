# Security design

The viewer has two jobs: get a file from Drive while seeing as little of your Drive as possible, and show that file without letting it do anything you didn't allow.

## What the app can access

- **One OAuth scope: `drive.file`.** Google lets the app open only files you pick in the Google Picker, or open with it from Drive's "Open with" menu. It can't list, search, read or change your other files. The scope is requested in `app.js` (`SCOPE`).
- **Optionally, `drive.install`.** This is requested only when you click *Add to Drive's "Open with" menu*. It lets the app list itself in Drive's menus and grants no access to any file (`INSTALL_SCOPE` in `app.js`).
- **Signing in when Drive opens a file.** Browsers block sign-in pop-ups that don't come from a click. So when you arrive from Drive's "Open with" (or reload a file), the tab goes to Google's sign-in with `prompt=none`, asking only for `drive.file`. If you've already approved the app, Google sends the tab straight back with a token in the URL fragment. The fragment is never sent to any server, and the page wipes it from the address bar right away. A one-time random `state` value (kept in `sessionStorage` only during the round trip) makes the page accept only a token it asked for. If Google needs you to pick an account or approve, the page shows a **Sign in** button instead. Drive's own `?code=` parameter is never used, and is removed from the address bar on arrival. One caveat: your browser's history may record the brief return URL, including the token. That token expires within an hour and covers only files you've opened with the app.
- **The token stays in memory.** The access token is held in a JavaScript variable inside the module. It's never written to `localStorage`, `sessionStorage`, cookies or the URL. Closing the tab drops it. **Sign out** revokes it with Google.
- **No server.** The site is static files. Files travel from `www.googleapis.com` straight to your tab. The viewer has nowhere else to send them, and its CSP (below) doesn't allow sending them anywhere else.

You can review or revoke the app's access at any time at <https://myaccount.google.com/connections>.

## The viewer page's own policy

`index.html` sets a Content-Security-Policy that allows:

| Directive | Allowed |
| --- | --- |
| `script-src` | this site, `accounts.google.com/gsi/client`, `apis.google.com` |
| `connect-src` | `www.googleapis.com`, `accounts.google.com/gsi/` |
| `frame-src` | this site (the sandbox), `docs.google.com`, `drive.google.com`, `accounts.google.com` |
| `style-src` | this site, inline styles (the Picker injects some), `accounts.google.com/gsi/style` |
| everything else | `'none'` |

The viewer never inserts file content into its own page as HTML. The **Source** view uses `textContent`.

## How a file is shown

```
index.html (viewer: holds the token, strict CSP)
 └─ iframe src="frame.html"   sandbox="allow-scripts allow-popups allow-popups-to-escape-sandbox"
     │                        → opaque origin: can't touch the viewer, its storage or its token
     └─ iframe srcdoc=<file>  sandbox="allow-popups allow-popups-to-escape-sandbox" (+ allow-scripts if you turn scripts on)
                              → opaque origin, plus a per-file CSP injected into the document
```

1. `render.js` parses the file with `DOMParser`. That's inert: no scripts run and nothing loads. It then:
   - inserts a `Content-Security-Policy` meta tag and `referrer: no-referrer` as the first elements of `<head>`;
   - removes `<meta http-equiv="refresh">` and `<base>`;
   - removes resource hints (`dns-prefetch`, `preconnect`, `prefetch`, `preload`, …), which can leak a DNS lookup even when CSP blocks the fetch, unless remote content is on;
   - makes links open in a new tab with `rel="noopener noreferrer"`, leaving in-page `#` links alone.
2. Markdown is rendered by markdown-it, with raw HTML allowed. It goes through the same step with **scripts always off**. markdown-it refuses `javascript:` and similar link targets.
3. A fresh `frame.html` sandbox is created for every render. When it reports ready, the viewer posts it the document and the sandbox flags. `frame.js` accepts messages only from its parent and drops any flag outside `allow-scripts`, `allow-popups` and `allow-popups-to-escape-sandbox`. **`allow-same-origin` is never granted at either level.**

**Why two frames?** A `srcdoc` frame inherits its parent's CSP. If the file rendered directly under the viewer, the viewer's CSP would have to be loosened for "Run scripts" to work. `frame.html` sets no CSP of its own, so each file's injected policy alone decides what that file may do. The viewer's policy stays strict.

### The per-file policy

| | Default | Load remote content | Run scripts (HTML only) |
| --- | --- | --- | --- |
| Images, media, fonts | `data:` / `blob:` only | also `https:` | (unchanged) |
| Stylesheets | inline only | also `https:` | (unchanged) |
| Scripts | `'none'` (and no `allow-scripts`) | (unchanged) | inline and `eval`; `https:` scripts too if remote content is on |
| fetch / XHR / WebSocket | none | `https:` | (unchanged) |
| Frames, `<object>` | none / none | `https:` / none | (unchanged) |
| Forms, `<base>` | blocked | blocked | blocked |

Every new file starts in the default column.

## What this does not protect against

- **Turning on scripts runs the file's code.** It still can't reach the viewer, your token or your other files. But it can do anything a web page can inside its box: show misleading content, use CPU, and open pop-ups when you click. With remote content also on, it can send anything it can see (which is that file) to a server. WebRTC can open connections that CSP doesn't govern. Only turn scripts on for files you trust.
- **Turning on remote content tells servers you opened the file.** That's the same tracking-pixel problem email clients have, and the reason it's off by default.
- **Links you click open real tabs.** They open with `noopener` and `noreferrer`, but the destination is an ordinary website.
- **Google's scripts aren't pinned.** Google serves the sign-in (`gsi/client`) and Picker (`api.js`) scripts and changes them over time, so they can't be pinned with Subresource Integrity. You already trust Google with your Drive. These scripts run only in the viewer page, never in the sandbox.
- **Whoever controls the hosting controls the code.** On GitHub Pages, that means anyone with push access to this repository, and GitHub itself. Check the commit history if in doubt.
- **Browser bugs.** The design relies on standard iframe sandboxing and CSP, both supported by all current browsers. The automated tests run in Chromium.

## Console messages you may see

- In the sandbox: *"Blocked script execution in 'about:srcdoc'…"* and *"…violates the following Content Security Policy directive…"*. These are the sandbox doing its job.
- From `render.js`: *"Executing inline event handler violates…"* or *"Setting the document's base URI…"*. Chrome checks the inert `DOMParser` copy of the file against the viewer's policy. Nothing ran: `DOMParser` documents never run scripts. A test checks this with the viewer's policy removed (`tests/fixtures/inline-handlers.html`).

## Verifying

- `npm test`: hostile-file tests in headless Chromium (see `tests/fixtures/`).
- `npm run verify-vendor`: proves `vendor/` matches what npm publishes.

## Reporting a problem

Open an issue on this repository. If you think the problem is sensitive, email the owner instead of posting details.
