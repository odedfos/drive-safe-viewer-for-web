# Drive Safe Viewer

View HTML and Markdown files from Google Drive in your browser, without trusting anyone new with your Drive.

- **Only the files you pick.** The app asks for one Google permission, `drive.file`. With it, the app can open only files you choose in the Google file picker (or open with it from Drive). It can't list, read or change anything else in your Drive.
- **No server.** This is a static page. Files go straight from Google's API to your browser tab. There's no backend, no analytics and no tracking. The sign-in token stays in the tab's memory and is never stored.
- **Every file is sandboxed.** Files render in an isolated, opaque-origin frame that can't reach the viewer, your token or your other tabs. Scripts and remote content (images, fonts, styles from the internet) are **off** by default. You can switch them on per file.
- **Small enough to read.** About 550 lines of our own JavaScript. The one bundled library, [markdown-it](https://github.com/markdown-it/markdown-it), is pinned and verified against npm. Google's sign-in and picker scripts load from Google.

Local files work too (open or drag a file onto the page) and need no sign-in.

See [SECURITY.md](SECURITY.md) for the threat model and how the sandbox works.

## Use it

1. [Deploy to GitHub Pages](#1-deploy-to-github-pages).
2. [Set up Google Cloud](#2-set-up-google-cloud) and put three values in `config.js`.
3. Open the site, click **Open from Drive** and pick a file.

### 1. Deploy to GitHub Pages

In the repository, go to **Settings → Pages**. Under **Build and deployment**, choose **Deploy from a branch**, then `main` and `/ (root)`, and save. The site appears at:

```
https://odedfos.github.io/drive-safe-viewer-for-web/
```

On a free GitHub plan, Pages needs the repository to be public. That's fine: nothing in it is secret (see below).

### 2. Set up Google Cloud

All of this is in the [Google Cloud console](https://console.cloud.google.com/). It's free.

1. **Create a project** (for example "Drive Safe Viewer").
2. **Enable two APIs** under *APIs & Services → Library*: **Google Drive API** and **Google Picker API**.
3. **Configure the consent screen** under *Google Auth Platform* (or *APIs & Services → OAuth consent screen*):
   - Audience: **External**, publishing status **Testing**, and add your own Google account, and anyone else who will use it, as **test users**. Accounts not on that list get "Access blocked", including yours.
   - Data access: add the scope `https://www.googleapis.com/auth/drive.file`. Add nothing else.
   - While the app stays in Testing with you as the only user, Google doesn't need to verify it. Google may ask you to approve again from time to time.
4. **Create an OAuth client** under *Credentials → Create credentials → OAuth client ID*:
   - Application type: **Web application**.
   - Authorized JavaScript origins: `https://odedfos.github.io`. Add `http://localhost:8000` too if you want to try it locally.
   - Authorized redirect URIs: none are needed for the viewer itself. If you set up "Open with" (below), add `https://odedfos.github.io/drive-safe-viewer-for-web/index.html`.
5. **Create an API key** under *Credentials → Create credentials → API key*, then edit it:
   - Application restrictions: **Websites**, `https://odedfos.github.io/*` (plus `http://localhost:8000/*` for local use).
     Use the site's origin, not the full path: browsers send Google only the origin, so a path pattern makes the picker report "The API developer key is invalid".
   - API restrictions: **Restrict key → Google Picker API** only.
6. **Find the project number** on the project's *Dashboard* (or *IAM & Admin → Settings*). It's the long number, not the project ID.
7. **Fill in [`config.js`](config.js)** with the client ID, API key and project number, then commit.

Changes to the API key can take about 5 minutes to apply.

These three values are not secrets: every visitor's browser receives them. The API key restrictions and the authorized origins are what stop anyone from reusing them elsewhere.

### Optional: "Open with" from Drive

You can add the viewer to Drive's right-click **Open with** menu.

1. **Register the app with Drive.** In the Cloud console, open *APIs & Services → Enabled APIs → Google Drive API*, then the **Drive UI integration** tab:
   - Application name: `Drive Safe Viewer`, plus a short and long description.
   - Application icons: upload the PNGs from [`drive-icons/`](drive-icons).
   - OAuth client ID: the same client as in `config.js`.
   - Open URL: `https://odedfos.github.io/drive-safe-viewer-for-web/index.html`
   - Default MIME types: `text/html`, `text/markdown`, `text/x-markdown`
   - Default file extensions: `html`, `htm`, `md`, `markdown`
   - Leave "Creating files" and "Importing" off, then save.
   - Add the Open URL to the OAuth client's **Authorized redirect URIs** too (*Credentials → your OAuth client*). Drive signs you in before handing the file over, and without it you get `redirect_uri_mismatch`.
2. **Add the install permission to the consent screen.** Under *Google Auth Platform → Data access*, add `https://www.googleapis.com/auth/drive.install`. It only lets the app list itself in Drive's menus. It grants no access to files.
3. **Install it for your account.** On the viewer, click **Add to Drive's "Open with" menu** at the bottom and approve. Each person who wants the menu entry does this once.
4. In Drive, right-click an HTML or Markdown file and choose **Open with → Drive Safe Viewer**. Reload Drive if the entry isn't there yet. The first time, click **Open file**. To skip that click from then on, allow pop-ups for the site: click the blocked-pop-up icon in the address bar and choose *Always allow*. Sign-in uses Google's pop-up so the token never appears in a URL or your browser history.

Files opened this way are covered by `drive.file` too, so the app still sees only what you open with it.

## Run it locally

```bash
python3 -m http.server 8000
```

Then open <http://localhost:8000>. Local files work right away. Drive works if `http://localhost:8000` is among the OAuth client's authorized origins and the API key's websites.

## Tests

The tests open deliberately hostile HTML and Markdown files in the real viewer, in headless Chromium. They fail if a file runs a script, makes any network request, reaches the viewer page or navigates it.

```bash
npm ci
```

```bash
npx playwright install chromium
```

```bash
npm test
```

`npm run verify-vendor` re-downloads markdown-it from npm, checks the registry's integrity hash, and confirms the vendored copy is byte-for-byte identical. Both run in CI on every push.

## Files

| File | What it does |
| --- | --- |
| `index.html` | The page, with a strict Content-Security-Policy |
| `app.js` | Sign-in, the picker, Drive downloads and the UI |
| `render.js` | Turns a file into a sandboxed document and builds its per-file CSP |
| `frame.html`, `frame.js` | The sandbox host that shows the file |
| `config.js` | Your Google Cloud values |
| `vendor/` | markdown-it 15.0.3, unmodified |
| `tests/` | Security tests and hostile fixtures |
