// Your Google Cloud settings. See README.md → "Set up Google Cloud".
//
// None of these values are secrets: an OAuth client ID, a browser API key
// (restricted to your site's address) and a project number are all visible
// to anyone who loads the page. Leave them empty to use the viewer for local
// files only.
export const CONFIG = Object.freeze({
  // OAuth 2.0 client ID, type "Web application", e.g.
  // "1234567890-abc123.apps.googleusercontent.com"
  clientId: '',

  // Browser API key, restricted to the Google Picker API and to your site's
  // HTTP referrer, e.g. "AIzaSy..."
  apiKey: '',

  // Google Cloud project *number* (not the project ID), e.g. "1234567890".
  // The Picker needs it to grant this app access to the files you pick.
  appId: '',
});
