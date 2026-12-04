// Your Google Cloud settings. See README.md → "Set up Google Cloud".
//
// None of these values are secrets: an OAuth client ID, a browser API key
// (restricted to your site's address) and a project number are all visible
// to anyone who loads the page. Leave them empty to use the viewer for local
// files only.
export const CONFIG = Object.freeze({
  // OAuth 2.0 client ID, type "Web application", e.g.
  // "1234567890-abc123.apps.googleusercontent.com"
  clientId: '250023993100-rg8a9age14c5rrluurg4pofpkt1fcsa6.apps.googleusercontent.com',

  // Browser API key, restricted to the Google Picker API and to your site's
  // HTTP referrer, e.g. "AIzaSy..."
  apiKey: 'AIzaSyB0xfYJErDJv8rEWTmM1efJK18HQPNJM3Y',

  // Google Cloud project *number* (not the project ID), e.g. "1234567890".
  // The Picker needs it to grant this app access to the files you pick.
  appId: '250023993100',
});
