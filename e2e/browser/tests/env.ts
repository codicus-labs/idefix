// Where the servers that playwright.config.ts starts listen.
export const IDEFIX = 'http://127.0.0.1:18080';
export const DEMO = 'http://127.0.0.1:13000';
// tests/spa-server.mjs serves the single-page app here: another origin than
// idefix's (another port), so the browser applies CORS. Chrome lets a page on
// a loopback address reach idefix on loopback; a page without an address,
// such as one page.route fulfils, is blocked by Local Network Access.
export const SPA = 'http://127.0.0.1:3100';
