import { expect, test } from '@playwright/test';
import { IDEFIX, SPA } from './env';

test('a single-page app on another origin signs in with PKCE and calls the API endpoints', async ({ page }) => {
  await page.goto(`${SPA}/`);
  await expect(page).toHaveURL(new RegExp(`^${IDEFIX}/authorize\\?`));
  await page.getByRole('button', { name: /Bob Builder/ }).click();

  // The userinfo call carries an Authorization header, so the browser only
  // sends it after a successful CORS preflight. (Chromium runs preflights in
  // its network service; Playwright does not report them as requests.)
  await expect(page.locator('#out')).toHaveText('signed in as bob <bob@example.com>, revoke 200');
});

test('a form_post response reaches the client: the CSP lets its script submit', async ({ page }) => {
  let received: URLSearchParams | undefined;
  // Catches the browser's POST to the redirect URI; the SPA server takes GET only.
  await page.route(`${SPA}/**`, async (route) => {
    if (route.request().method() === 'POST') {
      received = new URLSearchParams(route.request().postData() ?? '');
      await route.fulfill({ contentType: 'text/html', body: '<p id="done">received</p>' });
      return;
    }
    await route.fulfill({ status: 404 });
  });
  const cspErrors: string[] = [];
  page.on('console', (m) => {
    if (/Content Security Policy/i.test(m.text())) cspErrors.push(m.text());
  });

  await page.goto(`${IDEFIX}/authorize?` + new URLSearchParams({
    client_id: 'formpost', response_type: 'code', scope: 'openid', state: 'st-fp',
    redirect_uri: `${SPA}/callback`, response_mode: 'form_post',
  }));
  await page.getByRole('button', { name: /Alice Admin/ }).click();

  await expect(page.locator('#done')).toBeVisible();
  expect(received?.get('state')).toBe('st-fp');
  expect(received?.get('iss')).toBe(IDEFIX);
  expect(received?.get('code')).toBeTruthy();
  expect(cspErrors).toEqual([]);
});
