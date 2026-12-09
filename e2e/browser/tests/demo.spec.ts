import { expect, test } from '@playwright/test';
import { DEMO, IDEFIX } from './env';

test('signs in through the example app by clicking a user, and signs out', async ({ page }) => {
  await page.goto(DEMO);
  await page.getByRole('link', { name: 'Sign in' }).click();

  await expect(page).toHaveURL(new RegExp(`^${IDEFIX}/authorize\\?`));
  await expect(page.getByRole('heading', { name: 'Sign in to demo' })).toBeVisible();
  await expect(page.getByRole('button')).toHaveCount(2);
  await page.getByRole('button', { name: /Alice Admin/ }).click();

  await expect(page).toHaveURL(`${DEMO}/`);
  await expect(page.getByText('Signed in as Alice Admin (alice).')).toBeVisible();
  await expect(page.getByText('"email": "alice@example.com"').first()).toBeVisible();

  await page.getByRole('button', { name: 'Sign out' }).click();
  await expect(page).toHaveURL(`${DEMO}/`);
  await expect(page.getByRole('link', { name: 'Sign in' })).toBeVisible();
});
