// REQ: FLT-020 (ADR-337) — the Lists page says whether a list with mirrors is on its primary address or a mirror, and since
// when and why when that isn't its own address; a list without mirrors says nothing. The form's Mirrors field keeps "use the
// built-in ones" and "none" apart. The server's lists are inline rules (no internet): where a copy came from is mocked.
// Expects the state 1-ui.spec.ts leaves (the admin), as 5-each-keys.spec.ts does.
import { expect, test, type Page } from '@playwright/test';
import { failOnPageErrors } from './page-errors';

failOnPageErrors(test);

async function signIn(page: Page) {
  await page.goto('/');
  await page.getByLabel('Username', { exact: true }).fill('admin');
  await page.getByLabel('Password', { exact: true }).fill('correct horse battery');
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Dashboard' }).first()).toBeVisible({ timeout: 30_000 });
}

const table = (page: Page) => page.locator('section.card').filter({ has: page.locator('table') }).first();

test('flt_020 a row says primary or mirror, and why when the list is not on its own address', async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 900 });
  let servedFrom: Record<string, unknown> | undefined = { role: 'mirror', host: 'gitlab.com', fallback: false };
  await page.route('**/api/v1/lists', async (r) => {
    const body = await (await r.fetch()).json();
    const items = body.items.map((l: { name: string }) => (l.name === 'e2e-block' ? { ...l, servedFrom } : l));
    await r.fulfill({ json: { ...body, items } });
  });
  await signIn(page);
  await page.goto('/#/lists');
  const row = table(page).locator('tbody tr').filter({ has: page.locator('strong', { hasText: /^e2e-block$/ }) });
  // Configured on a mirror: it says so, and that is nothing to warn about.
  await expect(row.getByTestId('list-served-from')).toHaveText('Mirror: gitlab.com');
  await expect(row.getByTestId('list-fallback')).toHaveCount(0);
  await expect(page.getByTestId('lists-on-fallback')).toHaveCount(0);
  await expect(table(page).getByTestId('list-served-from')).toHaveCount(1);

  servedFrom = { role: 'mirror', host: 'codeberg.org', fallback: true, sinceUnixSeconds: Math.floor(Date.now() / 1000) - 7200, addressError: 'HTTP 404 Not Found' };
  await page.reload();
  await expect(row.getByTestId('list-served-from')).toHaveText('Mirror: codeberg.org');
  await expect(row.getByTestId('list-fallback')).toContainText('Using codeberg.org instead');
  await expect(row.getByTestId('list-fallback')).toContainText('HTTP 404 Not Found');
  // Two sentences, with a space between them.
  await expect(row.getByTestId('list-fallback')).toContainText(/ago\. Its own address: HTTP 404/);
  await expect(page.getByTestId('lists-on-fallback')).toHaveText('1 list is downloading from another address than its own.');

  // No sideways scroll on a narrow screen.
  await page.setViewportSize({ width: 360, height: 800 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)).toBeLessThanOrEqual(0);

  servedFrom = { role: 'primary', host: 'raw.githubusercontent.com', fallback: false };
  await page.setViewportSize({ width: 1280, height: 900 });
  await page.reload();
  await expect(row.getByTestId('list-served-from')).toHaveText('Primary: raw.githubusercontent.com');
  await expect(page.getByTestId('lists-on-fallback')).toHaveCount(0);
});

test('flt_020 the form leaves mirrors out for the built-in ones, and sends an empty list for none', async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 900 });
  await page.addInitScript(() => localStorage.setItem('telltale.mode.admin', 'advanced'));
  const sent: Record<string, unknown>[] = [];
  await page.route('**/api/v1/lists/e2e-mirrors?dryRun=true', async (r) => {
    sent.push(r.request().postDataJSON() as Record<string, unknown>);
    await r.continue();
  });
  await signIn(page);
  await page.goto('/#/lists');
  await page.getByRole('button', { name: 'Add list' }).click();
  await page.getByRole('textbox', { name: 'Name', exact: true }).fill('e2e-mirrors');
  const builtIn = page.getByRole('checkbox', { name: 'Use the built-in mirrors, if there are any' });
  await expect(builtIn).toHaveCount(0);
  await page.getByRole('textbox', { name: 'Download from' }).fill('https://lists.example.org/ads.txt');
  await expect(builtIn).toBeChecked();
  const check = page.getByRole('button', { name: 'Check', exact: true });
  // The preview replaces Check until the form is taken back.
  const back = page.getByRole('button', { name: 'Change it' });
  await check.click();
  await expect.poll(() => sent.length).toBe(1);
  expect(sent[0]).not.toHaveProperty('mirrors');

  await back.click();
  await builtIn.uncheck();
  await check.click();
  await expect.poll(() => sent.length).toBe(2);
  expect(sent[1].mirrors).toEqual([]);

  await back.click();
  await page.getByRole('textbox', { name: 'Mirrors' }).fill('https://mirror.example.net/ads.txt\n');
  await check.click();
  await expect.poll(() => sent.length).toBe(3);
  expect(sent[2].mirrors).toEqual(['https://mirror.example.net/ads.txt']);
});
