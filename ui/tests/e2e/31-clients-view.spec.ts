// REQ: OBS-051 (ADR-321), API-005 — the dashboard chart by client, in the browser against the real server:
// the Simple view has it, it is read only when chosen, its legend leads into the query log, and where it
// cannot be drawn it says why (a longer range, hidden clients, the log off, nothing held). Expects the
// state 1-ui.spec.ts leaves (the admin).
import { expect, test, type Page, type Route } from '@playwright/test';
import { query } from './dns';
import { failOnPageErrors } from './page-errors';

failOnPageErrors(test);
test.use({ viewport: { width: 1280, height: 900 } });

const ADMIN = { user: 'admin', pass: 'correct horse battery' };
const BUSY = '127.0.0.92';

async function signIn(page: Page) {
  await page.goto('/');
  await page.getByLabel('Username', { exact: true }).fill(ADMIN.user);
  await page.getByLabel('Password', { exact: true }).fill(ADMIN.pass);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Dashboard' }).first()).toBeVisible({ timeout: 30_000 });
}

const chart = (page: Page) => page.getByTestId('dashboard-chart');
const view = (page: Page) => chart(page).getByRole('button', { name: 'Clients', exact: true });
const range = (page: Page, name: string) => page.getByRole('button', { name, exact: true });

test('obs_051 the chart by client names the busiest, read only when chosen', async ({ page }) => {
  for (let i = 0; i < 300; i++) await query('clients-view.e2e.test', 1, 15354, BUSY);
  const asked: string[] = [];
  page.on('request', (r) => {
    if (r.url().includes('/api/v1/analytics/breakdown')) asked.push(r.url());
  });
  await signIn(page);
  await range(page, '15 min').click();
  await expect(chart(page).getByRole('figure', { name: 'Queries', exact: true })).toBeVisible();
  expect(asked, 'not read until the view is chosen').toEqual([]);
  // The log is written a second after the queries.
  await expect(async () => {
    await chart(page).getByRole('button', { name: 'Totals', exact: true }).click();
    await view(page).click();
    await expect(chart(page).getByRole('figure', { name: 'Queries by client' }).getByRole('link', { name: BUSY, exact: true })).toBeVisible({ timeout: 4000 });
  }).toPass({ timeout: 30_000 });
  expect(asked.length).toBeGreaterThan(0);
  await expect(page.getByTestId('clients-chart')).toContainText('From the query log: the 6 busiest clients and the rest');
  await page.screenshot({ path: '.e2e/clients-view.png', fullPage: true });

  // The table view has the same series; a stretch of this view is explained like any other.
  await chart(page).getByRole('button', { name: 'Table' }).click();
  await expect(chart(page).getByRole('columnheader', { name: BUSY })).toBeVisible();
  await chart(page).getByRole('button', { name: /^What caused this\? / }).last().press('Enter');
  await expect(page.getByTestId('what-changed')).toBeVisible();
  await page.getByTestId('what-changed').getByRole('button', { name: 'Close', exact: true }).click();
  await chart(page).getByRole('button', { name: 'Chart', exact: true }).click();

  await chart(page).getByRole('link', { name: BUSY, exact: true }).click();
  await expect(page).toHaveURL(new RegExp(`#/queries\\?client=${BUSY.replaceAll('.', '\\.')}&from=`));
  // A row by its text: the log's first row can be a day's heading.
  await expect(page.locator('table.log tbody tr').filter({ hasText: 'clients-view.e2e.test' }).first()).toBeVisible();
});

const answer = (page: Page, body: (route: Route) => Promise<void>) => page.route('**/api/v1/analytics/breakdown?*', body);
const problem = (status: number, code: string, detail: string) => (r: Route) =>
  r.fulfill({ status, contentType: 'application/problem+json', json: { title: code, status, code, detail } });

test('obs_051 where the view cannot be drawn it says why', async ({ page }) => {
  await signIn(page);
  await view(page).click();
  await range(page, '7 d').click();
  await expect(page.getByTestId('clients-chart')).toContainText('covers 15 min to 48 h');

  await answer(page, problem(422, 'privacy_level', 'the query log’s privacy level (2) hides devices'));
  await range(page, '1 h').click();
  await expect(page.getByTestId('clients-chart')).toContainText('This view is read from the query log.');
  await expect(page.getByTestId('clients-chart')).toContainText('hides devices');

  await page.unroute('**/api/v1/analytics/breakdown?*');
  await answer(page, problem(503, 'unavailable', 'the query log is off on this node'));
  await range(page, '24 h').click();
  await expect(page.getByTestId('clients-chart')).toContainText('the query log is off on this node');

  await page.unroute('**/api/v1/analytics/breakdown?*');
  await answer(page, (r) =>
    r.fulfill({ json: { by: 'client', bucketSeconds: 600, times: [1_800_000_000], series: [], other: [null], totals: [null], truncated: false, missingNodes: ['pi'] } }),
  );
  await range(page, '48 h').click();
  await expect(page.getByTestId('clients-chart')).toContainText('The query log holds nothing yet.');
  await expect(page.getByTestId('clients-chart')).toContainText('Without pi');
  await expect(chart(page).getByRole('figure')).toHaveCount(0);
});

test('obs_051 the route takes at most 48 hours, and only by client', async ({ page }) => {
  await signIn(page);
  expect((await page.request.get('/api/v1/analytics/breakdown?from=-72h')).status()).toBe(400);
  expect((await page.request.get('/api/v1/analytics/breakdown?by=name')).status()).toBe(400);
  const ok = await page.request.get('/api/v1/analytics/breakdown?by=client&from=-1h');
  expect(ok.status()).toBe(200);
  const body = await ok.json();
  expect(body.times).toHaveLength(body.totals.length);
});

test('obs_051 coming back to the tab does not read again within a minute', async ({ page }) => {
  await signIn(page);
  let n = 0;
  await answer(page, (r) => {
    n++;
    return r.fulfill({ json: { by: 'client', bucketSeconds: 600, times: [1_800_000_000], series: [], other: [null], totals: [null], truncated: false, missingNodes: [] } });
  });
  await view(page).click();
  await expect(page.getByTestId('clients-chart')).toContainText('The query log holds nothing yet.');
  for (let i = 0; i < 4; i++) await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
  await page.waitForTimeout(500);
  expect(n).toBe(1);
});

test('obs_051 a very long workload name still has a legend link into the log, and a limiting node is named', async ({ page }) => {
  await signIn(page);
  const key = `${'n'.repeat(60)}/deploy/${'w'.repeat(60)}`;
  const at = Math.floor(Date.now() / 1000) - 3600;
  await answer(page, (r) =>
    r.fulfill({
      json: { by: 'client', bucketSeconds: 600, times: [at, at + 600], series: [{ key, name: key, nameCurrent: false, total: 5, values: [2, 3] }], other: [0, 0], totals: [2, 3], coveredFromUnixSeconds: at + 1200, limitedBy: 'pi', truncated: false, missingNodes: [] },
    }),
  );
  await view(page).click();
  await expect(chart(page).getByRole('link', { name: key, exact: true })).toHaveAttribute('href', /^#\/queries\?client=[^&]+$/);
  await expect(page.getByTestId('clients-chart')).toContainText('(pi)');
});
