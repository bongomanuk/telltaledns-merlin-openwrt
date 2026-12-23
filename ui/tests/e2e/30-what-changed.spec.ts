// REQ: OBS-050 (ADR-320), API-005 — "What caused this?" in the browser against the real server: a stretch
// of the dashboard's chart is chosen by dragging, clicking, the table or the peak button, and the panel
// names the clients and names behind it from the query log. What a one-node test server cannot show
// (comparisons with earlier stretches, hidden clients, missing nodes, the log off) is answered by the
// test. Expects the state 1-ui.spec.ts leaves (the admin).
import { expect, test, type Page, type Route } from '@playwright/test';
import { query } from './dns';
import { failOnPageErrors } from './page-errors';

failOnPageErrors(test);
test.use({ viewport: { width: 1280, height: 900 } });

const ADMIN = { user: 'admin', pass: 'correct horse battery' };
const BUSY = '127.0.0.91';
const NAME = 'spike.e2e.test';

async function signIn(page: Page) {
  await page.goto('/');
  await page.getByLabel('Username', { exact: true }).fill(ADMIN.user);
  await page.getByLabel('Password', { exact: true }).fill(ADMIN.pass);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Dashboard' }).first()).toBeVisible({ timeout: 30_000 });
}

const chart = (page: Page) => page.getByTestId('dashboard-chart');
const panel = (page: Page) => page.getByTestId('what-changed');

/** The plot's drawing area. */
async function plot(page: Page) {
  const over = chart(page).locator('.u-over');
  await expect(over).toBeVisible();
  await over.scrollIntoViewIfNeeded();
  const box = await over.boundingBox();
  if (!box) throw new Error('no plot');
  return box;
}

test('obs_050 a stretch dragged on the chart is explained with its clients and names', async ({ page }) => {
  for (let i = 0; i < 80; i++) await query(NAME, 1, 15354, BUSY);
  // The log is written a second later.
  await expect
    .poll(async () => (await (await page.request.get('/livez')).status()) === 200 && page.waitForTimeout(1500).then(() => true))
    .toBe(true);
  await signIn(page);
  await page.getByRole('button', { name: '15 min', exact: true }).click();
  await expect(panel(page)).toHaveCount(0);
  await expect(async () => {
    await page.reload();
    await page.getByRole('button', { name: '15 min', exact: true }).click();
    const box = await plot(page);
    const y = box.y + box.height / 2;
    await page.mouse.move(box.x + box.width * 0.6, y);
    await page.mouse.down();
    await page.mouse.move(box.x + box.width - 2, y, { steps: 8 });
    await page.mouse.up();
    await expect(panel(page).getByTestId('what-changed-clients')).toContainText(BUSY, { timeout: 4000 });
  }).toPass({ timeout: 30_000 });
  await expect(chart(page).getByTestId('chart-selection')).toBeVisible();
  await expect(panel(page).getByTestId('what-changed-total')).toContainText(/queries/);
  await expect(panel(page).getByTestId('what-changed-names')).toContainText(NAME);
  // The name goes to the dead upstream (SERVFAIL), unless an earlier spec left it another way out.
  await expect(panel(page).getByTestId('what-changed-answers')).toContainText(/servfail|forwarded/);

  // A client's name narrows the answer to it, with a link into the query log for the same stretch.
  await panel(page).getByRole('button', { name: BUSY, exact: true }).click();
  await expect(panel(page).getByText(`Only ${BUSY}`)).toBeVisible();
  await expect(panel(page).getByTestId('what-changed-clients')).toHaveCount(0);
  await expect(panel(page).getByTestId('what-changed-names')).toContainText(NAME);
  const link = panel(page).getByRole('link', { name: 'In the query log' });
  await expect(link).toHaveAttribute('href', new RegExp(`#/queries\\?client=${BUSY.replaceAll('.', '\\.')}&from=.+&to=.+`));
  await page.screenshot({ path: '.e2e/what-changed.png', fullPage: true });
  await link.click();
  // A row by its text: the log's first row can be a day's heading.
  await expect(page.locator('table.log tbody tr').filter({ hasText: NAME }).first()).toBeVisible();
});

test('obs_050 a drag can start on a change marker, which covers part of the plot', async ({ page }) => {
  await signIn(page);
  // An hour holds at least this server's start, so there is a marker to start on.
  await page.getByRole('button', { name: '1 h', exact: true }).click();
  const mark = chart(page).getByTestId('chart-markers').getByRole('button').first();
  await expect(mark).toBeVisible();
  const box = await plot(page);
  const at = await mark.boundingBox();
  if (!at) throw new Error('no marker');
  const from = at.x + at.width / 2;
  const y = box.y + box.height / 2;
  await page.mouse.move(from, y);
  await page.mouse.down();
  await page.mouse.move(from > box.x + box.width / 2 ? box.x + box.width * 0.2 : box.x + box.width * 0.9, y, { steps: 10 });
  await page.mouse.up();
  await expect(panel(page)).toBeVisible();
  await expect(chart(page).getByTestId('chart-selection')).toBeVisible();
  await expect(page).toHaveURL(/#\/$|\/$/);
});

test('obs_050 the keyboard reaches a stretch: the peak button, the panel’s controls, the table', async ({ page }) => {
  await signIn(page);
  await page.getByTestId('explain-peak').focus();
  await page.keyboard.press('Enter');
  await expect(panel(page)).toBeVisible();
  const range = panel(page).getByTestId('what-changed-range');
  const first = await range.textContent();
  await panel(page).getByRole('button', { name: 'Earlier', exact: true }).focus();
  await page.keyboard.press('Enter');
  await expect(range).not.toHaveText(first ?? '');
  await panel(page).getByRole('button', { name: 'Close', exact: true }).click();
  await expect(panel(page)).toHaveCount(0);

  await chart(page).getByRole('button', { name: 'Table' }).click();
  await chart(page).getByRole('button', { name: /^What caused this\? / }).last().press('Enter');
  await expect(panel(page)).toBeVisible();
});

test('obs_050 a point clicked or tapped chooses its interval', async ({ page }) => {
  await signIn(page);
  const box = await plot(page);
  await page.mouse.click(box.x + box.width / 2, box.y + box.height / 2);
  await expect(panel(page)).toBeVisible();
  await expect(chart(page).getByTestId('chart-selection')).toBeVisible();
});

const report = (over: Record<string, unknown> = {}) => ({
  fromUnixSeconds: 1_800_000_000,
  toUnixSeconds: 1_800_003_600,
  total: { count: 42_100, usual: 9_800 },
  statuses: [{ status: 'forwarded', count: 30_000, usual: 5_000 }],
  clients: [
    { client: 'media/deploy/player', name: 'media/deploy/player', nameCurrent: false, count: 20_000, usual: 100, added: 19_900, sharePercent: 61.6, new: false },
    { client: '10.42.0.9', name: 'apps/deploy/sync', nameCurrent: true, count: 9_000, usual: 0, added: 9_000, sharePercent: 27.9, new: true },
  ],
  names: [
    { name: 'api.example.net', count: 700, usual: 10, added: 690, new: false },
    { name: 'api.example.net.apps.svc.cluster.local', count: 600, usual: 0, added: 600, new: true },
    { name: 'api.example.net.svc.cluster.local', count: 500, usual: 0, added: 500, new: true },
  ],
  stretches: [
    { fromUnixSeconds: 1_799_985_600, toUnixSeconds: 1_799_989_200, used: false, skipped: 'before_log' },
    { fromUnixSeconds: 1_799_989_200, toUnixSeconds: 1_799_992_800, used: true },
    { fromUnixSeconds: 1_799_992_800, toUnixSeconds: 1_799_996_400, used: true },
    { fromUnixSeconds: 1_799_996_400, toUnixSeconds: 1_800_000_000, used: true },
  ],
  clientsHidden: false,
  namesHidden: false,
  loggedPercent: 71,
  truncated: true,
  truncatedReason: 'stopped after 8 s; the oldest were left out',
  missingNodes: ['pi'],
  ...over,
});

async function answer(page: Page, body: (route: Route) => Promise<void>) {
  await page.route('**/api/v1/analytics/changes?*', body);
}

test('obs_050 the panel says what rose, what was left out, and whose names are only current', async ({ page }) => {
  await signIn(page);
  await answer(page, (r) => r.fulfill({ json: report() }));
  await page.getByTestId('explain-peak').click();
  const p = panel(page);
  await expect(p.getByTestId('what-changed-total')).toContainText('42,100 queries, usually 9,800 (+32,300)');
  await expect(p).toContainText('Usual: the middle value of 3 of the 4 stretches just before. Left out: the query log does not reach back that far.');
  await expect(p).toContainText('Partial: stopped after 8 s');
  await expect(p).toContainText('Without pi: they didn’t answer');
  await expect(p).toContainText('holds 71% of the queries counted');
  const clients = p.getByTestId('what-changed-clients');
  await expect(clients.getByRole('listitem').first()).toContainText('media/deploy/player');
  await expect(clients.getByRole('listitem').first()).toContainText('+19,900');
  await expect(clients.getByRole('listitem').first()).toContainText('62% of the rise');
  await expect(clients.getByRole('listitem').first()).not.toContainText('name as of now');
  await expect(clients.getByRole('listitem').nth(1)).toContainText('name as of now');
  // A pod's search suffixes are one row.
  await expect(p.getByTestId('what-changed-names').getByRole('listitem')).toHaveCount(2);
  // A phone: nothing wider than the screen.
  await page.setViewportSize({ width: 390, height: 844 });
  await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
});

test('obs_050 hidden clients and a log that is off are said, never shown as empty', async ({ page }) => {
  await signIn(page);
  await answer(page, (r) => r.fulfill({ json: report({ clients: [], names: [], clientsHidden: true, namesHidden: true, truncated: false, missingNodes: [] }) }));
  await page.getByTestId('explain-peak').click();
  await expect(panel(page)).toContainText('The query log’s privacy level hides clients.');
  await expect(panel(page)).toContainText('stores names as hashes');
  await panel(page).getByRole('button', { name: 'Close', exact: true }).click();

  await page.unroute('**/api/v1/analytics/changes?*');
  await answer(page, (r) =>
    r.fulfill({
      status: 503,
      contentType: 'application/problem+json',
      json: { title: 'Unavailable', status: 503, code: 'unavailable', detail: 'the query log is off on this node', hint: 'Enable it with [telemetry.qlog] enabled = true.' },
    }),
  );
  await page.getByTestId('explain-peak').click();
  await expect(panel(page)).toContainText('This is read from the query log.');
  await expect(panel(page)).toContainText('the query log is off on this node');
  await expect(panel(page).getByRole('button', { name: 'Try again' })).toBeVisible();
});

test('obs_050 the route explains at most six hours and takes only a client’s key', async ({ page }) => {
  await signIn(page);
  const long = await page.request.get('/api/v1/analytics/changes?from=-7h');
  expect(long.status()).toBe(400);
  const named = await page.request.get('/api/v1/analytics/changes?client=not-an-address');
  expect(named.status()).toBe(400);
  const ok = await page.request.get('/api/v1/analytics/changes?from=-10m');
  expect(ok.status()).toBe(200);
  expect((await ok.json()).stretches).toHaveLength(4);
});

const route = '**/api/v1/analytics/changes?*';
const problem409 = (r: Route) =>
  r.fulfill({ status: 409, contentType: 'application/problem+json', json: { title: 'Conflict', status: 409, code: 'conflict', detail: 'this node is already counting the query log for another view' } });

test('obs_050 presses made during a read send only the last one, and old numbers are not kept', async ({ page }) => {
  await signIn(page);
  const asked: string[] = [];
  let release = () => {};
  await page.route(route, async (r) => {
    asked.push(r.request().url());
    if (asked.length === 2) await new Promise<void>((done) => (release = done));
    await r.fulfill({ json: report({ total: { count: asked.length * 1000, usual: 10 } }) });
  });
  await page.getByTestId('explain-peak').click();
  const total = panel(page).getByTestId('what-changed-total');
  await expect(total).toContainText('1,000 queries');
  const earlier = panel(page).getByRole('button', { name: 'Earlier', exact: true });
  await earlier.click();
  await expect(total).toHaveCount(0);
  await earlier.click();
  await earlier.click();
  await earlier.click();
  await expect.poll(() => asked.length).toBe(2);
  release();
  await expect(total).toContainText('3,000 queries');
  expect(asked).toHaveLength(3);
});

test('obs_050 a busy node is asked again', async ({ page }) => {
  await signIn(page);
  let n = 0;
  await page.route(route, (r) => (++n === 1 ? problem409(r) : r.fulfill({ json: report() })));
  await page.getByTestId('explain-peak').click();
  await expect(panel(page).getByTestId('what-changed-total')).toContainText('42,100 queries', { timeout: 15_000 });
  expect(n).toBe(2);
});

test('obs_050 the node whose log limits the comparison is named', async ({ page }) => {
  await signIn(page);
  await answer(page, (r) => r.fulfill({ json: report({ limitedBy: 'pi', missingNodes: [] }) }));
  await page.getByTestId('explain-peak').click();
  await expect(panel(page)).toContainText('does not reach back that far (pi).');
});

test('obs_050 the peak button explains a stretch of at most six hours around the highest point', async ({ page }) => {
  await signIn(page);
  const peak = Math.floor(Date.now() / 3_600_000) * 3600 - 10 * 86_400 + 13 * 3600;
  await page.route('**/api/v1/stats/timeseries?*', async (r) => {
    const res = await r.fetch();
    const body = await res.json();
    const bucket = (at: number, total: number) => ({ startUnixSeconds: at, total, byStatus: {}, upstreamQueries: 0, upstreamFailures: 0 });
    // Busy for a day before the spike, so the busiest wide window would not be the spike's.
    const items = [...Array.from({ length: 12 }, (_, i) => bucket(peak - 86_400 + i * 3600, 900)), bucket(peak, 1000)];
    await r.fulfill({ response: res, json: { ...body, items } });
  });
  const asked: URL[] = [];
  await page.route(route, (r) => {
    asked.push(new URL(r.request().url()));
    return r.fulfill({ json: report() });
  });
  await page.getByRole('button', { name: '30 d', exact: true }).click();
  await expect(async () => {
    await page.getByTestId('explain-peak').click();
    const q = asked.at(-1)?.searchParams;
    const from = Date.parse(q?.get('from') ?? '') / 1000;
    const to = Date.parse(q?.get('to') ?? '') / 1000;
    expect(to - from).toBeLessThanOrEqual(6 * 3600);
    expect(from).toBeLessThanOrEqual(peak);
    expect(to).toBeGreaterThanOrEqual(peak + 3600);
  }).toPass({ timeout: 20_000 });
  await page.unrouteAll({ behavior: 'ignoreErrors' });
});

test('obs_050 the panel takes the focus and Close gives it back', async ({ page }) => {
  await signIn(page);
  await page.getByTestId('explain-peak').focus();
  await page.keyboard.press('Enter');
  await expect(panel(page)).toBeFocused();
  await panel(page).getByRole('button', { name: 'Close', exact: true }).click();
  await expect(page.getByTestId('explain-peak')).toBeFocused();
});
