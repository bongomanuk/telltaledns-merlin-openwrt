// REQ: OBS-048 (ADR-308) — the Explain & rule drawer says what the log recorded and what the server decides now: a Recorded card
// from the row alone (names read now are marked), the Decision now region, the quick rule that decides as the starred row with the
// list rules it overrides marked, the node that worked the answer out, and the upstream group in the flow. In the browser against
// the real server (the admin 1-ui.spec.ts leaves): the query log's rows and the explanation are made by the test.
import { expect, test, type Page } from '@playwright/test';
import { failOnPageErrors } from './page-errors';

failOnPageErrors(test);
test.use({ viewport: { width: 1280, height: 900 } });

const NAME = 'app.rec48.example';
const DEVICE = '10.78.5.5';

async function signIn(page: Page) {
  await page.goto('/');
  await page.getByLabel('Username', { exact: true }).fill('admin');
  await page.getByLabel('Password', { exact: true }).fill('correct horse battery');
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Dashboard' }).first()).toBeVisible({ timeout: 30_000 });
}

const row = (over: Record<string, unknown> = {}) => ({
  time: '2026-12-20T10:00:00.000Z',
  tsUnixMicros: 1797760800000000,
  client: DEVICE,
  clientName: 'tablet',
  name: NAME,
  qtype: 'A',
  status: 'blocked',
  rcode: 'NOERROR',
  proto: 'udp',
  list: 'ads',
  rule: 'domain',
  group: 'kids',
  upstream: 'cloudflare',
  node: 'node-a',
  totalMs: 1.2,
  upstreamMs: 0,
  responseBytes: 64,
  answers: 1,
  ...over,
});

const listRule = (over: Record<string, unknown> = {}) => ({
  list: 'ads',
  tier: 'block',
  kind: 'domain',
  scope: 'subtree',
  name: NAME,
  enabled: true,
  shadow: false,
  winner: true,
  lines: [{ line: 7, text: `||${NAME}^` }],
  ...over,
});

const explanation = (over: Record<string, unknown> = {}) => ({
  name: NAME,
  qtype: 'A',
  client: { ip: DEVICE, device: 'tablet', identifiedBy: 'address', groups: ['kids'], groupsBySite: [] },
  outcome: 'blocked',
  summary: 'blocked by list ads for group kids',
  block: { list: 'ads', mode: 'null_ip', ttlSeconds: 60, edeCode: 15 },
  filter: { snapshot: 3, rules: [listRule()], notes: [] },
  route: { group: 'kids', routed: false, source: 'default' },
  records: [],
  chain: [],
  notes: [],
  ...over,
});

const QUICK = {
  id: 'r-1',
  action: 'allow',
  domain: NAME,
  targets: ['tablet'],
  note: 'homework site',
  expires: '2099-01-01T12:00:00Z',
  expiresInSeconds: 3000,
  created: '2026-12-20T09:00:00Z',
  source: 'api',
};

async function stub(page: Page, x: Record<string, unknown>, r = row()) {
  await page.route('**/api/v1/queries?*', (route) =>
    route.fulfill({ json: { items: [r], scanned: { segments: 1, blocksRead: 1, blocksTotal: 1, rowsScanned: 1 } } }),
  );
  await page.route('**/api/v1/explain**', (route) => route.fulfill({ json: x }));
  await signIn(page);
  await page.goto('/#/queries');
  await page.locator('table.log tbody tr', { hasText: NAME }).getByRole('button', { name: 'Explain & rule' }).click();
  await expect(page.getByRole('dialog')).toBeVisible();
}

test('obs_048 the drawer separates what was recorded from what is decided now', async ({ page }) => {
  await stub(page, explanation());
  const d = page.getByRole('dialog');
  const rec = d.getByTestId('why-recorded');
  await expect(rec.getByRole('heading', { name: 'Recorded' })).toBeVisible();
  await expect(rec).toContainText('node-a');
  await expect(rec).toContainText(`tablet (${DEVICE})`);
  await expect(rec).toContainText('blocked');
  // A name the server reads when the row is read, not one the log recorded, is marked.
  await expect(rec).toContainText('ads · domain');
  await expect(rec.getByText('(named now)').first()).toBeVisible();
  await expect(d.getByRole('heading', { name: 'Decision now' })).toBeVisible();
  await expect(d.getByText('Explains how this query would be handled now')).toHaveCount(0);
});

test('obs_048 a row with no recorded client says so', async ({ page }) => {
  await stub(page, explanation(), row({ client: '::', clientName: null, group: null }));
  await expect(page.getByTestId('why-recorded')).toContainText('not recorded');
});

test('obs_048 the quick rule that decides is the starred row and the list rule is overridden', async ({ page }) => {
  await stub(
    page,
    explanation({
      outcome: 'allowed',
      summary: 'allowed by quick rule homework site',
      block: undefined,
      decidedBy: 'quick_rule',
      decidingRule: QUICK,
      filter: { snapshot: 3, rules: [listRule({ overridden: true })], notes: [] },
    }),
  );
  const d = page.getByRole('dialog');
  const star = d.getByTestId('explain-deciding-rule');
  await expect(star).toContainText('★');
  await expect(star).toContainText('homework site');
  await expect(star).toContainText('quick rule for tablet');
  await expect(star.getByRole('link', { name: 'Quick rules' })).toHaveAttribute('href', '#/rules');
  // The list rule matches, but does not decide: no star, an overridden badge.
  await expect(d.getByTestId('explain-overridden')).toHaveText('overridden');
  await expect(d.locator('.mark', { hasText: '★' })).toHaveCount(1);
});

test('obs_048 without a deciding rule the list rule keeps the star', async ({ page }) => {
  await stub(page, explanation());
  const d = page.getByRole('dialog');
  await expect(d.getByTestId('explain-deciding-rule')).toHaveCount(0);
  await expect(d.getByTestId('explain-overridden')).toHaveCount(0);
  await expect(d.locator('.mark', { hasText: '★' })).toHaveCount(1);
});

test('obs_048 the node that worked it out is named, and a row from another node says so', async ({ page }) => {
  await stub(page, explanation({ evaluatedOn: { node: 'node-b', site: 'home' } }));
  const line = page.getByTestId('explain-evaluated-on');
  await expect(line).toContainText('Worked out on node-b.');
  await expect(line).toContainText('This row comes from node-a');
});

test('obs_048 a standalone node names no node', async ({ page }) => {
  await stub(page, explanation());
  await expect(page.getByTestId('explain-evaluated-on')).toHaveCount(0);
});

test('obs_048 the flow names the upstream group, not Public DNS', async ({ page }) => {
  await stub(page, explanation({ outcome: 'resolved', summary: 'resolved normally', block: undefined, route: { group: 'kids', routed: false, source: 'default' } }));
  const flow = page.getByTestId('explain-flow').getByRole('img');
  await expect(flow).toHaveAttribute('aria-label', /asks the servers of upstream group kids/);
  await expect(page.getByTestId('explain-flow')).not.toContainText('Public DNS');
});
