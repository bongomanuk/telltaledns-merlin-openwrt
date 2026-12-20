// REQ: FLT-018, FLT-005, FLT-007 (ADR-308, ADR-245, ADR-291) — the query log's Allow… and the chain's Allow {name}… open the quick
// rule form in the Explain & rule drawer and write nothing; a rule that has an end is ended or kept from where it was made. In the
// browser against the real server (the admin 1-ui.spec.ts leaves): the query log's rows, the explanation and the rule writes are
// made by the test (a one-node test server has no list that blocks a target, and the writes are the point of the checks), so the
// server stores nothing. Expects the state 1-ui.spec.ts leaves (the admin and the viewer).
import { expect, test, type Page, type Route } from '@playwright/test';
import { failOnPageErrors } from './page-errors';

failOnPageErrors(test);
test.use({ viewport: { width: 1280, height: 900 } });

const ADMIN = { user: 'admin', pass: 'correct horse battery' };
const VIEWER = { user: 'viewer1', pass: 'another long password' };
const NAME = 'app.allow18.example';
const TARGET = 'edge.allow18.example';
const DEVICE = '10.77.5.5';

async function signIn(page: Page, who = ADMIN) {
  await page.goto('/');
  await page.getByLabel('Username', { exact: true }).fill(who.user);
  await page.getByLabel('Password', { exact: true }).fill(who.pass);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Dashboard' }).first()).toBeVisible({ timeout: 30_000 });
}

const row = (over: Record<string, unknown> = {}) => ({
  time: '2026-12-20T10:00:00.000Z',
  tsUnixMicros: 1797760800000000,
  client: DEVICE,
  name: NAME,
  qtype: 'A',
  status: 'blocked',
  rcode: 'NOERROR',
  proto: 'udp',
  list: 'ads',
  rule: 'domain',
  totalMs: 1.2,
  upstreamMs: 0,
  responseBytes: 64,
  answers: 1,
  group: 'default',
  ...over,
});

/** The query log with `rows`. */
async function stubLog(page: Page, rows = [row()]) {
  await page.route('**/api/v1/queries?*', (route) =>
    route.fulfill({ json: { items: rows, scanned: { segments: 1, blocksRead: 1, blocksTotal: 1, rowsScanned: rows.length } } }),
  );
}

/** What the server says about a blocked name for the device; `over` replaces fields. */
const explanation = (over: Record<string, unknown> = {}) => ({
  name: NAME,
  qtype: 'A',
  client: { ip: DEVICE, device: null, identifiedBy: 'default', groups: ['default'], groupsBySite: [] },
  outcome: 'blocked',
  summary: 'blocked by list ads for group default: answered 0.0.0.0 / ::',
  block: { list: 'ads', mode: 'null_ip', ttlSeconds: 60, edeCode: 15 },
  filter: {
    snapshot: 3,
    rules: [{ list: 'ads', tier: 'block', kind: 'domain', scope: 'subtree', name: NAME, enabled: true, shadow: false, winner: true, lines: [{ line: 7, text: `||${NAME}^` }] }],
    notes: [],
  },
  route: { group: 'default', routed: false, source: 'default' },
  records: [],
  chain: [],
  notes: [],
  ...over,
});

async function stubExplain(page: Page, make: () => Record<string, unknown> | number = () => explanation()) {
  const asked: string[] = [];
  await page.route('**/api/v1/explain**', (route) => {
    asked.push(route.request().url());
    const a = make();
    return typeof a === 'number'
      ? route.fulfill({ status: a, contentType: 'application/problem+json', json: { title: 'stubbed', status: a, detail: 'stubbed failure' } })
      : route.fulfill({ json: a });
  });
  return asked;
}

type Write = { method: 'PUT' | 'DELETE'; id: string; dry: boolean; body: Record<string, unknown> | null };
/** The rule writes the page makes, answered by the test and kept. A dry run (the form's check) is answered and kept too. */
async function stubRules(page: Page, answer?: (w: Write) => number | undefined) {
  const writes: Write[] = [];
  await page.route('**/api/v1/rules/*', async (route: Route) => {
    const req = route.request();
    const method = req.method();
    if (method !== 'PUT' && method !== 'DELETE') return route.fallback();
    const u = new URL(req.url());
    const body = method === 'PUT' ? (req.postDataJSON() as Record<string, unknown>) : null;
    const w: Write = { method, id: decodeURIComponent(u.pathname.split('/').pop() ?? ''), dry: u.searchParams.get('dryRun') === 'true', body };
    writes.push(w);
    const refused = answer?.(w);
    if (refused) return route.fulfill({ status: refused, contentType: 'application/problem+json', json: { title: 'stubbed', status: refused, detail: 'stubbed failure' } });
    const minutes = typeof body?.forMinutes === 'number' ? body.forMinutes : null;
    const after = body ? { id: w.id, ...body, expires: minutes ? new Date(Date.now() + minutes * 60_000).toISOString() : (body.expires ?? null) } : null;
    return route.fulfill({ json: { applied: !w.dry, configVersion: 9, after, impact: w.dry ? 'Stores it.' : `Saved ${w.id}.`, recentQueries: 0, warnings: [] } });
  });
  return writes;
}
const saved = (writes: Write[]) => writes.filter((w) => !w.dry);

const form = (page: Page) => page.getByTestId('quick-rule-form');
const open = async (page: Page, testid = 'quick-allow') => {
  await page.goto('/#/queries');
  await page.locator('table.log tbody tr', { hasText: NAME }).getByTestId(testid).first().click();
};

test('flt_018 allow opens the drawer and writes nothing', async ({ page }) => {
  await signIn(page);
  await stubLog(page);
  await stubExplain(page);
  const writes = await stubRules(page);
  await open(page);
  const drawer = page.getByRole('dialog');
  await expect(form(page)).toBeVisible();
  // The button is Allow…, and says that who and for how long are chosen first.
  await expect(page.locator('table.log tbody tr', { hasText: NAME }).getByTestId('quick-allow')).toHaveText('Allow…');
  await expect(page.getByTestId('quick-allow').first()).toHaveAttribute('title', `Allow ${NAME}: you choose who and for how long before anything is saved`);
  // Focus went to the form's heading, not to a button that a stray Enter would press.
  await expect(drawer.getByRole('heading', { name: 'Make a quick rule' })).toBeFocused();
  await page.waitForTimeout(500);
  expect(saved(writes), 'nothing is written until Save').toEqual([]);
  // The old banner and badge are gone: a log row is history, and it stays blocked.
  await expect(page.getByTestId('quick-allow-notice')).toHaveCount(0);
  await expect(page.getByTestId('quick-allowed')).toHaveCount(0);
  await page.keyboard.press('Escape');
  await expect(drawer).toHaveCount(0);
  expect(saved(writes)).toEqual([]);
  await expect(page.locator('table.log tbody tr', { hasText: NAME }).getByTestId('quick-allow')).toBeVisible();
});

test('flt_018 allow starts for one device for one hour', async ({ page }) => {
  await signIn(page);
  await stubLog(page);
  await stubExplain(page);
  const writes = await stubRules(page);
  await open(page);
  const f = form(page);
  await expect(f.getByRole('combobox', { name: 'Applies to' })).toHaveValue('device');
  await expect(f.getByRole('combobox', { name: 'Device', exact: true })).toHaveValue(DEVICE);
  await expect(f.getByRole('combobox', { name: 'Duration' })).toHaveValue('60');
  await expect(f.getByRole('textbox', { name: 'Domain' })).toHaveValue(NAME);
  await f.getByRole('button', { name: 'Save rule' }).click();
  await expect.poll(() => saved(writes).length).toBe(1);
  expect(saved(writes)[0].body).toMatchObject({ action: 'allow', domain: NAME, devices: [DEVICE], groups: [], forMinutes: 60 });
});

test('flt_018 allow works when explain fails', async ({ page }) => {
  await signIn(page);
  await stubLog(page);
  await stubExplain(page, () => 500);
  const writes = await stubRules(page);
  await open(page);
  const drawer = page.getByRole('dialog');
  // The error is shown, the form is still offered, prefilled from the row alone, and Save writes the rule.
  await expect(drawer.getByRole('alert').first()).toBeVisible();
  const f = form(page);
  await expect(f).toBeVisible();
  await expect(f.getByRole('combobox', { name: 'Device', exact: true })).toHaveValue(DEVICE);
  await f.getByRole('button', { name: 'Save rule' }).click();
  await expect.poll(() => saved(writes).length).toBe(1);
  expect(saved(writes)[0].body).toMatchObject({ domain: NAME, devices: [DEVICE] });
});

test('flt_018 a row with no recorded client asks for a device', async ({ page }) => {
  await signIn(page);
  await stubLog(page, [row({ client: '::', group: 'default' })]);
  const asked = await stubExplain(page);
  const writes = await stubRules(page);
  await open(page);
  const f = form(page);
  await expect(f).toBeVisible();
  await expect(f.getByRole('combobox', { name: 'Applies to' })).toHaveValue('device');
  await expect(f.getByRole('combobox', { name: 'Device', exact: true })).toHaveValue('');
  await expect(f.getByRole('button', { name: 'Save rule' })).toBeDisabled();
  expect(asked, 'an unspecified address is not explained').toEqual([]);
  // Naming a device enables Save; no request is made with the unspecified address.
  await f.getByRole('combobox', { name: 'Device', exact: true }).fill('10.77.5.9');
  await expect(f.getByRole('button', { name: 'Save rule' })).toBeEnabled();
  await f.getByRole('button', { name: 'Save rule' }).click();
  await expect.poll(() => saved(writes).length).toBe(1);
  expect(JSON.stringify(writes)).not.toContain('"::"');
  expect(saved(writes)[0].body).toMatchObject({ devices: ['10.77.5.9'] });
});

const CHAIN = {
  outcome: 'allowed',
  summary: `the name is allowed, but the name it points to, ${TARGET}, is blocked by list ads for group default`,
  chain: [{ name: NAME, target: TARGET, outcome: 'blocked', list: 'ads', rule: 'domain' }],
};

test('flt_018 chain allow opens the form for the target', async ({ page }) => {
  await signIn(page);
  await stubLog(page, [row({ rule: 'cname' })]);
  let allowed = false;
  const asked = await stubExplain(page, () =>
    explanation({ ...CHAIN, chain: [{ ...CHAIN.chain[0], outcome: allowed ? 'allowed' : 'blocked' }], ...(allowed ? { summary: 'resolved normally' } : {}) }),
  );
  const writes = await stubRules(page, (w) => {
    if (!w.dry) allowed = true;
    return undefined;
  });
  await open(page, 'quick-allow-cname');
  const chain = page.getByTestId('explain-chain');
  const button = chain.getByTestId('chain-allow');
  await expect(button).toHaveText(`Allow ${TARGET}…`);
  await button.click();
  // The same form, for the target, with the row's device and one hour; nothing is written by the click.
  const f = form(page);
  await expect(f.getByRole('textbox', { name: 'Domain' })).toHaveValue(TARGET);
  await expect(f.getByRole('combobox', { name: 'Device', exact: true })).toHaveValue(DEVICE);
  await expect(f.getByRole('combobox', { name: 'Duration' })).toHaveValue('60');
  await expect(page.getByRole('dialog').getByRole('heading', { name: 'Make a quick rule' })).toBeFocused();
  expect(saved(writes)).toEqual([]);
  const before = asked.length;
  await f.getByRole('button', { name: 'Save rule' }).click();
  await expect.poll(() => saved(writes).length).toBe(1);
  expect(saved(writes)[0].body).toMatchObject({ action: 'allow', domain: TARGET, devices: [DEVICE], forMinutes: 60 });
  // The drawer asks again, and the hop is allowed.
  await expect.poll(() => asked.length).toBeGreaterThan(before);
  await expect(chain.getByTestId('chain-allow')).toHaveCount(0);
});

test('flt_018 a name written with an escape gets no allow button', async ({ page }) => {
  await signIn(page);
  await stubLog(page, [row({ rule: 'cname' })]);
  await stubExplain(page, () => explanation({ ...CHAIN, chain: [{ name: NAME, target: 'a\\.b.allow18.example', outcome: 'blocked', list: 'ads', rule: 'domain' }] }));
  await stubRules(page);
  await open(page, 'quick-allow-cname');
  await expect(page.getByTestId('explain-hop')).toHaveCount(1);
  await expect(page.getByTestId('chain-allow')).toHaveCount(0);
});

test('flt_018 a viewer sees no allow', async ({ page }) => {
  await signIn(page, VIEWER);
  await stubLog(page);
  await stubExplain(page);
  await page.goto('/#/queries');
  await expect(page.locator('table.log tbody tr', { hasText: NAME }).getByRole('button', { name: 'Explain & rule' })).toBeVisible();
  await expect(page.getByTestId('quick-allow')).toHaveCount(0);
  await page.locator('table.log tbody tr', { hasText: NAME }).getByRole('button', { name: 'Explain & rule' }).click();
  await expect(page.getByRole('dialog')).toBeVisible();
  await expect(form(page)).toHaveCount(0);
});

test('flt_018 under Git authority there is no allow', async ({ page }) => {
  await page.route('**/api/v1/cluster', (r) =>
    r.fulfill({ json: { authority: 'gitops', checks: [], clusterId: 'c-home', conflicts: [], enabled: true, events: [], healthy: true, host: null, name: 'home', newestConfigSeq: 1, rollout: null, source: null, thisNode: 'n-1', nodes: [] } }),
  );
  await signIn(page);
  await stubLog(page);
  await stubExplain(page);
  await page.goto('/#/queries');
  await expect(page.locator('table.log tbody tr', { hasText: NAME }).getByRole('button', { name: 'Explain & rule' })).toBeVisible();
  await expect(page.getByTestId('quick-allow')).toHaveCount(0);
});

// REQ: FLT-018 (ADR-308) — 5 minutes, the notice for a rule with no end, and what the saved rule offers.
test('flt_018 the form offers 5 minutes and says when a rule has no end', async ({ page }) => {
  await signIn(page);
  await stubLog(page);
  await stubExplain(page);
  await stubRules(page);
  await open(page);
  const f = form(page);
  const duration = f.getByRole('combobox', { name: 'Duration' });
  await expect(duration.locator('option').first()).toHaveText('5 minutes');
  await expect(f.getByTestId('quick-rule-no-end')).toHaveCount(0);
  await f.getByRole('combobox', { name: 'Applies to' }).selectOption('everyone');
  await duration.selectOption('always');
  await expect(f.getByTestId('quick-rule-no-end')).toHaveText('This rule is for every device and has no end. End it from Quick rules.');
  await duration.selectOption('60');
  await expect(f.getByTestId('quick-rule-no-end')).toHaveCount(0);
});

test('flt_018 End now deletes the saved rule and Keep writes it again without an end', async ({ page }) => {
  await signIn(page);
  await stubLog(page);
  await stubExplain(page);
  const writes = await stubRules(page);
  await open(page);
  const f = form(page);
  await f.getByRole('combobox', { name: 'Duration' }).selectOption('5');
  await f.getByRole('button', { name: 'Save rule' }).click();
  const done = f.getByTestId('quick-rule-saved');
  await expect(done).toContainText('Ends at');
  const id = saved(writes)[0].id;
  // The fields change after saving: Keep and End now still act on the rule as it was saved.
  await f.getByRole('combobox', { name: 'Duration' }).selectOption('always');
  await done.getByRole('button', { name: 'Keep for 1 hour' }).click();
  await expect.poll(() => saved(writes).length).toBe(2);
  expect(saved(writes)[1]).toMatchObject({ method: 'PUT', id });
  expect(saved(writes)[1].body).toMatchObject({ domain: NAME, devices: [DEVICE], forMinutes: 60 });
  await done.getByRole('button', { name: 'End now' }).click();
  await expect(done).toContainText('The rule has ended.');
  expect(saved(writes)[2]).toMatchObject({ method: 'DELETE', id });
  await expect(done.getByRole('button', { name: /Keep/ })).toHaveCount(0);
});

test('flt_018 a failed save is retried under one rule id', async ({ page }) => {
  await signIn(page);
  await stubLog(page);
  await stubExplain(page);
  let first = true;
  const writes = await stubRules(page, (w) => {
    if (w.dry || !first) return undefined;
    first = false;
    return 500;
  });
  await open(page);
  const f = form(page);
  await f.getByRole('button', { name: 'Save rule' }).click();
  await expect(page.getByRole('dialog').getByRole('alert').first()).toBeVisible();
  await f.getByRole('button', { name: 'Save rule' }).click();
  await expect.poll(() => saved(writes).length).toBe(2);
  expect(saved(writes)[1].id).toBe(saved(writes)[0].id);
});

test('flt_018 the rules page ends a rule that has an end and removes one that has none', async ({ page }) => {
  await signIn(page);
  await page.route('**/api/v1/rules', (route) =>
    route.request().method() === 'GET'
      ? route.fulfill({
          json: {
            items: [
              { id: 'r-short', action: 'allow', domain: 'a.allow18.example', devices: [DEVICE], groups: [], note: null, expires: '2099-01-01T00:00:00Z', expiresInSeconds: 300, source: 'api', created: '2026-12-20T10:00:00Z' },
              { id: 'r-open', action: 'allow', domain: 'b.allow18.example', devices: [DEVICE], groups: [], note: null, expires: null, expiresInSeconds: null, source: 'api', created: '2026-12-20T10:00:00Z' },
            ],
          },
        })
      : route.fallback(),
  );
  await page.goto('/#/rules');
  await expect(page.getByRole('button', { name: 'End a.allow18.example now' })).toHaveText('End now');
  await expect(page.getByRole('button', { name: 'Remove' })).toHaveCount(1);
});
