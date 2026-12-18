// REQ: FLT-007, FLT-013, FLT-005 (ADR-291, ADR-245, GitHub issue #230) — Explain lists the names the cached answer points to, and
// the query log's Explain & rule drawer allows the blocked one by name. A name allowed by a quick rule can still fail because a name
// its answer points to (a CNAME target) is blocked: the log row says `cname`, its own Allow would allow the wrong name, so its button
// is "Which name?", which opens the drawer; the drawer's "Names it points to" shows the blocked name with "Allow {name} for everyone"
// (a global quick allow of that name, with Undo). In the browser against the real server (the admin 1-ui.spec.ts leaves): the
// query log's rows and the explanation's chain are made by the test (a one-node test server has no list that blocks a target);
// the rule is written and removed through the real routes. Expects the state 1-ui.spec.ts leaves (the admin).
import { expect, test, type Page } from '@playwright/test';
import { failOnPageErrors } from './page-errors';

failOnPageErrors(test);
test.use({ viewport: { width: 1280, height: 900 } });

const ADMIN = { user: 'admin', pass: 'correct horse battery' };
const ASKED = 'wl.spotify.example';
const TARGET = 'thirdparty.bnc.example';
const PLAIN = 'ads.chain.example';

async function signIn(page: Page) {
  await page.goto('/');
  await page.getByLabel('Username', { exact: true }).fill(ADMIN.user);
  await page.getByLabel('Password', { exact: true }).fill(ADMIN.pass);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Dashboard' }).first()).toBeVisible({ timeout: 30_000 });
}

const row = (name: string, rule: string, at: number) => ({
  time: '2026-12-17T10:00:00.000Z',
  tsUnixMicros: at,
  client: '192.168.77.5',
  name,
  qtype: 'A',
  status: 'blocked',
  rcode: 'NOERROR',
  proto: 'udp',
  list: 'ads',
  rule,
  totalMs: 1.2,
  upstreamMs: 0,
  responseBytes: 64,
  answers: 1,
});

/** The query log with a `cname` row (blocked for a name its answer points to) and a row blocked for its own name. */
async function stubLog(page: Page) {
  await page.route('**/api/v1/queries?*', (route) =>
    route.fulfill({
      json: {
        items: [row(ASKED, 'cname', 1797501600000000), row(PLAIN, 'domain', 1797501599000000)],
        scanned: { segments: 1, blocksRead: 1, blocksTotal: 1, rowsScanned: 2 },
      },
    }),
  );
}

/** The real explanation of the asked name, with the chain a node whose cached answer points to `TARGET` would add. */
async function stubExplain(page: Page, extra: Record<string, unknown>) {
  await page.route('**/api/v1/explain**', async (route) => {
    const body = await (await route.fetch()).json();
    await route.fulfill({ status: 200, contentType: 'application/json', json: { ...body, ...extra } });
  });
}

const blockedChain = {
  outcome: 'allowed',
  summary: `the name is allowed, but the name it points to, ${TARGET}, is blocked by list ads for group default: answered 0.0.0.0 / :: (the name itself: allowed by a quick rule (${ASKED}), before any list; resolved normally)`,
  chain: [
    { name: ASKED, target: 'edge.bnc.example', outcome: 'resolved' },
    { name: 'edge.bnc.example', target: TARGET, outcome: 'blocked', list: 'ads', rule: 'domain', note: 'bnc.example (and subdomains); ads:7 ||bnc.example^' },
    { name: TARGET, target: 'later.bnc.example', outcome: 'not_checked', note: 'an earlier name already blocks the answer' },
  ],
};

const rules = async (page: Page) => (await (await page.request.get('/api/v1/rules')).json()).items as { id: string; action: string; domain: string }[];

test('flt_007 a cname row opens the drawer, which names the blocked name and allows it by name', async ({ page }) => {
  await signIn(page);
  await stubLog(page);
  await stubExplain(page, blockedChain);
  const before = (await rules(page)).length;
  await page.goto('/#/queries');
  const tr = page.locator('table.log tbody tr', { hasText: ASKED });
  // The row says `cname` with a hint, and its button is not the Allow of its own name.
  await expect(tr.getByTestId('quick-allow')).toHaveCount(0);
  const which = tr.getByTestId('quick-allow-cname');
  await expect(which).toHaveText('Which name?');
  await expect(tr.locator('td[title]').filter({ hasText: 'cname' })).toHaveAttribute('title', /a name this one points to is blocked/);
  // Another blocked row keeps its one-click Allow.
  await expect(page.locator('table.log tbody tr', { hasText: PLAIN }).getByTestId('quick-allow')).toBeVisible();
  await which.click();
  const chain = page.getByTestId('explain-chain');
  await expect(chain).toBeVisible();
  await expect(page.getByTestId('explain-hop')).toHaveCount(3);
  await expect(chain).toContainText(TARGET);
  await expect(chain).toContainText('ads:7 ||bnc.example^');
  await expect(page.getByTestId('explain-hop').nth(2)).toContainText('an earlier name already blocks the answer');
  // The summary leads with the blocked name.
  await expect(page.locator('.explain .notice')).toContainText(`the name it points to, ${TARGET}, is blocked by list ads`);
  // The button names the target; it allows that name, for everyone, and Undo takes the rule away.
  const allow = chain.getByTestId('chain-allow');
  await expect(allow).toHaveText(`Allow ${TARGET} for everyone`);
  await expect(chain.getByTestId('chain-allow')).toHaveCount(1);
  await allow.click();
  await expect(chain.getByTestId('chain-allowed')).toBeVisible();
  const made = (await rules(page)).filter((r) => r.domain === TARGET);
  expect(made).toHaveLength(1);
  expect(made[0].action).toBe('allow');
  await expect(chain.getByTestId('chain-allowed-hint')).toHaveText('Explain again to see the new result');
  await chain.getByRole('button', { name: `Undo allowing ${TARGET}`, exact: true }).click();
  await expect(chain.getByTestId('chain-allow')).toBeVisible();
  expect((await rules(page)).length).toBe(before);
});

test('flt_007 a name with no chain says why, and a quick-rule block links to Quick rules', async ({ page }) => {
  await signIn(page);
  await stubLog(page);
  const note = 'this node has no cached answer for this name and type (not asked here yet, or evicted): query the name again, then explain it';
  await stubExplain(page, { outcome: 'resolved', chainNote: note, chain: undefined });
  await page.goto('/#/queries');
  await page.locator('table.log tbody tr', { hasText: PLAIN }).getByRole('button', { name: 'Explain & rule' }).click();
  const card = page.getByTestId('explain-chain');
  await expect(card).toBeVisible();
  await expect(page.getByTestId('explain-chain-note')).toHaveText(note);
  await expect(page.getByTestId('explain-hop')).toHaveCount(0);
  await expect(card.getByTestId('chain-allow')).toHaveCount(0);
  await page.keyboard.press('Escape');
  await expect(card).toHaveCount(0);
  // A name a quick rule blocks: no Allow of that name here, a link to the rules instead.
  await page.unroute('**/api/v1/explain**');
  await stubExplain(page, {
    outcome: 'resolved',
    summary: 'blocked',
    chain: [{ name: PLAIN, target: TARGET, outcome: 'blocked', list: 'quick rule: tracker', rule: 'quick' }],
  });
  await page.locator('table.log tbody tr', { hasText: PLAIN }).getByRole('button', { name: 'Explain & rule' }).click();
  await expect(page.getByTestId('explain-chain').getByRole('link', { name: 'Quick rules' })).toBeVisible();
  await expect(page.getByTestId('chain-allow')).toHaveCount(0);
});

test('flt_007 the Explain page lists the names it points to, without an Allow', async ({ page }) => {
  await signIn(page);
  await stubExplain(page, blockedChain);
  await page.goto(`/#/explain?name=${ASKED}&client=127.0.0.1`);
  const chain = page.getByTestId('explain-chain');
  await expect(chain).toBeVisible();
  await expect(page.getByTestId('explain-hop')).toHaveCount(3);
  await expect(chain).toContainText(TARGET);
  await expect(page.getByTestId('chain-allow')).toHaveCount(0);
});

test('flt_007 a refused Allow shows its error inside the drawer, not only behind it', async ({ page }) => {
  await signIn(page);
  await stubLog(page);
  await stubExplain(page, blockedChain);
  // Creating the rule fails: the page's own error note is under the drawer's backdrop.
  await page.route('**/api/v1/rules/*', (route) =>
    route.request().method() === 'PUT'
      ? route.fulfill({ status: 403, contentType: 'application/problem+json', json: { title: 'stubbed refusal', status: 403, detail: 'stubbed refusal' } })
      : route.fallback(),
  );
  await page.goto('/#/queries');
  await page.locator('table.log tbody tr', { hasText: ASKED }).getByTestId('quick-allow-cname').click();
  const drawer = page.getByRole('dialog');
  await drawer.getByTestId('chain-allow').click();
  await expect(drawer.getByRole('alert')).toContainText('stubbed refusal');
  // Nothing was allowed: the button is still there.
  await expect(drawer.getByTestId('chain-allow')).toBeVisible();
  await expect(drawer.getByTestId('chain-allowed')).toHaveCount(0);
});

test('flt_007 a name written with an escape is not offered as a rule domain', async ({ page }) => {
  await signIn(page);
  await stubLog(page);
  await stubExplain(page, {
    ...blockedChain,
    chain: [{ name: ASKED, target: 'a\\.b.bnc.example', outcome: 'blocked', list: 'ads', rule: 'domain' }],
  });
  await page.goto('/#/queries');
  await page.locator('table.log tbody tr', { hasText: ASKED }).getByTestId('quick-allow-cname').click();
  await expect(page.getByTestId('explain-hop')).toHaveCount(1);
  await expect(page.getByTestId('explain-hop')).toContainText('bnc.example');
  await expect(page.getByTestId('chain-allow')).toHaveCount(0);
});
