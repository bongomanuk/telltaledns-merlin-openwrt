// REQ: API-005, API-002, OPS-005 (ADR-294, M61) — the Settings page: the one-row settings are rows inside the status card they
// control, the Git notice is drawn once for them, and the tab strip wraps on a phone. The test server is the real one (the
// admin is made by the first spec; run alone, `beforeAll` makes it from the setup token, as 14-backup-tab.spec.ts does).
import { expect, test, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { failOnPageErrors } from './page-errors';

failOnPageErrors(test);
test.use({ viewport: { width: 1280, height: 900 } });

const UI = resolve(import.meta.dirname, '../..');
const ADMIN = { user: 'admin', pass: 'correct horse battery' };

test.beforeAll(async ({ browser }) => {
  const context = await browser.newContext({ baseURL: test.info().project.use.baseURL });
  const page = await context.newPage();
  await page.goto('/');
  const welcome = page.getByRole('heading', { name: 'Welcome to TelltaleDNS' });
  await expect(welcome.or(page.getByRole('heading', { name: 'Sign in', exact: true }))).toBeVisible();
  if (await welcome.isVisible()) {
    const token = readFileSync(join(UI, '.e2e/data/setup-token'), 'utf8').trim();
    await page.getByLabel('Setup token').fill(token);
    await page.getByLabel('Admin username').fill(ADMIN.user);
    await page.getByLabel('Password (at least 10 characters)').fill(ADMIN.pass);
    await page.getByLabel('Repeat password').fill(ADMIN.pass);
    await page.getByRole('button', { name: 'Create admin and sign in' }).click();
    await expect(page.getByRole('heading', { name: 'Dashboard' }).first()).toBeVisible({ timeout: 30_000 });
  }
  await context.close();
});

async function signIn(page: Page) {
  await page.goto('/');
  await page.getByLabel('Username', { exact: true }).fill(ADMIN.user);
  await page.getByLabel('Password', { exact: true }).fill(ADMIN.pass);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Dashboard' }).first()).toBeVisible({ timeout: 30_000 });
}

/** Where the configuration comes from, as `/cluster` and `/system/info` say it (the same answers 21-config-parity.spec.ts gives). */
async function source(page: Page, s: { authority: string | null; nodeSource?: string }) {
  const node = {
    behindSeconds: null, cacheEntries: 1200, cacheHitPercent: 61.5, certExpiresAt: null, configLag: 0, configSeq: 42, configSource: s.nodeSource ?? 'file', connected: true,
    eligible: true, ephemeral: false, host: null, kubeNode: null, lastSeenSecondsAgo: 1, link: 'direct', maintenance: null, pod: null, protocol: 3, qps: 4.2,
    querySharePercent: 33, ready: true, restarts: 0, rttMs: 1.4, servfailPercent: 0.2, sourceCommit: null, startedAt: '2026-11-24T22:00:00Z', thisNode: true, up: true,
    upstreamP90Ms: 21, uptimeSeconds: 86_400, version: '0.13.0', witness: false, nodeId: 'n-aaaa1111', site: 'homelab', role: 'primary',
  };
  await page.route('**/api/v1/cluster', (r) =>
    r.fulfill({
      json: {
        authority: s.authority, checks: [], clusterId: 'c-home', conflicts: [], enabled: true, events: [], healthy: true, host: null, name: 'home', newestConfigSeq: 42,
        rollout: null, source: null, thisNode: 'n-aaaa1111', nodes: [node],
      },
    }),
  );
  await page.route('**/api/v1/system/info', async (r) => {
    const res = await r.fetch();
    return r.fulfill({ response: res, json: { ...(await res.json()), configSource: s.nodeSource ?? 'file' } });
  });
}

const ROWS = [
  ['system-card', 'listen_interfaces', 'Network interfaces', null],
  ['updates', 'updates', 'Update checks', 'updates'],
  ['updates', 'outbound_proxy', 'Outbound proxy', 'config-sources'],
  ['probes', 'probe', 'Listener probe settings', 'probes'],
] as const;

test('api_005 the one-row editors are rows inside their status cards and keep their test ids', async ({ page }) => {
  await signIn(page);
  await page.goto('/#/settings?tab=system');
  for (const [card, kind, title] of ROWS) {
    const host = page.getByTestId(card);
    const row = host.getByTestId(`editor-${kind}`);
    await expect(row, `${kind} sits inside ${card}`).toBeVisible();
    // A row, not a card of its own, and no table in it (the card around it may have one: 5-each-keys.spec.ts counts its cells).
    await expect(row.locator('section.card, table')).toHaveCount(0);
    expect(await row.evaluate((e) => e.matches('section'))).toBe(false);
    // One heading, named by the group; the entry shows its source badge.
    await expect(row.getByRole('heading', { name: title })).toHaveCount(1);
    await expect(row).toHaveAttribute('aria-labelledby', `erow-${kind}`);
    await expect(row.getByTestId('entry-row').first().locator('.badge').first()).toHaveText('config file');
    // Edit opens the form drawer, and Escape closes it.
    const edit = row.getByRole('button', { name: 'Edit', exact: true });
    await expect(edit).toHaveAttribute('aria-describedby', `erow-${kind}`);
    await edit.click();
    await expect(page.locator('form.form')).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(page.locator('form.form')).toHaveCount(0);
  }
});

test('api_005 a row\'s help button opens its topic', async ({ page }) => {
  await signIn(page);
  await page.goto('/#/settings?tab=system');
  for (const [, kind, , topic] of ROWS) {
    if (!topic) continue;
    const button = page.getByTestId(`editor-${kind}`).locator(`[data-help="${topic}"]`);
    await expect(button).toBeVisible();
    await button.click();
    await expect(page.getByTestId('help-panel')).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(page.getByTestId('help-panel')).toHaveCount(0);
  }
});

test('api_005 the rows do not wait for the system information', async ({ page }) => {
  await page.route('**/api/v1/system/info', (r) => r.fulfill({ status: 500, json: { error: { code: 'internal', message: 'down' } } }));
  await signIn(page);
  await page.goto('/#/settings?tab=system');
  for (const [card, kind] of ROWS) await expect(page.getByTestId(card).getByTestId(`editor-${kind}`).getByTestId('entry-row')).toHaveCount(1);
});

test('clu_006 a node-only outbound proxy says so and has no Edit', async ({ page }) => {
  await page.route('**/api/v1/config/entries?kind=outbound_proxy**', (r) =>
    r.fulfill({ json: { items: [{ kind: 'outbound_proxy', name: 'default', source: 'file', definition: { proxy: 'http://proxy.example:3128', node_only: true } }] } }),
  );
  await signIn(page);
  await page.goto('/#/settings?tab=system');
  const row = page.getByTestId('editor-outbound_proxy');
  await expect(row.getByTestId('entry-row')).toContainText('http://proxy.example:3128');
  await expect(row.getByTestId('entry-note')).toContainText('node_only = true');
  await expect(row.getByRole('button', { name: 'Edit', exact: true })).toHaveCount(0);
});

test('ops_005 Git-managed: one notice on the System tab for the rows, no Edit in them', async ({ page }) => {
  await source(page, { authority: 'gitops' });
  await signIn(page);
  await page.goto('/#/settings?tab=system');
  await expect(page.getByTestId('editor-probe')).toBeVisible();
  for (const [, kind] of ROWS) {
    await expect(page.getByTestId(`editor-${kind}`).getByTestId('entry-row')).toHaveCount(1);
    await expect(page.getByTestId(`editor-${kind}`).getByRole('button', { name: 'Edit', exact: true })).toHaveCount(0);
    await expect(page.getByTestId(`editor-${kind}`).getByTestId('gitops-notice')).toHaveCount(0);
  }
  // One notice for the tab: the cards that moved away (Allowed networks, log shipping) took theirs with them.
  await expect(page.getByTestId('gitops-notice')).toHaveCount(1);
  await expect(page.getByTestId('system-card').getByTestId('gitops-notice')).toHaveCount(0);
  // Query handling: one notice for its eight editors, and none of them draws Edit.
  await page.goto('/#/settings?tab=queries');
  await expect(page.getByTestId('editor-access').getByTestId('entry-row')).toHaveCount(1);
  await expect(page.getByTestId('gitops-notice')).toHaveCount(1);
  await expect(page.getByRole('button', { name: 'Edit', exact: true })).toHaveCount(0);
  await page.goto('/#/settings?tab=audit');
  await expect(page.getByTestId('editor-telemetry_sink')).toBeVisible();
  await expect(page.getByTestId('editor-telemetry_sink').getByTestId('gitops-notice')).toHaveCount(1);
});

test('ops_005 a node whose configuration comes from Git: the rows keep Edit', async ({ page }) => {
  await source(page, { authority: null, nodeSource: 'gitops' });
  await signIn(page);
  await page.goto('/#/settings?tab=system');
  for (const [, kind] of ROWS) await expect(page.getByTestId(`editor-${kind}`).getByRole('button', { name: 'Edit', exact: true })).toBeVisible();
  await expect(page.getByTestId('gitops-notice').first()).toHaveAttribute('data-gitops', 'node');
  await expect(page.getByTestId('system-card').getByTestId('gitops-notice')).toHaveCount(0);
});

const geometry = (page: Page) =>
  page.evaluate(() => {
    const list = document.querySelector('[role="tablist"]')!;
    const box = list.getBoundingClientRect();
    const tabs = [...list.querySelectorAll('[role="tab"]')].map((t) => t.getBoundingClientRect());
    return {
      pageOver: document.documentElement.scrollWidth - document.documentElement.clientWidth,
      listOver: list.scrollWidth - list.clientWidth,
      height: box.height,
      inside: tabs.every((t) => t.left >= box.left - 1 && t.right <= box.right + 1),
      rows: new Set(tabs.map((t) => Math.round(t.top))).size,
      tabStops: [...list.querySelectorAll('[role="tab"]')].filter((t) => t.getAttribute('tabindex') === '0').length,
    };
  });

test('api_005 the tab strip wraps on a phone without sideways scroll and stays keyboard-operable', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await signIn(page);
  await page.goto('/#/settings');
  const list = page.getByRole('tablist', { name: 'Settings' });
  await expect(list.getByRole('tab').first()).toBeVisible();
  const g = await geometry(page);
  expect(g.pageOver, 'the page does not scroll sideways').toBeLessThanOrEqual(0);
  expect(g.listOver, 'the strip does not scroll sideways').toBeLessThanOrEqual(0);
  expect(g.inside, 'every tab is inside the strip').toBe(true);
  expect(g.rows, 'the tabs wrap onto rows').toBeGreaterThanOrEqual(2);
  expect(g.tabStops, 'one tab stop').toBe(1);
  // The keys: End selects the last tab, ArrowRight wraps to the first, Tab leaves the strip for the panel.
  await list.getByRole('tab', { selected: true }).focus();
  await page.keyboard.press('End');
  await expect(page).toHaveURL(/#\/settings\?tab=backup/);
  await expect(list.getByRole('tab', { selected: true })).toBeFocused();
  await page.keyboard.press('ArrowRight');
  await expect(list.getByRole('tab', { name: 'Account' })).toHaveAttribute('aria-selected', 'true');
  await page.keyboard.press('Tab');
  expect(await page.evaluate(() => document.activeElement?.closest('[role="tablist"]') === null)).toBe(true);
});

test('api_005 the tab strip does not scroll sideways at 360 px either', async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 740 });
  await signIn(page);
  await page.goto('/#/settings');
  await expect(page.getByRole('tablist', { name: 'Settings' }).getByRole('tab').first()).toBeVisible();
  const g = await geometry(page);
  expect(g.pageOver).toBeLessThanOrEqual(0);
  expect(g.listOver).toBeLessThanOrEqual(0);
  expect(g.inside).toBe(true);
});

test('api_005 the tab strip stays on one row at 1280 px', async ({ page }) => {
  await signIn(page);
  await page.goto('/#/settings');
  await expect(page.getByRole('tablist', { name: 'Settings' }).getByRole('tab').first()).toBeVisible();
  const g = await geometry(page);
  expect(g.rows).toBe(1);
  expect(g.height).toBeLessThanOrEqual(48);
});

// ---- M61 / T61.2: the composition

const ADMIN_TABS = ['Account', 'API tokens', 'Users', 'System', 'Audit & logs', 'Query handling', 'Cluster', 'Backup & restore'];
const OTHER_TABS = ['Account', 'API tokens', 'System', 'Query handling'];

/** From here on the page is told it is `role`'s (the session it holds is the admin's, as 21-config-parity.spec.ts does). */
async function become(page: Page, role: 'operator' | 'viewer') {
  await page.route('**/api/v1/auth/status', (r) =>
    r.fulfill({ json: { user: { username: 'admin', role }, authenticated: true, setupRequired: false, oidc: [], csrfToken: 'test' } }),
  );
  await page.goto('/');
}
const tabNames = async (page: Page) => (await page.getByRole('tablist', { name: 'Settings' }).getByRole('tab').allTextContents()).map((n) => n.trim());

test('api_005 the System tab holds four cards, and the moved cards are on their new tabs', async ({ page }) => {
  await signIn(page);
  await page.goto('/#/settings?tab=system');
  for (const id of ['system-card', 'updates', 'probes', 'changes-list']) await expect(page.getByTestId(id)).toBeVisible();
  await expect(page.locator('#tabpanel section.card')).toHaveCount(4);
  const [probes, changes] = await Promise.all([page.getByTestId('probes').boundingBox(), page.getByTestId('changes-list').boundingBox()]);
  expect(probes!.y, 'Listener checks above Changes').toBeLessThan(changes!.y);
  for (const id of ['support-package', 'editor-telemetry_sink', 'editor-access']) await expect(page.getByTestId(id), `${id} is not on System`).toHaveCount(0);
  await page.goto('/#/settings?tab=audit');
  await expect(page.locator('table.audit')).toBeVisible();
  await expect(page.getByTestId('editor-telemetry_sink')).toBeVisible();
  await expect(page.getByRole('tab', { name: 'Audit & logs' })).toHaveAttribute('aria-selected', 'true');
  await page.goto('/#/settings?tab=backup');
  for (const id of ['backup-tab', 'settings-transfer', 'support-package']) await expect(page.getByTestId(id)).toBeVisible();
  await page.goto('/#/settings?tab=queries');
  await expect(page.getByTestId('editor-access')).toBeVisible();
});

for (const [width, height] of [[1440, 900], [1920, 1080]] as const) {
  test(`api_002 Allowed networks sits beside Rate limit in two columns at ${width} px`, async ({ page }) => {
    await page.setViewportSize({ width, height });
    await signIn(page);
    await page.goto('/#/settings?tab=queries');
    const names = ['ratelimit', 'access', 'exclusions', 'reverse_dns', 'simulate', 'dnssec', 'special', 'slo'];
    for (const k of names) await expect(page.getByTestId(`editor-${k}`)).toBeVisible();
    const boxes = await Promise.all(names.map((k) => page.getByTestId(`editor-${k}`).boundingBox()));
    const [rate, access, kept, reverse, sim, dnssec, special, slo] = boxes.map((b) => b!);
    // Two columns, never more: a pair is a pair at any width.
    for (const [left, right] of [[rate, access], [kept, reverse], [sim, dnssec], [special, slo]]) {
      expect(Math.abs(left.y - right.y), 'the two cards of a pair start on one line').toBeLessThanOrEqual(2);
      expect(right.x, 'the second card is to the right').toBeGreaterThan(left.x + left.width - 1);
    }
    expect(new Set(boxes.map((b) => Math.round(b!.x))).size, 'two columns').toBe(2);
    // Edit opens the drawer with the setting's own label.
    await page.getByTestId('editor-access').getByRole('button', { name: 'Edit', exact: true }).click();
    await expect(page.getByLabel('Allowed client networks')).toBeVisible();
  });
}

test('api_002 Allowed networks is stacked under Rate limit on a phone', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await signIn(page);
  await page.goto('/#/settings?tab=queries');
  const [rate, access] = await Promise.all(['ratelimit', 'access'].map((k) => page.getByTestId(`editor-${k}`).boundingBox()));
  expect(Math.abs(rate!.x - access!.x)).toBeLessThanOrEqual(1);
  expect(access!.y).toBeGreaterThan(rate!.y + rate!.height - 1);
});

test('api_007 the tabs, in order, for each role', async ({ page }) => {
  await signIn(page);
  await page.goto('/#/settings');
  await expect(page.getByRole('tab', { name: 'Account' })).toBeVisible();
  expect(await tabNames(page)).toEqual(ADMIN_TABS);
  for (const role of ['operator', 'viewer'] as const) {
    await become(page, role);
    await page.goto('/#/settings');
    await expect(page.getByRole('tab', { name: 'Account' })).toBeVisible();
    expect(await tabNames(page), role).toEqual(OTHER_TABS);
  }
});

for (const role of ['operator', 'viewer'] as const) {
  test(`api_005 ${role}: the right System and Query handling cards, nothing asked that is not shown`, async ({ page }) => {
    const asked: string[] = [];
    await signIn(page);
    await page.route('**/api/v1/config/entries?**', (r) => {
      asked.push(new URL(r.request().url()).searchParams.get('kind') ?? '');
      return r.fallback();
    });
    await become(page, role);
    await page.goto('/#/settings?tab=system');
    await expect(page.getByTestId('system-card').getByTestId('editor-listen_interfaces').getByTestId('entry-row')).toHaveCount(1);
    await expect(page.getByTestId('editor-listen_interfaces').getByRole('button', { name: 'Edit', exact: true })).toHaveCount(0);
    await expect(page.getByTestId('editor-outbound_proxy').getByTestId('entry-row')).toHaveCount(1);
    await expect(page.getByTestId('editor-outbound_proxy').getByRole('button', { name: 'Edit', exact: true })).toHaveCount(0);
    for (const kind of ['updates', 'probe', 'access']) await expect(page.getByTestId(`editor-${kind}`)).toHaveCount(0);
    await page.goto('/#/settings?tab=queries');
    await expect(page.getByTestId('editor-ratelimit')).toBeVisible();
    await expect(page.getByTestId('editor-access')).toHaveCount(0);
    // The tabs of an admin open the first tab.
    for (const tab of ['audit', 'backup', 'users', 'cluster']) {
      await page.goto(`/#/settings?tab=${tab}`);
      await expect(page.getByRole('tab', { name: 'Account' })).toHaveAttribute('aria-selected', 'true');
    }
    await expect(page.getByTestId('editor-telemetry_sink')).toHaveCount(0);
    await expect(page.getByTestId('support-package')).toHaveCount(0);
    expect(asked.filter((k) => ['access', 'updates', 'probe', 'telemetry_sink'].includes(k))).toEqual([]);
  });
}

test('api_005 old addresses keep their meaning', async ({ page }) => {
  await signIn(page);
  await page.goto('/#/settings?tab=system');
  await expect(page.getByTestId('changes-list')).toBeVisible();
  await expect(page.getByTestId('probes')).toBeVisible();
  await page.goto('/#/settings?tab=tokens');
  await expect(page.getByRole('tab', { name: 'API tokens' })).toHaveAttribute('aria-selected', 'true');
  await page.goto('/#/settings?tab=account');
  await expect(page.getByRole('tab', { name: 'Account' })).toHaveAttribute('aria-selected', 'true');
  await page.goto('/#/settings?tab=audit');
  await expect(page.getByRole('tab', { name: 'Audit & logs' })).toHaveAttribute('aria-selected', 'true');
  await expect(page.locator('table.audit, p.empty').first()).toBeVisible();
});
