// REQ: OPS-005, API-002, API-010, DNS-018 (ADR-048, ADR-280, T53.9, T53.11, T53.12) — the configuration editors and the Git guardrails, in the
// browser against the real server (the admin 1-ui.spec.ts leaves), with the answers that matter to each test made by the test:
//  - a cluster whose configuration comes from Git: every editor is read-only and says so, and the operational buttons stay;
//  - a node whose configuration comes from Git (a cluster that is not): a warning before a save and "Keep it in Git" after it;
//  - the source being read: no write control is drawn until `/cluster` has answered, and a partial answer is still an answer;
//  - the device drawer, the zone text and the group's custom block addresses send what the page shows;
//  - an operator's Settings pages draw no editor for the kinds only an administrator reads.
// Expects the admin 1-ui.spec.ts leaves; run alone, the first `beforeAll` makes it (as 20-config-source-notes.spec.ts does).
import { expect, test, type Browser, type Locator, type Page, type Route } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { failOnPageErrors } from './page-errors';

failOnPageErrors(test);
test.use({ viewport: { width: 1280, height: 900 } });

const UI = resolve(import.meta.dirname, '../..');
const ADMIN = { user: 'admin', pass: 'correct horse battery' };

async function signIn(page: Page) {
  await page.goto('/');
  await page.getByLabel('Username', { exact: true }).fill(ADMIN.user);
  await page.getByLabel('Password', { exact: true }).fill(ADMIN.pass);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Dashboard' }).first()).toBeVisible({ timeout: 30_000 });
}

/** A page of its own, signed in as the admin (made first when the server has none yet). */
async function admin(browser: Browser) {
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
  } else {
    await signIn(page);
  }
  return { context, page };
}

test.beforeAll(async ({ browser }) => {
  const { context } = await admin(browser);
  await context.close();
});

// ---- what the cluster and the node say about where the configuration comes from

type Source = { authority?: string | null; nodeSource?: string | null; infoSource?: string | null; nodes?: boolean; gate?: Promise<void> };
const node = (o: Record<string, unknown>) => ({
  behindSeconds: null, cacheEntries: 1200, cacheHitPercent: 61.5, certExpiresAt: null, configLag: 0, configSeq: 42, configSource: 'file', connected: true,
  eligible: true, ephemeral: false, host: null, kubeNode: null, lastSeenSecondsAgo: 1, link: 'direct', maintenance: null, pod: null, protocol: 3, qps: 4.2,
  querySharePercent: 33, ready: true, restarts: 0, rttMs: 1.4, servfailPercent: 0.2, sourceCommit: null, startedAt: '2026-11-24T22:00:00Z', thisNode: false, up: true,
  upstreamP90Ms: 21, uptimeSeconds: 86_400, version: '0.12.0', witness: false, ...o,
});

/** What `/cluster` and `/system/info` answer. `nodes: false` is an answer without the list of nodes (a partial one). */
async function source(page: Page, s: Source) {
  await page.route('**/api/v1/cluster', async (r) => {
    if (s.gate) await s.gate;
    const view = {
      authority: s.authority ?? null, checks: [], clusterId: 'c-home', conflicts: [], enabled: true, events: [], healthy: true, host: null, name: 'home', newestConfigSeq: 42,
      rollout: null, source: null, thisNode: 'n-aaaa1111',
      ...(s.nodes === false ? {} : { nodes: [node({ nodeId: 'n-aaaa1111', site: 'homelab', role: 'primary', thisNode: true, configSource: s.nodeSource ?? 'file' })] }),
    };
    return r.fulfill({ json: view });
  });
  await page.route('**/api/v1/system/info', async (r) => {
    const res = await r.fetch();
    const info = await res.json();
    return r.fulfill({ response: res, json: { ...info, configSource: s.infoSource ?? s.nodeSource ?? 'file' } });
  });
}

const addButtons = (scope: Page | Locator) => scope.getByRole('button', { name: /^Add\b/ });
const notice = (page: Page, kind: 'locked' | 'node') => page.getByTestId('gitops-notice').and(page.locator(`[data-gitops="${kind}"]`));

/** A write the page makes, answered by the test (and kept): the real server stores nothing. */
type Sent = { method: string; path: string; dry: boolean; body: unknown };
async function capture(page: Page, pattern: string, answer: (s: Sent) => Record<string, unknown>) {
  const sent: Sent[] = [];
  await page.route(pattern, async (r: Route) => {
    const req = r.request();
    if (req.method() !== 'PUT') return r.fallback();
    const u = new URL(req.url());
    const s: Sent = { method: req.method(), path: u.pathname.replace('/api/v1', ''), dry: u.searchParams.get('dryRun') === 'true', body: req.postDataJSON() };
    sent.push(s);
    return r.fulfill({ json: answer(s) });
  });
  return sent;
}
const accepted = (s: Sent) => ({ applied: !s.dry, configVersion: 9, impact: s.dry ? 'Stores it.' : '', warnings: [] });

// ---- a cluster whose configuration comes from Git

const UPSTREAM_ROW = { kind: 'upstream', name: 'quad-nine', source: 'added', definition: { url: 'tls://9.9.9.9' } };
const DESTINATION_ROW = { kind: 'alert_destination', name: 'phone', source: 'added', definition: { type: 'ntfy', url: 'https://ntfy.sh/x' } };
const FINDING = {
  id: '6a2c0e00a1b2c3d5', kind: 'nxdomain_storm', client: '192.168.1.30', clientName: 'lg-tv', windowStart: '2026-10-08T10:00:00.000Z', windowSeconds: 60,
  observed: 225, baseline: 260, spread: 0, threshold: 30, detail: '225 NXDOMAIN answers in a minute, 87% of its 260 queries', nodes: [],
};
const CLIENT = { name: 'lg-tv', match: ['192.168.1.30'], groups: [], effectiveGroups: [], source: 'api', kind: null };
const RULE = { id: 'r-1', action: 'allow', domain: 'example.org', devices: [], groups: [], note: 'kept', source: 'api', expiresInSeconds: null, createdBy: 'admin' };

/** Answers of the lists the pages read, so that each page has a row with a button on it. */
async function rows(page: Page) {
  await page.route('**/api/v1/config/entries?**', (r) => {
    const kind = new URL(r.request().url()).searchParams.get('kind');
    if (kind === 'upstream') return r.fulfill({ json: { items: [UPSTREAM_ROW] } });
    if (kind === 'alert_destination') return r.fulfill({ json: { items: [DESTINATION_ROW] } });
    return r.fallback();
  });
  await page.route('**/api/v1/analytics/anomalies?*', (r) => r.fulfill({ json: { items: [FINDING] } }));
  await page.route('**/api/v1/clients', (r) => (r.request().method() === 'GET' ? r.fulfill({ json: { items: [CLIENT] } }) : r.fallback()));
  await page.route('**/api/v1/rules', (r) => (r.request().method() === 'GET' ? r.fulfill({ json: { items: [RULE] }, headers: { etag: '"3"' } }) : r.fallback()));
}

test('ops_005 a cluster whose configuration comes from Git: no editor draws Add or Edit, each says why, and the operational buttons stay', async ({ page }) => {
  await source(page, { authority: 'gitops' });
  await rows(page);
  await signIn(page);

  await page.goto('/#/upstreams');
  const upstreams = page.getByTestId('editor-upstream');
  await expect(upstreams.getByTestId('entry-row')).toHaveCount(1);
  await expect(notice(page, 'locked').first()).toBeVisible();
  await expect(addButtons(upstreams)).toHaveCount(0);
  await expect(upstreams.getByRole('button', { name: 'Edit', exact: true })).toHaveCount(0);
  await expect(upstreams.getByRole('button', { name: 'Remove', exact: true })).toHaveCount(0);

  await page.goto('/#/alerts');
  const destinations = page.getByTestId('editor-alert_destination');
  await expect(destinations.getByTestId('entry-row')).toHaveCount(1);
  await expect(notice(page, 'locked').first()).toBeVisible();
  await expect(addButtons(destinations)).toHaveCount(0);
  // Sending a test changes no configuration: it stays.
  await expect(destinations.getByRole('button', { name: 'Send test', exact: true })).toBeEnabled();

  await page.goto('/#/clients?tab=devices');
  await expect(page.getByRole('row', { name: /lg-tv/ })).toBeVisible();
  await expect(notice(page, 'locked').first()).toBeVisible();
  await expect(page.getByTestId('add-device')).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Edit lg-tv', exact: true })).toHaveCount(0);

  await page.goto('/#/rules');
  await expect(page.getByTestId('rules-table')).toBeVisible();
  await expect(notice(page, 'locked').first()).toBeVisible();
  await expect(page.getByTestId('rules-table').getByRole('button', { name: 'Edit', exact: true })).toHaveCount(0);
  await expect(page.getByTestId('rules-table').getByRole('button', { name: 'Remove', exact: true })).toHaveCount(0);
  // REQ: FLT-018 (ADR-308) — End now is a write, as Remove is.
  await expect(page.getByTestId('rules-table').getByRole('button', { name: /^End .* now$/ })).toHaveCount(0);

  await page.goto('/#/anomalies');
  await expect(page.getByTestId('anomaly')).toHaveCount(1);
  await expect(notice(page, 'locked').first()).toBeVisible();
  // Acknowledging a finding is not configuration: it stays. Muting it is: it goes.
  await expect(page.getByTestId('ack')).toBeEnabled();
  await expect(page.getByTestId('mute')).toHaveCount(0);
  await expect(page.getByTestId('add-mute')).toHaveCount(0);

  await page.goto('/#/local-dns');
  await expect(page.getByRole('heading', { name: 'Names on my network' })).toBeVisible();
  await expect(notice(page, 'locked').first()).toBeVisible();
  await expect(page.getByRole('button', { name: 'Add a name', exact: true })).toHaveCount(0);

  await page.goto('/#/lists');
  // Checking a list downloads it and changes nothing stored.
  await expect(page.getByTestId('list-check-now').first()).toBeEnabled();
});

test('ops_005 the same pages on a cluster that is not from Git draw the buttons (the control for the test above)', async ({ page }) => {
  await source(page, { authority: null });
  await rows(page);
  await signIn(page);
  await page.goto('/#/upstreams');
  await expect(page.getByTestId('editor-upstream').getByRole('button', { name: 'Edit', exact: true })).toBeVisible();
  await expect(addButtons(page.getByTestId('editor-upstream')).first()).toBeVisible();
  await expect(page.getByTestId('gitops-notice')).toHaveCount(0);
  await page.goto('/#/clients?tab=devices');
  await expect(page.getByTestId('add-device')).toBeVisible();
  await page.goto('/#/anomalies');
  await expect(page.getByTestId('add-mute')).toBeVisible();
});

test('ops_005 no write control is drawn until the source is known, and a Git cluster never shows one', async ({ page }) => {
  let release!: () => void;
  const gate = new Promise<void>((r) => (release = r));
  // The page gives up waiting for the source after a few seconds (the store's own timer): its time is held from the moment the
  // question is asked, so that the wall time of a slow runner decides nothing here.
  await page.clock.install();
  await source(page, { authority: 'gitops', gate });
  await rows(page);
  const asked = page.waitForRequest((r) => new URL(r.url()).pathname === '/api/v1/cluster');
  await signIn(page);
  await asked;
  await page.clock.pauseAt(Date.now() + 1000);
  await page.goto('/#/upstreams');
  const upstreams = page.getByTestId('editor-upstream');
  // The rows are there; the source is asked for and not answered: nothing to press yet.
  await expect(upstreams.getByTestId('entry-row')).toHaveCount(1);
  await expect(addButtons(upstreams)).toHaveCount(0);
  await expect(upstreams.getByRole('button', { name: 'Edit', exact: true })).toHaveCount(0);
  release();
  await expect(notice(page, 'locked').first()).toBeVisible();
  await expect(addButtons(upstreams)).toHaveCount(0);
});

test('ops_005 a read of the source that fails ends in "known, not from Git": the buttons are drawn', async ({ page }) => {
  await page.route('**/api/v1/cluster', (r) => r.abort('failed'));
  await rows(page);
  await signIn(page);
  await page.goto('/#/upstreams');
  await expect(addButtons(page.getByTestId('editor-upstream')).first()).toBeVisible();
  await expect(page.getByTestId('gitops-notice')).toHaveCount(0);
});

test('ups_004 a /cluster answer without its list of nodes still tells that the cluster is from Git, in the Suggested upstreams tab', async ({ page }) => {
  await source(page, { authority: 'gitops', nodes: false });
  await signIn(page);
  await page.goto('/#/upstreams');
  const editor = page.getByTestId('editor-upstream');
  await editor.getByTestId('tab-suggested').click();
  const panel = editor.getByTestId('tabpanel-suggested');
  await expect(panel.getByTestId('suggested-set').first()).toBeVisible();
  await expect(panel.getByTestId('suggested-git-note')).toBeVisible();
  await expect(panel.getByRole('button', { name: 'Choose', exact: true })).toHaveCount(0);
});

// ---- a node whose configuration comes from Git

for (const src of ['gitops', 'file'] as const) {
  test(`ops_005 a node whose configuration is from ${src === 'gitops' ? 'Git warns first and shows "Keep it in Git" after a save' : 'a file says nothing about Git'}`, async ({ page }) => {
    await source(page, { authority: null, nodeSource: src });
    const sent = await capture(page, '**/api/v1/upstreams/*', (s) => ({ ...accepted(s), ...(s.dry || src === 'file' ? {} : { keepInGit: '[[upstream]]\nname = "kept-in-git"\nurl = "tls://1.1.1.1"' }) }));
    await signIn(page);
    await page.goto('/#/upstreams');
    const upstreams = page.getByTestId('editor-upstream');
    await addButtons(upstreams).first().click();
    const drawer = page.getByRole('dialog');
    if (src === 'gitops') await expect(notice(page, 'node').first()).toBeVisible();
    else await expect(page.getByTestId('gitops-notice')).toHaveCount(0);
    await drawer.getByRole('textbox', { name: 'Name', exact: true }).fill('kept-in-git');
    await drawer.getByRole('textbox', { name: 'Address', exact: true }).fill('tls://1.1.1.1');
    await drawer.getByRole('button', { name: 'Check', exact: true }).click();
    await drawer.getByRole('button', { name: 'Apply', exact: true }).click();
    await expect.poll(() => sent.map((s) => [s.path, s.dry])).toEqual([['/upstreams/kept-in-git', true], ['/upstreams/kept-in-git', false]]);
    if (src === 'gitops') {
      await expect(drawer.getByTestId('keep-in-git')).toContainText('name = "kept-in-git"');
      await expect(drawer.getByTestId('keep-in-git')).toContainText('Keep it in Git');
    } else {
      // A node from a file answers a save without a block to keep in Git: the form closes on the saved entry.
      await expect(page.getByRole('dialog')).toHaveCount(0);
      await expect(page.getByTestId('keep-in-git')).toHaveCount(0);
    }
  });
}

// ---- the device drawer

test('api_010 the device drawer adds a device by network, by MAC address and by client ID, and edits one: each save sends what the drawer shows', async ({ page }) => {
  await source(page, { authority: null });
  await page.route('**/api/v1/clients', (r) => (r.request().method() === 'GET' ? r.fulfill({ json: { items: [CLIENT] } }) : r.fallback()));
  const sent = await capture(page, '**/api/v1/clients/*', accepted);
  await signIn(page);
  await page.goto('/#/clients?tab=devices');
  const add = async (name: string, match: string) => {
    await page.getByTestId('add-device').click();
    const drawer = page.getByRole('dialog');
    await drawer.getByRole('textbox', { name: 'Name', exact: true }).fill(name);
    await drawer.locator('textarea').fill(match);
    await drawer.getByRole('button', { name: 'Save', exact: true }).click();
    await expect(drawer).toHaveCount(0);
  };
  await add('vlan-iot', '192.168.10.0/24');
  await add('nas', 'aa:bb:cc:dd:ee:ff');
  await add('alice-laptop', 'id:alice-laptop');
  await page.getByRole('button', { name: 'Edit lg-tv', exact: true }).click();
  const drawer = page.getByRole('dialog');
  // The name of a device that exists is read-only: it is the key.
  await expect(drawer.getByRole('textbox', { name: 'Name', exact: true })).not.toBeEditable();
  await drawer.locator('textarea').fill('192.168.1.30\n192.168.1.31');
  await drawer.getByRole('button', { name: 'Save', exact: true }).click();
  await expect(drawer).toHaveCount(0);
  expect(sent.map((s) => [s.path, s.dry, s.body])).toEqual([
    ['/clients/vlan-iot', false, { name: 'vlan-iot', match: ['192.168.10.0/24'], groups: [] }],
    ['/clients/nas', false, { name: 'nas', match: ['aa:bb:cc:dd:ee:ff'], groups: [] }],
    ['/clients/alice-laptop', false, { name: 'alice-laptop', match: ['id:alice-laptop'], groups: [] }],
    ['/clients/lg-tv', false, { name: 'lg-tv', match: ['192.168.1.30', '192.168.1.31'], groups: [] }],
  ]);
});

// ---- the zone's records as text

const ZONE = {
  kind: 'zone', name: 'home.arpa', source: 'added',
  definition: {
    negative_ttl: 300,
    record: [
      { name: 'nas.home.arpa', type: 'A', value: '192.168.1.10', ttl: 60 },
      { name: 'note.home.arpa', type: 'TXT', value: 'hello there', node_only: true },
      { name: 'www.home.arpa', type: 'CNAME', value: 'nas.home.arpa', ttl: 120 },
    ],
  },
};

test('dns_018 a zone opened and saved unchanged sends back the records it had, each with its TTL and its node-only mark', async ({ page }) => {
  await source(page, { authority: null });
  await page.route('**/api/v1/config/entries?**', (r) => (new URL(r.request().url()).searchParams.get('kind') === 'zone' ? r.fulfill({ json: { items: [ZONE] } }) : r.fallback()));
  const sent = await capture(page, '**/api/v1/zones/*', accepted);
  await signIn(page);
  await page.goto('/#/local-dns');
  const zones = page.getByTestId('editor-zone');
  await zones.getByRole('button', { name: 'Edit', exact: true }).click();
  const drawer = page.getByRole('dialog');
  // The text has no TTL in it: a value is a value.
  await expect(drawer.getByRole('textbox', { name: 'Records (one per line: name TYPE value)' })).toHaveValue(
    'nas.home.arpa A 192.168.1.10\nnote.home.arpa TXT hello there\nwww.home.arpa CNAME nas.home.arpa',
  );
  await drawer.getByRole('button', { name: 'Check', exact: true }).click();
  await drawer.getByRole('button', { name: 'Apply', exact: true }).click();
  await expect.poll(() => sent.map((s) => [s.path, s.dry])).toEqual([['/zones/home.arpa', true], ['/zones/home.arpa', false]]);
  expect(sent[1].body).toEqual(ZONE.definition);
});

test('dns_018 a zone with a line added keeps the other records as they were, and the new line gets the default TTL', async ({ page }) => {
  await source(page, { authority: null });
  await page.route('**/api/v1/config/entries?**', (r) => (new URL(r.request().url()).searchParams.get('kind') === 'zone' ? r.fulfill({ json: { items: [ZONE] } }) : r.fallback()));
  const sent = await capture(page, '**/api/v1/zones/*', accepted);
  await signIn(page);
  await page.goto('/#/local-dns');
  await page.getByTestId('editor-zone').getByRole('button', { name: 'Edit', exact: true }).click();
  const drawer = page.getByRole('dialog');
  const records = drawer.getByRole('textbox', { name: 'Records (one per line: name TYPE value)' });
  await records.fill(`${await records.inputValue()}\nprinter.home.arpa A 192.168.1.40`);
  await drawer.getByRole('button', { name: 'Check', exact: true }).click();
  await drawer.getByRole('button', { name: 'Apply', exact: true }).click();
  await expect.poll(() => sent.length).toBe(2);
  expect(sent[1].body).toEqual({
    negative_ttl: 300,
    record: [...ZONE.definition.record, { name: 'printer.home.arpa', type: 'A', value: '192.168.1.40' }],
  });
});

// A zone the config file defines: it may load its records from a file on the node, which the editor does not show.
const FILE_ZONE = { kind: 'zone', name: 'lab.example.com', source: 'file', definition: { negative_ttl: 300, record: [] } };

test('dns_018 a zone the config file defines says that saving replaces it; a zone made here does not', async ({ page }) => {
  await source(page, { authority: null });
  await page.route('**/api/v1/config/entries?**', (r) =>
    new URL(r.request().url()).searchParams.get('kind') === 'zone' ? r.fulfill({ json: { items: [FILE_ZONE, ZONE] } }) : r.fallback(),
  );
  const sent = await capture(page, '**/api/v1/zones/*', (s) => ({ ...accepted(s), ...(s.dry ? { warnings: ['The zone `lab.example.com` is loaded from a zone file on the node: this replaces the whole zone.'] } : {}) }));
  await signIn(page);
  await page.goto('/#/local-dns');
  const zones = page.getByTestId('editor-zone');
  await expect(zones.getByTestId('entry-row')).toHaveCount(2);
  // The zone of the file: the warning is in the drawer, before the records.
  await zones.getByTestId('entry-row').filter({ hasText: 'lab.example.com' }).getByRole('button', { name: 'Edit', exact: true }).click();
  const drawer = page.getByRole('dialog');
  await expect(drawer.getByTestId('entry-notice')).toContainText('saving replaces the zone with the records listed');
  // The server's own warning of the check is shown as it is.
  await drawer.getByRole('textbox', { name: 'Records (one per line: name TYPE value)' }).fill('nas.lab.example.com A 192.168.1.10');
  await drawer.getByRole('button', { name: 'Check', exact: true }).click();
  await expect(drawer.getByText('this replaces the whole zone.')).toBeVisible();
  await expect.poll(() => sent.map((s) => [s.path, s.dry])).toEqual([['/zones/lab.example.com', true]]);
  await page.keyboard.press('Escape');
  await expect(drawer).toHaveCount(0);
  // The control: a zone made here has none.
  await zones.getByTestId('entry-row').filter({ hasText: 'home.arpa' }).getByRole('button', { name: 'Edit', exact: true }).click();
  await expect(page.getByRole('dialog').getByRole('textbox', { name: 'Records (one per line: name TYPE value)' })).toBeVisible();
  await expect(page.getByTestId('entry-notice')).toHaveCount(0);
});

// ---- a group's own block addresses

test('flt_008 a group answers a block with its own addresses: "custom_ip" and the addresses are sent', async ({ page }) => {
  await source(page, { authority: null });
  await page.addInitScript(() => localStorage.setItem('telltale.mode.admin', 'advanced'));
  const sent = await capture(page, '**/api/v1/groups/*', accepted);
  await signIn(page);
  await page.goto('/#/groups');
  await addButtons(page.getByTestId('editor-group')).first().click();
  const drawer = page.getByRole('dialog');
  await drawer.getByRole('textbox', { name: 'Name', exact: true }).fill('kids');
  await drawer.getByLabel('Blocked answer', { exact: true }).selectOption('custom_ip');
  await drawer.getByRole('textbox', { name: 'Custom block addresses', exact: true }).fill('192.0.2.1\n2001:db8::1');
  await drawer.getByRole('button', { name: 'Check', exact: true }).click();
  await drawer.getByRole('button', { name: 'Apply', exact: true }).click();
  await expect.poll(() => sent.length).toBe(2);
  expect(sent[1].path).toBe('/groups/kids');
  expect(sent[1].body).toMatchObject({ block_mode: 'custom_ip', block_ips: ['192.0.2.1', '2001:db8::1'] });
});

// ---- an upstream's default-on settings

test('ups_011 an upstream that is edited shows its default-on settings ticked, and saving does not turn them off', async ({ page }) => {
  await source(page, { authority: null });
  await page.addInitScript(() => localStorage.setItem('telltale.mode.admin', 'advanced'));
  // The server leaves `loop_tag` out while it is on, and `recursive.qname_minimization` while it is the default.
  await page.route('**/api/v1/config/entries?**', (r) => (new URL(r.request().url()).searchParams.get('kind') === 'upstream' ? r.fulfill({ json: { items: [UPSTREAM_ROW] } }) : r.fallback()));
  const sent = await capture(page, '**/api/v1/upstreams/*', accepted);
  await signIn(page);
  await page.goto('/#/upstreams');
  await page.getByTestId('editor-upstream').getByRole('button', { name: 'Edit', exact: true }).click();
  const drawer = page.getByRole('dialog');
  await expect(drawer.getByRole('switch', { name: 'Loop-detection tag', exact: true })).toBeChecked();
  await expect(drawer.getByRole('switch', { name: 'Recursive: QNAME minimization', exact: true })).toBeChecked();
  await drawer.getByRole('button', { name: 'Check', exact: true }).click();
  await drawer.getByRole('button', { name: 'Apply', exact: true }).click();
  await expect.poll(() => sent.length).toBe(2);
  // Left as they were: neither default-on setting is sent as off (the other switches are sent as the drawer shows them).
  const body = sent[1].body as { url: string; loop_tag?: boolean; recursive?: { qname_minimization?: boolean } };
  expect(body.url).toBe('tls://9.9.9.9');
  expect(body.loop_tag).toBeUndefined();
  expect(body.recursive?.qname_minimization).toBeUndefined();
});

// ---- an operator's Settings

test('api_002 an operator\'s Settings draws no editor for the kinds only an administrator reads, and DNSSEC is read-only', async ({ page }) => {
  const asked: string[] = [];
  await source(page, { authority: null });
  await page.route('**/api/v1/config/entries?**', (r) => {
    const kind = new URL(r.request().url()).searchParams.get('kind') ?? '';
    asked.push(kind);
    const items: Record<string, unknown> = {
      dnssec: [{ kind, name: 'dnssec', source: 'file', definition: { mode: 'off' } }],
      ratelimit: [{ kind, name: 'ratelimit', source: 'file', definition: { enabled: false } }],
    };
    return r.fulfill({ json: { items: items[kind] ?? [] } });
  });
  await signIn(page);
  // From here on the page is an operator's (the session it holds is the admin's, but it is told it is an operator's).
  await page.route('**/api/v1/auth/status', (r) =>
    r.fulfill({ json: { user: { username: 'admin', role: 'operator' }, authenticated: true, setupRequired: false, oidc: [], csrfToken: 'test' } }),
  );
  await page.goto('/');
  await page.goto('/#/settings?tab=system');
  await expect(page.getByTestId('editor-listen_interfaces')).toBeVisible();
  for (const kind of ['updates', 'probe']) await expect(page.getByTestId(`editor-${kind}`)).toHaveCount(0);
  await page.goto('/#/settings?tab=tokens');
  await expect(page.getByRole('heading', { name: 'API tokens' })).toBeVisible();
  await expect(page.getByTestId('editor-agents')).toHaveCount(0);
  await page.goto('/#/clients?tab=discovered');
  await expect(page.getByTestId('editor-router')).toBeVisible();
  await expect(page.getByTestId('editor-clients_settings')).toHaveCount(0);
  await page.goto('/#/settings?tab=queries');
  await expect(page.getByTestId('editor-ratelimit').getByRole('button', { name: 'Edit', exact: true })).toBeVisible();
  // M61 — Allowed networks sits beside Rate limit, for an administrator: nothing is drawn or read for an operator.
  await expect(page.getByTestId('editor-access')).toHaveCount(0);
  await expect(page.getByTestId('editor-dnssec').getByTestId('entry-row')).toHaveCount(1);
  await expect(page.getByTestId('editor-dnssec').getByRole('button', { name: 'Edit', exact: true })).toHaveCount(0);
  // Nothing was asked for the kinds that are left out.
  expect(asked.filter((k) => ['access', 'agents', 'updates', 'probe', 'drill', 'clients_settings'].includes(k))).toEqual([]);
});
