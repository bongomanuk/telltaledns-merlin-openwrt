// REQ: UPS-013, API-004, API-005 (ADR-264, T44.2) — a group lists backup upstreams in the web UI: the form of an upstream group has a
// Backup upstreams field next to its members (it offers upstreams that are not members, sends them in the order they were ticked and
// sends no key while none is ticked), the form shows the server's refusal of a backup like any other, the Upstreams page tells the two
// roles apart (a group's backups on a line of their own, in the order they are asked, with a line that says when they are asked;
// "backup of {group}" on the row of an upstream that is one), and both read in the pseudo locale and fit 360 px. The test server is the
// real one; a refusal it would not give is a route's. Expects the admin 1-ui.spec.ts leaves; run alone, the first `beforeAll` makes it
// (as 17-settings-ux.spec.ts does). What the file makes it removes again.
import { expect, test, type Browser, type Locator, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import * as lib from '../../scripts/i18n-lib.mjs';
import { DATA, PSEUDO, jsonStrings, makeCollides, makeRule, readPage } from './i18n-pseudo-rule';
import { failOnPageErrors } from './page-errors';

failOnPageErrors(test);
test.use({ viewport: { width: 1280, height: 900 } });

const UI = resolve(import.meta.dirname, '../..');
const ADMIN = { user: 'admin', pass: 'correct horse battery' };
const HELP: string[] = JSON.parse(readFileSync(join(UI, '../docs/help/topics.json'), 'utf8')).topics.flatMap((t: Record<string, unknown>) =>
  Object.values(t).filter((v): v is string => typeof v === 'string'),
);
const MESSAGES: string[] = [...(lib.check(UI, { ratchets: false }).entries as Map<string, { english: string | string[] }>).values()].flatMap((e) => (Array.isArray(e.english) ? e.english : [e.english]));
const collides = makeCollides(MESSAGES);
const RULE = makeRule({ data: DATA, help: HELP, messages: MESSAGES });

/** What the file makes: two upstreams, groups that use them as backups (`pair` asks spare-b before spare-a), and the groups its tests save. */
const SPARE = ['spare-a', 'spare-b'];
// Six backups with ordinary names (10 to 12 characters) for the 360 px tests only: `many` is made inside them and removed again.
const MANY = ['backup-one', 'backup-two', 'backup-three', 'backup-four', 'backup-five', 'backup-six'];
const GROUPS = ['pair', 'solo', 'fresh', 'edit', 'many'];
// One sentence says it on the form and under the groups (the languages' coverage leaves room for three new messages: this, the
// label of the field and of the line of a group's backups, and the chip).
const HELP_LINE = 'Backups are asked only while every regular member is benched, in the order they were chosen.';

async function signIn(page: Page) {
  await page.goto('/');
  await page.getByLabel('Username', { exact: true }).fill(ADMIN.user);
  await page.getByLabel('Password', { exact: true }).fill(ADMIN.pass);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Dashboard' }).first()).toBeVisible({ timeout: 30_000 });
}

const csrfOf = async (page: Page) => (await (await page.request.get('/api/v1/auth/status')).json()).csrfToken as string;
async function put(page: Page, path: string, name: string, data: Record<string, unknown>) {
  const res = await page.request.put(`/api/v1/${path}/${name}`, { headers: { 'x-csrf-token': await csrfOf(page) }, data });
  expect(res.status(), await res.text()).toBe(200);
}
async function drop(page: Page, path: string, name: string) {
  await page.request.delete(`/api/v1/${path}/${name}`, { headers: { 'x-csrf-token': await csrfOf(page) } });
}
const definition = async (page: Page, name: string) =>
  ((await (await page.request.get('/api/v1/config/entries?kind=upstream_group')).json()).items as { name: string; definition: Record<string, unknown> | null }[]).find((e) => e.name === name)?.definition;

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

async function clean(page: Page) {
  for (const g of GROUPS) await drop(page, 'upstream-groups', g);
  for (const u of [...SPARE, ...MANY]) await drop(page, 'upstreams', u);
}

test.beforeAll(async ({ browser }) => {
  const { context, page } = await admin(browser);
  await clean(page);
  for (const u of SPARE) await put(page, 'upstreams', u, { url: 'udp://127.0.0.1:9' });
  await put(page, 'upstream-groups', 'pair', { members: ['router'], backup: ['spare-b', 'spare-a'] });
  await put(page, 'upstream-groups', 'solo', { members: ['nowhere'], backup: ['spare-a'] });
  await context.close();
});

test.afterAll(async ({ browser }) => {
  const { context, page } = await admin(browser);
  await clean(page);
  await context.close();
});

/** The form that adds an upstream group, open on the Upstreams page. */
async function addForm(page: Page, query = '') {
  await page.goto(`/${query}#/upstreams`);
  await page.getByTestId('editor-upstream_group').getByRole('button', { name: 'Add upstream group' }).click();
  return page.getByRole('dialog', { name: 'Add upstream group' });
}
const members = (form: Locator) => form.getByRole('group', { name: 'Upstreams', exact: true });
const backups = (form: Locator) => form.getByRole('group', { name: 'Backup upstreams', exact: true });
const entry = (page: Page, name: string) =>
  page.getByTestId('editor-upstream_group').getByTestId('entry-row').filter({ has: page.locator('strong', { hasText: new RegExp(`^${name}$`) }) });

/** The bodies of the PUTs to an upstream group the page sends (the request still goes on). */
async function watchPuts(page: Page) {
  const sent: Record<string, unknown>[] = [];
  await page.route(
    (url) => url.pathname.startsWith('/api/v1/upstream-groups/'),
    (route) => {
      if (route.request().method() === 'PUT') sent.push(route.request().postDataJSON());
      return route.continue();
    },
  );
  return sent;
}

test('ups_013 the group form has a Backup upstreams field after the members: empty, with a line about the order', async ({ page }) => {
  await signIn(page);
  const form = await addForm(page);
  const field = backups(form);
  await expect(field.getByRole('checkbox', { name: 'spare-a' })).toBeVisible();
  await expect(field.getByRole('checkbox', { checked: true })).toHaveCount(0);
  expect(await form.getByRole('group').evaluateAll((l) => l.map((e) => e.getAttribute('aria-label')))).toEqual(['Upstreams', 'Backup upstreams']);
  await expect(form.getByText(HELP_LINE)).toBeVisible();
});

test('ups_013 the Backup upstreams field offers upstreams that are not members of the group', async ({ page }) => {
  await signIn(page);
  const form = await addForm(page);
  const names = async (field: Locator) => (await field.getByRole('checkbox').evaluateAll((l) => l.map((e) => e.parentElement?.textContent?.trim() ?? ''))).sort();
  await expect(backups(form).getByRole('checkbox', { name: 'nowhere' })).toBeVisible();
  // With no member ticked, the same upstreams are offered in both fields.
  const all = await names(members(form));
  expect(all).toEqual(expect.arrayContaining(['nowhere', 'router', 'spare-a', 'spare-b']));
  expect(await names(backups(form))).toEqual(all);
  // Ticking a member takes it out of the offer, and unticking it brings it back.
  await members(form).getByRole('checkbox', { name: 'nowhere' }).check();
  await expect(backups(form).getByRole('checkbox', { name: 'nowhere' })).toHaveCount(0);
  expect(await names(backups(form))).toEqual(all.filter((n) => n !== 'nowhere'));
  await members(form).getByRole('checkbox', { name: 'nowhere' }).uncheck();
  await expect(backups(form).getByRole('checkbox', { name: 'nowhere' })).toBeVisible();
  expect(await names(backups(form))).toEqual(all);
});

test('ups_013 a group with no backup ticked sends no backup key, also after one was ticked and unticked', async ({ page }) => {
  await signIn(page);
  const sent = await watchPuts(page);
  const form = await addForm(page);
  await form.getByRole('textbox', { name: 'Name', exact: true }).fill('fresh');
  await members(form).getByRole('checkbox', { name: 'nowhere' }).check();
  await backups(form).getByRole('checkbox', { name: 'spare-a' }).check();
  await backups(form).getByRole('checkbox', { name: 'spare-a' }).uncheck();
  await form.getByRole('button', { name: 'Check', exact: true }).click();
  await expect(page.getByTestId('entry-preview')).toBeVisible();
  expect(sent).toEqual([{ members: ['nowhere'] }]);
});

test('ups_013 the backups ticked are sent in the order they were ticked, and the saved group keeps that order', async ({ page }) => {
  await signIn(page);
  const sent = await watchPuts(page);
  const form = await addForm(page);
  try {
    await form.getByRole('textbox', { name: 'Name', exact: true }).fill('fresh');
    await members(form).getByRole('checkbox', { name: 'nowhere' }).check();
    await backups(form).getByRole('checkbox', { name: 'spare-b' }).check();
    await backups(form).getByRole('checkbox', { name: 'spare-a' }).check();
    await form.getByRole('button', { name: 'Check', exact: true }).click();
    await expect(page.getByTestId('entry-preview')).toBeVisible();
    expect(sent).toEqual([{ members: ['nowhere'], backup: ['spare-b', 'spare-a'] }]);
    await form.getByRole('button', { name: 'Apply' }).click();
    await expect(form).toHaveCount(0);
    expect((await definition(page, 'fresh'))?.backup).toEqual(['spare-b', 'spare-a']);
    // The row of the saved group lists them in that order.
    await expect(entry(page, 'fresh').getByTestId('group-backup').locator('.chip')).toHaveText(['spare-b', 'spare-a']);
    // Opened again, the saved group has both ticked.
    await entry(page, 'fresh').getByRole('button', { name: 'Edit' }).click();
    const again = page.getByRole('dialog', { name: 'upstream group: fresh' });
    await expect(backups(again).getByRole('checkbox', { checked: true })).toHaveCount(2);
  } finally {
    await drop(page, 'upstream-groups', 'fresh');
  }
});

test("ups_013 the form shows the server's refusal of a backup, as it shows any other", async ({ page }) => {
  await signIn(page);
  const why = 'upstream_group[0].backup[0]: upstream `spare-a` has ecs = "client", which sends each client\'s subnet: it can\'t be a backup (use a fixed subnet or `strip`)';
  await page.route(
    (url) => url.pathname.startsWith('/api/v1/upstream-groups/'),
    (route) => route.fulfill({ status: 422, contentType: 'application/problem+json', body: JSON.stringify({ type: 'about:blank', title: 'Invalid configuration', status: 422, code: 'invalid_config', detail: why }) }),
  );
  const form = await addForm(page);
  await form.getByRole('textbox', { name: 'Name', exact: true }).fill('fresh');
  await members(form).getByRole('checkbox', { name: 'nowhere' }).check();
  await backups(form).getByRole('checkbox', { name: 'spare-a' }).check();
  await form.getByRole('button', { name: 'Check', exact: true }).click();
  await expect(form.getByRole('alert')).toContainText(why);
  // Nothing was checked: the form is still the draft, with its Check button.
  await expect(page.getByTestId('entry-preview')).toHaveCount(0);
  await expect(form.getByRole('button', { name: 'Check', exact: true })).toBeVisible();
});

test('ups_013 a backup that is also a member is refused by the server, and the form names the backup', async ({ page }) => {
  await signIn(page);
  const form = await addForm(page);
  await form.getByRole('textbox', { name: 'Name', exact: true }).fill('fresh');
  await backups(form).getByRole('checkbox', { name: 'spare-a' }).check();
  // Made a member after it was chosen: it stays in the list, ticked, so it can be unticked.
  await members(form).getByRole('checkbox', { name: 'spare-a' }).check();
  await expect(backups(form).getByRole('checkbox', { name: 'spare-a' })).toBeChecked();
  await form.getByRole('button', { name: 'Check', exact: true }).click();
  await expect(form.getByRole('alert')).toContainText(/upstream_group\[\d+\]\.backup\[0\]: upstream `spare-a` is already a member of this group/);
});

test('ups_013 unticking every backup of a saved group stores it without the key', async ({ page }) => {
  await signIn(page);
  await put(page, 'upstream-groups', 'edit', { members: ['nowhere'], backup: ['spare-a', 'spare-b'] });
  const sent = await watchPuts(page);
  try {
    await page.goto('/#/upstreams');
    await entry(page, 'edit').getByRole('button', { name: 'Edit' }).click();
    const form = page.getByRole('dialog', { name: 'upstream group: edit' });
    await expect(backups(form).getByRole('checkbox', { checked: true })).toHaveCount(2);
    await backups(form).getByRole('checkbox', { name: 'spare-a' }).uncheck();
    await backups(form).getByRole('checkbox', { name: 'spare-b' }).uncheck();
    await form.getByRole('button', { name: 'Check', exact: true }).click();
    await expect(page.getByTestId('entry-preview')).toBeVisible();
    expect(sent).toHaveLength(1);
    expect(sent[0]).not.toHaveProperty('backup');
    await form.getByRole('button', { name: 'Apply' }).click();
    await expect(form).toHaveCount(0);
    expect(await definition(page, 'edit')).not.toHaveProperty('backup');
    await expect(entry(page, 'edit')).toBeVisible();
    await expect(entry(page, 'edit').getByTestId('group-backup')).toHaveCount(0);
  } finally {
    await drop(page, 'upstream-groups', 'edit');
  }
});

// The options of a multi field are names (upstreams, lists, schedules): a browser's translator leaves them alone, and the pseudo-locale
// rule skips them. A field whose options have a label map (Settings, Canary nodes) shows sentences instead: they stay translatable.
test('ups_013 the options of a multi field are marked as names, and the labels of a field with a label map are not', async ({ page }) => {
  await signIn(page);
  const marks = (field: Locator) => field.locator('label.check').evaluateAll((l) => l.map((e) => e.getAttribute('translate')));
  const form = await addForm(page);
  await expect(backups(form).getByRole('checkbox', { name: 'spare-a' })).toBeVisible();
  const names = await marks(backups(form));
  expect(names.length, 'the options of the Backup upstreams field').toBeGreaterThanOrEqual(SPARE.length);
  expect([...new Set(names)], 'translate on the options of the Backup upstreams field').toEqual(['no']);
  // Settings, Cluster, Staged rollouts: "every node at site {site}" and "resolver pods (Kubernetes)" are sentences.
  const node = (o: Record<string, unknown>) => ({
    ephemeral: false, witness: false, protocol: 4, role: 'replica', thisNode: false, eligible: true, version: '0.4.0',
    up: true, connected: true, link: 'inbound', lastSeenSecondsAgo: 1, rttMs: 3, configSeq: 9, configLag: 0, ready: true,
    qps: 10, servfailPercent: 0, upstreamP90Ms: 12, uptimeSeconds: 3600, restarts: 0, ...o,
  });
  await page.route('**/api/v1/cluster', (route) =>
    route.fulfill({
      json: {
        enabled: true, clusterId: 'c1', name: 'home', thisNode: 'aaaa1111', newestConfigSeq: 9, healthy: true, checks: [],
        events: [], conflicts: [], authority: 'api',
        nodes: [node({ nodeId: 'aaaa1111', site: 'k8s', role: 'primary', thisNode: true, link: 'self' }), node({ nodeId: 'bbbb2222', site: 'pi' })],
      },
    }),
  );
  await page.goto('/#/settings?tab=cluster');
  await page.getByTestId('editor-rollout').getByTestId('entry-row').getByRole('button', { name: 'Edit' }).click();
  const canaries = page.getByRole('group', { name: 'Canary nodes', exact: true });
  await expect(canaries.getByRole('checkbox', { name: 'pi (bbbb2222)' })).toBeVisible();
  await expect(canaries.getByRole('checkbox', { name: 'every node at site pi' })).toBeVisible();
  const labelled = await marks(canaries);
  expect(labelled.length, 'the options of the Canary nodes field').toBeGreaterThanOrEqual(3);
  expect([...new Set(labelled)], 'translate on the options of the Canary nodes field').toEqual([null]);
});

// ---- the Upstreams page

test("ups_013 the Upstreams page lists a group's backups on a line of their own, in the order they are asked, and says when they are asked", async ({ page }) => {
  await signIn(page);
  await page.goto('/#/upstreams');
  const pair = entry(page, 'pair');
  // The members read as they did.
  await expect(pair).toContainText('failover: router');
  await expect(pair.getByTestId('group-backup')).toContainText('Backup upstreams');
  await expect(pair.getByTestId('group-backup').locator('.chip')).toHaveText(['spare-b', 'spare-a']);
  await expect(entry(page, 'solo').getByTestId('group-backup').locator('.chip')).toHaveText(['spare-a']);
  // A group with no backup has no such line.
  await expect(entry(page, 'default')).toContainText('failover: nowhere');
  await expect(entry(page, 'default').getByTestId('group-backup')).toHaveCount(0);
  await expect(page.getByTestId('editor-upstream_group').getByText(HELP_LINE)).toBeVisible();
});

test('ups_013 an upstream that is a backup says so on its row, one that is not says nothing', async ({ page }) => {
  await signIn(page);
  await page.goto('/#/upstreams');
  const table = page.locator('section.card').first();
  const row = (name: string) => table.getByRole('row').filter({ has: page.locator('strong', { hasText: new RegExp(`^${name}$`) }) });
  const chips = (name: string) => row(name).getByTestId('backup-of');
  await expect(chips('spare-a')).toHaveCount(2);
  expect((await chips('spare-a').allTextContents()).sort()).toEqual(['backup of pair', 'backup of solo']);
  await expect(chips('spare-b')).toHaveText(['backup of pair']);
  // Members only: nothing to say.
  await expect(row('router')).toBeVisible();
  await expect(chips('router')).toHaveCount(0);
  await expect(row('nowhere')).toBeVisible();
  await expect(chips('nowhere')).toHaveCount(0);
  // A backup is no member: the Groups column of its row holds the chip and no group name.
  await expect(row('spare-b').getByRole('cell').nth(1)).toHaveText('backup of pair');
});

// ---- the pseudo locale, and 360 px

/** Every text the page shows that is English, with the data of the page (what it was sent) taken away. */
async function watch(page: Page) {
  const received = new Set<string>();
  const sent: string[] = [];
  const pending: Promise<void>[] = [];
  const take = (body: string | null | undefined) => {
    try {
      if (body) jsonStrings(JSON.parse(body), received);
    } catch {
      // not JSON: nothing to take
    }
  };
  page.on('request', (r) => {
    sent.push(`${r.method()} ${r.url()} ${r.postData() ?? ''}`);
    take(r.postData());
  });
  page.on('response', (r) => {
    if (/json/.test(r.headers()['content-type'] ?? '')) pending.push(r.text().then(take, () => undefined));
  });
  return {
    sent,
    async leftovers(declared: string[] = []) {
      await Promise.all(pending);
      const { text, other, help, at } = await page.evaluate(readPage);
      const own = [...declared, ...[...received].filter((v) => !collides(v))];
      const places = new Map<string, string[]>();
      for (const [s, place] of at) places.set(s, [...(places.get(s) ?? []), place]);
      return RULE.found(text, other, own, help, places).map((s) => `${s} (${places.get(JSON.parse(s))?.slice(0, 3).join('; ') ?? '?'})`);
    },
  };
}

test('ups_013 pseudo locale leaves no literal text: groups with backups, the form and the server refusal', async ({ page }) => {
  const seen = await watch(page);
  await signIn(page);
  // The summaries of the rows are built from the group's data by the page.
  const declared = ['failover: router', 'failover: nowhere'];
  for (const d of declared) expect(collides(d), `"${d}" is the English of a message`).toBeUndefined();
  await page.goto('/?lang=en-XA#/upstreams');
  await expect(page.locator('html')).toHaveAttribute('lang', 'en-XA');
  await expect(entry(page, 'pair').getByTestId('group-backup')).toBeVisible();
  await expect(page.getByTestId('backup-of').first()).toBeVisible();
  expect(await seen.leftovers(declared), 'the page with groups that have backups').toEqual([]);
  await page.route(
    (url) => url.pathname.startsWith('/api/v1/upstream-groups/'),
    (route) => route.fulfill({ status: 422, contentType: 'application/problem+json', body: JSON.stringify({ type: 'about:blank', title: 'Invalid configuration', status: 422, code: 'invalid_config', detail: 'upstream_group[0].backup[0]: upstream `spare-a` is already a member of this group' }) }),
  );
  await page.getByTestId('editor-upstream_group').locator('.head > button').click();
  const form = page.getByRole('dialog');
  // The names of the fields are in the pseudo locale: the members first, the backups second.
  await expect(form.getByRole('group').nth(1).getByRole('checkbox').first()).toBeVisible();
  await form.getByRole('textbox').first().fill('fresh');
  await form.getByRole('group').nth(0).getByRole('checkbox').first().check();
  await form.getByRole('group').nth(1).getByRole('checkbox').last().check();
  expect(await seen.leftovers(declared), 'the form with the field and its line').toEqual([]);
  await form.locator('button.primary').click();
  await expect(form.getByRole('alert')).toBeVisible();
  expect(await seen.leftovers(declared), 'the refusal on the form').toEqual([]);
  // Nothing the page sent holds pseudo text.
  expect(seen.sent.filter((s) => PSEUDO.test(s)), 'requests').toEqual([]);
});

/** How far the page reaches past the window at 360 px, and the first elements that stick out and are not inside a box that scrolls or clips.
 * Measured without the masked-client-IP banner (OPS-003): once the suite's queries, all from 127.0.0.1, make the addresses look masked it
 * is on every page, and in the pseudo locale its own text is wider than its box by 29 px on every page (8-i18n-fit reports that as
 * FIT360). This test is about the Upstreams page and its form, so the banner is taken out of the measure, on the element itself (the
 * page refuses a style tag). */
const overflow = (page: Page) =>
  page.evaluate(async () => {
    document.querySelector<HTMLElement>('[data-testid="masked-banner"]')?.style.setProperty('display', 'none', 'important');
    await document.fonts.ready;
    let last = -1;
    let held = 0;
    for (let frame = 0; frame < 120 && held < 6; frame++) {
      await new Promise<void>((done) => requestAnimationFrame(() => done()));
      const now = document.documentElement.scrollWidth;
      held = now === last ? held + 1 : 0;
      last = now;
    }
    const w = document.documentElement.clientWidth;
    const clipped = (e: Element) => {
      for (let p = e.parentElement; p && p !== document.body && p !== document.documentElement; p = p.parentElement) {
        const o = getComputedStyle(p).overflowX;
        if (o === 'auto' || o === 'scroll' || o === 'hidden' || o === 'clip') return true;
      }
      return false;
    };
    const wide: string[] = [];
    for (const e of document.body.querySelectorAll('*')) {
      const r = e.getBoundingClientRect();
      if (r.width === 0 || r.right <= w + 1 || getComputedStyle(e).position === 'fixed' || clipped(e)) continue;
      if (wide.length < 3) wide.push(`${e.localName}.${typeof e.className === 'string' ? e.className.trim().replace(/\s+/g, '.') : ''} ${Math.round(r.width)}px`);
    }
    return { over: document.documentElement.scrollWidth - w, wide };
  });

for (const [name, query] of [
  ['English', ''],
  ['pseudo locale', '?lang=en-XA'],
] as const) {
  test(`ups_013 the Upstreams page with backups, and the form with its field, fit 360 px (${name})`, async ({ page }) => {
    await page.setViewportSize({ width: 360, height: 740 });
    await signIn(page);
    // A group with six backups of ordinary names: the helper above skips what is inside the table's scroll box, so the line of
    // backups is measured against that box itself.
    for (const u of MANY) await put(page, 'upstreams', u, { url: 'udp://127.0.0.1:9' });
    try {
      await put(page, 'upstream-groups', 'many', { members: ['router'], backup: MANY });
      await page.goto(`/${query}#/upstreams`);
      await expect(entry(page, 'pair').getByTestId('group-backup')).toBeVisible();
      await expect(page.getByTestId('backup-of').first()).toBeVisible();
      const line = entry(page, 'many').getByTestId('group-backup');
      await expect(line.locator('.chip')).toHaveCount(MANY.length);
      const wrap = line.locator("xpath=ancestor::div[contains(@class, 'table-wrap')]");
      const room = await wrap.evaluate((e) => e.clientWidth);
      const lineBox = await line.boundingBox();
      expect(room, 'the table box of the groups is narrower than the window').toBeLessThan(360);
      expect(lineBox!.width, 'the line of six backups is narrower than the table box it is in').toBeLessThanOrEqual(room);
      const closed = await overflow(page);
      expect(closed.wide, 'what sticks out of the page').toEqual([]);
      expect(closed.over, 'the page reaches past the window').toBeLessThanOrEqual(0);
      await page.getByTestId('editor-upstream_group').locator('.head > button').click();
      const form = page.getByRole('dialog');
      // The names of the fields are in the pseudo locale: the backups are the second group.
      const field = form.getByRole('group').nth(1);
      await expect(field.getByRole('checkbox').first()).toBeVisible();
      await field.getByRole('checkbox').first().check();
      // The form is its own scroll box: the field and its line stay inside the window.
      const box = await field.boundingBox();
      expect(box!.x + box!.width, 'the field stays inside the window').toBeLessThanOrEqual(360);
      const open = await overflow(page);
      expect(open.wide, 'what sticks out of the page, with the form open').toEqual([]);
      expect(open.over, 'the page reaches past the window, with the form open').toBeLessThanOrEqual(0);
    } finally {
      await drop(page, 'upstream-groups', 'many');
      for (const u of MANY) await drop(page, 'upstreams', u);
    }
  });
}
