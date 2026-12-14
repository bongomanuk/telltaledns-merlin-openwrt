// REQ: AGT-004, API-003, API-011, API-012 (ADR-279, T52.1, T52.2) — the Settings page makes an API token with chosen permissions from the
// server's own list (GET /api/v1/tokens/scopes): the checklist has exactly the permissions the server lists, grouped Read, Change and
// Wide effect, each box named by the server's text and its id; a permission the server adds shows up with no change to the page; Create
// is off with nothing ticked (with a hint) and on with one, and the request carries exactly what is ticked; a viewer or an operator
// sees what is above their role disabled with a marker, and the role choice of the other kind does the same; an API token made with
// `ops:failover_test` and `analytics:read` reaches the failover test and is refused the users; after an API token is made the form
// starts again from the defaults; when the list cannot be read the form says so, keeps Create off for chosen permissions and still
// makes an API token with a role; the list of API tokens marks one that holds a wide permission; the page fits 360 px. Expects the admin 1-ui.spec.ts leaves; run alone, the first `beforeAll` makes it (as
// 19-failover-test-panel.spec.ts does). What the file makes it removes again.
import { expect, request, test, type Browser, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import * as lib from '../../scripts/i18n-lib.mjs';
import { DATA, makeCollides, makeRule, jsonStrings, readPage } from './i18n-pseudo-rule';
import { failOnPageErrors, listen } from './page-errors';

failOnPageErrors(test);
test.use({ viewport: { width: 1280, height: 900 } });

const UI = resolve(import.meta.dirname, '../..');
const HELP: string[] = JSON.parse(readFileSync(join(UI, '../docs/help/topics.json'), 'utf8')).topics.flatMap((t: Record<string, unknown>) =>
  Object.values(t).filter((v): v is string => typeof v === 'string'),
);
const MESSAGES: string[] = [...(lib.check(UI, { ratchets: false }).entries as Map<string, { english: string | string[] }>).values()].flatMap((e) => (Array.isArray(e.english) ? e.english : [e.english]));
const collides = makeCollides(MESSAGES);
const RULE = makeRule({ data: DATA, help: HELP, messages: MESSAGES });
const ADMIN = { user: 'admin', pass: 'correct horse battery' };
const PASS = 'a long enough password';
const RUN = Date.now().toString(36);
const VIEWER = `perm-viewer-${RUN}`;
const OPERATOR = `perm-operator-${RUN}`;
const PREFIX = 'perm-tok';
const uniq = (p: string) => `${PREFIX}-${p}-${RUN}`;

type Scope = { id: string; description: string; needs: 'viewer' | 'operator' | 'admin'; default: boolean; group: 'read' | 'change' | 'wide' };
const GROUPS = ['read', 'change', 'wide'] as const;
const RANK = { viewer: 0, operator: 1, admin: 2 };

async function signInAs(page: Page, user: string, pass: string) {
  await page.goto('/');
  await page.getByLabel('Username', { exact: true }).fill(user);
  await page.getByLabel('Password', { exact: true }).fill(pass);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Dashboard' }).first()).toBeVisible({ timeout: 30_000 });
}
const signIn = (page: Page) => signInAs(page, ADMIN.user, ADMIN.pass);
const csrfOf = async (page: Page) => (await (await page.request.get('/api/v1/auth/status')).json()).csrfToken as string;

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

async function dropTokens(page: Page) {
  const csrf = await csrfOf(page);
  const items = ((await (await page.request.get('/api/v1/tokens')).json()).items ?? []) as { id: string; name: string }[];
  for (const t of items.filter((x) => x.name.startsWith(PREFIX))) await page.request.delete(`/api/v1/tokens/${t.id}`, { headers: { 'x-csrf-token': csrf } });
}
async function dropUsers(page: Page) {
  const csrf = await csrfOf(page);
  const items = ((await (await page.request.get('/api/v1/users')).json()).items ?? []) as { id: number; username: string }[];
  for (const u of items.filter((x) => x.username.startsWith('perm-'))) await page.request.delete(`/api/v1/users/${u.id}`, { headers: { 'x-csrf-token': csrf } });
}

test.beforeAll(async ({ browser }) => {
  const { context, page } = await admin(browser);
  await dropTokens(page);
  await dropUsers(page);
  const csrf = await csrfOf(page);
  for (const [username, role] of [[VIEWER, 'viewer'], [OPERATOR, 'operator']]) {
    const res = await page.request.post('/api/v1/users', { headers: { 'x-csrf-token': csrf }, data: { username, password: PASS, role } });
    expect(res.status(), await res.text()).toBe(201);
  }
  await context.close();
});

test.afterAll(async ({ browser }) => {
  const { context, page } = await admin(browser);
  await dropTokens(page);
  await dropUsers(page);
  await context.close();
});

/** What the server lists, read with the page's own session. */
async function serverList(page: Page): Promise<Scope[]> {
  const res = await page.request.get('/api/v1/tokens/scopes');
  expect(res.status(), await res.text()).toBe(200);
  return (await res.json()).scopes as Scope[];
}

const form = (page: Page) => page.locator('form.row').first();
const fieldset = (page: Page) => page.locator('fieldset.agent-scopes');
const boxSelector = (id: string) => `input[type="checkbox"][value="${id}"]`;
const box = (page: Page, id: string) => fieldset(page).locator(boxSelector(id));
/** The label of one permission's box (the inner locator of `has` is read inside each label). */
const labelOf = (page: Page, id: string) => fieldset(page).locator('label').filter({ has: page.locator(boxSelector(id)) });
const create = (page: Page) => page.getByRole('button', { name: 'Create token' });

/** The API tokens tab with the form for chosen permissions open and its list read. */
async function openChosen(page: Page, query = '') {
  await page.goto(`/${query}#/settings?tab=tokens`);
  await page.getByLabel('Kind', { exact: true }).selectOption('agent');
  await expect(fieldset(page)).toBeVisible();
  await expect(fieldset(page).locator('input[type="checkbox"]').first()).toBeVisible();
}

// ---- what the server lists is what the page offers

test('agt_004 the checklist has exactly the permissions the server lists, in its order, grouped, each named by its text and id', async ({ page }) => {
  await signIn(page);
  const list = await serverList(page);
  expect(list.length).toBeGreaterThan(20);
  await openChosen(page);
  for (const g of GROUPS) {
    const want = list.filter((s) => s.group === g);
    expect(want.length, `${g} is not empty`).toBeGreaterThan(0);
    const section = fieldset(page).locator(`[data-group="${g}"]`);
    await expect(section.locator('input[type="checkbox"]')).toHaveCount(want.length);
    const got = await section.locator('input[type="checkbox"]').evaluateAll((els) => els.map((e) => (e as HTMLInputElement).value));
    expect(got, `the ${g} group, in the server's order`).toEqual(want.map((s) => s.id));
    for (const s of want) {
      const label = labelOf(page, s.id);
      await expect(label, s.id).toContainText(s.description);
      await expect(label.locator('code')).toHaveText(s.id);
    }
  }
  // The groups follow each other as Read, Change, Wide effect, and have their headings.
  const order = await fieldset(page).locator('[data-group]').evaluateAll((els) => els.map((e) => e.getAttribute('data-group')));
  expect(order).toEqual([...GROUPS]);
  await expect(fieldset(page).locator('[data-group="read"] h4')).toHaveText('Read');
  await expect(fieldset(page).locator('[data-group="change"] h4')).toHaveText('Change');
  await expect(fieldset(page).locator('[data-group="wide"] h4')).toHaveText('Wide effect');
  await expect(fieldset(page).locator('[data-group="wide"]')).toContainText('none is ticked for you');
  // The legend, the kind it is for, and what chosen permissions never open.
  await expect(fieldset(page).locator('legend')).toContainText('What this API token may do');
  await expect(fieldset(page)).toContainText('never open users, API tokens, passwords, backups or the audit log');
  // The page's own copy of the list is gone: only the ids the server lists are boxes.
  const ids = await fieldset(page).locator('input[type="checkbox"]').evaluateAll((els) => els.map((e) => (e as HTMLInputElement).value));
  expect(new Set(ids)).toEqual(new Set(list.map((s) => s.id)));
  // What the server makes the default is ticked, and nothing else.
  for (const s of list) {
    if (s.default) await expect(box(page, s.id), `${s.id} is ticked`).toBeChecked();
    else await expect(box(page, s.id), `${s.id} is not ticked`).not.toBeChecked();
  }
  // The two kinds are named for what they are.
  const kinds = await page.getByLabel('Kind', { exact: true }).locator('option').allTextContents();
  expect(kinds).toEqual(['a role (read, write or admin)', 'chosen permissions (an agent token)']);
});

test('agt_004 a permission the server adds shows up with no change to the page', async ({ page }) => {
  await signIn(page);
  const list = await serverList(page);
  const invented: Scope = { id: 'ops:invented_thing', description: 'do an invented thing on a node', needs: 'operator', default: false, group: 'change' };
  const wide: Scope = { id: 'cluster:invented_wide', description: 'do an invented wide thing', needs: 'admin', default: false, group: 'wide' };
  await page.route('**/api/v1/tokens/scopes', (r) => r.fulfill({ json: { scopes: [...list, invented, wide] } }));
  await openChosen(page);
  await expect(fieldset(page).locator('[data-group="change"] label').filter({ hasText: invented.description })).toBeVisible();
  await expect(fieldset(page).locator('[data-group="wide"] label').filter({ hasText: wide.description })).toBeVisible();
  await expect(box(page, invented.id)).not.toBeChecked();
  await expect(fieldset(page).locator('input[type="checkbox"]')).toHaveCount(list.length + 2);
  // And what is ticked is what is sent.
  let body: Record<string, unknown> = {};
  await page.route('**/api/v1/tokens', (r) => {
    if (r.request().method() !== 'POST') return r.fallback();
    body = r.request().postDataJSON();
    return r.fulfill({ status: 422, contentType: 'application/problem+json', json: { status: 422, code: 'invalid_request', title: 'refused', detail: 'stubbed refusal' } });
  });
  await box(page, invented.id).check();
  await page.getByLabel('Token name').fill(uniq('invented'));
  await create(page).click();
  await expect(page.locator('[role="alert"]').first()).toBeVisible();
  expect((body.scopes as string[]).sort()).toEqual(['analytics:read', 'config:read', invented.id].sort());
});

// ---- Create, and what is sent

test('api_003 Create is off with nothing ticked (with a hint) and on with one; the request carries exactly the ticked ids and no group for All groups', async ({ page }) => {
  await signIn(page);
  await openChosen(page);
  await page.getByLabel('Token name').fill(uniq('ticks'));
  await expect(create(page)).toBeEnabled();
  await expect(page.getByText('Tick at least one permission.')).toHaveCount(0);
  await box(page, 'analytics:read').uncheck();
  await expect(create(page)).toBeEnabled();
  await box(page, 'config:read').uncheck();
  await expect(create(page)).toBeDisabled();
  await expect(page.getByText('Tick at least one permission.')).toBeVisible();
  await box(page, 'ops:cache').check();
  await expect(create(page)).toBeEnabled();
  await expect(page.getByText('Tick at least one permission.')).toHaveCount(0);
  await box(page, 'ops:anomalies').check();
  await box(page, 'ops:anomalies').uncheck();
  const [req] = await Promise.all([
    page.waitForRequest((r) => r.url().endsWith('/api/v1/tokens') && r.method() === 'POST'),
    create(page).click(),
  ]);
  const body = req.postDataJSON();
  expect(body.kind).toBe('agent');
  expect(body.scopes).toEqual(['ops:cache']);
  expect('group' in body, 'All groups sends no group').toBe(false);
  await expect(page.locator('.new-token')).toBeVisible();
  // The list of API tokens says what the new one holds.
  await expect(page.locator('table tr').filter({ hasText: uniq('ticks') })).toContainText('ops:cache');
  await dropTokens(page);
});

test('api_003 an API token with ops:failover_test and analytics:read made in the page reaches the failover test and is refused the users', async ({ page, baseURL }) => {
  await signIn(page);
  await openChosen(page);
  await box(page, 'config:read').uncheck();
  await box(page, 'ops:failover_test').check();
  await page.getByLabel('Token name').fill(uniq('failover'));
  await create(page).click();
  const token = (await page.locator('.new-token code.token').textContent())!.trim();
  expect(token).toMatch(/^tt_/);
  const as = await request.newContext({ baseURL, extraHTTPHeaders: { authorization: `Bearer ${token}` } });
  const reason = { 'x-telltale-reason': 'do the backups answer?' };
  const users = await as.get('/api/v1/users');
  expect(users.status(), 'the users are for people').toBe(403);
  expect((await as.get('/api/v1/tokens')).status(), 'API tokens are for people').toBe(403);
  expect((await as.get('/api/v1/tokens/scopes')).status(), 'so is the list of permissions').toBe(403);
  expect((await as.get('/api/v1/queries')).status(), 'the query log needs its own permission').toBe(403);
  expect((await as.get('/api/v1/clients')).status(), 'so does config:read').toBe(403);
  const dry = await as.post('/api/v1/nodes/local/failover-test?dryRun=true', { headers: reason, data: { group: 'default' } });
  expect([401, 403], `the dry run is not refused for want of a permission: ${dry.status()} ${await dry.text()}`).not.toContain(dry.status());
  const status = await as.get('/api/v1/nodes/local/failover-test');
  expect([401, 403], `the status is not refused: ${status.status()} ${await status.text()}`).not.toContain(status.status());
  await as.dispose();
  await dropTokens(page);
});

// ---- the form after an API token is made

test('api_011 after an API token is made the form starts again from the defaults: only what the server defaults to is ticked, All groups, and the kind stays', async ({ page }) => {
  await signIn(page);
  const list = await serverList(page);
  const defaults = list.filter((s) => s.default).map((s) => s.id).sort();
  await openChosen(page);
  const group = page.getByRole('combobox', { name: 'Group' });
  // A wide permission and a change one ticked, a default unticked, a group chosen.
  await box(page, 'ops:failover_test').check();
  await box(page, 'ops:cache').check();
  await box(page, 'config:read').uncheck();
  await group.selectOption('lab');
  await page.getByLabel('Token name').fill(uniq('again'));
  const [first] = await Promise.all([
    page.waitForRequest((r) => r.url().endsWith('/api/v1/tokens') && r.method() === 'POST'),
    create(page).click(),
  ]);
  expect((first.postDataJSON().scopes as string[]).sort()).toEqual(['analytics:read', 'ops:cache', 'ops:failover_test']);
  expect(first.postDataJSON().group).toBe('lab');
  await expect(page.locator('.new-token')).toBeVisible();
  // The form is back to the server's defaults (the wide one too) and All groups; the kind stays.
  for (const s of list) {
    if (s.default) await expect(box(page, s.id), `${s.id} is ticked again`).toBeChecked();
    else await expect(box(page, s.id), `${s.id} is not ticked`).not.toBeChecked();
  }
  await expect(group).toHaveValue('');
  await expect(page.getByLabel('Token name')).toHaveValue('');
  await expect(page.getByLabel('Kind', { exact: true })).toHaveValue('agent');
  await expect(fieldset(page)).toBeVisible();
  // A second API token made now holds only the defaults and has no group.
  await page.getByLabel('Token name').fill(uniq('again-2'));
  const [second] = await Promise.all([
    page.waitForRequest((r) => r.url().endsWith('/api/v1/tokens') && r.method() === 'POST'),
    create(page).click(),
  ]);
  expect((second.postDataJSON().scopes as string[]).sort()).toEqual(defaults);
  expect('group' in second.postDataJSON(), 'All groups sends no group').toBe(false);
  await dropTokens(page);
});

// ---- who may give what

for (const [who, name, role] of [['a viewer', VIEWER, 'viewer'], ['an operator', OPERATOR, 'operator']] as const) {
  test(`api_003 ${who} sees the permissions above their role disabled with a marker, and the role choice does the same`, async ({ browser, baseURL }) => {
    const context = await browser.newContext({ baseURL });
    const page = await context.newPage();
    listen(page);
    await signInAs(page, name, PASS);
    const list = await serverList(page);
    await openChosen(page);
    for (const s of list) {
      const above = RANK[s.needs] > RANK[role];
      const label = labelOf(page, s.id);
      if (above) {
        await expect(box(page, s.id), `${s.id} is disabled for ${role}`).toBeDisabled();
        await expect(label.locator('.badge'), `${s.id} says which role it needs`).toHaveText(`needs the ${s.needs} role`);
      } else {
        await expect(box(page, s.id), `${s.id} is enabled for ${role}`).toBeEnabled();
        await expect(label.locator('.badge'), `${s.id} has no marker`).toHaveCount(0);
      }
      await expect(label, `${s.id} is not hidden`).toBeVisible();
    }
    // Nothing above the role is ticked, and what the server defaults to is (it only reads).
    for (const s of list.filter((x) => x.default)) await expect(box(page, s.id)).toBeChecked();
    // The role choice of the other kind: what the user cannot give is disabled, not hidden.
    await page.getByLabel('Kind', { exact: true }).selectOption('user');
    const roles = page.getByLabel('Scope', { exact: true });
    await expect(roles.locator('option[value="read"]')).toBeEnabled();
    await expect(roles.locator('option[value="write"]')).toBeEnabled({ enabled: role === 'operator' });
    await expect(roles.locator('option[value="admin"]')).toBeDisabled();
    await expect(roles.locator('option[value="admin"]')).toContainText('needs the admin role');
    if (role === 'viewer') await expect(roles.locator('option[value="write"]')).toContainText('needs the operator role');
    else await expect(roles.locator('option[value="write"]')).not.toContainText('needs the');
    await context.close();
  });
}

// ---- when the list cannot be read

test('api_003 when the list of permissions cannot be read the form says so, keeps Create off for chosen permissions and still makes an API token with a role', async ({ page }) => {
  await signIn(page);
  await page.route('**/api/v1/tokens/scopes', (r) => r.fulfill({ status: 500, contentType: 'application/problem+json', json: { status: 500, code: 'internal', title: 'broken', detail: 'the list is down' } }));
  await page.goto('/#/settings?tab=tokens');
  await page.getByLabel('Kind', { exact: true }).selectOption('agent');
  await expect(fieldset(page)).toBeVisible();
  await expect(fieldset(page).locator('[role="alert"]')).toBeVisible();
  await expect(fieldset(page).locator('input[type="checkbox"]')).toHaveCount(0);
  await page.getByLabel('Token name').fill(uniq('down'));
  await expect(create(page)).toBeDisabled();
  // An API token with a role needs no list.
  await page.getByLabel('Kind', { exact: true }).selectOption('user');
  await expect(fieldset(page)).toHaveCount(0);
  await expect(create(page)).toBeEnabled();
  await create(page).click();
  await expect(page.locator('.new-token')).toBeVisible();
  await expect(page.locator('table tr').filter({ hasText: uniq('down') })).toBeVisible();
  await dropTokens(page);
});

// ---- the list of API tokens

test('agt_004 the list of API tokens marks one that holds a wide permission, and only that', async ({ page }) => {
  await signIn(page);
  const csrf = await csrfOf(page);
  for (const [name, scopes] of [['wide', ['analytics:read', 'ops:failover_test']], ['plain', ['analytics:read', 'config:read']]] as const) {
    const res = await page.request.post('/api/v1/tokens', { headers: { 'x-csrf-token': csrf }, data: { name: uniq(name), kind: 'agent', scopes } });
    expect(res.status(), await res.text()).toBe(201);
  }
  await page.goto('/#/settings?tab=tokens');
  const wide = page.locator('table tr').filter({ hasText: uniq('wide') });
  const plain = page.locator('table tr').filter({ hasText: uniq('plain') });
  await expect(wide).toBeVisible();
  await expect(plain).toBeVisible();
  await expect(wide.locator('.badge', { hasText: 'Wide effect' })).toBeVisible();
  await expect(plain.locator('.badge', { hasText: 'Wide effect' })).toHaveCount(0);
  await dropTokens(page);
});

// ---- 360 px

/** How far the page reaches past the window, and the first elements that stick out and are not inside a box that scrolls or clips
 * (the masked-client-IP banner is taken out of the measure: see 19-failover-test-panel.spec.ts). */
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

for (const [name, query, user] of [
  ['English, admin', '', ADMIN.user],
  ['pseudo locale, admin', '?lang=en-XA', ADMIN.user],
  ['pseudo locale, viewer (the markers)', '?lang=en-XA', VIEWER],
] as const) {
  test(`agt_004 the form for chosen permissions fits 360 px (${name})`, async ({ page }) => {
    await page.setViewportSize({ width: 360, height: 740 });
    await signInAs(page, user, user === ADMIN.user ? ADMIN.pass : PASS);
    await page.goto(`/${query}#/settings?tab=tokens`);
    await page.locator('form.row select').first().selectOption('agent');
    await expect(fieldset(page).locator('input[type="checkbox"]').first()).toBeVisible();
    const m = await overflow(page);
    expect(m.wide, 'what sticks out of the page').toEqual([]);
    expect(m.over, 'the page reaches past the window').toBeLessThanOrEqual(0);
  });
}

// ---- the pseudo locale: no English text is left that is not the server's data

/** Every text the page shows that is English, with the data of the page (what it was sent: the server's descriptions) taken away. */
async function watch(page: Page) {
  const received = new Set<string>();
  const pending: Promise<void>[] = [];
  const take = (body: string | null | undefined) => {
    try {
      if (body) jsonStrings(JSON.parse(body), received);
    } catch {
      // not JSON: nothing to take
    }
  };
  page.on('request', (r) => take(r.postData()));
  page.on('response', (r) => {
    if (/json/.test(r.headers()['content-type'] ?? '')) pending.push(r.text().then(take, () => undefined));
  });
  return {
    async leftovers() {
      await Promise.all(pending);
      const { text, other, help, at } = await page.evaluate(readPage);
      const own = [...received].filter((v) => !collides(v));
      const places = new Map<string, string[]>();
      for (const [x, place] of at) places.set(x, [...(places.get(x) ?? []), place]);
      return RULE.found(text, other, own, help, places).map((x) => `${x} (${places.get(JSON.parse(x))?.slice(0, 3).join('; ') ?? '?'})`);
    },
  };
}

test('api_012 pseudo locale leaves no literal text: the form for chosen permissions and the role choice, for a viewer', async ({ page }) => {
  const seen = await watch(page);
  await signInAs(page, VIEWER, PASS);
  await page.goto('/?lang=en-XA#/settings?tab=tokens');
  await expect(page.locator('html')).toHaveAttribute('lang', 'en-XA');
  await page.locator('form.row select').first().selectOption('agent');
  await expect(fieldset(page).locator('input[type="checkbox"]').first()).toBeVisible();
  await expect(fieldset(page).locator('input[type="checkbox"]:disabled').first()).toBeVisible();
  expect(await seen.leftovers(), 'the checklist: its groups, the note, the markers and the hint').toEqual([]);
  await page.locator('form.row select').first().selectOption('user');
  await expect(page.locator('form.row select').nth(1)).toBeVisible();
  expect(await seen.leftovers(), 'the role choice with its markers').toEqual([]);
  // The hint at zero ticks.
  await page.locator('form.row select').first().selectOption('agent');
  for (const id of ['analytics:read', 'config:read']) await box(page, id).uncheck();
  await expect(fieldset(page).locator('p.muted').first()).toBeVisible();
  expect(await seen.leftovers(), 'nothing ticked').toEqual([]);
});
