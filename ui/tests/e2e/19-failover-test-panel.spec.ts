// REQ: UPS-014, API-004 (ADR-277, T44.8) — an admin starts a timed failover test of a group's backups from the Upstreams page: a Test
// failover button (admins, advanced mode, and only while a group has backups) opens an inline panel (group, the node when the cluster
// has several, how long, Probes only) that runs the dry run when it opens and each time a choice changes and shows the server's preview
// and checks as it composed them; Start test sends the test once; a bar at the top of the page shows the server's status line with End
// test now, and the page reads the test every 2 s only while one runs; when it ends the result (the server's summary, the verdict, a
// table per upstream and the probes) stays until it is dismissed, and a dismissed result stays dismissed when the page is left and opened
// again or reloaded. While the panel is open the dry run is asked again every 10 s; an answer to an earlier choice that comes late is
// dropped; server text with markup stays text. The failover routes are stubbed in most tests (the stub keeps the test
// a state machine and counts every call); one test runs against the real server's dry run. The pseudo locale leaves no English text and
// the page fits 360 px. Expects the admin 1-ui.spec.ts leaves; run alone, the first `beforeAll` makes it (as 18-backup-upstreams.spec.ts
// does). What the file makes it removes again.
import { expect, test, type Browser, type Page, type Route } from '@playwright/test';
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

/** What the file makes: two upstreams that answer (the e2e stub), a group that has both as backups and one that has one. */
const SPARE = ['ft-spare-a', 'ft-spare-b'];
const GROUP = 'ft-pair';
const OTHER = 'ft-solo';
const NODE = 'home-dns';
const REASON = 'started from the web UI';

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
  for (const g of [GROUP, OTHER]) await drop(page, 'upstream-groups', g);
  for (const u of SPARE) await drop(page, 'upstreams', u);
}

test.beforeAll(async ({ browser }) => {
  const { context, page } = await admin(browser);
  await clean(page);
  for (const u of SPARE) await put(page, 'upstreams', u, { url: 'udp://127.0.0.1:15399' });
  await put(page, 'upstream-groups', GROUP, { members: ['router'], backup: ['ft-spare-b', 'ft-spare-a'] });
  await put(page, 'upstream-groups', OTHER, { members: ['nowhere'], backup: ['ft-spare-a'] });
  await context.close();
});

test.afterAll(async ({ browser }) => {
  const { context, page } = await admin(browser);
  await clean(page);
  await context.close();
});

// ---- what the server answers: a stub that is a small state machine, and counts every call

type Body = { group: string; forSecs?: number; probesOnly?: boolean; reason?: string };
type Call = { method: string; node: string; dry: boolean; body?: Body };
type Probe = { backup: string; ms: number; result: string };
const iso = (offsetSecs = 0) => new Date(Date.now() + offsetSecs * 1000).toISOString();

const CHECKS = [
  { code: 'maintenance', ok: true, detail: 'This node is not in maintenance.' },
  { code: 'no_test', ok: true, detail: 'No failover test runs on this node.' },
  { code: 'members_closed', ok: true, detail: 'Every regular upstream of the group answers: router.' },
  { code: 'backup_closed', ok: true, detail: 'A backup of the group answers: ft-spare-b, ft-spare-a.' },
];
const previewOf = (b: Body) =>
  b.probesOnly
    ? `For up to ${b.forSecs} seconds ${NODE} sends 3 lookups of made-up names straight to ft-spare-b and ft-spare-a, the backups of the group \`${b.group}\`. No household name moves.`
    : `For ${b.forSecs} seconds the group \`${b.group}\` on ${NODE} asks its backups (ft-spare-b and ft-spare-a) first, in that order, and its regular upstream (router) only when a backup is slow or fails. Nothing is saved to the configuration.`;
// A run of probes only has one precondition: nothing else runs on the node.
const startOf = (b: Body, dry: boolean) => ({
  backups: ['ft-spare-b', 'ft-spare-a'], checks: b.probesOnly ? [CHECKS[1]] : CHECKS, dryRun: dry, forSecs: b.forSecs ?? 60, group: b.group, id: dry ? '' : 'ft1',
  members: ['router'], node: NODE, preview: previewOf(b), probes: true, probesOnly: !!b.probesOnly, probesPlanned: 3, since: iso(), until: iso(b.forSecs ?? 60),
});
const PROBES: Probe[] = [
  { backup: 'ft-spare-b', ms: 23.4, result: 'ok' },
  { backup: 'ft-spare-b', ms: 2001, result: 'timeout' },
  { backup: 'ft-spare-a', ms: 31.9, result: 'ok' },
];
const upstream = (o: Record<string, unknown>) => ({ breakerOpened: false, failures: 0, failuresByKind: {}, opens: 0, role: 'backup', won: 0, ...o });
const resultOf = (o: Record<string, unknown> = {}) => ({
  id: 'ft1', node: NODE, group: GROUP, by: 'admin', since: iso(-15), ended: iso(), forSecs: 60, ranSecs: 15, endedBy: 'ended_early',
  backupAnswers: 7, backupBreakerOpened: false,
  household: 'A regular upstream answered 1 of the 8 names that reached the group while the backups were asked first.',
  summary: `Group \`${GROUP}\` on ${NODE}: the failover test ran for 15 s (an admin ended it). Its backups answered 7 names. Probes: 2 of 3 passed (partly).`,
  probesOnly: false, probesPlanned: 3, probeResults: PROBES, verdict: 'partly',
  upstreams: [
    upstream({ name: 'ft-spare-b', won: 6, failures: 2, failuresByKind: { timeout: 2 }, verdict: 'partly' }),
    upstream({ name: 'ft-spare-a', won: 1, failures: 0, verdict: 'passed' }),
    upstream({ name: 'router', role: 'member', won: 1, failures: 0 }),
  ],
  ...o,
});

type Problem = { status: number; code: string; detail: string; hint?: string };
type Stub = {
  calls: Call[];
  /** What a read says: the running test (its id and group; null: none) and the results kept. */
  active: { id: string; group: string; forSecs?: number; probesOnly?: boolean; at?: string } | null;
  recent: Record<string, unknown>[];
  /** What a dry run says instead of the preview: a refusal, or a preview with a check that fails. */
  dry?: (b: Body, node: string) => Problem | Record<string, unknown> | undefined;
  /** What a start says instead of starting. */
  start?: (b: Body, node: string) => Problem | undefined;
  /** A dry run is answered only when what this returns is settled (`nth`: the dry runs so far, this one counted, from 1): a late answer. */
  hold?: (b: Body, node: string, nth: number) => Promise<void> | undefined;
  /** What the status line of a read says instead of the stub's own. */
  statusLine?: string;
  /** The seconds the status line of the next read says; each read takes 2 off. */
  left: number;
  gets: () => Call[];
  dries: () => Call[];
  starts: () => Call[];
  ends: () => Call[];
};
const problem = (p: Problem) => ({ type: 'about:blank', title: 'Refused', ...p });

/** The three calls of `/api/v1/nodes/{id}/failover-test`, answered the way the server does: a dry run says what it would do (it is a 200
 * also when a check fails), a start puts the test on the node (the next read shows it), an end returns the result and moves it to the
 * results. */
async function stubFailover(page: Page, over: Partial<Pick<Stub, 'active' | 'recent' | 'dry' | 'start' | 'hold' | 'statusLine'>> = {}): Promise<Stub> {
  const s: Stub = {
    calls: [], active: null, recent: [], left: 60,
    gets: () => s.calls.filter((c) => c.method === 'GET'),
    dries: () => s.calls.filter((c) => c.method === 'POST' && c.dry),
    starts: () => s.calls.filter((c) => c.method === 'POST' && !c.dry),
    ends: () => s.calls.filter((c) => c.method === 'DELETE'),
    ...over,
  };
  const running = ({ at: _at, ...a }: NonNullable<Stub['active']>) => ({
    node: NODE, since: iso(), until: iso(a.forSecs ?? 60), forSecs: a.forSecs ?? 60, backups: ['ft-spare-b', 'ft-spare-a'], members: ['router'], by: 'admin',
    backupAnswers: 3, probesOnly: !!a.probesOnly, probesPlanned: 3, probeResults: [], verdict: 'no_probes', ...a,
  });
  const reply = (route: Route, status: number, json: unknown) =>
    route.fulfill({ status, contentType: status >= 400 ? 'application/problem+json' : 'application/json', body: JSON.stringify(json) });
  await page.route(/\/api\/v1\/nodes\/[^/]+\/failover-test/, async (route) => {
    const r = route.request();
    const u = new URL(r.url());
    const body = r.postData() ? (JSON.parse(r.postData() as string) as Body) : undefined;
    const call: Call = { method: r.method(), node: decodeURIComponent(u.pathname.split('/')[4]), dry: u.searchParams.get('dryRun') === 'true', body };
    s.calls.push(call);
    // A test runs on one node: a read of another says none.
    const here = s.active && (s.active.at === undefined || s.active.at === call.node) ? s.active : null;
    if (call.method === 'GET') {
      const a = here ? { ...running(here), statusLine: s.statusLine ?? `Failover test on ${NODE}: ${here.group}, ${s.left} s left.`, secondsLeft: s.left } : null;
      s.left = Math.max(0, s.left - 2);
      return reply(route, 200, { node: NODE, active: a, recent: s.recent });
    }
    if (call.method === 'DELETE') {
      if (!here) return reply(route, 404, problem({ status: 404, code: 'not_found', detail: 'no failover test runs on this node' }));
      const res = resultOf({ group: here.group });
      s.active = null;
      s.recent = [res];
      return reply(route, 200, res);
    }
    const b = body as Body;
    if (call.dry) {
      await s.hold?.(b, call.node, s.dries().length);
      const out = s.dry?.(b, call.node);
      if (out && 'status' in out) return reply(route, out.status as number, problem(out as Problem));
      return reply(route, 200, out ?? startOf(b, true));
    }
    const refused = s.start?.(b, call.node);
    if (refused) return reply(route, refused.status, problem(refused));
    s.active = { id: 'ft1', group: b.group, forSecs: b.forSecs, probesOnly: b.probesOnly, at: call.node };
    s.left = 60;
    return reply(route, 201, startOf(b, false));
  });
  return s;
}

/** The page as an admin in advanced mode, on the Upstreams page (a path of its own: `query` is the part before the `#`). */
async function open(page: Page, query = '') {
  await page.addInitScript(() => localStorage.setItem('telltale.mode.admin', 'advanced'));
  await signIn(page);
  await page.goto(`/${query}#/upstreams`);
}
const button = (page: Page) => page.getByRole('button', { name: 'Test failover', exact: true });
const panel = (page: Page) => page.getByRole('group', { name: 'Test failover', exact: true });
const bar = (page: Page) => page.getByTestId('failover-bar');
const result = (page: Page) => page.getByTestId('failover-result');
/** A round trip to the page: what it sent before is on the stub's list when this returns. */
const settle = (page: Page) => page.evaluate(() => 0);
/** The Upstreams page has read the upstreams: the row of a backup is in its table. */
const loaded = (page: Page) => expect(page.locator('section.card').first().getByRole('row').filter({ hasText: 'ft-spare-a' })).toBeVisible();

/** Two nodes that can run a test, a witness and a node that is down. */
const clusterOf = () => {
  const node = (o: Record<string, unknown>) => ({
    ephemeral: false, witness: false, protocol: 4, role: 'replica', thisNode: false, eligible: true, version: '0.4.0', up: true, connected: true,
    link: 'inbound', lastSeenSecondsAgo: 1, rttMs: 3, configSeq: 9, configLag: 0, ready: true, qps: 10, servfailPercent: 0, upstreamP90Ms: 12,
    uptimeSeconds: 3600, restarts: 0, ...o,
  });
  return {
    enabled: true, clusterId: 'c1', name: 'home', thisNode: 'aaaa1111bbbb', newestConfigSeq: 9, healthy: true, checks: [], events: [], conflicts: [], authority: 'api',
    nodes: [
      node({ nodeId: 'aaaa1111bbbb', site: 'k8s', role: 'primary', thisNode: true, link: 'self' }),
      node({ nodeId: 'cccc2222dddd', site: 'pi' }),
      node({ nodeId: 'eeee3333ffff', site: 'vote', witness: true }),
      node({ nodeId: 'gggg4444hhhh', site: 'gone', up: false }),
    ],
  };
};

// ---- who sees the button

test('ups_014 the Test failover button is not on the page in simple mode, and is in advanced mode', async ({ page }) => {
  const s = await stubFailover(page);
  await signIn(page);
  await page.goto('/#/upstreams');
  await expect(page.getByRole('heading', { name: 'Upstreams' }).first()).toBeVisible();
  await loaded(page);
  await expect(page.getByTestId('failover')).toHaveCount(0);
  await expect(button(page)).toHaveCount(0);
  await settle(page);
  expect(s.calls, 'nothing is read while the feature is not on the page').toEqual([]);
  // The control: the same page and user in advanced mode.
  await page.evaluate(() => localStorage.setItem('telltale.mode.admin', 'advanced'));
  await page.reload();
  await expect(button(page)).toBeVisible();
});

test('ups_014 the Test failover button is not on the page for an operator, and is for an admin', async ({ page }) => {
  const s = await stubFailover(page);
  await page.route('**/api/v1/auth/status', async (route) => {
    const res = await route.fetch();
    const json = await res.json();
    if (json.user) json.user.role = 'operator';
    return route.fulfill({ response: res, json });
  });
  // A page of its own (the query differs): it reads who is signed in when it loads, and the answer says operator.
  await open(page, '?as=operator');
  await loaded(page);
  await expect(page.getByTestId('failover')).toHaveCount(0);
  await expect(button(page)).toHaveCount(0);
  await settle(page);
  expect(s.calls).toEqual([]);
  // The control: the real answer says admin.
  await page.unroute('**/api/v1/auth/status');
  await page.reload();
  await expect(button(page)).toBeVisible();
});

test('ups_014 the Test failover button is not on the page while no group has a backup, and is when one has', async ({ page }) => {
  const s = await stubFailover(page);
  await page.route('**/api/v1/upstreams', async (route) => {
    const res = await route.fetch();
    const json = await res.json();
    for (const u of json.items) u.backupGroups = [];
    return route.fulfill({ response: res, json });
  });
  await open(page);
  await loaded(page);
  await expect(page.getByTestId('backup-of')).toHaveCount(0);
  await expect(page.getByTestId('failover')).toHaveCount(0);
  await expect(button(page)).toHaveCount(0);
  await settle(page);
  expect(s.calls).toEqual([]);
  // The control: the real list of upstreams says which groups have backups.
  await page.unroute('**/api/v1/upstreams');
  await page.reload();
  await expect(button(page)).toBeVisible();
});

// ---- the panel and its dry run

test('ups_014 the button opens a panel with the groups that have backups, the lengths and Probes only, and runs the dry run', async ({ page }) => {
  const s = await stubFailover(page);
  await open(page);
  await expect(button(page)).toBeVisible();
  await expect(panel(page)).toHaveCount(0);
  expect(s.dries(), 'no dry run before the panel is opened').toEqual([]);
  await button(page).click();
  await expect(panel(page)).toBeVisible();
  // The groups with backups, in name order, the first chosen; a group without backups is not offered.
  const groups = panel(page).getByRole('combobox', { name: 'Upstream groups', exact: true });
  await expect(groups.locator('option')).toHaveText([GROUP, OTHER]);
  await expect(groups).toHaveValue(GROUP);
  // The lengths are the formatter's: 30 s, 1, 2 and 5 minutes, 1 minute chosen.
  await expect(panel(page).getByRole('radio')).toHaveCount(4);
  expect(await panel(page).getByRole('radio').evaluateAll((l) => l.map((e) => (e as HTMLInputElement).parentElement?.textContent?.trim()))).toEqual(['30s', '1m', '2m', '5m']);
  await expect(panel(page).getByRole('radio', { name: '1m', exact: true })).toBeChecked();
  await expect(panel(page).getByRole('checkbox', { name: 'Probes only', exact: true })).not.toBeChecked();
  // One node on this page: no node choice.
  await expect(panel(page).getByRole('combobox', { name: 'Node', exact: true })).toHaveCount(0);
  // The dry run: sent once, to this node, with the choices, and nothing else.
  await expect(page.getByTestId('failover-preview')).toBeVisible();
  expect(s.dries()).toEqual([{ method: 'POST', node: 'local', dry: true, body: { group: GROUP, forSecs: 60, probesOnly: false, reason: REASON } }]);
  expect(s.starts()).toEqual([]);
  // The server's preview as it composed it, and every check, each marked.
  await expect(page.getByTestId('failover-preview')).toContainText(previewOf({ group: GROUP, forSecs: 60 }));
  const checks = page.getByTestId('failover-check');
  await expect(checks).toHaveCount(CHECKS.length);
  for (const [i, c] of CHECKS.entries()) {
    await expect(checks.nth(i)).toContainText(c.detail);
    await expect(checks.nth(i)).toContainText('✓');
  }
  await expect(page.getByRole('button', { name: 'Start test', exact: true })).toBeEnabled();
});

test('ups_014 the opener says whether the panel is open, and the lengths are one radio group named like the button', async ({ page }) => {
  await stubFailover(page);
  await open(page);
  await expect(button(page)).toHaveAttribute('aria-expanded', 'false');
  await button(page).click();
  await expect(button(page)).toHaveAttribute('aria-expanded', 'true');
  const lengths = panel(page).getByRole('radiogroup', { name: 'Test failover', exact: true });
  await expect(lengths).toBeVisible();
  await expect(lengths.getByRole('radio')).toHaveCount(4);
  await expect(lengths.getByRole('radio', { name: '1m', exact: true })).toBeChecked();
  // The panel is the group with that name; the lengths are inside it, and nothing else is a radio.
  await expect(panel(page).getByRole('radio')).toHaveCount(4);
  await button(page).click();
  await expect(panel(page)).toHaveCount(0);
  await expect(button(page)).toHaveAttribute('aria-expanded', 'false');
});

test('ups_014 a new choice of group, length or Probes only sends a new dry run with it', async ({ page }) => {
  const s = await stubFailover(page);
  await open(page);
  await button(page).click();
  await expect(page.getByTestId('failover-preview')).toBeVisible();
  expect(s.dries()).toHaveLength(1);
  const preview = page.getByTestId('failover-preview');
  await panel(page).getByRole('radio', { name: '2m', exact: true }).check();
  await expect(preview).toContainText('For 120 seconds');
  expect(s.dries().map((c) => c.body)).toEqual([
    { group: GROUP, forSecs: 60, probesOnly: false, reason: REASON },
    { group: GROUP, forSecs: 120, probesOnly: false, reason: REASON },
  ]);
  await panel(page).getByRole('checkbox', { name: 'Probes only', exact: true }).check();
  await expect(preview).toContainText('No household name moves.');
  expect(s.dries()).toHaveLength(3);
  expect(s.dries()[2].body).toEqual({ group: GROUP, forSecs: 120, probesOnly: true, reason: REASON });
  await panel(page).getByRole('combobox', { name: 'Upstream groups', exact: true }).selectOption(OTHER);
  await expect(preview).toContainText(`\`${OTHER}\``);
  expect(s.dries()).toHaveLength(4);
  expect(s.dries()[3].body).toEqual({ group: OTHER, forSecs: 120, probesOnly: true, reason: REASON });
  await panel(page).getByRole('radio', { name: '30s', exact: true }).check();
  await expect(preview).toContainText('up to 30 seconds');
  expect(s.dries()[4].body).toEqual({ group: OTHER, forSecs: 30, probesOnly: true, reason: REASON });
  await panel(page).getByRole('radio', { name: '5m', exact: true }).check();
  await expect(preview).toContainText('up to 300 seconds');
  expect(s.dries()).toHaveLength(6);
  // Nothing was started by choosing.
  expect(s.starts()).toEqual([]);
  // Closing the panel and opening it again asks again.
  await button(page).click();
  await expect(panel(page)).toHaveCount(0);
  await button(page).click();
  await expect(preview).toBeVisible();
  expect(s.dries()).toHaveLength(7);
});

test("ups_014 a refused dry run shows the server's text and keeps Start test off until a choice makes it pass", async ({ page }) => {
  const refusal: Problem = {
    status: 422, code: 'failover_test_request', detail: `the group \`${GROUP}\` has no backup upstreams: there is nothing to test`,
    hint: `Groups with backup upstreams: ${OTHER}.`,
  };
  const s = await stubFailover(page, { dry: (b) => (b.group === GROUP ? refusal : undefined) });
  await open(page);
  await button(page).click();
  await expect(panel(page).getByRole('alert')).toContainText(refusal.detail);
  await expect(panel(page).getByRole('alert')).toContainText(refusal.hint as string);
  await expect(page.getByTestId('failover-preview')).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Start test', exact: true })).toBeDisabled();
  expect(s.dries()).toHaveLength(1);
  // A choice asks again: the other group passes.
  await panel(page).getByRole('combobox', { name: 'Upstream groups', exact: true }).selectOption(OTHER);
  await expect(page.getByTestId('failover-preview')).toBeVisible();
  await expect(panel(page).getByRole('alert')).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Start test', exact: true })).toBeEnabled();
  // And back: the refusal is shown again, Start is off.
  await panel(page).getByRole('combobox', { name: 'Upstream groups', exact: true }).selectOption(GROUP);
  await expect(panel(page).getByRole('alert')).toContainText(refusal.detail);
  await expect(page.getByRole('button', { name: 'Start test', exact: true })).toBeDisabled();
  expect(s.starts()).toEqual([]);
});

test('ups_014 a check that does not hold is shown as it is, and Start test stays off', async ({ page }) => {
  const failing = { ...CHECKS[2], ok: false, detail: 'A regular upstream of the group does not answer: router.' };
  await stubFailover(page, { dry: (b) => ({ ...startOf(b, true), checks: [CHECKS[0], CHECKS[1], failing, CHECKS[3]] }) });
  await open(page);
  await button(page).click();
  const checks = page.getByTestId('failover-check');
  await expect(checks).toHaveCount(4);
  await expect(checks.nth(2)).toContainText(failing.detail);
  await expect(checks.nth(2)).toContainText('✗');
  await expect(checks.nth(3)).toContainText('✓');
  await expect(page.getByRole('button', { name: 'Start test', exact: true })).toBeDisabled();
});

test("ups_014 a start the server refuses shows its text, starts nothing and shows no bar", async ({ page }) => {
  const refusal: Problem = {
    status: 409, code: 'failover_test_refused', detail: 'router of `ft-pair` is not up (circuit breaker not closed): the group already asks its backups.',
    hint: 'Precondition `members_closed`. A dry run (?dryRun=true) lists them all.',
  };
  const s = await stubFailover(page, { start: () => refusal });
  await open(page);
  await button(page).click();
  await expect(page.getByTestId('failover-preview')).toBeVisible();
  await page.getByRole('button', { name: 'Start test', exact: true }).click();
  await expect(panel(page).getByRole('alert')).toContainText(refusal.detail);
  await expect(panel(page).getByRole('alert')).toContainText(refusal.hint as string);
  expect(s.starts()).toHaveLength(1);
  await expect(bar(page)).toHaveCount(0);
  await expect(panel(page)).toBeVisible();
  // A new choice asks again, and the refusal goes with the old preview.
  await panel(page).getByRole('radio', { name: '5m', exact: true }).check();
  await expect(page.getByTestId('failover-preview')).toContainText('For 300 seconds');
  await expect(panel(page).getByRole('alert')).toHaveCount(0);
});

// A dry run is asked for one set of choices. The answer to an earlier set that comes late, a preview or a refusal, is dropped.
const lateAnswers: [string, (b: Body) => Problem | Record<string, unknown>][] = [
  [
    'preview',
    (b) => ({ ...startOf(b, true), checks: [CHECKS[0], CHECKS[1], { ...CHECKS[2], ok: false, detail: 'A regular upstream of the group does not answer: router.' }, CHECKS[3]] }),
  ],
  ['refusal', () => ({ status: 422, code: 'failover_test_request', detail: 'the late refusal of an earlier choice', hint: 'Not for this choice.' })],
];
for (const [what, late] of lateAnswers) {
  test(`ups_014 the ${what} that a dry run for an earlier choice sends late is dropped`, async ({ page }) => {
    let release!: () => void;
    const gate = new Promise<void>((done) => (release = done));
    // The dry run for 1 minute (what the panel asks when it opens) waits; the one for 2 minutes is answered at once.
    const s = await stubFailover(page, { hold: (b) => (b.forSecs === 60 ? gate : undefined), dry: (b) => (b.forSecs === 60 ? late(b) : undefined) });
    // The page notes each answer it has read, once the reading is done: the late answer has been handled when the second dry run is in.
    await page.addInitScript(() => {
      const read: string[] = [];
      (window as unknown as { __read: string[] }).__read = read;
      const text = Response.prototype.text;
      Response.prototype.text = async function (this: Response) {
        const v = await text.call(this);
        read.push(this.url);
        return v;
      };
    });
    await open(page);
    await button(page).click();
    await panel(page).getByRole('radio', { name: '2m', exact: true }).check();
    const preview = page.getByTestId('failover-preview');
    const start = page.getByRole('button', { name: 'Start test', exact: true });
    await expect(preview).toContainText('For 120 seconds');
    await expect(start).toBeEnabled();
    expect(s.dries().map((c) => c.body?.forSecs)).toEqual([60, 120]);
    // Let the answer that waits through, and wait until the page has read it (the answer for 2 minutes was the first dry run read).
    const dryReads = () => (window as unknown as { __read: string[] }).__read.filter((u) => u.includes('dryRun=true')).length;
    expect(await page.evaluate(dryReads)).toBe(1);
    release();
    await page.waitForFunction((n) => (window as unknown as { __read: string[] }).__read.filter((u) => u.includes('dryRun=true')).length >= n, 2);
    await page.evaluate(() => new Promise((done) => setTimeout(done, 0)));
    // The page still shows the answer for 2 minutes: its preview, every check holding, no refusal, and Start test on. No check waits: a
    // wrong answer would be put right by the page's own 10 s turn, and the test must not wait for that.
    const now = { timeout: 500 };
    await expect(preview).toContainText('For 120 seconds', now);
    await expect(preview).not.toContainText('For 60 seconds', now);
    await expect(page.getByTestId('failover-check')).toHaveCount(CHECKS.length, now);
    await expect(page.getByTestId('failover-check').filter({ hasText: '✗' })).toHaveCount(0, now);
    await expect(panel(page).getByRole('alert')).toHaveCount(0, now);
    await expect(start).toBeEnabled(now);
    expect(s.starts()).toEqual([]);
  });
}

// ---- Start test, the bar, the poll, End test now

test('ups_014 Start test sends the test once also when it is clicked twice at once, and the bar shows the status line', async ({ page }) => {
  const s = await stubFailover(page);
  await open(page);
  await button(page).click();
  await expect(page.getByTestId('failover-preview')).toBeVisible();
  await panel(page).getByRole('checkbox', { name: 'Probes only', exact: true }).check();
  await panel(page).getByRole('radio', { name: '2m', exact: true }).check();
  await expect(page.getByTestId('failover-preview')).toContainText('up to 120 seconds');
  const start = page.getByRole('button', { name: 'Start test', exact: true });
  await expect(start).toBeEnabled();
  // Both clicks in one task: the second comes before the page has drawn the first.
  await start.evaluate((b) => {
    (b as HTMLButtonElement).click();
    (b as HTMLButtonElement).click();
  });
  await expect(bar(page)).toBeVisible();
  expect(s.starts()).toEqual([{ method: 'POST', node: 'local', dry: false, body: { group: GROUP, forSecs: 120, probesOnly: true, reason: REASON } }]);
  await expect(bar(page)).toContainText(`Failover test on ${NODE}: ${GROUP}, `);
  await expect(bar(page).getByRole('button', { name: 'End test now', exact: true })).toBeEnabled();
  // The panel is closed, and the bar stays with the panel closed.
  await expect(panel(page)).toHaveCount(0);
  await expect(button(page)).toBeVisible();
});

/** The page on the Upstreams page as an admin in advanced mode, with a clock that only moves when the test moves it: the reads of the
 * test that were already made have come back and the timer that follows each is set, so the reads that follow are the clock's. */
async function clocked(page: Page) {
  await signIn(page);
  await page.evaluate(() => localStorage.setItem('telltale.mode.admin', 'advanced'));
  await page.clock.install();
  await page.goto('/#/upstreams');
  await page.reload();
}
/** The calls that were sent have reached the stub (`count` has not changed over a round trip and a short while), and how many there are. */
async function steady(page: Page, count: () => number) {
  let n = -1;
  for (let again = 0; again < 20 && n !== count(); again++) {
    n = count();
    await settle(page);
    await page.waitForTimeout(40);
  }
  return n;
}
/** The same for the reads. */
const calm = (page: Page, s: Stub) => steady(page, () => s.gets().length);
/** Stops the clock once the reads that were made have come back, and says how many there were. */
async function quiet(page: Page, s: Stub) {
  await page.clock.pauseAt(Date.now() + 1000);
  return calm(page, s);
}
/** Moves the clock in steps (100 ms, at most 30) until `count` is more than `from`, and says what it is then. A timer of the poll is set
 * when a read has come back, so the next read is 2000 ms of the clock after the step in which the last one came back. */
async function untilMore(page: Page, count: () => number, from: number, step = 100, steps = 30) {
  for (let i = 0; i < steps; i++) {
    await page.clock.runFor(step);
    const n = await steady(page, count);
    if (n > from) return n;
  }
  throw new Error(`the page made no new call in ${step * steps} ms of the clock`);
}
/** The same until the page reads. */
const untilRead = (page: Page, s: Stub, from: number) => untilMore(page, () => s.gets().length, from);
async function slowly(page: Page, s: Stub) {
  await clocked(page);
  await expect(bar(page)).toContainText('s left');
  const n = await quiet(page, s);
  await expect(bar(page)).toContainText(said(n));
  return n;
}
/** The seconds the status line says after `n` reads: `left` starts at 60 and each read takes 2 off. */
const said = (n: number) => `${60 - 2 * (n - 1)} s left`;

test('ups_014 the page reads a test every 2 s while it runs and slows down when it ends', async ({ page }) => {
  const s = await stubFailover(page, { active: { id: 'ft1', group: GROUP } });
  let n = await slowly(page, s);
  // A read of the timer: the clock moves until the page makes one (the timer was set when the last read came back).
  n = await untilRead(page, s, n);
  await expect(bar(page)).toContainText(said(n));
  // The timer is 2 s: 1999 ms of the clock after that read make none, 1 ms more makes one.
  await page.clock.runFor(1999);
  expect(await calm(page, s)).toBe(n);
  await page.clock.runFor(1);
  await expect(bar(page)).toContainText(said(n + 1));
  expect(await calm(page, s)).toBe(n + 1);
  n += 1;
  await page.clock.runFor(1999);
  expect(await calm(page, s)).toBe(n);
  await page.clock.runFor(1);
  await expect(bar(page)).toContainText(said(n + 1));
  expect(await calm(page, s)).toBe(n + 1);
  n += 1;
  // The test ends on the node: the next read says so, the bar goes and the result stays.
  s.active = null;
  s.recent = [resultOf()];
  await page.clock.runFor(1999);
  expect(await calm(page, s)).toBe(n);
  await page.clock.runFor(1);
  await expect(result(page)).toBeVisible();
  await expect(bar(page)).toHaveCount(0);
  // The read that said so, and the one the page makes as it changes its rhythm, have come back.
  const m = await calm(page, s);
  expect(m).toBeGreaterThan(n);
  // The rhythm is the page's own now, 10 s: 2 s and then 9999 ms of the clock make no read, 1 ms more makes one.
  await page.clock.runFor(2000);
  expect(await calm(page, s)).toBe(m);
  await page.clock.runFor(7999);
  expect(await calm(page, s)).toBe(m);
  await page.clock.runFor(1);
  await expect.poll(() => s.gets().length).toBe(m + 1);
});

test('ups_014 no read is sent after the page is left, while a test runs', async ({ page }) => {
  const s = await stubFailover(page, { active: { id: 'ft1', group: GROUP } });
  const n = await slowly(page, s);
  // The control: the timer reads while the page is open.
  await page.clock.runFor(2000);
  await expect(bar(page)).toContainText(said(n + 1));
  await page.evaluate(() => {
    location.hash = '#/rules';
  });
  await expect(page.getByRole('heading', { name: 'Quick rules' }).first()).toBeVisible();
  await expect(page.getByTestId('failover')).toHaveCount(0);
  await settle(page);
  const left = s.calls.length;
  await page.clock.runFor(60_000);
  await settle(page);
  expect(s.calls, 'no call to the failover test after the page was left').toHaveLength(left);
});

test('ups_014 while the panel is open the dry run is asked again every 10 s, so a check that has come right turns Start test on, and nothing is asked once it is closed', async ({ page }) => {
  let healed = false;
  let release!: () => void;
  const gate = new Promise<void>((done) => (release = done));
  const failing = { ...CHECKS[2], ok: false, detail: 'A regular upstream of the group does not answer: router.' };
  // A router that is not up when the panel opens and is up a while later. The second dry run (the first of the page's rhythm) waits, to see
  // what the panel shows meanwhile.
  const s = await stubFailover(page, {
    dry: (b) => (healed ? undefined : { ...startOf(b, true), checks: [CHECKS[0], CHECKS[1], failing, CHECKS[3]] }),
    hold: (_b, _node, nth) => (nth === 2 ? gate : undefined),
  });
  await clocked(page);
  await button(page).click();
  const checks = page.getByTestId('failover-check');
  const start = page.getByRole('button', { name: 'Start test', exact: true });
  await expect(checks.nth(2)).toContainText(failing.detail);
  await expect(start).toBeDisabled();
  await quiet(page, s);
  const dries = () => s.dries().length;
  expect(dries()).toBe(1);
  healed = true;
  // The next turn of the page's rhythm asks again, with the same choices (10 s: far past the 2 s of a running test).
  await untilMore(page, dries, 1, 500, 25);
  expect(s.dries().map((c) => c.body)).toEqual([
    { group: GROUP, forSecs: 60, probesOnly: false, reason: REASON },
    { group: GROUP, forSecs: 60, probesOnly: false, reason: REASON },
  ]);
  // While that answer is on its way the panel keeps what it showed: the preview stays, and so do the check that fails and Start test off.
  await expect(page.getByTestId('failover-preview')).toBeVisible();
  await expect(checks.nth(2)).toContainText(failing.detail);
  await expect(start).toBeDisabled();
  release();
  await expect(checks.nth(2)).toContainText(CHECKS[2].detail);
  await expect(page.getByTestId('failover-check').filter({ hasText: '✗' })).toHaveCount(0);
  await expect(start).toBeEnabled();
  // The rhythm is 10 s: 9999 ms of the clock after that answer ask nothing, 1 ms more asks once.
  const n = await steady(page, dries);
  expect(n).toBe(2);
  await page.clock.runFor(9999);
  expect(await steady(page, dries)).toBe(n);
  await page.clock.runFor(1);
  await expect.poll(dries).toBe(n + 1);
  // Closed, the panel asks nothing, however long the page stays; the page's own reads go on (the control).
  await button(page).click();
  await expect(panel(page)).toHaveCount(0);
  const asked = await steady(page, dries);
  const reads = await calm(page, s);
  await page.clock.runFor(60_000);
  await expect.poll(() => s.gets().length).toBeGreaterThan(reads);
  await settle(page);
  expect(dries(), 'no dry run after the panel was closed').toBe(asked);
});

test('ups_014 dismissed results stay dismissed when the page is left and opened again or reloaded, and a newer result is shown', async ({ page }) => {
  const s = await stubFailover(page, { recent: [resultOf()] });
  await clocked(page);
  await expect(result(page)).toHaveCount(1);
  await result(page).getByRole('button', { name: 'Dismiss', exact: true }).click();
  await expect(result(page)).toHaveCount(0);
  // Leave the page and come back: the node still lists the result, the page reads it again on the way in, and shows nothing.
  await page.evaluate(() => {
    location.hash = '#/rules';
  });
  await expect(page.getByRole('heading', { name: 'Quick rules' }).first()).toBeVisible();
  await expect(page.getByTestId('failover')).toHaveCount(0);
  const left = await calm(page, s);
  await page.evaluate(() => {
    location.hash = '#/upstreams';
  });
  await expect(button(page)).toBeVisible();
  await expect.poll(() => s.gets().length).toBeGreaterThan(left);
  await calm(page, s);
  await expect(result(page)).toHaveCount(0);
  // A reload of the page is the same browser tab: still dismissed.
  const reloaded = await calm(page, s);
  await page.reload();
  await expect(button(page)).toBeVisible();
  await expect.poll(() => s.gets().length).toBeGreaterThan(reloaded);
  await calm(page, s);
  await expect(result(page)).toHaveCount(0);
  // A newer result is another id: the node lists it first, and the next turn of the poll shows it (the dismissed one stays away).
  s.recent = [resultOf({ id: 'ft2', summary: 'A newer result.' }), resultOf()];
  await quiet(page, s);
  await page.clock.runFor(10_000);
  await expect(result(page)).toHaveCount(1);
  await expect(result(page).getByTestId('failover-summary')).toHaveText('A newer result.');
});

test('ups_014 End test now sends the DELETE, reads the node again at once and shows the result with its summary, the verdict and the probes', async ({ page }) => {
  const s = await stubFailover(page, { active: { id: 'ft1', group: GROUP } });
  // On the fake clock, stopped: no timer of the page can read the node, so a read after the click is the page's own answer to it.
  await clocked(page);
  await expect(bar(page)).toBeVisible();
  await expect(result(page)).toHaveCount(0);
  const reads = await quiet(page, s);
  await bar(page).getByRole('button', { name: 'End test now', exact: true }).click();
  await expect(result(page)).toBeVisible();
  expect(s.ends()).toEqual([{ method: 'DELETE', node: 'local', dry: false, body: undefined }]);
  // The bar goes with that read, not with the next turn of the poll (it cannot come: the clock is stopped).
  await expect(bar(page)).toHaveCount(0, { timeout: 2000 });
  expect(s.gets().length, 'a read after the DELETE').toBeGreaterThan(reads);
  const summary = resultOf().summary;
  await expect(result(page).getByTestId('failover-summary')).toHaveText(summary);
  await expect(result(page).getByTestId('failover-verdict')).toHaveText('partly');
  await expect(result(page).getByTestId('failover-probe')).toHaveText(['ft-spare-b: ok, 23 ms', 'ft-spare-b: timeout, 2.00 s', 'ft-spare-a: ok, 32 ms']);
  expect(s.starts()).toEqual([]);
});

test('ups_014 a result with failures shows a table per upstream, and Dismiss takes it away for good', async ({ page }) => {
  const s = await stubFailover(page, { recent: [resultOf()] });
  await clocked(page);
  const table = result(page).getByTestId('failover-upstreams');
  await expect(table).toBeVisible();
  // The backups first, then the regular upstream; answers and failures as the server counted them.
  const rows = table.locator('tbody tr');
  await expect(rows).toHaveCount(3);
  expect(await table.locator('thead th').allTextContents()).toEqual(['Upstream', 'Answers', 'Failures']);
  expect(await rows.evaluateAll((l) => l.map((r) => [...r.querySelectorAll('td')].map((c) => c.textContent?.replace(/\s+/g, ' ').trim())))).toEqual([
    ['ft-spare-b backup of ft-pair', '6', '2'],
    ['ft-spare-a backup of ft-pair', '1', '0'],
    ['router', '1', '0'],
  ]);
  await expect(result(page).getByTestId('failover-verdict')).toHaveText('partly');
  await expect(result(page).getByTestId('failover-probe')).toHaveCount(3);
  // Dismiss: gone, and still gone when the page reads the node again (the node still lists it).
  await result(page).getByRole('button', { name: 'Dismiss', exact: true }).click();
  await expect(result(page)).toHaveCount(0);
  const n = await quiet(page, s);
  await page.clock.runFor(10_000);
  await expect.poll(() => s.gets().length).toBeGreaterThan(n);
  await settle(page);
  await expect(result(page)).toHaveCount(0);
  expect(s.starts()).toEqual([]);
});

test('ups_014 a test that is running when the page opens is shown with End test now, and a result is shown only while it is fresh', async ({ page }) => {
  const stale = resultOf({ id: 'old', ended: iso(-3600), summary: 'An old result of an hour ago.' });
  const s = await stubFailover(page, { active: { id: 'ft7', group: OTHER }, recent: [stale] });
  await open(page);
  await expect(bar(page)).toContainText(`Failover test on ${NODE}: ${OTHER}, `);
  await expect(bar(page).getByRole('button', { name: 'End test now', exact: true })).toBeVisible();
  // A result of an hour ago is not put in front of whoever opens the page.
  await expect(result(page)).toHaveCount(0);
  expect(s.starts()).toEqual([]);
  expect(s.gets().every((c) => c.node === 'local')).toBe(true);
});

test('ups_014 a result of a test that ended a minute ago is shown when the page opens', async ({ page }) => {
  await stubFailover(page, { recent: [resultOf({ id: 'fresh', ended: iso(-60), summary: 'A fresh result of a minute ago.' })] });
  await open(page);
  await expect(bar(page)).toHaveCount(0);
  await expect(result(page).getByTestId('failover-summary')).toHaveText('A fresh result of a minute ago.');
});

test('ups_014 the frame of a result follows its verdict: passed is green, partly amber, failed red, and no probes is plain', async ({ page }) => {
  const s = await stubFailover(page);
  await open(page);
  await expect(button(page)).toBeVisible();
  for (const [verdict, frame] of [
    ['passed', 'ok'],
    ['partly', 'warn'],
    ['failed', 'bad'],
    ['no_probes', ''],
  ] as const) {
    s.recent = [resultOf({ id: `v-${verdict}`, verdict })];
    await page.reload();
    await expect(result(page)).toBeVisible();
    await expect(result(page).getByTestId('failover-verdict')).toHaveText(verdict);
    const classes = ((await result(page).getAttribute('class')) ?? '').split(/\s+/);
    for (const c of ['ok', 'warn', 'bad']) expect(classes.includes(c), `${verdict}: "${c}" in the frame "${classes.join(' ')}"`).toBe(c === frame);
  }
});

test('ups_014 text the server sends stays text: markup in the preview, a check, the status line, the summary and a name is shown as it is', async ({ page }) => {
  const img = '<img src=x onerror="window.__failoverMarkup=1">';
  const loud = '<b>loud</b> <i>slanted</i> <u>under</u>';
  const marked = (what: string) => `${img} ${what} ${loud}`;
  await stubFailover(page, {
    active: { id: 'ft1', group: GROUP },
    statusLine: marked('status'),
    recent: [resultOf({ id: 'ft0', summary: marked('summary'), probeResults: [{ backup: img, ms: 5, result: '<u>ok</u>' }], upstreams: [upstream({ name: loud, won: 1 })] })],
    dry: (b) => ({ ...startOf(b, true), preview: marked('preview'), checks: [{ code: 'maintenance', ok: true, detail: marked('check') }, ...CHECKS.slice(1)] }),
  });
  await open(page);
  await button(page).click();
  await expect(page.getByTestId('failover-status')).toHaveText(marked('status'));
  await expect(page.getByTestId('failover-summary')).toHaveText(marked('summary'));
  await expect(page.getByTestId('failover-preview').locator('p')).toHaveText(marked('preview'));
  await expect(page.getByTestId('failover-check').first()).toContainText(marked('check'));
  await expect(page.getByTestId('failover-probe')).toContainText(img);
  await expect(page.getByTestId('failover-upstreams')).toContainText(loud);
  // Text: none of it became an element, and nothing ran.
  await expect(page.getByTestId('failover').locator('img, b, i, u')).toHaveCount(0);
  expect(await page.evaluate(() => (window as unknown as Record<string, unknown>).__failoverMarkup)).toBeUndefined();
});

test('ups_014 the focus is on the Test failover button after Start test, End test now and Dismiss, not on the page', async ({ page }) => {
  await stubFailover(page);
  await open(page);
  await button(page).click();
  await expect(page.getByTestId('failover-preview')).toBeVisible();
  await page.getByRole('button', { name: 'Start test', exact: true }).click();
  await expect(bar(page)).toBeVisible();
  await expect(panel(page)).toHaveCount(0);
  await expect(button(page), 'after Start test').toBeFocused();
  // The pressed button goes with its bar, and then with its result: the focus does not fall to the page.
  await bar(page).getByRole('button', { name: 'End test now', exact: true }).click();
  await expect(result(page)).toBeVisible();
  await expect(bar(page)).toHaveCount(0);
  await expect(button(page), 'after End test now').toBeFocused();
  await result(page).getByRole('button', { name: 'Dismiss', exact: true }).click();
  await expect(result(page)).toHaveCount(0);
  await expect(button(page), 'after Dismiss').toBeFocused();
});

test('ups_014 the node choice is there only with several nodes that can run a test, and the id of the one chosen is in every path', async ({ page }) => {
  const s = await stubFailover(page);
  await page.route('**/api/v1/cluster', (route) => route.fulfill({ json: clusterOf() }));
  await open(page);
  await button(page).click();
  const nodes = panel(page).getByRole('combobox', { name: 'Node', exact: true });
  await expect(nodes).toBeVisible();
  // This node and the other one that is up: a witness and a node that is down are not offered. This node is the first, chosen.
  await expect(nodes.locator('option')).toHaveText(['k8s (aaaa1111)', 'pi (cccc2222)']);
  await expect(nodes).toHaveValue('local');
  await expect(page.getByTestId('failover-preview')).toBeVisible();
  expect(s.dries().map((c) => c.node)).toEqual(['local']);
  await nodes.selectOption({ label: 'pi (cccc2222)' });
  await expect(page.getByTestId('failover-preview')).toBeVisible();
  expect(s.dries().map((c) => c.node)).toEqual(['local', 'cccc2222dddd']);
  await page.getByRole('button', { name: 'Start test', exact: true }).click();
  await expect(bar(page)).toBeVisible();
  expect(s.starts().map((c) => c.node)).toEqual(['cccc2222dddd']);
  // The page reads the node the test is on, and ends it there.
  expect(s.gets().some((c) => c.node === 'cccc2222dddd')).toBe(true);
  await bar(page).getByRole('button', { name: 'End test now', exact: true }).click();
  await expect(result(page)).toBeVisible();
  expect(s.ends().map((c) => c.node)).toEqual(['cccc2222dddd']);
});

test('ups_014 with one node the cluster view says there is no node choice, and the paths say local', async ({ page }) => {
  const s = await stubFailover(page);
  await page.route('**/api/v1/cluster', (route) => route.fulfill({ json: { ...clusterOf(), nodes: clusterOf().nodes.slice(0, 1) } }));
  await open(page);
  await button(page).click();
  await expect(page.getByTestId('failover-preview')).toBeVisible();
  await expect(panel(page).getByRole('combobox', { name: 'Node', exact: true })).toHaveCount(0);
  expect(s.dries().map((c) => c.node)).toEqual(['local']);
});

// ---- the real server, no stub

test("ups_014 against the real server the panel shows the server's own preview and checks", async ({ page }) => {
  const seen: string[] = [];
  page.on('request', (r) => {
    if (r.url().includes('/failover-test')) seen.push(`${r.method()} ${new URL(r.url()).pathname}${new URL(r.url()).search}`);
  });
  await open(page);
  const answered = page.waitForResponse((r) => r.url().includes('/api/v1/nodes/local/failover-test?dryRun=true'));
  await button(page).click();
  const res = await answered;
  expect(res.status()).toBe(200);
  const json = await res.json();
  expect(json.group).toBe(GROUP);
  expect(json.dryRun).toBe(true);
  expect(json.checks.map((c: { code: string }) => c.code)).toEqual(['maintenance', 'no_test', 'members_closed', 'backup_closed']);
  // What the page shows is what the server composed: its preview, and each of its checks.
  const preview = page.getByTestId('failover-preview');
  await expect(preview).toBeVisible();
  await expect(preview.locator('p')).toHaveText(json.preview);
  const checks = page.getByTestId('failover-check');
  await expect(checks).toHaveCount(json.checks.length);
  for (const [i, c] of (json.checks as { ok: boolean; detail: string }[]).entries()) {
    await expect(checks.nth(i)).toContainText(c.detail);
    await expect(checks.nth(i)).toContainText(c.ok ? '✓' : '✗');
  }
  // The e2e server stands alone: its own answer to the dry run passes, so Start test is on. Nothing is started.
  expect(json.checks.every((c: { ok: boolean }) => c.ok)).toBe(true);
  await expect(page.getByRole('button', { name: 'Start test', exact: true })).toBeEnabled();
  expect(seen.filter((l) => !l.startsWith('GET') && !l.includes('dryRun=true'))).toEqual([]);
  // A choice goes to the real server too: the dry run for 2 minutes comes back with its own preview.
  await panel(page).getByRole('radio', { name: '2m', exact: true }).check();
  await expect(preview.locator('p')).toContainText('For 120 seconds');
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

test('ups_014 pseudo locale leaves no literal text: the button, the panel with its preview, the bar and the result', async ({ page }) => {
  const seen = await watch(page);
  // The summaries of the group rows are built from the group's data by the page.
  const declared = ['failover: router', 'failover: nowhere'];
  for (const d of declared) expect(collides(d), `"${d}" is the English of a message`).toBeUndefined();
  await stubFailover(page);
  await page.route('**/api/v1/cluster', (route) => route.fulfill({ json: clusterOf() }));
  await open(page, '?lang=en-XA');
  await expect(page.locator('html')).toHaveAttribute('lang', 'en-XA');
  await expect(page.getByTestId('failover-open')).toBeVisible();
  expect(await seen.leftovers(declared), 'the page with the button').toEqual([]);
  await page.getByTestId('failover-open').click();
  await expect(page.getByTestId('failover-preview')).toBeVisible();
  await expect(page.getByTestId('failover-node')).toBeVisible();
  await page.getByTestId('failover-probes-only').check();
  await expect(page.getByTestId('failover-preview')).toContainText('No household name moves.');
  expect(await seen.leftovers(declared), 'the panel with the node choice, the preview and the checks').toEqual([]);
  await page.getByTestId('failover-start').click();
  await expect(page.getByTestId('failover-bar')).toBeVisible();
  expect(await seen.leftovers(declared), 'the bar of a running test').toEqual([]);
  await page.getByTestId('failover-end').click();
  await expect(page.getByTestId('failover-result')).toBeVisible();
  expect(await seen.leftovers(declared), 'the result with its table and probes').toEqual([]);
  // Nothing the page sent holds pseudo text (the reason is data, not a message).
  expect(seen.sent.filter((s) => PSEUDO.test(s)), 'requests').toEqual([]);
});

/** How far the page reaches past the window at 360 px, and the first elements that stick out and are not inside a box that scrolls or clips.
 * Measured without the masked-client-IP banner (OPS-003): once the suite's queries, all from 127.0.0.1, make the addresses look masked it
 * is on every page, and in the pseudo locale its own text is wider than its box by 29 px on every page (8-i18n-fit reports that as
 * FIT360). This test is about the Upstreams page and the failover panel, so the banner is taken out of the measure, on the element
 * itself (the page refuses a style tag). */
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
  test(`ups_014 the panel, the bar and the result fit 360 px (${name})`, async ({ page }) => {
    await page.setViewportSize({ width: 360, height: 740 });
    await stubFailover(page);
    await page.route('**/api/v1/cluster', (route) => route.fulfill({ json: clusterOf() }));
    await open(page, query);
    // By its test id: in the pseudo locale the button's name is not English.
    await page.getByTestId('failover-open').click();
    await expect(page.getByTestId('failover-preview')).toBeVisible();
    await expect(page.getByTestId('failover-node')).toBeVisible();
    const open1 = await overflow(page);
    expect(open1.wide, 'what sticks out of the page, with the panel open').toEqual([]);
    expect(open1.over, 'the page reaches past the window, with the panel open').toBeLessThanOrEqual(0);
    const box = await page.getByTestId('failover-panel').boundingBox();
    expect(box!.x + box!.width, 'the panel stays inside the window').toBeLessThanOrEqual(360);
    await page.getByTestId('failover-start').click();
    await expect(page.getByTestId('failover-bar')).toBeVisible();
    const running = await overflow(page);
    expect(running.wide, 'what sticks out of the page, with a test running').toEqual([]);
    expect(running.over, 'the page reaches past the window, with a test running').toBeLessThanOrEqual(0);
    await page.getByTestId('failover-end').click();
    await expect(page.getByTestId('failover-result')).toBeVisible();
    const done = await overflow(page);
    expect(done.wide, 'what sticks out of the page, with the result').toEqual([]);
    expect(done.over, 'the page reaches past the window, with the result').toBeLessThanOrEqual(0);
  });
}
