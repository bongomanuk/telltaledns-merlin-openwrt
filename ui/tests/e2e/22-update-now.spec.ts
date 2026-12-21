// REQ: OPS-014, OPS-004, API-012 (ADR-182, ADR-288, T55.1) — Settings → System → Version and updates: "Update to {version}" for an administrator of
// a standalone native node whose update service is on. In the browser against the real server (the admin 1-ui.spec.ts leaves), with the two
// answers that matter made by the test: `GET /api/v1/system/info` (an `available` update on a native install, outside a cluster) and
// `/api/v1/nodes/local/update` (the node's state, the dry run, the request). What it holds:
//  - who sees it: not a viewer or an operator, not a cluster (one line names `telltale ctl upgrade`), not a container install;
//  - a service that is off says the command and draws no button; a held version says why and until when, and draws none;
//  - the dry run on open, its problem shown with the hint, the confirmation, the request without a password;
//  - the follow-up: requested, installing, a read that fails while the node restarts, updated (the page reloads); a rollback; a version that
//    differs after `updated`; a silent node; a page opened while a request waits or a run is under way.
//  - the "What's new" link on an up-to-date card: for a stable build with notes only (OPS-004).
// Expects the admin that 1-ui.spec.ts leaves.
import { expect, test, type Page, type Route } from '@playwright/test';
import { failOnPageErrors } from './page-errors';

failOnPageErrors(test);
test.use({ viewport: { width: 1280, height: 900 } });

const ADMIN = { user: 'admin', pass: 'correct horse battery' };
const RUNNING = '0.12.0';
const LATEST = '0.13.0';

async function signIn(page: Page) {
  await page.goto('/');
  await page.getByLabel('Username', { exact: true }).fill(ADMIN.user);
  await page.getByLabel('Password', { exact: true }).fill(ADMIN.pass);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Dashboard' }).first()).toBeVisible({ timeout: 30_000 });
}

const CLUSTER = { certExpiresAt: '2027-01-01T00:00:00Z', clusterId: 'c-home', configSeq: 42, lastSyncFetched: 0, lastSyncMs: 0, name: 'home', nodeId: 'n-aaaa1111', peers: [], primary: true, site: 'homelab' };

/** What `/system/info` says: the real server's answer with an `available` update, an install kind and a cluster (or none). */
async function info(page: Page, o: { install?: string; cluster?: boolean; channel?: string } = {}) {
  let calls = 0;
  await page.route('**/api/v1/system/info', async (r) => {
    calls++;
    const res = await r.fetch();
    const j = await res.json();
    return r.fulfill({
      response: res,
      json: {
        ...j,
        version: RUNNING,
        build: { ...j.build, install: o.install ?? 'native', channel: o.channel ?? 'stable', version: RUNNING },
        cluster: o.cluster ? CLUSTER : null,
        update: { checkedUnixSeconds: Math.floor(Date.now() / 1000) - 600, error: null, how: 'Run: sudo telltale self-update --restart. In a cluster, replicas first.', latest: LATEST, latestCommit: 'def5678', latestDate: '2026-12-15', notesUrl: null, state: 'available' },
      },
    });
  });
  return { calls: () => calls };
}

type Run = { id: string; to: string; from: string; state: string; error?: string; health?: string; by: string; at: string };
type Pending = { id: string; to: string; by: string; requestedAt: string };
type Held = { to: string; until: string; why: string };
type Answer = NonNullable<Parameters<Route['fulfill']>[0]>;

/** The node's update state, as the routes answer it, and what the page sent. */
type Node = { version: string; enabled: boolean; channel: string; held?: Held; pending?: Pending; last?: Run };
async function node(page: Page, start: Partial<Node> = {}) {
  const c = {
    node: { node: 'lab', version: RUNNING, install: 'native', channel: 'stable', enabled: true, ...start } as Record<string, unknown>,
    /** Reads that fail (a node that is restarting), one each. */
    failReads: 0,
    /** What the dry run answers instead of "would request". */
    dry: null as Answer | null,
    /** What the request itself answers instead of "requested", and a gate that holds its answer back. */
    post: null as Answer | null,
    gate: null as Promise<void> | null,
    reads: 0,
    dryRuns: [] as unknown[],
    posts: [] as { body: unknown; headers: Record<string, string> }[],
  };
  await page.route('**/api/v1/nodes/local/update**', async (r) => {
    const req = r.request();
    if (req.method() === 'GET') {
      c.reads++;
      if (c.failReads > 0) {
        c.failReads--;
        return r.abort('failed');
      }
      return r.fulfill({ json: c.node });
    }
    const body = req.postDataJSON() as { to: string };
    if (new URL(req.url()).searchParams.get('dryRun') === 'true') {
      c.dryRuns.push(body);
      return r.fulfill(c.dry ?? { json: { ...c.node, state: 'would_request' } });
    }
    c.posts.push({ body, headers: req.headers() });
    if (c.gate) await c.gate;
    if (c.post) return r.fulfill(c.post);
    c.node = { ...c.node, pending: { id: 'req-1', to: body.to, by: 'admin', requestedAt: new Date().toISOString() } };
    return r.fulfill({ json: { ...c.node, state: 'requested' } });
  });
  return c;
}

const run = (state: string, o: Partial<Run> = {}): Run => ({ id: 'req-1', to: LATEST, from: RUNNING, state, by: 'admin', at: new Date().toISOString(), ...o });
const SETTINGS = '/#/settings?tab=system';
const status = (page: Page) => page.getByTestId('update-status');
const updateButton = (page: Page) => page.getByRole('button', { name: `Update to ${LATEST}`, exact: true });

async function open(page: Page) {
  await page.goto(SETTINGS);
  await expect(page.getByTestId('updates')).toBeVisible();
}

test('ops_014 the button is for an administrator of a standalone native node with a newer build: not a viewer, an operator, a cluster or a container', async ({ page }) => {
  const asked: string[] = [];
  page.on('request', (r) => {
    if (/\/nodes\/local\/update/.test(r.url())) asked.push(`${r.method()} ${r.url()}`);
  });
  await info(page);
  await node(page);
  await signIn(page);
  await open(page);
  await expect(updateButton(page)).toBeVisible();
  await expect(page.getByTestId('update-cluster-note')).toHaveCount(0);

  // A container install is upgraded by its image.
  await page.unroute('**/api/v1/system/info');
  await info(page, { install: 'container' });
  await open(page);
  await page.reload();
  await expect(page.getByTestId('updates').getByText('Update available')).toBeVisible();
  await expect(page.getByTestId('update-now')).toHaveCount(0);
  await expect(page.getByTestId('update-cluster-note')).toHaveCount(0);

  // A cluster: no button, one line that names the command that keeps the order.
  await page.unroute('**/api/v1/system/info');
  await info(page, { cluster: true });
  await page.reload();
  await expect(page.getByTestId('update-cluster-note')).toContainText('telltale ctl upgrade');
  await expect(page.getByTestId('update-cluster-note').getByRole('link', { name: 'Upgrading from the cluster' })).toHaveAttribute('href', /running\/cluster\.md#upgrading-from-the-cluster$/);
  await expect(page.getByTestId('update-now')).toHaveCount(0);

  // An operator (the session is the admin's, but the page is told it is an operator's): neither, and no read of the node's state for it.
  await page.unroute('**/api/v1/system/info');
  await info(page);
  await page.route('**/api/v1/auth/status', async (r) => {
    const res = await r.fetch();
    const j = await res.json();
    return r.fulfill({ response: res, json: { ...j, user: { ...j.user, role: 'operator' } } });
  });
  asked.length = 0;
  await page.goto('/');
  await open(page);
  await expect(page.getByTestId('updates').getByText('Update available')).toBeVisible();
  await expect(page.getByTestId('update-now')).toHaveCount(0);
  await expect(page.getByTestId('update-cluster-note')).toHaveCount(0);
  expect(asked, 'nothing was asked of the node').toEqual([]);
  // ... and a viewer.
  await page.unroute('**/api/v1/auth/status');
  await page.route('**/api/v1/auth/status', async (r) => {
    const res = await r.fetch();
    const j = await res.json();
    return r.fulfill({ response: res, json: { ...j, user: { ...j.user, role: 'viewer' } } });
  });
  await page.goto('/');
  await open(page);
  await expect(page.getByTestId('updates').getByText('Update available')).toBeVisible();
  await expect(page.getByTestId('update-now')).toHaveCount(0);
  expect(asked, 'nothing was asked of the node').toEqual([]);
});

test('ops_014 a node whose update service is off says the command for its channel and draws no button', async ({ page }) => {
  await info(page);
  await node(page, { enabled: false });
  await signIn(page);
  await open(page);
  const off = page.getByTestId('update-service-off');
  await expect(off).toContainText('Updates from the web UI need the update service.');
  await expect(off).toContainText('sudo sh install.sh --cluster-updates');
  await expect(off.getByRole('button', { name: /Help/ })).toBeVisible();
  await expect(updateButton(page)).toHaveCount(0);
  // An edge node says so in the command.
  await page.unroute('**/api/v1/nodes/local/update**');
  await node(page, { enabled: false, channel: 'edge' });
  await page.unroute('**/api/v1/system/info');
  await info(page, { channel: 'edge' });
  await page.reload();
  await expect(page.getByTestId('update-service-off')).toContainText('sudo sh install.sh --edge --cluster-updates');
});

test('ops_014 a version the node holds back says why and until when, and draws no button', async ({ page }) => {
  await info(page);
  const c = await node(page, { held: { to: LATEST, until: '2026-12-17T10:00:00Z', why: 'run req-9 installed 0.13.0 on 2026-12-16 and it did not come up; install it by hand or wait' } });
  await signIn(page);
  await open(page);
  const held = page.getByTestId('update-held');
  await expect(held).toContainText(`${LATEST} is held back on this node until`);
  await expect(held).toContainText('run req-9 installed 0.13.0');
  await expect(updateButton(page)).toHaveCount(0);
  await expect(page.getByRole('button', { name: /^Update to/ })).toHaveCount(0);
  // The node refuses only the version it holds: another one held does not hide the button for the newest.
  c.node = { ...c.node, held: { to: '0.12.5', until: '2026-12-17T10:00:00Z', why: 'run req-2 installed 0.12.5 and it did not come up' } };
  await page.reload();
  await expect(updateButton(page)).toBeVisible();
  await expect(page.getByTestId('update-held')).toHaveCount(0);
});

test('ops_014 the dry run runs on open: a problem is shown with its hint, and nothing is sent', async ({ page }) => {
  await info(page);
  const c = await node(page);
  c.dry = {
    status: 409,
    contentType: 'application/problem+json',
    json: { type: 'about:blank', title: 'Conflict', status: 409, code: 'update_in_progress', detail: 'lab has a request waiting for its update service', hint: 'One at a time: ask again once it is done.' },
  };
  await signIn(page);
  await open(page);
  await updateButton(page).click();
  const dialog = page.getByRole('dialog', { name: 'Update this node' });
  await expect(dialog).toBeFocused();
  await expect(dialog.getByRole('alert')).toContainText('lab has a request waiting for its update service');
  await expect(dialog.getByRole('alert')).toContainText('One at a time: ask again once it is done.');
  await expect(page.getByTestId('update-confirm')).toHaveCount(0);
  expect(c.dryRuns).toEqual([{ to: LATEST }]);
  expect(c.posts).toEqual([]);
  await page.getByTestId('update-close').click();
  await expect(dialog).toHaveCount(0);
  await expect(updateButton(page)).toBeFocused();
});

test('ops_014 the confirmation names the version and the restart; the request carries the version and no password; the run is followed to the end and the page reloads', async ({ page }) => {
  test.setTimeout(90_000);
  const i = await info(page);
  const c = await node(page);
  await signIn(page);
  await open(page);
  await updateButton(page).click();
  const dialog = page.getByRole('dialog', { name: 'Update this node' });
  await expect(dialog).toContainText(`This installs ${LATEST} on this node, which runs ${RUNNING} now.`);
  await expect(dialog).toContainText('interrupts DNS on this node for a moment');
  await expect(dialog).toContainText('holds that version back for 24 hours');
  await expect(dialog).toContainText('Alerts about this node may fire');
  expect(c.dryRuns).toEqual([{ to: LATEST }]);
  expect(c.posts).toEqual([]);
  await page.getByTestId('update-confirm').click();
  await expect(status(page)).toContainText('Waiting for the update service to pick up the request.');
  const confirm = page.getByTestId('update-confirm');
  await expect(confirm).toBeDisabled();
  await expect(confirm).toHaveAttribute('aria-busy', 'true');
  expect(c.posts.map((p) => p.body)).toEqual([{ to: LATEST }]);
  expect(Object.keys(c.posts[0].body as object)).toEqual(['to']);
  expect(Object.keys(c.posts[0].headers).filter((k) => k.startsWith('x-csrf')), 'the request carries the session\'s request check').toHaveLength(1);
  // The update service takes the request and starts the run.
  c.node = { ...c.node, pending: undefined, last: run('installing') };
  await expect(status(page)).toContainText(`Installing ${LATEST}.`, { timeout: 10_000 });
  // The node restarts: reads fail for a while, and that is "restarting", not a failure of the update.
  c.failReads = 2;
  await expect(status(page)).toContainText('The node is restarting.', { timeout: 10_000 });
  await expect(dialog.getByRole('alert')).toHaveCount(0);
  // It comes back on the new version, with the run recorded.
  c.node = { ...c.node, version: LATEST, last: run('updated', { health: 'checked at http://127.0.0.1:8053/readyz' }) };
  await expect(status(page)).toContainText(`Updated to ${LATEST}. Reloading this page…`, { timeout: 15_000 });
  const before = i.calls();
  await expect.poll(() => i.calls(), { timeout: 10_000 }).toBeGreaterThan(before);
  await expect(page.getByTestId('updates')).toBeVisible();
});

test('ops_014 a run that rolled back says the node is on its previous build and the version is held; a run the service refused shows the error', async ({ page }) => {
  test.setTimeout(60_000);
  await info(page);
  const c = await node(page);
  await signIn(page);
  await open(page);
  await updateButton(page).click();
  await page.getByTestId('update-confirm').click();
  await expect(status(page)).toContainText('Waiting for the update service');
  c.node = { ...c.node, pending: undefined, last: run('rolled_back', { error: 'the new build did not answer ready within 120 s' }) };
  await expect(status(page)).toContainText(`this node runs ${RUNNING} again.`, { timeout: 10_000 });
  await expect(status(page)).toContainText(`${LATEST} is held back for 24 hours.`);
  await expect(page.getByTestId('update-error')).toContainText('the new build did not answer ready within 120 s');
  await expect(page.getByTestId('update-confirm')).toHaveCount(0);
  // Closing it reads the node again: the version is held, so there is no way to ask for it again.
  c.node = { ...c.node, held: { to: LATEST, until: '2026-12-17T10:00:00Z', why: 'run req-1 installed 0.13.0 and it did not come up' } };
  await page.getByTestId('update-close').click();
  await expect(page.getByTestId('update-held')).toBeVisible();
  await expect(updateButton(page)).toHaveCount(0);
});

test('ops_014 a run recorded as updated while the node still reports the old version warns, and one the service refused shows its error', async ({ page }) => {
  test.setTimeout(60_000);
  await info(page);
  const c = await node(page);
  await signIn(page);
  await open(page);
  await updateButton(page).click();
  await page.getByTestId('update-confirm').click();
  c.node = { ...c.node, pending: undefined, last: run('updated') };
  await expect(status(page)).toContainText(`this node still runs ${RUNNING}`, { timeout: 10_000 });
  await expect(status(page)).toContainText('systemctl restart telltale');
  await expect(status(page)).not.toContainText('Reloading');
  await page.getByTestId('update-close').click();
  c.node = { ...c.node, last: undefined };
  await updateButton(page).click();
  await page.getByTestId('update-confirm').click();
  c.node = { ...c.node, pending: undefined, last: run('refused', { id: 'req-1', error: 'the request is older than the node' }) };
  await expect(status(page)).toContainText('The update service refused the request.', { timeout: 10_000 });
  await expect(page.getByTestId('update-error')).toContainText('the request is older than the node');
});

test('ops_014 a request that waits a minute says the update service has not picked it up; a page opened during the request goes straight to the progress', async ({ page }) => {
  await info(page);
  const requestedAt = new Date(Date.now() - 3 * 60 * 1000).toISOString();
  await node(page, { pending: { id: 'req-7', to: LATEST, by: 'admin', requestedAt } });
  await signIn(page);
  await page.goto(SETTINGS);
  // The page does not open a dialog by itself: the card says how the request goes.
  const dialog = page.getByRole('dialog', { name: 'Update this node' });
  await expect(page.getByTestId('update-card-status')).toContainText('Waiting for the update service to pick up the request.');
  await expect(page.getByTestId('update-card-status')).toContainText('systemctl status telltale-update.path');
  await expect(dialog).toHaveCount(0);
  await page.getByTestId('update-show').click();
  await expect(dialog).toBeVisible();
  await expect(status(page)).toContainText('Waiting for the update service to pick up the request.');
  await expect(page.getByTestId('update-confirm')).toBeDisabled();
  // Closing the dialog leaves the run going, the card says how it is, and the focus goes to the button that brings the dialog back.
  await page.getByTestId('update-close').click();
  await expect(dialog).toHaveCount(0);
  await expect(page.getByTestId('update-card-status')).toContainText('Waiting for the update service');
  await expect(page.getByTestId('update-show')).toBeFocused();
});

test('ops_014 a request the node still holds after the run\'s 16 minutes is not followed: the dry run says why, and shutting the dialog does not bring it back', async ({ page }) => {
  await info(page);
  const c = await node(page, { pending: { id: 'req-2', to: LATEST, by: 'admin', requestedAt: new Date(Date.now() - 20 * 60 * 1000).toISOString() } });
  c.dry = {
    status: 409,
    contentType: 'application/problem+json',
    json: { type: 'about:blank', title: 'Conflict', status: 409, code: 'update_in_progress', detail: 'lab has a request waiting for its update service', hint: 'One at a time: ask again once it is done.' },
  };
  await signIn(page);
  await page.goto(SETTINGS);
  await expect(updateButton(page)).toBeVisible();
  await expect(page.getByTestId('update-card-status')).toHaveCount(0);
  await expect(page.getByRole('dialog')).toHaveCount(0);
  await updateButton(page).click();
  const dialog = page.getByRole('dialog', { name: 'Update this node' });
  await expect(dialog.getByRole('alert')).toContainText('lab has a request waiting for its update service');
  await page.getByTestId('update-close').click();
  await expect(dialog).toHaveCount(0);
  // The node still lists the request, and the page leaves it alone.
  const reads = c.reads;
  await page.waitForTimeout(3_000);
  expect(c.reads, 'the node was not read again').toBe(reads);
  await expect(dialog).toHaveCount(0);
  await expect(page.getByTestId('update-card-status')).toHaveCount(0);
  await expect(updateButton(page)).toBeVisible();
});

test('ops_014 a request refused because another one is with the service follows that one, and Close waits while the request is on its way', async ({ page }) => {
  test.setTimeout(60_000);
  await info(page);
  const c = await node(page);
  c.post = {
    status: 409,
    contentType: 'application/problem+json',
    json: { type: 'about:blank', title: 'Conflict', status: 409, code: 'update_in_progress', detail: 'lab has a request waiting for its update service', hint: 'One at a time: GET on the same path shows it.' },
  };
  let release: () => void = () => undefined;
  c.gate = new Promise<void>((resolve) => (release = resolve));
  await signIn(page);
  await open(page);
  await updateButton(page).click();
  await page.getByTestId('update-confirm').click();
  await expect(status(page)).toContainText('Sending the request…');
  await expect(page.getByTestId('update-close')).toBeDisabled();
  // Another tab's request is with the service by the time the answer comes.
  c.node = { ...c.node, pending: { id: 'req-5', to: LATEST, by: 'admin', requestedAt: new Date().toISOString() } };
  release();
  await expect(status(page)).toContainText('Waiting for the update service to pick up the request.', { timeout: 10_000 });
  await expect(page.getByRole('dialog', { name: 'Update this node' }).getByRole('alert')).toHaveCount(0);
  c.node = { ...c.node, pending: undefined, last: run('installing', { id: 'req-5' }) };
  await expect(status(page)).toContainText(`Installing ${LATEST}.`, { timeout: 10_000 });
  expect(c.posts).toHaveLength(1);
});

test('ops_014 a page opened while the service is installing goes straight to the progress and ends with the result', async ({ page }) => {
  test.setTimeout(60_000);
  await info(page);
  const c = await node(page, { last: run('installing', { id: 'req-8' }) });
  await signIn(page);
  await page.goto(SETTINGS);
  await expect(page.getByRole('dialog')).toHaveCount(0);
  await expect(page.getByTestId('update-card-status')).toContainText(`Installing ${LATEST}.`);
  await page.getByTestId('update-show').click();
  await expect(page.getByRole('dialog', { name: 'Update this node' })).toBeVisible();
  await expect(status(page)).toContainText(`Installing ${LATEST}.`);
  c.node = { ...c.node, last: run('rolled_back', { id: 'req-8', error: 'not ready' }) };
  await expect(status(page)).toContainText('put the previous build back', { timeout: 10_000 });
  // A run that said `installing` more than 16 minutes ago is no run under way: the button is offered again.
  await page.getByTestId('update-close').click();
  c.node = { ...c.node, last: run('installing', { id: 'req-3', at: new Date(Date.now() - 20 * 60 * 1000).toISOString() }) };
  await page.reload();
  await expect(updateButton(page)).toBeVisible();
  await expect(page.getByRole('dialog')).toHaveCount(0);
});

test('ops_014 after five minutes without an answer the page says the node may be rolling back on its own', async ({ page }) => {
  test.setTimeout(60_000);
  await page.clock.install();
  await info(page);
  const c = await node(page);
  await signIn(page);
  await open(page);
  await updateButton(page).click();
  await page.getByTestId('update-confirm').click();
  c.failReads = 100_000;
  await expect(status(page)).toContainText('The node is restarting.', { timeout: 10_000 });
  await expect(status(page)).not.toContainText('rolling the update back');
  await page.clock.fastForward('06:00');
  await expect(status(page)).toContainText('It may be rolling the update back on its own: do not power-cycle it.', { timeout: 10_000 });
  // The node comes back: the run's result replaces the warning.
  c.failReads = 0;
  c.node = { ...c.node, pending: undefined, last: run('rolled_back', { error: 'the new build did not answer ready' }) };
  await page.clock.fastForward('00:04');
  await expect(status(page)).toContainText('put the previous build back', { timeout: 10_000 });
});

test('ops_004 an up-to-date stable build links to the notes of the running version; an edge or dev build, or a check without notes, shows no link', async ({ page }) => {
  const NOTES = 'https://github.com/paimonsoror/telltaledns/releases/tag/v0.12.0';
  let channel = 'stable';
  let notesUrl: string | null = NOTES;
  await page.route('**/api/v1/system/info', async (r) => {
    const res = await r.fetch();
    const j = await res.json();
    return r.fulfill({
      response: res,
      json: {
        ...j,
        version: RUNNING,
        build: { ...j.build, install: 'native', channel, version: RUNNING },
        cluster: null,
        update: { checkedUnixSeconds: Math.floor(Date.now() / 1000) - 600, error: null, how: '', latest: RUNNING, latestCommit: 'abc1234', latestDate: '2026-12-15', notesUrl, state: 'up_to_date' },
      },
    });
  });
  await signIn(page);
  await open(page);
  const card = page.getByTestId('updates');
  await expect(card.getByText('Up to date')).toBeVisible();
  const link = card.getByRole('link', { name: "What's new" });
  await expect(link).toBeVisible();
  await expect(link).toHaveAttribute('href', NOTES);
  await expect(link).toHaveAttribute('target', '_blank');
  await expect(link).toHaveAttribute('rel', 'noreferrer');

  for (const [ch, url] of [['edge', NOTES], ['dev', NOTES], ['stable', null]] as const) {
    channel = ch;
    notesUrl = url;
    await page.reload();
    await expect(card.getByText('Up to date')).toBeVisible();
    await expect(card.getByRole('link', { name: "What's new" })).toHaveCount(0);
  }
});
