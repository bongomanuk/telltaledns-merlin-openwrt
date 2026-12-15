// REQ: UPS-004 (ADR-281, T54.3) — the "Suggested upstreams" tab of the Upstream servers card, in the browser with the API answered by
// the test (as list-presets.spec.ts does): what each role sees, the preview of a choice against what is stored, and the calls a save
// makes (each upstream, then the group, every one with `If-Match`). The catalog is the test's own: nothing here counts its sets or
// providers.
import { expect, test, type Locator, type Page } from '@playwright/test';
import { failOnPageErrors } from './page-errors';

failOnPageErrors(test);

type Def = Record<string, unknown>;
type Put = { path: string; ifMatch: string | undefined; body: unknown };

const CATALOG = {
  sets: [
    {
      id: 'alpha-beta-tls', title: 'Alpha and Beta (over TLS)', installerChoice: 1, strategy: 'fastest',
      entries: [
        { name: 'alpha', url: 'tls://192.0.2.1:853', tls_server_name: 'alpha.example' },
        { name: 'beta', url: 'tls://192.0.2.2:853', tls_server_name: 'beta.example' },
      ],
    },
    { id: 'gamma-plain', title: 'Gamma alone (plain)', installerChoice: 2, strategy: 'failover', entries: [{ name: 'gamma', url: 'udp://192.0.2.3' }] },
  ],
  providers: [
    {
      id: 'delta', name: 'Delta DNS', homepage: 'https://delta.example/', filtering: 'none', dnssec: true, ecs: false,
      protocols: [
        { protocol: 'tls', entries: [{ name: 'delta-tls-1', url: 'tls://192.0.2.4', tls_server_name: 'delta.example' }] },
        { protocol: 'https', entries: [{ name: 'delta-https-1', url: 'https://delta.example/dns-query' }] },
        { protocol: 'udp', entries: [{ name: 'delta-udp-1', url: 'udp://192.0.2.4' }] },
      ],
    },
    {
      id: 'epsilon', name: 'Epsilon Resolver', homepage: 'https://epsilon.example/', filtering: 'none', dnssec: false, ecs: false,
      protocols: [{ protocol: 'udp', entries: [{ name: 'epsilon-udp-1', url: 'udp://192.0.2.5' }, { name: 'epsilon-udp-2', url: 'udp://192.0.2.6' }] }],
    },
  ],
};

/** What the API holds, and what the page asked of it. */
type World = {
  role: 'viewer' | 'operator';
  authority: 'api' | 'gitops';
  version: number;
  upstreams: Record<string, Def>;
  groups: Record<string, Def>;
  puts: Put[];
  /** Reads of `/upstreams` and of `/stats/latency`: the page's own poll asks for both at once, a reload after a save asks only for the first. */
  upstreamReads: number;
  latencyReads: number;
  /** An upstream or group whose save is refused (422). */
  refuse: string | null;
  /** The writes and the reads of the group, in the order they were made ("PUT /upstreams/alpha", "GET group"). */
  log: string[];
  /** A write (by its path) that is answered with this instead of being stored, or with `'network'`: the connection fails. */
  fail: Record<string, ReturnType<typeof problem> | 'network'>;
  /** A write (by its path) that waits for `open` before it is answered: a save that is still running. */
  gate: { path: string; open: Promise<void> } | null;
  /** The read of `/cluster` (the configuration source) waits for this before it is answered. */
  clusterGate: Promise<void> | null;
};
const world = (o: Partial<World> = {}): World => ({
  role: 'operator', authority: 'api', version: 7, upstreams: {}, groups: { default: { members: ['a', 'b'], strategy: 'failover' } }, puts: [], upstreamReads: 0, latencyReads: 0,
  refuse: null, log: [], fail: {}, gate: null, clusterGate: null, ...o,
});

const problem = (status: number, code: string, detail: string, hint?: string) => ({ status, json: { type: 'about:blank', title: detail, status, code, detail, ...(hint ? { hint } : {}) } });
/** What the server says when the configuration moved (the text of its 412), hint included: the page leaves the hint out. */
const HINT = 'Re-read the clients (GET /api/v1/clients returns the version as ETag) and retry with If-Match.';

async function serve(page: Page, w: World) {
  await page.route('**/api/v1/**', async (route) => {
    const req = route.request();
    const path = new URL(req.url()).pathname.slice('/api/v1'.length);
    const kind = new URL(req.url()).searchParams.get('kind');
    if (path === '/auth/status') {
      return route.fulfill({ json: { user: { username: 'someone', role: w.role }, authenticated: true, setupRequired: false, oidc: [], csrfToken: 'test' } });
    }
    if (path === '/cluster') {
      if (w.clusterGate) await w.clusterGate;
      return route.fulfill({ json: { authority: w.authority } });
    }
    if (path === '/presets/upstreams') return route.fulfill({ json: CATALOG });
    // Any read that carries the version as its ETag.
    if (path === '/rules') return route.fulfill({ json: { items: [] }, headers: { etag: `"${w.version}"` } });
    if (path === '/config/entries') {
      if (kind === 'upstream_group') w.log.push('GET group');
      const of = kind === 'upstream' ? w.upstreams : kind === 'upstream_group' ? w.groups : {};
      return route.fulfill({ json: { items: Object.entries(of).map(([name, definition]) => ({ kind, name, source: 'added', definition })) } });
    }
    if (path === '/upstreams' && req.method() === 'GET') {
      w.upstreamReads++;
      return route.fulfill({ json: { items: [] } });
    }
    if (path === '/stats/latency') w.latencyReads++;
    const put = /^\/(upstreams|upstream-groups)\/([^/]+)$/.exec(path);
    if (put && req.method() === 'PUT') {
      const name = decodeURIComponent(put[2]);
      const ifMatch = req.headers()['if-match'];
      w.puts.push({ path, ifMatch, body: req.postDataJSON() });
      w.log.push(`PUT ${path}`);
      if (w.gate?.path === path) await w.gate.open;
      const failure = w.fail[path];
      if (failure === 'network') return route.abort('failed');
      if (failure) return route.fulfill(failure);
      // What the server does: a write on a version that is not the current one is refused and stores nothing.
      if (ifMatch !== `"${w.version}"`) return route.fulfill(problem(412, 'version_conflict', `the configuration is now at version ${w.version}`, HINT));
      if (name === w.refuse) return route.fulfill(problem(422, 'invalid_config', `${name}: the address is refused`));
      (put[1] === 'upstreams' ? w.upstreams : w.groups)[name] = req.postDataJSON();
      w.version++;
      return route.fulfill({ json: { applied: true, configVersion: w.version, warnings: [] } });
    }
    return route.fulfill({ json: { items: [] } });
  });
}

async function openTab(page: Page): Promise<Locator> {
  await page.goto('/#/upstreams');
  const editor = page.getByTestId('editor-upstream');
  await editor.getByTestId('tab-suggested').click();
  const panel = editor.getByTestId('tabpanel-suggested');
  await expect(panel.getByTestId('suggested-set').first()).toBeVisible();
  return panel;
}

const GIT_NOTE = "This cluster's configuration comes from Git, so nothing is added from this tab. To use one of these, add it to the configuration in your Git repository.";
const openProviders = async (panel: Locator) => {
  const toggle = panel.getByTestId('suggested-providers-toggle');
  if ((await toggle.getAttribute('aria-expanded')) !== 'true') await toggle.click();
};
const choose = async (panel: Locator, card: 'suggested-set' | 'suggested-provider', text: string) => {
  if (card === 'suggested-provider') await openProviders(panel);
  await panel.getByTestId(card).filter({ hasText: text }).getByRole('button', { name: 'Choose', exact: true }).click();
};
const row = (page: Page, name: string) => page.getByTestId('suggested-row').filter({ has: page.locator('strong', { hasText: new RegExp(`^${name}$`) }) });
const addButton = (page: Page) => page.getByTestId('suggested-save');

for (const scenario of ['viewer', 'gitops'] as const) {
  test(`ups_004 suggested upstreams: ${scenario} sees the choices and no buttons`, async ({ page }) => {
    // Both on a cluster whose configuration comes from Git: the viewer's reason for no button is the role, so only the operator is told about Git.
    await serve(page, world(scenario === 'viewer' ? { role: 'viewer', authority: 'gitops' } : { authority: 'gitops' }));
    const panel = await openTab(page);
    // An operator under Git is told why there is no button; a viewer is not (the role is the reason).
    const note = panel.getByTestId('suggested-git-note');
    if (scenario === 'gitops') {
      await expect(note).toBeVisible();
      await expect(note).toHaveAttribute('role', 'note');
      await expect(note).toHaveText(GIT_NOTE);
    }
    await expect(panel.getByTestId('suggested-set')).toHaveCount(CATALOG.sets.length);
    await expect(panel.getByText('Alpha and Beta (over TLS)', { exact: true })).toBeVisible();
    await expect(panel.getByTestId('suggested-own')).toContainText('Your own server');
    // Individual providers start collapsed in Simple mode and expand on click.
    await expect(panel.getByTestId('suggested-provider')).toHaveCount(0);
    await openProviders(panel);
    await expect(panel.getByTestId('suggested-provider')).toHaveCount(CATALOG.providers.length);
    await expect(panel.getByText('Delta DNS', { exact: true })).toBeVisible();
    await expect(panel.getByRole('button', { name: 'Choose', exact: true })).toHaveCount(0);
    await expect(panel.getByRole('button', { name: 'Add', exact: true })).toHaveCount(0);
    if (scenario === 'viewer') await expect(note).toHaveCount(0);
  });
}

test('ups_004 the note about Git is drawn only once the configuration source is known to be Git', async ({ page }) => {
  let release!: () => void;
  const w = world({ authority: 'gitops', clusterGate: new Promise<void>((r) => (release = r)) });
  await serve(page, w);
  await page.goto('/#/upstreams');
  const editor = page.getByTestId('editor-upstream');
  // The request for the configuration source is made when the tab opens: wait for it, so the absence below is checked while it is unanswered.
  const asked = page.waitForRequest((r) => new URL(r.url()).pathname === '/api/v1/cluster');
  await editor.getByTestId('tab-suggested').click();
  const panel = editor.getByTestId('tabpanel-suggested');
  // The catalog is there and the configuration source is asked for but not answered yet: neither the note nor a button is drawn.
  await expect(panel.getByTestId('suggested-set').first()).toBeVisible();
  await asked;
  await expect(panel.getByTestId('suggested-git-note')).toHaveCount(0);
  await expect(panel.getByRole('button', { name: 'Choose', exact: true })).toHaveCount(0);
  release();
  await expect(panel.getByTestId('suggested-git-note')).toBeVisible();
  await expect(panel.getByRole('button', { name: 'Choose', exact: true })).toHaveCount(0);
});

test('ups_004 choosing a set previews its exact entries and the group, and saving calls each upstream then the group with If-Match', async ({ page }) => {
  const w = world({ groups: { default: { members: ['a', 'b'], strategy: 'failover', backup: ['keep'], parallel_fanout: 3, node_only: false } } });
  await serve(page, w);
  const panel = await openTab(page);
  // An operator on a cluster whose configuration is not from Git gets the buttons (so the source is known) and no note.
  await expect(panel.getByRole('button', { name: 'Choose', exact: true }).first()).toBeVisible();
  await expect(panel.getByTestId('suggested-git-note')).toHaveCount(0);
  await choose(panel, 'suggested-set', 'Alpha and Beta');
  const dialog = page.getByRole('dialog', { name: 'Alpha and Beta (over TLS)' });
  await expect(dialog).toBeVisible();
  // The exact entries, as the catalog gives them, and the group as it would be.
  await expect(page.getByTestId('suggested-row')).toHaveCount(2);
  await expect(row(page, 'alpha')).toContainText('tls://192.0.2.1:853');
  await expect(row(page, 'alpha')).toContainText('alpha.example');
  await expect(row(page, 'alpha').getByTestId('suggested-chip')).toHaveText('New');
  await expect(row(page, 'beta').getByTestId('suggested-chip')).toHaveText('New');
  await expect(dialog.getByRole('radio', { name: 'Add to the members of default' })).toBeChecked();
  await expect(page.getByTestId('suggested-group')).toHaveText('default failover: a, b, alpha, beta');
  await expect(dialog.getByRole('group', { name: 'Use them in' })).toBeVisible();
  expect(w.puts).toEqual([]);

  // The page's own poll asks for `/upstreams` and `/stats/latency` together every 10 s; only `reload()` after a save asks for the first alone.
  const reloads = () => w.upstreamReads - w.latencyReads;
  const before = reloads();
  w.log.length = 0;
  await addButton(page).click();
  await expect(page.getByTestId('suggested-saved')).toHaveText('Saved: alpha, beta, the group default.');
  // Each call is made on the version the answer before it gave; the group keeps its other keys, and no name travels in a body.
  expect(w.puts).toEqual([
    { path: '/upstreams/alpha', ifMatch: '"7"', body: { url: 'tls://192.0.2.1:853', tls_server_name: 'alpha.example' } },
    { path: '/upstreams/beta', ifMatch: '"8"', body: { url: 'tls://192.0.2.2:853', tls_server_name: 'beta.example' } },
    { path: '/upstream-groups/default', ifMatch: '"9"', body: { members: ['a', 'b', 'alpha', 'beta'], strategy: 'failover', backup: ['keep'], parallel_fanout: 3, node_only: false } },
  ]);
  // The group is read again after the upstreams and before it is written.
  expect(w.log.slice(0, 4)).toEqual(['PUT /upstreams/alpha', 'PUT /upstreams/beta', 'GET group', 'PUT /upstream-groups/default']);
  // The page reads its servers again (not the poll: that one reads the latency too), the preview now reads from what is stored, and there is nothing left to add.
  await expect.poll(reloads).toBeGreaterThan(before);
  await expect(row(page, 'alpha').getByTestId('suggested-chip')).toHaveText('Already there');
  await expect(addButton(page)).toBeDisabled();
  await page.keyboard.press('Escape');
  await expect(page.getByRole('dialog')).toHaveCount(0);
});

test('ups_004 a failure after the first upstream names what was saved, and adding again sends only the rest', async ({ page }) => {
  const w = world({ refuse: 'beta' });
  await serve(page, w);
  const panel = await openTab(page);
  await choose(panel, 'suggested-set', 'Alpha and Beta');
  await addButton(page).click();
  await expect(page.getByTestId('suggested-partial')).toHaveText('Saved: alpha. Not saved: beta, the group default.');
  await expect(page.getByRole('alert')).toContainText('beta: the address is refused');
  expect(w.puts.map((p) => p.path)).toEqual(['/upstreams/alpha', '/upstreams/beta']);
  // Nothing was rolled back, and nothing was written on the group.
  expect(Object.keys(w.upstreams)).toEqual(['alpha']);
  expect(w.groups.default.members).toEqual(['a', 'b']);
  // Read again, the saved one is already there; the other is still to add.
  await expect(row(page, 'alpha').getByTestId('suggested-chip')).toHaveText('Already there');
  await expect(row(page, 'beta').getByTestId('suggested-chip')).toHaveText('New');
  w.refuse = null;
  w.puts.length = 0;
  await addButton(page).click();
  await expect(page.getByTestId('suggested-saved')).toHaveText('Saved: beta, the group default.');
  expect(w.puts.map((p) => `${p.path} ${p.ifMatch}`)).toEqual(['/upstreams/beta "8"', '/upstream-groups/default "9"']);
  expect(w.groups.default.members).toEqual(['a', 'b', 'alpha', 'beta']);
});

test('ups_004 a configuration that moved since the preview is refused on the first write and nothing is stored', async ({ page }) => {
  const w = world();
  await serve(page, w);
  const panel = await openTab(page);
  await choose(panel, 'suggested-set', 'Alpha and Beta');
  await expect(row(page, 'alpha')).toBeVisible();
  w.version = 12;
  await addButton(page).click();
  await expect(page.getByTestId('suggested-partial')).toHaveText('Not saved: alpha, beta, the group default.');
  await expect(page.getByRole('alert')).toContainText('the configuration is now at version 12');
  // The server's hint (written for a program: "retry with If-Match") is not shown: the page says what was not saved and has read the preview again.
  await expect(page.getByRole('alert')).not.toContainText('If-Match');
  await expect(page.getByRole('alert')).not.toContainText('Re-read the clients');
  await expect(page.locator('body')).not.toContainText(HINT);
  expect(w.puts).toEqual([{ path: '/upstreams/alpha', ifMatch: '"7"', body: { url: 'tls://192.0.2.1:853', tls_server_name: 'alpha.example' } }]);
  expect(w.upstreams).toEqual({});
  // The preview was read again, so the next try is made on the version now current.
  w.puts.length = 0;
  await addButton(page).click();
  await expect(page.getByTestId('suggested-saved')).toHaveText('Saved: alpha, beta, the group default.');
  expect(w.puts.map((p) => p.ifMatch)).toEqual(['"12"', '"13"', '"14"']);
});

test('ups_004 a server that is already there, under any name and with its default port written or not, is left alone', async ({ page }) => {
  // `main-one` is alpha's address without the port and with the TLS name in capitals; `gamma` is stored with the port written.
  const w = world({
    upstreams: {
      'main-one': { url: 'tls://192.0.2.1', tls_server_name: 'ALPHA.example' },
      beta: { url: 'tls://192.0.2.2:853', tls_server_name: 'beta.example' },
      gamma: { url: 'udp://192.0.2.3:53' },
      // Alpha's address with another TLS name: not the same server (the group takes `main-one`, which is).
      other: { url: 'tls://192.0.2.1', tls_server_name: 'other.example' },
    },
  });
  await serve(page, w);
  const panel = await openTab(page);
  await choose(panel, 'suggested-set', 'Alpha and Beta');
  await expect(row(page, 'main-one').getByTestId('suggested-chip')).toHaveText('Already there');
  await expect(row(page, 'beta').getByTestId('suggested-chip')).toHaveText('Already there');
  // The group takes the name that is stored, and only the group is written.
  await expect(page.getByTestId('suggested-group')).toHaveText('default failover: a, b, main-one, beta');
  await addButton(page).click();
  await expect(page.getByTestId('suggested-saved')).toHaveText('Saved: the group default.');
  expect(w.puts.map((p) => `${p.path} ${p.ifMatch}`)).toEqual(['/upstream-groups/default "7"']);
  expect(w.groups.default.members).toEqual(['a', 'b', 'main-one', 'beta']);
  await page.keyboard.press('Escape');
  await choose(panel, 'suggested-set', 'Gamma alone');
  await expect(row(page, 'gamma').getByTestId('suggested-chip')).toHaveText('Already there');
});

test('ups_004 a server of the same name with another address is shown as changed, old and new, and saving replaces it', async ({ page }) => {
  const w = world({ upstreams: { alpha: { url: 'tls://198.51.100.1', tls_server_name: 'old.example' } } });
  await serve(page, w);
  const panel = await openTab(page);
  await choose(panel, 'suggested-set', 'Alpha and Beta');
  await expect(row(page, 'alpha').getByTestId('suggested-chip')).toHaveText('Changes alpha');
  await expect(row(page, 'alpha').getByTestId('suggested-old')).toHaveText('tls://198.51.100.1 (old.example)');
  await expect(row(page, 'alpha')).toContainText('tls://192.0.2.1:853');
  await expect(row(page, 'beta').getByTestId('suggested-chip')).toHaveText('New');
  await expect(addButton(page)).toHaveText('Save changes');
  await addButton(page).click();
  await expect(page.getByTestId('suggested-saved')).toHaveText('Saved: alpha, beta, the group default.');
  expect(w.upstreams.alpha).toEqual({ url: 'tls://192.0.2.1:853', tls_server_name: 'alpha.example' });
});

test('ups_004 a parallel group that would have too few members, and a backup that would be a member, block Add and say why', async ({ page }) => {
  const w = world({ groups: { default: { members: ['a', 'b'], strategy: 'parallel', parallel_fanout: 3, backup: ['alpha'] } } });
  await serve(page, w);
  const panel = await openTab(page);
  // Gamma alone replaces the two members: one member is fewer than the fanout of 3.
  await choose(panel, 'suggested-set', 'Gamma alone');
  const dialog = page.getByRole('dialog');
  await dialog.getByRole('radio', { name: 'Replace the members of default' }).check();
  await expect(page.getByTestId('suggested-blocked')).toHaveText('Group default (parallel): members needed 3, left 1.');
  await expect(addButton(page)).toBeDisabled();
  // Added to the two members it is enough.
  await dialog.getByRole('radio', { name: 'Add to the members of default' }).check();
  await expect(page.getByTestId('suggested-blocked')).toHaveCount(0);
  await expect(addButton(page)).toBeEnabled();
  await page.keyboard.press('Escape');
  // Alpha is a backup of the group, so it cannot be a member too; with no group the servers can still be saved.
  await choose(panel, 'suggested-set', 'Alpha and Beta');
  await expect(page.getByTestId('suggested-blocked')).toHaveText('A backup of the group default cannot also be a member: alpha.');
  await expect(addButton(page)).toBeDisabled();
  await dialog.getByRole('radio', { name: 'No group' }).check();
  await expect(page.getByTestId('suggested-blocked')).toHaveCount(0);
  await expect(page.getByTestId('suggested-group')).toHaveCount(0);
  await addButton(page).click();
  await expect(page.getByTestId('suggested-saved')).toHaveText('Saved: alpha, beta.');
  expect(w.puts.map((p) => p.path)).toEqual(['/upstreams/alpha', '/upstreams/beta']);
  expect(w.groups.default.members).toEqual(['a', 'b']);
});

test('ups_004 with no default group the choice is to create it, with the strategy of the set', async ({ page }) => {
  const w = world({ groups: {} });
  await serve(page, w);
  const panel = await openTab(page);
  await choose(panel, 'suggested-set', 'Alpha and Beta');
  const dialog = page.getByRole('dialog');
  await expect(dialog.getByRole('radio', { name: 'Create the group default' })).toBeChecked();
  await expect(dialog.getByRole('radio', { name: /Add to the members/ })).toHaveCount(0);
  await expect(page.getByTestId('suggested-group')).toHaveText('default fastest: alpha, beta');
  await addButton(page).click();
  await expect(page.getByTestId('suggested-saved')).toHaveText('Saved: alpha, beta, the group default.');
  expect(w.puts.at(-1)).toEqual({ path: '/upstream-groups/default', ifMatch: '"9"', body: { members: ['alpha', 'beta'], strategy: 'fastest' } });
  // The group is there now: the same choice reads as adding to it.
  await expect(dialog.getByRole('radio', { name: 'Add to the members of default' })).toBeChecked();
});

test('ups_004 a provider offers the protocols it has, encrypted first, and plain DNS says it is not encrypted', async ({ page }) => {
  const w = world();
  await serve(page, w);
  const panel = await openTab(page);
  await choose(panel, 'suggested-provider', 'Delta DNS');
  const dialog = page.getByRole('dialog', { name: 'Delta DNS' });
  await expect(dialog.getByRole('radio', { name: 'DNS over TLS' })).toBeChecked();
  await expect(dialog.getByRole('radio', { name: 'DNS over HTTPS' })).toBeVisible();
  await expect(row(page, 'delta-tls-1')).toContainText('tls://192.0.2.4');
  await dialog.getByRole('radio', { name: 'Plain DNS (not encrypted)' }).check();
  await expect(page.getByTestId('suggested-row')).toHaveCount(1);
  await expect(row(page, 'delta-udp-1')).toContainText('udp://192.0.2.4');
  await expect(page.getByTestId('suggested-group')).toHaveText('default failover: a, b, delta-udp-1');
  await page.keyboard.press('Escape');
  // A provider with plain DNS alone starts there.
  await choose(panel, 'suggested-provider', 'Epsilon Resolver');
  const epsilon = page.getByRole('dialog', { name: 'Epsilon Resolver' });
  await expect(epsilon.getByRole('radio', { name: 'Plain DNS (not encrypted)' })).toBeChecked();
  await expect(page.getByTestId('suggested-row')).toHaveCount(2);
  await epsilon.getByRole('radio', { name: 'No group' }).check();
  await addButton(page).click();
  await expect(page.getByTestId('suggested-saved')).toHaveText('Saved: epsilon-udp-1, epsilon-udp-2.');
});

test('ups_004 the same address with another TLS name is not the same server: the set reads New and the stored server is left alone', async ({ page }) => {
  const w = world({ upstreams: { other: { url: 'tls://192.0.2.1', tls_server_name: 'other.example' } } });
  await serve(page, w);
  const panel = await openTab(page);
  await choose(panel, 'suggested-set', 'Alpha and Beta');
  await expect(row(page, 'alpha').getByTestId('suggested-chip')).toHaveText('New');
  await expect(row(page, 'beta').getByTestId('suggested-chip')).toHaveText('New');
  await expect(page.getByTestId('suggested-group')).toHaveText('default failover: a, b, alpha, beta');
  await addButton(page).click();
  await expect(page.getByTestId('suggested-saved')).toHaveText('Saved: alpha, beta, the group default.');
  expect(w.upstreams.other).toEqual({ url: 'tls://192.0.2.1', tls_server_name: 'other.example' });
  expect(w.upstreams.alpha).toEqual({ url: 'tls://192.0.2.1:853', tls_server_name: 'alpha.example' });
});

test('ups_004 a failure on the group names the servers that were saved and the group as not saved, and adding again writes the group', async ({ page }) => {
  const w = world({ refuse: 'default' });
  await serve(page, w);
  const panel = await openTab(page);
  await choose(panel, 'suggested-set', 'Alpha and Beta');
  await addButton(page).click();
  await expect(page.getByTestId('suggested-partial')).toHaveText('Saved: alpha, beta. Not saved: the group default.');
  await expect(page.getByRole('alert')).toContainText('default: the address is refused');
  expect(w.puts.map((p) => p.path)).toEqual(['/upstreams/alpha', '/upstreams/beta', '/upstream-groups/default']);
  expect(Object.keys(w.upstreams)).toEqual(['alpha', 'beta']);
  expect(w.groups.default.members).toEqual(['a', 'b']);
  // Both servers are stored now, so only the group is left to write, and it is written on the version the preview was read at.
  await expect(row(page, 'alpha').getByTestId('suggested-chip')).toHaveText('Already there');
  await expect(row(page, 'beta').getByTestId('suggested-chip')).toHaveText('Already there');
  await expect(addButton(page)).toBeEnabled();
  w.refuse = null;
  w.puts.length = 0;
  await addButton(page).click();
  await expect(page.getByTestId('suggested-saved')).toHaveText('Saved: the group default.');
  expect(w.puts.map((p) => `${p.path} ${p.ifMatch}`)).toEqual(['/upstream-groups/default "9"']);
  expect(w.groups.default.members).toEqual(['a', 'b', 'alpha', 'beta']);
});

test('ups_004 a save that is running is not interrupted: Escape, the backdrop and Close leave the drawer open, the choices are locked and the group is still written', async ({ page }) => {
  let release!: () => void;
  const w = world({ gate: { path: '/upstreams/alpha', open: new Promise<void>((r) => (release = r)) } });
  await serve(page, w);
  const panel = await openTab(page);
  await choose(panel, 'suggested-set', 'Alpha and Beta');
  const dialog = page.getByRole('dialog', { name: 'Alpha and Beta (over TLS)' });
  await expect(row(page, 'alpha')).toBeVisible();
  await addButton(page).click();
  // The first call is on its way and not answered.
  await expect.poll(() => w.log).toContain('PUT /upstreams/alpha');
  await expect(dialog.getByRole('radio', { name: 'Replace the members of default' })).toBeDisabled();
  await expect(dialog.getByRole('radio', { name: 'No group' })).toBeDisabled();
  await page.keyboard.press('Escape');
  await page.locator('.backdrop').click({ position: { x: 10, y: 10 } });
  await dialog.getByRole('button', { name: 'Close' }).click();
  await expect(dialog).toBeVisible();
  release();
  await expect(page.getByTestId('suggested-saved')).toHaveText('Saved: alpha, beta, the group default.');
  // The group was written, with the members the save was started for.
  expect(w.groups.default.members).toEqual(['a', 'b', 'alpha', 'beta']);
  expect(w.puts.map((p) => p.path)).toEqual(['/upstreams/alpha', '/upstreams/beta', '/upstream-groups/default']);
  // Once it is done the choices are free again and the drawer closes as usual.
  await expect(dialog.getByRole('radio', { name: 'No group' })).toBeEnabled();
  await page.keyboard.press('Escape');
  await expect(page.getByRole('dialog')).toHaveCount(0);
});

for (const how of ['a double click', 'two clicks in one task'] as const) {
  test(`ups_004 pressing Add twice (${how}) sends each call once`, async ({ page }) => {
    let release!: () => void;
    const w = world({ gate: { path: '/upstreams/alpha', open: new Promise<void>((r) => (release = r)) } });
    await serve(page, w);
    const panel = await openTab(page);
    await choose(panel, 'suggested-set', 'Alpha and Beta');
    await expect(row(page, 'alpha')).toBeVisible();
    if (how === 'a double click') await addButton(page).dblclick();
    // Both clicks are made before the page has drawn that it is busy: only the guard in the save stops the second.
    else await addButton(page).evaluate((b: HTMLButtonElement) => { b.click(); b.click(); });
    await expect.poll(() => w.log).toContain('PUT /upstreams/alpha');
    release();
    await expect(page.getByTestId('suggested-saved')).toHaveText('Saved: alpha, beta, the group default.');
    expect(w.puts.map((p) => p.path)).toEqual(['/upstreams/alpha', '/upstreams/beta', '/upstream-groups/default']);
  });
}

test('ups_004 a write that is refused (403) or does not reach the server says so, and the preview stays usable', async ({ page }) => {
  const w = world({ fail: { '/upstreams/alpha': problem(403, 'forbidden', 'this account may not change the configuration') } });
  await serve(page, w);
  const panel = await openTab(page);
  await choose(panel, 'suggested-set', 'Alpha and Beta');
  await addButton(page).click();
  await expect(page.getByRole('alert')).toContainText('this account may not change the configuration');
  await expect(page.getByTestId('suggested-partial')).toHaveText('Not saved: alpha, beta, the group default.');
  expect(w.upstreams).toEqual({});
  // The preview is still there and Add works again.
  await expect(page.getByTestId('suggested-row')).toHaveCount(2);
  await expect(addButton(page)).toBeEnabled();
  // The connection fails: the failure text of the page, and the same state.
  w.fail = { '/upstreams/alpha': 'network' };
  await addButton(page).click();
  await expect(page.getByRole('alert')).toContainText('cannot reach the server');
  await expect(page.getByRole('alert')).not.toContainText('this account may not');
  await expect(page.getByTestId('suggested-partial')).toHaveText('Not saved: alpha, beta, the group default.');
  await expect(page.getByTestId('suggested-row')).toHaveCount(2);
  await expect(addButton(page)).toBeEnabled();
  // And the same save goes through once the server answers.
  w.fail = {};
  await addButton(page).click();
  await expect(page.getByTestId('suggested-saved')).toHaveText('Saved: alpha, beta, the group default.');
  await expect(page.getByRole('alert')).toHaveCount(0);
});

test('ups_004 replacing the members writes the set alone into the group, keeps the group\'s other keys, and the Configured tab shows what was saved', async ({ page }) => {
  const w = world({ groups: { default: { members: ['a', 'b'], strategy: 'fastest', backup: ['keep'], parallel_fanout: 3, node_only: true } } });
  await serve(page, w);
  const panel = await openTab(page);
  const editor = page.getByTestId('editor-upstream');
  await choose(panel, 'suggested-set', 'Alpha and Beta');
  await page.getByRole('dialog').getByRole('radio', { name: 'Replace the members of default' }).check();
  await expect(page.getByTestId('suggested-group')).toHaveText('default fastest: alpha, beta');
  await expect(page.getByTestId('suggested-removed')).toHaveText('Removes from default: a, b');
  await expect(addButton(page)).toHaveText('Replace in default');
  await addButton(page).click();
  await expect(page.getByTestId('suggested-saved')).toHaveText('Saved: alpha, beta, the group default.');
  expect(w.puts.at(-1)).toEqual({
    path: '/upstream-groups/default', ifMatch: '"9"',
    body: { members: ['alpha', 'beta'], strategy: 'fastest', backup: ['keep'], parallel_fanout: 3, node_only: true },
  });
  // The editors read their lists again after the save (their `revision` moved): the Configured tab holds the new rows, and so does the group's card.
  await page.keyboard.press('Escape');
  await editor.getByTestId('tab-configured').click();
  await expect(editor.getByTestId('entry-row')).toHaveCount(2);
  await expect(editor.getByTestId('entry-row').filter({ hasText: 'alpha' })).toBeVisible();
  await expect(editor.getByTestId('entry-row').filter({ hasText: 'beta' })).toBeVisible();
  await expect(page.getByTestId('editor-upstream_group').getByTestId('entry-row')).toContainText('fastest: alpha, beta');
});

test('ups_004 a changed server says its other settings are replaced too when it has any; one with only an address, a TLS name and bootstrap servers, or with the defaults the server writes, does not', async ({ page }) => {
  const w = world({
    upstreams: {
      alpha: { url: 'tls://198.51.100.1', tls_server_name: 'old.example', timeout_ms: 900, proxy: 'socks5://10.0.0.9:1080' },
      beta: { url: 'tls://198.51.100.2', tls_server_name: 'old-b.example', bootstrap: ['192.0.2.53'] },
      // What the server writes for a server nobody gave a setting: its defaults.
      gamma: { url: 'udp://198.51.100.3', weight: 1, timeout_ms: 400, http_version: 'auto', pool_size: 4, idle_timeout_ms: 30000, tls_insecure_skip_verify: false },
    },
  });
  await serve(page, w);
  const panel = await openTab(page);
  await choose(panel, 'suggested-set', 'Alpha and Beta');
  await expect(row(page, 'alpha').getByTestId('suggested-chip')).toHaveText('Changes alpha');
  await expect(row(page, 'beta').getByTestId('suggested-chip')).toHaveText('Changes beta');
  await expect(row(page, 'alpha').getByTestId('suggested-replaces')).toHaveText('Its other settings, such as the timeout or the proxy, are replaced too.');
  await expect(row(page, 'beta').getByTestId('suggested-replaces')).toHaveCount(0);
  // The old address is marked as deleted text and the new one as inserted text, which is what a screen reader announces.
  await expect(row(page, 'alpha').locator('del')).toHaveText('tls://198.51.100.1 (old.example)');
  await expect(row(page, 'alpha').locator('ins')).toContainText('tls://192.0.2.1:853');
  await expect(row(page, 'alpha').locator('ins')).toContainText('alpha.example');
  // The page lists the rows as a list, and a set's title is English text on a page of any language.
  await expect(page.getByTestId('suggested-preview')).toHaveAttribute('role', 'list');
  await expect(page.getByRole('dialog').getByRole('heading', { name: 'Alpha and Beta (over TLS)' })).toHaveAttribute('lang', 'en');
  await addButton(page).click();
  await expect(page.getByTestId('suggested-saved')).toHaveText('Saved: alpha, beta, the group default.');
  // The server is replaced whole: nothing of its timeout or proxy is carried over.
  expect(w.upstreams.alpha).toEqual({ url: 'tls://192.0.2.1:853', tls_server_name: 'alpha.example' });
  expect(w.upstreams.beta).toEqual({ url: 'tls://192.0.2.2:853', tls_server_name: 'beta.example' });
  await page.keyboard.press('Escape');
  await choose(panel, 'suggested-set', 'Gamma alone');
  await expect(row(page, 'gamma').getByTestId('suggested-chip')).toHaveText('Changes gamma');
  await expect(page.getByTestId('suggested-replaces')).toHaveCount(0);
});

test('ups_004 the group that is written is the one read after the upstreams, not the one the preview showed', async ({ page }) => {
  let release!: () => void;
  const w = world({ gate: { path: '/upstreams/alpha', open: new Promise<void>((r) => (release = r)) } });
  await serve(page, w);
  const panel = await openTab(page);
  await choose(panel, 'suggested-set', 'Alpha and Beta');
  await expect(page.getByTestId('suggested-group')).toHaveText('default failover: a, b, alpha, beta');
  await addButton(page).click();
  await expect.poll(() => w.log).toContain('PUT /upstreams/alpha');
  // While the first call is waiting, the group gains a member (not a change of the configuration version, so no refusal).
  w.groups.default = { members: ['a', 'b', 'c'], strategy: 'failover' };
  release();
  await expect(page.getByTestId('suggested-saved')).toHaveText('Saved: alpha, beta, the group default.');
  expect(w.groups.default.members).toEqual(['a', 'b', 'c', 'alpha', 'beta']);
});

test('ups_004 "Your own server" opens the form for one server', async ({ page }) => {
  await serve(page, world());
  const panel = await openTab(page);
  await panel.getByTestId('suggested-own').getByRole('button', { name: 'Add', exact: true }).click();
  const dialog = page.getByRole('dialog', { name: 'Add upstream' });
  await expect(dialog).toBeVisible();
  await expect(dialog.getByRole('textbox', { name: 'Name', exact: true })).toHaveValue('');
});

test('ups_004 ready-made setups show status badges and individual providers filter by category and encryption', async ({ page }) => {
  const w = world({
    upstreams: {
      alpha: { url: 'tls://192.0.2.1:853', tls_server_name: 'alpha.example' },
      beta: { url: 'tls://192.0.2.2:853', tls_server_name: 'beta.example' },
    },
    groups: { default: { members: ['alpha', 'beta'], strategy: 'fastest' } },
  });
  await serve(page, w);
  const panel = await openTab(page);
  const firstSet = panel.getByTestId('suggested-set').filter({ hasText: 'Alpha and Beta' });
  await expect(firstSet).toContainText('Recommended');
  await expect(firstSet.getByTestId('suggested-set-status')).toHaveText('In default');
  // Opening an already-configured set explains why Save is disabled.
  await firstSet.getByRole('button', { name: 'Choose', exact: true }).click();
  await expect(page.getByTestId('suggested-noop')).toHaveText('Already configured — nothing to change.');
  await expect(addButton(page)).toBeDisabled();
  await page.keyboard.press('Escape');
  // Individual providers: filter by Encrypted only hides UDP-only Epsilon Resolver.
  await openProviders(panel);
  await expect(panel.getByTestId('suggested-provider')).toHaveCount(2);
  await expect(panel.getByTestId('suggested-provider').filter({ hasText: 'Epsilon Resolver' })).toContainText('Plain DNS only');
  await panel.getByTestId('suggested-filters').getByLabel('Encrypted only').check();
  await expect(panel.getByTestId('suggested-provider')).toHaveCount(1);
  await expect(panel.getByTestId('suggested-provider').first()).toContainText('Delta DNS');
});
