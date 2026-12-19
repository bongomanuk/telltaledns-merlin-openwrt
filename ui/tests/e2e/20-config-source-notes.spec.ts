// REQ: OPS-005, API-002 (ADR-280, T53.0) — a row of the configuration editors that overrides the config file, or hides what the file
// has, says in one plain sentence that the file's entry is not used while it is. "config file" and "added here" say nothing more.
// Every editor is one component (`ConfigEditor`): the file checks every kind it hosts (the Upstreams, Lists, Groups, Alerts, Clients
// and Settings pages) against what the server answers (a row of each source for each kind), the Settings page's exclusions against the
// real server (an override made and reverted), the sentences in the pseudo locale, and the pages at 360 px. Expects the admin
// 1-ui.spec.ts leaves; run alone, the first `beforeAll` makes it (as 17-settings-ux.spec.ts does).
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

// The two sentences (the English of two messages of the `configEditor` context), and the words of the badges, which stay as they were.
const OVERRIDE = "The config file's entry is not used while this is set here; a change to it in the file has no effect until it is reverted to the file.";
const HIDDEN = "The config file's entry is not used while it is hidden.";
const BADGE = { file: 'config file', added: 'added here', override: 'overrides the file', hidden: 'hidden' } as const;
const SOURCES = ['file', 'added', 'override', 'hidden'] as const;
type Source = (typeof SOURCES)[number];
const SAYS: Record<Source, string | null> = { file: null, added: null, override: OVERRIDE, hidden: HIDDEN };

/** One entry of each kind the editor can host, with a definition its page can summarise (a hidden entry has none). */
const DEFINITION: Record<string, Record<string, unknown>> = {
  upstream: { url: 'tls://9.9.9.9' },
  upstream_group: { members: ['quad-nine'], strategy: 'fastest' },
  list: { url: 'https://example.org/hosts.txt', enabled: false },
  group: { networks: ['192.168.2.0/24'], lists: ['ads'] },
  schedule: { action: 'block_all', window: [{ days: ['weekdays'], start: '21:00', end: '07:00' }] },
  alert_destination: { type: 'ntfy', url: 'https://ntfy.sh/x' },
  alert_rule: { when: 'upstream_down', to: ['push'] },
  router: { type: 'unifi', url: 'https://10.0.0.3' },
  rollout: { canaries: [] },
  listen_interfaces: { interfaces: [] },
  outbound_proxy: {},
  ratelimit: { enabled: false },
  exclusions: { enabled: false, names: ['ntp.org'], clients: [] },
  reverse_dns: { enabled: false },
  simulate: { enabled: false },
  kubernetes_map: { group: 'media-apps' },
  dnssec: { mode: 'off' },
  special: { block_firefox_canary: true },
  slo: { enabled: true, availability_target: 99.9, latency_target: 99, latency_ms: 250, window_days: 30 },
  upstream_check: { sample_every: 0, keep: 100 },
  local: { default_ttl: 300, auto_ptr: true },
  identify: { enabled: true, max_clients: 1024 },
  alerts_settings: { interval_secs: 30 },
  zone: { record: [], groups: [], negative_ttl: 300 },
  access: { allowed_networks: ['10.0.0.0/8'] },
  agents: { enabled: true, rate_per_minute: 120, require_approval: false },
  updates: { check: true },
  probe: { enabled: true, interval_secs: 30, cert_warn_days: 14 },
  drill: { schedule: 'off', nodes: [], for_secs: 30, hour: 3, mode: 'drop' },
  clients_settings: { router_macs: true, mdns: false },
  filter_settings: { refresh_secs: 86400, max_list_bytes: '64MiB', max_regexes: 1000 },
  kubernetes_settings: { default_group: '', namespaces: [], exclude_namespaces: [] },
};
/** The page that hosts each kind (a hash address) and what shows it is ready. */
const PAGES: Record<string, string[]> = {
  '/upstreams': ['upstream', 'upstream_group', 'upstream_check'],
  '/lists': ['list', 'filter_settings'],
  '/groups': ['group', 'schedule'],
  '/alerts': ['alert_destination', 'alert_rule', 'alerts_settings'],
  '/local-dns': ['zone', 'local'],
  '/clients?tab=discovered': ['router', 'identify', 'clients_settings'],
  '/clients?tab=workloads': ['kubernetes_map', 'kubernetes_settings'],
  '/settings?tab=tokens': ['agents'],
  '/settings?tab=cluster': ['rollout', 'drill'],
  '/settings?tab=system': ['listen_interfaces', 'outbound_proxy', 'updates', 'probe'],
  '/settings?tab=queries': ['ratelimit', 'access', 'exclusions', 'reverse_dns', 'simulate', 'dnssec', 'special', 'slo'],
};
const KINDS = Object.values(PAGES).flat();
const nameOf = (kind: string, source: Source) => `${kind.replace(/_/g, '-')}-${source}`;
const entriesOf = (kind: string) =>
  SOURCES.map((source) => ({ kind, name: nameOf(kind, source), source, definition: source === 'hidden' ? null : DEFINITION[kind], credentials: kind === 'router' && source !== 'hidden' ? {} : null }));

// A cluster that is on, for the staged rollouts editor (the same cluster 8-i18n-pseudo.spec.ts uses).
const T0 = '2026-11-24T22:00:00Z';
const node = (o: Record<string, unknown>) => ({
  behindSeconds: null, cacheEntries: 1200, cacheHitPercent: 61.5, certExpiresAt: null, configLag: 0, configSeq: 42, configSource: 'file', connected: true,
  eligible: true, ephemeral: false, host: null, kubeNode: null, lastSeenSecondsAgo: 1, link: 'direct', maintenance: null, pod: null, protocol: 3, qps: 4.2,
  querySharePercent: 33, ready: true, restarts: 0, rttMs: 1.4, servfailPercent: 0.2, sourceCommit: null, startedAt: T0, thisNode: false, up: true,
  upstreamP90Ms: 21, uptimeSeconds: 86_400, version: '0.9.0', witness: false, ...o,
});
const CLUSTER = {
  authority: null, checks: [], clusterId: 'c-home', conflicts: [], enabled: true, events: [], healthy: true, host: null, name: 'home', newestConfigSeq: 42,
  rollout: null, source: null, thisNode: 'n-aaaa1111',
  failover: { active: true, leaseHeld: true, leaseSecondsLeft: 8, mode: 'automatic', reachableVoters: 3, votedEpoch: 4, votedFor: 'n-aaaa1111', voters: 3 },
  nodes: [node({ nodeId: 'n-aaaa1111', site: 'homelab', role: 'primary', thisNode: true, rttMs: null }), node({ nodeId: 'n-bbbb2222', site: 'pi', role: 'secondary' })],
};

/** What the server would answer: a row of each source for each kind, and a cluster that is on. */
async function answer(page: Page) {
  await page.route('**/api/v1/config/entries?**', (r) => {
    const kind = new URL(r.request().url()).searchParams.get('kind') ?? '';
    return r.fulfill({ json: { items: kind in DEFINITION ? entriesOf(kind) : [] } });
  });
  await page.route('**/api/v1/cluster', (r) => r.fulfill({ json: CLUSTER }));
}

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

// REQ: API-005 (ADR-294) — a row is found by its entry's name (`data-entry`), as the one-line layout prints its title, not the name.
const row = (page: Page, kind: string, source: Source): Locator => page.getByTestId(`editor-${kind}`).locator(`[data-testid="entry-row"][data-entry="${nameOf(kind, source)}"]`);

/** Opens a page and waits until every editor it hosts shows its rows. */
async function visit(page: Page, hash: string, query = '') {
  await page.goto(`/${query}#${hash}`);
  for (const kind of PAGES[hash]) await expect(row(page, kind, 'hidden')).toBeVisible();
}

test('ops_005 every kind of entry says, under "overrides the file" and "hidden", that the file\'s entry is not used; the other badges say nothing more', async ({ page }) => {
  await answer(page);
  await signIn(page);
  for (const [hash, kinds] of Object.entries(PAGES)) {
    await visit(page, hash);
    for (const kind of kinds) {
      for (const source of SOURCES) {
        const r = row(page, kind, source);
        // The badge keeps its words.
        await expect(r.locator('.badge').first(), `${kind}: the badge of a ${source} entry`).toHaveText(BADGE[source]);
        const notes = r.getByTestId('entry-note');
        const says = SAYS[source];
        if (says === null) {
          await expect(notes, `${kind}: a ${source} entry says nothing more`).toHaveCount(0);
        } else {
          await expect(notes, `${kind}: a ${source} entry says one sentence`).toHaveCount(1);
          await expect(notes).toHaveText(says);
          await expect(notes).toBeVisible();
        }
      }
    }
  }
  expect(KINDS, 'every kind the editor hosts').toHaveLength(32);
});

test('ops_005 the sentence is plain text under the badge, and says nothing about who changed the entry', async ({ page }) => {
  await answer(page);
  await signIn(page);
  await visit(page, '/upstreams');
  for (const source of ['override', 'hidden'] as const) {
    const r = row(page, 'upstream', source);
    const note = r.getByTestId('entry-note');
    // One paragraph with no markup in it (no link, no emphasis, no HTML a server's text could carry).
    const shape = await note.evaluate((e) => ({ tag: e.tagName, children: e.children.length, same: e.innerHTML === e.textContent }));
    expect(shape, `the sentence of a ${source} entry`).toEqual({ tag: 'P', children: 0, same: true });
    // It follows the badge in the cell of the name, so it reads under it.
    const [badge, text] = await Promise.all([r.locator('.badge').first().boundingBox(), note.boundingBox()]);
    expect(text!.y, 'the sentence is under the badge').toBeGreaterThanOrEqual(badge!.y + badge!.height - 1);
    // It states what is true of the file's entry; it never says who changed anything.
    const words = (await note.textContent()) ?? '';
    expect(words).not.toMatch(/\byou\b|\byour\b|changed this|made this/i);
  }
  // The row's buttons are as they were: a row that overrides or hides can be reverted, a file's or an added one cannot.
  await expect(row(page, 'upstream', 'override').getByRole('button', { name: 'Revert to the file' })).toBeVisible();
  await expect(row(page, 'upstream', 'hidden').getByRole('button', { name: 'Revert to the file' })).toBeVisible();
  await expect(row(page, 'upstream', 'file').getByRole('button', { name: 'Revert to the file' })).toHaveCount(0);
  await expect(row(page, 'upstream', 'added').getByRole('button', { name: 'Revert to the file' })).toHaveCount(0);
});

test('ops_005 the real server: an override made in the web UI says it, and reverting it takes the sentence away', async ({ page }) => {
  await signIn(page);
  await page.goto('/#/settings?tab=queries');
  const editor = page.getByTestId('editor-exclusions');
  const entry = editor.getByTestId('entry-row');
  await expect(entry).toContainText('config file');
  await expect(entry.getByTestId('entry-note')).toHaveCount(0);
  try {
    await entry.getByRole('button', { name: 'Edit' }).click();
    await page.getByRole('textbox', { name: 'Names', exact: true }).fill('ops005.notes.e2e.test');
    await page.getByRole('button', { name: 'Check', exact: true }).click();
    await expect(page.getByTestId('entry-preview')).toBeVisible();
    await page.getByRole('button', { name: 'Apply' }).click();
    await expect(entry).toContainText('overrides the file');
    await expect(entry.getByTestId('entry-note')).toHaveText(OVERRIDE);
  } finally {
    const revert = entry.getByRole('button', { name: 'Revert to the file' });
    if (await revert.count()) await revert.click();
  }
  await expect(entry).toContainText('config file');
  await expect(entry.getByTestId('entry-note')).toHaveCount(0);
});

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
    async leftovers() {
      await Promise.all(pending);
      const { text, other, help, at } = await page.evaluate(readPage);
      const own = [...received].filter((v) => !collides(v));
      const places = new Map<string, string[]>();
      for (const [s, place] of at) places.set(s, [...(places.get(s) ?? []), place]);
      return RULE.found(text, other, own, help, places).map((s) => `${s} (${places.get(JSON.parse(s))?.slice(0, 3).join('; ') ?? '?'})`);
    },
  };
}

// The two sentences are messages of the translation layer: in the pseudo locale they read as pseudo text and no English is left.
test('ops_005 pseudo locale leaves no literal text: the sentences of an overriding and a hidden entry, on every page that hosts an editor', async ({ page }) => {
  const seen = await watch(page);
  await answer(page);
  await signIn(page);
  for (const [hash, kinds] of Object.entries(PAGES)) {
    await visit(page, hash, '?lang=en-XA');
    await expect(page.locator('html')).toHaveAttribute('lang', 'en-XA');
    for (const kind of kinds) {
      for (const source of ['override', 'hidden'] as const) {
        const note = row(page, kind, source).getByTestId('entry-note');
        await expect(note).toHaveCount(1);
        const words = (await note.textContent()) ?? '';
        expect(PSEUDO.test(words), `${kind}: the sentence of a ${source} entry is in the pseudo locale ("${words}")`).toBe(true);
        expect(words, `${kind}: the English is gone`).not.toContain("config file's entry");
      }
    }
    expect(await seen.leftovers(), `${hash}: text left in English`).toEqual([]);
  }
  // Nothing the page sent holds pseudo text.
  expect(seen.sent.filter((s) => PSEUDO.test(s)), 'requests').toEqual([]);
});

/** How far the page reaches past the window at 360 px, and the first elements that stick out and are not inside a box that scrolls or clips.
 * `without` is the same width with the sentences of the rows taken away: what the page reaches past the window by itself. In the pseudo locale
 * a long caption ends in a run of dots no space can break, and in a wide font that run is wider than the window (8-i18n-fit.spec.ts reports it
 * for the pages that do); that belongs to the page, so the sentences are held to what they add to it, and each one to the window (below).
 * Measured without the masked-client-IP banner (OPS-003), whose own text is wider than its box in the pseudo locale on every page. */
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
    const over = document.documentElement.scrollWidth - w;
    const notes = [...document.querySelectorAll<HTMLElement>('[data-testid="entry-note"]')];
    for (const n of notes) n.style.setProperty('display', 'none', 'important');
    const without = document.documentElement.scrollWidth - w;
    for (const n of notes) n.style.removeProperty('display');
    return { over, without, wide };
  });

for (const [name, query] of [
  ['English', ''],
  ['pseudo locale', '?lang=en-XA'],
] as const) {
  test(`ops_005 the sentences of an overriding and a hidden entry fit 360 px (${name})`, async ({ page }) => {
    await page.setViewportSize({ width: 360, height: 740 });
    await answer(page);
    await signIn(page);
    for (const hash of ['/upstreams', '/settings?tab=queries', '/settings?tab=system', '/clients?tab=discovered']) {
      await visit(page, hash, query);
      for (const kind of PAGES[hash]) {
        for (const source of ['override', 'hidden'] as const) {
          const note = row(page, kind, source).getByTestId('entry-note');
          await note.scrollIntoViewIfNeeded();
          // The whole sentence is inside the window: the table's own scroll box does not hide the end of it.
          const box = await note.boundingBox();
          expect(box!.x, `${hash} ${kind}: the sentence of a ${source} entry starts inside the window`).toBeGreaterThanOrEqual(0);
          expect(box!.x + box!.width, `${hash} ${kind}: the sentence of a ${source} entry ends inside the window`).toBeLessThanOrEqual(360);
          // The words too: a word or a run of dots wider than its box ends past the box without making the box wider.
          const words = await note.evaluate((e) => {
            const range = document.createRange();
            range.selectNodeContents(e);
            const r = range.getBoundingClientRect();
            return { left: r.left, right: r.right };
          });
          expect(words.left, `${hash} ${kind}: the words of a ${source} entry start inside the window`).toBeGreaterThanOrEqual(0);
          expect(words.right, `${hash} ${kind}: the words of a ${source} entry end inside the window`).toBeLessThanOrEqual(360);
        }
      }
      const closed = await overflow(page);
      expect(closed.wide, `${hash}: what sticks out of the page`).toEqual([]);
      expect(closed.over, `${hash}: the sentences make the page reach past the window`).toBeLessThanOrEqual(closed.without);
    }
  });
}
