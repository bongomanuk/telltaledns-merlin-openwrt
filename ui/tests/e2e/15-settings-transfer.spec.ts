// REQ: API-014, API-007 (T47.3, ADR-268) — the page for the settings export and import: a second card on the admin-only
// Backup & restore tab, below the Backup card. The real server is the one that exports and imports (a one-node test server:
// no replica; its refusals are mocked and the mock is said so in the title). Export: the kinds as in the command line, a
// browser download of the file, and what the page says of it (counts, what was left out and why, the credentials taken out)
// without showing the file. Import: choose a file, a preview first (a dry run) with each outcome and its reason, Apply only for
// a preview of exactly this file and these kinds, a confirmation that says it cannot be undone and offers a backup, one call,
// then the result; and a message for every status the server answers with. Expects the admin 1-ui.spec.ts leaves; run alone,
// the first `beforeAll` makes it from the setup token, as 14-backup-tab.spec.ts does. What it seeds it removes again.
import { expect, test, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { failOnPageErrors } from './page-errors';
import { readExport, shown } from '../../src/lib/settingsFile';

failOnPageErrors(test);
test.use({ viewport: { width: 1280, height: 900 } });

const UI = resolve(import.meta.dirname, '../..');
const ADMIN = { user: 'admin', pass: 'correct horse battery' };
const KINDS = ['upstream', 'upstream_group', 'list', 'service', 'schedule', 'group', 'client', 'record', 'forward', 'rule', 'anomaly_mute'];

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

// What a test seeds is taken away again at the end, so the specs after this one see the state they expect.
test.afterAll(async ({ browser }) => {
  const context = await browser.newContext({ baseURL: test.info().project.use.baseURL });
  try {
    const page = await context.newPage();
    await signIn(page);
    await unseed(page);
  } finally {
    await context.close();
  }
});

async function signIn(page: Page, who = ADMIN) {
  await page.goto('/');
  await page.getByLabel('Username', { exact: true }).fill(who.user);
  await page.getByLabel('Password', { exact: true }).fill(who.pass);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Dashboard' }).first()).toBeVisible({ timeout: 30_000 });
}

const csrf = async (page: Page) => ({ 'x-csrf-token': (await (await page.request.get('/api/v1/auth/status')).json()).csrfToken as string });

/** Settings made by hand, through the API: a device, a local name, a quick rule that names the device, a list, an upstream
 * with a key in its address and a header value (the export takes them out), and an upstream that belongs to this node alone (the
 * export leaves it out). */
async function seed(page: Page) {
  const h = await csrf(page);
  const put = async (path: string, data: unknown) => {
    const r = await page.request.put(`/api/v1/${path}`, { headers: h, data });
    expect(r.status(), `PUT ${path}: ${await r.text()}`).toBe(200);
  };
  await put('clients/ex-tv', { match: ['aa:bb:cc:dd:ee:07'], groups: ['default'] });
  await put('records/ex-nas.home.arpa', { records: [{ type: 'A', value: '192.168.9.9' }] });
  await put('rules/ex-rule', { action: 'block', domain: 'ex-ads.example.com', devices: ['ex-tv'], note: 'settings transfer test' });
  await put('lists/ex-list', { rules: ['||ex-ads.example^'] });
  await put('upstreams/ex-corp', { url: 'https://127.0.0.1:9/dns-query?key=EX-KEY', headers: { Authorization: 'Bearer EX-SECRET' } });
  await put('upstreams/ex-local', { url: 'udp://127.0.0.1:9', node_only: true });
}

async function unseed(page: Page) {
  const h = await csrf(page);
  // (`ex-only-*`, `ex-bump` and `ex-late` belong to single tests that make them themselves; the rule goes before its device.)
  for (const path of ['rules/ex-rule', 'rules/ex-only-rule', 'clients/ex-tv', 'clients/ex-only-tv', 'clients/ex-bump', 'clients/ex-late', 'clients/ex-csv', 'clients/ex-held', 'records/ex-nas.home.arpa', 'lists/ex-list', 'upstreams/ex-corp', 'upstreams/ex-local']) {
    await page.request.delete(`/api/v1/${path}`, { headers: h });
  }
}

/** The names (the ids of rules) the API lists under `path`. */
async function namesOf(page: Page, path: string): Promise<string[]> {
  const r = await page.request.get(`/api/v1/${path}`);
  expect(r.status(), path).toBe(200);
  return ((await r.json()).items as { name?: string; id?: string }[]).map((i) => i.name ?? i.id ?? '');
}

const card = (page: Page) => page.getByTestId('settings-transfer');
async function open(page: Page) {
  await page.goto('/#/settings?tab=backup');
  await expect(card(page)).toBeVisible();
}

/** Downloads through the card's button and returns what the file holds. */
async function exportThroughThePage(page: Page): Promise<string> {
  const [download] = await Promise.all([page.waitForEvent('download'), card(page).getByTestId('export-run').click()]);
  return readFileSync((await download.path())!, 'utf8');
}

const file = (text: string, name = 'settings.toml') => ({ name, mimeType: 'application/toml', buffer: Buffer.from(text) });
const header = (kinds: string[]) => `[telltale_settings]\nformat = 1\ncreated = "2026-12-11T00:00:00Z"\nfrom = "test"\nkinds = [${kinds.map((k) => `"${k}"`).join(', ')}]\n`;
const count = (page: Page, name: string) => card(page).getByTestId(`import-count-${name}`).locator('b');

// The page reads the header of the file the server wrote (the export answer has no counts): no browser needed to hold that
// reader to the server's own golden file (crates/telltale/src/settings_file_golden.toml, which a Rust test holds the export to).
test('api_014 the header reader gives the counts, what was left out and what was taken out of the golden export file', () => {
  const golden = readFileSync(resolve(UI, '../crates/telltale/src/settings_file_golden.toml'), 'utf8');
  const info = readExport(golden)!;
  expect(info).not.toBeNull();
  expect(info.format).toBe(1);
  expect(info.kinds).toEqual(KINDS);
  expect(info.inherited).toBe(false);
  // Two records of one name are one local name; a schedule's windows are not schedules.
  expect(info.counts).toEqual({ upstream: 2, upstream_group: 1, list: 2, schedule: 1, group: 1, client: 1, record: 1, forward: 1, rule: 2, anomaly_mute: 1 });
  expect(info.left).toHaveLength(14);
  expect(info.left[0]).toEqual({ kind: 'upstream', name: 'file-hidden', reason: 'hidden' });
  expect(info.left[13]).toEqual({ kind: 'anomaly_mute', name: 'old-mute', reason: 'expired' });
  expect(info.removed).toEqual([
    { kind: 'upstream', name: 'corp-dns', fields: ['url', 'proxy', 'headers.Authorization'] },
    { kind: 'list', name: 'ads', fields: ['url'] },
    { kind: 'forward', name: 'corp.example', fields: ['servers[1]'] },
  ]);
});

test('api_014 the header reader copes with escapes and multi-line text, and says nothing of a file that is not an export', () => {
  const text = [
    '# a comment', '[telltale_settings]', 'format = 1', 'kinds = ["rule", \'client\']', 'inherited_left_out = true', '',
    '[[telltale_settings.left_out]]', 'kind = "rule"', 'name = "a\\"b\\\\c\\tz"', 'reason = "file"', '',
    '[[rule]]', 'id = "r1"', 'note = """', 'name = "not a field"', '[[client]]', '"""', 'action = "block"', '',
    '[[rule]]', 'id = "r2"', 'note = """one line"""', '',
  ].join('\n');
  const info = readExport(text)!;
  expect(info.kinds).toEqual(['rule', 'client']);
  expect(info.inherited).toBe(true);
  expect(info.left).toEqual([{ kind: 'rule', name: 'a"b\\c\tz', reason: 'file' }]);
  // The `[[client]]` line inside the multi-line note is text, not a table.
  expect(info.counts.rule).toBe(2);
  expect(info.counts.client).toBeUndefined();
  for (const other of ['', 'hello = 1\n', '[telltale_settings]\nformat = 0\n', '[[client]]\nname = "x"\n']) expect(readExport(other), JSON.stringify(other)).toBeNull();
  // Text of a file, for the screen: controls and text-direction controls shown as `?`, and cut.
  const bidi = String.fromCharCode(0x202e);
  expect(shown(`a${String.fromCharCode(1)}b${bidi}c`)).toBe('a?b?c');
  const cut = shown('x'.repeat(300));
  expect(cut).toHaveLength(160);
  expect(cut.endsWith(String.fromCharCode(0x2026))).toBe(true);
});

// REQ: API-014 — a name from a file is cut for the screen, and the cut never splits a character that takes two code units.
test('api_014 the text of a file is cut at a whole character, never inside one', () => {
  const face = String.fromCodePoint(0x1f600);
  const split = (s: string) => [...s].some((ch) => (ch.codePointAt(0) ?? 0) >= 0xd800 && (ch.codePointAt(0) ?? 0) <= 0xdfff);
  for (const before of [157, 158, 159, 160, 161]) {
    const out = shown(`${'x'.repeat(before)}${face}tail`);
    expect(split(out), `after ${before} letters: ${out.length} units`).toBe(false);
    expect(out.length).toBeLessThanOrEqual(160);
    expect(out.endsWith(String.fromCharCode(0x2026)), `after ${before} letters`).toBe(true);
  }
  // Short enough: left as it is, whole.
  expect(shown(`a${face}b`)).toBe(`a${face}b`);
});

test('api_014 the card is below the Backup card, the explainer tells the two apart, and the privacy warning is there', async ({ page }) => {
  await signIn(page);
  await open(page);
  const backup = page.getByTestId('backup-tab');
  await expect(backup.getByRole('heading', { name: 'Backup' })).toBeVisible();
  await expect(page.getByTestId('backup-explainer')).toContainText('Backup: this whole node');
  await expect(page.getByTestId('backup-explainer')).toContainText('Export: only the settings you made by hand, to set up another install');
  const [above, below] = [await backup.boundingBox(), await card(page).boundingBox()];
  expect(below!.y, 'the card is below the Backup card').toBeGreaterThan(above!.y + above!.height - 1);
  await expect(card(page).getByRole('heading', { name: 'Export and import settings' })).toBeVisible();
  await expect(card(page).getByRole('heading', { name: 'Export', exact: true })).toBeVisible();
  await expect(card(page).getByRole('heading', { name: 'Import', exact: true })).toBeVisible();
  const privacy = card(page).getByTestId('export-privacy');
  await expect(privacy).toContainText('MAC addresses');
  await expect(privacy).toContainText('Treat the file like a backup');
  // What the file does hold is said as it is (docs/running.md): a token in an address's path or in a DNS stamp is in it.
  await expect(privacy).toContainText("a token that is part of an address's path, or of a DNS stamp, is in it");
  await expect(privacy).not.toContainText(/\bno tokens\b/i);
  // The tab is the one address a reload and Back keep, and its other card is still the backup download.
  await page.reload();
  await expect(card(page)).toBeVisible();
  await expect(backup.getByRole('link', { name: 'Download a backup' })).toHaveAttribute('href', '/api/v1/backup');
});

test('api_014 export: the page downloads the file and says what is in it, what was left out and what was taken out, without showing it', async ({ page }) => {
  await signIn(page);
  await seed(page);
  await open(page);
  // The kinds and their defaults, as the command line has them: all but anomaly mutes.
  for (const k of KINDS) {
    const box = card(page).getByTestId(`export-kind-${k}`);
    if (k === 'anomaly_mute') await expect(box).not.toBeChecked();
    else await expect(box).toBeChecked();
  }
  const [download] = await Promise.all([page.waitForEvent('download'), card(page).getByTestId('export-run').click()]);
  expect(download.suggestedFilename()).toMatch(/^telltale-settings-\d{4}-\d{2}-\d{2}\.toml$/);
  const text = readFileSync((await download.path())!, 'utf8');
  expect(text).toContain('[telltale_settings]');
  expect(text).toContain('name = "ex-tv"');
  expect(text).toContain('name = "ex-nas.home.arpa"');
  expect(text).toContain('id = "ex-rule"');
  // The key and the header value are out of what is written (an upstream's address takes no login), and so is the readers' marker.
  expect(text).toContain('url = "https://127.0.0.1:9/dns-query?key="');
  for (const secret of ['EX-SECRET', 'EX-KEY', '(hidden)']) expect(text, secret).not.toContain(secret);
  // What the page says of it.
  const result = card(page).getByTestId('export-result');
  await expect(result).toBeVisible();
  await expect(result).toContainText(download.suggestedFilename());
  const tables = (kind: string) => text.split('\n').filter((l) => l === `[[${kind}]]`).length;
  await expect(card(page).getByTestId('export-count-client').locator('b')).toHaveText(String(tables('client')));
  await expect(card(page).getByTestId('export-count-rule').locator('b')).toHaveText(String(tables('rule')));
  await expect(card(page).getByTestId('export-count-upstream').locator('b')).toHaveText(String(tables('upstream')));
  const names = new Set(text.split('[[record]]').slice(1).map((t) => /name = "([^"]+)"/.exec(t)![1]));
  await expect(card(page).getByTestId('export-count-record').locator('b')).toHaveText(String(names.size));
  await expect(card(page).getByTestId('export-count-anomaly_mute')).toHaveCount(0);
  const left = card(page).getByTestId('export-left-out');
  await expect(left).toContainText('ex-local');
  await expect(left).toContainText('It belongs to this node alone');
  const removed = card(page).getByTestId('export-values-removed');
  await expect(removed).toContainText('ex-corp');
  await expect(removed).toContainText('url');
  await expect(removed).toContainText('headers.Authorization');
  // Never the file itself, and never a value taken out of it.
  await expect(card(page)).not.toContainText('[[client]]');
  await expect(card(page)).not.toContainText('EX-KEY');
  await expect(card(page)).not.toContainText('EX-SECRET');
});

test('api_014 export: the kinds follow the ticks, mutes only when ticked, and with none ticked there is nothing to download', async ({ page }) => {
  await signIn(page);
  await seed(page);
  await open(page);
  const only = async (wanted: string[]) => {
    for (const k of KINDS) await card(page).getByTestId(`export-kind-${k}`).setChecked(wanted.includes(k));
  };
  await only(['client', 'record']);
  let text = await exportThroughThePage(page);
  expect(text).toContain('kinds = ["client", "record"]');
  expect(text).toContain('[[client]]');
  expect(text).toContain('[[record]]');
  for (const other of ['[[rule]]', '[[upstream]]', '[[list]]']) expect(text, other).not.toContain(other);
  await expect(card(page).getByTestId('export-count-rule')).toHaveCount(0);
  await only(['anomaly_mute']);
  text = await exportThroughThePage(page);
  expect(text).toContain('kinds = ["anomaly_mute"]');
  expect(text).not.toContain('[[client]]');
  // The page counts the mutes the file holds (whatever other specs left stored).
  await expect(card(page).getByTestId('export-count-anomaly_mute').locator('b')).toHaveText(String(text.split('\n').filter((l) => l === '[[anomaly_mute]]').length));
  await only([]);
  await expect(card(page).getByTestId('export-run')).toBeDisabled();
  // A checkbox is a keyboard control: focus it and press Space.
  const box = card(page).getByTestId('export-kind-client');
  await box.focus();
  await page.keyboard.press('Space');
  await expect(box).toBeChecked();
  await expect(card(page).getByTestId('export-run')).toBeEnabled();
});

test('api_014 import: a preview first, then one confirmed change, then nothing is left to add', async ({ page }) => {
  await signIn(page);
  await seed(page);
  await open(page);
  const text = await exportThroughThePage(page);
  await unseed(page);
  expect(await namesOf(page, 'clients')).not.toContain('ex-tv');

  const apply = card(page).getByTestId('import-apply');
  // Nothing to preview, nothing to apply, until a file is chosen and previewed.
  await expect(card(page).getByTestId('import-preview')).toBeDisabled();
  await expect(apply).toBeDisabled();
  await card(page).getByTestId('import-file').setInputFiles(file(text));
  await expect(apply).toBeDisabled();
  await card(page).getByTestId('import-preview').click();
  const result = card(page).getByTestId('import-result');
  await expect(result).toBeVisible();
  await expect(result).toContainText('Nothing was changed');
  await expect(count(page, 'add')).toHaveText('4');
  await expect(count(page, 'needs_value')).toHaveText('1');
  await expect(count(page, 'refused')).toHaveText('0');
  // The entries that cannot be created as they are: the upstream that lost its key and header value says what to put back.
  const problems = card(page).getByTestId('import-problems');
  await expect(problems).toContainText('ex-corp');
  await expect(problems).toContainText('Needs a value');
  await expect(problems).toContainText('url');
  // The advice names what is usually taken out of an upstream: a query value or a header value; the address of an upstream takes no login.
  const advice = card(page).getByTestId('import-result');
  await expect(advice).toContainText('a query value');
  await expect(advice).not.toContainText('an address with its login');
  // What would be added, by name, and the per-kind table.
  const added = card(page).getByTestId('import-added');
  for (const name of ['ex-tv', 'ex-nas.home.arpa', 'ex-rule', 'ex-list']) await expect(added).toContainText(name);
  await expect(card(page).getByTestId('import-kind-client')).toBeVisible();
  // The preview stored nothing.
  expect(await namesOf(page, 'clients')).not.toContain('ex-tv');
  expect(await namesOf(page, 'records')).not.toContain('ex-nas.home.arpa');

  // Apply: behind a confirmation that says it cannot be undone and offers a backup. Cancel changes nothing.
  await expect(apply).toBeEnabled();
  await apply.click();
  const confirm = card(page).getByTestId('import-confirm');
  await expect(confirm).toBeVisible();
  await expect(confirm).toContainText("can't be undone");
  await expect(confirm.getByRole('link', { name: 'Download a backup' })).toHaveAttribute('href', '/api/v1/backup');
  await confirm.getByTestId('import-confirm-cancel').click();
  await expect(confirm).toHaveCount(0);
  expect(await namesOf(page, 'clients')).not.toContain('ex-tv');
  await apply.click();
  await card(page).getByTestId('import-confirm-apply').click();
  const done = card(page).getByTestId('import-done');
  await expect(done).toBeVisible();
  await expect(done).toContainText('in one change');
  await expect(done).toContainText('version');
  await expect(card(page).getByTestId('import-confirm')).toHaveCount(0);
  // The preview is spent: it is not on show any more and Import is off, so the same change cannot be sent twice from it.
  await expect(card(page).getByTestId('import-result')).toHaveCount(0);
  await expect(apply).toBeDisabled();
  // Stored now: the four that were added, and not the upstream that needs its values put back.
  expect(await namesOf(page, 'clients')).toContain('ex-tv');
  expect(await namesOf(page, 'records')).toContain('ex-nas.home.arpa');
  expect(await namesOf(page, 'rules')).toContain('ex-rule');
  expect(await namesOf(page, 'lists')).toContain('ex-list');
  expect(await namesOf(page, 'upstreams')).not.toContain('ex-corp');
  const audit = await (await page.request.get('/api/v1/audit?action=settings.import')).json();
  expect((audit.items as { action: string }[]).map((a) => a.action)).toContain('settings.import');
  // A second preview of the same file: nothing is left to add, and Apply is off again.
  await card(page).getByTestId('import-preview').click();
  await expect(count(page, 'add')).toHaveText('0');
  await expect(card(page).getByTestId('import-result')).toContainText('Nothing to add');
  await expect(apply).toBeDisabled();
  await expect(card(page).getByTestId('import-done')).toHaveCount(0);
});

test('api_018 import: a CSV of devices is previewed with what would be stored, then added', async ({ page }) => {
  await signIn(page);
  await open(page);
  const csvFile = { name: 'devices.CSV', mimeType: 'text/csv', buffer: Buffer.from('name,ip\nex-csv,192.168.9.77\n') };
  await card(page).getByTestId('import-file').setInputFiles(csvFile);
  const sent: URL[] = [];
  page.on('request', (r) => {
    if (r.url().includes('/api/v1/settings/import')) sent.push(new URL(r.url()));
  });
  await card(page).getByTestId('import-preview').click();
  await expect(count(page, 'add')).toHaveText('1');
  // What will be stored is on the page before anything is stored.
  const rows = card(page).getByTestId('import-problems');
  await expect(rows).toContainText('match: 192.168.9.77');
  await expect(rows).toContainText('no group');
  expect(await namesOf(page, 'clients')).not.toContain('ex-csv');

  await card(page).getByTestId('import-apply').click();
  await card(page).getByTestId('import-confirm-apply').click();
  await expect(card(page).getByTestId('import-done')).toBeVisible();
  expect(await namesOf(page, 'clients')).toContain('ex-csv');
  // Both calls said it is a CSV; the apply sent back the preview's plan.
  expect(sent.map((u) => u.searchParams.get('format'))).toEqual(['csv', 'csv']);
  expect(sent[0]!.searchParams.get('planHash')).toBeNull();
  expect(sent[1]!.searchParams.get('planHash')).toMatch(/^[0-9a-f]{64}$/);
});

test('api_018 import: every row of a long CSV is drawn, what is not added first', async ({ page }) => {
  await signIn(page);
  await open(page);
  const held = await page.request.put('/api/v1/clients/ex-held', { headers: await csrf(page), data: { match: ['198.51.100.200'], groups: ['default'] } });
  expect(held.status(), await held.text()).toBe(200);
  // 150 devices to add, then one with a note (a MAC this node does not see) and one that conflicts.
  const rows = Array.from({ length: 150 }, (_, i) => `ex-long-${i},198.51.100.${i + 1}`);
  const csv = ['name,ip,mac', ...rows.map((r) => `${r},`), 'ex-unseen,,aa:bb:cc:00:00:99', 'ex-taken,198.51.100.200,'].join('\n');
  // The number a CSV's preview gives is of queries from the addresses: the settings file's sentence is not for it.
  await page.route('**/api/v1/settings/import*', async (route) => {
    const answer = await route.fetch();
    await route.fulfill({ response: answer, json: { ...(await answer.json()), recentQueries: 7 } });
  });
  await card(page).getByTestId('import-file').setInputFiles({ name: 'long.csv', mimeType: 'text/csv', buffer: Buffer.from(csv) });
  await card(page).getByTestId('import-preview').click();
  await expect(count(page, 'add')).toHaveText('151');
  await expect(count(page, 'conflict')).toHaveText('1');
  const drawn = card(page).getByTestId('import-problems').locator('tbody tr');
  await expect(drawn).toHaveCount(152);
  await expect(drawn.nth(0)).toContainText('ex-taken');
  await expect(drawn.nth(0)).toContainText('already identifies `ex-held`');
  await expect(drawn.nth(1)).toContainText('is not seen at an IPv4 address now');
  await expect(drawn.nth(151)).toContainText('match: 198.51.100.150');
  await expect(card(page).getByTestId('import-result')).not.toContainText('are not shown');
  await expect(card(page).getByTestId('import-result')).not.toContainText('in the last two hours');
  await expect(card(page).getByTestId('import-apply')).toBeEnabled();
});

test('api_014 import: Apply is only for a preview of exactly this file and these kinds', async ({ page }) => {
  await signIn(page);
  await open(page);
  const good = header(['client']) + '\n[[client]]\nname = "ex-fresh"\nmatch = ["192.0.2.61"]\ngroups = ["default"]\n';
  const apply = card(page).getByTestId('import-apply');
  await card(page).getByTestId('import-file').setInputFiles(file(good));
  await card(page).getByTestId('import-preview').click();
  await expect(count(page, 'add')).toHaveText('1');
  await expect(apply).toBeEnabled();
  // Another set of kinds: the preview no longer says what this import would do.
  await card(page).getByTestId('import-kinds').locator('summary').click();
  await card(page).getByTestId('import-kind-box-client').uncheck();
  await expect(apply).toBeDisabled();
  await expect(card(page).getByTestId('import-result')).toHaveCount(0);
  await expect(card(page).getByTestId('import-stale')).toBeVisible();
  // The same kinds again: the preview of this file with these kinds is the one on show again.
  await card(page).getByTestId('import-kind-box-client').check();
  await expect(card(page).getByTestId('import-stale')).toHaveCount(0);
  await expect(card(page).getByTestId('import-result')).toBeVisible();
  await expect(apply).toBeEnabled();
  // Another file with the same name: a new preview is needed too.
  await card(page).getByTestId('import-file').setInputFiles(file(good.replace('192.0.2.61', '192.0.2.62')));
  await expect(apply).toBeDisabled();
  await expect(card(page).getByTestId('import-result')).toHaveCount(0);
  await card(page).getByTestId('import-preview').click();
  await expect(apply).toBeEnabled();
  // Nothing was stored by any of it.
  expect(await namesOf(page, 'clients')).not.toContain('ex-fresh');
});

test('api_014 import: a refused entry blocks Apply and says why; a name a config file defines is a conflict, never replaced', async ({ page }) => {
  await signIn(page);
  await open(page);
  const text =
    header(['list', 'client']) +
    '\n[[list]]\nname = "e2e-block"\nrules = ["||replaced.example^"]\n' +
    '\n[[client]]\nname = "ex-fine"\nmatch = ["192.0.2.63"]\ngroups = ["default"]\n' +
    '\n[[client]]\nname = "ex-bad"\nmatch = ["192.0.2.64"]\ngroups = ["no-such-group"]\n';
  await card(page).getByTestId('import-file').setInputFiles(file(text));
  await card(page).getByTestId('import-preview').click();
  await expect(card(page).getByTestId('import-result')).toBeVisible();
  await expect(count(page, 'add')).toHaveText('1');
  await expect(count(page, 'refused')).toHaveText('1');
  await expect(count(page, 'conflict')).toHaveText('1');
  const problems = card(page).getByTestId('import-problems');
  await expect(problems).toContainText('ex-bad');
  await expect(problems).toContainText('no-such-group');
  await expect(problems).toContainText('e2e-block');
  await expect(problems).toContainText('a config file defines it');
  await expect(card(page).getByTestId('import-result')).toContainText('Nothing is stored while an entry is refused');
  await expect(card(page).getByTestId('import-apply')).toBeDisabled();
  expect(await namesOf(page, 'clients')).not.toContain('ex-fine');
});

test('api_014 import: a file with a bad value shows the servers own message, and a file that is no settings file says so', async ({ page }) => {
  await signIn(page);
  await seed(page);
  await open(page);
  const exported = await (await page.request.get('/api/v1/settings/export?kinds=rule')).text();
  expect(exported).toContain('action = "block"');
  await card(page).getByTestId('import-file').setInputFiles(file(exported.replace('action = "block"', 'action = 5')));
  await card(page).getByTestId('import-preview').click();
  const error = card(page).getByTestId('transfer-error');
  await expect(error).toBeVisible();
  await expect(error).toContainText(/rule\[\d+\]\.action/);
  await expect(card(page).getByTestId('import-apply')).toBeDisabled();
  await expect(card(page).getByTestId('import-result')).toHaveCount(0);
  // Not a settings file at all.
  await card(page).getByTestId('import-file').setInputFiles(file('hello = 1\n', 'hello.txt'));
  await expect(error).toHaveCount(0);
  await card(page).getByTestId('import-preview').click();
  await expect(error).toContainText('not a TelltaleDNS settings file');
  // A file the page itself will not send: too large, or not text.
  await card(page).getByTestId('import-file').setInputFiles({ name: 'big.toml', mimeType: 'application/toml', buffer: Buffer.alloc(2 * 1024 * 1024 + 1, 'a') });
  await expect(card(page).getByTestId('import-file-error')).toContainText('at most 2 MiB');
  await expect(card(page).getByTestId('import-preview')).toBeDisabled();
  await card(page).getByTestId('import-file').setInputFiles({ name: 'binary.toml', mimeType: 'application/toml', buffer: Buffer.from([0xff, 0xfe, 0x80, 0x00]) });
  await expect(card(page).getByTestId('import-file-error')).toContainText('not UTF-8 text');
  await expect(card(page).getByTestId('import-preview')).toBeDisabled();
});

// The one-node test server is never a replica, busy or pinned: what the server answers then is what its tests pin
// (the `api_014_import_*` Rust tests); here the page is shown each answer, as a problem+json the server sends.
const problem = (status: number, code: string, detail: string, hint?: string) => ({
  status, contentType: 'application/problem+json',
  body: JSON.stringify({ type: `https://telltaledns.dev/problems/${code}`, title: code, status, code, detail, ...(hint ? { hint } : {}) }),
});
const PREVIEW = {
  applied: false, dryRun: true, configVersion: 7, format: 1, from: '0.11.0', kinds: ['client'], warnings: [],
  impact: 'Would add 1 entry (1 client) in one change.',
  summary: { add: 1, unchanged: 0, conflict: 0, refused: 0, needs_value: 0, left_out: 0, not_selected: 0 },
  entries: [{ kind: 'client', name: 'mock-tv', outcome: 'add' }],
};
const ONE = header(['client']) + '\n[[client]]\nname = "mock-tv"\nmatch = ["192.0.2.65"]\ngroups = ["default"]\n';

// [what, status, code, the server's detail, its hint, the sentence of the page's own that goes with it]
for (const [what, status, code, detail, hint, lead] of [
  ['a replica', 409, 'conflict', 'this node is a cluster replica: its configuration comes from the primary', 'make this change on the primary (node pi-primary); it reaches every node within seconds', 'Ask the primary instead'],
  ['a cluster whose configuration comes from Git', 409, 'gitops_managed', "this cluster's configuration comes from Git", 'change it in the Git repository', 'comes from Git, so nothing is imported here'],
  ['an import that is busy', 503, 'unavailable', 'another settings import is being checked or applied on this node', 'Retry in a few seconds.', 'Try again in a few seconds'],
  ['a refusal of the role', 403, 'forbidden', 'not allowed for this user', undefined, 'Only an operator or an administrator can do this'],
  ['a body over the limit', 413, 'invalid_parameter', 'length limit exceeded', undefined, 'The file is too large for the server'],
] as const) {
  test(`api_014 import: mocked ${what} answers ${status} and the page says what to do, with the servers message and hint`, async ({ page }) => {
    await signIn(page);
    await open(page);
    await page.route('**/api/v1/settings/import**', (r) => r.fulfill(problem(status, code, detail, hint)));
    await card(page).getByTestId('import-file').setInputFiles(file(ONE));
    await card(page).getByTestId('import-preview').click();
    const error = card(page).getByTestId('transfer-error');
    await expect(error).toBeVisible();
    await expect(error).toContainText(lead);
    await expect(error).toContainText(detail);
    if (hint) await expect(error).toContainText(hint);
    await expect(card(page).getByTestId('import-apply')).toBeDisabled();
  });
}

test('api_014 export: mocked replica answers 409 and the page names the node to ask', async ({ page }) => {
  await signIn(page);
  await open(page);
  await page.route('**/api/v1/settings/export**', (r) =>
    r.fulfill(problem(409, 'conflict', 'this node is a cluster replica: its configuration comes from the primary', 'export on the primary (node pi-primary): what a replica shows is the primary\'s')),
  );
  await card(page).getByTestId('export-run').click();
  const error = card(page).getByTestId('transfer-error');
  await expect(error).toContainText('Ask the primary instead');
  await expect(error).toContainText('cluster replica');
  await expect(error).toContainText('pi-primary');
  await expect(card(page).getByTestId('export-result')).toHaveCount(0);
});

test('api_014 import: mocked, an apply after a change since the preview (412) or a reload that failed (500) is said plainly, and needs a new preview', async ({ page }) => {
  await signIn(page);
  await open(page);
  // The 412 is the server's own text (`version_conflict` in crates/telltale/src/api_backend.rs), word for word: its hint speaks to an API client.
  const hintForClients = 'Re-read the clients (GET /api/v1/clients returns the version as ETag) and retry with If-Match.';
  const answers: ReturnType<typeof problem>[] = [
    problem(412, 'version_conflict', 'the configuration is now at version 8', hintForClients),
    problem(500, 'internal', "the settings were saved but couldn't be applied; the server log says why. Saved (version 8): client mock-tv.", "An import can't be undone through the API."),
  ];
  const calls: string[] = [];
  const keys: string[] = [];
  const kindsSent: (string | null)[] = [];
  await page.route('**/api/v1/settings/import**', (r) => {
    const url = new URL(r.request().url());
    calls.push(`${r.request().method()} ${url.searchParams.get('dryRun') ?? 'preview'} if-match=${r.request().headers()['if-match'] ?? ''}`);
    kindsSent.push(url.searchParams.get('kinds'));
    if (url.searchParams.get('dryRun') !== 'false') return r.fulfill({ json: PREVIEW });
    keys.push(r.request().headers()['idempotency-key'] ?? '');
    return r.fulfill(answers.shift()!);
  });
  await card(page).getByTestId('import-file').setInputFiles(file(ONE));
  for (const [i, said] of ['Preview the file again', 'saved but not applied'].entries()) {
    await card(page).getByTestId('import-preview').click();
    await expect(card(page).getByTestId('import-apply')).toBeEnabled();
    await card(page).getByTestId('import-apply').click();
    await card(page).getByTestId('import-confirm-apply').click();
    const error = card(page).getByTestId('transfer-error');
    await expect(error, `answer ${i}`).toContainText(said);
    if (i === 0) {
      // The page's own sentence says what to do in a browser; the server's hint is for a script, and is not shown.
      await expect(error).toContainText('The configuration changed since the preview');
      for (const words of ['Re-read', 'If-Match', 'ETag', 'GET /api/v1']) await expect(error, words).not.toContainText(words);
      await expect(error.getByRole('alert')).toBeVisible();
    }
    await expect(card(page).getByTestId('import-apply')).toBeDisabled();
    await expect(card(page).getByTestId('import-confirm')).toHaveCount(0);
    await expect(card(page).getByTestId('import-done')).toHaveCount(0);
  }
  // Each apply carried the preview's version, as a quoted number, and a preview carried none.
  expect(calls).toEqual(['POST preview if-match=', 'POST false if-match="7"', 'POST preview if-match=', 'POST false if-match="7"']);
  // Each apply read the kinds that were previewed (the default ones: not the mutes), and each carried a key of its own.
  const previewed = KINDS.filter((k) => k !== 'anomaly_mute').join(',');
  expect(kindsSent).toEqual([previewed, previewed, previewed, previewed]);
  expect(keys).toHaveLength(2);
  for (const key of keys) expect(key).toMatch(/^[0-9a-f]{32}$/);
  expect(new Set(keys).size, 'a new key for each apply').toBe(2);
});

test('api_014 import: the confirmation takes the focus, Escape closes it and gives the focus back to Apply', async ({ page }) => {
  await signIn(page);
  await open(page);
  await page.route('**/api/v1/settings/import**', (r) => r.fulfill({ json: PREVIEW }));
  await card(page).getByTestId('import-file').setInputFiles(file(ONE));
  await card(page).getByTestId('import-preview').click();
  const apply = card(page).getByTestId('import-apply');
  // The button is there from the start and stays disabled until the preview has answered; a disabled button takes no
  // focus, so wait for it (a slow runner pressed Enter on nothing).
  await expect(apply).toBeEnabled();
  await apply.focus();
  await expect(apply).toBeFocused();
  await page.keyboard.press('Enter');
  const confirm = card(page).getByTestId('import-confirm');
  await expect(confirm).toBeVisible();
  await expect(confirm.getByRole('heading')).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(confirm).toHaveCount(0);
  await expect(apply).toBeFocused();
});

const APPLIED = { ...PREVIEW, applied: true, dryRun: false, configVersion: 8 };
const TWO = header(['client']) + '\n[[client]]\nname = "mock-tv-two"\nmatch = ["192.0.2.66"]\ngroups = ["default"]\n';

// REQ: API-014 — the invariant of the whole page: what is sent as an import is what the person was shown, and only that.
test('api_014 import: a filtered preview applies only its kinds, with the preview version and a key of its own, and the preview is spent', async ({ page }) => {
  await signIn(page);
  const h = await csrf(page);
  // A device and a rule that names it, written to a file and taken away again: the file brings back both, and the page reads one kind of them.
  const put = async (path: string, data: unknown) => expect((await page.request.put(`/api/v1/${path}`, { headers: h, data })).status(), path).toBe(200);
  await put('clients/ex-only-tv', { match: ['aa:bb:cc:dd:ee:08'], groups: ['default'] });
  await put('rules/ex-only-rule', { action: 'block', domain: 'ex-only-ads.example.com', devices: ['ex-only-tv'] });
  const text = await (await page.request.get('/api/v1/settings/export?kinds=client,rule')).text();
  await page.request.delete('/api/v1/rules/ex-only-rule', { headers: h });
  await page.request.delete('/api/v1/clients/ex-only-tv', { headers: h });
  await open(page);
  const sent: { url: URL; headers: Record<string, string>; body: string | null }[] = [];
  await page.route('**/api/v1/settings/import**', (r) => {
    sent.push({ url: new URL(r.request().url()), headers: r.request().headers(), body: r.request().postData() });
    return r.continue();
  });
  await card(page).getByTestId('import-file').setInputFiles(file(text));
  await card(page).getByTestId('import-kinds').locator('summary').click();
  for (const k of KINDS.filter((k) => k !== 'client')) await card(page).getByTestId(`import-kind-box-${k}`).setChecked(false);
  await card(page).getByTestId('import-preview').click();
  await expect(count(page, 'add')).toHaveText('1');
  await card(page).getByTestId('import-apply').click();
  await card(page).getByTestId('import-confirm-apply').click();
  await expect(card(page).getByTestId('import-done')).toBeVisible();
  // Stored: the kind that was read, and not the rule the file holds too.
  expect(await namesOf(page, 'clients')).toContain('ex-only-tv');
  expect(await namesOf(page, 'rules')).not.toContain('ex-only-rule');
  expect(sent).toHaveLength(2);
  const [preview, applied] = sent;
  // The preview: the kinds, the file as text, and nothing that stores (no `dryRun=false`, no version, no key).
  expect(preview.url.searchParams.get('kinds')).toBe('client');
  expect(preview.url.searchParams.has('dryRun')).toBe(false);
  expect(preview.headers['if-match']).toBeUndefined();
  expect(preview.headers['idempotency-key']).toBeUndefined();
  expect(preview.headers['content-type']).toContain('text/plain');
  expect(preview.body).toBe(text);
  // The apply: the same kinds, the same text, the version the preview had, a key for this one request, and the page's CSRF token.
  expect(applied.url.searchParams.get('kinds')).toBe('client');
  expect(applied.url.searchParams.get('dryRun')).toBe('false');
  expect(applied.headers['if-match']).toMatch(/^"\d+"$/);
  expect(applied.headers['idempotency-key']).toMatch(/^[0-9a-f]{32}$/);
  expect(applied.headers['x-csrf-token']).toBeTruthy();
  expect(applied.body).toBe(text);
  // The preview is spent: gone from the page, and Import is off.
  await expect(card(page).getByTestId('import-result')).toHaveCount(0);
  await expect(card(page).getByTestId('import-apply')).toBeDisabled();
});

test('api_014 import: a second click while the apply runs sends nothing more, and the focus lands on the result', async ({ page }) => {
  await signIn(page);
  await open(page);
  const applies: string[] = [];
  page.on('request', (q) => {
    if (q.method() === 'POST' && q.url().includes('/settings/import') && q.url().includes('dryRun=false')) applies.push(q.url());
  });
  let release!: () => void;
  const held = new Promise<void>((done) => (release = done));
  await page.route('**/api/v1/settings/import**', async (r) => {
    if (new URL(r.request().url()).searchParams.get('dryRun') !== 'false') return r.fulfill({ json: PREVIEW });
    await held;
    return r.fulfill({ json: APPLIED });
  });
  await card(page).getByTestId('import-file').setInputFiles(file(ONE));
  await card(page).getByTestId('import-preview').click();
  await card(page).getByTestId('import-apply').click();
  const go = card(page).getByTestId('import-confirm-apply');
  await go.click();
  await expect.poll(() => applies.length).toBe(1);
  // While it runs the button is off, and the buttons beside it too; a click, or Enter, does nothing.
  await expect(go).toBeDisabled();
  await expect(card(page).getByTestId('import-confirm-cancel')).toBeDisabled();
  await go.click({ force: true });
  await page.keyboard.press('Enter');
  release();
  const done = card(page).getByTestId('import-done');
  await expect(done).toBeVisible();
  expect(applies).toHaveLength(1);
  // The button the person pressed is gone: the focus moves to what answers (not to the page's body).
  await expect(done.getByRole('heading')).toBeFocused();
  await expect(done.getByRole('heading')).toContainText('Imported 1 entry');
  await expect(card(page).getByTestId('import-apply')).toBeDisabled();
});

test('api_014 import: nothing left to add when the import ran is said as such, not as an import', async ({ page }) => {
  await signIn(page);
  await open(page);
  // What the server answers with `200` and `applied: false`: a rule expired between the preview and the apply, say.
  const NONE = { ...PREVIEW, applied: false, dryRun: false, impact: 'Nothing to add.', summary: { ...PREVIEW.summary, add: 0 }, entries: [] };
  await page.route('**/api/v1/settings/import**', (r) => r.fulfill({ json: new URL(r.request().url()).searchParams.get('dryRun') === 'false' ? NONE : PREVIEW }));
  await card(page).getByTestId('import-file').setInputFiles(file(ONE));
  await card(page).getByTestId('import-preview').click();
  await card(page).getByTestId('import-apply').click();
  await card(page).getByTestId('import-confirm-apply').click();
  const none = card(page).getByTestId('import-nothing');
  await expect(none).toBeVisible();
  await expect(none).toContainText('Nothing was imported');
  await expect(none).toContainText('Preview the file again');
  await expect(card(page).getByTestId('import-done')).toHaveCount(0);
  await expect(card(page)).not.toContainText(/Imported \d/);
  await expect(none.getByRole('heading')).toBeFocused();
  // The old preview is spent here too.
  await expect(card(page).getByTestId('import-result')).toHaveCount(0);
  await expect(card(page).getByTestId('import-apply')).toBeDisabled();
});

test('api_014 import: a file chosen while the preview of another is on its way is not shown that preview', async ({ page }) => {
  await signIn(page);
  await open(page);
  let release!: () => void;
  const held = new Promise<void>((done) => (release = done));
  const bodies: (string | null)[] = [];
  await page.route('**/api/v1/settings/import**', async (r) => {
    bodies.push(r.request().postData());
    await held;
    return r.fulfill({ json: PREVIEW });
  });
  await card(page).getByTestId('import-file').setInputFiles(file(ONE, 'first.toml'));
  await card(page).getByTestId('import-preview').click();
  await expect.poll(() => bodies.length).toBe(1);
  await card(page).getByTestId('import-file').setInputFiles(file(TWO, 'second.toml'));
  await expect(card(page).getByText('Chosen: ')).toContainText('second.toml');
  release();
  // The answer for the first file comes, and the page shows nothing of it: it is not the file that is chosen.
  await expect(card(page).getByTestId('import-preview')).toBeEnabled();
  await expect(card(page).getByTestId('import-result')).toHaveCount(0);
  await expect(card(page).getByTestId('import-apply')).toBeDisabled();
  await expect(card(page).getByTestId('import-stale')).toHaveCount(0);
  await card(page).getByTestId('import-preview').click();
  await expect(card(page).getByTestId('import-apply')).toBeEnabled();
  expect(bodies).toEqual([ONE, TWO]);
});

test('api_014 import: of two files chosen one after the other the second is the file, even when the first is read last', async ({ page }) => {
  await signIn(page);
  await open(page);
  // Reading `slow.toml` waits until the test lets it go; `letGo()` answers after the page has acted on the read.
  await page.evaluate(() => {
    const read = File.prototype.arrayBuffer;
    const slot = window as unknown as { letGo?: () => Promise<void> };
    File.prototype.arrayBuffer = function (this: File) {
      if (this.name !== 'slow.toml') return read.call(this);
      return new Promise<ArrayBuffer>((resolve) => {
        slot.letGo = async () => {
          resolve(await read.call(this));
          // A timer runs after the microtasks that follow the read: the page has taken the file, or ignored it.
          await new Promise<void>((done) => setTimeout(done, 0));
        };
      });
    };
  });
  const bodies: (string | null)[] = [];
  await page.route('**/api/v1/settings/import**', (r) => {
    bodies.push(r.request().postData());
    return r.fulfill({ json: PREVIEW });
  });
  await card(page).getByTestId('import-file').setInputFiles(file(ONE, 'slow.toml'));
  await page.waitForFunction(() => typeof (window as unknown as { letGo?: unknown }).letGo === 'function');
  await card(page).getByTestId('import-file').setInputFiles(file(TWO, 'quick.toml'));
  const chosen = card(page).getByText('Chosen: ');
  await expect(chosen).toContainText('quick.toml');
  await page.evaluate(() => (window as unknown as { letGo: () => Promise<void> }).letGo());
  await expect(chosen).toContainText('quick.toml');
  await expect(chosen).not.toContainText('slow.toml');
  await card(page).getByTestId('import-preview').click();
  await expect(card(page).getByTestId('import-result')).toBeVisible();
  expect(bodies).toEqual([TWO]);
});

test('api_014 import: the entries to add are listed open when there are few, and closed when there are many', async ({ page }) => {
  await signIn(page);
  await open(page);
  const many = (n: number) => ({ ...PREVIEW, summary: { ...PREVIEW.summary, add: n }, entries: Array.from({ length: n }, (_, i) => ({ kind: 'client', name: `mock-tv-${i}`, outcome: 'add' })) });
  let answer: ReturnType<typeof many> = many(10);
  await page.route('**/api/v1/settings/import**', (r) => r.fulfill({ json: answer }));
  await card(page).getByTestId('import-file').setInputFiles(file(ONE));
  await card(page).getByTestId('import-preview').click();
  const added = card(page).getByTestId('import-added');
  // Ten are few: the names are on the page, to be read before Import is pressed.
  await expect(added).toHaveJSProperty('open', true);
  await expect(added.getByText('mock-tv-9')).toBeVisible();
  answer = many(11);
  await card(page).getByTestId('import-preview').click();
  await expect(card(page).getByTestId('import-count-add').locator('b')).toHaveText('11');
  await expect(added).toHaveJSProperty('open', false);
  await expect(added.locator('summary')).toContainText('Entries to add (11)');
  await expect(added.getByText('mock-tv-9')).toBeHidden();
  await added.locator('summary').click();
  await expect(added.getByText('mock-tv-9')).toBeVisible();
});

// REQ: API-014 — a word from the server or from a file is data: the name of an object's own member (`constructor`, `__proto__`,
// `toString`) is a word like any other, never something that is looked up in a table of the page or written into one.
test('api_014 words from the server that are names of JavaScript objects are shown as words and change nothing', async ({ page }) => {
  await signIn(page);
  await open(page);
  await page.route('**/api/v1/settings/export**', (r) =>
    r.fulfill({
      status: 200,
      contentType: 'application/toml',
      body: `${header(['client'])}\n[[telltale_settings.left_out]]\nkind = "constructor"\nname = "n1"\nreason = "constructor"\n\n[[telltale_settings.values_removed]]\nkind = "__proto__"\nname = "n2"\nfields = ["url"]\n\n[[client]]\nname = "x"\n`,
    }),
  );
  const ODD = {
    ...PREVIEW,
    kinds: ['client', '__proto__', 'constructor'],
    summary: { ...PREVIEW.summary, add: 1, conflict: 1 },
    entries: [
      { kind: '__proto__', name: 'p', outcome: 'add' },
      { kind: 'client', name: 'q', outcome: 'toString' },
      { kind: 'constructor', name: 'c', outcome: 'conflict', reason: 'a stored entry' },
    ],
  };
  await page.route('**/api/v1/settings/import**', (r) => r.fulfill({ json: ODD }));
  await card(page).getByTestId('export-run').click();
  const left = card(page).getByTestId('export-left-out');
  await expect(left).toContainText('constructor');
  await expect(left).not.toContainText('native code');
  await expect(card(page).getByTestId('export-values-removed')).toContainText('__proto__');
  await card(page).getByTestId('import-file').setInputFiles(file(ONE));
  await card(page).getByTestId('import-preview').click();
  await expect(card(page).getByTestId('import-result')).toBeVisible();
  // The kinds table has a row for each word, with its own counts.
  await expect(card(page).getByTestId('import-kind-__proto__')).toContainText('__proto__');
  await expect(card(page).getByTestId('import-kind-__proto__').locator('td').nth(1)).toHaveText('1');
  await expect(card(page).getByTestId('import-kind-constructor')).toContainText('constructor');
  await expect(card(page).getByTestId('import-kind-constructor').locator('td').nth(3)).toHaveText('1');
  const problems = card(page).getByTestId('import-problems');
  await expect(problems).toContainText('toString');
  for (const part of [problems, card(page).getByTestId('import-kinds-table')]) await expect(part).not.toContainText('native code');
  // Nothing was written into every object of the page.
  expect(await page.evaluate(() => ({ add: 'add' in {}, conflict: 'conflict' in {}, members: Object.keys(Object.prototype) }))).toEqual({ add: false, conflict: false, members: [] });
});

test('api_014 import: the configuration moves after the preview (the real server): the page says to preview again, and not what a script should do', async ({ page }) => {
  await signIn(page);
  const h = await csrf(page);
  await open(page);
  await card(page).getByTestId('import-file').setInputFiles(file(ONE.replace('mock-tv', 'ex-late').replace('192.0.2.65', '192.0.2.67')));
  await card(page).getByTestId('import-preview').click();
  await expect(card(page).getByTestId('import-apply')).toBeEnabled();
  // Someone else changes the configuration: the version the preview has is out of date.
  const moved = await page.request.put('/api/v1/clients/ex-bump', { headers: h, data: { match: ['192.0.2.68'], groups: ['default'] } });
  expect(moved.status()).toBe(200);
  await card(page).getByTestId('import-apply').click();
  await card(page).getByTestId('import-confirm-apply').click();
  const error = card(page).getByTestId('transfer-error');
  await expect(error).toBeVisible();
  await expect(error).toContainText('The configuration changed since the preview. Preview the file again.');
  // The server's own hint (to re-read the clients and retry with If-Match) is for a program: the page does not show it.
  for (const words of ['Re-read', 'If-Match', 'ETag', 'GET /api/v1']) await expect(error, words).not.toContainText(words);
  expect(await namesOf(page, 'clients')).not.toContain('ex-late');
  await expect(card(page).getByTestId('import-apply')).toBeDisabled();
  // And a new preview of the same file works.
  await card(page).getByTestId('import-preview').click();
  await expect(card(page).getByTestId('import-apply')).toBeEnabled();
});

test('api_014 export: the downloaded file is what the API answers, byte for byte', async ({ page }) => {
  await signIn(page);
  await seed(page);
  await open(page);
  const [download] = await Promise.all([page.waitForEvent('download'), card(page).getByTestId('export-run').click()]);
  const got = readFileSync((await download.path())!);
  const wanted = await (await page.request.get(`/api/v1/settings/export?kinds=${KINDS.filter((k) => k !== 'anomaly_mute').join(',')}`)).body();
  // The time it was made is the one line that differs; everything else, down to the last byte, is the same.
  const same = (b: Buffer) => b.toString('latin1').replace(/created = "[^"]*"/, 'created = ""');
  expect(got.length).toBeGreaterThan(300);
  expect(same(got)).toBe(same(wanted));
  expect([...got.subarray(0, 3)], 'no byte order mark').not.toEqual([0xef, 0xbb, 0xbf]);
  expect(got.at(-1)).toBe(wanted.at(-1));
  expect(got.includes(13), 'no carriage return').toBe(false);
});

test('api_014 the card loads when the tab opens, and a chunk the server no longer has says to reload', async ({ page }) => {
  await signIn(page);
  await page.route('**/assets/SettingsTransfer-*.js', (r) => r.abort());
  await page.goto('/#/settings?tab=backup');
  await expect(page.getByTestId('backup-tab')).toBeVisible();
  await expect(page.getByTestId('settings-transfer-stale')).toBeVisible();
  await expect(page.getByTestId('settings-transfer-stale').getByRole('button', { name: 'Reload' })).toBeVisible();
  await expect(card(page)).toHaveCount(0);
});

// A mock of the answer the server gives to an export, to see the page with long names, an inherited note and every part.
const EXPORT = `# preamble
${header(['upstream', 'list', 'client', 'record'])}inherited_left_out = true

[[telltale_settings.left_out]]
kind = "upstream"
name = "a-very-long-upstream-name-that-keeps-going-and-going-without-a-single-break-in-it-at-all"
reason = "path"

[[telltale_settings.left_out]]
kind = "list"
name = "local-hosts"
reason = "file"

[[telltale_settings.values_removed]]
kind = "upstream"
name = "corp-dns"
fields = ["url", "headers.Authorization"]

[[upstream]]
name = "corp-dns"
url = "https://dns.example/dns-query?key="

[[client]]
name = "mock-tv"
match = ["aa:bb:cc:dd:ee:ff"]
groups = ["default"]

[[record]]
name = "nas.home.arpa"
type = "A"
value = "192.168.1.5"

[[record]]
name = "nas.home.arpa"
type = "AAAA"
value = "fd00::5"
`;
const MANY = {
  ...PREVIEW,
  summary: { add: 1, unchanged: 2, conflict: 1, refused: 1, needs_value: 1, left_out: 1, not_selected: 3 },
  warnings: ['The file was written without 1 entry (see its `left_out`): they are not in it.'],
  entries: [
    { kind: 'client', name: 'mock-tv', outcome: 'add' },
    { kind: 'client', name: 'a-very-long-device-name-that-keeps-going-and-going-without-a-single-break-in-it', outcome: 'conflict', origin: 'stored', reason: 'a different entry of this name is stored here' },
    { kind: 'client', name: 'same-tv', outcome: 'unchanged', origin: 'stored', warnings: ['a credential in the file is not compared'] },
    { kind: 'client', name: 'same-two', outcome: 'unchanged', origin: 'stored' },
    { kind: 'list', name: 'bad-list', outcome: 'refused', reason: 'the list names a file on this machine, which is never imported' },
    { kind: 'upstream', name: 'corp-dns', outcome: 'needs_value', fields: ['url', 'headers.Authorization'], reason: 'a credential was taken out of this entry' },
    { kind: 'rule', name: 'r-old', outcome: 'left_out', reason: 'it has expired' },
  ],
};

for (const lang of ['', 'en-XA']) {
  test(`api_014 no sideways scroll at 360 px with every result and the confirmation open${lang ? ' (pseudo-locale)' : ''}`, async ({ page }) => {
    await page.setViewportSize({ width: 360, height: 740 });
    await signIn(page);
    // This test measures the card, not the banners of the app's shell. The shared test server raises the masked-clients
    // banner after the specs that send it queries from one address (ops_003), and for how long depends on the runner's
    // speed; with the pseudo-locale's unbroken padding that banner is wider than 360 px. Take the shell's banners away.
    await page.route('**/api/v1/system/info', async (r) => {
      const real = await r.fetch();
      await r.fulfill({ response: real, json: { ...(await real.json()), clientIpsMasked: null, queryLog: true, maintenance: null } });
    });
    await page.route('**/api/v1/settings/export**', (r) =>
      r.fulfill({ status: 200, contentType: 'application/toml', headers: { 'content-disposition': 'attachment; filename="telltale-settings-2026-12-11.toml"' }, body: EXPORT }),
    );
    // One preview with every outcome, then one that can be applied (the confirmation).
    let apply = false;
    await page.route('**/api/v1/settings/import**', (r) => r.fulfill({ json: apply ? PREVIEW : MANY }));
    await page.goto(`/${lang ? `?lang=${lang}` : ''}#/settings?tab=backup`);
    await expect(card(page)).toBeVisible();
    await card(page).getByTestId('export-run').click();
    await expect(card(page).getByTestId('export-result')).toBeVisible();
    const overflow = () =>
      page.evaluate(async () => {
        await document.fonts.ready;
        let last = -1;
        let held = 0;
        for (let frame = 0; frame < 120 && held < 6; frame++) {
          await new Promise<void>((done) => requestAnimationFrame(() => done()));
          const now = document.documentElement.scrollWidth;
          held = now === last ? held + 1 : 0;
          last = now;
        }
        const wide = document.documentElement.clientWidth;
        // What sticks out, when something does: the elements past the edge that no scrolling box above them clips.
        const out: string[] = [];
        const name = (el: Element) => `${el.tagName.toLowerCase()}.${String(el.getAttribute('class') ?? '').split(' ').join('.')}`;
        for (const el of document.body.querySelectorAll('*')) {
          const r = el.getBoundingClientRect();
          // Past the edge (and which scrolling box clips it, if one does).
          if (r.width > 0 && r.right > wide + 0.5) {
            let clip = '';
            for (let p = el.parentElement; p && p !== document.body && !clip; p = p.parentElement) if (getComputedStyle(p).overflowX !== 'visible') clip = name(p);
            out.push(`past ${name(el)} right=${Math.round(r.right)} clip=${clip || 'none'} "${(el.textContent ?? '').trim().slice(0, 30)}"`);
          }
          // A box that is not a scrolling one but whose content is wider than it is.
          if (getComputedStyle(el).overflowX === 'visible' && el.scrollWidth > el.clientWidth + 1 && el.clientWidth > 0) out.push(`wider ${name(el)} scroll=${el.scrollWidth} client=${el.clientWidth}`);
        }
        return { px: document.documentElement.scrollWidth - wide, out: out.slice(0, 14) };
      });
    let seen = await overflow();
    expect(seen.px, `the export result: ${seen.out.join(' | ')}`).toBeLessThanOrEqual(0);
    await card(page).getByTestId('import-file').setInputFiles(file(ONE));
    await card(page).getByTestId('import-preview').click();
    await expect(card(page).getByTestId('import-result')).toBeVisible();
    seen = await overflow();
    expect(seen.px, `the results: ${seen.out.join(' | ')}`).toBeLessThanOrEqual(0);
    apply = true;
    await card(page).getByTestId('import-preview').click();
    await expect(card(page).getByTestId('import-apply')).toBeEnabled();
    await card(page).getByTestId('import-apply').click();
    await expect(card(page).getByTestId('import-confirm')).toBeVisible();
    seen = await overflow();
    expect(seen.px, `the confirmation: ${seen.out.join(' | ')}`).toBeLessThanOrEqual(0);
  });
}
