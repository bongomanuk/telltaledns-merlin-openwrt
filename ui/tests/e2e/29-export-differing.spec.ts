// REQ: API-014, OPS-005 (ADR-313; GitHub issue #201, step B) — Settings → Backup & restore → Export, "Only what differs from the
// config files": the real server compares what is stored with its config file and writes the entries that differ, for pasting
// into the config file (never for importing). The page asks for it, requires the answer to say `differing = true` (an older node
// ignores the option and answers with the full export: nothing is saved then), downloads the file, and says which entries
// replace a table of the config file. What it seeds it removes again.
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

async function signIn(page: Page) {
  await page.goto('/');
  await page.getByLabel('Username', { exact: true }).fill(ADMIN.user);
  await page.getByLabel('Password', { exact: true }).fill(ADMIN.pass);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Dashboard' }).first()).toBeVisible({ timeout: 30_000 });
}

const csrf = async (page: Page) => ({ 'x-csrf-token': (await (await page.request.get('/api/v1/auth/status')).json()).csrfToken as string });

/** A device and a list the config file does not have (added), and the file's own list `e2e-block` with one tuning field
 * changed (an override), and an upstream with a key in its address and a header value (the export takes them out). */
async function seed(page: Page) {
  const h = await csrf(page);
  const put = async (path: string, data: unknown) => {
    const r = await page.request.put(`/api/v1/${path}`, { headers: h, data });
    expect(r.status(), `PUT ${path}: ${await r.text()}`).toBe(200);
  };
  await put('clients/ex-d-tv', { match: ['aa:bb:cc:dd:ee:29'], groups: ['default'] });
  await put('lists/ex-d-list', { rules: ['||ex-d-ads.example^'] });
  await put('lists/e2e-block', { rules: ['||ads.e2e.test^'], stale_after_days: 30 });
  await put('upstreams/ex-d-corp', { url: 'https://127.0.0.1:9/dns-query?key=EXD-KEY', headers: { Authorization: 'Bearer EXD-SECRET' } });
}

async function unseed(page: Page) {
  const h = await csrf(page);
  for (const path of ['clients/ex-d-tv', 'lists/ex-d-list', 'lists/e2e-block', 'upstreams/ex-d-corp']) {
    await page.request.delete(`/api/v1/${path}`, { headers: h });
  }
}

const card = (page: Page) => page.getByTestId('settings-transfer');
async function open(page: Page) {
  await page.goto('/#/settings?tab=backup');
  await expect(card(page)).toBeVisible();
}

test('api_014 export differing: the checkbox is off by default, the file says what it is, and the page names what replaces a table of the config file', async ({ page }) => {
  await signIn(page);
  await seed(page);
  await open(page);
  const box = card(page).getByTestId('export-differing');
  await expect(box).not.toBeChecked();
  await expect(card(page)).toContainText('For pasting into your config file');
  await box.check();
  const [download] = await Promise.all([page.waitForEvent('download'), card(page).getByTestId('export-run').click()]);
  expect(download.suggestedFilename()).toMatch(/^telltale-settings-differing-.*\.toml$/);
  const text = readFileSync((await download.path())!, 'utf8');
  expect(text).toContain('differing = true');
  expect(text).toContain('PASTING INTO your config file');
  // The entries the config file does not have are in the file; credentials never are.
  expect(text).toContain('ex-d-tv');
  expect(text).toContain('ex-d-list');
  expect(text).not.toContain('EXD-KEY');
  expect(text).not.toContain('EXD-SECRET');
  expect(text).not.toContain('(hidden)');
  // The override is named with its fields and in a sentence of the file's own comments.
  expect(text).toContain('[[list]] name = "e2e-block" replaces your file\'s table of that name');
  const result = card(page).getByTestId('export-result');
  await expect(result).toBeVisible();
  await expect(card(page).getByTestId('export-differing-note')).toContainText('paste its tables into your config file');
  const overrides = card(page).getByTestId('export-overrides');
  await expect(overrides).toContainText('e2e-block');
  await expect(overrides).toContainText('stale_after_days');
  await expect(card(page).getByTestId('export-values-removed')).toContainText('ex-d-corp');
  // The import refuses the very file the page just saved.
  const r = await page.request.post('/api/v1/settings/import', { headers: { ...(await csrf(page)), 'content-type': 'text/plain' }, data: text });
  expect(r.status()).toBe(400);
  expect(await r.text()).toContain('not a settings file to import');
});

test('api_014 export differing: an older node that ignores the option and answers with the full export is refused, and nothing is saved', async ({ page }) => {
  await signIn(page);
  await open(page);
  const full = '[telltale_settings]\nformat = 1\ncreated = "2026-12-21T00:00:00Z"\nfrom = "0.13.0"\nkinds = ["client"]\n\n[[client]]\nname = "tv"\nmatch = ["10.0.0.9"]\n';
  await page.route('**/api/v1/settings/export**', (r) =>
    r.fulfill({ status: 200, contentType: 'application/toml', headers: { 'content-disposition': 'attachment; filename="telltale-settings-2026-12-21.toml"' }, body: full }),
  );
  await card(page).getByTestId('export-differing').check();
  let saved = false;
  page.on('download', () => (saved = true));
  await card(page).getByTestId('export-run').click();
  await expect(card(page).getByTestId('transfer-error')).toContainText('not the one for what differs');
  await expect(card(page).getByTestId('export-result')).toHaveCount(0);
  expect(saved).toBe(false);
  // Without the option the same answer is a download, as before.
  await card(page).getByTestId('export-differing').uncheck();
  const [download] = await Promise.all([page.waitForEvent('download'), card(page).getByTestId('export-run').click()]);
  expect(readFileSync((await download.path())!, 'utf8')).toBe(full);
});
