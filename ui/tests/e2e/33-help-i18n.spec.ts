// REQ: API-012 (ADR-333) — the translated in-app help in the browser against the real server: an English page asks
// for no help file; a page in another language fetches it once, shows each translated field and marks the English
// it keeps, falls back to English when the file cannot be fetched and asks again when a panel is opened, and fits
// at 360 px. The build ships the committed help file (still empty), so a fixture of made-up marker text is served
// in its place. The check of the files themselves is 7-i18n-help.spec.ts. The tests sign in once for real as the
// suite's admin (as 9-devpack.spec.ts does; the admin is created from the setup token when this file runs alone).
import { expect, test, type Browser, type BrowserContext, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { failOnPageErrors, listen } from './page-errors';

failOnPageErrors(test);

const UI = resolve(import.meta.dirname, '../..');
const ADMIN = { user: 'admin', pass: 'correct horse battery' };
const FILE = '**/assets/locales/help-fr-FR-*.json';
const HELP_FILE = /\/assets\/locales\/help-/;
type Topic = Record<string, string>;
const TOPIC = (JSON.parse(readFileSync(join(UI, '../docs/help/topics.json'), 'utf8')).topics as Topic[]).find((t) => t.id === 'how-it-works') as Topic;
// Translated: title, term, summary, when. Not in the file: example. Refused by the page: caution (a direction
// override). Never read: docs, diagram.
const FIXTURE = {
  'how-it-works': {
    title: 'Qa-title-zeta',
    term: 'Qa-term-zeta',
    summary: 'Qa-summary-zeta youtube.com',
    when: 'Qa-when-zeta',
    caution: 'Qa\u202E-caution-zeta',
    docs: 'https://evil.example/',
    diagram: 'refused',
  },
};

let signedIn: { cookies: Awaited<ReturnType<BrowserContext['storageState']>>['cookies']; origins: [] };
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
  } else {
    await page.getByLabel('Username', { exact: true }).fill(ADMIN.user);
    await page.getByLabel('Password', { exact: true }).fill(ADMIN.pass);
    await page.getByRole('button', { name: 'Sign in' }).click();
  }
  await expect(page.getByRole('heading', { name: 'Dashboard' }).first()).toBeVisible({ timeout: 30_000 });
  signedIn = { cookies: (await context.storageState()).cookies, origins: [] };
  await context.close();
});

/** A signed-in context, its page, and the help files the page has asked for. */
async function fresh(browser: Browser, width?: number) {
  const context = await browser.newContext({ baseURL: test.info().project.use.baseURL, locale: 'en-US', storageState: signedIn, viewport: width ? { width, height: 800 } : undefined });
  const page = await context.newPage();
  listen(page);
  const asked: string[] = [];
  page.on('request', (r) => {
    if (HELP_FILE.test(r.url())) asked.push(new URL(r.url()).pathname);
  });
  return { context, page, asked };
}
const serve = (page: Page, body: object) => page.route(FILE, (route) => route.fulfill({ contentType: 'application/json', body: JSON.stringify(body) }));
const button = (page: Page) => page.locator('button[data-help="how-it-works"]').first();
const panel = (page: Page) => page.getByTestId('help-panel');
const heading = (page: Page) => page.locator('.drawer header h2');
/** The paragraph under the panel's n-th heading (when, example, careful). */
const part = (page: Page, n: number) => panel(page).locator('h3 + p').nth(n);
const effective = (page: ReturnType<typeof part>) => page.evaluate((e) => e.closest('[lang]')?.getAttribute('lang') ?? null);
/** Every "?" of the page that has drawn, so a request made at mount has been made. */
const drawn = (page: Page) => expect(button(page)).toBeVisible();

test('api_012 help an English page and the pseudo-locale ask for no help file', async ({ browser }) => {
  for (const [url, lang] of [
    ['/#/', 'en'],
    ['/?lang=en-XA#/', 'en-XA'],
  ]) {
    const { context, page, asked } = await fresh(browser);
    await page.goto(url);
    await expect(page.locator('html')).toHaveAttribute('lang', lang);
    await button(page).click();
    await expect(panel(page)).toBeVisible();
    if (lang === 'en') await expect(panel(page).locator('p.lead')).toHaveText(TOPIC.summary);
    await expect(page.locator('.drawer [lang]')).toHaveCount(0);
    expect(asked, url).toEqual([]);
    await context.close();
  }
});

test('api_012 help a translated page shows the help translation and marks the English it keeps', async ({ browser }) => {
  const { context, page, asked } = await fresh(browser);
  await serve(page, FIXTURE);
  await page.goto('/?lang=fr-FR#/');
  await expect(page.locator('html')).toHaveAttribute('lang', 'fr-FR');
  // The tooltip and the name a screen reader says, before any panel is opened.
  await expect(button(page)).toHaveAttribute('title', 'Qa-title-zeta');
  await expect(button(page)).toHaveAccessibleName(/Qa-title-zeta/);
  await button(page).click();
  await expect(heading(page)).toHaveText('Qa-title-zeta');
  await expect(page.getByRole('dialog', { name: 'Qa-title-zeta' })).toBeVisible();
  await expect(panel(page).locator('p.lead')).toHaveText('Qa-summary-zeta youtube.com');
  await expect(part(page, 0)).toHaveText('Qa-when-zeta');
  await expect(panel(page).locator('p.muted b')).toHaveText('Qa-term-zeta');
  // Translated text is the page's language: no mark of its own.
  for (const el of [heading(page), panel(page).locator('p.lead'), part(page, 0), panel(page).locator('p.muted b')]) expect(await effective(el)).toBe('fr-FR');
  // Not in the file, and refused: English, marked as English.
  await expect(part(page, 1)).toHaveText(TOPIC.example);
  await expect(part(page, 2)).toHaveText(TOPIC.caution);
  for (const el of [part(page, 1), part(page, 2)]) expect(await effective(el)).toBe('en');
  // The link and the diagram are the English file's.
  await expect(panel(page).locator('a[target="_blank"]')).toHaveAttribute('href', /github\.com\/paimonsoror\/telltaledns\/blob\/main\/docs\//);
  // One request for every "?" of the page.
  expect(asked).toHaveLength(1);
  await context.close();
});

test('api_012 help a help file that cannot be fetched leaves English, and a panel asks again', async ({ browser }) => {
  const { context, page, asked } = await fresh(browser);
  let fail = true;
  await page.route(FILE, (route) => (fail ? route.abort('failed') : route.fulfill({ contentType: 'application/json', body: JSON.stringify(FIXTURE) })));
  const failed = page.waitForEvent('requestfailed', (r) => HELP_FILE.test(r.url()));
  await page.goto('/?lang=fr-FR#/');
  await drawn(page);
  await failed;
  await expect(button(page)).toHaveAttribute('title', TOPIC.title);
  expect(asked).toHaveLength(1);
  fail = false;
  await button(page).click();
  await expect(heading(page)).toHaveText('Qa-title-zeta');
  expect(asked).toHaveLength(2);
  // Once it has arrived, nothing asks again.
  await page.keyboard.press('Escape');
  await button(page).click();
  await expect(heading(page)).toHaveText('Qa-title-zeta');
  expect(asked).toHaveLength(2);
  await context.close();
});

test('api_012 help the committed help file is served, and what it lacks is English', async ({ browser }) => {
  const { context, page, asked } = await fresh(browser);
  const answered = page.waitForResponse((r) => HELP_FILE.test(r.url()));
  await page.goto('/?lang=fr-FR#/');
  const res = await answered;
  expect(res.status()).toBe(200);
  // What the build ships of docs/help/fr-FR.json: topic ids to the translated fields.
  const shipped = (await res.json()) as Record<string, Record<string, string>>;
  await button(page).click();
  const lead = panel(page).locator('p.lead');
  await expect(lead).toHaveText(shipped['how-it-works']?.summary ?? TOPIC.summary);
  expect(await effective(lead)).toBe(shipped['how-it-works']?.summary ? 'fr-FR' : 'en');
  expect(asked).toHaveLength(1);
  await context.close();
});

test('api_012 help a translated panel fits at 360 px', async ({ browser }) => {
  const long = (s: string) => `Qa-${s} `.repeat(30).trim();
  const { context, page } = await fresh(browser, 360);
  await serve(page, { 'how-it-works': { title: 'Qa-titre qui prend beaucoup plus de place que le titre anglais', term: long('term'), summary: long('summary'), when: long('when'), example: long('example'), caution: long('caution') } });
  await page.goto('/?lang=fr-FR#/');
  await button(page).click();
  await expect(panel(page).locator('p.lead')).toContainText('Qa-summary');
  const overflow = await page.locator('.drawer .body').evaluate((e) => e.scrollWidth - e.clientWidth);
  expect(overflow).toBeLessThanOrEqual(0);
  const box = await page.locator('.drawer').boundingBox();
  expect(box!.x).toBeGreaterThanOrEqual(0);
  expect(box!.x + box!.width).toBeLessThanOrEqual(360);
  await context.close();
});
