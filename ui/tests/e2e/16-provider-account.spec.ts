// REQ: API-004, API-003 (ADR-034) — Settings for an account that signs in with a provider: Settings -> Account says which
// provider and offers neither the Change password form nor the Two-factor card (an account of this server keeps both),
// and Settings -> Users shows no HTTP Basic switch on a provider row (one that is already on keeps its switch, so it can be
// turned off) and no "off" for the two-factor of a row that has none. The test server has no provider, so each test gives the
// page the answers of a server that has one: the real answer of `GET /auth/status` with the signed-in user's provider set
// and the list of providers, and the real list of users with provider rows added. Expects the admin 1-ui.spec.ts leaves; run
// alone, the first `beforeAll` makes it from the setup token, as 15-settings-transfer.spec.ts does.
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

async function signIn(page: Page) {
  await page.goto('/');
  await page.getByLabel('Username', { exact: true }).fill(ADMIN.user);
  await page.getByLabel('Password', { exact: true }).fill(ADMIN.pass);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Dashboard' }).first()).toBeVisible({ timeout: 30_000 });
}

/** The answer of `GET /auth/status` of a server with the providers `oidc`, for the signed-in user with `over` set on it. */
async function asProviderAccount(page: Page, over: Record<string, unknown>, oidc: { id: string; name: string }[]) {
  await page.route('**/api/v1/auth/status', async (route) => {
    const res = await route.fetch();
    const body = await res.json();
    await route.fulfill({ response: res, json: { ...body, oidc, user: body.user && { ...body.user, ...over } } });
  });
}

/** The page reads `GET /auth/status` when it loads, and a change of the address after `#` does not load it again: load it again. */
async function openAccount(page: Page) {
  await page.goto('/#/settings?tab=account');
  await page.reload();
}

const user = (over: Record<string, unknown>) => ({ createdUnixSeconds: 1, disabled: false, role: 'viewer', ...over });
const heading = (page: Page, name: RegExp | string) => page.getByRole('heading', { name });

test('api_004 Settings Account of a provider account names the provider and offers no password or two-factor', async ({ page }) => {
  await signIn(page);
  await asProviderAccount(page, { oidcProvider: 'kc' }, [{ id: 'kc', name: 'Keycloak' }]);
  await openAccount(page);
  await expect(heading(page, /^Account/)).toBeVisible();
  const note = page.getByTestId('provider-account');
  await expect(note).toHaveText('Signs in with Keycloak; its password and two-factor sign-in are managed there.');
  // Neither the form nor the card, and nothing in them to use.
  await expect(heading(page, 'Change password')).toHaveCount(0);
  await expect(heading(page, /^Two-factor sign-in/)).toHaveCount(0);
  await expect(page.getByLabel('Current password')).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Set up two-factor sign-in' })).toHaveCount(0);
  // The rest of the tab is where it was.
  await expect(page.getByTestId('icons-card')).toBeVisible();
});

test('api_004 Settings Account falls back to the provider id when the server no longer lists the provider', async ({ page }) => {
  await signIn(page);
  await asProviderAccount(page, { oidcProvider: 'gone' }, []);
  await openAccount(page);
  await expect(page.getByTestId('provider-account')).toHaveText('Signs in with gone; its password and two-factor sign-in are managed there.');
  await expect(heading(page, 'Change password')).toHaveCount(0);
});

test('api_004 Settings Account of an account of this server keeps the password form and the two-factor card', async ({ page }) => {
  await signIn(page);
  // A server with a provider: the account is still its own, and nothing about the provider shows.
  await asProviderAccount(page, {}, [{ id: 'kc', name: 'Keycloak' }]);
  await openAccount(page);
  await expect(heading(page, 'Change password')).toBeVisible();
  await expect(heading(page, /^Two-factor sign-in/)).toBeVisible();
  await expect(page.getByLabel('Current password')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Set up two-factor sign-in' })).toBeVisible();
  await expect(page.getByTestId('provider-account')).toHaveCount(0);
});

test('api_004 Settings Users shows no HTTP Basic switch on a provider row, unless it is already on', async ({ page }) => {
  await signIn(page);
  await page.route('**/api/v1/users', async (route) => {
    if (route.request().method() !== 'GET') return route.fallback();
    const res = await route.fetch();
    const body = await res.json();
    const rows = [
      user({ id: 9001, username: 'prov-ana', oidcProvider: 'kc', totpEnabled: false, allowBasicApi: false }),
      user({ id: 9002, username: 'prov-bob', oidcProvider: 'kc', totpEnabled: true, allowBasicApi: true }),
    ];
    await route.fulfill({ response: res, json: { ...body, items: [...body.items, ...rows] } });
  });
  await page.goto('/#/settings?tab=users');
  const row = (name: string) => page.getByRole('row').filter({ has: page.getByText(name, { exact: true }) });
  const cell = (name: string, i: number) => row(name).getByRole('cell').nth(i);
  await expect(row('prov-ana')).toBeVisible();

  // An account of this server: the switch, as before.
  await expect(page.getByRole('switch', { name: 'HTTP Basic for admin' })).toBeVisible();
  // A provider row without HTTP Basic: a dash, no switch; its two-factor is a dash, not "off".
  await expect(page.getByRole('switch', { name: 'HTTP Basic for prov-ana' })).toHaveCount(0);
  // (a reader of the page hears "off" after the dash)
  await expect(cell('prov-ana', 3)).toHaveText(/^–\s*off$/);
  await expect(cell('prov-ana', 2)).toHaveText(/^–\s*off$/);
  await expect(cell('prov-ana', 3).locator('.sr-only')).toHaveText('off');
  await expect(cell('prov-ana', 2).locator('.sr-only')).toHaveText('off');
  // One that has it on keeps the switch (checked), so an administrator can turn it off; and a two-factor that is on keeps its Reset.
  await expect(page.getByRole('switch', { name: 'HTTP Basic for prov-bob' })).toBeChecked();
  await expect(cell('prov-bob', 2).getByRole('button', { name: 'Reset' })).toBeVisible();
  await expect(cell('prov-bob', 2)).toContainText('on');
});
