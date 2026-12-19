// REQ: API-007, API-003, API-006, API-004, API-005, CLU-013, OBS-035 — the Settings pages and what their buttons do while a request
// runs and after a click: the download links are drawn as buttons (#203), a copy says Copied and the recovery codes can be copied
// (#204), a button that sends a request is disabled while it runs (#205), the captions of the Query handling cards are inside
// their cards (#206), Revoke asks twice (#207), a provider account's role says who sets it (#208), the group of an agent token is
// chosen from the groups there are (#209) and the audit log has a text filter (#210). The test server is the real one; where a
// test needs an answer it does not have (a provider row, a held request, an audit page of its own) it gives the page one with a
// route, as 16-provider-account.spec.ts does. Expects the admin 1-ui.spec.ts leaves; run alone, the first `beforeAll` makes it
// from the setup token. What a test makes it removes again.
import { expect, test, type Locator, type Page } from '@playwright/test';
import { readFileSync, readdirSync, statSync } from 'node:fs';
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

/** What a control looks like, for comparing a link with the button beside it. */
const look = (l: Locator) =>
  l.evaluate((e) => {
    const c = getComputedStyle(e);
    return {
      radius: c.borderTopLeftRadius,
      minHeight: c.minHeight,
      border: `${c.borderTopWidth} ${c.borderTopStyle}`,
      background: c.backgroundColor,
      color: c.color,
      display: c.display === 'inline-block' || c.display === 'block' || c.display === 'flex' ? 'box' : c.display,
      height: Math.round(e.getBoundingClientRect().height),
    };
  });

// ---- #203: the download links use the button style

for (const [scheme, width] of [
  ['light', 1280],
  ['dark', 1280],
  ['light', 360],
] as const) {
  test(`api_007 the Backup download link is drawn like the buttons beside it (${scheme}, ${width} px)`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await page.emulateMedia({ colorScheme: scheme });
    await signIn(page);
    await page.goto('/#/settings?tab=backup');
    const link = page.getByTestId('backup-tab').getByRole('link', { name: 'Download a backup' });
    const button = page.getByTestId('import-preview');
    await expect(link).toBeVisible();
    await expect(button).toBeVisible();
    // Neither is hovered: the pointer is where the sign-in button was.
    await page.mouse.move(1, 1);
    expect(await look(link)).toEqual(await look(button));
    const box = await link.boundingBox();
    expect(box!.x + box!.width, 'the link stays inside the page').toBeLessThanOrEqual(width);
  });
}

test('api_001 the download link of the API explorer is drawn like its buttons', async ({ page }) => {
  await signIn(page);
  await page.route(
    (url) => url.pathname === '/api/v1/system/interfaces',
    (route) => route.fulfill({ status: 200, contentType: 'application/octet-stream', headers: { 'content-disposition': 'attachment; filename="ux-test.bin"' }, body: 'abc' }),
  );
  await page.goto('/#/settings?tab=tokens');
  await page.getByTestId('api-explorer-toggle').click();
  await page.getByTestId('explorer-search').fill('/api/v1/system/interfaces');
  await page.getByTestId('explorer-op-GET-/api/v1/system/interfaces').click();
  await page.getByTestId('explorer-send').click();
  const link = page.getByRole('link', { name: 'Download ux-test.bin' });
  await expect(link).toBeVisible();
  const send = await look(page.getByTestId('explorer-send'));
  const got = await look(link);
  expect({ radius: got.radius, minHeight: got.minHeight, border: got.border, display: got.display }).toEqual({ radius: send.radius, minHeight: send.minHeight, border: send.border, display: send.display });
});

test('api_005 no page marks a link class="button", a class the stylesheet has no rule for', () => {
  const found: string[] = [];
  const walk = (dir: string) => {
    for (const name of readdirSync(dir)) {
      const p = join(dir, name);
      if (statSync(p).isDirectory()) walk(p);
      else if (p.endsWith('.svelte') && /class="button"/.test(readFileSync(p, 'utf8'))) found.push(p);
    }
  };
  walk(join(UI, 'src'));
  expect(found).toEqual([]);
});

// ---- #204: a copy says so

const uniq = (p: string) => `${p}-${Date.now().toString(36)}`;
const csrfOf = async (page: Page) => ((await (await page.request.get('/api/v1/auth/status')).json()).csrfToken as string);
/** One round trip to the page: what it has already sent or drawn has been reported when this returns. */
const settle = (page: Page) => page.evaluate(() => new Promise<void>((done) => requestAnimationFrame(() => done())));

async function dropTokens(page: Page, prefix: string) {
  const csrf = await csrfOf(page);
  const items = ((await (await page.request.get('/api/v1/tokens')).json()).items ?? []) as { id: string; name: string }[];
  for (const t of items.filter((x) => x.name.startsWith(prefix))) await page.request.delete(`/api/v1/tokens/${t.id}`, { headers: { 'x-csrf-token': csrf } });
}
async function createTokenInPage(page: Page, name: string) {
  await page.getByLabel('Token name').fill(name);
  await page.getByRole('button', { name: 'Create token' }).click();
}

/** The page's answers for setting up two-factor: a secret, and ten recovery codes when the code is sent. */
const CODES = Array.from({ length: 10 }, (_, i) => `rc${String(i).padStart(2, '0')}-abcd-${1000 + i}`);
async function twoFactorStubs(page: Page) {
  await page.route(
    (url) => url.pathname === '/api/v1/auth/totp/setup',
    (route) => route.fulfill({ json: { secretBase32: 'JBSWY3DPEHPK3PXP', otpauthUrl: 'otpauth://totp/TelltaleDNS:admin?secret=JBSWY3DPEHPK3PXP' } }),
  );
  await page.route(
    (url) => url.pathname === '/api/v1/auth/totp/enable',
    (route) => route.fulfill({ json: { codes: CODES } }),
  );
}
async function showRecoveryCodes(page: Page) {
  await twoFactorStubs(page);
  await page.goto('/#/settings?tab=account');
  await page.getByRole('button', { name: 'Set up two-factor sign-in' }).click();
  await page.getByPlaceholder('123456').fill('123456');
  await page.getByRole('button', { name: 'Turn on', exact: true }).click();
  await expect(page.getByText('Save these recovery codes now.')).toBeVisible();
}

test('api_003 Copy on a new API token says Copied, goes back to Copy, and the clipboard holds the token', async ({ page, context }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  await signIn(page);
  await page.goto('/#/settings?tab=tokens');
  const name = uniq('ux-copy');
  try {
    await createTokenInPage(page, name);
    const notice = page.locator('.new-token');
    const token = ((await notice.locator('code.token').textContent()) ?? '').trim();
    expect(token).toMatch(/^tt_/);
    await notice.getByRole('button', { name: 'Copy', exact: true }).click();
    await expect(notice.getByRole('button', { name: 'Copied', exact: true })).toBeVisible();
    expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(token);
    // About two seconds later it reads Copy again.
    await expect(notice.getByRole('button', { name: 'Copy', exact: true })).toBeVisible({ timeout: 10_000 });
    // And the next token starts with Copy, however recent the copy was.
    await notice.getByRole('button', { name: 'Copy', exact: true }).click();
    await expect(notice.getByRole('button', { name: 'Copied', exact: true })).toBeVisible();
    await createTokenInPage(page, `${name}-b`);
    // The second token is on the page (the notice shows another secret than the first)...
    await page.waitForFunction((first) => {
      const shown = document.querySelector('.new-token code.token')?.textContent?.trim();
      return !!shown && shown !== first;
    }, token);
    // ...and it starts with Copy. Counted at once, not retried: a Copied that was left over from the first token would
    // go back to Copy by itself.
    expect(await page.locator('.new-token').getByRole('button', { name: 'Copied', exact: true }).count()).toBe(0);
    await expect(page.locator('.new-token').getByRole('button', { name: 'Copy', exact: true })).toBeVisible();
  } finally {
    await dropTokens(page, name);
  }
});

test('api_003 Copy codes copies the recovery codes one per line, and says Copied', async ({ page, context }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  await signIn(page);
  await showRecoveryCodes(page);
  const notice = page.locator('.notice.warn', { hasText: 'Save these recovery codes now.' });
  await expect(notice.locator('ul.codes li')).toHaveCount(10);
  await notice.getByRole('button', { name: 'Copy codes', exact: true }).click();
  await expect(notice.getByRole('button', { name: 'Copied', exact: true })).toBeVisible();
  const text = await page.evaluate(() => navigator.clipboard.readText());
  expect(text.split('\n')).toEqual(CODES);
  await expect(notice.getByRole('button', { name: 'Copy codes', exact: true })).toBeVisible({ timeout: 10_000 });
});

for (const how of ['the page has no clipboard', 'the clipboard refuses the text'] as const) {
  test(`api_003 when ${how}, neither Copy button says Copied`, async ({ page }) => {
    await page.addInitScript((mode) => {
      const value = mode === 'none' ? undefined : { writeText: () => Promise.reject(new DOMException('refused', 'NotAllowedError')), readText: () => Promise.resolve('') };
      Object.defineProperty(navigator, 'clipboard', { value, configurable: true });
    }, how === 'the page has no clipboard' ? 'none' : 'refused');
    await signIn(page);
    await showRecoveryCodes(page);
    const notice = page.locator('.notice.warn', { hasText: 'Save these recovery codes now.' });
    await notice.getByRole('button', { name: 'Copy codes', exact: true }).click();
    await settle(page);
    // Counted once, not retried: a Copied that showed for a moment would go back to Copy by itself.
    expect(await page.getByRole('button', { name: 'Copied' }).count()).toBe(0);
    // The codes stay on the page to copy by hand.
    await expect(notice.locator('ul.codes li')).toHaveCount(10);

    const name = uniq('ux-noclip');
    try {
      await page.goto('/#/settings?tab=tokens');
      await createTokenInPage(page, name);
      const token = page.locator('.new-token');
      await token.getByRole('button', { name: 'Copy', exact: true }).click();
      await settle(page);
      expect(await page.getByRole('button', { name: 'Copied' }).count()).toBe(0);
      await expect(token.locator('code.token')).toContainText('tt_');
    } finally {
      await dropTokens(page, name);
    }
  });
}

// ---- #205: a button that sends a request is disabled while it runs

/** What a held request is answered with: `'pass'` lets it reach the server, anything else is the answer of a server. */
type Answer = 'pass' | { status: number; json?: unknown };

/** Holds every `method` request to `path` until `release()`, then answers it; `seen` has the body of each one held. */
async function hold(page: Page, method: string, path: string, answer: Answer) {
  let release!: () => void;
  const gate = new Promise<void>((go) => (release = go));
  const seen: string[] = [];
  await page.route(
    (url) => url.pathname === path,
    async (route) => {
      if (route.request().method() !== method) return route.fallback();
      seen.push(route.request().postData() ?? '');
      await gate;
      if (answer === 'pass') return route.continue();
      return route.fulfill({ status: answer.status, json: answer.json });
    },
  );
  return { release, seen };
}

/** The requests of `method` to a path that starts with `prefix`, as the page sends them. */
function watch(page: Page, method: string, prefix: string) {
  const urls: string[] = [];
  page.on('request', (r) => {
    if (r.method() === method && new URL(r.url()).pathname.startsWith(prefix)) urls.push(new URL(r.url()).pathname + new URL(r.url()).search);
  });
  return urls;
}

const REFUSED = { status: 400, json: { code: 'invalid', detail: 'refused by the test', status: 400 } };

/** A form's button, by what it says idle or busy. */
const button = (root: Locator | Page, idle: string, busy: string) => root.getByRole('button', { name: idle, exact: true }).or(root.getByRole('button', { name: busy, exact: true }));

async function asUser(page: Page, over: Record<string, unknown>) {
  await page.route(
    (url) => url.pathname === '/api/v1/auth/status',
    async (route) => {
      const res = await route.fetch();
      const body = await res.json();
      await route.fulfill({ response: res, json: { ...body, user: body.user && { ...body.user, ...over } } });
    },
  );
}

test('api_003 Change password is disabled while the request runs, and enabled after it succeeds and after it fails', async ({ page }) => {
  await signIn(page);
  await page.goto('/#/settings?tab=account');
  const form = page.locator('form', { has: page.getByLabel('Current password') });
  const fill = async () => {
    await form.getByLabel('Current password').fill(ADMIN.pass);
    await form.getByLabel('New password (at least 10 characters)').fill('another long password');
  };
  const ok = await hold(page, 'POST', '/api/v1/auth/password', { status: 204 });
  await fill();
  await button(form, 'Change password', 'Saving…').click();
  await expect.poll(() => ok.seen.length).toBe(1);
  await expect(form.getByRole('button', { name: 'Saving…', exact: true })).toBeDisabled();
  ok.release();
  await expect(form.getByRole('button', { name: 'Change password', exact: true })).toBeEnabled();
  await expect(page.getByText('Password changed.')).toBeVisible();
  const bad = await hold(page, 'POST', '/api/v1/auth/password', REFUSED);
  await fill();
  await button(form, 'Change password', 'Saving…').click();
  await expect.poll(() => bad.seen.length).toBe(1);
  await expect(form.getByRole('button', { name: 'Saving…', exact: true })).toBeDisabled();
  bad.release();
  await expect(form.getByRole('button', { name: 'Change password', exact: true })).toBeEnabled();
  await expect(form.getByRole('alert')).toContainText('refused by the test');
});

test('api_003 Set up two-factor sign-in is disabled while the request runs, and enabled after it succeeds and after it fails', async ({ page }) => {
  await signIn(page);
  await page.goto('/#/settings?tab=account');
  const bad = await hold(page, 'POST', '/api/v1/auth/totp/setup', REFUSED);
  await button(page, 'Set up two-factor sign-in', 'Creating…').click();
  await expect.poll(() => bad.seen.length).toBe(1);
  await expect(page.getByRole('button', { name: 'Creating…', exact: true })).toBeDisabled();
  bad.release();
  await expect(page.getByRole('button', { name: 'Set up two-factor sign-in', exact: true })).toBeEnabled();
  const ok = await hold(page, 'POST', '/api/v1/auth/totp/setup', { status: 200, json: { secretBase32: 'JBSWY3DPEHPK3PXP', otpauthUrl: 'otpauth://totp/x?secret=JBSWY3DPEHPK3PXP' } });
  await button(page, 'Set up two-factor sign-in', 'Creating…').click();
  await expect.poll(() => ok.seen.length).toBe(1);
  await expect(page.getByRole('button', { name: 'Creating…', exact: true })).toBeDisabled();
  ok.release();
  await expect(page.getByPlaceholder('123456')).toBeVisible();
});

test('api_003 Turn on is disabled while the code is checked, and enabled after it fails', async ({ page }) => {
  await signIn(page);
  await page.goto('/#/settings?tab=account');
  await page.route(
    (url) => url.pathname === '/api/v1/auth/totp/setup',
    (route) => route.fulfill({ json: { secretBase32: 'JBSWY3DPEHPK3PXP', otpauthUrl: 'otpauth://totp/x?secret=JBSWY3DPEHPK3PXP' } }),
  );
  await page.getByRole('button', { name: 'Set up two-factor sign-in' }).click();
  const form = page.locator('form', { has: page.getByPlaceholder('123456') });
  const bad = await hold(page, 'POST', '/api/v1/auth/totp/enable', REFUSED);
  await form.getByPlaceholder('123456').fill('123456');
  await button(form, 'Turn on', 'Verifying…').click();
  await expect.poll(() => bad.seen.length).toBe(1);
  await expect(form.getByRole('button', { name: 'Verifying…', exact: true })).toBeDisabled();
  bad.release();
  await expect(form.getByRole('button', { name: 'Turn on', exact: true })).toBeEnabled();
  await expect(page.getByRole('alert').filter({ hasText: 'refused by the test' })).toBeVisible();
  // And after it works, the recovery codes are there.
  const ok = await hold(page, 'POST', '/api/v1/auth/totp/enable', { status: 200, json: { codes: CODES } });
  await button(form, 'Turn on', 'Verifying…').click();
  await expect.poll(() => ok.seen.length).toBe(1);
  await expect(form.getByRole('button', { name: 'Verifying…', exact: true })).toBeDisabled();
  ok.release();
  await expect(page.getByText('Save these recovery codes now.')).toBeVisible();
});

test('api_003 Turn off two-factor is disabled while the request runs, and enabled after it succeeds and after it fails', async ({ page }) => {
  await signIn(page);
  await asUser(page, { totpEnabled: true, recoveryCodesLeft: 8 });
  await page.goto('/#/settings?tab=account');
  await page.reload();
  const form = page.locator('form', { has: page.getByLabel('Password, to turn it off') });
  for (const [answer, shown] of [
    [{ status: 204 }, null],
    [REFUSED, 'refused by the test'],
  ] as const) {
    const h = await hold(page, 'POST', '/api/v1/auth/totp/disable', answer);
    await form.getByLabel('Password, to turn it off').fill(ADMIN.pass);
    await button(form, 'Turn off two-factor', 'Saving…').click();
    await expect.poll(() => h.seen.length).toBe(1);
    await expect(form.getByRole('button', { name: 'Saving…', exact: true })).toBeDisabled();
    h.release();
    await expect(form.getByRole('button', { name: 'Turn off two-factor', exact: true })).toBeEnabled();
    if (shown) await expect(page.getByRole('alert').filter({ hasText: shown })).toBeVisible();
  }
});

test('api_003 Create token is disabled while the request runs, enabled after it, and a double click makes one token', async ({ page }) => {
  await signIn(page);
  await page.goto('/#/settings?tab=tokens');
  const name = uniq('ux-busy');
  const posts = watch(page, 'POST', '/api/v1/tokens');
  try {
    // An error first: the button is enabled again.
    const bad = await hold(page, 'POST', '/api/v1/tokens', REFUSED);
    await page.getByLabel('Token name').fill(name);
    await button(page, 'Create token', 'Creating…').click();
    await expect.poll(() => bad.seen.length).toBe(1);
    await expect(page.getByRole('button', { name: 'Creating…', exact: true })).toBeDisabled();
    bad.release();
    await expect(page.getByRole('button', { name: 'Create token', exact: true })).toBeEnabled();
    await expect(page.getByRole('alert').filter({ hasText: 'refused by the test' })).toBeVisible();
    // Then a double click, reaching the server: one request, one token.
    posts.length = 0;
    const ok = await hold(page, 'POST', '/api/v1/tokens', 'pass');
    await button(page, 'Create token', 'Creating…').dblclick();
    await settle(page);
    expect(posts, 'one request for a double click').toHaveLength(1);
    await expect(page.getByRole('button', { name: 'Creating…', exact: true })).toBeDisabled();
    ok.release();
    await expect(page.locator('.new-token')).toBeVisible();
    await expect(page.getByRole('button', { name: 'Create token', exact: true })).toBeEnabled();
    await settle(page);
    const items = ((await (await page.request.get('/api/v1/tokens')).json()).items ?? []) as { name: string }[];
    expect(items.filter((x) => x.name === name)).toHaveLength(1);
  } finally {
    await dropTokens(page, name);
  }
});

test('api_003 Add (a user) is disabled while the request runs, and enabled after it succeeds and after it fails', async ({ page }) => {
  await signIn(page);
  await page.goto('/#/settings?tab=users');
  const form = page.locator('form.add-user');
  const name = uniq('ux-add');
  for (const answer of [REFUSED, { status: 201, json: {} }] as const) {
    const h = await hold(page, 'POST', '/api/v1/users', answer);
    await form.getByLabel('Username', { exact: true }).fill(name);
    await form.getByLabel('Password', { exact: true }).fill('a long enough password');
    await button(form, 'Add', 'Creating…').click();
    await expect.poll(() => h.seen.length).toBe(1);
    await expect(form.getByRole('button', { name: 'Creating…', exact: true })).toBeDisabled();
    h.release();
    await expect(form.getByRole('button', { name: 'Add', exact: true })).toBeEnabled();
  }
  await expect(page.getByRole('alert').filter({ hasText: 'refused by the test' })).toHaveCount(0);
});

test('api_006 Verify chain is disabled while the check runs, and enabled after it succeeds and after it fails', async ({ page }) => {
  await signIn(page);
  await page.goto('/#/settings?tab=audit');
  await expect(page.locator('table.audit tbody tr').first()).toBeVisible();
  for (const answer of ['pass', REFUSED] as const) {
    const h = await hold(page, 'GET', '/api/v1/audit/verify', answer);
    await button(page, 'Verify chain', 'Verifying…').click();
    await expect.poll(() => h.seen.length).toBe(1);
    await expect(page.getByRole('button', { name: 'Verifying…', exact: true })).toBeDisabled();
    h.release();
    await expect(page.getByRole('button', { name: 'Verify chain', exact: true })).toBeEnabled();
  }
  await expect(page.getByRole('alert').filter({ hasText: 'refused by the test' })).toBeVisible();
});

// ---- #207: Revoke asks twice

async function makeToken(page: Page, name: string, body: Record<string, unknown> = { scope: 'read' }) {
  const res = await page.request.post('/api/v1/tokens', { headers: { 'x-csrf-token': await csrfOf(page) }, data: { name, ...body } });
  expect(res.status(), await res.text()).toBeLessThan(300);
}

const armedLabel = 'Really revoke?';
const rowOf = (page: Page, name: string) => page.locator('tbody tr', { hasText: name }).last();
const revokeIn = (row: Locator) => row.getByRole('button', { name: /^(Revoke|Really revoke\?)$/ });

test('api_003 Revoke on an API token asks twice: the first click sends nothing, the second revokes', async ({ page }) => {
  await signIn(page);
  const name = uniq('ux-rev');
  const gone = watch(page, 'DELETE', '/api/v1/tokens/');
  try {
    await makeToken(page, name);
    await page.goto('/#/settings?tab=tokens');
    const row = rowOf(page, name);
    await expect(row).toBeVisible();
    await revokeIn(row).click();
    await expect(revokeIn(row)).toHaveText(armedLabel);
    await settle(page);
    expect(gone, 'the first click sends nothing').toEqual([]);
    await expect(row).toBeVisible();
    await revokeIn(row).click();
    await expect(page.locator('tbody tr', { hasText: name })).toHaveCount(0);
    expect(gone).toHaveLength(1);
  } finally {
    await dropTokens(page, name);
  }
});

test('api_003 an armed Revoke is disarmed by arming another row, by a change of tab and by about four seconds', async ({ page }) => {
  await signIn(page);
  const name = uniq('ux-arm');
  const gone = watch(page, 'DELETE', '/api/v1/tokens/');
  try {
    await makeToken(page, `${name}-a`);
    await makeToken(page, `${name}-b`);
    await page.goto('/#/settings?tab=tokens');
    const a = revokeIn(rowOf(page, `${name}-a`));
    const b = revokeIn(rowOf(page, `${name}-b`));
    await expect(a).toBeVisible();
    // Arming another row disarms the first.
    await a.click();
    await expect(a).toHaveText(armedLabel);
    await b.click();
    await expect(b).toHaveText(armedLabel);
    // The disarming is at once; a wait longer than the four seconds of the timer would let the timer do it.
    await expect(a).toHaveText('Revoke', { timeout: 1500 });
    // A change of tab disarms.
    await page.getByRole('tab', { name: 'Account' }).click();
    await expect(page.getByRole('heading', { name: 'Change password' }).first()).toBeVisible();
    await page.getByRole('tab', { name: 'API tokens' }).click();
    await expect(revokeIn(rowOf(page, `${name}-b`))).toHaveText('Revoke', { timeout: 1500 });
    // And so does time: about four seconds without a second click.
    await revokeIn(rowOf(page, `${name}-a`)).click();
    await expect(revokeIn(rowOf(page, `${name}-a`))).toHaveText(armedLabel);
    await expect(revokeIn(rowOf(page, `${name}-a`))).toHaveText('Revoke', { timeout: 10_000 });
    expect(gone, 'nothing was revoked').toEqual([]);
  } finally {
    await dropTokens(page, name);
  }
});

test('api_003 Revoke on a user\'s API token asks twice, and arming a user\'s Delete disarms it', async ({ page }) => {
  await signIn(page);
  const csrf = await csrfOf(page);
  const other = uniq('ux-del');
  const made = await page.request.post('/api/v1/users', { headers: { 'x-csrf-token': csrf }, data: { username: other, password: 'a long enough password', role: 'viewer' } });
  expect(made.status(), await made.text()).toBeLessThan(300);
  const gone: string[] = [];
  let tokens = [
    { id: 'ux1', name: 'ci-a', kind: 'user', scope: 'read', createdUnixSeconds: 1 },
    { id: 'ux2', name: 'ci-b', kind: 'user', scope: 'read', createdUnixSeconds: 1 },
  ];
  try {
    await page.route(
      (url) => /^\/api\/v1\/users\/\d+\/tokens(\/ux\d)?$/.test(url.pathname),
      async (route) => {
        const req = route.request();
        if (req.method() === 'DELETE') {
          const id = new URL(req.url()).pathname.split('/').pop()!;
          gone.push(id);
          tokens = tokens.filter((t) => t.id !== id);
          return route.fulfill({ status: 204 });
        }
        return route.fulfill({ json: { items: tokens } });
      },
    );
    await page.goto('/#/settings?tab=users');
    const mine = page.locator('tr', { has: page.locator('strong', { hasText: /^admin$/ }) }).first();
    await mine.getByRole('button', { name: 'Tokens' }).click();
    const sub = page.locator('tr.user-tokens');
    const a = revokeIn(sub.locator('tr', { hasText: 'ci-a' }));
    const b = revokeIn(sub.locator('tr', { hasText: 'ci-b' }));
    await a.click();
    await expect(a).toHaveText(armedLabel);
    await settle(page);
    expect(gone, 'the first click sends nothing').toEqual([]);
    // Arming a Delete disarms the Revoke, and arming the Revoke disarms the Delete.
    const del = page.locator('tr', { has: page.locator('strong', { hasText: other }) }).getByRole('button', { name: /^(Delete|Really delete\?)$/ });
    await del.click();
    await expect(del).toHaveText('Really delete?');
    await expect(a).toHaveText('Revoke', { timeout: 1500 });
    await b.click();
    await expect(b).toHaveText(armedLabel);
    await expect(del).toHaveText('Delete', { timeout: 1500 });
    await b.click();
    await expect(sub.locator('tr', { hasText: 'ci-b' })).toHaveCount(0);
    expect(gone).toEqual(['ux2']);
  } finally {
    await page.unrouteAll({ behavior: 'ignoreErrors' });
    const users = ((await (await page.request.get('/api/v1/users')).json()).items ?? []) as { id: number; username: string }[];
    for (const u of users.filter((x) => x.username === other)) await page.request.delete(`/api/v1/users/${u.id}`, { headers: { 'x-csrf-token': csrf } });
  }
});

test('obs_035 Revoke on a wall display asks twice, and arming another display disarms the first', async ({ page }) => {
  await signIn(page);
  const csrf = await csrfOf(page);
  const name = uniq('ux-wall');
  try {
    await page.goto('/#/settings?tab=users');
    const card = page.getByTestId('wall-displays');
    for (const suffix of ['a', 'b']) {
      await card.getByTestId('display-name').fill(`${name}-${suffix}`);
      await card.getByTestId('display-create').click();
      await expect(card.getByTestId('display-row').filter({ hasText: `${name}-${suffix}` })).toBeVisible();
    }
    const row = (s: string) => card.getByTestId('display-row').filter({ hasText: `${name}-${s}` });
    const a = row('a').getByTestId('display-revoke');
    const b = row('b').getByTestId('display-revoke');
    const gone = watch(page, 'DELETE', '/api/v1/displays/');
    await a.click();
    await expect(a).toHaveText(armedLabel);
    await settle(page);
    expect(gone, 'the first click sends nothing').toEqual([]);
    await b.click();
    await expect(b).toHaveText(armedLabel);
    await expect(a).toHaveText('Revoke', { timeout: 1500 });
    await b.click();
    await expect(row('b')).toHaveCount(0);
    await expect(row('a')).toHaveCount(1);
    await a.click();
    await a.click();
    await expect(row('a')).toHaveCount(0);
    expect(gone).toHaveLength(2);
  } finally {
    const items = ((await (await page.request.get('/api/v1/displays')).json()).items ?? []) as { id: string; name: string }[];
    for (const d of items.filter((x) => x.name.startsWith(name))) await page.request.delete(`/api/v1/displays/${encodeURIComponent(d.id)}`, { headers: { 'x-csrf-token': csrf } });
  }
});

// ---- #209: the group of an agent token is chosen from the groups there are

test('api_003 the group of an agent token is chosen from the groups of the page, and All groups sends none', async ({ page }) => {
  await signIn(page);
  await page.goto('/#/settings?tab=tokens');
  const name = uniq('ux-menu');
  try {
    await page.getByLabel('Kind').selectOption('agent');
    const group = page.getByRole('combobox', { name: 'Group' });
    await expect(group).toBeVisible();
    await expect(page.getByRole('textbox', { name: 'Group' })).toHaveCount(0);
    const options = await group.locator('option').allTextContents();
    expect(options[0]).toBe('All groups');
    expect(options).toContain('lab');
    await group.selectOption('lab');
    const sent = page.waitForRequest((r) => r.method() === 'POST' && new URL(r.url()).pathname === '/api/v1/tokens');
    await createTokenInPage(page, `${name}-lab`);
    expect((await sent).postDataJSON().group).toBe('lab');
    await expect(rowOf(page, `${name}-lab`)).toContainText('group lab');
    // All groups: the request has no group, and the row none.
    await group.selectOption({ label: 'All groups' });
    const sentAll = page.waitForRequest((r) => r.method() === 'POST' && new URL(r.url()).pathname === '/api/v1/tokens');
    await createTokenInPage(page, `${name}-all`);
    expect((await sentAll).postDataJSON()).not.toHaveProperty('group');
    await expect(rowOf(page, `${name}-all`)).toBeVisible();
    await expect(rowOf(page, `${name}-all`)).not.toContainText('group');
  } finally {
    await dropTokens(page, name);
  }
});

// A control: this is what the page does today, and what it keeps doing when the groups cannot be read.
test('api_003 when the groups cannot be read, the group of an agent token stays a text box', async ({ page }) => {
  await signIn(page);
  await page.route(
    (url) => url.pathname === '/api/v1/groups',
    (route) => route.fulfill({ status: 403, json: { code: 'forbidden', detail: 'not for this role', status: 403 } }),
  );
  await page.goto('/#/settings?tab=tokens');
  const name = uniq('ux-text');
  try {
    await page.getByLabel('Kind').selectOption('agent');
    const box = page.getByRole('textbox', { name: 'Group' });
    await expect(box).toBeVisible();
    await expect(page.getByRole('combobox', { name: 'Group' })).toHaveCount(0);
    await box.fill('kids');
    await createTokenInPage(page, name);
    await expect(rowOf(page, name)).toContainText('group kids');
  } finally {
    await dropTokens(page, name);
  }
});

// ---- #210: the audit log has a text filter

const entry = (seq: number, over: Record<string, unknown>) => ({
  seq,
  time: '2026-12-01T10:00:00Z',
  tsUnixSeconds: 1_796_119_200 + seq,
  actor: 'alice',
  actorKind: 'session',
  action: 'user.update',
  target: 'bob',
  detail: {},
  hash: 'a'.repeat(64),
  remote: null,
  reason: null,
  ...over,
});
const NEWER = [
  entry(5, { actor: 'alice', action: 'user.update', target: 'bob', remote: '192.0.2.10', detail: { role: { from: 'viewer', to: 'admin' } } }),
  entry(4, { actor: 'token:grafana (owner: carol)', actorKind: 'token', action: 'token.create', target: 'grafana', remote: '198.51.100.7', reason: 'Rotation due' }),
  entry(3, { actor: 'setup-token', actorKind: 'system', action: 'auth.login', target: 'setup' }),
  entry(2, { actor: 'dave', action: 'auth.lockout', target: 'dave', remote: '203.0.113.9' }),
];
const OLDER = [entry(1, { actor: 'erin', action: 'config.reload', target: 'reload', remote: '192.0.2.77' })];

/** An audit log of its own: the newer page (with a cursor when `older`), then the older one, narrowed by `action` like the server does. */
async function serveAudit(page: Page, older: boolean) {
  const asked: string[] = [];
  await page.route(
    (url) => url.pathname === '/api/v1/audit',
    (route) => {
      const q = new URL(route.request().url()).searchParams;
      asked.push(q.toString());
      const prefix = q.get('action') ?? '';
      const all = q.get('cursor') ? OLDER : NEWER;
      const items = all.filter((e) => e.action.startsWith(prefix));
      return route.fulfill({ json: { items, nextCursor: older && !q.get('cursor') ? 'c1' : null } });
    },
  );
  return asked;
}
const auditRows = (page: Page) => page.locator('table.audit tbody tr');
const filterBox = (page: Page) => page.getByRole('searchbox', { name: 'Filter audit log' });

test('api_006 the audit filter narrows the loaded rows by who, address, action, target, reason and summary, and clearing restores them', async ({ page }) => {
  await signIn(page);
  await serveAudit(page, false);
  await page.goto('/#/settings?tab=audit');
  await expect(auditRows(page)).toHaveCount(4);
  const box = filterBox(page);
  for (const [text, rows] of [
    ['carol', ['token.create']],
    ['CAROL', ['token.create']],
    ['198.51.100', ['token.create']],
    ['rotation', ['token.create']],
    ['viewer → admin', ['user.update']],
    ['auth.', ['auth.login', 'auth.lockout']],
    ['system', ['auth.login']],
    ['grafana', ['token.create']],
  ] as const) {
    await box.fill(text);
    await expect(auditRows(page), `filter "${text}"`).toHaveCount(rows.length);
    for (const action of rows) await expect(auditRows(page).filter({ hasText: action })).toHaveCount(1);
  }
  await box.fill('');
  await expect(auditRows(page)).toHaveCount(4);
  // Nothing older to load: no note about loaded rows.
  await box.fill('zzz');
  await expect(page.getByText('No matching entries.')).toBeVisible();
  await expect(page.getByText('The filter covers only the entries loaded so far.')).toHaveCount(0);
});

test('api_006 a filter that matches nothing says so, and while older entries are not loaded says the filter covers only the loaded ones', async ({ page }) => {
  await signIn(page);
  await serveAudit(page, true);
  await page.goto('/#/settings?tab=audit');
  await expect(auditRows(page)).toHaveCount(4);
  await filterBox(page).fill('erin');
  await expect(page.getByText('No matching entries.')).toBeVisible();
  await expect(page.getByText('The filter covers only the entries loaded so far.')).toBeVisible();
  // Older stays available, and loading it finds the row.
  await page.getByRole('button', { name: 'Older', exact: true }).click();
  await expect(auditRows(page)).toHaveCount(1);
  await expect(auditRows(page).first()).toContainText('config.reload');
  await expect(page.getByText('The filter covers only the entries loaded so far.')).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Older', exact: true })).toHaveCount(0);
});

test('api_006 the audit action menu asks the server again and keeps the filter text', async ({ page }) => {
  await signIn(page);
  const asked = await serveAudit(page, false);
  await page.goto('/#/settings?tab=audit');
  await expect(auditRows(page)).toHaveCount(4);
  await filterBox(page).fill('carol');
  await expect(auditRows(page)).toHaveCount(1);
  asked.length = 0;
  await page.getByLabel('Action').selectOption('user.');
  await expect.poll(() => asked.some((q) => q.includes('action=user.'))).toBe(true);
  await expect(filterBox(page)).toHaveValue('carol');
  await expect(page.getByText('No matching entries.')).toBeVisible();
  await page.getByLabel('Action').selectOption('');
  await expect(filterBox(page)).toHaveValue('carol');
  await expect(auditRows(page)).toHaveCount(1);
  await expect(auditRows(page).first()).toContainText('token.create');
});

// ---- #206: a caption is inside the card it explains

const CAPTIONS = [
  ['ratelimit', 'One client is one address'],
  ['exclusions', 'Their queries are still answered'],
  ['reverse_dns', 'A device with no other name is named by its PTR record'],
  ['simulate', 'A simulation replays the query log'],
] as const;

test('api_005 each caption of Query handling sits inside its card, and the gap between cards is the page gap', async ({ page }) => {
  await signIn(page);
  await page.goto('/#/settings?tab=queries');
  for (const [kind, phrase] of CAPTIONS) await expect(page.getByTestId(`editor-${kind}`).getByText(phrase)).toBeVisible();
  // REQ: API-005 (ADR-294) — the cards after the Cache card sit in pairs: one wrapper, whose gaps are the page gap.
  const gaps = await page.locator('#tabpanel').evaluate((panel) => {
    const gap = parseFloat(getComputedStyle(panel).rowGap);
    const pairs = panel.querySelector(':scope > .pairs')!;
    const style = getComputedStyle(pairs);
    const cache = panel.querySelector(':scope > section.card')!;
    return {
      gap,
      pairRow: parseFloat(style.rowGap),
      pairColumn: parseFloat(style.columnGap),
      cacheToPairs: Math.round(pairs.getBoundingClientRect().top - cache.getBoundingClientRect().bottom),
      children: [...panel.children].map((e) => e.localName + (e.classList.contains('pairs') ? '.pairs' : '')),
      inPairs: [...pairs.children].map((e) => (e.matches('section.card') ? 'card' : e.localName)),
    };
  });
  expect(gaps.pairRow, `the rows of the pairs ${JSON.stringify(gaps)}`).toBe(gaps.gap);
  expect(gaps.pairColumn, `the columns of the pairs ${JSON.stringify(gaps)}`).toBe(gaps.gap);
  expect(Math.abs(gaps.cacheToPairs - gaps.gap), `the Cache card and the pairs ${JSON.stringify(gaps)}`).toBeLessThanOrEqual(1);
  // Nothing stands between the cards but the page gap: the tab holds the Cache card and the one wrapper, and the wrapper holds cards only.
  expect(gaps.children.filter((n) => n !== 'section' && n !== 'div.pairs')).toEqual([]);
  expect(gaps.inPairs.length).toBeGreaterThanOrEqual(8);
  expect(gaps.inPairs.filter((n) => n !== 'card')).toEqual([]);
});

test('api_005 the help buttons in the captions of Kept out of the log and Device names still open their topics', async ({ page }) => {
  await signIn(page);
  await page.goto('/#/settings?tab=queries');
  const exclusions = page.getByTestId('editor-exclusions');
  await exclusions.locator('p', { hasText: 'Their queries are still answered' }).locator('[data-help="exclusions"]').click();
  await expect(page.getByTestId('help-panel')).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(page.getByTestId('help-panel')).toHaveCount(0);
  const reverse = page.getByTestId('editor-reverse_dns');
  await reverse.locator('p', { hasText: 'A device with no other name' }).locator('[data-help="reverse-dns"]').click();
  await expect(page.getByTestId('help-panel')).toBeVisible();
});

test('clu_013 the note about staged rollouts sits inside the Staged rollouts card', async ({ page }) => {
  await signIn(page);
  await page.route(
    (url) => url.pathname === '/api/v1/cluster',
    (route) => route.fulfill({ json: { enabled: true, nodes: [] } }),
  );
  await page.goto('/#/settings?tab=cluster');
  const card = page.getByTestId('editor-rollout');
  await expect(card).toBeVisible();
  await expect(card.getByText('A change to these settings reaches every node at once')).toBeVisible();
});

// ---- #208: a provider account's role says who sets it

const userRow = (over: Record<string, unknown>) => ({ createdUnixSeconds: 1, disabled: false, role: 'viewer', totpEnabled: false, allowBasicApi: false, ...over });

test('api_004 Settings Users says a provider account\'s role is set by its provider when it signs in, and the selector still works', async ({ page }) => {
  await signIn(page);
  await page.route(
    (url) => url.pathname === '/api/v1/users',
    async (route) => {
      if (route.request().method() !== 'GET') return route.fallback();
      const res = await route.fetch();
      const body = await res.json();
      await route.fulfill({ response: res, json: { ...body, items: [...body.items, userRow({ id: 9001, username: 'prov-ana', oidcProvider: 'kc' })] } });
    },
  );
  const patched: string[] = [];
  await page.route(
    (url) => url.pathname === '/api/v1/users/9001',
    (route) => {
      patched.push(route.request().postData() ?? '');
      return route.fulfill({ json: userRow({ id: 9001, username: 'prov-ana', oidcProvider: 'kc', role: 'operator' }) });
    },
  );
  await page.goto('/#/settings?tab=users');
  const row = (name: string) => page.getByRole('row').filter({ has: page.getByText(name, { exact: true }) });
  await expect(row('prov-ana')).toBeVisible();
  await expect(row('prov-ana').getByText('set by kc when they sign in')).toBeVisible();
  // A local account's row has no such line, and there is one line on the page.
  await expect(page.locator('tr', { has: page.locator('strong', { hasText: /^admin$/ }) }).first().getByText('when they sign in')).toHaveCount(0);
  await expect(page.getByText('when they sign in')).toHaveCount(1);
  // The selector is not disabled: a change is sent.
  const role = page.getByLabel('Role of prov-ana');
  await expect(role).toBeEnabled();
  await role.selectOption('operator');
  await expect.poll(() => patched.length).toBe(1);
  expect(JSON.parse(patched[0])).toEqual({ role: 'operator' });
});
