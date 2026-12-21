// REQ: OBS-046, API-005 (ADR-300) — the Devices tab's Last seen column: it sorts (newest first), says in words why a
// time is missing (no query counted in 30 days, counting began on a date, not known, the MAC is not seen now), is blank for
// a device with nothing to count by, and is not drawn at all when the server gave no row any of the three fields (a caller who
// may not read them, privacy level 2 and above, an older server). The server's half is tested where the server is
// (`obs_046_*` in telltale-api and telltale); here its answers are stubbed. Expects the state 1-ui.spec.ts leaves (the
// admin), as 12-group-sites.spec.ts does.
import { expect, test, type Page } from '@playwright/test';
import { failOnPageErrors } from './page-errors';

failOnPageErrors(test);
test.use({ viewport: { width: 1280, height: 900 } });

const ADMIN = { user: 'admin', pass: 'correct horse battery' };

async function signIn(page: Page) {
  await page.goto('/');
  await page.getByLabel('Username', { exact: true }).fill(ADMIN.user);
  await page.getByLabel('Password', { exact: true }).fill(ADMIN.pass);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Dashboard' }).first()).toBeVisible({ timeout: 30_000 });
}

const iso = (msAgo: number) => new Date(Date.now() - msAgo).toISOString();
const HOUR = 3_600_000;
const DAY = 24 * HOUR;

const device = (name: string, extra: Record<string, unknown> = {}) => ({
  name, match: ['192.168.1.20'], groups: [], effectiveGroups: ['default'], groupsFrom: 'default', source: 'file', kind: null, identity: null, ...extra,
});

const rowOf = (page: Page, name: string) => page.locator('section.card', { hasText: 'Devices' }).locator('tbody tr').filter({ hasText: name });

test('obs_046 the Devices tab shows a sortable Last seen column', async ({ page }) => {
  await page.route('**/api/v1/clients', (r) =>
    r.fulfill({
      json: {
        items: [
          device('attic', { lastSeen: iso(3 * DAY) }),
          device('kitchen', { lastSeen: iso(HOUR) }),
          device('spare', { lastSeenState: 'none_in_30_days' }),
          device('young', { lastSeenState: 'incomplete', lastSeenSince: iso(5 * DAY) }),
          device('unsure', { lastSeenState: 'incomplete' }),
          device('tablet', { match: ['a4:5e:60:12:34:56'], lastSeenState: 'mac_not_recognized' }),
          device('lan', { match: ['10.9.0.0/16'], lastSeenState: 'not_applicable' }),
        ],
      },
    }),
  );
  await signIn(page);
  await page.goto('/#/clients?tab=devices');
  const header = page.getByRole('columnheader', { name: /Last seen/ });
  await expect(header).toHaveCount(1);
  const cell = (name: string) => rowOf(page, name).getByTestId('device-last-seen');
  await expect(cell('kitchen')).toContainText('1h');
  await expect(cell('attic')).toContainText('3d');
  await expect(cell('spare')).toHaveText('no query counted in 30 days');
  await expect(cell('young')).toContainText('no query counted since');
  await expect(cell('young')).toHaveAttribute('title', /Counting began .*only certain after 30 days/);
  await expect(cell('unsure')).toHaveText('not known');
  await expect(cell('tablet')).toHaveText("its MAC isn't seen now");
  await expect(cell('lan')).toHaveText('');
  // Newest first; a device with no time goes last.
  await header.getByRole('button').click();
  const names = page.locator('section.card', { hasText: 'Devices' }).locator('tbody tr strong');
  await expect(names.nth(0)).toHaveText('kitchen');
  await expect(names.nth(1)).toHaveText('attic');
  await header.getByRole('button').click();
  await expect(names.nth(5)).toHaveText('attic');
  await expect(names.nth(6)).toHaveText('kitchen');
});

// A time is absent for a node that did not answer: not known, with the reason in the words.
test('obs_046 a device with no time while a node did not answer reads as not known', async ({ page }) => {
  await page.route('**/api/v1/clients', (r) =>
    r.fulfill({ json: { items: [device('kitchen', { lastSeenState: 'incomplete' })], missingNodes: ['pi'] } }),
  );
  await signIn(page);
  await page.goto('/#/clients?tab=devices');
  await expect(rowOf(page, 'kitchen').getByTestId('device-last-seen')).toHaveText("not known (a node didn't answer)");
});

// No row has one of the fields: no column (a caller who may not read them, privacy level 2 and above, an older server).
test('obs_046 no column when the server gave no device any of the fields', async ({ page }) => {
  await page.route('**/api/v1/clients', (r) => r.fulfill({ json: { items: [device('kitchen'), device('attic')] } }));
  await signIn(page);
  await page.goto('/#/clients?tab=devices');
  await expect(rowOf(page, 'kitchen')).toHaveCount(1);
  await expect(page.getByRole('columnheader', { name: /Last seen/ })).toHaveCount(0);
  await expect(page.getByTestId('device-last-seen')).toHaveCount(0);
});
