// REQ: API-012 (ADR-189) — report only: which pages overflow sideways at 360 px under the pseudo-locale
// (every text about 35% longer), and which already do in English. A page that overflows is printed
// (`FIT360` lines in the log, and an annotation of the test) and never fails the test: pages that overflow
// today would pull layout work into part A. Expects the state 1-ui.spec.ts leaves, as 8-i18n-pages.spec.ts does.
import { expect, test, type Page } from '@playwright/test';
import { failOnPageErrors } from './page-errors';

// REQ: API-005 — a page error fails the test, as in 1-ui.spec.ts (the overflow itself is only reported).
failOnPageErrors(test);

const ADMIN = { user: 'admin', pass: 'correct horse battery' };
const WIDTH = 360;

/** REQ: UPS-004 (T54.3) — the Upstreams page with its suggested upstreams tab opened, and with a set chosen (the drawer). */
const suggested = async (page: Page) => {
  await page.getByTestId('tab-suggested').click();
  await expect(page.getByTestId('suggested-set').first()).toBeVisible();
};
const suggestedSet = async (page: Page) => {
  await suggested(page);
  await page.getByTestId('suggested-set').first().getByRole('button').click();
  await expect(page.getByTestId('suggested-row').first()).toBeVisible();
};

/** [name, route, an element that shows the page is ready, and what to do on the page before it is measured]. */
const PAGES: [string, string, string, ((page: Page) => Promise<void>)?][] = [
  ['Dashboard', '/', '[data-testid="stat-queries"]'],
  ['Service health', '/health', 'h1'],
  ['Traffic map', '/traffic', 'h1'],
  ['Heatmap', '/heatmap', 'canvas'],
  ['Flow', '/flow', 'h1'],
  ['Query log', '/queries', 'table.log tbody tr'],
  ['Analyze', '/analyze', 'h1'],
  ['Explain', '/explain', 'h1'],
  ['Anomalies', '/anomalies', 'h1'],
  ['Clients', '/clients', 'h1'],
  ['Groups', '/groups', '[data-testid="editor-group"]'],
  ['Lists', '/lists', 'h1'],
  ['Quick rules', '/rules', '[data-testid="quick-rule-form"]'],
  ['Upstreams', '/upstreams', '[data-testid="entry-row"]'],
  ['Upstreams: suggested upstreams', '/upstreams', '[data-testid="entry-row"]', suggested],
  ['Upstreams: a suggested set chosen', '/upstreams', '[data-testid="entry-row"]', suggestedSet],
  ['Names on my network', '/local-dns', 'h1'],
  ['Cluster', '/cluster', 'h1'],
  ['Alerts', '/alerts', 'h1'],
  ['Agent changes', '/agent-changes', 'h1'],
  ['Cache', '/cache', '[data-testid="cache-card"]'],
  ['Settings: account', '/settings?tab=account', 'h1'],
  ['Settings: API tokens', '/settings?tab=tokens', 'h1'],
  ['Settings: users', '/settings?tab=users', '[data-testid="wall-displays"]'],
  ['Settings: audit & logs', '/settings?tab=audit', '[data-testid="editor-telemetry_sink"]'],
  ['Settings: system', '/settings?tab=system', '[data-testid="probes"]'],
  ['Settings: query handling', '/settings?tab=queries', 'h1'],
  ['Settings: cluster', '/settings?tab=cluster', 'h1'],
  ['Settings: backup', '/settings?tab=backup', '[data-testid="support-package"]'],
  // REQ: API-014 (T47.3) — the card for the settings export and import is a chunk loaded when the tab opens.
  ['Settings: backup, export and import', '/settings?tab=backup', '[data-testid="settings-transfer"]'],
  ['Wall display', '/wall', '[data-testid="wall-area"]'],
];

async function signIn(page: Page) {
  await page.goto('/');
  await page.getByLabel('Username', { exact: true }).fill(ADMIN.user);
  await page.getByLabel('Password', { exact: true }).fill(ADMIN.pass);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Dashboard' }).first()).toBeVisible({ timeout: 30_000 });
}

type Fit = { over: number; wide: string[] };

/** How far the page reaches past the window, and the first elements that stick out and are not inside a box
 * that scrolls or clips (a table in its own scroll area is not the page overflowing). */
async function fit(page: Page, url: string, ready: string, steps?: (page: Page) => Promise<void>): Promise<Fit> {
  await page.goto(url);
  await expect(page.locator(ready).first()).toBeVisible();
  await steps?.(page);
  return page.evaluate(async () => {
    // Fonts, and frames until the width has held for six of them, so the layout the page settles into is
    // what is measured (the page's data arrives after its first paint).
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
    const hidden: string[] = [];
    for (const e of document.body.querySelectorAll('*')) {
      const r = e.getBoundingClientRect();
      if (r.width === 0 || r.right <= w + 1) continue;
      const cls = typeof e.className === 'string' && e.className.trim() ? `.${e.className.trim().split(/\s+/).join('.')}` : '';
      const fixed = getComputedStyle(e).position === 'fixed';
      const what = `${e.localName}${cls.replace(/\.(?:svelte-[a-z0-9]+|_[a-z0-9]+)/g, '')} ${Math.round(r.width)}px`;
      if (!fixed && !clipped(e)) {
        if (wide.length < 3) wide.push(what);
      } else if (hidden.length < 3) hidden.push(`${what} (${fixed ? 'fixed' : 'in a box that scrolls or clips'})`);
    }
    return { over: document.documentElement.scrollWidth - w, wide: wide.length ? wide : hidden };
  });
}

for (const [name, route, ready, steps] of PAGES) {
  test(`api_012 pseudo locale fits 360 px: ${name}`, async ({ page }) => {
    await page.setViewportSize({ width: WIDTH, height: 740 });
    await signIn(page);
    const english = await fit(page, `/#${route}`, ready, steps);
    const pseudo = await fit(page, `/?lang=en-XA#${route}`, ready, steps);
    const word = (f: Fit) => (f.over > 0 ? `overflows by ${f.over} px (${f.wide.join(', ') || 'no single element found'})` : 'fits');
    const line = `FIT360 ${name}: english ${word(english)}; pseudo ${word(pseudo)}`;
    console.log(line);
    test.info().annotations.push({ type: 'fits-360', description: line });
  });
}
