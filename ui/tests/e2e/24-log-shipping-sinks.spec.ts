// REQ: OBS-010, API-002, OPS-005 (M59, T59.4, ADR-292) — External log shipping & SIEM UI:
// guided SIEM presets, dynamic type/format fields, live delivery health (/api/v1/system/sinks),
// one-click Send test, host-path file-only guardrails, cluster GitOps lock, node KeepInGit,
// and admin-only operator isolation.
import { expect, test, type Browser, type Page, type Route } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { failOnPageErrors } from './page-errors';

failOnPageErrors(test);
test.use({ viewport: { width: 1280, height: 900 } });

const UI = resolve(import.meta.dirname, '../..');
const ADMIN = { user: 'admin', pass: 'correct horse battery' };

async function signIn(page: Page) {
  await page.goto('/');
  await page.getByLabel('Username', { exact: true }).fill(ADMIN.user);
  await page.getByLabel('Password', { exact: true }).fill(ADMIN.pass);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Dashboard' }).first()).toBeVisible({ timeout: 30_000 });
}

async function ensureAdmin(browser: Browser) {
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
  await context.close();
}

test.beforeAll(async ({ browser }) => {
  await ensureAdmin(browser);
});

async function mockCluster(page: Page, authority: string | null, nodeSource = 'file') {
  await page.route('**/api/v1/cluster', (r) =>
    r.fulfill({
      json: {
        authority,
        checks: [],
        clusterId: 'c-home',
        conflicts: [],
        enabled: true,
        events: [],
        healthy: true,
        host: null,
        name: 'home',
        newestConfigSeq: 42,
        rollout: null,
        source: null,
        thisNode: 'n-aaaa1111',
        nodes: [
          {
            behindSeconds: null,
            cacheEntries: 100,
            cacheHitPercent: 60,
            certExpiresAt: null,
            configLag: 0,
            configSeq: 42,
            configSource: nodeSource,
            connected: true,
            eligible: true,
            ephemeral: false,
            host: null,
            kubeNode: null,
            lastSeenSecondsAgo: 1,
            link: 'direct',
            maintenance: null,
            nodeId: 'n-aaaa1111',
            pod: null,
            protocol: 3,
            qps: 4.2,
            querySharePercent: 100,
            ready: true,
            restarts: 0,
            role: 'primary',
            rttMs: 1.0,
            servfailPercent: 0,
            site: 'homelab',
            sourceCommit: null,
            startedAt: '2026-11-24T22:00:00Z',
            thisNode: true,
            up: true,
            upstreamP90Ms: 12,
            uptimeSeconds: 3600,
            version: '0.12.0',
            witness: false,
          },
        ],
      },
    }),
  );
  await page.route('**/api/v1/system/info', async (r) => {
    const res = await r.fetch();
    const info = await res.json();
    return r.fulfill({ response: res, json: { ...info, configSource: nodeSource } });
  });
}

type Sent = { path: string; dry: boolean; body: Record<string, unknown> };
async function captureSinkPut(page: Page, answer: (s: Sent) => Record<string, unknown>) {
  const sent: Sent[] = [];
  await page.route('**/api/v1/telemetry/sinks/*', async (r: Route) => {
    const req = r.request();
    if (req.method() !== 'PUT') return r.fallback();
    const u = new URL(req.url());
    const s: Sent = {
      path: u.pathname.replace('/api/v1', ''),
      dry: u.searchParams.get('dryRun') === 'true',
      body: (req.postDataJSON() ?? {}) as Record<string, unknown>,
    };
    sent.push(s);
    return r.fulfill({ json: answer(s) });
  });
  return sent;
}

const SPLUNK_ROW = {
  kind: 'telemetry_sink',
  name: 'splunk-hec',
  source: 'added',
  definition: {
    type: 'webhook',
    format: 'splunk_hec',
    url: 'https://splunk.local:8088/services/collector/event',
    token: '(hidden)',
    token_scheme: 'Splunk',
    compression: 'gzip',
    streams: ['queries', 'audit', 'anomalies'],
  },
};

const FILE_ROW = {
  kind: 'telemetry_sink',
  name: 'local-jsonl',
  source: 'file',
  definition: {
    type: 'file',
    format: 'json_lines',
    path: '/var/log/telltale/events.jsonl',
    streams: ['queries'],
  },
};

const LOKI_ERR_ROW = {
  kind: 'telemetry_sink',
  name: 'loki-err',
  source: 'added',
  definition: {
    type: 'webhook',
    format: 'loki',
    url: 'https://loki.local:3100/loki/api/v1/push',
    streams: ['queries'],
  },
};

test('obs_010 guided SIEM presets, dynamic fields, and save payload', async ({ page }) => {
  await mockCluster(page, null);
  await page.route('**/api/v1/config/entries?**', (r) =>
    new URL(r.request().url()).searchParams.get('kind') === 'telemetry_sink'
      ? r.fulfill({ json: { items: [] } })
      : r.fallback(),
  );
  await page.route('**/api/v1/system/sinks', (r) => r.fulfill({ json: { items: [], missingNodes: [] } }));
  const sent = await captureSinkPut(page, (s) => ({
    applied: !s.dry,
    configVersion: 11,
    impact: s.dry ? 'Adds log sink splunk-hec.' : '',
    warnings: [],
  }));

  await signIn(page);
  await page.goto('/#/settings?tab=audit');
  const card = page.getByTestId('editor-telemetry_sink');
  await expect(card).toBeVisible();
  await card.getByRole('button', { name: 'Add log sink', exact: true }).click();

  const drawer = page.getByRole('dialog');
  await drawer.getByTestId('preset-select').selectOption('splunk-hec');
  await expect(drawer.getByRole('textbox', { name: 'Name', exact: true })).toHaveValue('splunk-hec');
  await expect(drawer.getByLabel('URL', { exact: true })).toHaveValue('https://splunk.local:8088/services/collector/event');
  await expect(drawer.getByLabel('Auth scheme', { exact: true })).toHaveValue('Splunk');
  await expect(drawer.getByLabel('Sourcetype', { exact: true })).toHaveValue('telltale:dns');

  await drawer.getByLabel('Auth token', { exact: true }).fill('hec-token-secret');
  await drawer.getByLabel('Headers (Name: Value)', { exact: true }).fill('X-Env: prod');
  await drawer.getByRole('button', { name: 'Check', exact: true }).click();
  await expect(drawer.getByTestId('entry-preview')).toContainText('Adds log sink splunk-hec.');
  await drawer.getByRole('button', { name: 'Apply', exact: true }).click();
  await expect(drawer).toHaveCount(0);

  expect(sent).toHaveLength(2);
  expect(sent[0].dry).toBe(true);
  expect(sent[1].dry).toBe(false);
  expect(sent[1].path).toBe('/telemetry/sinks/splunk-hec');
  expect(sent[1].body).toMatchObject({
    type: 'webhook',
    format: 'splunk_hec',
    url: 'https://splunk.local:8088/services/collector/event',
    token: 'hec-token-secret',
    token_scheme: 'Splunk',
    compression: 'gzip',
    sourcetype: 'telltale:dns',
    headers: { 'X-Env': 'prod' },
    streams: ['queries', 'audit', 'anomalies'],
  });

  // Switch to Syslog CEF preset: webhook-only fields are hidden and omitted on save.
  await card.getByRole('button', { name: 'Add log sink', exact: true }).click();
  await drawer.getByTestId('preset-select').selectOption('syslog-cef');
  await expect(drawer.getByLabel('Address', { exact: true })).toHaveValue('tls://siem.local:6514');
  await expect(drawer.getByLabel('URL', { exact: true })).toHaveCount(0);
  await drawer.getByRole('button', { name: 'Check', exact: true }).click();
  await drawer.getByRole('button', { name: 'Apply', exact: true }).click();
  expect(sent).toHaveLength(4);
  expect(sent[3].body).toMatchObject({
    type: 'syslog',
    format: 'cef',
    address: 'tls://siem.local:6514',
    facility: 16,
  });
  expect(sent[3].body.url).toBeUndefined();
});

test('obs_010 live delivery health, Send test, and host-path file-only guardrails', async ({ page }) => {
  await mockCluster(page, null);
  await page.route('**/api/v1/config/entries?**', (r) =>
    new URL(r.request().url()).searchParams.get('kind') === 'telemetry_sink'
      ? r.fulfill({ json: { items: [SPLUNK_ROW, FILE_ROW, LOKI_ERR_ROW] } })
      : r.fallback(),
  );
  const nowSec = Math.floor(Date.now() / 1000) - 10;
  await page.route('**/api/v1/system/sinks', (r) =>
    r.fulfill({
      json: {
        items: [
          {
            node: 'n-aaaa1111',
            name: 'splunk-hec',
            type: 'webhook',
            format: 'splunk_hec',
            enabled: true,
            streams: ['queries', 'audit', 'anomalies'],
            sentTotal: 1240,
            droppedTotal: 0,
            errorsTotal: 0,
            spillBytes: 0,
            lastOkUnix: nowSec,
            lastError: null,
          },
          {
            node: 'n-aaaa1111',
            name: 'loki-err',
            type: 'webhook',
            format: 'loki',
            enabled: true,
            streams: ['queries'],
            sentTotal: 10,
            droppedTotal: 2,
            errorsTotal: 3,
            spillBytes: 4096,
            lastOkUnix: null,
            lastError: 'HTTP 503 Service Unavailable',
          },
        ],
        missingNodes: ['n-bbbb2222'],
      },
    }),
  );
  let testedName = '';
  await page.route('**/api/v1/telemetry/sinks/*/test', (r) => {
    const parts = new URL(r.request().url()).pathname.split('/');
    testedName = decodeURIComponent(parts[parts.length - 2]);
    return r.fulfill({ json: { ok: true, latencyMs: 14, error: null } });
  });

  await signIn(page);
  await page.goto('/#/settings?tab=audit');
  const card = page.getByTestId('editor-telemetry_sink');
  await expect(card.getByTestId('entry-row')).toHaveCount(3);

  const splunkRow = card.getByTestId('entry-row').filter({ hasText: 'splunk-hec' });
  await expect(splunkRow.getByTestId('entry-status')).toHaveText('healthy');
  await expect(splunkRow.getByTestId('sink-health')).toContainText('1,240 sent · 0 dropped · 0 errors');

  const lokiRow = card.getByTestId('entry-row').filter({ hasText: 'loki-err' });
  await expect(lokiRow.getByTestId('entry-status')).toHaveText('errors');
  await expect(lokiRow.getByTestId('sink-health')).toContainText('HTTP 503 Service Unavailable');
  await expect(card.getByTestId('sinks-missing-nodes')).toContainText('n-bbbb2222');

  // File-defined host-path sink: read-only notice, no Edit/Remove, Send test still enabled.
  const fileRow = card.getByTestId('entry-row').filter({ hasText: 'local-jsonl' });
  await expect(fileRow.getByTestId('entry-note')).toContainText('Config file (host path)');
  await expect(fileRow.getByRole('button', { name: 'Edit', exact: true })).toHaveCount(0);
  await expect(fileRow.getByRole('button', { name: 'Remove', exact: true })).toHaveCount(0);
  await expect(fileRow.getByRole('button', { name: 'Send test', exact: true })).toBeEnabled();

  // Send test works and shows latency.
  await splunkRow.getByRole('button', { name: 'Send test', exact: true }).click();
  await expect(card.getByTestId('row-action-result')).toContainText('delivered in 14 ms.');
  expect(testedName).toBe('splunk-hec');
});

test('ops_005 cluster GitOps locks log sink mutations while keeping Send test', async ({ page }) => {
  await mockCluster(page, 'gitops');
  await page.route('**/api/v1/config/entries?**', (r) =>
    new URL(r.request().url()).searchParams.get('kind') === 'telemetry_sink'
      ? r.fulfill({ json: { items: [SPLUNK_ROW] } })
      : r.fallback(),
  );
  await page.route('**/api/v1/system/sinks', (r) => r.fulfill({ json: { items: [], missingNodes: [] } }));

  await signIn(page);
  await page.goto('/#/settings?tab=audit');
  const card = page.getByTestId('editor-telemetry_sink');
  await expect(card.getByTestId('gitops-notice')).toBeVisible();
  await expect(card.getByRole('button', { name: 'Add log sink', exact: true })).toHaveCount(0);
  await expect(card.getByRole('button', { name: 'Edit', exact: true })).toHaveCount(0);
  await expect(card.getByRole('button', { name: 'Remove', exact: true })).toHaveCount(0);
  // Operational Send test stays active under cluster GitOps authority.
  await expect(card.getByRole('button', { name: 'Send test', exact: true })).toBeEnabled();
});

test('ops_005 node-level GitOps warns in drawer and shows KeepInGit after Apply', async ({ page }) => {
  await mockCluster(page, null, 'gitops');
  await page.route('**/api/v1/config/entries?**', (r) =>
    new URL(r.request().url()).searchParams.get('kind') === 'telemetry_sink'
      ? r.fulfill({ json: { items: [] } })
      : r.fallback(),
  );
  await page.route('**/api/v1/system/sinks', (r) => r.fulfill({ json: { items: [], missingNodes: [] } }));
  await captureSinkPut(page, (s) => ({
    applied: !s.dry,
    configVersion: 12,
    impact: s.dry ? 'Adds log sink stdout-jsonl.' : '',
    warnings: [],
    keepInGit: s.dry ? null : '[[telemetry.sink]]\nname = "stdout-jsonl"\ntype = "stdout"\n',
  }));
  await signIn(page);
  await page.goto('/#/settings?tab=audit');
  const card = page.getByTestId('editor-telemetry_sink');
  await card.getByRole('button', { name: 'Add log sink', exact: true }).click();
  const drawer = page.getByRole('dialog');
  await expect(drawer.getByTestId('gitops-notice')).toBeVisible();
  await drawer.getByTestId('preset-select').selectOption('stdout-jsonl');
  await drawer.getByRole('button', { name: 'Check', exact: true }).click();
  await drawer.getByRole('button', { name: 'Apply', exact: true }).click();
  await expect(drawer.getByTestId('keep-in-git')).toContainText('[[telemetry.sink]]');
});

test('api_002 operator does not see or fetch external log sinks', async ({ page }) => {
  const askedKinds: string[] = [];
  let askedHealth = false;
  await mockCluster(page, null);
  await page.route('**/api/v1/config/entries?**', (r) => {
    askedKinds.push(new URL(r.request().url()).searchParams.get('kind') ?? '');
    return r.fulfill({ json: { items: [] } });
  });
  await page.route('**/api/v1/system/sinks', (r) => {
    askedHealth = true;
    return r.fulfill({ json: { items: [], missingNodes: [] } });
  });
  await signIn(page);
  await page.route('**/api/v1/auth/status', (r) =>
    r.fulfill({
      json: {
        user: { username: 'admin', role: 'operator' },
        authenticated: true,
        setupRequired: false,
        oidc: [],
        csrfToken: 'test',
      },
    }),
  );
  await page.goto('/');
  // The tab is an admin's: its address opens the first tab, and nothing is asked for the card.
  await page.goto('/#/settings?tab=audit');
  await expect(page.getByRole('tab', { name: 'Account' })).toHaveAttribute('aria-selected', 'true');
  await expect(page.getByTestId('editor-telemetry_sink')).toHaveCount(0);
  await page.goto('/#/settings?tab=system');
  await expect(page.getByTestId('editor-listen_interfaces')).toBeVisible();
  await expect(page.getByTestId('editor-telemetry_sink')).toHaveCount(0);
  expect(askedKinds).not.toContain('telemetry_sink');
  expect(askedHealth).toBe(false);
});

test('obs_010 mTLS client cert, key, and SNI fields appear in Advanced mode and submit cleanly', async ({ page }) => {
  await mockCluster(page, null);
  await page.addInitScript(() => localStorage.setItem('telltale.mode.admin', 'advanced'));
  await page.route('**/api/v1/config/entries?**', (r) =>
    new URL(r.request().url()).searchParams.get('kind') === 'telemetry_sink'
      ? r.fulfill({ json: { items: [] } })
      : r.fallback(),
  );
  await page.route('**/api/v1/system/sinks', (r) => r.fulfill({ json: { items: [], missingNodes: [] } }));
  const sent = await captureSinkPut(page, (s) => ({
    applied: !s.dry,
    configVersion: 14,
    impact: s.dry ? 'Adds mTLS sink.' : '',
    warnings: [],
  }));

  await signIn(page);
  await page.goto('/#/settings?tab=audit');
  const card = page.getByTestId('editor-telemetry_sink');
  await card.getByRole('button', { name: 'Add log sink', exact: true }).click();
  const drawer = page.getByRole('dialog');
  await drawer.getByTestId('preset-select').selectOption('syslog-cef');
  await drawer.getByLabel('Client cert (PEM)', { exact: true }).fill('-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----');
  await drawer.getByLabel('Client key (PEM)', { exact: true }).fill('-----BEGIN PRIVATE KEY----- KEY -----END PRIVATE KEY-----');
  await drawer.getByLabel('TLS server name', { exact: true }).fill('siem.internal');
  await drawer.getByRole('button', { name: 'Check', exact: true }).click();
  await drawer.getByRole('button', { name: 'Apply', exact: true }).click();
  await expect(drawer).toHaveCount(0);

  expect(sent).toHaveLength(2);
  expect(sent[1].body).toMatchObject({
    type: 'syslog',
    format: 'cef',
    tls_cert_pem: '-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----',
    // A masked input holds one line: the server reads it back as PEM lines.
    tls_key_pem: '-----BEGIN PRIVATE KEY----- KEY -----END PRIVATE KEY-----',
    tls_server_name: 'siem.internal',
  });
});

// REQ: OBS-010, API-002 (ADR-292) — a sink made with an inline client certificate and key reads
// back with the key as (hidden) and the certificate with the line break it is stored with; saving
// a change that touches neither (here: Enabled) is accepted by the real server.
test('obs_010 editing a sink that has a hidden client key saves a change to another field', async ({ page }) => {
  await signIn(page);
  const csrf = (await (await page.request.get('/api/v1/auth/status')).json()).csrfToken as string;
  const h = { 'x-csrf-token': csrf };
  const name = 'e2e-mtls-edit';
  const made = await page.request.put(`/api/v1/telemetry/sinks/${name}`, {
    headers: h,
    data: {
      type: 'syslog',
      address: 'tls://siem.invalid:6514',
      tls_cert_pem: '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----',
      tls_key_pem: '-----BEGIN PRIVATE KEY----- BBBB -----END PRIVATE KEY-----',
    },
  });
  expect(made.status(), await made.text()).toBe(200);
  try {
    await page.goto('/#/settings?tab=audit');
    const card = page.getByTestId('editor-telemetry_sink');
    const row = card.getByTestId('entry-row').filter({ hasText: name });
    await row.getByRole('button', { name: 'Edit', exact: true }).click();
    const drawer = page.getByRole('dialog');
    await drawer.getByLabel('Enabled', { exact: true }).uncheck();
    await drawer.getByRole('button', { name: 'Check', exact: true }).click();
    await drawer.getByRole('button', { name: 'Apply', exact: true }).click();
    await expect(drawer).toHaveCount(0);

    const read = await page.request.get('/api/v1/config/entries?kind=telemetry_sink');
    const item = ((await read.json()).items as { name: string; definition: Record<string, unknown> }[]).find(
      (i) => i.name === name,
    );
    expect(item?.definition.enabled).toBe(false);
    expect(item?.definition.tls_key_pem).toBe('(hidden)');
    expect(item?.definition.tls_cert_pem).toBe('-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n');
  } finally {
    await page.request.delete(`/api/v1/telemetry/sinks/${name}`, { headers: h });
  }
});
