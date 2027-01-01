// Typed client for /api/v1 (types generated from docs/api/openapi.json: `npm run types`).
// REQ: API-005 — the UI uses only the public API, the same one scripts and agents use.

import type { components } from './api-types';
import { tr } from './i18n';

// REQ: API-012 — what the client says itself (the server's problem text stays the server's).
const { t } = tr('api');

export type S = components['schemas'];
export type Problem = S['Problem'];

/** An API error (RFC 9457 problem+json). */
export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly hint?: string;
  constructor(p: Partial<Problem> & { status: number }) {
    super(p.detail ?? p.title ?? `HTTP ${p.status}`);
    this.status = p.status;
    this.code = p.code ?? 'internal';
    this.hint = p.hint ?? undefined;
  }
}

let csrf: string | undefined;
let onSignedOut: (() => void) | undefined;

/** The session's CSRF token, sent as `X-CSRF-Token` on every change. */
export function setCsrf(token: string | undefined) {
  csrf = token;
}

/** Reads the current session's CSRF token (for the built-in API explorer). */
export function getCsrf(): string | undefined {
  return csrf;
}

/** Called when a request finds the session gone (expired, signed out elsewhere). */
export function whenSignedOut(f: () => void) {
  onSignedOut = f;
}

type Query = Record<string, string | number | boolean | undefined | null>;

function qs(q?: Query): string {
  if (!q) return '';
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(q)) {
    if (v !== undefined && v !== null && v !== '') p.set(k, String(v));
  }
  const s = p.toString();
  return s ? `?${s}` : '';
}

async function call<T>(
  method: string,
  path: string,
  // `text`: a body that is text as it is (a settings file), not JSON.
  opts: { query?: Query; body?: unknown; text?: string; headers?: Record<string, string>; signal?: AbortSignal } = {},
): Promise<T> {
  const headers: Record<string, string> = { accept: 'application/json', ...opts.headers };
  if (opts.body !== undefined) headers['content-type'] = 'application/json';
  if (opts.text !== undefined) headers['content-type'] = 'text/plain; charset=utf-8';
  if (method !== 'GET' && csrf) headers['x-csrf-token'] = csrf;
  let res: Response;
  try {
    res = await fetch(`/api/v1${path}${qs(opts.query)}`, {
      method,
      headers,
      credentials: 'same-origin',
      body: opts.text !== undefined ? opts.text : opts.body === undefined ? undefined : JSON.stringify(opts.body),
      signal: opts.signal,
    });
  } catch {
    throw new ApiError({ status: 0, code: 'unavailable', detail: t('cannot reach the server') });
  }
  if (res.status === 204) return undefined as T;
  const text = await res.text();
  let json: unknown;
  try {
    json = text ? JSON.parse(text) : undefined;
  } catch {
    json = undefined;
  }
  if (!res.ok) {
    const p = (json ?? {}) as Partial<Problem>;
    const err = new ApiError({ ...p, status: res.status, detail: p.detail ?? (text || res.statusText) });
    if (res.status === 401 && err.code === 'unauthorized' && !path.startsWith('/auth/')) onSignedOut?.();
    throw err;
  }
  return json as T;
}

/** A random Idempotency-Key (getRandomValues also works on plain-HTTP LAN addresses). */
function newKey(): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, '0')).join('');
}

export type EntryPath = 'upstreams' | 'upstream-groups' | 'lists' | 'groups' | 'alerts/destinations' | 'alerts/rules' | 'alerts/settings' | 'schedules' | 'anomaly-mutes' | 'ratelimit' | 'exclusions' | 'simulate-settings' | 'reverse-dns' | 'cluster/rollout-settings' | 'routers' | 'listen-interfaces' | 'outbound-proxy' | 'kubernetes/map' | 'dnssec' | 'special' | 'slo-settings' | 'upstream-check' | 'local-settings' | 'identify-settings' | 'zones' | 'access' | 'agents-settings' | 'updates-settings' | 'probe-settings' | 'drill-settings' | 'clients-settings' | 'filter-settings' | 'kubernetes-settings' | 'anomaly-settings' | 'telemetry/sinks' | 'services';

function encodeEntryName(path: EntryPath, name: string): string {
  // REQ: FLT-017 — kubernetes/map keys keep their slashes (`namespace/kind/name`).
  return path === 'kubernetes/map' ? name.split('/').map(encodeURIComponent).join('/') : encodeURIComponent(name);
}

const get = <T>(path: string, query?: Query, signal?: AbortSignal) => call<T>('GET', path, { query, signal });
const post = <T>(path: string, body?: unknown) => call<T>('POST', path, { body: body ?? {} });

/** REQ: OPS-011 — a support package's manifest (`MANIFEST.json`). */
export type SupportManifest = {
  created: string;
  level: string;
  files?: { path: string; collector: string; bytes: number; status: 'ok' | 'truncated' | 'missing'; note?: string; redactions?: Record<string, number> }[];
  redactions: Record<string, number>;
  config_fields_removed?: string[];
  config_fields_unclassified?: string[];
  notes: string[];
  /** REQ: OPS-011 (ADR-172) — a cluster package's manifest lists the nodes (each with its own manifest in the archive), not files. */
  kind?: 'cluster';
  nodes?: { node: string; status: 'ok' | 'missing'; note?: string; files: number; bytes: number }[];
};

/** The package's `MANIFEST.json`, read from the archive itself: the first entry of the tar. */
async function manifestOf(archive: Blob): Promise<SupportManifest> {
  const tar = await new Response(archive.stream().pipeThrough(new DecompressionStream('gzip'))).arrayBuffer();
  const head = new Uint8Array(tar, 0, 512);
  const field = (from: number, to: number) => new TextDecoder().decode(head.subarray(from, to)).replace(/\x00.*$/s, '').trim();
  if (field(0, 100) !== 'MANIFEST.json') throw new ApiError({ status: 0, code: 'internal', detail: t('the package has no manifest') });
  const size = parseInt(field(124, 136), 8);
  return JSON.parse(new TextDecoder().decode(new Uint8Array(tar, 512, size))) as SupportManifest;
}

/** A request whose answer is a file: the response, once it is known to be a success. */
async function callFile(method: string, path: string, body: unknown, opts: { cache?: RequestCache } = {}): Promise<Response> {
  const headers: Record<string, string> = { 'content-type': 'application/json' };
  if (method !== 'GET' && csrf) headers['x-csrf-token'] = csrf;
  let res: Response;
  try {
    res = await fetch(`/api/v1${path}`, {
      method,
      headers,
      credentials: 'same-origin',
      cache: opts.cache,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError({ status: 0, code: 'unavailable', detail: t('cannot reach the server') });
  }
  if (!res.ok) {
    const text = await res.text();
    let p: Partial<Problem> = {};
    try {
      p = JSON.parse(text) as Partial<Problem>;
    } catch {
      // Not problem+json: the status text will do.
    }
    const err = new ApiError({ ...p, status: res.status, detail: p.detail ?? (text || res.statusText) });
    // As `call` does: a session that is gone signs the page out (REQ: UPS-004, a read of the configuration version that finds it so).
    if (res.status === 401 && err.code === 'unauthorized' && !path.startsWith('/auth/')) onSignedOut?.();
    throw err;
  }
  return res;
}



/** Instant lockdown: the dashboard switch that blocks whole groups now. */
export interface LockdownStatus {
  configuredGroups: string[];
  minutes: number;
  active: { group: string; untilUnixSeconds: number }[];
}

/** Router controls (the Merlin and OpenWrt builds). Not in the generated types yet. */
export type RouterPlatform = 'merlin' | 'openwrt' | 'other';
export interface RouterStatus {
  platform: RouterPlatform;
  dnsmasqRunning: boolean;
  dnsmasqPort: number;
  dhcpLeases: number;
  forwarding: boolean;
  dataDir: string;
  usbMount?: string | null;
  service: string;
  device: string;
  firmware: string;
  uptimeSecs: number;
  load1: number;
  memTotalKb: number;
  memFreeKb: number;
  dataFreeKb: number;
  dataTotalKb: number;
  usbFreeKb?: number | null;
  uiInstalled?: boolean | null;
  serviceEnabled?: boolean | null;
  dnsGuard: boolean;
  paused: { group: string; untilUnixSeconds: number }[];
}
export type RouterAction =
  | 'restart_dnsmasq'
  | 'restart_self'
  | 'enable_forwarding'
  | 'disable_forwarding'
  | 'enable_ui'
  | 'disable_ui'
  | 'reboot_router'
  | 'enable_service'
  | 'disable_service'
  | 'enable_dns_guard'
  | 'disable_dns_guard';

export interface TrafficPeer {
  peer: string;
  port: number;
  bytes: number;
}
export interface TrafficRow {
  client: string;
  name?: string | null;
  connections: number;
  bytes: number;
  peers: TrafficPeer[];
}

export const api = {
  // Per-device connections from conntrack.
  traffic: () => get<TrafficRow[]>('/traffic'),
  // Instant lockdown.
  lockdown: () => get<LockdownStatus>('/lockdown'),
  setLockdown: (body: { enabled: boolean; groups?: string[]; minutes?: number }) =>
    post<LockdownStatus>('/lockdown', body),
  // Router page: dnsmasq, the boot script, and the data directory.
  routerStatus: () => get<RouterStatus>('/router'),
  routerAction: (action: RouterAction) =>
    post<{ ok: boolean; message: string }>('/router/action', { action }),
  pauseGroup: (group: string, minutes: number, enabled: boolean) =>
    post<RouterStatus>('/router/pause', { group, minutes, enabled }),
  // Sign-in (API-003)
  status: () => get<S['AuthStatus']>('/auth/status'),
  setup: (b: S['SetupRequest']) => post<S['LoginResponse']>('/auth/setup', b),
  login: (b: S['LoginRequest']) => post<S['LoginResponse']>('/auth/login', b),
  logout: () => post<S['LogoutResult'] | undefined>('/auth/logout'),
  me: () => get<S['Me']>('/auth/me'),
  changePassword: (b: S['PasswordChange']) => post<void>('/auth/password', b),
  totpSetup: () => post<S['TotpSetup']>('/auth/totp/setup'),
  totpEnable: (code: string) => post<S['RecoveryCodes']>('/auth/totp/enable', { code }),
  totpDisable: (password: string) => post<void>('/auth/totp/disable', { password }),
  tokens: () => get<S['Listed_TokenInfo']>('/tokens'),
  // REQ: AGT-004, API-003 (ADR-279) — every permission an API token with chosen permissions can hold.
  tokenScopes: () => get<S['TokenScopes']>('/tokens/scopes'),
  // REQ: OBS-035 (T14.13) — wall displays.
  displays: () => get<S['Listed_DisplayInfo']>('/displays'),
  createDisplay: (b: S['CreateDisplay']) => post<S['NewDisplay']>('/displays', b),
  revokeDisplay: (id: string) => call<void>('DELETE', `/displays/${encodeURIComponent(id)}`),
  openDisplay: (b: S['OpenDisplay']) => post<S['DisplayOpened']>('/auth/display', b),
  createToken: (b: S['CreateToken']) => post<S['NewToken']>('/tokens', b),
  deleteToken: (id: string) => call<void>('DELETE', `/tokens/${encodeURIComponent(id)}`),
  users: () => get<S['UserList']>('/users'),
  createUser: (b: S['CreateUser']) => post<S['UserInfo']>('/users', b),
  updateUser: (id: number, b: S['UpdateUser']) => call<S['UserInfo']>('PATCH', `/users/${id}`, { body: b }),
  deleteUser: (id: number) => call<void>('DELETE', `/users/${id}`),
  userTokens: (id: number) => get<S['Listed_TokenInfo']>(`/users/${id}/tokens`),
  revokeUserToken: (id: number, token: string) =>
    call<void>('DELETE', `/users/${id}/tokens/${encodeURIComponent(token)}`),
  audit: (q: { action?: string; cursor?: string; limit?: number }) => get<S['AuditPage']>('/audit', q),
  auditVerify: () => get<S['AuditVerify']>('/audit/verify'),

  // Data (API-001)
  info: () => get<S['SystemInfo']>('/system/info'),
  // REQ: AGT-007 (T7.1) — agents' plans; operators approve or reject them.
  plans: () => get<S['Items_Plan']>('/plans'),
  approvePlan: (id: string) => post<S['Plan']>(`/plans/${encodeURIComponent(id)}/approve`),
  rejectPlan: (id: string) => post<S['Plan']>(`/plans/${encodeURIComponent(id)}/reject`),
  // REQ: OPS-011 (ADR-156) — a support package (admin): what it would hold, the archive, its map.
  supportPreview: (b: S['SupportPackageRequest']) =>
    call<SupportManifest>('POST', '/system/support-package', { body: b, query: { dryRun: true } }),
  supportPackage: async (b: S['SupportPackageRequest']) => {
    const res = await callFile('POST', '/system/support-package', b);
    const name = /filename="([^"]+)"/.exec(res.headers.get('content-disposition') ?? '')?.[1] ?? 'telltale-support.tar.gz';
    const blob = await res.blob();
    return { blob, name, id: res.headers.get('x-support-package-id') ?? undefined, manifest: await manifestOf(blob) };
  },
  supportMap: async (id: string) => (await callFile('GET', `/system/support-package/${encodeURIComponent(id)}/map`, undefined)).blob(),
  // REQ: API-014 (ADR-268, T47.3) — the settings file: export the kinds (the TOML as text and the name it is saved under),
  // and read one back: a preview (the dry run, the default), or with `version` (the preview's configVersion) the import.
  // `differing` (ADR-313): what differs from the config files, for pasting into one; the caller checks the header says so.
  settingsExport: async (kinds: string[], differing = false) => {
    const res = await callFile('GET', `/settings/export${qs({ kinds: kinds.join(','), differing: differing || undefined })}`, undefined);
    const name = /filename="([^"]+)"/.exec(res.headers.get('content-disposition') ?? '')?.[1] ?? 'telltale-settings.toml';
    return { text: await res.text(), name };
  },
  // REQ: API-018 (ADR-324) — `csv` for a CSV of devices; an apply of one sends the preview's `planHash`.
  settingsImport: (text: string, o: { kinds: string[]; version?: number; csv?: boolean; planHash?: string | null }) =>
    call<S['SettingsImport']>('POST', '/settings/import', {
      text,
      query: {
        kinds: o.kinds.join(','),
        dryRun: o.version === undefined ? undefined : false,
        format: o.csv ? 'csv' : undefined,
        planHash: o.planHash || undefined,
      },
      headers: o.version === undefined ? {} : { 'if-match': `"${o.version}"`, 'idempotency-key': newKey() },
    }),
  // REQ: OPS-004 — "Check now" (admin).
  checkUpdates: () => post<S['UpdateStatus']>('/system/update-check'),
  // REQ: OPS-014 (ADR-182, ADR-288) — a node's update state (viewer), the dry run of a request (admin: every check, nothing
  // written), and the request itself (admin). No password: the update service installs only a signed build newer than the node's
  // own, on its own channel; the request is audited as `node.update.request`.
  nodeUpdate: (id = 'local') => get<S['NodeUpdate']>(`/nodes/${encodeURIComponent(id)}/update`),
  nodeUpdateDryRun: (to: string, id = 'local') =>
    call<S['NodeUpdate']>('POST', `/nodes/${encodeURIComponent(id)}/update`, { body: { to }, query: { dryRun: true } }),
  requestNodeUpdate: (to: string, id = 'local') =>
    call<S['NodeUpdate']>('POST', `/nodes/${encodeURIComponent(id)}/update`, { body: { to } }),
  // `scope`: `cluster` (default, every node), `node:<id>`, or `site:<name>` (CLU-002).
  summary: (from = '-24h', to?: string, scope?: string) =>
    get<S['Summary']>('/stats/summary', { from, to, scope }),
  timeseries: (q: { from?: string; step?: S['Step']; scope?: string }) =>
    get<S['Items_TimeBucket']>('/stats/timeseries', q),
  // REQ: OBS-004 — `from` reads a window of hours instead of one (not with client or group).
  top: (kind: S['TopKind'], limit = 10, client?: string, group?: string, scope?: string, hour?: S['TopHour'], from?: string) =>
    get<S['Items_TopItem']>('/stats/top', { kind, limit, client, group, scope, hour, from }),
  latency: (by: S['LatencyBy'], scope?: string) => get<S['Items_LatencyRow']>('/stats/latency', { by, scope }),
  // REQ: OBS-016 — the service-level objectives and their error budgets.
  slo: (scope?: string) => get<S['SloStatus']>('/stats/slo', { scope }),
  // REQ: OBS-030 — answers per latency bucket over time, and recent exemplars.
  latencyHeatmap: (q: { from?: string; step?: string; by?: string; scope?: string }) =>
    get<S['LatencyHeatmap']>('/stats/latency/heatmap', q),
  latencyExemplars: (q: { from?: string; path?: string; scope?: string }) =>
    get<S['LatencyExemplars']>('/stats/latency/exemplars', q),
  // REQ: OBS-029 — queries per slot (network, a device, or a name).
  heatmap: (q: { from?: string; grain?: string; kind?: string; key?: string; measure?: string; scope?: string }) =>
    get<S['Heatmap']>('/stats/heatmap', q),
  // REQ: OBS-051 — the chart by client, from the query log.
  breakdown: (q: { by: 'client'; from: string; scope?: string; top?: number }) => get<S['BreakdownReport']>('/analytics/breakdown', q),
  // REQ: OBS-050 — what made up a stretch of the chart, from the query log.
  changes: (q: { from: string; to: string; client?: string; scope?: string; limit?: number }) => get<S['ChangesReport']>('/analytics/changes', q),
  // REQ: OBS-032 — where queries went (the network, or one device from the query log).
  flow: (q: { from?: string; client?: string; scope?: string }) => get<S['QueryFlow']>('/stats/flow', q),
  compare: (q: { from?: string; to?: string; step?: string }) => get<S['NodeCompare']>('/cluster/compare', q),
  // REQ: OBS-027 — who and what spent an objective's error budget.
  sloAttribution: (q: { objective?: string; from?: string; to?: string; scope?: string; limit?: number; step?: string }) =>
    get<S['SloAttribution']>('/stats/slo/attribution', q),
  queries: (q: Query) => get<S['QueryPage']>('/queries', q),
  explain: (q: { name: string; client?: string; qtype?: string }) => get<S['Explanation']>('/explain', q),
  listPresets: () => get<S['ListPreset'][]>('/presets/lists'),
  // REQ: UPS-004 (ADR-281) — the installer's sets and the catalog's providers, as the upstreams to create.
  upstreamPresets: () => get<S['UpstreamPresets']>('/presets/upstreams'),
  lists: () => get<S['Items_ListInfo']>('/lists'),
  groups: () => get<S['Items_GroupInfo']>('/groups'),
  // REQ: FLT-012 (T7.9) — the blockable services.
  services: () => get<S['Items_ServiceInfo']>('/services'),
  // REQ: OBS-046 — `lastSeen` false: leave out when each device last asked (and the cluster read behind it): for a picker.
  clients: (lastSeen = true) => get<S['Items_ClientInfo']>('/clients', lastSeen ? undefined : { lastSeen: false }),
  // REQ: OBS-038 — `muted` true also lists findings an anomaly mute matched (each has `mutedBy`).
  anomalies: (since = '-7d', acknowledged?: boolean, muted?: boolean) =>
    get<S['Items_AnomalyFinding']>('/analytics/anomalies', {
      since,
      acknowledged: acknowledged === undefined ? undefined : String(acknowledged),
      muted: muted === undefined ? undefined : String(muted),
    }),
  // REQ: OBS-014 — acknowledge findings (or take it back), on every node.
  acknowledgeAnomalies: (ids: string[], note?: string) =>
    post<S['AnomalyAckResult']>('/analytics/anomalies/acknowledge', { ids, ...(note ? { note } : {}) }),
  unacknowledgeAnomalies: (ids: string[]) => post<S['AnomalyAckResult']>('/analytics/anomalies/unacknowledge', { ids }),
  // REQ: OBS-049 (ADR-318) — a device's usual traffic is learned again, on every node.
  relearnDevice: (client: string, dryRun: boolean) =>
    post<S['AnomalyRelearnResult']>(`/analytics/anomalies/relearn${dryRun ? '?dryRun=true' : ''}`, { client }),
  // REQ: OBS-015 — healthy, degraded, or severe, and why.
  health: () => get<S['Health']>('/system/health'),
  // REQ: OBS-040, OBS-045 (ADR-225) — the Service health overview: the request is the range and nothing else (the browser then
  // keeps the answer for the server's `Cache-Control: private, max-age=10`). The answer is a `HealthOverview`, or less (a summary):
  // `lib/health/shape.ts` checks which before the page reads it.
  healthOverview: (range: string, signal?: AbortSignal) => get<S['HealthOverview']>('/health/overview', { range }, signal),
  // REQ: OBS-033 — change markers (every node's, newest first), and notes.
  annotations: (q: { from?: string; to?: string; kinds?: string; scope?: string; limit?: number; before?: string }) =>
    get<S['AnnotationPage']>('/annotations', q),
  annotate: (b: S['NoteRequest']) => post<S['Annotation']>('/annotations', b),
  // REQ: OBS-020 — the synthetic probes of every node's listeners.
  probes: () => get<S['Items_ProbeResult']>('/system/probes'),
  // REQ: DNS-001 (ADR-236) — this node's network interfaces.
  interfaces: () => get<S['Items_NetworkInterface']>('/system/interfaces'),
  // REQ: OBS-009 (T7.14)
  newDomains: (since = '-24h', limit = 200) =>
    get<S['Items_NewDomain']>('/analytics/new-domains', { since, limit: String(limit) }),
  // REQ: AGT-012 (T8.6) — vqlog, from the Analyze page.
  vqlog: (q: string, dryRun = false) => get<S['VqlogResult']>('/analytics/vqlog', { q, dryRun: dryRun ? 'true' : undefined }),
  // REQ: T8.2, T8.3 — device names from the routers' DHCP and mDNS.
  dhcpLeases: () => get<S['Items_DhcpLease']>('/dhcp/leases'),
  // REQ: DNS-018 (T8.6)
  zones: () => get<S['Items_ZoneInfo']>('/zones'),
  // REQ: OBS-010 (T9.6)
  alertsStatus: () => get<S['AlertsStatus']>('/alerts'),
  alertTest: (name: string) => post<S['AlertTest']>(`/alerts/destinations/${encodeURIComponent(name)}/test`),
  // REQ: OBS-010 (ADR-292, M59) — external log shipping / SIEM sinks delivery health and test send.
  systemSinks: () => get<S['SystemSinksView']>('/system/sinks'),
  telemetrySinkTest: (name: string) => post<S['SinkTest']>(`/telemetry/sinks/${encodeURIComponent(name)}/test`),
  // REQ: API-002 (T9.12) — pre-save checks of a draft.
  checkUpstream: (body: Record<string, unknown>) => post<S['CheckResult']>('/checks/upstream', body),
  checkList: (body: Record<string, unknown>) => post<S['CheckResult']>('/checks/list', body),
  // REQ: FLT-004 (ADR-206) — Check now (changes nothing) and Refresh now of one configured list.
  listCheckNow: (name: string) => post<S['ListNowResult']>(`/lists/${encodeURIComponent(name)}/check`),
  listRefreshNow: (name: string) => post<S['ListNowResult']>(`/lists/${encodeURIComponent(name)}/refresh`),
  // REQ: OBS-025 (T13.3) — what each device looks like.
  identities: () => get<S['Items_DeviceIdentity']>('/clients/identities'),
  identity: (id: string) => get<S['DeviceIdentity']>(`/clients/${encodeURIComponent(id)}/identity`),
  rhythm: (id: string) => get<S['ClientRhythm']>(`/clients/${encodeURIComponent(id)}/rhythm`),
  timeline: (id: string, q: { from?: string; to?: string; bins?: number; lanes?: number } = {}) =>
    get<S['DeviceTimeline']>(`/clients/${encodeURIComponent(id)}/timeline`, q),
  // REQ: FLT-017 (T15.1) — Kubernetes workloads as devices.
  kubernetesStatus: () => get<S['KubernetesStatus']>('/kubernetes/status'),
  workloads: (q: { namespace?: string; group?: string; cursor?: string } = {}) =>
    get<S['WorkloadPage']>('/kubernetes/workloads', q),
  // The key keeps its slashes: `namespace/kind/name`.
  putWorkloadGroup: (key: string, group: string, dryRun = false) =>
    call<S['ConfigChange']>('PUT', `/kubernetes/map/${key.split('/').map(encodeURIComponent).join('/')}`, {
      body: { group },
      query: { dryRun: dryRun || undefined },
      headers: dryRun ? {} : { 'idempotency-key': newKey() },
    }),
  // REQ: OBS-024 (T13.1) — what a whole shared configuration would have done.
  simulate: (body: S['SimulateRequest']) => post<S['Simulation']>('/simulate', body),
  cluster: () => get<S['ClusterView']>('/cluster'),
  promoteCluster: (emergency = false, password = '', totp = '') =>
    post<S['ClusterView']>('/cluster/promote', { emergency, password, ...(totp ? { totp } : {}) }),
  // REQ: CLU-001 (ADR-155) — remove a node from the cluster (admin); a node that is up needs `force`.
  removeNode: (id: string, o: { dryRun?: boolean; force?: boolean } = {}) =>
    call<S['NodeRemoval']>('DELETE', `/cluster/nodes/${encodeURIComponent(id)}`, {
      query: { dryRun: o.dryRun || undefined, force: o.force || undefined },
    }),
  // REQ: OPS-010 — maintenance on a node (`local` or a node ID): not ready, still answering.
  startMaintenance: (node: string, body: S['MaintenanceRequest']) =>
    post<S['MaintenanceResult']>(`/nodes/${encodeURIComponent(node)}/maintenance`, body),
  endMaintenance: (node: string) => call<S['MaintenanceResult']>('DELETE', `/nodes/${encodeURIComponent(node)}/maintenance`),
  // REQ: CLU-014 (T15.2) — failover drills (operators start and end them).
  startDrill: (node: string, body: S['DrillRequest'], dryRun = false) =>
    call<S['DrillStart']>('POST', `/nodes/${encodeURIComponent(node)}/drill`, { body, query: { dryRun: dryRun || undefined } }),
  endDrill: (node: string) => call<S['DrillStart']>('DELETE', `/nodes/${encodeURIComponent(node)}/drill`),
  activeDrill: (node: string) => get<S['ActiveDrill']>(`/nodes/${encodeURIComponent(node)}/drill`),
  drills: (limit = 20) => get<S['DrillPage']>('/drills', { limit }),
  drillReport: (id: string) => get<S['DrillReport']>(`/drills/${encodeURIComponent(id)}`),
  affinity: (window = '7d') => get<S['AffinityPage']>('/clients/affinity', { window }),
  // REQ: UPS-014 (ADR-277) — the failover test of an upstream group on a node (admins start and end it; anyone signed in reads it).
  failoverTest: (node: string) => get<S['FailoverTestState']>(`/nodes/${encodeURIComponent(node)}/failover-test`),
  // The reason is the same for every start made here: what the audit log says of it.
  startFailoverTest: (node: string, body: Omit<S['FailoverTestRequest'], 'reason'>, dryRun = false) =>
    call<S['FailoverTestStart']>('POST', `/nodes/${encodeURIComponent(node)}/failover-test`, {
      body: { ...body, reason: 'started from the web UI' },
      query: { dryRun: dryRun || undefined },
    }),
  endFailoverTest: (node: string) => call<S['FailoverTestResult']>('DELETE', `/nodes/${encodeURIComponent(node)}/failover-test`),
  // REQ: CLU-013 (T13.2) — staged rollouts and pins (commands need an admin).
  rolloutStatus: () => get<S['RolloutStatus']>('/cluster/rollout'),
  clusterVersions: () => get<S['ClusterVersions']>('/cluster/versions'),
  promoteRollout: () => post<S['RolloutAction']>('/cluster/rollout/promote'),
  abortRollout: () => post<S['RolloutAction']>('/cluster/rollout/abort'),
  pinVersion: (version: string, reason: string, dryRun = false) =>
    call<S['RolloutAction']>('POST', `/cluster/versions/${encodeURIComponent(version)}/pin`, {
      body: { reason },
      query: { dryRun: dryRun || undefined },
    }),
  unpin: (dryRun = false) => call<S['RolloutAction']>('DELETE', '/cluster/pin', { query: { dryRun: dryRun || undefined } }),
  localNames: () => get<S['Items_LocalName']>('/records'),
  forwards: () => get<S['Items_ForwardInfo']>('/forwards'),
  rules: () => get<S['Items_RuleInfo']>('/rules'),
  cacheStats: () => get<S['Items_CacheNodeStats']>('/cache/stats'),
  cacheLookup: (name: string) => get<S['CacheLookup']>('/cache/lookup', { name }),
  cacheEntries: (q: { sort?: string; limit?: number; node?: string }) =>
    get<S['Items_CacheNodeEntries']>('/cache/entries', q),
  cacheFlush: (body: S['CacheFlushRequest']) => post<S['CacheFlushResult']>('/cache/flush', body),
  blocking: () => get<S['Items_BlockingNode']>('/blocking'),
  blockingPause: (body: S['BlockingRequest']) => post<S['Items_BlockingNode']>('/blocking/pause', body),
  blockingResume: (body: S['BlockingRequest']) => post<S['Items_BlockingNode']>('/blocking/resume', body),
  upstreams: () => get<S['Items_UpstreamInfo']>('/upstreams'),
  // REQ: OBS-018 — what shadow lists would have blocked, and likely over-blocking.
  shadowLists: () => get<S['Items_ShadowListStats']>('/analytics/shadow-lists'),
  overblocking: (limit = 50) => get<S['Items_OverblockSuspect']>('/analytics/overblocking', { limit }),
  // REQ: OBS-019 — upstream answer quality and second opinions, per node.
  upstreamChecks: () => get<S['Items_UpstreamChecks']>('/analytics/upstream-checks'),

  // Configuration changes (API-002, API-010). Each change carries a fresh Idempotency-Key, so a
  // retried request (flaky Wi-Fi) is applied once.
  putClient: (name: string, body: S['ClientInput'], dryRun = false, simulate?: string) =>
    call<S['ClientChange']>('PUT', `/clients/${encodeURIComponent(name)}`, {
      body,
      query: { dryRun: dryRun || undefined, simulate: dryRun ? simulate : undefined },
      headers: dryRun ? {} : { 'idempotency-key': newKey() },
    }),
  putRecords: (name: string, body: S['RecordsInput'], dryRun = false, simulate?: string) =>
    call<S['ConfigChange']>('PUT', `/records/${encodeURIComponent(name)}`, {
      body,
      query: { dryRun: dryRun || undefined, simulate: dryRun ? simulate : undefined },
      headers: dryRun ? {} : { 'idempotency-key': newKey() },
    }),
  deleteRecords: (name: string) =>
    call<S['ConfigChange']>('DELETE', `/records/${encodeURIComponent(name)}`, { headers: { 'idempotency-key': newKey() } }),
  putForward: (domain: string, body: S['ForwardInput'], dryRun = false, simulate?: string) =>
    call<S['ConfigChange']>('PUT', `/forwards/${encodeURIComponent(domain)}`, {
      body,
      query: { dryRun: dryRun || undefined, simulate: dryRun ? simulate : undefined },
      headers: dryRun ? {} : { 'idempotency-key': newKey() },
    }),
  deleteForward: (domain: string) =>
    call<S['ConfigChange']>('DELETE', `/forwards/${encodeURIComponent(domain)}`, { headers: { 'idempotency-key': newKey() } }),
  // REQ: FLT-005 (T6.12) — quick rules.
  putRule: (id: string, body: S['RuleInput'], dryRun = false, simulate?: string) =>
    call<S['ConfigChange']>('PUT', `/rules/${encodeURIComponent(id)}`, {
      body,
      query: { dryRun: dryRun || undefined, simulate: dryRun ? simulate : undefined },
      headers: dryRun ? {} : { 'idempotency-key': newKey() },
    }),
  // REQ: API-002 (T7.5, ADR-069) — upstreams, upstream groups, lists, and groups.
  configEntries: (kind?: string) => get<S['Items_ConfigEntry']>('/config/entries', { kind }),
  // `ifMatch` (REQ: UPS-004): the configuration version the change is made on; the server refuses it if the configuration moved since.
  putEntry: (path: EntryPath, name: string, body: Record<string, unknown>, dryRun = false, simulate?: string, ifMatch?: number) =>
    call<S['ConfigChange']>('PUT', `/${path}/${encodeEntryName(path, name)}`, {
      body,
      query: { dryRun: dryRun || undefined, simulate: dryRun ? simulate : undefined },
      headers: dryRun ? {} : { 'idempotency-key': newKey(), ...(ifMatch === undefined ? {} : { 'if-match': `"${ifMatch}"` }) },
    }),
  // REQ: UPS-004 (ADR-281) — the configuration version now (the ETag of a small read): the `If-Match` of the first change of a saved sequence.
  configVersion: async () => {
    const res = await callFile('GET', '/rules', undefined, { cache: 'no-store' });
    const etag = res.headers.get('etag') ?? '';
    // Only the header is wanted: the list in the body (every quick rule) is not read, so the connection is let go.
    void res.body?.cancel().catch(() => undefined);
    const version = /^(?:W\/)?"?(\d+)"?$/.exec(etag)?.[1];
    // An answer without a version cannot be written on: said as the other failure to read (no new message for a case a server never has).
    if (version === undefined) throw new ApiError({ status: 0, code: 'unavailable', detail: t('cannot reach the server') });
    return Number(version);
  },
  deleteEntry: (path: EntryPath, name: string, dryRun = false) =>
    call<S['ConfigChange']>('DELETE', `/${path}/${encodeEntryName(path, name)}`, {
      query: { dryRun: dryRun || undefined },
      headers: dryRun ? {} : { 'idempotency-key': newKey() },
    }),
  deleteRule: (id: string) =>
    call<S['ConfigChange']>('DELETE', `/rules/${encodeURIComponent(id)}`, { headers: { 'idempotency-key': newKey() } }),
  deleteClient: (name: string) =>
    call<S['ClientChange']>('DELETE', `/clients/${encodeURIComponent(name)}`, {
      headers: { 'idempotency-key': newKey() },
    }),
};
