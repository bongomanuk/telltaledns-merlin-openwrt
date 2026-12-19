<!-- REQ: OBS-010, API-002 (M59, ADR-292) — External log shipping & SIEM sinks:
  config-as-code <-> UI parity, SIEM presets, live health, Send test, host-path & GitOps guards. -->
<script lang="ts">
  import { api, type S } from '../api';
  import { ago, bytes, num } from '../format';
  import { poll } from '../poll';
  import { plainHttpPage } from '../plainHttp';
  import ConfigEditor, { type Field, type PresetOption } from './ConfigEditor.svelte';
  import ErrorNote from './ErrorNote.svelte';
  import { tr } from '../i18n';

  const { t } = tr('logShippingSinks');
  const words = {
    off: t('off'),
    errors: t('errors'),
    dropping: t('dropping'),
    healthy: t('healthy'),
    idle: t('idle'),
    nodeOnly: t('this node only'),
    fileOnly: t('Config file (host path); Send test still works.'),
    badMap: t('Invalid line format.'),
  };

  let health = $state<S['SystemSinksView'] | null>(null);
  let healthError = $state<unknown>(null);
  const loadHealth = () =>
    api
      .systemSinks()
      .then((h) => {
        health = h;
        healthError = null;
      })
      .catch((e) => (healthError = e));
  $effect(() => poll(loadHealth, 15_000));

  type Rec = Record<string, unknown>;
  type Agg = { sent: number; dropped: number; errors: number; spill: number; lastOk: number | null; lastError: string | null };
  const healthBySink = $derived.by(() => {
    const m: Record<string, Agg> = {};
    for (const r of health?.items ?? []) {
      const c = (m[r.name] ??= { sent: 0, dropped: 0, errors: 0, spill: 0, lastOk: null, lastError: null });
      c.sent += r.sentTotal;
      c.dropped += r.droppedTotal;
      c.errors += r.errorsTotal;
      c.spill += r.spillBytes;
      if (r.lastOkUnix != null && (c.lastOk == null || r.lastOkUnix > c.lastOk)) c.lastOk = r.lastOkUnix;
      if (r.lastError) c.lastError = r.node ? `${r.node}: ${r.lastError}` : r.lastError;
    }
    return m;
  });

  const isHostPath = (e: S['ConfigEntry']): string | null => {
    const d = (e.definition ?? {}) as Rec;
    return d.type === 'file' || String(d.address ?? '').startsWith('unix://') || Boolean(d.tls_ca) ? words.fileOnly : null;
  };
  const sinkStatus = (e: S['ConfigEntry']) => {
    if (((e.definition ?? {}) as Rec).enabled === false) return { text: words.off, cls: '' };
    const h = healthBySink[e.name];
    if (!h) return null;
    if (h.lastError || h.errors) return { text: words.errors, cls: 'bad' };
    if (h.dropped || h.spill) return { text: words.dropping, cls: 'warn' };
    return h.lastOk != null ? { text: words.healthy, cls: 'ok' } : { text: words.idle, cls: '' };
  };
  const healthLine = (h: Agg) =>
    [
      t('{sent} sent · {dropped} dropped · {errors} errors', { sent: num(h.sent), dropped: num(h.dropped), errors: num(h.errors) }),
      h.spill ? t('{size} spilled', { size: bytes(h.spill) }) : '',
      h.lastOk != null ? t('last ok {when}', { when: ago(h.lastOk) }) : '',
    ]
      .filter(Boolean)
      .join(' · ');

  const kindOf = (v: Rec) => String(v.type ?? 'webhook');
  const isHttp = (v: Rec) => kindOf(v) === 'webhook';
  const isSys = (v: Rec) => kindOf(v) === 'syslog';
  const isNet = (v: Rec) => isHttp(v) || isSys(v);
  const notOut = (v: Rec) => kindOf(v) !== 'stdout';
  const isHec = (v: Rec) => isHttp(v) && v.format === 'splunk_hec';
  const isIdx = (v: Rec) => isHttp(v) && (v.format === 'splunk_hec' || v.format === 'elastic_bulk');
  const isLoki = (v: Rec) => isHttp(v) && v.format === 'loki';

  const FORMATS: Record<string, string[]> = {
    webhook: ['json_lines', 'json_array', 'otlp_logs', 'splunk_hec', 'loki', 'elastic_bulk'],
    syslog: ['json', 'cef'],
    stdout: ['json_lines'],
  };
  const L: Record<string, string> = {
    json_lines: 'JSON Lines',
    json_array: 'JSON Array',
    otlp_logs: 'OTLP/HTTP',
    splunk_hec: 'Splunk HEC',
    loki: 'Grafana Loki',
    elastic_bulk: 'Elasticsearch / OpenSearch',
    json: 'RFC 5424 JSON',
    cef: 'CEF',
  };

  const parseMap = (raw: string, sep: ':' | '='): Record<string, string> | undefined => {
    const out: Record<string, string> = {};
    for (const line of raw.split('\n')) {
      const s = line.trim();
      if (!s) continue;
      const i = s.indexOf(sep);
      const k = i > 0 ? s.slice(0, i).trim() : '';
      if (!k) throw new Error(words.badMap);
      out[k] = s.slice(i + 1).trim();
    }
    return Object.keys(out).length ? out : undefined;
  };
  const fmtMap = (v: unknown, sep: string) =>
    v && typeof v === 'object' && !Array.isArray(v)
      ? Object.entries(v as Rec).map(([k, val]) => `${k}${sep}${String(val ?? '')}`).join('\n')
      : '';

  const plainHttpNotice = plainHttpPage(location)
    ? t('You are on a plain-HTTP page: a key you paste crosses the network unencrypted. Open this page over https first.')
    : null;

  const QAA = ['queries', 'audit', 'anomalies'];
  const HOOK = 'https://collector.local/ingest';
  const SIEM = 'tls://siem.local:6514';
  const p = (name: string, title: string, url: string, description: string, values: Rec): PresetOption => ({
    name, title, url, description, configured: false, values,
  });
  const w = (name: string, title: string, url: string, desc: string, format: string, extra: Rec = {}) =>
    p(name, title, url, desc, { type: 'webhook', format, compression: 'gzip', streams: QAA, ...extra });
  const presets: PresetOption[] = [
    w('splunk-hec', L.splunk_hec, 'https://splunk.local:8088/services/collector/event', L.splunk_hec, 'splunk_hec', { token_scheme: 'Splunk', sourcetype: 'telltale:dns' }),
    w('loki', L.loki, 'https://loki.local:3100/loki/api/v1/push', L.loki, 'loki', { labels: { service: 'telltaledns' } }),
    w('elastic', L.elastic_bulk, 'https://elastic.local:9200/_bulk', '_bulk', 'elastic_bulk', { token_scheme: 'ApiKey', index: 'telltaledns-logs' }),
    w('otlp-logs', L.otlp_logs, 'https://otel-collector.local:4318/v1/logs', L.otlp_logs, 'otlp_logs', { streams: [...QAA, 'annotations'] }),
    p('syslog-json', 'Syslog (JSON)', '', 'TLS / TCP / UDP', { type: 'syslog', format: 'json', address: SIEM, facility: 16, streams: ['queries', 'audit'] }),
    p('syslog-cef', 'Syslog (CEF)', '', 'Sentinel / QRadar / Wazuh', { type: 'syslog', format: 'cef', address: SIEM, facility: 16, streams: QAA }),
    p('stdout-jsonl', t('Container stdout'), '', 'NDJSON', { type: 'stdout', format: 'json_lines', streams: ['queries', 'audit'] }),
    w('webhook-jsonl', t('HTTP Webhook'), HOOK, L.json_lines, 'json_lines', { streams: ['queries'] }),
  ];

  const F = (key: string, label: string, type: Field['type'], extra?: Partial<Field>): Field => ({ key, label, type, ...extra });
  const http: Partial<Field> = { showIf: isHttp };
  const sys: Partial<Field> = { showIf: isSys };
  const adv: Partial<Field> = { advanced: true };
  const netAdv: Partial<Field> = { advanced: true, showIf: isNet };
  const httpAdv: Partial<Field> = { advanced: true, showIf: isHttp };
  const pemAdv: Partial<Field> = { ...netAdv, toText: (v) => (typeof v === 'string' ? v : ''), fromText: (s) => (s.trim() ? s : undefined) };
  const fields: Field[] = [
    F('type', t('Transport'), 'select', { options: ['webhook', 'syslog', 'stdout'], optionLabels: { webhook: t('HTTP / Webhook'), syslog: 'Syslog', stdout: t('Container stdout') }, initial: 'webhook' }),
    F('format', t('Format'), 'select', { optionsFor: (v) => FORMATS[kindOf(v)] ?? FORMATS.webhook, optionLabels: L, initial: 'json_lines' }),
    F('enabled', t('Enabled'), 'bool', { defaultTrue: true, initial: true }),
    F('streams', t('Streams'), 'multi', { options: ['queries', 'audit', 'anomalies', 'annotations'], optionLabels: { queries: t('DNS queries'), audit: t('Audit log'), anomalies: t('Anomalies'), annotations: t('Annotations') }, initial: ['queries'] }),
    F('url', 'URL', 'text', { ...http, placeholder: HOOK }),
    F('address', t('Address'), 'text', { ...sys, placeholder: SIEM }),
    F('token', t('Auth token'), 'secret', http),
    F('token_scheme', t('Auth scheme'), 'text', { ...http, placeholder: 'Bearer' }),
    F('compression', t('Compression'), 'select', { options: ['none', 'gzip', 'zstd'], ...http }),
    F('facility', t('Facility (0–23)'), 'number', { ...sys, placeholder: '16' }),
    F('index', t('Index'), 'text', { showIf: isIdx }),
    F('source', t('Source'), 'text', { showIf: isHec }),
    F('sourcetype', 'Sourcetype', 'text', { showIf: isHec }),
    F('labels', t('Labels (key=value)'), 'lines', { showIf: isLoki, toText: (v) => fmtMap(v, '='), fromText: (s) => parseMap(s, '=') }),
    F('headers', t('Headers (Name: Value)'), 'lines', { ...http, toText: (v) => fmtMap(v, ': '), fromText: (s) => parseMap(s, ':') }),
    F('tls_ca_pem', t('Private CA (PEM)'), 'lines', pemAdv),
    F('tls_cert_pem', t('Client cert (PEM)'), 'lines', pemAdv),
    F('tls_key_pem', t('Client key (PEM)'), 'secret', netAdv),
    F('tls_cert_file', t('Client cert file'), 'text', netAdv),
    F('tls_key_file', t('Client key file'), 'text', netAdv),
    F('tls_server_name', t('TLS server name'), 'text', netAdv),
    F('token_file', t('Token file'), 'text', { ...httpAdv, placeholder: '/run/secrets/siem-token' }),
    F('headers_file', t('Headers file'), 'text', httpAdv),
    F('use_proxy', t('Use outbound proxy'), 'bool', httpAdv),
    F('node_only', t('This node only'), 'bool', adv),
    F('batch', t('Batch size'), 'number', { ...adv, showIf: notOut, placeholder: '500' }),
    F('flush_secs', t('Flush interval (s)'), 'number', { ...adv, showIf: notOut, placeholder: '2' }),
    F('max_buffer', t('Queue cap'), 'number', { ...adv, placeholder: '10000' }),
    F('spill_max_bytes', t('Disk spill cap (bytes)'), 'number', { ...httpAdv, placeholder: '0' }),
    F('statuses', t('Statuses'), 'multi', { options: ['blocked', 'cached', 'forwarded', 'local', 'special', 'stale', 'refreshed', 'refused', 'rate_limited', 'malformed', 'servfail', 'dropped'], omitEmpty: true, ...adv }),
    F('rcodes', 'Rcodes', 'lines', { ...adv, placeholder: 'SERVFAIL', toText: (v) => (Array.isArray(v) ? v.join('\n') : ''), fromText: (s) => { const l = s.split('\n').map((x) => x.trim().toUpperCase()).filter(Boolean); return l.length ? l : undefined; } }),
    F('groups', t('Client groups'), 'lines', adv),
    F('min_latency_ms', t('Min latency (ms)'), 'number', adv),
    F('sample_every', t('Sample 1 in N'), 'number', { ...adv, placeholder: '1' }),
  ];

  const sendTest = {
    label: t('Send test'),
    run: async (name: string) => {
      const r = await api.telemetrySinkTest(name);
      void loadHealth();
      return r.ok ? { ok: true, text: t('delivered in {ms} ms.', { ms: num(r.latencyMs) }) } : { ok: false, text: r.error ?? t('delivery failed') };
    },
  };

  function sinkSummary(d: Rec): string {
    const k = String(d.type ?? 'webhook');
    const tgt = k === 'webhook' ? String(d.url ?? '') : k === 'syslog' ? String(d.address ?? '') : k === 'file' ? String(d.path ?? '') : 'stdout';
    const st = Array.isArray(d.streams) && d.streams.length ? (d.streams as string[]).join(', ') : 'queries';
    return `${k}${d.format ? ` (${String(d.format)})` : ''}: ${tgt} · ${st}${d.node_only ? ` · ${words.nodeOnly}` : ''}`;
  }
</script>

<ConfigEditor
  kind="telemetry_sink"
  path="telemetry/sinks"
  role="admin"
  title={t('External log shipping & SIEM')}
  noun={t('log sink')}
  help="sinks"
  {fields}
  {presets}
  presetLabel={t('SIEM preset')}
  presetCustomLabel={t('Custom sink')}
  notice={plainHttpNotice}
  status={sinkStatus}
  entryReadOnly={isHostPath}
  rowAction={sendTest}
  summary={sinkSummary}
  onchanged={loadHealth}
>
  {#snippet detail(_def, name)}
    {@const h = healthBySink[name]}
    {#if h}
      <div class="small muted" data-testid="sink-health">
        {healthLine(h)}{#if h.lastError}<div class="bad" translate="no">{h.lastError}</div>{/if}
      </div>
    {/if}
  {/snippet}
  {#snippet caption()}
    <ErrorNote error={healthError} />
    {#if health?.missingNodes?.length}<p class="small muted" data-testid="sinks-missing-nodes">{t('Not answered by: {nodes}.', { nodes: health.missingNodes.join(', ') })}</p>{/if}
    {t('Ships queries, audit, anomalies, and annotations asynchronously without slowing DNS.')}
  {/snippet}
</ConfigEditor>
