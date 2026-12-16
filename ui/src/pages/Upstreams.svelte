<script lang="ts">
  // REQ: API-005 — upstream servers: live health (circuit breaker), traffic, latency.
  import { api, type S } from '../lib/api';
  import { ms, num, pct } from '../lib/format';
  import { poll } from '../lib/poll';
  import ErrorNote from '../lib/components/ErrorNote.svelte';
  import BreakerBadge from '../lib/components/BreakerBadge.svelte';
  import HelpButton from '../lib/components/HelpButton.svelte';
  import ShareBar from '../lib/components/ShareBar.svelte';
  import SortTh from '../lib/components/SortTh.svelte';
  import { sortBy, toggleSort, type SortState } from '../lib/sort';
  import { currentMode } from '../lib/mode.svelte';
  import { can } from '../lib/session.svelte';
  import FailoverTest from '../lib/components/FailoverTest.svelte';
  import { href } from '../lib/router.svelte';
  import ConfigEditor, { type Field } from '../lib/components/ConfigEditor.svelte';
  import UpstreamPresets from '../lib/components/UpstreamPresets.svelte';
  import LatencyHeatmap from '../lib/components/LatencyHeatmap.svelte';
  import { own, tr } from '../lib/i18n';
  import T from '../lib/i18n/T.svelte';
  const { t } = tr('upstreams');

  let upstreams = $state<S['UpstreamInfo'][]>([]);
  let latency = $state<S['LatencyRow'][]>([]);
  // REQ: OBS-019 — what the upstreams' answers said, per node.
  let checks = $state<S['UpstreamChecks'][]>([]);
  let error = $state<unknown>(null);

  $effect(() =>
    poll(async () => {
      try {
        const [u, l, c] = await Promise.all([
          api.upstreams(),
          api.latency('upstream'),
          api.upstreamChecks().catch(() => ({ items: [] as S['UpstreamChecks'][] })),
        ]);
        upstreams = u.items;
        latency = l.items;
        checks = c.items;
        error = null;
      } catch (e) {
        error = e;
      }
    }, 10000),
  );

  const byKey = $derived(new Map(latency.map((r) => [r.key, r])));
  const advanced = $derived(currentMode() === 'advanced');
  const totalRequests = $derived(upstreams.reduce((a, u) => a + u.requests, 0));
  // REQ: UPS-014, API-004 (ADR-277, T44.8) — the failover test is an admin's, in advanced mode, and needs a group with backups.
  const backupGroups = $derived([...new Set(upstreams.flatMap((u) => u.backupGroups))].sort());
  const canTest = $derived(can('admin') && advanced && backupGroups.length > 0);

  // REQ: UPS-006, OBS-011 — what the failures were, which says what to fix: timeouts point at
  // the path, network errors at the connection, SERVFAIL at the domain asked about.
  const failureKinds: [keyof S['FailureKinds'], string][] = [
    ['timeout', t('timeouts')],
    ['network', t('connection errors')],
    ['badResponse', t('bad replies')],
    ['unresolved', t('name not resolved')],
    ['servfail', t('SERVFAIL')],
    ['refused', t('REFUSED')],
    ['otherRcode', t('other errors')],
  ];
  const breakdown = (u: S['UpstreamInfo']) =>
    failureKinds
      .filter(([k]) => u.failuresByKind[k] > 0)
      .map(([k, label]) => `${num(u.failuresByKind[k])} ${label}`)
      .join(' · ');

  // REQ: API-002 (T7.5) — add and change upstreams and upstream groups here.
  const headersText = (v: unknown) =>
    v && typeof v === 'object' && !Array.isArray(v)
      ? Object.entries(v as Record<string, unknown>)
          .map(([k, val]) => `${k}: ${String(val ?? '')}`)
          .join('\n')
      : '';
  function headersFrom(s: string): Record<string, string> | undefined {
    const out: Record<string, string> = {};
    let count = 0;
    for (const raw of s.split('\n')) {
      const line = raw.trim();
      if (!line) continue;
      const i = line.indexOf(':');
      const name = i > 0 ? line.slice(0, i).trim() : '';
      if (!name) throw new Error(t('"{line}": write one header per line as "Name: value".', { line }));
      out[name] = line.slice(i + 1).trim();
      count++;
    }
    return count ? out : undefined;
  }
  const upstreamFields: Field[] = [
    { key: 'url', label: t('Address'), type: 'text', placeholder: t('tls://9.9.9.9 or https://dns.quad9.net/dns-query'),
      // REQ: UPS-011 (ADR-180) — plugin upstreams are the config file's.
      help: t('udp://, tcp://, tls:// (DNS over TLS), https:// (DNS over HTTPS), h3://, quic://, sdns:// (DNSCrypt), or recursive://. Plugin upstreams (exec://, unix://) are defined in the config file.') },
    { key: 'tls_server_name', label: t('TLS server name'), type: 'text', placeholder: 'dns.quad9.net', advanced: true,
      help: t('The name on the server certificate, for tls:// and quic:// addresses given by IP.') },
    { key: 'timeout_ms', label: t('Timeout (ms)'), type: 'number', placeholder: '400', advanced: true },
    { key: 'bootstrap', label: t('Bootstrap DNS servers'), type: 'lines', placeholder: '9.9.9.9\n1.1.1.1', advanced: true,
      help: t('One IP address per line, used to resolve a hostname in the upstream address.') },
    { key: 'weight', label: t('Weight'), type: 'number', placeholder: '1', advanced: true,
      help: t('Relative weight for the weighted group strategy (at least 1).') },
    { key: 'max_backoff_secs', label: t('Max backoff (seconds)'), type: 'number', placeholder: '300', advanced: true,
      help: t('Longest wait before re-checking a benched upstream (10 to 300 seconds).') },
    { key: 'http_version', label: t('HTTP version'), type: 'select', options: ['auto', '2', '3'], optionLabels: { auto: 'auto', '2': 'HTTP/2', '3': 'HTTP/3' }, advanced: true,
      help: t('For https:// upstreams only. auto tries HTTP/3 via Alt-Svc and falls back to HTTP/2.') },
    { key: 'doh_method', label: t('DoH HTTP method'), type: 'select', options: ['post', 'get'], advanced: true,
      help: t('For DoH upstreams: post (default) or get (?dns= query parameter).') },
    { key: 'headers', label: t('Extra HTTP headers'), type: 'lines', placeholder: t('Authorization: Bearer token'), advanced: true,
      help: t('For DoH upstreams only: one "Name: value" per line.'), toText: headersText, fromText: headersFrom },
    { key: 'pool_size', label: t('Connection pool size'), type: 'number', placeholder: '4', advanced: true },
    { key: 'idle_timeout_ms', label: t('Idle timeout (ms)'), type: 'number', placeholder: '30000', advanced: true },
    { key: 'spki_pins', label: t('SPKI pins'), type: 'lines', placeholder: '47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=', advanced: true,
      help: t('Base64 SHA-256 public-key pins (44 characters ending in =), one per line.') },
    { key: 'tls_insecure_skip_verify', label: t('Skip TLS certificate verification'), type: 'bool', advanced: true,
      help: t('Turns off certificate checks for this server.') },
    { key: 'ecs', label: t('EDNS Client Subnet (ECS)'), type: 'text', placeholder: '203.0.113.0/24', advanced: true,
      help: t('strip (default), client (each public client’s /24 or /56), or a fixed subnet like 203.0.113.0/24.') },
    { key: 'proxy', label: t('Proxy'), type: 'text', placeholder: 'socks5://127.0.0.1:9050', advanced: true,
      help: t('socks5://host:port or http://host:port proxy for tcp://, tls://, https:// (or udp:// via socks5://).') },
    { key: 'relay', label: t('DNSCrypt relay'), type: 'text', placeholder: '203.0.113.7:443', advanced: true,
      help: t('For sdns:// upstreams only: a relay stamp (sdns://…) or ip:port.') },
    { key: 'loop_tag', label: t('Loop-detection tag'), type: 'bool', initial: true, defaultTrue: true, advanced: true,
      help: t('Send EDNS option 65429 to catch forwarding loops (on by default; turn off only for a resolver that drops unknown EDNS options).') },
    { key: 'labels', label: t('Labels'), type: 'lines', placeholder: t('primary\neu-west'), advanced: true,
      help: t('Free-form labels, one per line.') },
    { key: 'node_only', label: t('This node only'), type: 'bool', advanced: true,
      help: t('Keep this upstream on this node instead of sharing it with the cluster.') },
    { key: 'recursive.ipv6', label: t('Recursive: query over IPv6'), type: 'bool', advanced: true,
      help: t('For recursive:// upstreams: also ask authoritative servers over IPv6.') },
    { key: 'recursive.qname_minimization', label: t('Recursive: QNAME minimization'), type: 'bool', initial: true, defaultTrue: true, advanced: true,
      help: t('For recursive:// upstreams: send only the minimum labels each authoritative server needs (RFC 9156).') },
    { key: 'recursive.case_randomization', label: t('Recursive: 0x20 case randomization'), type: 'bool', advanced: true,
      help: t('For recursive:// upstreams: send query names in random letter case and check that the answer repeats it.') },
    { key: 'recursive.stub_zone', label: t('Recursive: stub zone'), type: 'text', placeholder: t('corp.example'), advanced: true,
      help: t('For recursive:// upstreams: domain answered iteratively from the stub servers below instead of the root.') },
    { key: 'recursive.stub_servers', label: t('Recursive: stub servers'), type: 'lines', placeholder: '10.0.0.53', advanced: true,
      help: t('For recursive:// stub zones: authoritative server IP addresses, one per line.') },
  ];
  const names = $derived(upstreams.map((u) => u.name).filter((n) => !n.startsWith('forward:')));
  const upstreamGroupNames = $derived([...new Set(upstreams.flatMap((u) => u.groups))].filter((g) => !g.startsWith('forward:')).sort());
  // REQ: OBS-019, API-002 (ADR-284) — `[upstream_check]` second-opinion sampling.
  const upstreamCheckFields = $derived<Field[]>([
    { key: 'sample_every', label: t('Sample 1 in N queries'), type: 'number', placeholder: '0',
      help: t('0 disables second opinions. For example, 1000 checks 1 in 1,000 forwarded queries against another upstream.') },
    { key: 'reference', label: t('Reference upstream group'), type: 'select', options: upstreamGroupNames,
      help: t('Leave on (default) to ask another upstream in the same group.') },
    { key: 'keep', label: t('Disagreements kept'), type: 'number', placeholder: '100', advanced: true,
      help: t('Recent disagreements kept for the table above (1 to 1000).') },
  ]);
  const groupFields = $derived<Field[]>([
    { key: 'members', label: t('Upstreams'), type: 'multi', options: names },
    // REQ: UPS-013 (ADR-264, T44.2) — upstreams asked only while every regular member is benched, in the order they are ticked. The
    // offer leaves out the draft's members; the server checks the rest and the form shows what it says.
    { key: 'backup', label: t('Backup upstreams'), type: 'multi', omitEmpty: true,
      optionsFor: (v) => names.filter((n) => !((v.members as string[] | undefined) ?? []).includes(n)),
      help: t('Backups are asked only while every regular member is benched, in the order they were chosen.') },
    { key: 'strategy', label: t('Strategy'), type: 'select', options: ['failover', 'round_robin', 'weighted', 'fastest', 'parallel'],
      help: t('failover: in order, the next on failure. fastest: the quickest lately. parallel: ask several, take the first answer.') },
    { key: 'parallel_fanout', label: t('Parallel fanout'), type: 'number', placeholder: '2', advanced: true,
      help: t('For strategy parallel: how many members to race at once (from 2 up to the number of members).') },
    { key: 'node_only', label: t('This node only'), type: 'bool', advanced: true,
      help: t('Keep this group on this node (required when any member or backup is node-only).') },
  ]);
  // The words of the rows are read once, here: language is fixed for the life of the page.
  const otherAddresses = t('other addresses');
  const otherResponse = t('other response');
  const filtered = t('filtered');
  const results: [keyof S['UpstreamQuality'], string, string][] = [
    ['same', t('same'), ''],
    ['differentAddresses', otherAddresses, t('Both had addresses, none in common: CDNs and geo-DNS answer per resolver, usually harmless.')],
    ['differentRcode', otherResponse, t('A different response code (SERVFAIL, REFUSED, ...).')],
    ['filtered', filtered, t('One had addresses, the other none or only 0.0.0.0/loopback: one of them filters this name.')],
    ['unanswered', t('no second answer'), t('The second upstream didn’t answer.')],
  ];
  // A result comes from the server: read with `Object.hasOwn`, and one the UI doesn't know shows as it is.
  const resultLabel: Record<string, string> = {
    different_addresses: otherAddresses,
    different_rcode: otherResponse,
    filtered,
  };
  const words = { shareRequests: t('share of all upstream requests'), shareFailures: t('failure rate'), none: t('none'), backup: t('Backup upstreams') };
  // The failover test reads these here, in this page's context: the words are the ones the page already has.
  const failoverWords = {
    group: t('Upstream groups'),
    node: t('Node'),
    upstream: t('Upstream'),
    failures: t('Failures'),
    backupOf: (g: string) => t('backup of {group}', { group: g }),
  };
  const opinions = (q: S['UpstreamQuality']) => results.reduce((n, [k]) => n + (q[k] as number), 0);
  const multiNode = $derived(checks.length > 1);
  const anyQuality = $derived(checks.some((c) => c.upstreams.length > 0));
  const reload = async () => {
    upstreams = (await api.upstreams()).items;
  };
  // REQ: UPS-004 (ADR-281) — the "Suggested upstreams" tab saves entries itself: both editors read their lists again, and
  // "Your own server" opens the form of the first.
  let editorRevision = $state(0);
  let upstreamEditor = $state<ConfigEditor | null>(null);
  const saved = () => {
    editorRevision++;
    void reload();
  };
  // REQ: API-002 (T9.12) — ask the draft upstream before saving it.
  const tryUpstream = {
    label: t('Test it'),
    run: async (b: Record<string, unknown>) => {
      const r = await api.checkUpstream(b);
      return r.ok
        ? { ok: true, text: t('Works: {detail} in {ms} ms.', { detail: r.detail, ms: r.elapsedMs }) }
        : { ok: false, text: t("Doesn't work: {error}", { error: r.error ?? r.detail }) };
    },
  };
  // REQ: OBS-030 — the upstream whose answer times the heatmap shows.
  let latencyOf = $state('');
  // REQ: API-005 (ADR-246, GitHub issue #152) — sortable table columns.
  type UpCol = 'name' | 'groups' | 'breaker' | 'requests' | 'failures' | 'ewma' | 'p50' | 'p99';
  let upSort = $state<SortState<UpCol>>(null);
  const numUpCols = new Set<UpCol>(['requests', 'failures', 'ewma', 'p50', 'p99']);
  const onUpSort = (k: UpCol) => (upSort = toggleSort(upSort, k, numUpCols.has(k) ? 'desc' : 'asc'));
  const sortedUpstreams = $derived(
    sortBy(upstreams, upSort, {
      name: (u) => u.name,
      groups: (u) => u.groups.join(', '),
      breaker: (u) => u.breaker,
      requests: (u) => u.requests,
      failures: (u) => u.failures,
      ewma: (u) => u.latencyEwmaMs ?? -1,
      p50: (u) => byKey.get(u.name)?.p50Ms ?? -1,
      p99: (u) => byKey.get(u.name)?.p99Ms ?? -1,
    }),
  );
</script>

{#snippet strong(x: string)}<strong>{x}</strong>{/snippet}
{#snippet link(x: string)}<a href={href('/local-dns')}>{x}</a>{/snippet}
{#snippet samplekey()}<code translate="no">[upstream_check] sample_every = 1000</code>{/snippet}
<!-- REQ: UPS-013 (ADR-264, T44.2) — a group's backups, in the order they are asked, under its members. -->
{#snippet backups(d: Record<string, unknown>)}
  {@const b = (d.backup as string[] | undefined) ?? []}
  {#if b.length}<div data-testid="group-backup">{words.backup} {#each b as n, i (i)}<span class="chip" translate="no">{n}</span>{/each}</div>{/if}
{/snippet}

<div class="page">
  <h1>{t('Upstreams')}<HelpButton id="upstreams" /></h1>
  <ErrorNote {error} />
  {#if canTest}<FailoverTest groups={backupGroups} words={failoverWords} />{/if}
  <section class="card">
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <SortTh key="name" label={t('Upstream')} sort={upSort} onsort={onUpSort} />
            <SortTh key="groups" label={t('Groups')} sort={upSort} onsort={onUpSort} />
            <SortTh key="breaker" label={t('Health')} sort={upSort} onsort={onUpSort}><HelpButton id="upstream-health" /></SortTh>
            <SortTh key="requests" label={t('Requests')} sort={upSort} onsort={onUpSort} num />
            <SortTh key="failures" label={t('Failures')} sort={upSort} onsort={onUpSort} num />
            {#if advanced}<SortTh key="ewma" label={t('Smoothed')} sort={upSort} onsort={onUpSort} num />{/if}
            <SortTh key="p50" label={t('p50')} sort={upSort} onsort={onUpSort} num />
            {#if advanced}<SortTh key="p99" label={t('p99')} sort={upSort} onsort={onUpSort} num />{/if}
          </tr>
        </thead>
        <tbody>
          {#each sortedUpstreams as u (u.id)}
            {@const l = byKey.get(u.name)}
            <tr>
              <td><strong translate="no">{u.name}</strong>{#if advanced}<div class="muted small mono" translate="no">{u.endpoint}</div>{/if}</td>
              <td>{#if u.groups.length}<span translate="no">{u.groups.join(', ')}</span> {/if}{#each u.backupGroups as g, i (i)}<span class="chip" data-testid="backup-of">{t('backup of {group}', { group: g })}</span>{/each}</td>
              <td><BreakerBadge value={u.breaker} /></td>
              <td class="num">{num(u.requests)}<ShareBar value={totalRequests ? (u.requests / totalRequests) * 100 : 0} color="--s-forwarded" label={words.shareRequests} /></td>
              <td class="num">{num(u.failures)} <span class="muted small">({pct(u.requests ? (u.failures / u.requests) * 100 : 0)})</span><ShareBar value={u.requests ? (u.failures / u.requests) * 100 : 0} color="--s-blocked" label={words.shareFailures} />
                {#if u.failures > 0}<div class="muted small">{breakdown(u)}</div>{/if}</td>
              {#if advanced}<td class="num">{ms(u.latencyEwmaMs)}</td>{/if}
              <td class="num">{ms(l?.p50Ms)}</td>
              {#if advanced}<td class="num">{ms(l?.p99Ms)}</td>{/if}
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  </section>
  <p class="muted small">
    <T ctx="upstreams" msg={"Health: <strong>Healthy</strong> = answering, <strong>Benched</strong> = stopped asking it after failures, <strong>Probing</strong> = a trial query is checking whether it has recovered. Percentiles cover this hour. Hover a badge for the circuit breaker's own word."} {strong} />
  </p>
  <!-- REQ: OBS-030 (ADR-130) — one upstream's answer times as a shape over time. -->
  {#if upstreams.length}
    <section class="card" data-testid="upstream-latency">
      <div class="card-head">
        <h2>{t('Answer time over time')}<HelpButton id="latency-heatmap" /></h2>
        <span class="pill-field bare">
          <select bind:value={latencyOf} aria-label={t('Upstream')}>
            {#each upstreams as u (u.id)}<option value={u.name} translate="no">{u.name}</option>{/each}
          </select>
        </span>
      </div>
      {#key latencyOf}<LatencyHeatmap by="upstream" upstream={latencyOf || upstreams[0].name} testid="upstream-latency-heatmap" />{/key}
    </section>
  {/if}
  <!-- REQ: OBS-019 (ADR-108) — are the upstreams telling the truth? -->
  <section class="card" data-testid="upstream-quality">
    <h2>{t('Answer quality')}<HelpButton id="upstream-checks" /></h2>
    {#if !anyQuality}
      <p class="empty">{t('Nothing to show yet: DNSSEC verdicts and error codes appear as upstreams answer.')}</p>
    {:else}
      <div class="table-wrap">
        <table class="compact">
          <thead>
            <tr>
              {#if multiNode}<th>{t('Node')}</th>{/if}<th>{t('Upstream')}</th><th>{t('Second opinions')}</th><th>{t('DNSSEC')}</th><th>{t('Error codes (EDE)')}</th>
            </tr>
          </thead>
          <tbody>
            {#each checks as c, i (i)}
              {#each c.upstreams as q (q.upstream)}
                <tr>
                  {#if multiNode}<td translate="no">{c.node ?? ''}</td>{/if}
                  <td><strong translate="no">{q.upstream}</strong></td>
                  <td class="small">
                    {#if opinions(q) === 0}<span class="muted">–</span>{/if}
                    {#each results as [k, label, tip] (k)}
                      {#if (q[k] as number) > 0}<span class="chip" class:bad={k === 'filtered'} title={tip}>{num(q[k] as number)} {label}</span>{/if}
                    {/each}
                  </td>
                  <td class="small">
                    {#if q.dnssecSecure + q.dnssecInsecure + q.dnssecBogus + q.dnssecIndeterminate === 0}<span class="muted">–</span>
                    {:else}{t('{n} secure · {m} unsigned', { n: num(q.dnssecSecure), m: num(q.dnssecInsecure) })}{#if q.dnssecBogus} · <span class="bad-text">{t('{n} bogus', { n: num(q.dnssecBogus) })}</span>{/if}{#if q.dnssecIndeterminate}{t('· {n} undecided', { n: num(q.dnssecIndeterminate) })}{/if}{/if}
                  </td>
                  <td class="small">
                    {#if q.ede.length === 0}<span class="muted">{words.none}</span>{/if}
                    {#each q.ede as e (e.code)}<span class="chip" class:bad={e.code >= 15 && e.code <= 17} translate="no">{e.code} {e.name}: {num(e.count)}</span>{/each}
                  </td>
                </tr>
              {/each}
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
    {#if checks.length && !checks.some((c) => c.enabled)}
      <p class="muted small">
        <T ctx="upstreams" msg={'Second opinions are off. With <samplekey/>, one forwarded question in 1,000 is asked again of another upstream and the answers compared (that upstream sees those names).'} {samplekey} />
      </p>
    {/if}
    {#each checks.filter((c) => c.recent.length) as c, i (i)}
      <h3 class="small">{t('Latest disagreements')}{#if multiNode}{t('on {node}', { node: c.node })}{/if}</h3>
      <ul class="disagreements small">
        {#each c.recent.slice(0, 10) as d, j (j)}
          <li>
            <span translate="no"><span class="mono">{d.name}</span> {d.qtype} · <strong>{d.upstream}</strong>: {d.answer} · <strong>{d.reference}</strong>: {d.referenceAnswer}</span>
            <span class="chip" class:bad={d.result === 'filtered'}>{own(resultLabel, d.result) ?? d.result}</span>
          </li>
        {/each}
      </ul>
    {/each}
  </section>
  {#snippet suggestedTab()}
    <UpstreamPresets onown={() => upstreamEditor?.openDraft('', {})} onsaved={saved} />
  {/snippet}
  <ConfigEditor bind:this={upstreamEditor} revision={editorRevision} kind="upstream" path="upstreams" title={t('Upstream servers')} noun={t('upstream')} fields={upstreamFields}
    extraTab={{ id: 'suggested', label: t('Suggested upstreams'), content: suggestedTab }}
    summary={(d) => String(d.url ?? '')} onchanged={reload} formAction={tryUpstream} />
  <ConfigEditor revision={editorRevision} kind="upstream_group" path="upstream-groups" title={t('Upstream groups')} noun={t('upstream group')} fields={groupFields}
    summary={(d) => `${String(d.strategy ?? 'failover')}: ${((d.members as string[]) ?? []).join(', ')}`} detail={backups} onchanged={reload}>
    {#snippet caption()}
      {t('Backups are asked only while every regular member is benched, in the order they were chosen.')}
    {/snippet}
  </ConfigEditor>
  <ConfigEditor kind="upstream_check" path="upstream-check" singleton title={t('Second opinions')} noun={t('upstream check settings')} help="upstream-checks" fields={upstreamCheckFields}
    summary={(d) => Number(d.sample_every ?? 0) > 0 ? t('1 in {n} queries{ref}', { n: String(d.sample_every), ref: d.reference ? ` · ${String(d.reference)}` : '' }) : t('off')}
    onchanged={reload} />
  <p class="muted small">
    <T ctx="upstreams" msg={'To send one domain to a different server (a work network, your router), add a forwarded domain on the <link>Names on my network</link> page.'} {link} /><HelpButton id="routes" />
  </p>
</div>

<style>
  .chip {
    display: inline-block;
    padding: 0 6px;
    margin: 1px 4px 1px 0;
    border-radius: 999px;
    background: var(--surface-2);
    white-space: nowrap;
  }
  .chip.bad,
  .bad-text {
    color: var(--bad);
    font-weight: 600;
  }
  .disagreements {
    margin: 4px 0 0;
    padding-left: 18px;
  }
</style>
