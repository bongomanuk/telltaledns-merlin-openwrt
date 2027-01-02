<script lang="ts">
  // REQ: API-005, OBS-007 — the query log: filters (kept in the URL), newest first, paging by
  // cursor, a stage-timing bar per row, and "Why?" (explain, FLT-013) in a drawer.
  // REQ: FLT-018 (ADR-308) — Allow… and the chain button open the quick rule form in that drawer and
  // write nothing: who and for how long are chosen there.
  import { onDestroy } from 'svelte';
  import { api, type S } from '../lib/api';
  import { nodeLabel } from '../lib/nodes';
  import { route, navigate } from '../lib/router.svelte';
  import { logDate, logDateTimeTz, logDayKey, logDayLabel, logTime, ms, num } from '../lib/format';
  import { browserTz, displayTz, ianaTimeZones, setDisplayTz } from '../lib/tz.svelte';
  import Drawer from '../lib/components/Drawer.svelte';
  import ErrorNote from '../lib/components/ErrorNote.svelte';
  import ExplainView from '../lib/components/ExplainView.svelte';
  import StatusBadge from '../lib/components/StatusBadge.svelte';
  import ClientChip from '../lib/components/ClientChip.svelte';
  import HelpButton from '../lib/components/HelpButton.svelte';
  import QuickRuleForm from '../lib/components/QuickRuleForm.svelte';
  import CacheCard from '../lib/components/CacheCard.svelte';
  import SortTh from '../lib/components/SortTh.svelte';
  import { sortBy, toggleSort, type SortState } from '../lib/sort';
  import { can } from '../lib/session.svelte';
  import { gitops } from '../lib/gitops.svelte';
  import { mayBeAt } from '../lib/deviceKeys';
  import { sameIp } from '../lib/macKeys';
  import { relabelRows } from '../lib/queryRows';
  import DomainIcon from '../lib/icons/DomainIcon.svelte';
  import { tr } from '../lib/i18n';
  import T from '../lib/i18n/T.svelte';
  const { t } = tr('queries');

  // The statuses are the server's words: the chips show them as the log's own badges do, and the
  // value that goes in the URL is the same word.
  const STATUSES = ['blocked', 'cached', 'refreshed', 'forwarded', 'local', 'stale', 'special', 'refused', 'servfail', 'rate_limited'];
  const RANGES = [
    { v: '-15m', l: t('15 min') },
    { v: '-1h', l: t('1 h') },
    { v: '-24h', l: t('24 h') },
    { v: '-168h', l: t('7 days') },
    { v: '', l: t('All') },
  ];
  // The live badge's words and the constant texts of every row, read once for the page's life.
  const liveText = { open: t('streaming'), connecting: t('connecting'), retrying: t('retrying') };
  const nodeTip = t('The cluster node that answered');
  const upstreamTip = t('The upstream whose answer was used');
  // REQ: FLT-005, FLT-013 (ADR-245, GitHub issue #151) — name tells operators both actions behind it.
  const whyText = t('Explain & rule');
  // REQ: FLT-018 (ADR-308) — the button opens the form, so it says so.
  const allowText = t('Allow…');
  // REQ: FLT-007 (ADR-291, GitHub issue #230) — a cname row was blocked for a name its answer points to, not for its own.
  const cnameTip = t('a name this one points to is blocked; open Explain & rule to see which');
  const cnameText = t('Which name?');
  const localTz = browserTz();
  const tzZones = ianaTimeZones();
  const PAGE = 100;

  // The form mirrors the URL; "Search" writes it, and the URL drives loading.
  let name = $state('');
  // REQ: OBS-003 (ADR-171) — `match` holds the Match select's value: a match, or `!` and a match
  // for "does not ..." (the URL keeps them apart: `match=substring&nameNot=true`).
  let match = $state('substring');
  let client = $state('');
  let statuses = $state(new Set<string>());
  let qtype = $state('');
  let rcode = $state('');
  let clientNot = $state(false);
  let statusNot = $state(false);
  let qtypeNot = $state(false);
  let rcodeNot = $state(false);
  let from = $state('-24h');
  let to = $state('');
  let minLatency = $state('');
  let group = $state('');
  let groups = $state<S['GroupInfo'][]>([]);
  $effect(() => {
    api
      .groups()
      .then((g) => (groups = g.items))
      .catch(() => {});
  });
  const groupColor = (n: string | null | undefined) => groups.find((g) => g.name === n)?.color ?? 'var(--muted)';

  // Links into the log (dashboard, clients, the nav) change the URL without remounting.
  $effect(() => {
    const p = route.params;
    name = p.get('name') ?? '';
    match = `${p.get('nameNot') === 'true' ? '!' : ''}${p.get('match') ?? 'substring'}`;
    client = p.get('client') ?? '';
    statuses = new Set((p.get('status') ?? '').split(',').filter(Boolean));
    qtype = p.get('qtype') ?? '';
    rcode = p.get('rcode') ?? '';
    clientNot = p.get('clientNot') === 'true';
    statusNot = p.get('statusNot') === 'true';
    qtypeNot = p.get('qtypeNot') === 'true';
    rcodeNot = p.get('rcodeNot') === 'true';
    from = p.get('from') === 'all' ? '' : (p.get('from') ?? '-24h');
    to = p.get('to') ?? '';
    minLatency = p.get('minLatencyMs') ?? '';
    group = p.get('group') ?? '';
  });

  // REQ: OBS-028 (ADR-219, GitHub issue #131) — a node's scope from a link (Cluster → Compare):
  // only `node:<id>` for a node of this cluster, shown as text that can be removed. The cluster's
  // nodes are read once, when a link brings a scope; until they are here, nothing is read. When they
  // can't be read, the scope goes to the server as given (it refuses a node it doesn't know); a
  // scope that isn't taken is said, never dropped in silence.
  let nodes = $state<S['ClusterNode'][] | null>(null);
  let nodesFailed = $state(false);
  let nodesAsked = false;
  $effect(() => {
    if (nodesAsked || !route.params.get('scope')?.startsWith('node:')) return;
    nodesAsked = true;
    api
      .cluster()
      .then((v) => (nodes = v.enabled ? (v.nodes ?? []).filter((n) => !n.witness) : []))
      .catch(() => {
        nodesFailed = true;
        nodes = [];
      });
  });
  // The node in scope; `undefined` while the nodes load, `null` for none (or not one of ours).
  const scopeNode = $derived.by(() => {
    const s = route.params.get('scope');
    if (!s?.startsWith('node:')) return null;
    const id = s.slice('node:'.length);
    if (nodesFailed) return id ? { id, label: id } : null;
    if (nodes === null) return undefined;
    const n = nodes.find((x) => x.nodeId === id);
    return n ? { id: n.nodeId, label: nodeLabel(n) } : null;
  });
  // A scope in the address that isn't taken (no node of this cluster, or not a node's scope).
  const scopeNotTaken = $derived(route.params.has('scope') && scopeNode === null ? (route.params.get('scope') ?? '') : null);
  /** The address without one of its parameters (a removed filter). */
  function without(key: string) {
    const o: Record<string, string> = {};
    for (const [k, v] of route.params) if (k !== key) o[k] = v;
    navigate('/queries', o);
  }

  let rows = $state<S['QueryRow'][]>([]);
  let cursor = $state<string | undefined>();
  let scanned = $state<S['ScanStats'] | null>(null);
  let missing = $state<string[]>([]);
  let loading = $state(false);
  let error = $state<unknown>(null);
  let live = $state(false);
  let why = $state<S['QueryRow'] | null>(null);
  let explained = $state<S['Explanation'] | null>(null);
  let whySeq = 0;
  let whyError = $state<unknown>(null);
  // REQ: FLT-018 (ADR-308) — what the quick rule form starts with, taken once when the drawer has what it needs
  // (the devices, and Explain's answer or its failure): a later explanation must not reset what is typed.
  type Pre = ReturnType<typeof prefillOf> & { known: S['ClientInfo'][]; mac: string; macFrom: string; macShared: boolean };
  let pre = $state<Pre | null>(null);
  // Set by Allow… and the chain button: focus goes to the form's heading when it is there.
  let wantForm = $state(false);
  let formHead = $state<HTMLElement | undefined>();
  let ruleDomain = $state('');
  let formKey = $state(0);
  // After a save, Keep or End now: whether this node has applied it yet ('' once it has or when it can't differ).
  let lag = $state<'' | 'checking' | 'primary'>('');
  let reSeq = 0;
  let reTimer: ReturnType<typeof setTimeout> | undefined;
  /** A query log row with no usable address (privacy level 2 zeroes it) has nothing to explain. */
  const unknownClient = (r: S['QueryRow']) => /^(::|0\.0\.0\.0)$/.test(r.client);
  const noExplain = (r: S['QueryRow']) => !!r.byClientId || unknownClient(r);

  function query(): Record<string, string> {
    const q = route.params;
    const o: Record<string, string> = {};
    for (const k of ['name', 'match', 'nameNot', 'client', 'clientNot', 'status', 'statusNot', 'qtype', 'qtypeNot', 'rcode', 'rcodeNot', 'from', 'to', 'minLatencyMs', 'group', 'trace']) {
      const v = q.get(k);
      if (v) o[k] = v;
    }
    if (!q.has('from')) o.from = '-24h';
    // REQ: OBS-017 — a trace ID names its own time.
    if (o.from === 'all' || o.trace) delete o.from;
    if (o.trace) delete o.to;
    // REQ: OBS-028 (ADR-219) — a node's scope only when it names one of this cluster's nodes.
    if (scopeNode) o.scope = `node:${scopeNode.id}`;
    if (o.name === undefined) delete o.match;
    // REQ: OBS-003 — a negation without its filter (an old link) is dropped, not sent: the API refuses it.
    for (const [flag, field] of [['nameNot', 'name'], ['clientNot', 'client'], ['statusNot', 'status'], ['qtypeNot', 'qtype'], ['rcodeNot', 'rcode']]) {
      if (!o[field]) delete o[flag];
    }
    return o;
  }

  // REQ: OBS-008 — only the newest load lands: a page still loading when the search changes, or
  // when Live is switched on, must not put its (older) rows into what's showing now.
  let loadSeq = 0;
  async function load(more = false) {
    const seq = ++loadSeq;
    loading = true;
    try {
      const page = await api.queries({ ...query(), limit: PAGE, cursor: more ? cursor : undefined });
      if (seq !== loadSeq) return;
      rows = more ? [...rows, ...page.items] : page.items;
      cursor = page.nextCursor ?? undefined;
      scanned = page.scanned;
      missing = page.missingNodes ?? [];
      error = null;
    } catch (e) {
      if (seq === loadSeq) error = e;
    } finally {
      if (seq === loadSeq) loading = false;
    }
  }

  // REQ: OBS-008 — Live: the server streams matching queries (SSE); rows are added in
  // batches every 250 ms and the newest MAX_LIVE are kept.
  const MAX_LIVE = 500;
  let skipped = $state(0);
  let liveState = $state<'connecting' | 'open' | 'retrying'>('connecting');

  function streamParams(): string {
    const q = query();
    const p = new URLSearchParams();
    for (const k of ['name', 'match', 'nameNot', 'client', 'clientNot', 'status', 'statusNot', 'qtype', 'qtypeNot', 'minLatencyMs']) if (q[k]) p.set(k, q[k]);
    return p.toString();
  }

  $effect(() => {
    void route.params.toString();
    // A node's scope from a link: nothing is read until it is known to be one of ours.
    if (scopeNode === undefined) return;
    if (!live) {
      void load(false);
      return;
    }
    loadSeq++; // a load still in flight is stale now
    loading = false;
    rows = [];
    cursor = undefined;
    scanned = null;
    skipped = 0;
    error = null;
    liveState = 'connecting';
    const qs = streamParams();
    const es = new EventSource(`/api/v1/queries/stream${qs ? `?${qs}` : ''}`);
    let pending: S['QueryRow'][] = [];
    es.addEventListener('query', (m) => {
      pending.push(JSON.parse((m as MessageEvent).data) as S['QueryRow']);
    });
    es.addEventListener('dropped', (m) => {
      skipped += (JSON.parse((m as MessageEvent).data) as S['TailDropped']).dropped;
    });
    es.onopen = () => (liveState = 'open');
    es.onerror = () => (liveState = 'retrying');
    const flush = setInterval(() => {
      if (pending.length === 0) return;
      rows = [...pending.reverse(), ...rows].slice(0, MAX_LIVE);
      pending = [];
    }, 250);
    return () => {
      es.close();
      clearInterval(flush);
    };
  });

  const liveIgnores = $derived(live && (route.params.has('rcode') || route.params.has('from') || route.params.has('group')));
  const liveIgnoresLink = $derived(live && (scopeNode != null || route.params.has('to')));

  function search(e?: SubmitEvent) {
    e?.preventDefault();
    navigate('/queries', {
      name: name.trim() || undefined,
      match: name.trim() && match.replace(/^!/, '') !== 'substring' ? match.replace(/^!/, '') : undefined,
      nameNot: name.trim() && match.startsWith('!') ? 'true' : undefined,
      client: client.trim() || undefined,
      clientNot: client.trim() && clientNot ? 'true' : undefined,
      status: [...statuses].join(',') || undefined,
      statusNot: statuses.size && statusNot ? 'true' : undefined,
      qtype: qtype.trim().toUpperCase() || undefined,
      qtypeNot: qtype.trim() && qtypeNot ? 'true' : undefined,
      rcode: rcode.trim().toUpperCase() || undefined,
      rcodeNot: rcode.trim() && rcodeNot ? 'true' : undefined,
      from: from === '-24h' ? undefined : from || 'all',
      to: to || undefined,
      minLatencyMs: minLatency || undefined,
      group: group || undefined,
      // While the cluster's nodes are still loading, the link's scope is kept as it is.
      scope: scopeNode ? `node:${scopeNode.id}` : scopeNode === undefined ? (route.params.get('scope') ?? undefined) : undefined,
    });
  }

  function toggleStatus(s: string) {
    const next = new Set(statuses);
    if (next.has(s)) next.delete(s);
    else next.add(s);
    statuses = next;
    search();
  }

  function clear() {
    name = '';
    match = 'substring';
    client = '';
    statuses = new Set();
    qtype = '';
    rcode = '';
    clientNot = statusNot = qtypeNot = rcodeNot = false;
    from = '-24h';
    to = '';
    minLatency = '';
    group = '';
    // Everything, a link's node and end included.
    navigate('/queries');
  }

  // API-010 — a rename shows at once: live rows are relabelled in place, a search re-runs.
  function renamed(ip: string, name: string) {
    if (live) rows = relabelRows(rows, ip, name);
    else void load();
  }

  /** REQ: FLT-018 (ADR-308) — closing the drawer (or leaving the page) stops every explanation still being asked for it. */
  function closeWhy() {
    whySeq++;
    reSeq++;
    clearTimeout(reTimer);
    lag = '';
    why = null;
  }
  onDestroy(() => {
    whySeq++;
    reSeq++;
    clearTimeout(reTimer);
  });

  async function explain(r: S['QueryRow'], toForm = false) {
    const mine = ++whySeq;
    reSeq++;
    why = r;
    explained = null;
    pre = null;
    whyError = null;
    wantForm = toForm;
    ruleDomain = '';
    formKey++;
    lag = '';
    // The configured devices are for the quick rule form, which only someone who makes rules sees:
    // asked beside the explanation (a read from every node that must not hold it up), and not at all
    // for anyone else. So is the address's identity, for its recognition: in a cluster that read asks
    // every node too, and only the recognition in it is this node's own. The form waits for both, so
    // its hint doesn't appear after the form does.
    // REQ: FLT-005, OBS-001 (ADR-231) — the row of a device recognized by client ID: the address in it may be a
    // proxy's, so there is nothing to explain from it and no identity to read for it.
    const skip = noExplain(r);
    const devices = can('operator')
      ? Promise.all([
          api
            .clients(false)
            .then((c) => c.items)
            .catch(() => [] as S['ClientInfo'][]),
          skip
            ? null
            : api
                .identity(r.client)
                .then((id) => id.recognition ?? null)
                .catch(() => null),
        ])
      : null;
    if (!skip) {
      try {
        const x = await api.explain({ name: r.name, client: r.client, qtype: r.qtype });
        if (mine === whySeq) explained = x;
      } catch (e) {
        // REQ: FLT-018 (ADR-308) — a failed explanation never takes the form away.
        if (mine === whySeq) whyError = e;
      }
    }
    if (!devices) return;
    const [items, rec] = await devices;
    if (mine !== whySeq) return;
    pre = { ...prefillOf(r, explained, items), known: items, mac: rec?.mac ?? '', macFrom: rec?.macFrom ?? '', macShared: rec?.macShared ?? false };
  }

  /**
   * REQ: FLT-018 (ADR-308) — asks Explain again after a rule was saved, kept or ended, so the drawer shows what it decides
   * now. `id` is the saved rule (`gone`: it was ended); for a name the answer points to, `hop` is that name. A node of a
   * cluster may not have applied the change yet: the old verdict stays, marked, and the check is repeated three times.
   */
  async function reexplain(id: string, gone = false, hop = '', body?: S['RuleInput']) {
    const row = why;
    if (!row || noExplain(row)) return;
    const [mine, seq] = [++reSeq, whySeq];
    const before = explained?.decidingRule ?? null;
    lag = '';
    for (const wait of [0, 1000, 2000, 4000]) {
      if (wait)
        await new Promise((done) => {
          reTimer = setTimeout(done, wait);
        });
      if (mine !== reSeq || seq !== whySeq) return;
      let x: S['Explanation'];
      try {
        x = await api.explain({ name: row.name, client: row.client, qtype: row.qtype });
      } catch {
        return;
      }
      if (mine !== reSeq || seq !== whySeq) return;
      explained = x;
      // Whether this node has applied the change: true or false when the explanation can tell, null when it can't (a name
      // the cached answer no longer lists, or a rule that would not decide this row), which is never reported as applied or not.
      const hit = hop ? x.chain?.find((h) => h.target === hop)?.outcome : undefined;
      const applied: boolean | null = !decides(body, x, hop || row.name) || (!hop && !gone && outranked(body, before, id, x))
        ? null
        : hop
          ? hit === undefined
            ? null
            : gone
              ? hit === 'blocked'
              : hit !== 'blocked'
          : (x.decidingRule?.id === id) !== gone;
      if (!x.evaluatedOn || applied !== false) {
        lag = '';
        return;
      }
      lag = 'checking';
    }
    lag = 'primary';
  }

  /** Whether a saved rule would decide this explained name for this client: only then can a node be told it has not applied it. */
  function decides(body: S['RuleInput'] | undefined, x: S['Explanation'], name: string): boolean {
    if (!body) return true;
    const d = body.domain.toLowerCase().replace(/\.$/, '');
    const n = name.toLowerCase();
    if (n !== d && !n.endsWith(`.${d}`)) return false;
    const [devs, grps] = [body.devices ?? [], body.groups ?? []];
    if (!devs.length && !grps.length) return true;
    const c = x.client;
    return devs.some((k) => k === c.device || k.includes('/') || sameIp(k, c.ip)) || grps.some((g) => c.groups.includes(g));
  }
  /**
   * A quick rule made for the device beats one for its group, which beats one for everyone: a saved rule that is no more
   * specific than the rule that decided this row before it will not decide it, so a node not showing it is not behind.
   */
  function outranked(body: S['RuleInput'] | undefined, before: S['ExplainQuickRule'] | null, id: string, x: S['Explanation']): boolean {
    if (!body || !before || before.id === id) return false;
    const rank = (devices: number, groups: number) => (devices ? 3 : groups ? 2 : 1);
    const named = before.targets.filter((t) => x.client.groups.includes(t)).length;
    return rank(before.targets.length - named, named) >= rank(body.devices?.length ?? 0, body.groups?.length ?? 0);
  }
  function wrote(id: string, gone: boolean | undefined, body: S['RuleInput'] | undefined) {
    const chain = !!ruleDomain && body?.domain.toLowerCase() === ruleDomain.toLowerCase();
    void reexplain(id, !!gone, chain ? ruleDomain : '', body);
  }

  // Allow {name}… on the chain: the same form, for that name.
  function allowName(domain: string) {
    ruleDomain = domain;
    formKey++;
    wantForm = true;
  }
  $effect(() => {
    if (wantForm && pre && formHead) {
      formHead.focus();
      wantForm = false;
    }
  });

  /**
   * REQ: FLT-005, FLT-017 (issue #73) — what the quick rule form starts with. A rule can name a
   * configured device, an IP, or a CIDR; never a name a router or mDNS gives an address, nor a pod's
   * `namespace/kind/name`. So, in order:
   * - a pod (this node's explanation has the workload; the shape of a name decides nothing, as a
   *   device or a router may call itself anything): its address, and today's group of the workload
   *   from the same explanation (the row's own group is the one it was logged with, which may be
   *   from before the workload was placed);
   * - the device this node's explanation recognized;
   * - a configured device the log names, when the explanation has none (the row may come from a node
   *   that recognized it by a MAC address this node can't see) and the device's own keys could be
   *   this address (`mayBeAt`: its IP holds it, or its MAC is not ruled out by the MAC the
   *   explanation knows): a name that merely equals what a router or mDNS calls another device is
   *   not that device;
   * - the address, with what the log shows for it as a label, not as the value.
   */
  function prefillOf(row: S['QueryRow'], x: S['Explanation'] | null, devices: S['ClientInfo'][]) {
    // REQ: FLT-018 (ADR-308) — a device recognized by client ID starts by its name; a row with no recorded address
    // starts empty, so a device is named (or everyone chosen) before Save.
    // No name and no group: the form starts with nothing chosen, and Save waits for a device.
    if (row.byClientId) return { device: row.clientName ?? '', seenAs: '', workload: '', workloadFrom: '', group: '' };
    if (unknownClient(row)) return { device: '', seenAs: '', workload: '', workloadFrom: '', group: '' };
    const pod = x?.client.workload ?? undefined;
    const logged = row.clientName ?? '';
    if (pod && x) {
      return { device: row.client, seenAs: '', workload: pod.name, workloadFrom: pod.groupFrom, group: x.client.groups[0] ?? '' };
    }
    const own = x?.client.device ?? undefined;
    const named = own
      ? undefined
      : devices.find((d) => d.name.toLowerCase() === logged.toLowerCase() && mayBeAt(d, row.client, x?.client.mac))?.name;
    const device = own ?? named ?? row.client;
    return {
      device,
      seenAs: device === row.client && logged ? logged : '',
      workload: '',
      workloadFrom: '',
      group: row.group ?? '',
    };
  }

  const maxMs = $derived(Math.max(1, ...rows.map((r) => r.totalMs)));
  const canOperate = $derived(can('operator'));
  // REQ: OPS-005 — Allow… opens a form that writes a rule, so under a cluster whose configuration comes from Git it is not offered.
  const canAllow = $derived(canOperate && gitops.writable);

  // REQ: API-005 (ADR-246, GitHub issue #152) — client-side sort of the loaded query log page.
  type LogCol = 'time' | 'client' | 'name' | 'qtype' | 'status' | 'rule' | 'totalMs';
  let logSort = $state<SortState<LogCol>>(null);
  const numLogCols = new Set<LogCol>(['time', 'totalMs']);
  const onLogSort = (k: LogCol) => (logSort = toggleSort(logSort, k, numLogCols.has(k) ? 'desc' : 'asc'));
  const shownRows = $derived(
    sortBy(rows, logSort, {
      time: (r) => r.tsUnixMicros,
      client: (r) => r.clientName ?? r.client,
      name: (r) => r.name,
      qtype: (r) => r.qtype,
      status: (r) => r.status,
      rule: (r) => r.list ?? '',
      totalMs: (r) => r.totalMs,
    }),
  );

  // REQ: OBS-003 (ADR-244, GitHub issue #161) — day separator rows appear whenever the loaded
  // rows span more than one calendar day in the active display timezone (and rows are in time order).
  const rowDays = $derived(shownRows.map((r) => logDayKey(r.time, displayTz.value)));
  const multiDay = $derived(
    (!logSort || logSort.key === 'time') && rowDays.length > 1 && new Set(rowDays).size > 1,
  );
</script>

{#snippet strong(x: string)}<strong translate="no">{x}</strong>{/snippet}

<div class="page">
  <div class="page-head">
    <h1>{t('Query log')}<HelpButton id="query-log" /></h1>
    <span class="switch-track live-toggle">
      <label class="switch"><input type="checkbox" role="switch" bind:checked={live} />{t('Live')}</label>
      <HelpButton id="live-view" />
      {#if live}<span class="badge {liveState === 'open' ? 'ok' : 'warn'}">{liveText[liveState]}</span>{/if}
    </span>
  </div>
  {#if liveIgnores}
    <div class="notice warn small">{t('The live view ignores the Rcode, Since, and Group filters; it shows new queries as they happen.')}</div>
  {/if}
  {#if liveIgnoresLink}
    <div class="notice warn small">{t('The live view shows every node, as queries happen: it ignores the node and the end the link set.')}</div>
  {/if}
  {#if scopeNotTaken != null}
    <!-- REQ: OBS-028 (ADR-219) — a link's scope that isn't taken is said, not dropped in silence. -->
    <div class="notice warn small" data-testid="scope-not-taken">
      <T ctx="queries" msg={"The link asked for <strong>{scope}</strong>, which isn't a node of this cluster now: every node is shown."} params={{ scope: scopeNotTaken }} {strong} />
      <button type="button" class="link" onclick={() => without('scope')}>{t('Dismiss')}</button>
    </div>
  {/if}
  {#if scopeNode || to}
    <!-- REQ: OBS-028 (ADR-219) — what a link (Cluster → Compare) narrowed the log to, each removable. -->
    <div class="row link-filters small">
      {#if scopeNode}
        <span class="removable" data-testid="scope-filter">
          <T ctx="queries" msg={'Only node <strong>{node}</strong>'} params={{ node: scopeNode.label }} {strong} />
          <button type="button" class="link" data-testid="scope-remove" aria-label={t('Show every node')} title={t('Show every node')} onclick={() => without('scope')}>×</button>
        </span>
      {/if}
      {#if to}
        <span class="removable" data-testid="to-filter">
          <T ctx="queries" msg={'Until <strong>{time}</strong>'} params={{ time: Number.isNaN(Date.parse(to)) ? to : logDate(to) }} {strong} />
          <button type="button" class="link" data-testid="to-remove" aria-label={t('Up to now')} title={t('Up to now')} onclick={() => without('to')}>×</button>
        </span>
      {/if}
    </div>
  {/if}
  {#if route.params.get('trace') && !live}
    <!-- REQ: OBS-017 — from a latency exemplar (Grafana) or an exported trace. -->
    <div class="notice small" data-testid="trace-filter">
      {t('The query with trace ID')} <code translate="no">{route.params.get('trace')}</code><HelpButton id="exemplars" />
      <button type="button" class="link" onclick={clear}>{t('Show all queries')}</button>
    </div>
  {/if}

  <form class="card filters" onsubmit={search}>
    <div class="fields">
      <label class="field grow">{t('Name')}
        <input name="name" placeholder={t('ads.example.com')} bind:value={name} />
      </label>
      <label class="field">{t('Match')}
        <select name="match" bind:value={match}>
          <option value="substring">{t('contains')}</option>
          <option value="exact">{t('exactly')}</option>
          <option value="suffix">{t('and subdomains')}</option>
          <option value="glob">{t('wildcard (*)')}</option>
          <option value="regex">{t('regex')}</option>
          <!-- REQ: OBS-003 (ADR-171) — the same five, negated: every query whose name does not match. -->
          <option value="!substring">{t('does not contain')}</option>
          <option value="!exact">{t('is not')}</option>
          <option value="!suffix">{t('is not, or under')}</option>
          <option value="!glob">{t('does not match wildcard')}</option>
          <option value="!regex">{t('does not match regex')}</option>
        </select>
      </label>
      <div class="pair">
        <label class="field">{t('Client')}
          <input name="client" placeholder="192.168.1.20" bind:value={client} />
        </label>
        <label class="not" title={t('Every client except this one')}><input type="checkbox" name="clientNot" bind:checked={clientNot} />{t('not')}</label>
      </div>
      <div class="pair narrow">
        <label class="field">{t('Type')}
          <input name="qtype" placeholder={t('A,AAAA')} bind:value={qtype} />
        </label>
        <label class="not" title={t('Every type except these')}><input type="checkbox" name="qtypeNot" bind:checked={qtypeNot} />{t('not')}</label>
      </div>
      <div class="pair narrow">
        <label class="field">{t('Rcode')}
          <input name="rcode" placeholder={t('NXDOMAIN')} bind:value={rcode} />
        </label>
        <label class="not" title={t('Every response code except these')}><input type="checkbox" name="rcodeNot" bind:checked={rcodeNot} />{t('not')}</label>
      </div>
      <label class="field narrow">{t('Slower than (ms)')}
        <input name="minLatency" type="number" min="0" bind:value={minLatency} />
      </label>
      {#if groups.length > 1}
        <label class="field">{t('Group')}
          <select name="group" bind:value={group} onchange={() => search()}>
            <option value="">{t('any')}</option>
            {#each groups as g (g.name)}<option value={g.name} translate="no">{g.name}</option>{/each}
          </select>
        </label>
      {/if}
      <label class="field">{t('Since')}
        <select name="from" bind:value={from} onchange={() => search()}>
          <!-- REQ: OBS-028 (ADR-219) — a start from a link (an RFC 3339 time) is one of the choices. -->
          {#if from && !RANGES.some((r) => r.v === from)}
            <option value={from}>{t('from {time}', { time: Number.isNaN(Date.parse(from)) ? from : logDate(from, displayTz.value) })}</option>
          {/if}
          {#each RANGES as r (r.v)}<option value={r.v}>{r.l}</option>{/each}
        </select>
      </label>
      <!-- REQ: OBS-003 (ADR-244, GitHub issue #161) — display timezone for the query log, persisted in this browser. -->
      <label class="field">{t('Timezone')}
        <select name="tz" data-testid="qlog-tz" value={displayTz.value} onchange={(e) => setDisplayTz((e.currentTarget as HTMLSelectElement).value)}>
          <option value="">{t('Local ({tz})', { tz: localTz })}</option>
          <option value="UTC" translate="no">UTC</option>
          {#each tzZones as z (z)}<option value={z} translate="no">{z}</option>{/each}
        </select>
      </label>
    </div>
    <div class="row">
      <button type="button" class="chip" data-testid="status-not" aria-pressed={statusNot} title={t('Every status except the ones chosen')} onclick={() => { statusNot = !statusNot; if (statuses.size) search(); }}>{t('not')}</button>
      {#each STATUSES as s (s)}
        <button type="button" class="chip" translate="no" aria-pressed={statuses.has(s)} onclick={() => toggleStatus(s)}>{s}</button>
      {/each}
      <span class="spacer"></span>
      <button type="button" onclick={clear}>{t('Clear')}</button>
      <button type="submit" class="primary">{t('Search')}</button>
    </div>
  </form>

  <ErrorNote {error} />

  <section class="card">
    {#if rows.length === 0 && !loading}
      <p class="empty">{t('No queries match.')}</p>
    {:else}
      <div class="table-wrap">
        <table class="log">
          <thead>
            <tr>
              <SortTh key="time" label={t('Time')} sort={logSort} onsort={onLogSort} />
              <SortTh key="client" label={t('Client')} sort={logSort} onsort={onLogSort} />
              <SortTh key="name" label={t('Name')} sort={logSort} onsort={onLogSort} />
              <SortTh key="qtype" label={t('Type')} sort={logSort} onsort={onLogSort} />
              <SortTh key="status" label={t('Status')} sort={logSort} onsort={onLogSort} />
              <SortTh key="rule" label={t('Rule')} sort={logSort} onsort={onLogSort} />
              <SortTh key="totalMs" label={t('Time taken')} sort={logSort} onsort={onLogSort} num />
              <th></th>
            </tr>
          </thead>
          <tbody>
            {#each shownRows as r, i (r.tsUnixMicros + ':' + i)}
              {#if multiDay && (i === 0 || rowDays[i] !== rowDays[i - 1])}
                <tr class="day-sep" data-testid="day-sep">
                  <td colspan="8">{logDayLabel(r.time, displayTz.value)}{#if displayTz.value} <span class="muted" translate="no">· {displayTz.value}</span>{/if}</td>
                </tr>
              {/if}
              <tr>
                <td class="nowrap" title={logDateTimeTz(r.time, displayTz.value)}>
                  {logTime(r.time, displayTz.value)}
                  {#if r.node}<div class="muted small" title={nodeTip}><span translate="no">{r.node}</span></div>{/if}
                </td>
                <td class="nowrap">
                  <ClientChip ip={r.client} name={r.clientName} byClientId={r.byClientId ?? false} onchanged={(n) => renamed(r.client, n)} />
                  <!-- REQ: OBS-001 (ADR-231) — a device recognized by client ID: the address its query came from, as text. -->
                  {#if r.byClientId}<div class="muted small" translate="no" data-testid="client-address">{r.client}</div>{/if}
                  {#if r.group}<div class="group-chip small" style:--gc={groupColor(r.group)} translate="no">{r.group}</div>{/if}
                </td>
                <td class="name mono"><span class="nmi"><DomainIcon name={r.name} quiet={r.status === 'blocked'} /><span>{r.name}</span></span></td>
                <td translate="no">{r.qtype}</td>
                <td translate="no">
                  <StatusBadge value={r.status} />
                  {#if r.rcode && r.rcode !== 'NOERROR'}<div><StatusBadge value={r.rcode} /></div>{/if}
                  <!-- REQ: OBS-001, OBS-003 (ADR-244) — the winning upstream whose answer was used. -->
                  {#if r.upstream}<div class="muted small" data-testid="row-upstream" title={upstreamTip}>{r.upstream}</div>{/if}
                </td>
                <td class="small" translate="no" title={r.rule === 'cname' ? cnameTip : undefined}>{#if r.list}{r.list}<div class="muted">{r.rule}</div>{:else}<span class="muted">–</span>{/if}</td>
                <td class="num">
                  {ms(r.totalMs)}
                  <div class="timing" title={t('upstream {upstream} of {total}', { upstream: ms(r.upstreamMs), total: ms(r.totalMs) })}>
                    <span class="own" style:width={`${((r.totalMs - r.upstreamMs) / maxMs) * 100}%`}></span>
                    <span class="up" style:width={`${(r.upstreamMs / maxMs) * 100}%`}></span>
                  </div>
                </td>
                <td class="nowrap">
                  <span class="row-actions">
                    <button class="link" onclick={() => explain(r)}>{whyText}</button>
                    {#if canAllow && r.status === 'blocked'}
                      {#if r.rule === 'cname'}
                        <!-- REQ: FLT-007 (ADR-291) — allowing this row's own name would not help: the Why? drawer names the blocked name and offers its Allow. -->
                        <button type="button" class="small" data-testid="quick-allow-cname" title={cnameTip} onclick={() => explain(r)}>{cnameText}</button>
                      {:else}
                        <button type="button" class="small" data-testid="quick-allow" title={t('Allow {name}: you choose who and for how long before anything is saved', { name: r.name })} onclick={() => explain(r, true)}>{allowText}</button>
                      {/if}
                    {/if}
                  </span>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
    <div class="row foot">
      <span class="muted small">
        {#if live}
          {t('{n} live rows (newest {max} kept)', { n: num(rows.length), max: MAX_LIVE })}{#if skipped}{` ${t('· {n} matching queries skipped to keep up', { n: num(skipped) })}`}{/if}
        {:else}
          {t('{n} rows', { n: num(rows.length) })}{#if missing.length}{` ${t('· not reached: {nodes}', { nodes: missing.join(', ') })}`}{/if}{#if scanned}{` ${t('· searched {read} of {total} blocks in {segments} hourly files', { read: num(scanned.blocksRead), total: num(scanned.blocksTotal), segments: num(scanned.segments) })}`}{/if}
        {/if}
      </span>
      <span class="spacer"></span>
      {#if cursor && !live}
        <button onclick={() => load(true)} disabled={loading}>{loading ? t('Loading…') : t('Older')}</button>
      {/if}
    </div>
  </section>
</div>

{#if why}
  <Drawer title={t('Explain & rule: {name}', { name: why.name })} onclose={closeWhy}>
    <ErrorNote error={whyError} />
    <!-- REQ: OBS-048 (ADR-308) — what the log has for this row, before what is worked out now. A name read from the current
         settings, not from the log, is marked. -->
    <section class="card" data-testid="why-recorded">
      <h3>{t('Recorded')}</h3>
      <dl class="rec">
        <dt>{t('Time')}</dt><dd>{logDateTimeTz(why.time, displayTz.value)}</dd>
        {#if why.node}<dt>{t('Answered by')}</dt><dd translate="no">{why.node}</dd>{/if}
        <dt>{t('Name')}</dt><dd translate="no">{why.name} {why.qtype}</dd>
        <dt>{t('Client')}</dt>
        <dd translate="no">{unknownClient(why) ? t('not recorded') : why.clientName && !why.byClientId ? `${why.clientName} (${why.client})` : why.client}{#if why.clientName && !why.byClientId} <span class="muted small" translate="yes">{t('(named now)')}</span>{/if}</dd>
        {#if why.group}<dt>{t('Group')}</dt><dd translate="no">{why.group} <span class="muted small" translate="yes">{t('(named now)')}</span></dd>{/if}
        <dt>{t('Status')}</dt><dd translate="no">{why.status}</dd>
        {#if why.list}<dt>{t('Rule')}</dt><dd translate="no">{why.list}{why.rule ? ` · ${why.rule}` : ''} <span class="muted small" translate="yes">{t('(named now)')}</span></dd>{/if}
        {#if why.upstream}<dt>{t('Upstream')}</dt><dd translate="no">{why.upstream} <span class="muted small" translate="yes">{t('(named now)')}</span></dd>{/if}
      </dl>
    </section>
    {#if why.byClientId}
      <!-- REQ: FLT-005, OBS-001 (ADR-231) — no explanation (the address may be a proxy's: the row says the device has a
           client ID, not how the query was recognized): what the row is, and the quick rule form for the device, by its name. -->
      <p class="muted small" data-testid="why-client-id">
        <T
          ctx="queries"
          msg={'<strong>{device}</strong> has a client ID, and this query is shown as that device. The log has it from <strong>{address}</strong>, which may be a proxy or a tunnel that many devices use, so it is not explained from an address.'}
          params={{ device: why.clientName ?? '', address: why.client }}
          {strong}
        />
      </p>
    {:else if explained}
      <h3>{t('Decision now')}</h3>
      <p class="muted small">{t('The same question asked now, with today’s lists, rules and settings; the log row above is what was recorded.')}</p>
      {#if explained.evaluatedOn}
        <p class="muted small" data-testid="explain-evaluated-on">
          {t('Worked out on {node}.', { node: explained.evaluatedOn.label ?? explained.evaluatedOn.node })}
          {#if why.node && why.node !== explained.evaluatedOn.node && why.node !== (explained.evaluatedOn.label ?? explained.evaluatedOn.site)}{t('This row comes from {node}: its lists may differ.', { node: why.node })}{/if}
        </p>
      {/if}
      {#if lag}<p class="muted small" role="status" data-testid="explain-lag">{lag === 'checking' ? t('Saved. This node has not applied it yet; checking again.') : t('Saved on the primary. Other nodes can take longer.')}</p>{/if}
      <div class:dim={lag === 'checking'}><ExplainView x={explained} onallow={canAllow ? allowName : undefined} /></div>
    {:else if !whyError && !noExplain(why)}
      <p class="muted">{t('Loading…')}</p>
    {/if}
    {#if can('operator')}
      <!-- REQ: FLT-005 (T6.12), FLT-018 (ADR-308) — act on it: a quick rule for this device or its group. The form waits for
           Explain to answer or fail, and is offered when Explain fails. REQ: FLT-005, FLT-017 (issue #73) — what a rule can name; see prefillOf. -->
      <section class="card quick-card">
        <h2 tabindex="-1" bind:this={formHead}>{t('Make a quick rule')}<HelpButton id="quick-rules" /></h2>
        {#if pre}
          {#key formKey}
            <QuickRuleForm domain={ruleDomain || why.name} startNote={ruleDomain ? t('needed by {name}', { name: why.name }) : ''} address={why.client} sharedAddress={!!why.byClientId} {...pre} onwrote={wrote} />
          {/key}
        {:else}
          <p class="muted small" role="status">{t('Loading devices…')}</p>
        {/if}
      </section>
    {/if}
    <!-- REQ: DNS-006 (T6.13) — what the cache holds for this name, and flushing it. -->
    <div class="quick-card"><CacheCard name={why.name} compact /></div>
  </Drawer>
{/if}

<style>
  /* REQ: OBS-039 — the mark and the name on one line; a long name wraps beside the mark. */
  .rec {
    display: grid;
    grid-template-columns: max-content 1fr;
    gap: 4px 14px;
    margin: 0;
  }
  .rec dt {
    color: var(--muted);
    font-size: 12.5px;
  }
  .rec dd {
    margin: 0;
    word-break: break-all;
  }
  .nmi {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    max-width: 100%;
  }
  .nmi > span:last-child {
    min-width: 0;
    overflow-wrap: anywhere;
  }
  .filters {
    display: grid;
    gap: 10px;
  }
  .fields {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
  }
  .fields .grow {
    flex: 2 1 220px;
  }
  .fields .field {
    flex: 1 1 130px;
  }
  .fields .narrow {
    flex: 1 1 90px;
  }
  /* A filter and its "not" box stay together when the row wraps. */
  .pair {
    display: flex;
    align-items: flex-end;
    gap: 6px;
    flex: 1 1 150px;
  }
  .pair.narrow {
    flex-basis: 110px;
  }
  .pair .field {
    flex: 1 1 auto;
    min-width: 0;
  }
  .not {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding-bottom: 8px;
    font-size: 12.5px;
    color: var(--muted);
    white-space: nowrap;
  }
  .chip {
    min-height: 28px;
    padding: 2px 10px;
    border-radius: 999px;
    font-size: 12.5px;
  }
  .chip[aria-pressed='true'] {
    background: var(--accent);
    color: var(--accent-text);
    border-color: var(--accent);
  }
  .log td {
    font-size: 13px;
  }
  .log tr.day-sep td {
    background: var(--bg-soft, var(--surface-2, rgba(128, 128, 128, 0.08)));
    font-size: 12px;
    font-weight: 600;
    padding: 6px 10px;
    color: var(--text);
  }
  .nowrap {
    white-space: nowrap;
  }
  .row-actions {
    display: inline-flex;
    align-items: center;
    gap: 8px;
  }
  .name {
    word-break: break-all;
    min-width: 160px;
  }
  .timing {
    display: flex;
    justify-content: flex-end;
    height: 4px;
    margin-top: 3px;
    min-width: 60px;
  }
  .timing .own {
    background: var(--s-cached);
  }
  .timing .up {
    background: var(--s-forwarded);
  }
  .foot {
    margin-top: 10px;
  }
  .link-filters {
    gap: 6px 14px;
    flex-wrap: wrap;
    margin-bottom: 8px;
  }
  .removable {
    display: inline-flex;
    align-items: baseline;
    gap: 6px;
  }
  .quick-card {
    margin-top: 16px;
  }
  .dim {
    opacity: 0.55;
  }
</style>
