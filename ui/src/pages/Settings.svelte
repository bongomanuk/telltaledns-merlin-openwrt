<script lang="ts">
  // REQ: API-003, API-005 — my account (password, two-factor), API tokens, users (admin),
  // and system information.
  import { api, type S, type RouterStatus, type RouterAction } from '../lib/api';
  import { can, session, refreshSession } from '../lib/session.svelte';
  import { ago, bytes, dateTime, duration, num } from '../lib/format';
  import { poll } from '../lib/poll';
  import { appLink } from '../lib/routes';
  import ErrorNote from '../lib/components/ErrorNote.svelte';
  import HelpButton from '../lib/components/HelpButton.svelte';
  import GitopsNotice from '../lib/components/GitopsNotice.svelte';
  import ConfigEditor, { type Field } from '../lib/components/ConfigEditor.svelte';
  import Tabs, { activeTab, type TabItem } from '../lib/components/Tabs.svelte';
  import TabPanel from '../lib/components/TabPanel.svelte';
  import WallDisplays from '../lib/components/WallDisplays.svelte';
  import SupportPackage from '../lib/components/SupportPackage.svelte';
  import DomainIcon from '../lib/icons/DomainIcon.svelte';
  import { iconPrefs, setIconPrefs } from '../lib/icons/prefs.svelte';
  import DevPackStub from '../lib/devpack/DevPackStub.svelte';
  import LanguageSetting from '../lib/components/LanguageSetting.svelte';
  import ApiExplorerStub from '../lib/components/ApiExplorerStub.svelte';
  import SettingsTransferStub from '../lib/components/SettingsTransferStub.svelte';
  import UpdateNowStub from '../lib/components/UpdateNowStub.svelte';
  import LogShippingSinks from '../lib/components/LogShippingSinks.svelte';
  import { tr } from '../lib/i18n';
  import T from '../lib/i18n/T.svelte';
  import { useArmed, useBusy, useCopied } from '../lib/ui-helpers.svelte';
  const { t, tn } = tr('settings');

  // The words of the table rows below, read once here (never at module level, never per row).
  const words = {
    agent: t('agent'), never: t('never'), revoke: t('Revoke'),
    userAgent: t('agent'), userNever: t('never'), userRevoke: t('Revoke'),
    viewer: t('viewer'), operator: t('operator'), admin: t('admin'),
    on: t('on'), off: t('off'), reset: t('Reset'), you: t('(you)'),
    disabled: t('Disabled · enable'), active: t('Active · disable'), tokens: t('Tokens'), delete: t('Delete'), reallyDelete: t('Really delete?'), reallyRevoke: t('Really revoke?'),
    webUi: t('Web UI and API'), extraTarget: t('(extra target)'), skipped: t('skipped'), answers: t('answers'), notAnswering: t('not answering'), missedOnce: t('missed once'),
  };
  const selfSigned = t('self-signed certificate (doesn\'t expire)');

  // REQ: API-004 — the name of a sign-in provider (its id when the server no longer lists it).
  const providerName = (id: string) => session.oidc.find((p) => p.id === id)?.name ?? id;

  // OBS-039 — what the Domain icons card previews: a brand, an ordinary name, a name of the network.
  const ICON_PREVIEW = ['www.netflix.com', 'cdn.example.org', 'nas.home.arpa'];

  const tabs = $derived<TabItem[]>(
    [
      { id: 'account', label: 'Account' },
      { id: 'tokens', label: 'API tokens' },
      ...(can('admin') ? [{ id: 'users', label: 'Users' }, { id: 'audit', label: 'Audit log' }] : []),
      { id: 'system', label: 'System' },
      ...(can('admin') ? [{ id: 'router', label: 'Router' }] : []),
      // REQ: API-005 (ADR-121) — how queries are handled (cache, rate limit, what's kept out of
      // the log, simulation), apart from the node's own housekeeping.
      { id: 'queries', label: t('Query handling') },
      // REQ: CLU-013 — staged rollouts are an admin's.
      ...(can('admin') ? [{ id: 'cluster', label: t('Cluster') }] : []),
      // REQ: API-007 (T6.7) — backup and restore are an admin's; the last tab (the settings export and import join it).
      ...(can('admin') ? [{ id: 'backup', label: t('Backup & restore') }] : []),
    ],
  );
  // REQ: DNS-014 (review 01 q1) — the fields of `[ratelimit]`.
  const rateLimitFields: Field[] = [
    { key: 'enabled', label: t('Limit queries per client'), type: 'bool', initial: true },
    { key: 'queries', label: t('Queries allowed per window'), type: 'number', placeholder: '1000',
      help: t('Per client; short bursts up to this are fine. A client over it gets the action below until its allowance refills.') },
    { key: 'window_secs', label: t('Window (seconds)'), type: 'number', placeholder: '60' },
    { key: 'action', label: t('When over the limit'), type: 'select', options: ['refused', 'drop'],
      help: t('refused answers REFUSED; drop answers nothing.') },
    { key: 'exempt', label: t('Never limited'), type: 'lines', placeholder: '127.0.0.0/8\n192.168.1.1/32',
      help: t('Addresses or networks, one per line (a router that forwards for the whole network, say). Replaces the list from the config file, so keep 127.0.0.0/8 and ::1/128.') },
    { key: 'ipv4_prefix', label: t('IPv4: count clients per /N'), type: 'number', advanced: true, placeholder: '32',
      help: t('32 counts each address on its own.') },
    { key: 'ipv6_prefix', label: t('IPv6: count clients per /N'), type: 'number', advanced: true, placeholder: '64',
      help: t('64 groups a device\'s rotating privacy addresses.') },
  ];
  // REQ: OBS-022 (T12.1) — the fields of `[exclusions]`.
  const exclusionFields: Field[] = [
    { key: 'enabled', label: t('Leave these out of the log and stats'), type: 'bool', initial: true,
      help: t('Off keeps the lists below but logs everything again.') },
    { key: 'names', label: t('Names'), type: 'lines', placeholder: t('connectivitycheck.gstatic.com\nntp.org', null, 'an example of two names, one per line'),
      help: t('One per line; each covers its subdomains too. Noise like connectivity checks, time servers, or a monitoring probe.') },
    { key: 'clients', label: t('Devices'), type: 'lines', placeholder: '192.168.1.10\n10.20.0.0/24',
      help: t('Addresses or networks, one per line (a monitoring host, say).') },
  ];
  // REQ: API-015 (T48.1) — the fields of `[reverse_dns]`.
  const reverseDnsFields: Field[] = [
    { key: 'enabled', label: t('Name devices from reverse DNS'), type: 'bool', initial: false },
    { key: 'networks', label: t('Only these networks'), type: 'lines', placeholder: '10.20.0.0/16\n192.168.1.0/24',
      help: t('One per line; empty looks up none. 0.0.0.0/0 and ::/0 cover every address.') },
  ];
  // REQ: OBS-024 (T13.1) — the fields of `[simulate]`.
  const simulateFields: Field[] = [
    { key: 'enabled', label: t('Allow change simulations'), type: 'bool', initial: true,
      help: t('The "What would this have done?" button, the simulate parameter of dry runs, and simulate_change for agents.') },
    { key: 'plans_by_default', label: t("Agents' plans simulate by default"), type: 'bool', initial: false,
      help: t('Off: a plan simulates only when the agent asks (simulate: "24h"). On: every plan replays the query log, which costs CPU on each node.') },
    { key: 'default_window', label: t('Default window'), type: 'text', placeholder: '24h',
      help: t('How far back a simulation replays when no window is given: 30m, 24h, up to 7d.') },
    { key: 'max_secs', label: t('Time limit per node (seconds)'), type: 'number', placeholder: '20', advanced: true,
      help: t('1 to 300. A node that runs out of time answers with what it read so far (partial).') },
    { key: 'max_rows', label: t('Most logged queries read per node'), type: 'number', placeholder: '2000000', advanced: true,
      help: t('At least 1,000. Newest first.') },
  ];
  // REQ: CLU-013 (T13.2) — `[cluster.rollout]`: a canary picker over the cluster's nodes, sites,
  // and its resolver pods, the bake, and the guard.
  let clusterView = $state<S['ClusterView'] | null>(null);
  const rolloutFields = $derived.by((): Field[] => {
    const nodes = clusterView?.nodes ?? [];
    const fixed = nodes.filter((n) => !n.ephemeral && !n.witness && !n.role.includes('primary'));
    const sites = [...new Set(nodes.filter((n) => !n.witness).map((n) => n.site))].sort();
    const options = [...fixed.map((n) => n.nodeId), ...sites.map((s) => `site:${s}`), 'ephemeral'];
    const optionLabels: Record<string, string> = {
      ephemeral: t('resolver pods (Kubernetes)'),
      ...Object.fromEntries(fixed.map((n) => [n.nodeId, `${n.site} (${n.nodeId.slice(0, 8)})`])),
      ...Object.fromEntries(sites.map((s) => [`site:${s}`, t('every node at site {site}', { site: s })])),
    };
    return [
      { key: 'canaries', label: t('Canary nodes'), type: 'multi', options, optionLabels,
        help: t('They (and the primary) get each change first. None: changes reach every node at once.') },
      { key: 'bake_secs', label: t('Bake time (seconds)'), type: 'number', placeholder: '300',
        help: t('How long a change runs on the canaries before everyone gets it. At least 5.') },
      { key: 'servfail_pct', label: t('Fail above this SERVFAIL share (%)'), type: 'number', placeholder: '5',
        help: t("Or 2 points over the canaries' share before the change, whichever is higher; judged from 50 answers.") },
      { key: 'require_traffic', label: t('Wait for 50 answers before judging'), type: 'bool', advanced: true,
        help: t('Off: a quiet bake passes. On: keep baking until the canaries answered 50 queries (or the longest bake), then judge.') },
      { key: 'max_bake_secs', label: t('Longest bake (seconds)'), type: 'number', placeholder: '3600', advanced: true },
      { key: 'fail_on_disconnect', label: t('Fail when a canary disconnects for a minute'), type: 'bool', advanced: true, initial: true,
        help: t('It might have crashed on the change. A pod rescheduled mid-bake fails the rollout too; unpin to try again.') },
      { key: 'history', label: t('Versions kept for pinning'), type: 'number', placeholder: '20', advanced: true },
    ];
  });
  const rolloutNote = (v: Record<string, unknown>) => {
    const c = (v.canaries as string[] | undefined) ?? [];
    if (!c.length) return t('No canaries: a change reaches every node at once.');
    const named = c.map((x) => rolloutFields[0].optionLabels?.[x] ?? x).join(', ');
    const secs = Number(v.bake_secs ?? 300);
    return secs >= 120
      ? t('Changes reach {named} (and the primary) first, and the rest after {n} minutes if nothing fails.', { named, n: Math.round(secs / 60) })
      : t('Changes reach {named} (and the primary) first, and the rest after {n} s if nothing fails.', { named, n: secs });
  };
  // REQ: DNS-001 (ADR-236) — node-local DNS listening interfaces (`[[listen]] interface`).
  let hostInterfaces = $state<S['NetworkInterface'][]>([]);
  const listenInterfaceFields = $derived.by((): Field[] => {
    const options = hostInterfaces.map((i) => i.name);
    const optionLabels: Record<string, string> = Object.fromEntries(
      hostInterfaces.map((i) => {
        const list = i.addrs ?? [];
        const addrs = list.length ? list.slice(0, 3).join(', ') : t('no address');
        const state = i.loopback ? t('loopback') : i.up ? t('up') : t('down');
        return [i.name, `${i.name} — ${addrs} (${state})`];
      }),
    );
    return [
      {
        key: 'interfaces',
        label: t('Interfaces'),
        type: 'multi',
        options,
        optionLabels,
        help: t('Leave all unchecked to listen on every interface. Picking specific interfaces restricts this node\'s wildcard DNS listeners (0.0.0.0 / [::]) using Linux SO_BINDTODEVICE; the web UI and API listener is unchanged.'),
      },
    ];
  });
  const listenInterfaceNote = (v: Record<string, unknown>) => {
    const list = (v.interfaces as string[] | undefined) ?? [];
    if (!hostInterfaces.length) return t('No host network interfaces detected on this platform.');
    if (!list.length) return t('All interfaces: DNS listens on every interface on this node.');
    return t('DNS listens only on {interfaces} on this node (never replicated across a cluster).', {
      interfaces: list.join(', '),
    });
  };
  // REQ: OPS-004, FLT-004 (ADR-240) — `[outbound] proxy` (config-as-code + UI, credentials redacted on read).
  const outboundProxyFields = $derived<Field[]>([
    {
      key: 'proxy',
      label: t('Proxy URL'),
      type: 'text',
      placeholder: 'http://proxy.example:3128 or socks5://127.0.0.1:1080',
      help: t('HTTP CONNECT (http://) or SOCKS5 (socks5://, socks5h://). Leave empty for direct connections. Credentials go in the URL (user:password@), are sent verbatim, and are never shown back here.'),
    },
  ]);
  const outboundProxyNote = (v: Record<string, unknown>) => {
    const raw = typeof v.proxy === 'string' ? v.proxy.trim() : '';
    if (!raw) return t('Direct connections: update checks and URL blocklist downloads connect without a proxy.');
    if (raw.includes('***@')) {
      return t('Credentials are hidden; enter the full URL with credentials to replace it, or clear the field for direct connections.');
    }
    return t('Update checks and URL blocklist downloads tunnel through this proxy, with no restart. A cluster shares it, except with nodes whose configuration file says node_only = true.');
  };
  // REQ: CLU-006 (ADR-317) — a node whose file says `node_only = true` shows its own setting; nothing here would change it.
  const outboundProxyReadOnly = (e: { definition?: unknown }) =>
    (e.definition as { node_only?: boolean } | null | undefined)?.node_only
      ? t("Set in the configuration file of this node (node_only = true): it is not shared. Neither it nor the cluster's proxy can be changed from this page.")
      : null;
  // REQ: API-002 (ADR-284) — Wave 2 cluster-shared settings editors.
  const dnssecFields: Field[] = [
    { key: 'mode', label: t('Mode'), type: 'select', options: ['off', 'validate', 'permissive'], initial: 'off',
      help: t('off: pass through. validate: reject bogus signatures (SERVFAIL). permissive: validate and count without blocking.') },
    { key: 'negative_trust_anchors', label: t('Negative trust anchors'), type: 'lines', placeholder: 'home.arpa',
      help: t('Domains skipped by DNSSEC validation (one per line).') },
    { key: 'aggressive_nsec', label: t('Aggressive NSEC (RFC 8198)'), type: 'bool', initial: true },
    { key: 'prefetch', label: t('Parallel validation prefetch'), type: 'bool', initial: true, advanced: true },
  ];
  const specialFields: Field[] = [
    { key: 'block_firefox_canary', label: t('Block Firefox DoH canary (use-application-dns.net)'), type: 'bool', initial: true },
    { key: 'private_ptr_nxdomain', label: t('Answer private PTR lookups with NXDOMAIN'), type: 'bool', initial: true },
    { key: 'localhost', label: t('Answer localhost locally'), type: 'bool', initial: true },
    { key: 'refuse_chaos', label: t('Refuse CHAOS queries (version.bind)'), type: 'bool', initial: true },
    { key: 'resolver_arpa', label: t('Answer resolver.arpa locally (RFC 9462)'), type: 'bool', initial: true },
  ];
  const sloFields: Field[] = [
    { key: 'enabled', label: t('Track SLO error budgets'), type: 'bool', initial: true },
    { key: 'availability_target', label: t('Availability target (%)'), type: 'number', placeholder: '99.9' },
    { key: 'latency_target', label: t('Latency target (%)'), type: 'number', placeholder: '99' },
    { key: 'latency_ms', label: t('Latency threshold (ms)'), type: 'number', placeholder: '250',
      help: t('One of: 1, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000.') },
    { key: 'window_days', label: t('Budget window (days)'), type: 'number', placeholder: '30', advanced: true },
  ];
  const accessFields: Field[] = [
    { key: 'allowed_networks', label: t('Allowed client networks'), type: 'lines', placeholder: '10.0.0.0/8\n192.168.0.0/16',
      help: t('One CIDR per line. Clients outside these networks receive REFUSED. 0.0.0.0/0 or ::/0 allows every address.') },
  ];
  const agentsFields: Field[] = [
    { key: 'enabled', label: t('Allow agent tokens'), type: 'bool', initial: true,
      help: t('Kill switch: turning this off refuses every agent token immediately.') },
    { key: 'require_approval', label: t('Require operator approval for agent plans'), type: 'bool' },
    { key: 'rate_per_minute', label: t('Default rate limit (requests/min)'), type: 'number', placeholder: '120' },
  ];
  const updatesFields: Field[] = [
    { key: 'check', label: t('Check daily for newer builds'), type: 'bool', initial: true },
    { key: 'index_url', label: t('Custom release index URL'), type: 'text', placeholder: 'https://releases.example.org/index.json', advanced: true },
  ];
  // REQ: OBS-047, API-005 — the kinds of device anomaly finding to switch off, and the volume floor.
  const anomalyFields: Field[] = [
    { key: 'disabled_kinds', label: t('Switched off'), type: 'multi',
      options: ['rate_spike', 'domain_volume', 'drift', 'beacon', 'nxdomain_storm', 'reverse_sweep', 'dga', 'chatty_loop'] },
    { key: 'volume_floor', label: t('Volume floor (queries per hour)'), type: 'number', placeholder: '0' },
  ];
  const probeFields: Field[] = [
    { key: 'enabled', label: t('Run synthetic listener probes'), type: 'bool', initial: true },
    { key: 'interval_secs', label: t('Interval (seconds)'), type: 'number', placeholder: '30' },
    { key: 'timeout_ms', label: t('Timeout (ms)'), type: 'number', placeholder: '2000', advanced: true },
    { key: 'targets', label: t('Extra probe targets'), type: 'lines', placeholder: 'udp://192.168.1.53:53',
      help: t('Optional load-balancer or VIP addresses to probe (one URL per line).') },
    { key: 'cert_warn_days', label: t('Warn before TLS cert expiry (days)'), type: 'number', placeholder: '14' },
  ];
  const drillFields: Field[] = [
    { key: 'schedule', label: t('Schedule'), type: 'select', options: ['off', 'monthly'], initial: 'off' },
    { key: 'nodes', label: t('Nodes to drill'), type: 'lines', placeholder: 'site:homelab',
      help: t('Sites, pod names, or node IDs (one per line).') },
    { key: 'group', label: t('Only this group'), type: 'text', placeholder: 'default' },
    { key: 'clients', label: t('Only these clients'), type: 'lines', advanced: true },
    { key: 'for_secs', label: t('Duration (seconds)'), type: 'number', placeholder: '30' },
    { key: 'hour', label: t('Local hour (0–23)'), type: 'number', placeholder: '3' },
    { key: 'tz', label: t('Time zone (IANA)'), type: 'text', placeholder: 'UTC', advanced: true },
    { key: 'mode', label: t('Drill mode'), type: 'select', options: ['drop', 'refused'], initial: 'drop', advanced: true },
  ];
  const tab = $derived(activeTab(tabs));

  // REQ: API-003, API-006 — a button that sends a request is disabled, and says what it is doing, until the answer
  // comes (an error is an answer too), so a second click cannot send a second request.
  const busy = { password: useBusy(), setup: useBusy(), enable: useBusy(), disable: useBusy(), token: useBusy(), user: useBusy(), verify: useBusy() };
  // REQ: API-003 — Revoke and Delete ask twice, without a dialog: the first click arms the button (it says "Really ...?"),
  // a second click on it does the work. Arming another row, another tab, or about four seconds disarm it.
  const armed = useArmed();
  $effect(() => {
    void tab;
    armed.clear();
  });

  // ---- account
  let current = $state('');
  let next = $state('');
  let pwMsg = $state('');
  let pwError = $state<unknown>(null);
  function changePassword(e: SubmitEvent) {
    e.preventDefault();
    return busy.password.run(async () => {
      pwError = null;
      pwMsg = '';
      try {
        await api.changePassword({ currentPassword: current, newPassword: next });
        current = next = '';
        pwMsg = t('Password changed. Your other sessions were signed out.');
      } catch (err) {
        pwError = err;
      }
    });
  }

  // REQ: API-003 — a copy says "Copied" for about two seconds, and only when the clipboard took the text.
  const copied = { token: useCopied(), codes: useCopied() };

  let totp = $state<S['TotpSetup'] | null>(null);
  let totpCode = $state('');
  let recovery = $state<string[]>([]);
  let totpPassword = $state('');
  let totpError = $state<unknown>(null);
  const startTotp = () =>
    busy.setup.run(async () => {
      totpError = null;
      try {
        totp = await api.totpSetup();
      } catch (err) {
        totpError = err;
      }
    });
  function enableTotp(e: SubmitEvent) {
    e.preventDefault();
    return busy.enable.run(async () => {
      totpError = null;
      try {
        recovery = (await api.totpEnable(totpCode)).codes;
        copied.codes.reset();
        totp = null;
        totpCode = '';
        await refreshSession();
      } catch (err) {
        totpError = err;
      }
    });
  }
  function disableTotp(e: SubmitEvent) {
    e.preventDefault();
    return busy.disable.run(async () => {
      totpError = null;
      try {
        await api.totpDisable(totpPassword);
        totpPassword = '';
        recovery = [];
        await refreshSession();
      } catch (err) {
        totpError = err;
      }
    });
  }

  // ---- tokens
  let tokens = $state<S['TokenInfo'][]>([]);
  let explorerToken = $state('');
  let explorerTokenNonce = $state(0);
  function testInExplorer(tok: string) {
    explorerToken = tok;
    explorerTokenNonce += 1;
  }
  let tokenName = $state('');
  let tokenScope = $state<S['Scope']>('read');
  let tokenDays = $state('');
  // REQ: AGT-004, API-003 (ADR-279) — an API token with chosen permissions (kind `agent`): the permissions
  // come from the server's own list, never a copy here; a group is optional.
  let tokenKind = $state<'user' | 'agent'>('user');
  let tokenScopes = $state<string[]>([]);
  let tokenGroup = $state('');
  let tokenRate = $state<number | string>('');
  // REQ: API-003 — the group of an agent token is chosen from the groups of this server (the first time the kind
  // is agent); where they cannot be read it stays a text box.
  let groupNames = $state<string[] | null>(null);
  $effect(() => {
    if (tab !== 'tokens' || tokenKind !== 'agent' || groupNames) return;
    api
      .groups()
      .then((g) => {
        groupNames = g.items.map((x) => x.name);
        if (!groupNames.includes(tokenGroup)) tokenGroup = '';
      })
      .catch(() => {});
  });
  // The list of permissions: read the first time the form for chosen permissions is open, or a list
  // holds one (to mark the wide ones). It ticks what the server makes the default, among what
  // this role may give. Where it can't be read the form says so and keeps Create off for that kind; a
  // role API token needs no list. Switching kind asks again after a failure.
  let catalogue = $state<S['TokenScope'][] | null>(null);
  let catalogueError = $state<unknown>(null);
  let catalogueAsked = false;
  /** What the form ticks when it starts, and again after an API token is made: what the server defaults to, among what this role may give. */
  const defaultTicks = (c: S['TokenScope'][]) => c.filter((x) => x.default && can(x.needs)).map((x) => x.id);
  $effect(() => {
    if (tab !== 'tokens' || catalogue || catalogueAsked) return;
    if (tokenKind !== 'agent' && !tokens.some((x) => x.kind === 'agent')) return;
    catalogueAsked = true;
    api
      .tokenScopes()
      .then((c) => {
        catalogue = c.scopes;
        catalogueError = null;
        tokenScopes = defaultTicks(c.scopes);
      })
      .catch((err) => {
        catalogueError = err;
        catalogueAsked = false;
      });
  });
  const scopeGroups = ['read', 'change', 'wide'] as const;
  const wideScopes = $derived(new Set((catalogue ?? []).filter((x) => x.group === 'wide').map((x) => x.id)));
  /** A role's name in a marker: what a box or an option needs from the person making the API token. */
  const needsRole = (role: S['Role']) => t('needs the {role} role', { role: words[role] });
  let newToken = $state('');
  let tokenError = $state<unknown>(null);
  async function loadTokens() {
    try {
      tokens = (await api.tokens()).items;
    } catch (err) {
      tokenError = err;
    }
  }
  function createToken(e: SubmitEvent) {
    e.preventDefault();
    return busy.token.run(async () => {
      tokenError = null;
      try {
        const rate = tokenRate === '' || tokenRate == null ? undefined : Number(tokenRate);
        const made = await api.createToken(
          tokenKind === 'agent'
            ? {
                name: tokenName.trim(),
                kind: 'agent',
                scopes: tokenScopes,
                group: tokenGroup.trim() || undefined,
                ratePerMinute: rate !== undefined && Number.isFinite(rate) ? rate : undefined,
                expiresInDays: tokenDays ? Number(tokenDays) : undefined,
              }
            : {
                name: tokenName.trim(),
                scope: tokenScope,
                expiresInDays: tokenDays ? Number(tokenDays) : undefined,
              },
        );
        newToken = made.token;
        copied.token.reset();
        // The form starts again (REQ: API-011): the name is cleared, the permissions go back to the defaults and the group to All groups; the kind stays.
        tokenName = '';
        tokenScopes = defaultTicks(catalogue ?? []);
        tokenGroup = '';
        tokenRate = '';
        await loadTokens();
      } catch (err) {
        tokenError = err;
      }
    });
  }
  async function revoke(id: string) {
    if (!armed.hit(`t${id}`)) return;
    tokenError = null;
    try {
      await api.deleteToken(id);
      await loadTokens();
    } catch (err) {
      tokenError = err;
    }
  }

  // ---- users (admin)
  let users = $state<S['UserInfo'][]>([]);
  let nu = $state({ username: '', password: '', role: 'viewer' as S['Role'], allowBasicApi: false });
  let userError = $state<unknown>(null);
  // REQ: API-004 (ADR-175) — where password sign-in is allowed, for an admin. An older server
  // doesn't send it: then there is nothing to show.
  let passwordLogin = $state<S['PasswordLogin'] | null>(null);
  async function loadUsers() {
    try {
      const list = await api.users();
      users = list.items;
      passwordLogin = list.passwordLogin ?? null;
    } catch (err) {
      userError = err;
    }
  }
  function addUser(e: SubmitEvent) {
    e.preventDefault();
    return busy.user.run(async () => {
      userError = null;
      try {
        await api.createUser({ ...nu });
        nu = { username: '', password: '', role: 'viewer', allowBasicApi: false };
        await loadUsers();
      } catch (err) {
        userError = err;
      }
    });
  }
  async function patchUser(u: S['UserInfo'], b: S['UpdateUser']) {
    userError = null;
    try {
      await api.updateUser(u.id, b);
      await loadUsers();
    } catch (err) {
      userError = err;
      await loadUsers();
    }
  }
  async function removeUser(u: S['UserInfo']) {
    if (!armed.hit(`d${u.id}`)) return;
    userError = null;
    try {
      await api.deleteUser(u.id);
      await loadUsers();
    } catch (err) {
      userError = err;
    }
  }
  // REQ: API-003 (review 06-06) — an admin sees and revokes another user's API tokens.
  let tokensOf = $state<number | null>(null);
  let userTokens = $state<S['TokenInfo'][]>([]);
  async function showTokens(u: S['UserInfo']) {
    userError = null;
    if (tokensOf === u.id) {
      tokensOf = null;
      return;
    }
    try {
      userTokens = (await api.userTokens(u.id)).items;
      tokensOf = u.id;
    } catch (err) {
      userError = err;
    }
  }
  async function revokeUserToken(u: S['UserInfo'], token: string) {
    if (!armed.hit(`u${token}`)) return;
    userError = null;
    try {
      await api.revokeUserToken(u.id, token);
      userTokens = (await api.userTokens(u.id)).items;
    } catch (err) {
      userError = err;
    }
  }

  // ---- audit log (REQ: API-006)
  let audit = $state<S['AuditInfo'][]>([]);
  let auditCursor = $state<string | undefined>();
  let auditAction = $state('');
  // REQ: API-006 — a text filter over the entries loaded so far (the action menu still asks the server).
  let auditText = $state('');
  let auditError = $state<unknown>(null);
  let verified = $state<S['AuditVerify'] | null>(null);
  async function loadAudit(more = false) {
    auditError = null;
    try {
      const page = await api.audit({ action: auditAction || undefined, cursor: more ? auditCursor : undefined, limit: 100 });
      audit = more ? [...audit, ...page.items] : page.items;
      auditCursor = page.nextCursor ?? undefined;
    } catch (err) {
      auditError = err;
    }
  }
  const verifyAudit = () =>
    busy.verify.run(async () => {
      auditError = null;
      try {
        verified = await api.auditVerify();
      } catch (err) {
        auditError = err;
      }
    });
  function summary(e: S['AuditInfo']): string {
    const d = (e.detail ?? {}) as Record<string, unknown>;
    return Object.entries(d)
      .filter(([, v]) => v !== null && v !== undefined)
      .map(([k, v]) => {
        if (v && typeof v === 'object' && 'from' in v && 'to' in v) {
          const c = v as { from: unknown; to: unknown };
          return `${k}: ${String(c.from)} → ${String(c.to)}`;
        }
        return `${k}: ${Array.isArray(v) ? v.join(', ') : typeof v === 'object' ? JSON.stringify(v) : String(v)}`;
      })
      .join(' · ');
  }
  const shownAudit = $derived.by(() => {
    const q = auditText.trim().toLowerCase();
    if (!q) return audit;
    return audit.filter((e) => `${e.actor} ${e.actorKind} ${e.remote ?? ''} ${e.action} ${e.target} ${e.reason ?? ''} ${summary(e)}`.toLowerCase().includes(q));
  });

  // ---- system
  let info = $state<S['SystemInfo'] | null>(null);
  // REQ: OBS-033 — the last 200 change markers (every node's), filterable: the table view of
  // every chart's markers.
  let changeList = $state<S['AnnotationPage'] | null>(null);
  let changeKind = $state('');
  let changeText = $state('');
  let changeError = $state<unknown>(null);
  async function loadChanges() {
    try {
      changeList = await api.annotations({ from: '-90d', limit: 200, kinds: changeKind || undefined });
      changeError = null;
    } catch (e) {
      changeError = e;
    }
  }
  $effect(() => {
    void changeKind;
    if (tab === 'system') return poll(loadChanges, 30_000);
  });
  const shownChanges = $derived(
    (changeList?.items ?? []).filter((a) => {
      const q = changeText.trim().toLowerCase();
      return !q || `${a.summary} ${a.actor ?? ''} ${a.node ?? ''}`.toLowerCase().includes(q);
    }),
  );
  // REQ: OBS-033 — the list is paged (25, 50 or 100 rows) so 200 lines do not fill the page. The poll replaces the
  // list and never the page; a list that shrank leaves the page on its last one (`changeAt`, which is also written
  // back). A new filter or page size starts again at the first page. The Node column is decided over the whole
  // filtered list, not the page, so it does not come and go between pages.
  const CHANGE_SIZES = [25, 50, 100];
  let changeSize = $state(CHANGE_SIZES[0]);
  let changePage = $state(0);
  $effect(() => {
    void [changeKind, changeText, changeSize];
    changePage = 0;
  });
  const changePages = $derived(Math.ceil(shownChanges.length / changeSize));
  const changeAt = $derived(Math.max(0, Math.min(changePage, changePages - 1)));
  $effect(() => {
    changePage = changeAt;
  });
  const changeRows = $derived(shownChanges.slice(changeAt * changeSize, (changeAt + 1) * changeSize));
  const changeNodes = $derived(shownChanges.some((a) => a.node));
  // REQ: OBS-020 — every node's listener probes, refreshed while the tab is open.
  let probes = $state<S['ProbeResult'][] | null>(null);
  async function loadProbes() {
    try {
      probes = (await api.probes()).items;
    } catch {
      probes = [];
    }
  }

  $effect(() => {
    if (tab === 'tokens') void loadTokens();
    if (tab === 'users' && can('admin')) void loadUsers();
    if (tab === 'audit' && can('admin')) void loadAudit();
    if (tab === 'system') {
      api.info().then((i) => (info = i)).catch(() => {});
      api.interfaces().then((r) => (hostInterfaces = r.items)).catch(() => {});
    }
    if (tab === 'cluster') api.cluster().then((v) => (clusterView = v)).catch(() => {});
  });
  $effect(() => {
    if (tab === 'system') return poll(loadProbes, 10_000);
  });
  const certText = (p: S['ProbeResult']) =>
    p.certDaysLeft == null
      ? (p.certError ?? '')
      : p.certSelfSigned && p.certDaysLeft > 36_500
        ? selfSigned
        : p.certDaysLeft < 0
          ? t('certificate expired {n} day(s) ago', { n: -p.certDaysLeft })
          : t('certificate expires in {n} day(s)', { n: p.certDaysLeft });

  // REQ: OPS-004 — check the release index now instead of at the daily check.
  let checking = $state(false);
  let checkError = $state<unknown>(null);
  // Router page: dnsmasq, the boot script, and the data directory. Admin only; the API
  // refuses the actions without that role.
  let router = $state<RouterStatus | null>(null);
  let routerError = $state<unknown>(null);
  let routerBusy = $state<RouterAction | null>(null);
  let routerMessage = $state('');
  let pauseGroupName = $state('');
  let pauseMinutes = $state(60);
  let routerGroups = $state<string[]>([]);
  async function loadRouter() {
    try {
      const [r, g] = await Promise.all([api.routerStatus(), api.groups().catch(() => ({ items: [] }))]);
      router = r;
      routerGroups = g.items.map((x) => x.name);
      if (!pauseGroupName && routerGroups.length) pauseGroupName = routerGroups[0];
      routerError = null;
    } catch (e) {
      routerError = e;
    }
  }
  async function pauseGroup(enabled: boolean) {
    routerBusy = 'restart_self';
    try {
      router = await api.pauseGroup(pauseGroupName, pauseMinutes, enabled);
      routerMessage = enabled ? `Paused ${pauseGroupName}.` : `Resumed ${pauseGroupName}.`;
      routerError = null;
    } catch (e) {
      routerError = e;
    } finally {
      routerBusy = null;
    }
  }
  async function routerRun(action: RouterAction, question: string) {
    if (!confirm(question)) return;
    routerBusy = action;
    routerMessage = '';
    try {
      routerMessage = (await api.routerAction(action)).message;
      routerError = null;
      if (action !== 'restart_self') await loadRouter();
    } catch (e) {
      routerError = e;
    } finally {
      routerBusy = null;
    }
  }
  $effect(() => {
    if (tab === 'router') void loadRouter();
  });

  async function checkNow() {
    if (!info) return;
    checking = true;
    checkError = null;
    try {
      info.update = await api.checkUpdates();
    } catch (e) {
      checkError = e;
    } finally {
      checking = false;
    }
  }
</script>

{#snippet strong(x: string)}<strong>{x}</strong>{/snippet}
{#snippet strongdata(x: string)}<strong translate="no">{x}</strong>{/snippet}
{#snippet mono(x: string)}<code class="mono" translate="no">{x}</code>{/snippet}
{#snippet monospan(x: string)}<span class="mono" translate="no">{x}</span>{/snippet}
{#snippet code(x: string)}<code translate="no">{x}</code>{/snippet}
{#snippet app(x: string)}<a href={totp?.otpauthUrl}>{x}</a>{/snippet}
{#snippet guide(x: string)}<a href="https://github.com/paimonsoror/telltaledns/blob/main/docs/running/users-and-sign-in.md#users-and-sign-in" target="_blank" rel="noreferrer">{x}</a>{/snippet}
{#snippet cachepage(x: string)}<a href="#/cache">{x}</a>{/snippet}
{#snippet upgradeguide(x: string)}<a href="https://github.com/paimonsoror/telltaledns/blob/main/docs/running/cluster.md#upgrading-from-the-cluster" target="_blank" rel="noreferrer">{x}</a>{/snippet}
{#snippet ctlupgrade(x: string)}<code translate="no">{x}</code>{/snippet}
{#snippet authheader()}<code translate="no">Authorization: Bearer &lt;token&gt;</code>{/snippet}
{#snippet agentname()}<code translate="no">agent:&lt;name&gt;</code>{/snippet}
{#snippet agentsoff()}<code translate="no">[agents] enabled = false</code>{/snippet}
{#snippet singleaddr()}<code translate="no">192.168.1.10/32</code>{/snippet}
{#snippet loopbackaddr()}<code translate="no">127.0.0.1/32</code>{/snippet}
{#snippet trustedproxies()}<code translate="no">trusted_proxies</code>{/snippet}
{#snippet apisection()}<code translate="no">[api]</code>{/snippet}
{#snippet adminnets()}<code translate="no">allowed_admin_networks</code>{/snippet}
{#snippet authoidc()}<code translate="no">[auth.oidc]</code>{/snippet}
{#snippet openapi()}<a href="/api/v1/openapi.json" target="_blank" rel="noreferrer" translate="no">/api/v1/openapi.json</a>{/snippet}
{#snippet probesoff()}<code translate="no">[probe] enabled = false</code>{/snippet}
{#snippet apitls()}<code translate="no">[api] tls</code>{/snippet}
{#snippet updatescheck()}<code translate="no">[updates] check = false</code>{/snippet}
{#snippet restorecmd()}<code translate="no">telltale backup restore FILE</code>{/snippet}
{#snippet createcmd()}<code translate="no">telltale backup create --include-qlog</code>{/snippet}
{#snippet metrics()}<code translate="no">/metrics</code>{/snippet}

<div class="page">
  <h1>{t('Settings')}</h1>
  <Tabs {tabs} active={tab} label={t('Settings')} />

  <TabPanel active={tab}>
  {#if tab === 'account' && session.user}
    <div class="grid-2">
      <section class="card">
        <h2>{t('Account')}<HelpButton id="account" /></h2>
        <p><strong translate="no">{session.user.username}</strong> · <span class="badge" translate="no">{session.user.role}</span></p>
        <!-- REQ: API-004 (ADR-034) — a provider account has no password or two-factor here: the provider manages them. -->
        {#if session.user.oidcProvider}
          <p class="muted" data-testid="provider-account">{t('Signs in with {provider}; its password and two-factor sign-in are managed there.', { provider: providerName(session.user.oidcProvider) })}</p>
        {:else}
        <form class="stack" onsubmit={changePassword}>
          <h3>{t('Change password')}</h3>
          <label class="field">{t('Current password')}
            <input type="password" autocomplete="current-password" required bind:value={current} />
          </label>
          <label class="field">{t('New password (at least 10 characters)')}
            <input type="password" autocomplete="new-password" minlength="10" required bind:value={next} />
          </label>
          <ErrorNote error={pwError} />
          {#if pwMsg}<div class="notice ok">{pwMsg}</div>{/if}
          <div><button class="primary" type="submit" disabled={busy.password.on}>{busy.password.on ? t('Saving…') : t('Change password')}</button></div>
        </form>
        {/if}
      </section>

      {#if !session.user.oidcProvider}
      <section class="card stack-card">
        <h2>{t('Two-factor sign-in')}<HelpButton id="two-factor" /></h2>
        <ErrorNote error={totpError} />
        {#if recovery.length}
          <div class="notice warn">
            <T ctx="settings" msg={"<strong>Save these recovery codes now.</strong> Each works once if you lose your phone; they won't be shown again."} {strong} />
            <ul class="codes mono" translate="no">{#each recovery as c (c)}<li>{c}</li>{/each}</ul>
            <div class="foot"><button onclick={() => copied.codes.copy(recovery.join('\n'))}>{copied.codes.on ? t('Copied') : t('Copy codes')}</button></div>
          </div>
        {/if}
        {#if session.user.totpEnabled}
          <p><span class="badge ok">{t('on')}</span> {t('{n} recovery codes left.', { n: session.user.recoveryCodesLeft })}</p>
          <form class="stack" onsubmit={disableTotp}>
            <label class="field">{t('Password, to turn it off')}
              <input type="password" autocomplete="current-password" required bind:value={totpPassword} />
            </label>
            <div><button class="danger" type="submit" disabled={busy.disable.on}>{busy.disable.on ? t('Saving…') : t('Turn off two-factor')}</button></div>
          </form>
        {:else if totp}
          <ol class="steps">
            <li><T ctx="settings" msg={'Add this account to an authenticator app: on a phone, <app>open it in the app</app>, or enter the key by hand:'} {app} />
              <div class="mono key" translate="no">{totp.secretBase32.replace(/(.{4})/g, '$1 ').trim()}</div>
            </li>
            <li>{t('Enter the 6-digit code it shows.')}</li>
          </ol>
          <!-- REQ: API-003 (issue #64) — in a quoted attribute Svelte reads `{6}` as an expression, so the pattern is one. -->
          <form class="row" onsubmit={enableTotp}>
            <input aria-label={t('6-digit code')} title={t('6 digits')} inputmode="numeric" autocomplete="one-time-code" maxlength="6" pattern={'[0-9]{6}'} required placeholder="123456" bind:value={totpCode} />
            <button class="primary" type="submit" disabled={busy.enable.on}>{busy.enable.on ? t('Verifying…') : t('Turn on')}</button>
            <button type="button" onclick={() => (totp = null)}>{t('Cancel')}</button>
          </form>
        {:else}
          <p class="muted">{t('Ask for a code from an authenticator app when signing in, on top of the password.')}</p>
          <div><button onclick={startTotp} disabled={busy.setup.on}>{busy.setup.on ? t('Creating…') : t('Set up two-factor sign-in')}</button></div>
        {/if}
      </section>
      {/if}

      <!-- REQ: API-012 (ADR-189) — the language of this browser's pages (shown when a language other than English is offered). -->
      <LanguageSetting />

      <!-- REQ: OBS-039 (ADR-167) — how this browser draws the mark left of a domain name. -->
      <section class="card stack-card" data-testid="icons-card">
        <h2>{t('Domain icons')}<HelpButton id="domain-icons" /></h2>
        <p class="muted">
          {t('The small mark left of a domain name in the dashboard\'s lists and the query log. It\'s drawn from what TelltaleDNS already knows, so nothing about your queries is sent to anyone. Remembered for you in this browser.')}
        </p>
        <div class="icon-row">
          <span class="icon-lbl" id="icons-style-lbl">{t('Style')}</span>
          <span class="seg small" role="group" aria-labelledby="icons-style-lbl">
            <button aria-pressed={iconPrefs.style === 'brand'} onclick={() => setIconPrefs({ style: 'brand' })}>{t('Brand and monogram')}</button>
            <button aria-pressed={iconPrefs.style === 'mono'} onclick={() => setIconPrefs({ style: 'mono' })}>{t('Monogram only')}</button>
            <button aria-pressed={iconPrefs.style === 'off'} onclick={() => setIconPrefs({ style: 'off' })}>{t('Off')}</button>
          </span>
        </div>
        <div class="icon-row">
          <span class="icon-lbl" id="icons-size-lbl">{t('Size')}</span>
          <span class="seg small" role="group" aria-labelledby="icons-size-lbl">
            <button aria-pressed={iconPrefs.size === 'default'} disabled={iconPrefs.style === 'off'} onclick={() => setIconPrefs({ size: 'default' })}>{t('Default')}</button>
            <button aria-pressed={iconPrefs.size === 'small'} disabled={iconPrefs.style === 'off'} onclick={() => setIconPrefs({ size: 'small' })}>{t('Small')}</button>
          </span>
        </div>
        <ul class="icon-preview" aria-label={t('Preview')}>
          {#each ICON_PREVIEW as n (n)}
            <li><DomainIcon name={n} /><span class="mono small" translate="no">{n}</span></li>
          {/each}
        </ul>
      </section>
      <!-- REQ: API-013 (ADR-190) — test a language pack (Advanced view, or while one is in this browser). -->
      <DevPackStub />
    </div>
  {:else if tab === 'tokens'}
    <section class="card">
      <h2>{t('API tokens')}<HelpButton id="api-tokens" /></h2>
      <p class="muted">
        <T ctx="settings" msg={'For scripts, dashboards, and AI agents: send <authheader/>. A token never has more rights than you.'} {authheader} />
      </p>
      <form class="row" onsubmit={createToken}>
        <input aria-label={t('Token name')} required placeholder={t('name, e.g. grafana')} bind:value={tokenName} />
        <select aria-label={t('Kind')} bind:value={tokenKind} onchange={() => (catalogueError = null)}>
          <option value="user">{t('a role (read, write or admin)')}</option>
          <option value="agent">{t('chosen permissions (an agent token)')}</option>
        </select>
        {#if tokenKind === 'user'}
          <!-- REQ: API-003 (ADR-279) — what the maker's role can't give is disabled, not hidden, and says why. -->
          <select aria-label={t('Scope')} bind:value={tokenScope}>
            <option value="read">{t('read (viewer)')}</option>
            <option value="write" disabled={!can('operator')}>{t('write (operator)')}{can('operator') ? '' : ` · ${needsRole('operator')}`}</option>
            <option value="admin" disabled={!can('admin')}>{t('admin')}{can('admin') ? '' : ` · ${needsRole('admin')}`}</option>
          </select>
        {/if}
        <select aria-label={t('Expires')} bind:value={tokenDays}>
          <option value="">{t('never expires')}</option>
          <option value="7">{t('7 days')}</option>
          <option value="30">{t('30 days')}</option>
          <option value="90">{t('90 days')}</option>
          <option value="365">{t('1 year')}</option>
        </select>
        <HelpButton id="token-scope" />
        <button class="primary" type="submit" disabled={busy.token.on || (tokenKind === 'agent' && (!catalogue || tokenScopes.length === 0))}>{busy.token.on ? t('Creating…') : t('Create token')}</button>
      </form>
      {#if tokenKind === 'agent'}
        <fieldset class="agent-scopes">
          <legend>{t('What this API token may do')}<HelpButton id="agent-tokens" /></legend>
          {#if catalogueError}
            <ErrorNote error={catalogueError} />
          {:else if !catalogue}
            <p class="muted small">{t('Loading…')}</p>
          {:else}
            <!-- REQ: AGT-004, API-003 (ADR-279) — the server's list, in its order, in its three groups. -->
            {#each scopeGroups as g (g)}
              {@const items = catalogue.filter((x) => x.group === g)}
              {#if items.length}
                <div class="scope-group" data-group={g}>
                  <h4>{#if g === 'read'}{t('Read')}{:else if g === 'change'}{t('Change')}{:else}{t('Wide effect')}{/if}</h4>
                  {#if g === 'wide'}<p class="muted small">{t('These can change how a whole node or cluster behaves; none is ticked for you.')}</p>{/if}
                  {#each items as x (x.id)}
                    <label class:locked={!can(x.needs)}>
                      <input type="checkbox" value={x.id} bind:group={tokenScopes} disabled={!can(x.needs)} />
                      {x.description} <code class="small" translate="no">{x.id}</code>
                      {#if !can(x.needs)}<span class="badge">{needsRole(x.needs)}</span>{/if}
                    </label>
                  {/each}
                </div>
              {/if}
            {/each}
            {#if tokenScopes.length === 0}<p class="muted small">{t('Tick at least one permission.')}</p>{/if}
            <p class="muted small">{t('Chosen permissions never open users, API tokens, passwords, backups or the audit log.')}</p>
          {/if}
          <label>{t('Only this group\'s devices and queries (optional):')}
            {#if groupNames}
              <select aria-label={t('Group')} bind:value={tokenGroup}>
                <option value="">{t('All groups')}</option>
                {#each groupNames as g (g)}<option value={g} translate="no">{g}</option>{/each}
              </select>
            {:else}
              <input aria-label={t('Group')} placeholder={t('e.g. kids')} bind:value={tokenGroup} />
            {/if}
          </label>
          <label>{t('Rate limit (requests per minute, optional):')}
            <input type="number" min="1" step="1" placeholder="120" aria-label={t('Requests per minute')} bind:value={tokenRate} />
          </label>
          <p class="muted small">
            <T ctx="settings" msg={'Agents must give a reason for every change, have a configurable rate limit (default 120 requests a minute), show as <agentname/> in the audit log, and stop at once with <agentsoff/>.'} {agentname} {agentsoff} />
          </p>
        </fieldset>
      {/if}
      <ErrorNote error={tokenError} />
      {#if newToken}
        <div class="notice ok new-token">
          <strong>{t('Copy the token now; it won\'t be shown again.')}</strong>
          <div class="row">
            <code class="token" translate="no">{newToken}</code>
            <button onclick={() => copied.token.copy(newToken)}>{copied.token.on ? t('Copied') : t('Copy')}</button>
            <button onclick={() => testInExplorer(newToken)} data-testid="test-token-in-explorer">{t('Test in explorer')}</button>
            <button class="link" onclick={() => (newToken = '')}>{t('Done')}</button>
          </div>
        </div>
      {/if}
      {#if tokens.length === 0}
        <p class="empty">{t('No tokens yet.')}</p>
      {:else}
        <div class="table-wrap">
          <table>
            <thead><tr><th>{t('Name')}</th><th>{t('Scope')}</th><th>{t('Created')}</th><th>{t('Last used')}</th><th>{t('Expires')}</th><th></th></tr></thead>
            <tbody>
              {#each tokens as tok (tok.id)}
                <tr>
                  <td><strong translate="no">{tok.name}</strong><div class="muted small mono" translate="no">tt_{tok.id}_…</div></td>
                  <td>
                    {#if tok.kind === 'agent'}
                      <span class="badge">{words.agent}</span>
                      {#if (tok.scopes ?? []).some((id) => wideScopes.has(id))}<span class="badge warn">{t('Wide effect')}</span>{/if}
                      <div class="muted small"><span translate="no">{(tok.scopes ?? []).join(', ')}</span>{tok.group ? ` ${t('· group {group}', { group: tok.group })}` : ''}{tok.ratePerMinute != null ? ` ${t('· {n}/min', { n: tok.ratePerMinute })}` : ''}</div>
                    {:else}
                      <span class="badge" translate="no">{tok.scope}</span>
                    {/if}
                  </td>
                  <td class="small">{ago(tok.createdUnixSeconds)}</td>
                  <td class="small">{ago(tok.lastUsedUnixSeconds)}</td>
                  <td class="small">{tok.expiresUnixSeconds ? dateTime(tok.expiresUnixSeconds) : words.never}</td>
                  <td class="num"><button class="danger" onclick={() => revoke(tok.id)}>{armed.is(`t${tok.id}`) ? words.reallyRevoke : words.revoke}</button></td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </section>
    <!-- REQ: API-001, API-005 — interactive OpenAPI 3.1 explorer, collapsed by default and lazy-loaded. -->
    <ApiExplorerStub
      initialToken={explorerToken}
      tokenNonce={explorerTokenNonce}
      onTokenConsumed={() => (explorerToken = '')}
    />
    <!-- REQ: AGT-009, API-002 (ADR-284) — `[agents]` policy (human admins only). -->
    <ConfigEditor kind="agents" path="agents-settings" singleton role="admin" title={t('Agent policy')} noun={t('agent settings')} help="agent-tokens" fields={agentsFields}
      summary={(d) => d.enabled === false ? t('disabled (kill switch)') : `${d.require_approval ? t('approval required') : t('no approval required')} · ${String(d.rate_per_minute ?? 120)}/min`} />
  {:else if tab === 'users' && can('admin')}
    <!-- REQ: API-004 (ADR-175) — where password sign-in is allowed, when `disable_local_login` limits it. -->
    {#if passwordLogin?.restricted}
      <section class="card" data-testid="password-sign-in">
        <h2>{t('Password sign-in')}</h2>
        {#if passwordLogin.networks.length}
          <p>{t('Password sign-in is limited to admins on these networks:')}</p>
          <ul class="nets mono" translate="no">
            <!-- Not keyed on `n`: allowed_admin_networks may repeat an entry, and Svelte throws on a duplicate key. -->
            {#each passwordLogin.networks as n}<li>{n}</li>{/each}
          </ul>
          {#if passwordLogin.coversWholeNetworks}
            <p class="small"><span class="badge warn">{t('Includes whole networks')}</span> <T ctx="settings" msg={'Anyone on these networks is still shown the sign-in form, not just the machines you name. To limit it to the machines you manage from, list each as a single address, such as <singleaddr/>.'} {singleaddr} /></p>
          {:else}
            <p class="muted small">{t('Only the machines listed are shown the sign-in form.')}</p>
            {#if passwordLogin.includesLoopback && !passwordLogin.loopbackIsTrustedProxy}
              <p class="muted small"><T ctx="settings" msg={'If a reverse proxy on this machine serves this page, add <loopbackaddr/> to <trustedproxies/> under <apisection/>. Until then everyone it serves looks like this machine and can use a password.'} {loopbackaddr} {trustedproxies} {apisection} /></p>
            {/if}
          {/if}
        {:else}
          <p>{t('Password sign-in is limited to admins on no network, so if your sign-in provider is down, nobody can sign in with a password.')}</p>
        {/if}
        <p class="muted small"><T ctx="settings" msg={'Change it with <adminnets/> under <authoidc/> in the configuration file, then restart. See <guide>Users and sign-in</guide> in the guide.'} {adminnets} {authoidc} {guide} /></p>
      </section>
    {/if}
    <section class="card">
      <h2>{t('Users')}<HelpButton id="users" /></h2>
      <ErrorNote error={userError} />
      <div class="table-wrap">
        <table>
          <thead><tr><th>{t('User')}</th><th>{t('Role')}</th><th>{t('Two-factor')}</th><th>{t('HTTP Basic')}</th><th>{t('Status')}</th><th></th></tr></thead>
          <tbody>
            {#each users as u (u.id)}
              <tr>
                <td>
                  <strong translate="no">{u.username}</strong>{#if u.id === session.user?.id} <span class="muted small">{words.you}</span>{/if}
                  {#if u.oidcProvider}<div class="muted small">{t('signs in with {provider}', { provider: u.oidcProvider })}</div>{/if}
                </td>
                <td>
                  <select aria-label={t('Role of {name}', { name: u.username })} value={u.role} onchange={(e) => patchUser(u, { role: e.currentTarget.value as S['Role'] })}>
                    <option value="viewer">{words.viewer}</option>
                    <option value="operator">{words.operator}</option>
                    <option value="admin">{words.admin}</option>
                  </select>
                  {#if u.oidcProvider}<div class="muted small">{t('set by {provider} when they sign in', { provider: u.oidcProvider })}</div>{/if}
                </td>
                <td>
                  {#if u.totpEnabled}<span class="badge ok">{words.on}</span> <button class="link small" onclick={() => patchUser(u, { resetTotp: true })}>{words.reset}</button>{:else}<span class="muted">{#if u.oidcProvider}–<span class="sr-only">{words.off}</span>{:else}{words.off}{/if}</span>{/if}
                </td>
                <!-- REQ: API-004 (ADR-034) — HTTP Basic needs a password: none for a provider account (one already on keeps its switch, to turn it off). -->
                <td>{#if u.oidcProvider && !u.allowBasicApi}<span class="muted">–<span class="sr-only">{words.off}</span></span>{:else}<input type="checkbox" role="switch" aria-label={t('HTTP Basic for {name}', { name: u.username })} checked={u.allowBasicApi} onchange={(e) => patchUser(u, { allowBasicApi: e.currentTarget.checked })} />{/if}</td>
                <td>
                  <button class="link" onclick={() => patchUser(u, { disabled: !u.disabled })}>{u.disabled ? words.disabled : words.active}</button>
                </td>
                <td class="num">
                  <button class="link" aria-expanded={tokensOf === u.id} onclick={() => showTokens(u)}>{words.tokens}</button>
                  {#if u.id !== session.user?.id}
                    <button class="danger" onclick={() => removeUser(u)}>{armed.is(`d${u.id}`) ? words.reallyDelete : words.delete}</button>
                  {/if}
                </td>
              </tr>
              {#if tokensOf === u.id}
                <tr class="user-tokens">
                  <td colspan="6">
                    {#if userTokens.length === 0}
                      <span class="muted small">{t('{name} has no API tokens.', { name: u.username })}</span>
                    {:else}
                      <table>
                        <thead><tr><th>{t('{name}\'s token', { name: u.username })}</th><th>{t('Scope')}</th><th>{t('Last used')}</th><th>{t('Expires')}</th><th></th></tr></thead>
                        <tbody>
                          {#each userTokens as tok (tok.id)}
                            <tr>
                              <td><strong translate="no">{tok.name}</strong><div class="muted small mono" translate="no">tt_{tok.id}_…</div></td>
                              <td>{#if tok.kind === 'agent'}<span class="badge">{words.userAgent}</span>{:else}<span class="badge" translate="no">{tok.scope}</span>{/if}</td>
                              <td class="small">{ago(tok.lastUsedUnixSeconds)}</td>
                              <td class="small">{tok.expiresUnixSeconds ? dateTime(tok.expiresUnixSeconds) : words.userNever}</td>
                              <td class="num"><button class="danger" onclick={() => revokeUserToken(u, tok.id)}>{armed.is(`u${tok.id}`) ? words.reallyRevoke : words.userRevoke}</button></td>
                            </tr>
                          {/each}
                        </tbody>
                      </table>
                    {/if}
                  </td>
                </tr>
              {/if}
            {/each}
          </tbody>
        </table>
      </div>
      <form class="stack add-user" onsubmit={addUser}>
        <h3>{t('Add a user')}</h3>
        <div class="row">
          <input aria-label={t('Username')} required placeholder={t('username')} autocomplete="off" bind:value={nu.username} />
          <input aria-label={t('Password')} required type="password" minlength="10" placeholder={t('password (10+ characters)')} autocomplete="new-password" bind:value={nu.password} />
          <select aria-label={t('Role')} bind:value={nu.role}>
            <option value="viewer">{t('viewer')}</option>
            <option value="operator">{t('operator')}</option>
            <option value="admin">{t('admin')}</option>
          </select>
          <label class="switch small"><input type="checkbox" role="switch" bind:checked={nu.allowBasicApi} />{t('HTTP Basic')}</label><HelpButton id="http-basic" />
          <button class="primary" type="submit" disabled={busy.user.on}>{busy.user.on ? t('Creating…') : t('Add')}</button>
        </div>
        <p class="muted small">{t('Viewers see dashboards and the query log; operators can also pause blocking and manage lists, clients, and groups; admins can do everything.')}</p>
      </form>
    </section>
    <!-- REQ: OBS-035 (T14.13) — wall displays. -->
    <WallDisplays />
  {:else if tab === 'audit' && can('admin')}
    <section class="card">
      <div class="card-head">
        <h2>{t('Audit log')}<HelpButton id="audit-log" /></h2>
        <div class="row">
          <input class="small" type="search" placeholder={t('Filter')} bind:value={auditText} aria-label={t('Filter audit log')} />
          <span class="pill-field bare">
            <select aria-label={t('Action')} bind:value={auditAction} onchange={() => loadAudit()}>
              <option value="">{t('All changes')}</option>
              <option value="user.">{t('Users')}</option>
              <option value="token.">{t('API tokens')}</option>
              <option value="auth.">{t('Sign-ins and lockouts')}</option>
              <option value="config.">{t('Configuration')}</option>
            </select>
          </span>
          <button onclick={verifyAudit} disabled={busy.verify.on}>{busy.verify.on ? t('Verifying…') : t('Verify chain')}</button>
        </div>
      </div>
      <p class="muted small">
        {t('Every change to users, passwords, two-factor sign-in, and API tokens, plus sign-ins, lockouts, and configuration reloads. Entries can\'t be edited, and each one is chained to the one before it, so tampering is detectable.')}
      </p>
      {#if verified}
        <div class="notice {verified.ok ? 'ok' : 'bad'} verify-result" role="status">
          {#if verified.ok}
            <T ctx="settings" msg={'Chain intact: {entries} entries. Head <mono>{hash}…</mono>'} params={{ entries: verified.entries, hash: verified.headHash.slice(0, 16) }} {mono} />
          {:else}
            <T ctx="settings" msg={'<strong>Chain broken at entry {seq}</strong>: the log was changed outside TelltaleDNS.'} params={{ seq: verified.firstBadSeq }} {strong} />
          {/if}
        </div>
      {/if}
      <ErrorNote error={auditError} />
      {#if audit.length === 0}
        <p class="empty">{t('No entries.')}</p>
      {:else}
        {#if auditText.trim() && auditCursor}<p class="muted small">{t('The filter covers only the entries loaded so far.')}</p>{/if}
        {#if shownAudit.length === 0}
          <p class="empty">{t('No matching entries.')}</p>
        {:else}
        <div class="table-wrap">
          <table class="audit">
            <thead><tr><th class="num">#</th><th>{t('When')}</th><th>{t('Who')}</th><th>{t('What')}</th><th>{t('Details')}</th></tr></thead>
            <tbody>
              {#each shownAudit as e (e.seq)}
                <tr>
                  <td class="num muted">{e.seq}</td>
                  <td class="small nowrap" title={e.time}>{dateTime(e.tsUnixSeconds)}</td>
                  <td translate="no">
                    {e.actor} <span class="badge">{e.actorKind}</span>
                    {#if e.remote}<div class="muted small mono">{e.remote}</div>{/if}
                  </td>
                  <td translate="no"><code>{e.action}</code><div class="small">{e.target}</div></td>
                  <td class="small">
                    <span translate="no">{summary(e)}</span>
                    {#if e.reason}<div class="muted">{t('Reason: {reason}', { reason: e.reason })}</div>{/if}
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
        {/if}
        {#if auditCursor}
          <div class="row foot"><span class="spacer"></span><button onclick={() => loadAudit(true)}>{t('Older')}</button></div>
        {/if}
      {/if}
    </section>
    {#if can('admin')}
      <!-- REQ: OBS-010, API-002 (M59, ADR-292, ADR-294) — external log shipping & SIEM sinks; an admin's card, so the check stays beside it. -->
      <LogShippingSinks />
      <section class="card">
        <ConfigEditor kind="anomaly_settings" path="anomaly-settings" layout="row" singleton role="admin" title={t('Anomaly detectors')} noun={t('anomaly detector settings')} help="anomalies" fields={anomalyFields}
          summary={(d) => [Array.isArray(d.disabled_kinds) && d.disabled_kinds.length ? t('off: {kinds}', { kinds: d.disabled_kinds.join(', ') }) : t('all on'), d.volume_floor ? t('floor {n}', { n: String(d.volume_floor) }) : ''].filter(Boolean).join(' · ')} />
      </section>
    {/if}
  {:else if tab === 'cluster' && can('admin')}
    {#if clusterView && !clusterView.enabled}
      <section class="card"><p class="empty">{t('This node runs on its own: staged rollouts need a cluster (see the Cluster page).')}</p></section>
    {:else}
      <!-- REQ: CLU-013 (T13.2) — staged rollouts: who gets a change first, and the guard. -->
      <ConfigEditor kind="rollout" path="cluster/rollout-settings" singleton role="admin" title={t('Staged rollouts')} noun={t('rollout settings')}
        fields={rolloutFields} help="rollouts" note={rolloutNote}
        summary={(d) => {
          const c = Array.isArray(d.canaries) ? (d.canaries as string[]) : [];
          return c.length
            ? tn('{n} canary entry; bake {secs} s', '{n} canary entries; bake {secs} s', c.length, { n: c.length, secs: String(d.bake_secs ?? 300) })
            : t('off: changes reach every node at once');
        }}>
        {#snippet caption()}
          {t('A change to these settings reaches every node at once (it\'s never staged itself). The Cluster page shows the version baking, the guard\'s readings, and the versions you can pin back to.')}
        {/snippet}
      </ConfigEditor>
      <!-- REQ: CLU-014, API-002 (ADR-284) — `[drill]` scheduled failover drills. -->
      <ConfigEditor kind="drill" path="drill-settings" singleton role="admin" title={t('Scheduled failover drills')} noun={t('drill settings')} fields={drillFields}
        summary={(d) => d.schedule === 'monthly' ? t('monthly at {hour}:00 ({secs} s)', { hour: String(d.hour ?? 3), secs: String(d.for_secs ?? 30) }) : t('off')} />
    {/if}
  {:else if tab === 'router'}
    <ErrorNote error={routerError} />
    {#if router}
      {#if router.platform === 'other'}
        <div class="notice warn">
          This host is not a Merlin or OpenWrt router, so there are no router controls.
        </div>
      {:else}
        <p class="muted">
          TelltaleDNS runs on {router.platform === 'merlin' ? 'ASUS Merlin' : 'OpenWrt'}. dnsmasq keeps port 53 for
          DHCP and the local names, so the LAN keeps resolving when this process is down.
        </p>
        <div class="grid-2">
          <section class="card">
            <h2>dnsmasq</h2>
            <p>
              {#if router.dnsmasqRunning}<span class="badge ok">running</span>{:else}<span class="badge bad">not running</span>{/if}
              on port <span class="mono">{router.dnsmasqPort}</span>
            </p>
            <p>
              {#if router.forwarding}
                <span class="badge ok">forwarding</span> public queries to TelltaleDNS
              {:else}
                <span class="badge">not forwarding</span> public queries to TelltaleDNS
              {/if}
            </p>
            <p class="muted">{router.dhcpLeases} DHCP leases read from the router.</p>
            <div class="row">
              <button
                class="primary"
                disabled={routerBusy !== null}
                onclick={() => routerRun('restart_dnsmasq', 'Restart dnsmasq? DNS stops for a few seconds.')}
              >
                {routerBusy === 'restart_dnsmasq' ? 'Restarting…' : 'Restart dnsmasq'}
              </button>
              {#if router.forwarding}
                <button
                  class="danger"
                  disabled={routerBusy !== null}
                  onclick={() => routerRun('disable_forwarding', 'Stop sending public queries to TelltaleDNS?')}
                >
                  Stop forwarding
                </button>
              {:else}
                <button
                  class="primary"
                  disabled={routerBusy !== null}
                  onclick={() => routerRun('enable_forwarding', 'Send dnsmasq\'s public queries to TelltaleDNS?')}
                >
                  Start forwarding
                </button>
              {/if}
            </div>
          </section>
          <section class="card">
            <h2>This router</h2>
            <dl class="sys">
              <dt>Model</dt><dd>{router.device || 'unknown'}</dd>
              <dt>Firmware</dt><dd>{router.firmware || 'unknown'}</dd>
              <dt>Uptime</dt><dd>{duration(router.uptimeSecs)}</dd>
              <dt>Load</dt><dd>{router.load1.toFixed(2)} (1 min)</dd>
              <dt>Memory</dt><dd>{bytes(router.memFreeKb * 1024)} free of {bytes(router.memTotalKb * 1024)}</dd>
              <dt>Data</dt><dd class="mono">{router.dataDir}</dd>
              <dt>Data space</dt><dd>{bytes(router.dataFreeKb * 1024)} free of {bytes(router.dataTotalKb * 1024)}</dd>
              <dt>USB</dt>
              <dd>
                {#if router.usbMount}
                  <span class="mono">{router.usbMount}</span>
                  {#if router.usbFreeKb} · {bytes(router.usbFreeKb * 1024)} free{/if}
                {:else}
                  none mounted
                {/if}
              </dd>
              <dt>Started by</dt><dd class="mono">{router.service}</dd>
            </dl>
            <div class="row">
              <button
                class="danger"
                disabled={routerBusy !== null}
                onclick={() => routerRun('restart_self', 'Restart TelltaleDNS? The dashboard reconnects in a moment.')}
              >
                {routerBusy === 'restart_self' ? 'Restarting…' : 'Restart TelltaleDNS'}
              </button>
            </div>
          </section>

          <section class="card">
            <h2>DNS protection</h2>
            {#if router.platform === 'merlin'}
              <p>
                {#if router.dnsGuard}
                  <span class="badge ok">on</span> Every client's port 53 is sent to the router, and DoT plus common DoH names are blocked.
                {:else}
                  <span class="badge">off</span> A device with its own DNS server (8.8.8.8, Private DNS, DoH) can bypass filtering.
                {/if}
              </p>
              <div class="row">
                {#if router.dnsGuard}
                  <button
                    class="danger"
                    disabled={routerBusy !== null}
                    onclick={() => routerRun('disable_dns_guard', 'Turn off DNS protection? Clients may use their own DNS again.')}
                  >
                    Turn off DNS protection
                  </button>
                {:else}
                  <button
                    class="primary"
                    disabled={routerBusy !== null}
                    onclick={() => routerRun('enable_dns_guard', 'Send every client\'s DNS to the router and block DoT/DoH?')}
                  >
                    Turn on DNS protection
                  </button>
                {/if}
              </div>
              <p class="muted small">
                Redirects UDP and TCP port 53 from the LAN to dnsmasq, refuses port 853, and
                blocks the usual DoH hostnames. The rules are re-applied at every firewall
                restart, so they survive a reboot.
              </p>
            {:else}
              <p class="muted">DNS protection is available on Merlin only for now.</p>
            {/if}
          </section>

          <section class="card">
            <h2>Internet pause</h2>
            <p class="muted small">
              Blocks all internet traffic for a group's devices at the firewall, not just DNS.
              This is what stops a TV or console that ignores DNS. It ends by itself, and a
              reboot clears it.
            </p>
            {#if router.paused.length}
              <ul>
                {#each router.paused as p (p.group)}
                  <li>
                    <strong>{p.group}</strong> until {new Date(p.untilUnixSeconds * 1000).toLocaleTimeString()}
                    <button class="link small" disabled={routerBusy !== null} onclick={() => { pauseGroupName = p.group; pauseGroup(false); }}>Resume</button>
                  </li>
                {/each}
              </ul>
            {:else}
              <p><span class="badge">off</span> No group is paused.</p>
            {/if}
            <div class="row">
              <label class="field" style="min-width: 160px;">Group
                <select bind:value={pauseGroupName}>
                  {#each routerGroups as g (g)}<option value={g}>{g}</option>{/each}
                </select>
              </label>
              <label class="field" style="max-width: 120px;">Minutes
                <input type="number" min="1" max="1440" bind:value={pauseMinutes} />
              </label>
              <button class="danger" disabled={routerBusy !== null || !pauseGroupName} onclick={() => pauseGroup(true)}>
                Pause internet
              </button>
            </div>
          </section>

          <section class="card">
            <h2>Router integration</h2>
            {#if router.platform === 'merlin'}
              <p>
                {#if router.uiInstalled}
                  <span class="badge ok">installed</span> TelltaleDNS tab in the router web UI.
                {:else}
                  <span class="badge">not installed</span> The web UI has no TelltaleDNS tab.
                {/if}
              </p>
              <div class="row">
                {#if router.uiInstalled}
                  <button
                    disabled={routerBusy !== null}
                    onclick={() => routerRun('disable_ui', 'Remove the TelltaleDNS tab from the router web UI?')}
                  >
                    Unpatch web UI
                  </button>
                {:else}
                  <button
                    class="primary"
                    disabled={routerBusy !== null}
                    onclick={() => routerRun('enable_ui', 'Add the TelltaleDNS tab to the router web UI?')}
                  >
                    Patch web UI
                  </button>
                {/if}
                <button
                  class="danger"
                  disabled={routerBusy !== null}
                  onclick={() =>
                    routerRun('reboot_router', 'Reboot the router? The whole network drops for a minute.')}
                >
                  Reboot router
                </button>
              </div>
              <p class="muted small">
                The tab re-opens this dashboard after every boot. Reboot asks dnsmasq and the mesh to
                start over, which is the reliable way out of a stuck wireless driver.
              </p>
            {:else if router.platform === 'openwrt'}
              <p>
                {#if router.serviceEnabled}
                  <span class="badge ok">enabled</span> TelltaleDNS starts at boot.
                {:else}
                  <span class="badge">disabled</span> TelltaleDNS does not start at boot.
                {/if}
              </p>
              <div class="row">
                {#if router.serviceEnabled}
                  <button
                    disabled={routerBusy !== null}
                    onclick={() => routerRun('disable_service', 'Stop starting TelltaleDNS at boot?')}
                  >
                    Disable at boot
                  </button>
                {:else}
                  <button
                    class="primary"
                    disabled={routerBusy !== null}
                    onclick={() => routerRun('enable_service', 'Start TelltaleDNS at boot?')}
                  >
                    Enable at boot
                  </button>
                {/if}
                <button
                  class="danger"
                  disabled={routerBusy !== null}
                  onclick={() => routerRun('reboot_router', 'Reboot the router? The whole network drops for a minute.')}
                >
                  Reboot router
                </button>
              </div>
            {/if}
          </section>
        </div>
        {#if routerMessage}<div class="notice ok">{routerMessage}</div>{/if}
      {/if}
    {:else if !routerError}
      <p class="muted">Reading the router…</p>
    {/if}
  {:else if tab === 'system'}
    <!-- REQ: OPS-005, API-005 (ADR-294) — one Git notice for the rows below (they do not draw their own). -->
    <GitopsNotice role="admin" />
    <div class="grid-2 sys-grid">
      <section class="card" data-testid="system-card">
        <div class="card-head">
          <h2>{t('System')}<HelpButton id="system" /></h2>
        </div>
        {#if info}
          <dl class="sys">
            <dt>{t('Node')}</dt><dd translate="no">{info.node} ({info.role})</dd>
            <dt>{t('Started')}</dt><dd>{t('{since} · up {uptime}', { since: dateTime(Date.parse(info.startedAt) / 1000), uptime: duration(info.uptimeSeconds) })}</dd>
            <!-- REQ: OBS-002 (T9.13) -->
            {#if info.starts > 1}
              <dt>{t('Restarts')}</dt><dd data-testid="restarts">{info.starts - 1}{#if info.uncleanStarts}{t('({n} after a crash or a kill)', { n: info.uncleanStarts })}{/if}</dd>
            {/if}
            <dt>{t('DNS listeners')}</dt><dd class="mono" translate="no">{info.listeners.join(', ')}</dd>
            <dt>{t('Query log')}</dt><dd>{info.queryLog ? t('on') : t('off')}</dd>
            <dt>{t('Filter snapshot')}</dt><dd>{info.filterSnapshot != null ? t('{snapshot} · {n} names', { snapshot: info.filterSnapshot, n: num(info.filterNames) }) : t('none yet · {n} names', { n: num(info.filterNames) })}</dd>
          </dl>
        {:else}
          <p class="empty">{t('Loading…')}</p>
        {/if}
        <!-- REQ: DNS-001 (ADR-236), API-005 (ADR-294) — node-local DNS listening interfaces (config-as-code + UI), a row of this card. -->
        <ConfigEditor
          kind="listen_interfaces"
          path="listen-interfaces"
          layout="row"
          singleton
          role="admin"
          title={t('Network interfaces')}
          noun={t('listening interfaces')}
          fields={listenInterfaceFields}
          note={listenInterfaceNote}
          onchanged={() => {
            api.info().then((i) => (info = i)).catch(() => {});
            void loadProbes();
          }}
          summary={(d) => {
            const list = Array.isArray(d.interfaces) ? (d.interfaces as string[]) : [];
            return list.length ? list.join(', ') : t('All interfaces');
          }}
        >
          {#snippet caption()}
            {t('Applies to this node\'s wildcard DNS listeners only (never replicated across a cluster). In config files, set interface = "..." on [[listen]].')}
          {/snippet}
        </ConfigEditor>
        <p class="muted small card-foot"><T ctx="settings" msg={'API reference: <openapi/> (OpenAPI 3.1).'} {openapi} /></p>
      </section>
      <!-- REQ: OPS-004 (ADR-046) -->
      <section class="card" data-testid="updates">
        <div class="card-head">
          <h2>{t('Version and updates')}<HelpButton id="updates" /></h2>
          {#if info && can('admin') && info.update.state !== 'off'}
            <button class="small check-btn" disabled={checking} onclick={checkNow} data-testid="check-updates"
              >{checking ? t('Checking…') : t('Check now')}</button
            >
          {/if}
        </div>
        {#if info}
          <dl class="sys">
            <dt>{t('This build')}</dt><dd><T ctx="settings" msg={'<strong>{version}</strong> · commit <code>{commit}</code> · {channel} channel'} params={{ version: info.build.version, commit: info.build.commit, channel: info.build.channel }} strong={strongdata} {code} /></dd>
            <dt>{t('Built')}</dt><dd>{t('{date} · {target} · {install} install', { date: info.build.date, target: info.build.target, install: info.build.install })}</dd>
            <dt>{t('Status')}</dt>
            <dd>
              {#if info.update.state === 'available'}
                <span class="badge warn">{t('Update available')}</span> <span translate="no">{info.update.latest}{info.update.latestDate ? ` (${info.update.latestDate})` : ''}</span>
                {#if info.update.notesUrl}<a href={info.update.notesUrl} target="_blank" rel="noreferrer">{t("What's new")}</a>{/if}
              {:else if info.update.state === 'up_to_date'}
                <span class="badge ok">{t('Up to date')}</span>
                {#if info.build.channel === 'stable' && info.update.notesUrl}<a href={info.update.notesUrl} target="_blank" rel="noreferrer">{t("What's new")}</a>{/if}
              {:else if info.update.state === 'newer'}
                {info.update.latest ? t('Newer than the published {channel} build ({version})', { channel: info.build.channel, version: info.update.latest }) : t('Newer than the published {channel} build', { channel: info.build.channel })}
              {:else if info.update.state === 'off'}
                <T ctx="settings" msg={'Not checked (<updatescheck/>)'} {updatescheck} />
              {:else}
                {info.update.error ? t('Not known yet: {error}', { error: info.update.error }) : t('Not known yet')}
              {/if}
              {#if info.update.checkedUnixSeconds}
                <div class="muted small">{t('Checked {when}', { when: ago(info.update.checkedUnixSeconds) })}</div>
              {/if}
              <ErrorNote error={checkError} />
            </dd>
          </dl>
        {:else}
          <p class="empty">{t('Loading…')}</p>
        {/if}
        <!-- REQ: OPS-004, FLT-004 (ADR-240), API-005 (ADR-294) — the update checks and the outbound proxy are rows of this card, read apart from /system/info. -->
        <ConfigEditor kind="updates" path="updates-settings" layout="row" singleton role="admin" title={t('Update checks')} noun={t('update check settings')} help="updates" fields={updatesFields}
          summary={(d) => d.check === false ? t('off') : d.index_url ? String(d.index_url) : t('daily')}
          onchanged={() => api.info().then((i) => (info = i)).catch(() => {})} />
        <ConfigEditor
          kind="outbound_proxy"
          path="outbound-proxy"
          layout="row"
          singleton
          role="admin"
          title={t('Outbound proxy')}
          noun={t('outbound proxy')}
          fields={outboundProxyFields}
          note={outboundProxyNote}
          entryReadOnly={outboundProxyReadOnly}
          summary={(d) => (d.proxy ? String(d.proxy) : t('Direct (no proxy)'))}
        >
          {#snippet caption()}
            {t('Carries update checks, URL blocklist downloads, and the sinks and sign-in providers with use_proxy, with no restart. A cluster shares it, except nodes with node_only = true. telltale self-update takes only the one in the node\'s config file. DNS queries connect directly. In files: [outbound] proxy = "...".')}
          {/snippet}
        </ConfigEditor>
        {#if info}
          <p class="small card-foot" translate="no">{info.update.how}</p>
          <!-- REQ: OPS-014 (ADR-288) — "Update now" for an administrator of a standalone native node, for the newest build on its channel;
               in a cluster the order (replicas first, the primary last) is `telltale ctl upgrade`'s, so the page only says so. -->
          {#if can('admin') && info.update.state === 'available' && info.update.latest && info.build.install === 'native'}
            {#if info.cluster == null}
              <UpdateNowStub latest={info.update.latest} />
            {:else}
              <p class="small" data-testid="update-cluster-note">
                <T ctx="settings" msg={'In a cluster, update the nodes with <ctlupgrade>telltale ctl upgrade</ctlupgrade>: replicas first, the primary last. See <upgradeguide>Upgrading from the cluster</upgradeguide>.'} {ctlupgrade} {upgradeguide} />
              </p>
            {/if}
          {/if}
        {/if}
      </section>
    </div>
    <!-- REQ: OBS-020 (ADR-107) — can clients reach each listener? -->
    <section class="card" data-testid="probes">
      <h2>{t('Listener checks')}<HelpButton id="probes" /></h2>
      {#if probes == null}
        <p class="empty">{t('Loading…')}</p>
      {:else if probes.length === 0}
        <p class="empty"><T ctx="settings" msg={'No results yet (the first round runs a few seconds after start), or probes are off (<probesoff/>).'} {probesoff} /></p>
      {:else}
        <div class="table-wrap">
          <table class="compact">
            <thead><tr>{#if probes.some((p) => p.node)}<th>{t('Node')}</th>{/if}<th>{t('Asked')}</th><th>{t('Result')}</th><th class="num">{t('Time')}</th><th>{t('Notes')}</th></tr></thead>
            <tbody>
              {#each probes as p, i (i)}
                <tr>
                  {#if probes.some((x) => x.node)}<td translate="no">{p.node ?? ''}</td>{/if}
                  <td>{#if p.proto === 'api'}<div class="web-ui">{words.webUi}</div>{/if}<span class="mono" translate="no">{p.target}</span>{#if !p.listener}<span class="muted small"> {words.extraTarget}</span>{/if}</td>
                  <td>
                    {#if p.skipped}<span class="badge">{words.skipped}</span>
                    {:else if p.ok}<span class="badge ok">{words.answers}</span>
                    {:else if p.consecutiveFailures >= 2}<span class="badge bad">{words.notAnswering}</span>
                    {:else}<span class="badge warn">{words.missedOnce}</span>{/if}
                  </td>
                  <td class="num">{p.latencyMs != null ? t('{ms} ms', { ms: p.latencyMs.toFixed(1) }) : '–'}</td>
                  <td class="small">
                    <span translate="no">{p.skipped ?? p.error ?? ''}</span>
                    {#if certText(p)}<span class:cert-soon={(p.certDaysLeft ?? 99) < 14}>{certText(p)}</span>{/if}
                    <!-- REQ: API-003 (ADR-149) — what the certificate covers, and its fingerprint to compare with the browser's. -->
                    {#if p.certNames?.length}<div class="muted" data-testid="cert-names">{t('for {names}', { names: p.certNames.join(', ') })}</div>{/if}
                    {#if p.certSha256}<div class="muted fingerprint" data-testid="cert-sha256"><T ctx="settings" msg={'SHA-256 <mono>{sha}</mono>'} params={{ sha: p.certSha256 }} mono={monospan} /></div>{/if}
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
      <p class="muted small"><T ctx="settings" msg={"Every 30 s each node asks each of its listeners a question through the listener's own protocol, the way a device would. With HTTPS on the web UI (<apitls/>), it's checked too: compare its SHA-256 fingerprint with the one your browser shows before trusting a self-signed certificate."} {apitls} /></p>
      <!-- REQ: API-002 (ADR-284), API-005 (ADR-294) — `[probe]`, a row of this card. -->
      <ConfigEditor kind="probe" path="probe-settings" layout="row" singleton role="admin" title={t('Listener probe settings')} noun={t('probe settings')} help="probes" fields={probeFields}
        summary={(d) => d.enabled === false ? t('off') : t('every {secs} s · cert warn {days} d', { secs: String(d.interval_secs ?? 30), days: String(d.cert_warn_days ?? 14) })}
        onchanged={() => void loadProbes()} />
    </section>
    <section class="card" data-testid="changes-list">
      <h2>{t('Changes')}<HelpButton id="change-markers" /></h2>
      <div class="change-filters">
        <label class="pill-field">
          {t('Kind')}
          <select bind:value={changeKind} aria-label={t('Kind of change')}>
            <option value="">{t('every kind')}</option>
            <option value="config.applied">{t('configuration applied')}</option>
            <option value="note">{t('notes')}</option>
            <option value="lists.refreshed">{t('list refreshes')}</option>
            <option value="rollout.stage">{t('rollouts')}</option>
            <option value="build.started,node.restarted">{t('builds and restarts')}</option>
            <option value="maintenance.entered,maintenance.left">{t('maintenance')}</option>
            <option value="blocking.paused,blocking.resumed">{t('pauses')}</option>
            <option value="cache.flushed">{t('cache flushes')}</option>
            <option value="upstream.breaker">{t('upstreams benched or recovered')}</option>
          </select>
        </label>
        <input class="small" type="search" placeholder={t('Filter')} bind:value={changeText} aria-label={t('Filter changes')} />
      </div>
      <ErrorNote error={changeError} />
      {#if changeList == null}
        <p class="empty">{t('Loading…')}</p>
      {:else if shownChanges.length === 0}
        <p class="empty">{changeKind || changeText ? t('No changes recorded that match in the last 90 days.') : t('No changes recorded in the last 90 days.')}</p>
      {:else}
        <div class="table-wrap">
          <table class="compact">
            <thead><tr><th>{t('When')}</th>{#if changeNodes}<th>{t('Node')}</th>{/if}<th>{t('What')}</th><th>{t('Who')}</th></tr></thead>
            <tbody>
              {#each changeRows as a, i (i)}
                {@const link = appLink(a.href)}
                <tr>
                  <td class="nowrap">{dateTime(a.tUnixMs / 1000)}</td>
                  {#if changeNodes}<td translate="no">{a.node ?? ''}</td>{/if}
                  <td translate="no">{#if link}<a href={link}>{a.summary}</a>{:else}{a.summary}{/if}</td>
                  <td class="small" translate="no">{a.actor ?? a.source ?? ''}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
        {#if shownChanges.length > CHANGE_SIZES[0]}
          <div class="change-pager" role="group" aria-label={t('Pages of changes')} data-testid="changes-pager">
            <label class="pill-field">
              {t('Per page')}
              <select bind:value={changeSize} aria-label={t('Changes per page')} data-testid="changes-size">
                {#each CHANGE_SIZES as n (n)}<option value={n}>{num(n)}</option>{/each}
              </select>
            </label>
            <button onclick={() => (changePage = changeAt - 1)} disabled={changeAt === 0} data-testid="changes-prev">{t('Previous')}</button>
            <span class="muted small" aria-live="polite" data-testid="changes-range">{t('{from}–{to} of {total}', { from: num(changeAt * changeSize + 1), to: num(changeAt * changeSize + changeRows.length), total: num(shownChanges.length) })}</span>
            <button onclick={() => (changePage = changeAt + 1)} disabled={changeAt >= changePages - 1} data-testid="changes-next">{t('Next')}</button>
          </div>
        {/if}
      {/if}
      {#if changeList?.missingNodes?.length}<p class="muted small">{t('Not answering: {nodes}.', { nodes: changeList.missingNodes.join(', ') })}</p>{/if}
      <p class="muted small">{t('The last 200 configuration versions, builds, restarts, list refreshes, rollouts, maintenance, pauses, cache flushes, upstreams benched or recovered, and notes, from every node. Each node keeps 90 days.')} {t('Shown {n} at a time by default.', { n: num(CHANGE_SIZES[0]) })}</p>
    </section>
  {:else if tab === 'queries'}
    <!-- REQ: OPS-005, API-005 (ADR-294) — one Git notice for the editors below (they do not draw their own). -->
    <GitopsNotice />
    <!-- REQ: DNS-006 (T6.15) — the cache has its own page now. -->
    <section class="card">
      <h2>{t('Cache')}</h2>
      <p class="small"><T ctx="settings" msg={"Hit rates, what's cached, settings, lookups, and flushing are on the <cachepage>Cache page</cachepage>."} {cachepage} /></p>
    </section>
    <!-- REQ: API-005 (ADR-294) — in pairs on a wide screen, one column on a phone. -->
    <div class="grid-2 pairs">
    <!-- REQ: DNS-014 (review 01 q1) — the per-client rate limit, adjustable here and in the config file. -->
    <ConfigEditor kind="ratelimit" path="ratelimit" singleton quiet title={t('Rate limit')} noun={t('rate limit')} fields={rateLimitFields}
      summary={(d) => (d.enabled === false ? t('off') : t('{queries} queries per {secs} s per client, then {action}', { queries: String(d.queries), secs: String(d.window_secs), action: String(d.action) }))}>
      {#snippet caption()}
        {t('One client is one address (IPv6: one /64). A router or proxy that forwards for a whole network looks like one client: add it to "Never limited", or raise the number. A change applies at once and every client\'s count starts over.')}
      {/snippet}
    </ConfigEditor>
    <!-- REQ: API-002 (ADR-284) — `[access]` admin-only cluster-shared settings, beside the rate limit. -->
    <ConfigEditor kind="access" path="access" singleton quiet role="admin" title={t('Allowed networks')} noun={t('access control settings')} fields={accessFields}
      summary={(d) => {
        const list = Array.isArray(d.allowed_networks) ? (d.allowed_networks as string[]) : [];
        return list.length ? tn('{n} network', '{n} networks', list.length, { n: list.length }) : t('none');
      }} />
    <!-- REQ: OBS-022 (T12.1) — names and devices kept out of the query log and analytics. -->
    <ConfigEditor kind="exclusions" quiet path="exclusions" singleton title={t('Kept out of the log')} noun={t('exclusions')} fields={exclusionFields}
      summary={(d) => {
        const n = (k: string) => (Array.isArray(d[k]) ? (d[k] as unknown[]).length : 0);
        if (n('names') + n('clients') === 0) return t('nothing excluded');
        return d.enabled === false
          ? t('off: {names} names, {devices} devices', { names: n('names'), devices: n('clients') })
          : t('{names} names, {devices} devices', { names: n('names'), devices: n('clients') });
      }}>
      {#snippet caption()}
        <T ctx="settings" msg={'Their queries are still answered and still counted in <metrics/>, but left out of the query log, the live view, the dashboard and top lists, anomalies, and exports, on every node. Queries logged before stay.'} {metrics} /><HelpButton id="exclusions" />
      {/snippet}
    </ConfigEditor>
    <!-- REQ: API-015 (T48.1) — device names from reverse DNS. -->
    <ConfigEditor kind="reverse_dns" quiet path="reverse-dns" singleton title={t('Device names from reverse DNS')} noun={t('reverse-DNS settings')} fields={reverseDnsFields}
      help="reverse-dns"
      summary={(d) => {
        const n = Array.isArray(d.networks) ? (d.networks as unknown[]).length : 0;
        if (d.enabled !== true) return t('off');
        return n === 0 ? t('on: no networks') : tn('on: {n} network', 'on: {n} networks', n, { n });
      }}>
      {#snippet caption()}
        {t('A device with no other name is named by its PTR record, a moment after it is first shown.')}<HelpButton id="reverse-dns" />
      {/snippet}
    </ConfigEditor>
    <!-- REQ: OBS-024 (T13.1) — change simulation's switches and bounds. -->
    <ConfigEditor kind="simulate" quiet path="simulate-settings" singleton title={t('Change simulation')} noun={t('simulation settings')} fields={simulateFields}
      help="simulate"
      summary={(d) =>
        d.enabled === false
          ? t('off')
          : d.plans_by_default
            ? t("on, {window} by default; agents' plans always simulate", { window: String(d.default_window ?? '24h') })
            : t("on, {window} by default; agents' plans simulate when asked", { window: String(d.default_window ?? '24h') })}>
      {#snippet caption()}
        {t('A simulation replays the query log with and without a change and shows what would have been answered differently. It never touches DNS answers and runs at background priority; at query-log privacy level 1 or above names can\'t be replayed.')}
      {/snippet}
    </ConfigEditor>
    <!-- REQ: DNS-011, DNS-019, OBS-026, API-002 (ADR-284) — `[dnssec]`, `[special]`, `[slo]`. -->
    <ConfigEditor kind="dnssec" path="dnssec" singleton quiet role="admin" title={t('DNSSEC validation')} noun={t('DNSSEC settings')} fields={dnssecFields}
      summary={(d) => (d.mode && d.mode !== 'off' ? String(d.mode) : t('off'))} />
    <ConfigEditor kind="special" quiet path="special" singleton title={t('Special names')} noun={t('special-name settings')} fields={specialFields}
      summary={(d) => [d.block_firefox_canary !== false ? t('Firefox canary') : '', d.private_ptr_nxdomain !== false ? t('private PTR') : '', d.localhost !== false ? t('localhost') : '', d.refuse_chaos !== false ? t('CHAOS') : '', d.resolver_arpa !== false ? t('resolver.arpa') : ''].filter(Boolean).join(' · ') || t('all off')} />
    <ConfigEditor kind="slo" quiet path="slo-settings" singleton title={t('Service level objectives (SLO)')} noun={t('SLO settings')} fields={sloFields}
      summary={(d) => d.enabled === false ? t('off') : t('{avail}% availability · {lat}% ≤ {ms} ms ({days} d)', { avail: String(d.availability_target ?? 99.9), lat: String(d.latency_target ?? 99), ms: String(d.latency_ms ?? 250), days: String(d.window_days ?? 30) })} />
    </div>
  {:else if tab === 'backup' && can('admin')}
    <!-- REQ: API-007 (T6.7) — moved here from the System tab. -->
    <!-- REQ: API-014 (T47.3) — the two apart, and the export and import card below the backup. -->
    <p class="muted small" data-testid="backup-explainer">
      <T ctx="settings" msg={'<strong>Backup</strong>: this whole node, with its users, tokens and history, to restore on a new machine. <strong>Export</strong>: only the settings you made by hand, to set up another install.'} {strong} />
    </p>
    <section class="card" data-testid="backup-tab">
      <h2>{t('Backup')}<HelpButton id="backup" /></h2>
      <p>
        <T ctx="settings" msg={'One file with your settings, users and API tokens, the devices and names you added here, the audit log, and statistics history. Restore it on a new machine with <restorecmd/>.'} {restorecmd} />
      </p>
      <p><a class="btn" href="/api/v1/backup" download>{t('Download a backup')}</a></p>
      <p class="muted small">
        <T ctx="settings" msg={"It holds password hashes, so keep it private. The query log isn't included; for that, run <createcmd/> on the server."} {createcmd} />
      </p>
    </section>
    <SettingsTransferStub />
    <!-- REQ: OPS-011 (ADR-156, ADR-294) — one redacted file for a bug report. -->
    <SupportPackage />
  {/if}
  </TabPanel>
</div>

<style>
  .nets {
    margin: 6px 0 10px;
    padding-left: 22px;
  }
  .icon-row {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px 14px;
    margin: 10px 0;
  }
  .icon-lbl {
    width: 3.2em;
    color: var(--muted);
  }
  .icon-preview {
    list-style: none;
    margin: 14px 0 0;
    padding: 0;
    display: grid;
    gap: 8px;
  }
  .icon-preview li {
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .change-filters,
  .change-pager {
    display: flex;
    flex-wrap: wrap;
    gap: 8px 12px;
    align-items: center;
    margin-bottom: 8px;
  }
  .change-pager {
    margin-top: 10px;
  }
  .cert-soon {
    color: var(--warn);
    font-weight: 600;
  }
  .web-ui {
    font-weight: 600;
  }
  .fingerprint .mono {
    font-size: 11px;
    overflow-wrap: anywhere;
  }
  .agent-scopes {
    display: grid;
    gap: 0.35rem;
    margin: 0.75rem 0;
    border: 1px solid var(--border, #ddd);
    border-radius: 8px;
    padding: 0.75rem 1rem;
  }
  .scope-group {
    display: grid;
    gap: 0.35rem;
  }
  .scope-group h4 {
    margin: 0.4rem 0 0;
    font-size: 0.9rem;
  }
  .scope-group p {
    margin: 0;
  }
  .scope-group label.locked {
    opacity: 0.7;
  }
  .scope-group label {
    overflow-wrap: anywhere;
  }
  .stack-card {
    display: grid;
    gap: 10px;
    align-content: start;
  }
  .codes {
    columns: 2;
    margin: 8px 0 0;
    padding-left: 18px;
  }
  .steps {
    margin: 0;
    padding-left: 18px;
    display: grid;
    gap: 6px;
  }
  .key {
    margin-top: 4px;
    font-size: 15px;
    letter-spacing: 0.04em;
    word-break: break-all;
  }
  .token {
    word-break: break-all;
    flex: 1 1 260px;
    background: var(--surface-2);
    padding: 6px 8px;
    border-radius: 6px;
  }
  .new-token {
    margin: 10px 0;
    display: grid;
    gap: 6px;
  }
  form.row {
    margin: 10px 0;
  }
  .add-user {
    margin-top: 16px;
  }
  .verify-result {
    margin: 8px 0;
  }
  .nowrap {
    white-space: nowrap;
  }
  .foot {
    margin-top: 10px;
  }
  /* REQ: API-005 (ADR-294) — Query handling: at most two columns (of at least 380 px), so a pair stays a pair on a wide screen. */
  .pairs {
    grid-template-columns: repeat(auto-fit, minmax(max(min(100%, 380px), calc((100% - var(--gap) - 1px) / 2)), 1fr));
    align-items: start;
  }
  .sys-grid .card {
    display: flex;
    flex-direction: column;
  }
  .sys-grid .card-head {
    min-height: 40px;
  }
  .check-btn {
    min-height: 28px;
    padding: 3px 10px;
  }
  .card-foot {
    margin: auto 0 0;
  }
  .sys {
    display: grid;
    grid-template-columns: max-content 1fr;
    gap: 6px 16px;
    margin: 0 0 12px;
  }
  .sys dt {
    color: var(--muted);
  }
  .sys dd {
    margin: 0;
    overflow-wrap: anywhere;
  }
</style>
