<script lang="ts">
  // REQ: UPS-004 (ADR-281, ADR-036) — the "Suggested upstreams" tab of the Upstream servers card:
  // ready-made installer setups at the top (2-column cards), progressive individual providers
  // directory below (filterable by filtering/encryption, collapsed in Simple / open in Advanced),
  // previewed against what is stored and saved via the existing change routes with `If-Match`.
  import { api, ApiError, type S } from '../api';
  import { num } from '../format';
  import { currentMode } from '../mode.svelte';
  import { can } from '../session.svelte';
  import { gitops, syncGitopsFromCluster } from '../gitops.svelte';
  import { GROUP, groupOf, groupPlan, rowsFor, upstreamBody, type GroupMode } from '../upstreamPresets';
  import Drawer from './Drawer.svelte';
  import ErrorNote from './ErrorNote.svelte';
  import GitopsNotice from './GitopsNotice.svelte';
  import HelpButton from './HelpButton.svelte';
  import KeepInGit from './KeepInGit.svelte';
  import { tr } from '../i18n';
  const { t, tn } = tr('upstreamPresets');

  // `onown`: the form for a server of the person's own; `onsaved`: something was stored (the page reads its lists again).
  let { onown, onsaved }: { onown: () => void; onsaved: () => void } = $props();

  // What is offered: one choice of the installer (`strategy` is its group strategy), or one provider (`strategy` null: it has a protocol to pick).
  type Offer = { title: string; strategy: string | null; choices: S['UpstreamPresetProtocol'][] };
  type FilterKind = 'all' | 'none' | 'malware' | 'ads' | 'family';
  const ofSet = (s: S['UpstreamPresetSet']): Offer => ({ title: s.title, strategy: s.strategy, choices: [{ protocol: '', entries: s.entries }] });
  const ofProvider = (p: S['UpstreamPresetProvider']): Offer => ({ title: p.name, strategy: null, choices: p.protocols });

  let catalog = $state<S['UpstreamPresets'] | null>(null);
  let loadError = $state<unknown>(null);
  // Stored upstreams & groups read for tab-level status badges ("In default" / "Added").
  let tabStored = $state<{ upstreams: S['ConfigEntry'][]; groups: S['ConfigEntry'][] } | null>(null);
  // Add buttons are an operator's, and not under a cluster whose configuration comes from Git (as on the Lists page).
  let canAdd = $state(false);
  // An operator under such a cluster is told so (a viewer's reason is the role, not Git). False until the authority is read: no flash on other clusters.
  let fromGit = $state(false);

  const advanced = $derived(currentMode() === 'advanced');
  let userProvidersOpen = $state<boolean | null>(null);
  const providersOpen = $derived(userProvidersOpen ?? advanced);
  let filter = $state<FilterKind>('all');
  let encryptedOnly = $state(false);

  // The catalog is read when the tab opens (this component is drawn only then).
  $effect(() => {
    void load();
  });
  async function loadStored() {
    try {
      const [upstreams, groups] = await Promise.all([api.configEntries('upstream'), api.configEntries('upstream_group')]);
      tabStored = { upstreams: upstreams.items, groups: groups.items };
    } catch {
      // Best-effort for status badges; the drawer does its own authoritative read.
    }
  }
  async function load() {
    try {
      const [c] = await Promise.all([api.upstreamPresets(), loadStored()]);
      catalog = c;
      if (can('operator')) {
        const c = await api.cluster();
        syncGitopsFromCluster(c);
        const git = c.authority === 'gitops';
        canAdd = !git;
        fromGit = git;
      }
    } catch (e) {
      loadError = e;
    }
  }

  let chosen = $state<Offer | null>(null);
  let protocol = $state('');
  let choice = $state<GroupMode>('add');
  let stored = $state<{ upstreams: S['ConfigEntry'][]; groups: S['ConfigEntry'][]; version: number } | null>(null);
  let readError = $state<unknown>(null);
  let busy = $state(false);
  let saveError = $state<unknown>(null);
  // What the last save did: the upstreams stored, whether the group was, what is left, and what to keep in Git.
  let outcome = $state<{ saved: string[]; group: boolean; rest: string[]; groupLeft: boolean; failed: boolean; git: string } | null>(null);

  function choose(p: Offer) {
    chosen = p;
    stored = null;
    outcome = null;
    saveError = null;
    choice = 'add';
    protocol = p.strategy === null ? (['tls', 'https', 'udp'].find((x) => p.choices.some((c) => c.protocol === x)) ?? p.choices[0]?.protocol ?? '') : '';
    void read();
  }

  // A new choice leaves what the last save said behind: the preview is about the choice now made.
  function fresh() {
    outcome = null;
    saveError = null;
  }
  function pick(m: GroupMode) {
    choice = m;
    fresh();
  }

  // What is stored now, with the configuration version it is at: the first write is made on that version.
  async function read() {
    readError = null;
    try {
      // The version first: a change made meanwhile makes the first write a refusal, never a write on what the preview did not show.
      const version = await api.configVersion();
      const [upstreams, groups] = await Promise.all([api.configEntries('upstream'), api.configEntries('upstream_group')]);
      stored = { upstreams: upstreams.items, groups: groups.items, version };
      tabStored = { upstreams: upstreams.items, groups: groups.items };
    } catch (e) {
      readError = e;
    }
  }

  const entries = $derived(chosen?.choices.find((c) => c.protocol === protocol)?.entries ?? []);
  const rows = $derived(stored ? rowsFor(entries, stored.upstreams) : []);
  const def = $derived(stored ? groupOf(stored.groups) : undefined);
  // A group that is not there is created: "add" and "create" are one choice, named by whether the group exists.
  const mode = $derived<GroupMode>(def ? (choice === 'create' ? 'add' : choice) : choice === 'none' ? 'none' : 'create');
  const createdAs = $derived(chosen?.strategy ?? (entries.length > 1 ? 'fastest' : 'failover'));
  const plan = $derived(stored ? groupPlan(rows, mode, def, createdAs) : null);
  const toSave = $derived(rows.filter((r) => r.state !== 'there'));
  const groupSaves = $derived(mode !== 'none' && !!plan?.changed);
  const canSave = $derived(!!stored && !busy && !plan?.blocked && (toSave.length > 0 || groupSaves));
  const removed = $derived.by(() => {
    if (mode !== 'replace' || !def || !plan) return [];
    const old = Array.isArray(def.members) ? def.members.map(String) : [];
    return old.filter((m) => !plan.members.includes(m));
  });
  const saveLabel = $derived(
    mode === 'replace' ? t('Replace in {group}', { group: GROUP }) : toSave.some((r) => r.state === 'changes') ? t('Save changes') : t('Add'),
  );
  // A refusal because the configuration moved (412): the page says what was not saved and has read the preview again; the server's hint
  // (re-read the clients and retry with If-Match) speaks to a program, so only its message is shown (as the settings import does).
  const shownError = $derived(saveError instanceof ApiError && saveError.status === 412 ? new Error(saveError.message) : saveError);

  const protocolText = (p: string) => (p === 'tls' ? t('DNS over TLS') : p === 'https' ? t('DNS over HTTPS') : p === 'udp' ? t('Plain DNS (not encrypted)') : p);
  const protoShort = (p: string) => (p === 'tls' ? 'DoT' : p === 'https' ? 'DoH' : p.toUpperCase());
  const isEncrypted = (p: S['UpstreamPresetProvider']) => p.protocols.some((c) => c.protocol === 'tls' || c.protocol === 'https');
  const filterLabel = (f: FilterKind) =>
    f === 'all' ? t('All') : f === 'none' ? t('Unfiltered') : f === 'malware' ? t('Malware') : f === 'ads' ? t('Ads') : t('Family');
  const setTransport = (es: S['UpstreamPresetEntry'][]) => {
    const sc = new Set(es.map((e) => e.url.split('://')[0]?.toLowerCase()));
    if (sc.size === 1 && sc.has('tls')) return { text: t('DNS over TLS'), warn: false };
    if (sc.size === 1 && sc.has('https')) return { text: t('DNS over HTTPS'), warn: false };
    return [...sc].every((s) => s === 'udp' || s === 'tcp') ? { text: t('Plain DNS'), warn: true } : { text: t('Plain DNS + DoT'), warn: false };
  };
  const defMembers = $derived(Array.isArray(tabStored && groupOf(tabStored.groups)?.members) ? (groupOf(tabStored!.groups)!.members as unknown[]).map(String) : []);
  const setStatus = (s: S['UpstreamPresetSet']) => {
    if (!tabStored || !s.entries.length) return null;
    const r = rowsFor(s.entries, tabStored.upstreams);
    return r.every((x) => x.state === 'there') ? (r.every((x) => defMembers.includes(x.name)) ? 'default' : 'added') : null;
  };
  const providerAdded = (p: S['UpstreamPresetProvider']) =>
    !!tabStored && p.protocols.some((pr) => pr.entries.length > 0 && rowsFor(pr.entries, tabStored!.upstreams).every((x) => x.state === 'there'));
  const filteredProviders = $derived(
    (catalog?.providers ?? []).filter((p) => (filter === 'all' || p.filtering === filter) && (!encryptedOnly || isEncrypted(p))),
  );
  const filters: FilterKind[] = ['all', 'none', 'malware', 'ads', 'family'];

  const hostOf = (url: string) => {
    try {
      return new URL(url).hostname;
    } catch {
      return url;
    }
  };
  const listed = (names: string[], group: boolean) => [...names, ...(group ? [t('the group {group}', { group: GROUP })] : [])].join(', ');

  async function save() {
    if (!stored || !plan || !canSave) return;
    busy = true;
    saveError = null;
    outcome = null;
    // The choice as it is when Add is pressed: the drawer cannot be closed or changed while the save runs (and it is not looked at again after
    // an await), so the group is written for the servers that were saved, whatever the page shows meanwhile.
    const R = rows;
    const M = mode;
    const S = createdAs;
    const G = groupSaves;
    const todo = toSave;
    const names = todo.map((r) => r.name);
    const saved: string[] = [];
    const git: string[] = [];
    let group = false;
    let version = stored.version;
    let failure: unknown = null;
    let failed = false;
    try {
      for (const r of todo) {
        const c = await api.putEntry('upstreams', r.name, upstreamBody(r.entry), false, undefined, version);
        version = c.configVersion;
        saved.push(r.name);
        if (c.keepInGit) git.push(c.keepInGit);
      }
      if (G) {
        // The group as it is after the upstreams: one changed meanwhile is a refusal below (its version moved), never overwritten.
        const now = groupPlan(R, M, groupOf((await api.configEntries('upstream_group')).items), S);
        const c = await api.putEntry('upstream-groups', GROUP, now.body, false, undefined, version);
        group = true;
        if (c.keepInGit) git.push(c.keepInGit);
      }
    } catch (e) {
      failure = e;
      failed = true;
    }
    try {
      if (saved.length || group) onsaved();
      // The preview again, from what is stored now: what was saved reads "Already there", and the next try is made on the new version.
      await read();
    } finally {
      // What the save did is said once the preview shows it, and the drawer is free again from that moment.
      saveError = failure;
      outcome = failed
        ? { saved, group, rest: names.filter((n) => !saved.includes(n)), groupLeft: G && !group, failed: true, git: git.join('\n') }
        : { saved, group, rest: [], groupLeft: false, failed: false, git: git.join('\n') };
      busy = false;
    }
  }
</script>

{#snippet target(e: S['UpstreamPresetEntry'])}{e.url}{#if e.tls_server_name}<span class="muted sni">({e.tls_server_name})</span>{/if}{/snippet}

<ErrorNote error={loadError} />
{#if catalog}
  {#if fromGit}
    <p class="notice warn small git-note" role="note" data-testid="suggested-git-note">{t("This cluster's configuration comes from Git, so nothing is added from this tab. To use one of these, add it to the configuration in your Git repository.")}</p>
  {:else if gitops.nodeManaged}
    <GitopsNotice mode="node" />
  {/if}
  <div class="sec-head">
    <h3>{t('Ready-made setups')}<HelpButton id="suggested-upstreams" /></h3>
    <p class="muted small">{t('Complete combinations ready in one step — the same choices as the installer.')}</p>
  </div>
  <div class="set-grid" data-testid="suggested-sets">
    {#each catalog.sets as s (s.id)}
      {@const trn = setTransport(s.entries)}
      {@const st = setStatus(s)}
      <div class="set-card" data-testid="suggested-set">
        <div class="set-body">
          <div class="set-title">
            <strong translate="no" id="up-set-{s.id}">{s.title}</strong>
            {#if s.installerChoice === 1}<span class="badge ok">{t('Recommended')}</span>{/if}
          </div>
          <div class="badges small">
            <span class="badge" class:warn={trn.warn}>{trn.text}</span>
            <span class="muted">{tn('{n} server', '{n} servers', s.entries.length, { n: num(s.entries.length) })}</span>
          </div>
          {#if advanced}
            <code class="small muted" translate="no">{s.strategy}: {s.entries.map((e) => e.name).join(', ')}</code>
          {/if}
        </div>
        <div class="set-foot">
          {#if st === 'default'}<span class="badge ok" data-testid="suggested-set-status">{t('In default')}</span>
          {:else if st === 'added'}<span class="badge" data-testid="suggested-set-status">{t('Added')}</span>{/if}
          {#if canAdd}
            <button type="button" class="small" aria-describedby="up-set-{s.id}" onclick={() => choose(ofSet(s))}>{t('Choose')}</button>
          {/if}
        </div>
      </div>
    {/each}
  </div>

  <div class="providers-sec">
    <button
      type="button"
      class="providers-toggle"
      aria-expanded={providersOpen}
      data-testid="suggested-providers-toggle"
      onclick={() => (userProvidersOpen = !providersOpen)}
    >
      <span class="caret" aria-hidden="true">{providersOpen ? '▾' : '▸'}</span>
      <span class="toggle-text">
        <strong>{t('Individual providers ({count})', { count: num(catalog.providers.length) })}</strong>
        <span class="muted small">{t('Pick one provider and choose DoT, DoH, or plain DNS.')}</span>
      </span>
    </button>
    {#if providersOpen}
      <div class="filter-bar" data-testid="suggested-filters">
        <div class="seg small" role="group" aria-label={t('Filter providers')}>
          {#each filters as f (f)}
            <button type="button" aria-pressed={filter === f} onclick={() => (filter = f)}>{filterLabel(f)}</button>
          {/each}
        </div>
        <label class="small enc-check">
          <input type="checkbox" bind:checked={encryptedOnly} />
          {t('Encrypted only')}
        </label>
      </div>
      {#if filteredProviders.length === 0}
        <p class="muted small empty-msg">{t('No providers match these filters.')}</p>
      {:else}
        <div class="suggestions" data-testid="suggested-providers">
          {#each filteredProviders as p (p.id)}
            {@const enc = isEncrypted(p)}
            <div class="suggestion" data-testid="suggested-provider">
              <div class="suggestion-info">
                <div class="prov-head">
                  <strong translate="no" id="up-prov-{p.id}">{p.name}</strong>
                  {#if /^https?:\/\//.test(p.homepage)}<a class="small" href={p.homepage} target="_blank" rel="noopener noreferrer" translate="no">{hostOf(p.homepage)}</a>{/if}
                </div>
                <div class="badges small">
                  {#if p.filtering !== 'none'}<span class="badge">{filterLabel(p.filtering as FilterKind)}</span>{/if}
                  {#if enc}
                    <span class="badge" translate="no">{p.protocols.map((c) => protoShort(c.protocol)).join(' · ')}</span>
                  {:else}
                    <span class="badge warn">{t('Plain DNS only')}</span>
                  {/if}
                  {#if advanced && p.dnssec}<span class="badge" translate="no">DNSSEC</span>{/if}
                  {#if advanced && p.ecs}<span class="badge" translate="no">ECS</span>{/if}
                </div>
              </div>
              <div class="suggestion-actions">
                {#if providerAdded(p)}<span class="badge" data-testid="suggested-prov-status">{t('Added')}</span>{/if}
                {#if canAdd}
                  <button type="button" class="small" aria-describedby="up-prov-{p.id}" onclick={() => choose(ofProvider(p))}>{t('Choose')}</button>
                {/if}
              </div>
            </div>
          {/each}
        </div>
      {/if}
    {/if}
  </div>

  <div class="own-foot" data-testid="suggested-own">
    <span class="muted small" id="up-own">{t('Your own server, NextDNS, or Control D?')}</span>
    {#if canAdd}
      <button type="button" class="small" aria-describedby="up-own" onclick={onown}>{t('Add')}</button>
    {/if}
  </div>
{/if}

{#if chosen}
  <!-- The title of a set is the installer's English text, whatever the page's language; a save in progress is not interrupted. -->
  <Drawer title={chosen.title} titleLang={chosen.strategy === null ? undefined : 'en'} onclose={() => { if (!busy) chosen = null; }}>
    <div class="form" data-testid="suggested-drawer" aria-busy={busy}>
      {#if chosen.strategy === null}
        <fieldset class="choices" data-testid="suggested-protocol" disabled={busy}>
          <legend>{t('Protocol')}</legend>
          {#each chosen.choices as c (c.protocol)}
            <label><input type="radio" name="up-protocol" value={c.protocol} bind:group={protocol} onchange={fresh} /> {protocolText(c.protocol)}</label>
          {/each}
        </fieldset>
      {/if}
      <ErrorNote error={readError} />
      {#if stored}
        <fieldset class="choices" data-testid="suggested-group-choice" disabled={busy}>
          <legend>{t('Use them in')}</legend>
          {#if def}
            <label><input type="radio" name="up-group" checked={mode === 'add'} onchange={() => pick('add')} /> {t('Add to the members of {group}', { group: GROUP })}</label>
            <label><input type="radio" name="up-group" checked={mode === 'replace'} onchange={() => pick('replace')} /> {t('Replace the members of {group}', { group: GROUP })}</label>
          {:else}
            <label><input type="radio" name="up-group" checked={mode === 'create'} onchange={() => pick('create')} /> {t('Create the group {group}', { group: GROUP })}</label>
          {/if}
          <label><input type="radio" name="up-group" checked={mode === 'none'} onchange={() => pick('none')} /> {t('No group')}</label>
        </fieldset>
        <ul class="rows" role="list" data-testid="suggested-preview">
          {#each rows as r (r.entry.name)}
            <li data-testid="suggested-row" data-state={r.state}>
              <div>
                <strong translate="no">{r.name}</strong>
                {#if r.state === 'new'}<span class="badge ok" data-testid="suggested-chip">{t('New')}</span>
                {:else if r.state === 'there'}<span class="badge" data-testid="suggested-chip">{t('Already there')}</span>
                {:else}<span class="badge warn" data-testid="suggested-chip">{t('Changes {name}', { name: r.name })}</span>{/if}
              </div>
              <!-- A server that changes: the address it has (deleted text) and the one it gets (inserted text), which a screen reader announces as such. -->
              <code class="small address" translate="no">
                {#if r.old}<del data-testid="suggested-old">{r.old.url}{r.old.tls ? ` (${r.old.tls})` : ''}</del><span class="then" aria-hidden="true">→</span><ins>{@render target(r.entry)}</ins>{:else}{@render target(r.entry)}{/if}
              </code>
              {#if r.old?.more}<p class="small muted replaced" data-testid="suggested-replaces">{t('Its other settings, such as the timeout or the proxy, are replaced too.')}</p>{/if}
            </li>
          {/each}
        </ul>
        {#if plan && mode !== 'none'}
          <p class="small group-line" data-testid="suggested-group"><strong translate="no">{GROUP}</strong> <span class="muted" translate="no">{plan.strategy}: {plan.members.join(', ')}</span></p>
        {/if}
        {#if removed.length}
          <p class="small muted removed" data-testid="suggested-removed">{t('Removes from {group}: {names}', { group: GROUP, names: removed.join(', ') })}</p>
        {/if}
      {/if}
      <div role="status" aria-live="polite" class="status" data-testid="suggested-status">
        {#if plan?.blocked}
          <p class="notice bad small" data-testid="suggested-blocked">
            {#if plan.blocked.kind === 'fanout'}
              {t('Group {group} (parallel): members needed {need}, left {have}.', { group: GROUP, need: num(plan.blocked.need), have: num(plan.blocked.have) })}
            {:else}
              {t('A backup of the group {group} cannot also be a member: {names}.', { group: GROUP, names: plan.blocked.names.join(', ') })}
            {/if}
          </p>
        {/if}
        {#if outcome}
          <p class="notice small {outcome.failed ? 'bad' : 'ok'}" data-testid={outcome.failed ? 'suggested-partial' : 'suggested-saved'}>
            {#if outcome.saved.length || outcome.group}{t('Saved: {saved}.', { saved: listed(outcome.saved, outcome.group) })}{/if}
            {#if outcome.failed}{t('Not saved: {rest}.', { rest: listed(outcome.rest, outcome.groupLeft) })}{/if}
          </p>
        {/if}
      </div>
      <ErrorNote error={shownError} />
      {#if outcome?.git}<KeepInGit toml={outcome.git} />{/if}
      <div class="row">
        <button type="button" class="primary" disabled={!canSave} data-testid="suggested-save" onclick={save}>{saveLabel}</button>
        {#if stored && !busy && !plan?.blocked && !canSave && !outcome}
          <span class="small muted" data-testid="suggested-noop">{t('Already configured — nothing to change.')}</span>
        {/if}
      </div>
    </div>
  </Drawer>
{/if}

<style>
  .git-note, .sec-head { margin: 0 0 10px; }
  .sec-head h3 { margin: 0 0 2px; }
  .sec-head p, .group-line, .removed, .replaced { margin: 0; }
  .set-grid { display: grid; gap: 10px; grid-template-columns: repeat(auto-fit, minmax(min(100%, 290px), 1fr)); }
  .set-card { display: flex; flex-direction: column; justify-content: space-between; gap: 10px; padding: 12px 14px; border: 1px solid var(--border); border-radius: 10px; min-width: 0; }
  .set-body, .toggle-text, .suggestion-info, .suggestions, .form, .rows { display: grid; min-width: 0; }
  .set-body { gap: 6px; }
  .toggle-text { gap: 2px; }
  .suggestion-info { gap: 4px; }
  .set-title, .set-foot, .badges, .filter-bar, .prov-head, .suggestion, .suggestion-actions, .own-foot, .row, .rows li { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 10px; }
  .set-title, .prov-head, .rows li { align-items: baseline; }
  .set-foot, .suggestion, .own-foot, .rows li { justify-content: space-between; }
  .set-foot button { margin-inline-start: auto; }
  .set-body code, .address { overflow-wrap: anywhere; }
  .providers-sec, .own-foot { margin-top: 14px; padding-top: 12px; border-top: 1px solid var(--border); }
  .providers-toggle { display: flex; align-items: flex-start; gap: 8px; width: 100%; text-align: start; background: none; border: 0; padding: 4px 0; min-height: 0; }
  .providers-toggle:hover { background: none; }
  .caret { color: var(--muted); line-height: 1.4; }
  .filter-bar { margin: 10px 0 6px; }
  .filter-bar .seg { flex-wrap: wrap; border-radius: 12px; }
  .enc-check { display: inline-flex; align-items: center; gap: 6px; cursor: pointer; }
  .empty-msg { margin: 10px 0 4px; }
  .suggestion { padding: 9px 0; border-bottom: 1px solid var(--border); }
  .suggestion:last-child { border-bottom: 0; padding-bottom: 0; }
  .form { gap: 12px; }
  .choices { border: 1px solid var(--border); border-radius: 8px; padding: 6px 12px 10px; display: grid; gap: 6px; margin: 0; }
  .choices label { display: flex; align-items: baseline; gap: 8px; }
  .rows { gap: 6px; margin: 0; padding: 0; list-style: none; }
  .rows li { gap: 2px 16px; padding-block: 4px; border-bottom: 1px solid var(--border); }
  ins { text-decoration: none; }
  .replaced { flex-basis: 100%; }
  .then { margin-inline: 0.6ch; }
  .sni { margin-inline-start: 0.6ch; }
  .status p { margin: 0 0 8px; }
</style>
