<script lang="ts" module>
  // REQ: API-002 (T7.5, ADR-069) — add, change, remove, or revert upstreams, upstream groups,
  // lists, and groups from the UI. Each change is previewed (dry run: what it does, warnings)
  // before it's applied; on a Git-managed node the result says what to add to Git.
  export type Field = {
    key: string;
    label: string;
    /** `secret`: typed, never shown back (T8.2, ADR-181: a router's key or password). */
    type: 'text' | 'number' | 'select' | 'multi' | 'lines' | 'bool' | 'secret';
    options?: string[];
    /** `select`/`multi`: the options from the draft's other values, read again as they change (UPS-013: a backup is
     *  offered only if it is not a member of the draft; ADR-292: sink formats depend on the sink type). */
    optionsFor?: (values: Record<string, unknown>) => string[];
    /** Show this field only when the draft matches (ADR-292: sink type-specific options). Hidden fields are omitted on save. */
    showIf?: (values: Record<string, unknown>) => boolean;
    /** `multi` only: an empty list is left out of the body, as for every other kind of field (UPS-013: `backup`). */
    omitEmpty?: boolean;
    /** `multi` and `lines`: when set, offers an explicit "use default / all" toggle so `null` (omitted) and `[]` (explicit empty) are distinct. */
    nullableLabel?: string;
    /** How `select`/`multi` options read (CLU-013: node IDs by their site or pod). */
    optionLabels?: Record<string, string>;
    /** The labels are names as written (FLT-019: services), not words for the browser to translate. */
    verbatimLabels?: boolean;
    placeholder?: string;
    /** The label read from the draft, where it depends on another value (Alerts: the threshold is days for one condition). */
    labelFor?: (values: Record<string, unknown>) => string;
    /** A placeholder from the draft, its name, and the entry being edited (T8.2, ADR-181: whether
     *  a router's key is saved). */
    placeholderFor?: (
      values: Record<string, unknown>,
      name: string,
      entry?: { credentials?: Record<string, string> | null },
    ) => string;
    help?: string;
    /** Only in the Advanced view. */
    advanced?: boolean;
    /** The value a new entry starts with. */
    initial?: unknown;
    /** `bool` only: the setting is on by default and the server leaves it out of an entry while it is on, so an
     *  entry that is edited shows it ticked unless the entry says otherwise (and a ticked box is not written back). */
    defaultTrue?: boolean;
    /** `lines` fields kept as text while editing and converted on Check (T9.7: schedule
     *  windows as `weekdays 21:00-07:00`). `fromText` throws to report a bad line. */
    toText?: (v: unknown) => string;
    fromText?: (s: string) => unknown;
  };

  /** REQ: API-002 — a starter preset offered in the Add drawer (e.g. suggested blocklists). */
  /** The kinds of configuration entry that only an administrator reads (REQ: API-002). */
  export const ADMIN_READ_KINDS: ReadonlySet<string> = new Set(['access', 'agents', 'updates', 'probe', 'drill', 'clients_settings', 'telemetry_sink']);

  export type PresetOption = {
    name: string;
    title: string;
    url: string;
    description: string;
    configured: boolean;
    values?: Record<string, unknown>;
  };
</script>

<script lang="ts">
  import type { Snippet } from 'svelte';
  import { api, type EntryPath, type S } from '../api';
  import { num } from '../format';
  import { can } from '../session.svelte';
  import { currentMode } from '../mode.svelte';
  import { gitops, refreshGitops } from '../gitops.svelte';
  import Drawer from './Drawer.svelte';
  import ErrorNote from './ErrorNote.svelte';
  import GitopsNotice from './GitopsNotice.svelte';
  import KeepInGit from './KeepInGit.svelte';
  import HelpButton from './HelpButton.svelte';
  import SimulationCard from './SimulationCard.svelte';
  import { tk, tr, type Msg } from '../i18n';
  import T from '../i18n/T.svelte';
  const { t, m } = tr('configEditor');

  let {
    kind,
    path,
    title,
    noun,
    fields,
    summary,
    detail,
    onchanged,
    help,
    rowAction,
    formAction,
    revision = 0,
    singleton = false,
    role,
    note,
    caption,
    status,
    omit = [],
    notice = null,
    entryNotice,
    entryReadOnly,
    extraTab,
    presets,
    presetLabel,
    presetCustomLabel,
    onopen,
    nameLabel,
    namePlaceholder,
    nameHelp,
    layout = 'card',
    quiet = false,
    keyField = 'name',
    addOnly = false,
    previewRemove = false,
    configuredLabel,
    warn,
  }: {
    kind: 'upstream' | 'upstream_group' | 'list' | 'group' | 'alert_destination' | 'alert_rule' | 'alerts_settings' | 'schedule' | 'ratelimit' | 'exclusions' | 'simulate' | 'reverse_dns' | 'rollout' | 'router' | 'listen_interfaces' | 'outbound_proxy' | 'kubernetes_map' | 'dnssec' | 'special' | 'slo' | 'upstream_check' | 'local' | 'identify' | 'zone' | 'access' | 'agents' | 'updates' | 'probe' | 'drill' | 'clients_settings' | 'filter_settings' | 'kubernetes_settings' | 'anomaly_settings' | 'telemetry_sink' | 'service';
    path: EntryPath;
    title: string;
    noun: string;
    fields: Field[];
    summary: (def: Record<string, unknown>) => string;
    /** More of an entry's row, under its summary (UPS-013: a group's backups; ADR-292: sink delivery health). */
    detail?: Snippet<[Record<string, unknown>, string]>;
    onchanged?: () => void;
    help?: string;
    /** A button on each row (T9.6: "Send test"); `run` returns what to show. */
    rowAction?: { label: string; run: (name: string) => Promise<{ ok: boolean; text: string }> };
    /** A button in the form that tries the draft before saving (T9.12: "Test it"). */
    formAction?: { label: string; run: (body: Record<string, unknown>) => Promise<{ ok: boolean; text: string }> };
    /** One entry that always exists (the rate limit): no Add, and no Remove, only Revert to the file. */
    singleton?: boolean;
    revision?: number;
    /** Who may change it (CLU-013: the rollout settings are an admin's). */
    role?: 'operator' | 'admin';
    /** A sentence about the draft, under the fields (CLU-013: who gets a change first). */
    note?: (values: Record<string, unknown>) => string;
    /** A paragraph at the bottom of the card that says what it is for (REQ: API-005: inside the card, not below it). */
    caption?: Snippet;
    /** A badge on a row from what the server says of the entry (T8.2, ADR-181: "key saved"). */
    status?: (e: S['ConfigEntry']) => { text: string; cls: string } | null;
    /** Keys of an entry the body never sends back (T8.2, ADR-181: a router's key files; the
     *  server keeps them, or replaces them with a pasted value's new file). */
    omit?: string[];
    /** A warning at the top of the form (T8.2, ADR-181: a page opened over plain HTTP). */
    notice?: string | null;
    /** A warning at the top of the form for the entry being edited, from its row (DNS-018: a zone the config file loads from a file). */
    entryNotice?: (e: S['ConfigEntry']) => string | null;
    /** When non-null for a row, disables Edit/Remove on that row (keeping rowAction enabled) and shows the note under its badge (ADR-292: file-only host-path sinks). */
    entryReadOnly?: (e: S['ConfigEntry']) => string | null;
    /** An optional second tab inside this card (e.g. Suggested lists on the Lists page). */
    extraTab?: { id: string; label: string; count?: number | null; onselect?: () => void; content: Snippet };
    /** Starter presets offered as a quick-pick selector when adding a new entry. */
    presets?: PresetOption[];
    /** Optional custom labels for the preset dropdown (defaults to the blocklist copy). */
    presetLabel?: string;
    presetCustomLabel?: string;
    /** Called when the Add drawer opens so callers can ensure presets are loaded. */
    onopen?: () => void;
    /** Optional custom label/placeholder/help for the entry's identifier field (e.g. kubernetes_map pattern). */
    nameLabel?: string;
    namePlaceholder?: string;
    nameHelp?: string;
    /** `row`: a single-entry setting drawn as one line inside the card of what it controls (REQ: API-005, ADR-294); valid only
     *  with `singleton`, and without `extraTab`, `presets` and `rowAction`. It never draws the Git notice (the page draws one). */
    layout?: 'card' | 'row';
    /** No Git notice in the body (REQ: OPS-005): the page draws one for several editors. The drawer's own warning stays. */
    quiet?: boolean;
    /** The definition's field that holds the entry's identifier (FLT-019: a service's `id`; its `name` is a field). */
    keyField?: 'name' | 'id';
    /** Add refuses an identifier that already has a definition here, which saving would replace whole (FLT-019). */
    addOnly?: boolean;
    /** Remove and Revert first show what they will do, and wait for Apply (FLT-019: domains stop being blocked). */
    previewRemove?: boolean;
    /** The first tab's name, with `extraTab`. */
    configuredLabel?: string;
    /** A warning about the draft, announced when it appears (FLT-019: a list that replaces a built-in's). */
    warn?: (values: Record<string, unknown>, name: string) => string | null;
  } = $props();
  let formOut = $state<{ ok: boolean; text: string } | null>(null);
  async function runFormAction() {
    if (!formAction || !editing) return;
    formOut = { ok: true, text: t('Testing…') };
    try {
      // REQ: API-002, FLT-004 (ADR-261) — an entry that exists is checked under its name: the
      // server puts the stored credentials in place of the `(hidden)` the editor holds.
      formOut = await formAction.run(editing.isNew ? body() : { ...body(), name: editing.name });
    } catch (err) {
      formOut = { ok: false, text: err instanceof Error ? err.message : String(err) };
    }
  }
  let actionOut = $state<{ name: string; ok: boolean; text: string } | null>(null);
  async function runAction(name: string) {
    if (!rowAction) return;
    actionOut = { name, ok: true, text: t('Sending…') };
    try {
      actionOut = { name, ...(await rowAction.run(name)) };
    } catch (err) {
      actionOut = { name, ok: false, text: err instanceof Error ? err.message : String(err) };
    }
  }

  let entries = $state<S['ConfigEntry'][]>([]);
  let error = $state<unknown>(null);
  let editing = $state<{ name: string; isNew: boolean; values: Record<string, unknown>; entry?: S['ConfigEntry'] } | null>(null);
  // Text of fields with `toText`/`fromText`, while editing.
  let texts = $state<Record<string, string>>({});
  let preview = $state<S['ConfigChange'] | null>(null);
  let result = $state<S['ConfigChange'] | null>(null);
  // REQ: CLU-005, API-002 (ADR-335) — a removal applied without a preview still shows what the answer warns about.
  let removedWarnings = $state<string[]>([]);
  let busy = $state(false);
  let formError = $state<unknown>(null);
  let activeTab = $state('configured');
  let tablist = $state<HTMLDivElement>();
  let selectedPreset = $state('');
  const roleWritable = $derived(can(role ?? 'operator'));
  // REQ: OPS-005 (ADR-048) — under cluster GitOps authority, editing in the UI is disabled to prevent drift.
  // The controls wait for the source to be read (`known`), so a Git-managed cluster never draws a button that then goes away.
  const writable = $derived(roleWritable && gitops.writable);
  const advanced = $derived(currentMode() === 'advanced');
  const shown = $derived(fields.filter((f) => (advanced || !f.advanced) && (!f.showIf || !editing || f.showIf(editing.values))));
  const pickedPreset = $derived(presets?.find((p) => p.name === selectedPreset) ?? null);

  function selectTab(id: string) {
    activeTab = id;
    if (extraTab && id === extraTab.id) extraTab.onselect?.();
  }

  function onTabKey(e: KeyboardEvent) {
    if (!extraTab) return;
    const ids = ['configured', extraTab.id];
    const i = ids.indexOf(activeTab);
    const to: Record<string, number> = {
      ArrowRight: (i + 1) % ids.length,
      ArrowLeft: (i - 1 + ids.length) % ids.length,
      Home: 0,
      End: ids.length - 1,
    };
    const j = to[e.key];
    if (j === undefined) return;
    e.preventDefault();
    selectTab(ids[j]);
    tablist?.querySelector<HTMLButtonElement>(`#tab-${kind}-${ids[j]}`)?.focus();
  }

  async function load(): Promise<boolean> {
    try {
      entries = (await api.configEntries(kind)).items;
      error = null;
      return true;
    } catch (e) {
      error = e;
      return false;
    }
  }
  // REQ: API-002 — the server leaves these kinds out of its answer for anyone below admin, so a card for one of them is not
  // drawn for an operator, and nothing is read for it.
  const hidden = $derived(ADMIN_READ_KINDS.has(kind) && !can('admin'));
  $effect(() => {
    void kind;
    void revision;
    if (!hidden) void load();
    void refreshGitops();
  });

  const badge: Record<string, [Msg, string]> = {
    file: [m('config file'), ''],
    added: [m('added here'), 'ok'],
    override: [m('overrides the file'), 'warn'],
    hidden: [m('hidden'), 'bad'],
  };
  /** REQ: API-012 — an entry's source badge: the words and the class; a source the UI doesn't know
   * as it is (the source comes from the server: read with `Object.hasOwn`). */
  const badgeOf = (source: string): [string, string] => (Object.hasOwn(badge, source) ? [tk(badge[source][0]), badge[source][1]] : [source, '']);
  /** REQ: OPS-005, API-002 (ADR-280) — what an entry that overrides the file, or hides what the file has, says under its badge: the
   * file's entry is not used while it is. One plain sentence for each, and none for the other sources ("config file", "added here"). */
  const unused: Record<string, Msg> = {
    override: m("The config file's entry is not used while this is set here; a change to it in the file has no effect until it is reverted to the file."),
    hidden: m("The config file's entry is not used while it is hidden."),
  };
  const unusedOf = (source: string): string => (Object.hasOwn(unused, source) ? tk(unused[source]) : '');

  function initialValues(): Record<string, unknown> {
    return Object.fromEntries(fields.filter((f) => f.initial !== undefined).map((f) => [f.key, f.initial]));
  }

  /** Whether an entry's definition has the field (a dotted key is looked up inside its parent). */
  function hasKey(def: Record<string, unknown>, key: string): boolean {
    if (!key.includes('.')) return key in def;
    const [parent, child] = key.split('.', 2);
    const sub = def[parent];
    return !!sub && typeof sub === 'object' && !Array.isArray(sub) && child in (sub as Record<string, unknown>);
  }

  function unpackValues(def: Record<string, unknown>, initial: Record<string, unknown>): Record<string, unknown> {
    const out: Record<string, unknown> = { ...initial, ...def };
    for (const f of fields) {
      if (f.defaultTrue && !hasKey(def, f.key)) out[f.key] = true;
      if (!f.key.includes('.')) continue;
      const [parent, child] = f.key.split('.', 2);
      const sub = def[parent];
      if (sub && typeof sub === 'object' && !Array.isArray(sub) && child in (sub as Record<string, unknown>)) {
        out[f.key] = (sub as Record<string, unknown>)[child];
      }
    }
    return out;
  }

  function resetTexts() {
    texts = Object.fromEntries(fields.filter((f) => f.toText).map((f) => [f.key, f.toText!(editing!.values[f.key])]));
  }

  function open(e?: S['ConfigEntry']) {
    preview = null;
    result = null;
    formError = null;
    formOut = null;
    selectedPreset = '';
    if (!e) onopen?.();
    const def = (e?.definition ?? {}) as Record<string, unknown>;
    const initial = e ? {} : initialValues();
    editing = { name: e?.name ?? '', isNew: !e, values: unpackValues(def, initial), entry: e };
    resetTexts();
  }

  /** Opens the Add drawer pre-filled with a draft (e.g. customizing a suggested list). */
  export function openDraft(name: string, values: Record<string, unknown>, presetName = '') {
    preview = null;
    result = null;
    formError = null;
    formOut = null;
    selectedPreset = presetName;
    onopen?.();
    editing = { name, isNew: true, values: unpackValues(values, initialValues()) };
    resetTexts();
  }

  function pickPreset(name: string) {
    selectedPreset = name;
    if (!editing || !name) return;
    const p = presets?.find((x) => x.name === name);
    if (!p) return;
    preview = null;
    formError = null;
    formOut = null;
    editing.name = p.name;
    editing.values = { ...initialValues(), ...(p.url ? { url: p.url } : {}), ...(p.values ?? {}) };
    resetTexts();
  }

  /** Edits the definition of `name`, or starts one when there is none (FLT-019: "Add domains").
   *  The entries are read again first: a definition made since the page was opened is edited, not replaced. */
  export async function openNamed(name: string) {
    if (!(await load())) return;
    const e = entries.find((x) => x.name === name && x.source !== 'hidden');
    if (e) open(e);
    else openDraft(name, {});
  }

  const taken = () =>
    addOnly && editing!.isNew && entries.some((e) => e.name === editing!.name.trim() && e.source !== 'hidden');

  // The body: the fields shown, with empty ones left out (the defaults apply); other fields of
  // an existing entry are kept as they were. Supports dotted nested keys (e.g. `recursive.ipv6`).
  function body(): Record<string, unknown> {
    const v = { ...editing!.values };
    delete v[keyField];
    for (const k of omit) delete v[k];
    for (const f of fields) {
      if (f.fromText && (!f.showIf || f.showIf(v))) v[f.key] = f.fromText(texts[f.key] ?? '');
    }
    const isEmpty = (f: Field, x: unknown) =>
      x === '' || x === null || x === undefined || (Array.isArray(x) && x.length === 0 && ((f.type !== 'multi' && !f.nullableLabel) || f.omitEmpty));
    const stored = (editing!.entry?.definition ?? {}) as Record<string, unknown>;
    for (const f of fields) {
      // A hidden type-specific field is omitted so switching types never sends stale fields.
      const hiddenField = f.showIf && !f.showIf(v);
      // A default-on setting that the entry never had and that is still on is not written (the entry stays as the server has it).
      const x = hiddenField
        ? undefined
        : f.defaultTrue && !editing!.isNew && v[f.key] === true && !hasKey(stored, f.key)
          ? undefined
          : v[f.key];
      if (f.key.includes('.')) {
        const [parent, child] = f.key.split('.', 2);
        delete v[f.key];
        const prev = v[parent];
        const sub: Record<string, unknown> = prev && typeof prev === 'object' && !Array.isArray(prev) ? { ...(prev as Record<string, unknown>) } : {};
        if (isEmpty(f, x)) delete sub[child];
        else sub[child] = x;
        if (Object.keys(sub).length > 0) v[parent] = sub;
        else delete v[parent];
      } else if (isEmpty(f, x)) {
        delete v[f.key];
      }
    }
    return v;
  }

  async function check(e: SubmitEvent) {
    e.preventDefault();
    if (!editing) return;
    formError = null;
    busy = true;
    try {
      // REQ: FLT-019 — "Add" looks at the definitions there are now; unread, nothing is offered to apply.
      if (addOnly && editing.isNew && !(await load())) {
        formError = error;
        return;
      }
      if (taken()) {
        formError = new Error(t('{id} has a definition already: edit it instead.', { id: editing.name.trim() }));
        return;
      }
      preview = await api.putEntry(path, editing.name.trim(), body(), true);
    } catch (err) {
      formError = err;
      preview = null;
    } finally {
      busy = false;
    }
  }
  async function apply() {
    if (!editing) return;
    busy = true;
    removedWarnings = [];
    try {
      result = await api.putEntry(path, editing.name.trim(), body(), false);
      preview = null;
      // T8.2 (ADR-181) — a pasted value is sent once: not kept in the page once it's saved
      // (the form can stay open to show what to keep in Git).
      for (const f of fields) if (f.type === 'secret') delete editing.values[f.key];
      await load();
      onchanged?.();
      if (!result.keepInGit) editing = null;
    } catch (err) {
      formError = err;
    } finally {
      busy = false;
    }
  }
  // REQ: FLT-019 — a removal waiting for Apply, with its dry run.
  let removing = $state<{ name: string; preview: S['ConfigChange'] } | null>(null);
  async function remove(e: S['ConfigEntry']) {
    if (!previewRemove) return removeNow(e.name);
    busy = true;
    error = null;
    formError = null;
    try {
      removing = { name: e.name, preview: await api.deleteEntry(path, e.name, true) };
    } catch (err) {
      error = err;
    } finally {
      busy = false;
    }
  }
  async function removeNow(name: string) {
    busy = true;
    error = null;
    formError = null;
    try {
      removedWarnings = [];
      result = await api.deleteEntry(path, name);
      if (!removing) removedWarnings = result.warnings;
      removing = null;
      await load();
      onchanged?.();
      if (result.keepInGit) editing = { name, isNew: false, values: {} };
    } catch (err) {
      if (removing) formError = err;
      else error = err;
    } finally {
      busy = false;
    }
  }
  // REQ: OBS-024 — kinds whose changes move decisions can be replayed over the query log.
  const replayable = $derived(['upstream', 'upstream_group', 'list', 'group', 'schedule', 'service'].includes(kind));
  async function simulateDraft(): Promise<S['Simulation'] | null | undefined> {
    if (!editing) return null;
    return (await api.putEntry(path, editing.name.trim(), body(), true, 'true')).simulation;
  }
  const lines = (v: unknown) => (Array.isArray(v) ? v.join('\n') : '');
  const toLines = (s: string) => s.split('\n').map((x) => x.trim()).filter(Boolean);
</script>

{#snippet sum(e: S['ConfigEntry'])}
  {e.definition ? summary(e.definition as Record<string, unknown>) : t('left out of the configuration')}{#if detail && e.definition}{@render detail(e.definition as Record<string, unknown>, e.name)}{/if}
{/snippet}
{#snippet flags(e: S['ConfigEntry'])}
  {@const [label, cls] = badgeOf(e.source)}
  {@const st = status?.(e)}
  {@const says = unusedOf(e.source) || (entryReadOnly?.(e) ?? '')}
  <span class="badge {cls}">{label}</span>{#if st}<span class="badge {st.cls}" data-testid="entry-status">{st.text}</span>{/if}{#if says}<p class="entry-note small muted" data-testid="entry-note">{says}</p>{/if}
{/snippet}
{#snippet actions(e: S['ConfigEntry'])}
  {@const ro = entryReadOnly?.(e) ?? ''}
  {#if roleWritable && rowAction && e.source !== 'hidden'}
    <button class="link small" onclick={() => runAction(e.name)}>{rowAction.label}</button>
  {/if}
  {#if writable && !ro}
    {#if e.source !== 'hidden'}<button class="link small" aria-describedby={layout === 'row' ? `erow-${kind}` : undefined} onclick={() => open(e)}>{t('Edit')}</button>{/if}
    {#if e.source === 'override' || e.source === 'hidden'}
      <button class="link small" disabled={busy} onclick={() => remove(e)}>{t('Revert to the file')}</button>
    {:else if !singleton}
      <button class="link small danger" disabled={busy} onclick={() => remove(e)}>{t('Remove')}</button>
    {/if}
  {/if}
{/snippet}

{#if !hidden && layout === 'row'}
<!-- REQ: API-005 (ADR-294) — a one-line setting inside the card of the thing it controls: the title (one heading, named by the
     group), the summary, the source badge, Edit. No table here: the card around it may have its own. -->
<div class="erow" role="group" aria-labelledby="erow-{kind}" data-testid="editor-{kind}">
  <h3 class="erow-title"><span id="erow-{kind}">{title}</span><HelpButton id={help ?? 'config-sources'} /></h3>
  {#each entries as e (e.name)}
    <div class="erow-line" data-testid="entry-row" data-entry={e.name}>
      <span class="small muted">{@render sum(e)}</span>
      {@render flags(e)}
      {#if writable}<span class="erow-act">{@render actions(e)}</span>{/if}
    </div>
  {/each}
  <ErrorNote {error} />
  {#if caption}<p class="muted small caption">{@render caption()}</p>{/if}
</div>
{:else if !hidden}
<section class="card" data-testid={`editor-${kind}`}>
  <div class="head">
    <h2>{title}{#if help}<HelpButton id={help} />{:else}<HelpButton id="config-sources" />{/if}</h2>
    {#if writable && !singleton}<button onclick={() => open()}>{t('Add {noun}', { noun })}</button>{/if}
  </div>
  {#if extraTab}
    <div class="seg tabs" role="tablist" aria-label={title} bind:this={tablist}>
      {#each [{ id: 'configured', label: configuredLabel ?? t('Configured'), count: entries.length }, extraTab] as tab (tab.id)}
        <button
          type="button"
          role="tab"
          id="tab-{kind}-{tab.id}"
          aria-selected={activeTab === tab.id}
          aria-controls="tabpanel-{kind}-{tab.id}"
          tabindex={activeTab === tab.id ? 0 : -1}
          data-testid="tab-{tab.id}"
          onclick={() => selectTab(tab.id)}
          onkeydown={onTabKey}
        >
          {tab.label}{#if tab.count != null}<span class="count">{num(tab.count)}</span>{/if}
        </button>
      {/each}
    </div>
  {/if}
  {#if !extraTab || activeTab === 'configured'}
    <div role={extraTab ? 'tabpanel' : undefined} id={extraTab ? `tabpanel-${kind}-configured` : undefined} aria-labelledby={extraTab ? `tab-${kind}-configured` : undefined}>
      {#if !quiet}<GitopsNotice role={role ?? 'operator'} />{/if}
      <ErrorNote {error} />
      {#if entries.length === 0}
        <p class="empty">{t('None yet.')}</p>
      {:else}
        <div class="table-wrap">
          <table class="compact">
            <tbody>
              {#each entries as e (e.name)}
                <tr data-testid="entry-row" data-entry={e.name}>
                  <td><strong translate="no">{e.name}</strong>{@render flags(e)}</td>
                  <td class="small muted">{@render sum(e)}</td>
                  {#if writable || (roleWritable && rowAction)}
                    <td class="actions">{@render actions(e)}</td>
                  {/if}
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
      {#each removedWarnings as w, i (i)}<p class="small warn-text" role="status" translate="no" data-testid="removed-warning">{w}</p>{/each}
      {#if actionOut}
        <p class="notice small {actionOut.ok ? 'ok' : 'bad'}" role="status" data-testid="row-action-result">
          <strong translate="no">{actionOut.name}</strong>: {actionOut.text}
        </p>
      {/if}
    </div>
  {:else if extraTab}
    <div role="tabpanel" id="tabpanel-{kind}-{extraTab.id}" aria-labelledby="tab-{kind}-{extraTab.id}" data-testid="tabpanel-{extraTab.id}">
      {#if addOnly}<ErrorNote {error} />{/if}
      {@render extraTab.content()}
    </div>
  {/if}
  {#if caption}<p class="muted small caption">{@render caption()}</p>{/if}
</section>
{/if}

{#snippet will(change: S['ConfigChange'])}
  <p>
    <T ctx="configEditor" msg={'<b>What this will do:</b> {impact}'} params={{ impact: change.impact || t('Changes the configuration as shown.') }}
      >{#snippet b(text: string)}<b>{text}</b>{/snippet}</T
    >
  </p>
  {#each change.warnings as w, i (i)}<p class="small warn-text">{w}</p>{/each}
{/snippet}

{#if removing}
  <Drawer title={`${noun}: ${removing.name}`} onclose={() => (removing = null)}>
    <div class="preview" data-testid="entry-preview">{@render will(removing.preview)}</div>
    <ErrorNote error={formError} />
    <div class="row">
      <button type="button" class="primary" disabled={busy} onclick={() => removeNow(removing!.name)}>{t('Apply')}</button>
    </div>
  </Drawer>
{/if}

{#if editing}
  <Drawer title={editing.isNew ? t('Add {noun}', { noun }) : `${noun}: ${editing.name}`} onclose={() => (editing = null)}>
    {#if result?.keepInGit}
      <p class="notice ok small">{result.applied ? t('Saved.') : ''}</p>
      <KeepInGit toml={result.keepInGit} />
      <button onclick={() => (editing = null)}>{t('Done')}</button>
    {:else}
      <form class="form" onsubmit={check}>
        <GitopsNotice role={role ?? 'operator'} mode="node" />
        {#if notice}<p class="notice warn small" role="note" data-testid="editor-notice">{notice}</p>{/if}
        {#if editing.entry && entryNotice}
          {@const own = entryNotice(editing.entry)}
          {#if own}<p class="notice warn small" role="note" data-testid="entry-notice">{own}</p>{/if}
        {/if}
        {#if editing.isNew && presets && presets.length > 0}
          <label>
            {presetLabel ?? t('Start from a suggested list')}
            <select
              aria-label={presetLabel ?? t('Start from a suggested list')}
              data-testid="preset-select"
              value={selectedPreset}
              onchange={(ev) => pickPreset((ev.currentTarget as HTMLSelectElement).value)}
            >
              <option value="">{presetCustomLabel ?? t('Custom list (enter details below)')}</option>
              {#each presets as p (p.name)}
                <option value={p.name} disabled={p.configured}>
                  {p.title}{p.configured ? ` (${t('already configured')})` : ''}
                </option>
              {/each}
            </select>
            {#if pickedPreset}
              <span class="muted small" data-testid="preset-description">{pickedPreset.description}</span>
            {/if}
          </label>
        {/if}
        <label>
          {nameLabel ?? t('Name')}
          <input class="mono" bind:value={editing.name} required readonly={!editing.isNew} placeholder={namePlaceholder} aria-label={nameLabel ?? t('Name')} />
          {#if nameHelp}<span class="muted small">{nameHelp}</span>{/if}
        </label>
        {#each shown as f (f.key)}
          {@const label = f.labelFor?.(editing.values) ?? f.label}
          <label>
            {label}
            {#if f.type === 'select'}
              <select bind:value={editing.values[f.key]} aria-label={label}>
                <option value={undefined}>{t('(default)')}</option>
                {#each f.optionsFor?.(editing.values) ?? f.options ?? [] as o (o)}<option value={o} translate="no">{f.optionLabels?.[o] ?? o}</option>{/each}
              </select>
            {:else if f.type === 'multi'}
              <!-- Values chosen earlier that aren't offered now (a node gone) stay visible. -->
              {@const isNull = f.nullableLabel != null && editing.values[f.key] == null}
              {@const chosen = (editing.values[f.key] as string[] | undefined) ?? []}
              {#if f.nullableLabel}
                <label class="check">
                  <input
                    type="checkbox"
                    checked={isNull}
                    onchange={(ev) => (editing!.values[f.key] = (ev.currentTarget as HTMLInputElement).checked ? null : [])}
                  />{f.nullableLabel}
                </label>
              {/if}
              {#if !isNull}
                <span class="multi" role="group" aria-label={label}>
                  {#each [...new Set([...(f.optionsFor?.(editing.values) ?? f.options ?? []), ...chosen])] as o (o)}
                    {@const arr = (editing.values[f.key] as string[] | undefined) ?? []}
                    <label class="check" translate={f.optionLabels && !f.verbatimLabels ? undefined : 'no'}
                      ><input
                        type="checkbox"
                        checked={arr.includes(o)}
                        onchange={(ev) =>
                          (editing!.values[f.key] = (ev.currentTarget as HTMLInputElement).checked
                            ? [...arr, o]
                            : arr.filter((x) => x !== o))}
                      />{f.optionLabels?.[o] ?? o}</label
                    >
                  {/each}
                </span>
              {/if}
            {:else if f.type === 'lines' && f.fromText}
              <textarea
                rows="4"
                class="mono"
                placeholder={f.placeholder}
                aria-label={label}
                bind:value={texts[f.key]}
              ></textarea>
            {:else if f.type === 'lines'}
              <!-- REQ: FLT-020 — "use the default" (omitted) and an empty list are two answers. -->
              {#if f.nullableLabel}
                <label class="check">
                  <input
                    type="checkbox"
                    checked={editing.values[f.key] == null}
                    onchange={(ev) => (editing!.values[f.key] = (ev.currentTarget as HTMLInputElement).checked ? null : [])}
                  />{f.nullableLabel}
                </label>
              {/if}
              {#if !f.nullableLabel || editing.values[f.key] != null}
                <textarea
                  rows="4"
                  class="mono"
                  placeholder={f.placeholder}
                  aria-label={label}
                  value={lines(editing.values[f.key])}
                  oninput={(ev) => (editing!.values[f.key] = toLines((ev.currentTarget as HTMLTextAreaElement).value))}
                ></textarea>
              {/if}
            {:else if f.type === 'bool'}
              <input type="checkbox" role="switch" bind:checked={editing.values[f.key] as boolean} aria-label={label} />
            {:else if f.type === 'number'}
              <!-- step="any": thresholds such as 0.5 % are allowed. -->
              <input type="number" step="any" bind:value={editing.values[f.key]} placeholder={f.placeholder} aria-label={label} />
            {:else if f.type === 'secret'}
              <!-- T8.2 (ADR-181): sent once, saved to a file by the server, never read back. -->
              <input
                type="password"
                autocomplete="new-password"
                class="mono"
                bind:value={editing.values[f.key]}
                placeholder={f.placeholderFor?.(editing.values, editing.name, editing.entry) ?? f.placeholder}
                aria-label={label}
              />
            {:else}
              <input
                class="mono"
                bind:value={editing.values[f.key]}
                placeholder={f.placeholderFor?.(editing.values, editing.name, editing.entry) ?? f.placeholder}
                aria-label={label}
              />
            {/if}
            {#if f.help}<span class="muted small">{f.help}</span>{/if}
          </label>
        {/each}
        {#if note}<p class="small" data-testid="editor-note">{note(editing.values)}</p>{/if}
        {#if warn}
          {@const said = warn(editing.values, editing.name.trim())}
          {#if said}<p class="notice warn small" role="alert" data-testid="editor-warning">{said}</p>{/if}
        {/if}
        <ErrorNote error={formError} />
        {#if preview}
          <div class="preview" data-testid="entry-preview">
            {@render will(preview)}
            {#if replayable}<SimulationCard run={simulateDraft} />{/if}
          </div>
          <div class="row">
            <button type="button" class="primary" disabled={busy} onclick={apply}>{t('Apply')}</button>
            <button type="button" onclick={() => (preview = null)}>{t('Change it')}</button>
          </div>
        {:else}
          <div class="row">
            <button class="primary" disabled={busy || !editing.name.trim()}>{t('Check')}</button>
            {#if formAction}<button type="button" onclick={runFormAction}>{formAction.label}</button>{/if}
          </div>
        {/if}
        {#if formOut}
          <p class="notice small {formOut.ok ? 'ok' : 'bad'}" data-testid="form-action-result" role="status">
            {formOut.text}
          </p>
        {/if}
      </form>
    {/if}
  </Drawer>
{/if}

<style>
  /* REQ: API-005 — a word no space can break (a domain or an ID in a preview, a long URL, the pseudo locale's run of
     dots) wraps: without it, that word sets the width of the card or the drawer, and at 360 px everything in it reaches
     past the window. */
  .caption,
  .erow-line,
  .form,
  .preview {
    overflow-wrap: anywhere;
  }
  .caption {
    margin: 10px 0 0;
  }
  .entry-note {
    margin: 4px 0 0;
    max-width: 36ch;
  }
  .head {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 8px;
  }
  .head h2 {
    margin: 0;
  }
  .tabs {
    margin-bottom: 12px;
  }
  .badge {
    margin-left: 8px;
  }
  /* REQ: API-005 — the row layout: the title, then one line (summary, badge, Edit); the caption under both. */
  .erow {
    display: grid;
    grid-template-columns: minmax(0, max-content) 1fr;
    align-items: center;
    gap: 4px 12px;
    border-top: 1px solid var(--border);
    padding: 10px 0;
  }
  .erow-title {
    margin: 0;
    font-size: inherit;
  }
  .erow-line {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 4px 12px;
    grid-column: 2;
  }
  .erow .badge {
    margin: 0;
  }
  .erow .entry-note {
    order: 1;
    flex-basis: 100%;
    max-width: none;
  }
  .erow > :global(.notice) {
    grid-column: 1 / -1;
  }
  .erow-act {
    margin-inline-start: auto;
  }
  .erow .caption {
    grid-column: 1 / -1;
    margin: 0;
  }
  @media (max-width: 480px) {
    .erow {
      grid-template-columns: 1fr;
    }
    .erow-line {
      grid-column: 1;
    }
  }
  .actions {
    text-align: right;
    white-space: nowrap;
  }
  .actions button + button {
    margin-left: 10px;
  }
  .form {
    display: grid;
    gap: 12px;
  }
  .form label {
    display: grid;
    gap: 4px;
  }
  .multi {
    display: flex;
    flex-wrap: wrap;
    gap: 6px 14px;
  }
  .check {
    display: inline-flex !important;
    align-items: center;
    gap: 6px;
  }
  .preview {
    border: 1px dashed var(--border);
    border-radius: 8px;
    padding: 10px 12px;
  }
  .preview p {
    margin: 0 0 4px;
  }
  .warn-text {
    color: var(--warn-strong, var(--warn));
  }
  .row {
    display: flex;
    gap: 8px;
  }
  .danger {
    color: var(--bad);
  }
</style>
