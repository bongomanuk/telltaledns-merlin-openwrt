<script lang="ts">
  // REQ: API-014, API-007 (T47.3, ADR-268) — Settings → Backup & restore, below the backup: export the settings made by hand to
  // one file, and read such a file back. A chunk of its own, loaded when the tab opens (`pages/Settings.svelte`).
  // Export: the kinds as the command line has them, a browser download of the file, and what the page says of it from its
  // header (counts, what was left out and why, which values were taken out); never the file itself.
  // Import: a preview first (the dry run the API gives by default), and Apply only for a preview of exactly this file and
  // these kinds, behind a confirmation that says it cannot be undone and offers a backup; one call, with the preview's
  // version as `If-Match`; then what was added. Nothing is sent as an import without the preview having been shown.
  import { tick } from 'svelte';
  import { api, ApiError, type S } from '../api';
  import { bytes, num } from '../format';
  import { KINDS, MAX_BYTES, byDefault, readExport, shown, type Info } from '../settingsFile';
  import ErrorNote from './ErrorNote.svelte';
  import HelpButton from './HelpButton.svelte';
  import KeepInGit from './KeepInGit.svelte';
  import { gitops } from '../gitops.svelte';
  import { own, tr } from '../i18n';
  import T from '../i18n/T.svelte';
  const { t, tn } = tr('settingsTransfer');

  /** At most this many rows of one table are drawn. */
  const LIST_MAX = 100;
  /** The names of the entries to add are on show, not behind their heading, when there are this many or fewer. */
  const ADDED_OPEN = 10;

  const label: Record<string, string> = {
    upstream: t('Upstreams'),
    upstream_group: t('Upstream groups'),
    list: t('Lists'),
    service: t('Blocked services'),
    schedule: t('Schedules'),
    group: t('Groups'),
    client: t('Devices'),
    record: t('Local names'),
    forward: t('Forwarded domains'),
    rule: t('Quick rules'),
    anomaly_mute: t('Anomaly mutes'),
  };
  // A word the server or a file gives (a kind, an outcome, a reason) is looked up with `own()`: `constructor` and `__proto__` are
  // words like any other, never a member of the table's object.
  const kindName = (k: string) => own(label, k) ?? k;
  /** Why an entry is not in a file (the header's `left_out`). */
  const reasons: Record<string, string> = {
    file: t('A config file defines it, so it travels with the config files.'),
    path: t('It names a file on this machine, which never travels.'),
    expired: t('It has expired.'),
    node_only: t('It belongs to this node alone.'),
    plugin: t('It runs a program or uses a local socket: those are set in the config file only.'),
    hidden: t('It hides an entry of a config file on this node.'),
    invalid: t("It holds a value a file can't carry."),
    shadowed: t('A config file defines this name and wins, so this entry has no effect. Remove it here; it is not carried over.'),
    stale_hidden: t('It hides nothing now. Remove it here.'),
  };
  const OUTCOMES = ['add', 'unchanged', 'conflict', 'refused', 'needs_value', 'left_out'] as const;
  const outcomeName: Record<string, string> = {
    add: t('To add'),
    unchanged: t('Here already'),
    conflict: t('Conflict'),
    refused: t('Refused'),
    needs_value: t('Needs a value'),
    left_out: t('Left out'),
  };
  const outcomeClass: Record<string, string> = { add: 'ok', unchanged: '', conflict: 'warn', refused: 'bad', needs_value: 'warn', left_out: 'info' };

  const ticks = () => Object.fromEntries(KINDS.map((k) => [k, byDefault(k)])) as Record<string, boolean>;

  // ---- Export
  let exportKinds = $state(ticks());
  const asked = $derived(KINDS.filter((k) => exportKinds[k]));
  /** REQ: API-014, OPS-005 (ADR-313) — ask for what differs from the config files (to paste into one), not for a file to import. */
  let differing = $state(false);
  let exporting = $state(false);
  let exportError = $state<unknown>(null);
  let exported = $state.raw<{ label: string; kinds: string[]; info: Info | null } | null>(null);

  /** Hands text to the browser as a download. */
  function save(text: string, name: string) {
    const url = URL.createObjectURL(new Blob([text], { type: 'application/toml' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = name;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 10_000);
  }

  async function runExport() {
    exporting = true;
    exportError = null;
    exported = null;
    const kinds = [...asked];
    try {
      const r = await api.settingsExport(kinds, differing);
      const info = readExport(r.text);
      // An older node ignores `differing` and answers with the full export: what was asked for is checked in what came back,
      // before anything is saved.
      if (differing !== (info?.differing ?? false)) {
        throw new Error(t('The node answered with the full export, not the one for what differs from the config files (it may be older). Nothing was saved.'));
      }
      save(r.text, r.name);
      exported = { label: `${r.name} (${bytes(new Blob([r.text]).size)})`, kinds, info };
    } catch (e) {
      exportError = e;
    } finally {
      exporting = false;
    }
  }

  // ---- Import
  let importKinds = $state(ticks());
  const kindsKey = $derived(KINDS.filter((k) => importKinds[k]).join(','));
  let gen = 0;
  let file = $state.raw<{ label: string; text: string; csv: boolean; gen: number } | null>(null);
  let fileError = $state('');
  let busy = $state(false);
  let importError = $state<unknown>(null);
  /** A preview, and the file and kinds it was made for. */
  let previewOf = $state.raw<{ gen: number; kinds: string; result: S['SettingsImport'] } | null>(null);
  /** The answer to an apply: what was imported, or (`applied: false`) that nothing was left to add. */
  let done = $state.raw<S['SettingsImport'] | null>(null);
  let confirming = $state(false);
  let applyButton = $state<HTMLButtonElement | null>(null);
  let confirmHeading = $state<HTMLElement | null>(null);
  let doneHeading = $state<HTMLElement | null>(null);

  /** The preview on show: only a preview of exactly this file and these kinds. */
  const result = $derived(previewOf && file && previewOf.gen === file.gen && previewOf.kinds === kindsKey ? previewOf.result : null);
  const stale = $derived(previewOf !== null && result === null && file !== null && previewOf.gen === file.gen);
  const summary = $derived(result?.summary ?? {});
  const toAdd = $derived(summary.add ?? 0);
  const refused = $derived(summary.refused ?? 0);
  const canApply = $derived(result !== null && toAdd > 0 && refused === 0 && !busy && gitops.writable);
  const entries = $derived(result?.entries ?? []);
  /** Entries per kind and outcome (maps: the words are the server's). */
  const tally = $derived.by(() => {
    const by = new Map<string, Map<string, number>>();
    for (const e of entries) {
      const k = by.get(e.kind) ?? new Map<string, number>();
      k.set(e.outcome, (k.get(e.outcome) ?? 0) + 1);
      by.set(e.kind, k);
    }
    return by;
  });
  /** What needs a look: everything that is not added or already here, and anything with a warning of its own. */
  const problems = $derived(entries.filter((e) => (e.outcome !== 'add' && e.outcome !== 'unchanged') || (e.warnings?.length ?? 0) > 0));
  /** REQ: API-018 (ADR-324) — a note about a CSV's row, not one of the lines that say what would be stored. */
  const NOTE = /^rows? \d/;
  /** What stops a device or changes something first. */
  const rank = (e: S['SettingsImportEntry']) =>
    e.outcome === 'refused' ? 0 : e.outcome === 'conflict' ? 1 : e.outcome !== 'add' ? 2 : e.warnings?.some((w) => NOTE.test(w)) ? 3 : 4;
  // A CSV's preview draws every row (at most 501: the server takes 500 devices), in that order: nothing that an apply would
  // change, and no reason a device is left out, is behind a cut.
  const listed = $derived(file?.csv ? [...problems].sort((a, b) => rank(a) - rank(b)) : problems.slice(0, LIST_MAX));
  /** The names of the entries that are added, per kind. */
  const addedBy = (list: S['SettingsImportEntry'][]) => {
    const by = new Map<string, string[]>();
    for (const e of list) if (e.outcome === 'add') by.set(e.kind, [...(by.get(e.kind) ?? []), e.name]);
    return [...by];
  };

  async function choose(input: HTMLInputElement) {
    const f = input.files?.[0];
    // So that the same path chosen again (after the file was edited) is a new choice. (The "Chosen:" line is where the page
    // names the file: the box itself reads "No file chosen" again.)
    input.value = '';
    // Each choice is a generation of its own: a file that is read after a later choice was made is no longer the one chosen.
    const mine = ++gen;
    file = null;
    previewOf = null;
    done = null;
    confirming = false;
    importError = null;
    fileError = '';
    if (!f) return;
    if (f.size > MAX_BYTES) {
      fileError = t('This file is {size}: a settings file is at most 2 MiB.', { size: bytes(f.size) });
      return;
    }
    // REQ: API-018 (ADR-324) — a CSV of devices is told by its name, never by what is in it.
    const csv = /\.(csv|tsv)$/i.test(f.name);
    try {
      const text = new TextDecoder('utf-8', { fatal: true }).decode(await f.arrayBuffer());
      if (mine === gen) file = { label: `${f.name} (${bytes(f.size)})`, text, csv, gen: mine };
    } catch {
      if (mine === gen)
        fileError = csv
          ? t('This file is not UTF-8 text. Save it as CSV UTF-8 and choose it again.')
          : t('This file is not UTF-8 text, so it is not a settings file.');
    }
  }

  async function preview() {
    const f = file;
    if (!f || !kindsKey) return;
    busy = true;
    importError = null;
    done = null;
    confirming = false;
    previewOf = null;
    const kinds = kindsKey;
    try {
      previewOf = { gen: f.gen, kinds, result: await api.settingsImport(f.text, { kinds: kinds.split(','), csv: f.csv }) };
    } catch (e) {
      importError = e;
    } finally {
      busy = false;
    }
  }

  async function ask() {
    confirming = true;
    await tick();
    confirmHeading?.focus();
  }
  async function cancel() {
    confirming = false;
    await tick();
    applyButton?.focus();
  }

  async function apply() {
    const f = file;
    const p = previewOf;
    if (!f || !p || !canApply) return;
    busy = true;
    importError = null;
    try {
      done = await api.settingsImport(f.text, {
        kinds: p.kinds.split(','),
        version: p.result.configVersion,
        csv: f.csv,
        planHash: p.result.planHash,
      });
      previewOf = null;
      confirming = false;
      // The button that was pressed is gone: the answer takes the focus (not the page's body).
      await tick();
      doneHeading?.focus();
    } catch (e) {
      importError = e;
      confirming = false;
      // A busy node or no connection can be tried again with the same preview; any other answer needs a new one.
      if (!(e instanceof ApiError) || (e.status !== 503 && e.status !== 0)) previewOf = null;
    } finally {
      busy = false;
    }
  }

  /** What the page says itself about a refusal, beside the server's own message and hint. */
  function lead(e: unknown): string {
    if (!(e instanceof ApiError)) return '';
    switch (e.status) {
      case 403:
        return t('Only an operator or an administrator can do this.');
      case 409:
        return e.code === 'gitops_managed'
          ? t("This cluster's configuration comes from Git, so nothing is imported here: change the Git repository.")
          : t('Ask the primary instead: this node is a cluster replica.');
      case 412:
        // For a CSV it is also what the server saw of the addresses (`planHash`).
        return file?.csv
          ? t('What the CSV would add has changed since the preview. Preview the file again.')
          : t('The configuration changed since the preview. Preview the file again.');
      case 413:
        return t('The file is too large for the server.');
      case 422:
        return t('Nothing was imported.');
      case 500:
        return t('The entries were saved but not applied. An import cannot be undone.');
      case 503:
        return t('Try again in a few seconds.');
      default:
        return '';
    }
  }
</script>

<svelte:window
  onkeydown={(e) => {
    if (confirming && e.key === 'Escape') void cancel();
  }}
/>

{#snippet mono(x: string)}<span class="mono" translate="no">{x}</span>{/snippet}

<!-- What went wrong: the page's own sentence, then the server's message and hint. For a change since the preview (412) the
     page's sentence is all: the server's hint speaks to a program (retry with If-Match), which a person in a browser cannot. -->
{#snippet problem(e: unknown)}
  {@const said = lead(e)}
  <div data-testid="transfer-error">
    {#if e instanceof ApiError && e.status === 412}
      <ErrorNote error={new Error(said)} />
    {:else}
      {#if said}<p class="small"><strong>{said}</strong></p>{/if}
      <ErrorNote error={e} />
    {/if}
  </div>
{/snippet}

{#snippet kindBoxes(group: Record<string, boolean>, id: string)}
  {#each KINDS as k (k)}
    <label class="check">
      <input type="checkbox" checked={group[k]} onchange={(e) => (group[k] = e.currentTarget.checked)} data-testid={`${id}-${k}`} />
      <span>{kindName(k)}</span>
      <code class="mono muted small" translate="no">{k}</code>
    </label>
  {/each}
{/snippet}

<section class="card transfer" data-testid="settings-transfer" aria-labelledby="transfer-heading">
  <h2 id="transfer-heading">{t('Export and import settings')}<HelpButton id="settings-transfer" /></h2>
  <p>
    {t('Move the settings you made by hand (devices, local names, forwarded domains, quick rules, upstreams, lists, groups and schedules) to another install. It is not a backup: the file has no users, API tokens or history.')}
  </p>

  <section class="part" aria-labelledby="transfer-export">
    <h3 id="transfer-export">{t('Export')}</h3>
    <fieldset class="kinds">
      <legend class="small">{t('What to export')}</legend>
      {@render kindBoxes(exportKinds, 'export-kind')}
    </fieldset>
    <p class="muted small">{t('Anomaly mutes name particular devices, so they are in the file only when ticked.')}</p>
    <label class="check">
      <input type="checkbox" bind:checked={differing} data-testid="export-differing" />
      <span>{t('Only what differs from the config files')}</span>
    </label>
    <p class="muted small">{t('For pasting into your config file: it is not a file to import. This node never writes your config file.')}</p>
    <div class="notice warn small" data-testid="export-privacy">
      <strong>{t('Treat the file like a backup.')}</strong>
      {t("It names your devices with their MAC addresses and client IDs, your local names, addresses and notes. It holds no user names, passwords or header values, but a token that is part of an address's path, or of a DNS stamp, is in it. Keep it private and delete it when it has been used.")}
    </div>
    <div class="row">
      <button class="primary" disabled={exporting || asked.length === 0} onclick={runExport} data-testid="export-run">
        {exporting ? t('Working…') : t('Download the settings file')}
      </button>
    </div>
    {#if exportError}{@render problem(exportError)}{/if}

    {#if exported}
      <div class="result" role="status" data-testid="export-result">
        <p>
          <T ctx="settingsTransfer" msg={'Saved <mono>{label}</mono>. Look at what is in it:'} params={{ label: exported.label }} {mono} />
        </p>
        <ul class="counts">
          {#each exported.kinds as k (k)}
            <li data-testid={`export-count-${k}`}><span class="muted">{kindName(k)}</span> <b>{num(exported.info?.counts[k] ?? 0)}</b></li>
          {/each}
        </ul>
        {#if exported.info}
          {@const info = exported.info}
          {#if info.inherited}
            <p class="notice warn small">
              {t("This node was promoted from a replica: the entries it inherited from the cluster's earlier version are not in this file, and nothing names them. Export from a node that made them, or copy them by hand.")}
            </p>
          {/if}
          {#if info.differing}
            <p class="notice small" data-testid="export-differing-note">
              {t('Delete the [telltale_settings] header of the file and paste its tables into your config file. A table listed below replaces the table of the same name there: keep your own credential values of it. For a table not listed, supply them yourself. An entry that differs from your config file only in a credential is not listed (it reads as the same): change that one by hand. Review the file before you commit it to Git.')}
            </p>
            {#if info.overrides.length > 0}
              <h4>{t('Replaces a table of your config file ({n})', { n: num(info.overrides.length) })}</h4>
              <div class="table-wrap">
                <table class="compact" data-testid="export-overrides">
                  <thead><tr><th>{t('Kind')}</th><th>{t('Name')}</th><th>{t('Differs in')}</th><th>{t('Keep yours')}</th></tr></thead>
                  <tbody>
                    {#each info.overrides.slice(0, LIST_MAX) as o, i (i)}
                      {@const kept = info.removed.find((r) => r.kind === o.kind && r.name === o.name)}
                      <tr>
                        <td>{kindName(o.kind)}</td>
                        <td class="name mono" translate="no">{shown(o.name)}</td>
                        <td class="name mono small" translate="no">{o.fields.map(shown).join(', ')}</td>
                        <td class="name mono small" translate="no">{kept ? kept.fields.map(shown).join(', ') : ''}</td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              </div>
              {#if info.overrides.length > LIST_MAX}<p class="muted small">{t('{n} more are named in the header of the file.', { n: num(info.overrides.length - LIST_MAX) })}</p>{/if}
            {/if}
          {/if}
          {#if info.left.length > 0}
            <h4>{t('Left out ({n})', { n: num(info.left.length) })}</h4>
            <p class="muted small">{t('These are not in the file. The reason says why.')}</p>
            <div class="table-wrap">
              <table class="compact" data-testid="export-left-out">
                <thead><tr><th>{t('Kind')}</th><th>{t('Name')}</th><th>{t('Why')}</th></tr></thead>
                <tbody>
                  {#each info.left.slice(0, LIST_MAX) as l, i (i)}
                    <tr>
                      <td>{kindName(l.kind)}</td>
                      <td class="name mono" translate="no">{shown(l.name)}</td>
                      <td class="small">{own(reasons, l.reason) ?? shown(l.reason)}</td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>
            {#if info.left.length > LIST_MAX}<p class="muted small">{t('{n} more are named in the header of the file.', { n: num(info.left.length - LIST_MAX) })}</p>{/if}
          {/if}
          {#if info.removed.length > 0}
            <h4>{t('Credentials taken out ({n})', { n: num(info.removed.length) })}</h4>
            <p class="muted small">
              {info.differing
                ? t("These entries are in the file without the values named here (a login in an address, a query value, a header value). Keep your config file's values for a table that replaces one of yours; supply them for a new one.")
                : t('These entries are in the file without the values named here (a login in an address, a query value, a header value). After importing, put them back in the entry, in the web UI or in the config file.')}
            </p>
            <div class="table-wrap">
              <table class="compact" data-testid="export-values-removed">
                <thead><tr><th>{t('Kind')}</th><th>{t('Name')}</th><th>{t('Where')}</th></tr></thead>
                <tbody>
                  {#each info.removed.slice(0, LIST_MAX) as r, i (i)}
                    <tr>
                      <td>{kindName(r.kind)}</td>
                      <td class="name mono" translate="no">{shown(r.name)}</td>
                      <td class="name mono small" translate="no">{r.fields.map(shown).join(', ')}</td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>
            {#if info.removed.length > LIST_MAX}<p class="muted small">{t('{n} more are named in the header of the file.', { n: num(info.removed.length - LIST_MAX) })}</p>{/if}
          {/if}
        {:else}
          <p class="muted small">{t('This page could not read the header of the file. The file was saved; open it to see what was left out.')}</p>
        {/if}
      </div>
    {/if}
  </section>

  <section class="part" aria-labelledby="transfer-import">
    <h3 id="transfer-import">{t('Import')}</h3>
    <p class="muted small">
      {t('Choose a settings file made by an export. It is checked against this node first, and nothing is changed until you have read the preview and confirmed.')}
      {t('A CSV of devices (name, IP or MAC address, group) can be chosen too: it only adds new devices.')}
    </p>
    <label class="field">
      {t('Settings file')}
      <input type="file" accept=".toml,.txt,.csv,.tsv,text/plain,application/toml,text/csv" onchange={(e) => void choose(e.currentTarget)} data-testid="import-file" />
    </label>
    {#if fileError}<p class="notice bad small" role="alert" data-testid="import-file-error">{fileError}</p>{/if}
    {#if file}
      <p class="small" role="status"><T ctx="settingsTransfer" msg={'Chosen: <mono>{label}</mono>'} params={{ label: file.label }} {mono} /></p>
    {/if}
    <details data-testid="import-kinds">
      <summary>{t('Kinds to read')}</summary>
      <fieldset class="kinds">
        <legend class="small">{t('Read these kinds from the file')}</legend>
        {@render kindBoxes(importKinds, 'import-kind-box')}
      </fieldset>
      <p class="muted small">{t('Anomaly mutes name particular devices, so they are read only when ticked.')}</p>
    </details>
    <div class="row">
      <button disabled={!file || busy || kindsKey === ''} onclick={preview} data-testid="import-preview">
        {busy && !confirming ? t('Working…') : t('Preview what it would do')}
      </button>
    </div>

    {#if importError}{@render problem(importError)}{/if}
    {#if stale}
      <p class="notice small" role="status" data-testid="import-stale">{t('The kinds changed since the preview: preview the file again.')}</p>
    {/if}

    {#if result}
      <div class="result" role="status" data-testid="import-result">
        <p class="notice small">{t('Nothing was changed. This is what the import would do.')}</p>
        <ul class="counts">
          {#each OUTCOMES as o (o)}
            <li data-testid={`import-count-${o}`}><span class="muted">{outcomeName[o]}</span> <b>{num(summary[o] ?? 0)}</b></li>
          {/each}
        </ul>
        {#if (summary.not_selected ?? 0) > 0}
          <p class="muted small">
            {tn('{n} entry of a kind you did not choose was not read.', '{n} entries of kinds you did not choose were not read.', summary.not_selected ?? 0, { n: num(summary.not_selected ?? 0) })}
          </p>
        {/if}
        <div class="table-wrap">
          <table class="compact" data-testid="import-kinds-table">
            <thead>
              <tr>
                <th>{t('Kind')}</th>
                {#each OUTCOMES as o (o)}<th class="num">{outcomeName[o]}</th>{/each}
              </tr>
            </thead>
            <tbody>
              {#each result.kinds as k (k)}
                <tr data-testid={`import-kind-${k}`}>
                  <td>{kindName(k)}</td>
                  {#each OUTCOMES as o (o)}<td class="num">{num(tally.get(k)?.get(o) ?? 0)}</td>{/each}
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
        {#if problems.length > 0}
          <div class="table-wrap">
            <table class="compact" data-testid="import-problems">
              <thead><tr><th>{t('Kind')}</th><th>{t('Name')}</th><th>{t('What')}</th><th>{t('Why')}</th></tr></thead>
              <tbody>
                {#each listed as e, i (i)}
                  <tr>
                    <td>{kindName(e.kind)}</td>
                    <td class="name mono" translate="no">{e.name}</td>
                    <td><span class="badge {own(outcomeClass, e.outcome) ?? ''}">{own(outcomeName, e.outcome) ?? e.outcome}</span></td>
                    <td class="small">
                      {#if e.reason}<div>{e.reason}</div>{/if}
                      {#if e.outcome === 'needs_value' && e.fields?.length}
                        {@const fields = e.fields}
                        <div>
                          {t('Put a value in:')}
                          {#each fields as f, j (j)}<code class="mono" translate="no">{f}</code>{#if j < fields.length - 1}, {/if}{/each}
                        </div>
                      {/if}
                      {#each e.warnings ?? [] as w, j (j)}<div class="muted">{w}</div>{/each}
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
          {#if problems.length > listed.length}<p class="muted small">{t('{n} more are not shown.', { n: num(problems.length - listed.length) })}</p>{/if}
          {#if (summary.needs_value ?? 0) > 0}
            <p class="muted small">
              {t('Needs a value: a credential was taken out of the entry when the file was written, so the entry is not created. Make it in the web UI, or put the value back in the file (a query value in an address, a header value, or the login of a proxy or list address) and preview again.')}
            </p>
          {/if}
        {/if}
        {#if toAdd > 0}
          <details data-testid="import-added" open={toAdd <= ADDED_OPEN}>
            <summary>{tn('Entry to add ({n})', 'Entries to add ({n})', toAdd, { n: num(toAdd) })}</summary>
            <ul class="added">
              {#each addedBy(entries) as [k, names] (k)}
                <li><strong>{kindName(k)}</strong>: <span class="mono" translate="no">{names.join(', ')}</span></li>
              {/each}
            </ul>
          </details>
        {/if}
        {#if result.warnings.length > 0}
          <ul class="warnings small" data-testid="import-warnings">
            {#each result.warnings as w, i (i)}<li>{w}</li>{/each}
          </ul>
        {/if}
        {#if refused > 0}
          <p class="notice warn small">{t('Nothing is stored while an entry is refused: fix the file, or leave those kinds out, and preview again.')}</p>
        {:else if toAdd === 0}
          <p class="notice small">{t('Nothing to add: everything in the file is here already, or cannot be created from it.')}</p>
        {:else if !file?.csv && (result.recentQueries ?? 0) > 0}
          <!-- For a CSV the number counts queries from the devices' addresses, which this sentence does not say. -->
          <p class="muted small">
            {t('At least {n} queries in the last two hours are for names an added local name, forwarded domain or quick rule covers.', { n: num(result.recentQueries ?? 0) })}
          </p>
        {/if}
      </div>
    {/if}

    {#if gitops.locked}
      <!-- REQ: OPS-005 — the import writes configuration, which a Git-managed cluster takes from Git only. -->
      <p class="notice warn small" role="note" data-testid="import-git-note">{t("This cluster's configuration comes from Git, so nothing is imported here: change the Git repository.")}</p>
    {/if}
    <div class="row">
      <button class="primary" disabled={!canApply || confirming} onclick={ask} bind:this={applyButton} data-testid="import-apply">
        {canApply ? tn('Import {n} entry…', 'Import {n} entries…', toAdd, { n: num(toAdd) }) : t('Import…')}
      </button>
    </div>

    {#if confirming && result}
      <div class="confirm" role="group" aria-labelledby="transfer-confirm" data-testid="import-confirm">
        <h4 id="transfer-confirm" tabindex="-1" bind:this={confirmHeading}>{tn('Import {n} entry now?', 'Import {n} entries now?', toAdd, { n: num(toAdd) })}</h4>
        <p>
          {t("This can't be undone. TelltaleDNS has no undo for an import: to go back you would restore a backup, or change the entries one by one. The entries are added in one change.")}
        </p>
        <p class="row">
          <span>{t('If you may want to go back, download a backup first.')}</span>
          <a class="btn" href="/api/v1/backup" download>{t('Download a backup')}</a>
        </p>
        <div class="row">
          <button class="primary" disabled={busy} onclick={apply} data-testid="import-confirm-apply">{busy ? t('Working…') : t('Import now')}</button>
          <button disabled={busy} onclick={cancel} data-testid="import-confirm-cancel">{t('Cancel')}</button>
        </div>
      </div>
    {/if}

    {#if done?.applied}
      <div class="notice ok" role="status" data-testid="import-done">
        <h4 tabindex="-1" bind:this={doneHeading}>{tn('Imported {n} entry in one change.', 'Imported {n} entries in one change.', done.summary.add ?? 0, { n: num(done.summary.add ?? 0) })}</h4>
        <p>{t('The configuration is now at version {n}.', { n: num(done.configVersion) })}</p>
        <ul class="added">
          {#each addedBy(done.entries) as [k, names] (k)}
            <li><strong>{kindName(k)}</strong>: <span class="mono" translate="no">{names.join(', ')}</span></li>
          {/each}
        </ul>
        {#if done.warnings.length > 0}
          <ul class="warnings small">
            {#each done.warnings as w, i (i)}<li>{w}</li>{/each}
          </ul>
        {/if}
        <p class="muted small">{t('Preview the file again to check: nothing should be left to add.')}</p>
      </div>
      {#if done.keepInGit}<KeepInGit toml={done.keepInGit} />{/if}
    {:else if done}
      <!-- A 200 that stored nothing: there was nothing left to add when the import ran (a quick rule expired since the preview). -->
      <div class="notice warn" role="status" data-testid="import-nothing">
        <h4 tabindex="-1" bind:this={doneHeading}>{t('Nothing was imported.')}</h4>
        <p>{t('There was nothing left to add when the import ran: an entry may have expired since the preview. Preview the file again to see what is left.')}</p>
      </div>
    {/if}
  </section>
</section>

<style>
  /* A long sentence, or a name with no break in it, wraps at 360 px instead of pushing the page sideways (inherited). */
  .transfer {
    overflow-wrap: anywhere;
  }
  .part {
    display: grid;
    grid-template-columns: minmax(0, 1fr);
    gap: 10px;
    margin-block-start: 14px;
    padding-block-start: 12px;
    border-block-start: 1px solid var(--surface-2);
  }
  .part p,
  .part h3,
  .part h4 {
    margin: 0;
  }
  h4 {
    font-size: 13.5px;
  }
  .kinds {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(min(100%, 15rem), 1fr));
    gap: 6px 14px;
    min-width: 0;
    margin: 6px 0 0;
    padding: 6px 12px 10px;
    border: 1px solid var(--border);
    border-radius: 8px;
  }
  .kinds legend {
    padding: 0 4px;
    color: var(--muted);
  }
  .check {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 4px 8px;
    min-width: 0;
  }
  .row {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
  }
  .result {
    display: grid;
    grid-template-columns: minmax(0, 1fr);
    gap: 8px;
  }
  .result p {
    margin: 0;
  }
  .counts {
    display: flex;
    flex-wrap: wrap;
    gap: 6px 8px;
    margin: 0;
    padding: 0;
    list-style: none;
  }
  .counts li {
    padding: 3px 10px;
    border-radius: 999px;
    background: var(--surface-2);
  }
  .added,
  .warnings {
    display: grid;
    gap: 4px;
    margin: 6px 0 0;
    padding-inline-start: 18px;
    overflow-wrap: anywhere;
  }
  .confirm {
    display: grid;
    gap: 8px;
    padding: 10px 12px;
    border: 1px solid var(--warn);
    border-radius: 8px;
  }
  .confirm p {
    margin: 0;
  }
  h4:focus-visible {
    outline: 2px solid var(--focus);
    outline-offset: 2px;
  }
  .notice h4 {
    margin-block-end: 4px;
  }
  details > summary {
    cursor: pointer;
  }
</style>
