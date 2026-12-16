<script lang="ts">
  // REQ: OBS-038 (ADR-161) — mute kinds of finding for devices or groups: from a finding card,
  // added proactively from the Mutes card, or editing/overriding an existing mute. The preview is
  // a dry run, so a mistake (a name that matches nothing, a MAC address) shows before saving.
  import { api, type S } from '../api';
  import { dateTime } from '../format';
  import { currentMode } from '../mode.svelte';
  import ErrorNote from './ErrorNote.svelte';
  import GitopsNotice from './GitopsNotice.svelte';
  import { tk, tr, type Msg } from '../i18n';
  import T from '../i18n/T.svelte';
  const { t, tn, m } = tr('muteForm');
  // The words that the mute form and the quick rule form share are one message each.
  const { t: tc } = tr('common');

  type MuteDef = { devices?: string[]; groups?: string[]; kinds?: string[]; expires?: string; note?: string };

  let {
    finding,
    initialEntry,
    similar = 0,
    onsaved,
    oncancel,
  }: {
    finding?: S['AnomalyFinding'];
    initialEntry?: S['ConfigEntry'];
    /** Findings of this kind for this device in the period shown, this one included. */
    similar?: number;
    /** Called with the change once it is saved; the page shows the confirmation (this form closes). */
    onsaved?: (change: S['ConfigChange']) => void;
    oncancel?: () => void;
  } = $props();

  const kindTitles: Record<string, Msg> = {
    rate_spike: m('Many more queries than usual'),
    domain_volume: m('Unusual traffic to one domain'),
    drift: m('Many new domains'),
    beacon: m('Regular phone-home'),
    nxdomain_storm: m('Burst of failed lookups'),
    reverse_sweep: m('Sweep of local addresses'),
    dga: m('Machine-generated-looking domains'),
    chatty_loop: m('Chatty loop'),
  };
  const baseDurations: { v: string; l: string; ms: number | null }[] = [
    { v: '1d', l: t('1 day'), ms: 86_400_000 },
    { v: '1w', l: t('1 week'), ms: 7 * 86_400_000 },
    { v: '30d', l: t('30 days'), ms: 30 * 86_400_000 },
    { v: 'custom', l: tc('Custom date & time…'), ms: null },
    { v: 'never', l: t('Until I remove it'), ms: null },
  ];

  const advanced = $derived(currentMode() === 'advanced');
  const initialDef = $derived((initialEntry?.definition ?? {}) as unknown as MuteDef);
  const durationOptions = $derived(
    initialEntry && initialDef.expires
      ? [{ v: 'keep', l: t('Keep the current end ({end})', { end: dateTime(Date.parse(initialDef.expires) / 1000) }), ms: null }, ...baseDurations]
      : baseDurations,
  );

  // The address is what findings are made from, so it is the default; device names and groups work too.
  let devicesText = $state('');
  let selectedGroups = $state<string[]>([]);
  let kinds = $state<string[]>([]);
  let duration = $state('1w');
  let customExpires = $state('');
  let customName = $state('');
  let note = $state('');
  let availableGroups = $state<S['GroupInfo'][]>([]);

  $effect(() => {
    api
      .groups()
      .then((g) => (availableGroups = g.items))
      .catch(() => {});
  });

  $effect(() => {
    if (initialEntry) {
      const d = (initialEntry.definition ?? {}) as unknown as MuteDef;
      devicesText = (d.devices ?? []).join('\n');
      selectedGroups = [...(d.groups ?? [])];
      kinds = [...(d.kinds ?? [])];
      duration = d.expires ? 'keep' : 'never';
      customExpires = '';
      customName = initialEntry.name;
      note = d.note ?? '';
      return;
    }
    if (finding) {
      devicesText = finding.client;
      selectedGroups = [];
      kinds = [finding.kind];
      duration = '1w';
      customExpires = '';
      customName = '';
      note = '';
      return;
    }
    devicesText = '';
    selectedGroups = [];
    kinds = [];
    duration = '1w';
    customExpires = '';
    customName = '';
    note = '';
  });

  let saving = $state(false);
  let error = $state<unknown>(null);
  let preview = $state<S['ConfigChange'] | null>(null);
  let previewError = $state<unknown>(null);

  const deviceList = $derived(
    devicesText
      .split(/[\n,]+/)
      .map((s) => s.trim())
      .filter(Boolean),
  );
  const groupOptions = $derived([...new Set([...availableGroups.map((g) => g.name), ...selectedGroups])]);
  const kindOptions = $derived([...new Set([...Object.keys(kindTitles), ...kinds])]);

  const slug = (s: string) =>
    s
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '');
  // The same device/group and kind give the same name, so muting again changes the mute (its end time)
  // instead of adding another.
  const autoName = $derived(
    `${slug(deviceList[0] ?? selectedGroups[0] ?? 'device').slice(0, 40) || 'device'}-${kinds.length === 1 ? slug(kinds[0]).replace(/_/g, '-') : 'several'}`,
  );
  const name = $derived(initialEntry ? initialEntry.name : customName.trim() || autoName);

  function parseCustomExpires(v: string): string | null {
    if (!v) return null;
    const ms = Date.parse(v);
    return Number.isNaN(ms) ? null : new Date(ms).toISOString();
  }

  const expiresValid = $derived(duration !== 'custom' || parseCustomExpires(customExpires) !== null);
  const ready = $derived((deviceList.length > 0 || selectedGroups.length > 0) && kinds.length > 0 && expiresValid);

  function body(): Record<string, unknown> {
    let expires: string | undefined;
    if (duration === 'keep') {
      expires = initialDef.expires;
    } else if (duration === 'custom') {
      expires = parseCustomExpires(customExpires) ?? undefined;
    } else {
      const ms = baseDurations.find((d) => d.v === duration)?.ms ?? null;
      if (ms) expires = new Date(Date.now() + ms).toISOString();
    }
    return {
      ...(deviceList.length > 0 ? { devices: deviceList } : {}),
      ...(selectedGroups.length > 0 ? { groups: [...selectedGroups].sort() } : {}),
      kinds: [...kinds].sort(),
      ...(expires ? { expires } : {}),
      ...(note.trim() ? { note: note.trim() } : {}),
    };
  }

  let seq = 0;
  $effect(() => {
    const n = name;
    const ok = ready;
    void devicesText;
    void selectedGroups;
    void kinds;
    void duration;
    void customExpires;
    void note;
    const mine = ++seq;
    preview = null;
    previewError = null;
    if (!ok) return;
    const timer = setTimeout(() => {
      api
        .putEntry('anomaly-mutes', n, body(), true)
        .then((c) => {
          if (mine === seq) preview = c;
        })
        .catch((e) => {
          if (mine === seq) previewError = e;
        });
    }, 250);
    return () => clearTimeout(timer);
  });

  async function save(e: SubmitEvent) {
    e.preventDefault();
    if (!ready) return;
    saving = true;
    error = null;
    try {
      onsaved?.(await api.putEntry('anomaly-mutes', name, body()));
    } catch (err) {
      error = err;
    } finally {
      saving = false;
    }
  }

  // REQ: API-012 — `similar` is a count (a length, never negative). English keeps its "This
  // finding" for one; the other branch is a plural whose two English forms are the same sentence,
  // so a translation has its language's forms there.

  function toggle(k: string, on: boolean) {
    kinds = on ? [...kinds, k] : kinds.filter((x) => x !== k);
  }
  function toggleGroup(g: string, on: boolean) {
    selectedGroups = on ? [...selectedGroups, g] : selectedGroups.filter((x) => x !== g);
  }
</script>

<form class="mute" onsubmit={save} data-testid="mute-form">
  <GitopsNotice mode="node" />
  <p class="small">
    {#if finding}
      <T
        ctx="muteForm"
        msg={'Stop counting the kinds below for this device. The findings are still recorded and listed (turn on <b>Show muted</b>), and every other device is still checked.'}
        >{#snippet b(text: string)}<b>{text}</b>{/snippet}</T
      >
    {:else}
      <T
        ctx="muteForm"
        msg={'Stop counting the kinds below for the listed devices and groups. The findings are still recorded and listed (turn on <b>Show muted</b>), and every other device is still checked.'}
        >{#snippet b(text: string)}<b>{text}</b>{/snippet}</T
      >
    {/if}
  </p>
  {#if initialEntry || !finding || advanced}
    <label class="small field">{t('Mute name')}
      <input
        class="mono"
        bind:value={customName}
        readonly={!!initialEntry}
        placeholder={t('auto-generated if blank')}
        aria-label={t('Mute name')}
      />
    </label>
  {/if}
  <label class="small field">{tc('Devices (names, IPs or networks, one per line or comma-separated)')}
    <textarea
      class="mono"
      rows={finding && deviceList.length <= 1 ? 1 : 2}
      bind:value={devicesText}
      aria-label={tc('Devices (names, IPs or networks, one per line or comma-separated)')}
      placeholder={tc('e.g. kids-tablet, 192.168.1.30, 10.0.5.0/24')}
    ></textarea>
  </label>
  {#if groupOptions.length > 0}
    <fieldset class="kinds">
      <legend class="small">{t('Groups (optional)')}</legend>
      {#each groupOptions as g (g)}
        <label class="small" translate="no">
          <input type="checkbox" checked={selectedGroups.includes(g)} onchange={(e) => toggleGroup(g, e.currentTarget.checked)} />
          {g}
        </label>
      {/each}
    </fieldset>
  {/if}
  <fieldset class="kinds">
    <legend class="small">{t('Kinds of finding')}</legend>
    {#each kindOptions as k (k)}
      <label class="small" translate={Object.hasOwn(kindTitles, k) ? undefined : 'no'}>
        <input type="checkbox" checked={kinds.includes(k)} onchange={(e) => toggle(k, e.currentTarget.checked)} />
        {Object.hasOwn(kindTitles, k) ? tk(kindTitles[k]) : k}
      </label>
    {/each}
  </fieldset>
  <div class="row">
    <label class="small">{t('For')}
      <select bind:value={duration} aria-label={t('How long')}>
        {#each durationOptions as d (d.v)}<option value={d.v}>{d.l}</option>{/each}
      </select>
    </label>
    {#if duration === 'custom'}
      <input type="datetime-local" aria-label={tc('End date and time')} bind:value={customExpires} required />
    {/if}
    <input class="grow" aria-label={t('Note')} placeholder={t('Why (optional), e.g. hourly reverse-DNS sweep')} maxlength="200" bind:value={note} />
  </div>
  {#if finding && similar > 0}
    <p class="muted small" data-testid="mute-similar">
      {similar === 1
        ? t('This finding in the period shown would have been muted.')
        : tn('These {n} findings in the period shown would have been muted.', 'These {n} findings in the period shown would have been muted.', similar, { n: similar })}
    </p>
  {/if}
  {#if preview}
    <div class="notice small" data-testid="mute-preview">
      <T ctx="muteForm" msg={'<b>What this will do:</b> {impact}'} params={{ impact: preview.impact || t('Mutes these findings for this device.') }}
        >{#snippet b(text: string)}<b>{text}</b>{/snippet}</T
      >
    </div>
    {#each preview.warnings as w, i (i)}<div class="notice warn small">{w}</div>{/each}
  {/if}
  <ErrorNote error={previewError} />
  <ErrorNote {error} />
  <div class="row">
    <button class="primary" disabled={saving || !!previewError || !preview || !ready} data-testid="mute-save">
      {saving ? t('Saving…') : initialEntry ? t('Save changes') : t('Mute')}
    </button>
    <button type="button" class="link" onclick={() => oncancel?.()}>{t('Cancel')}</button>
  </div>
</form>

<style>
  .mute {
    display: grid;
    gap: 10px;
    border-top: 1px dashed var(--border);
    padding-top: 10px;
    margin-top: 8px;
  }
  .row {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    align-items: center;
  }
  .field {
    display: grid;
    gap: 4px;
  }
  .grow {
    flex: 1 1 220px;
  }
  .kinds {
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 6px 10px 8px;
    display: flex;
    flex-wrap: wrap;
    gap: 4px 16px;
  }
  .kinds label {
    display: inline-flex;
    gap: 6px;
    align-items: center;
  }
</style>
