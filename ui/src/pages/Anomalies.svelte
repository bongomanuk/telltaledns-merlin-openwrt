<script lang="ts">
  // REQ: OBS-013 — device anomalies with their evidence: what was seen, the device's usual value
  // (± spread), and the bar it crossed. Alert-only: nothing here blocks anything.
  // REQ: OBS-014 — acknowledging: mark findings as seen, on every node; they stop counting in
  // the badge and hide here unless "Show acknowledged" is on.
  // REQ: OBS-038 — muting: a kind of finding for a device or group stops counting (it is still recorded);
  // muted findings hide here unless "Show muted" is on, and the mutes are listed below.
  // REQ: OBS-038 (ADR-186) — a sweep of local addresses is its own kind: a mute made for one when
  // it still counted as a burst of failed lookups is pointed out on the sweep.
  // REQ: OBS-049 — relearning: for traffic that changed for good (acknowledging doesn't do it).
  import { api, type S } from '../lib/api';
  import { href } from '../lib/router.svelte';
  import { can } from '../lib/session.svelte';
  import { gitops, refreshGitops } from '../lib/gitops.svelte';
  import { dateTime, num } from '../lib/format';
  import ErrorNote from '../lib/components/ErrorNote.svelte';
  import GitopsNotice from '../lib/components/GitopsNotice.svelte';
  import HelpButton from '../lib/components/HelpButton.svelte';
  import RhythmStrip from '../lib/components/RhythmStrip.svelte';
  import MuteForm from '../lib/components/MuteForm.svelte';
  import RelearnForm from '../lib/components/RelearnForm.svelte';
  import KeepInGit from '../lib/components/KeepInGit.svelte';
  import { own, tr } from '../lib/i18n';
  import T from '../lib/i18n/T.svelte';
  const { t, tn } = tr('anomalies');

  let all = $state<S['AnomalyFinding'][]>([]);
  let showAcked = $state(false);
  let showMuted = $state(false);
  // The ones that count; muted findings are listed only on request.
  const counted = $derived(all.filter((f) => !f.mutedBy));
  const visible = $derived(showMuted ? all : counted);
  const items = $derived(showAcked ? visible : visible.filter((f) => !f.acknowledged));
  const ackedCount = $derived(visible.filter((f) => f.acknowledged).length);
  const mutedCount = $derived(all.length - counted.length);
  const open = $derived(counted.filter((f) => !f.acknowledged));
  // REQ: OBS-038 — the mutes (from the files or the API), and the finding/mute whose form is open.
  type MuteDef = { devices?: string[]; groups?: string[]; kinds?: string[]; expires?: string; note?: string };
  let mutes = $state<S['ConfigEntry'][]>([]);
  let muteFor = $state<string | null>(null);
  let addingMute = $state(false);
  let editingMute = $state<S['ConfigEntry'] | null>(null);
  // REQ: OBS-049 — the finding whose relearn form is open, and what the last relearn did.
  let relearnFor = $state<string | null>(null);
  let relearned = $state<S['AnomalyRelearnResult'] | null>(null);
  // The kinds that compare with what the device usually does, which is what a relearn resets.
  const volume = new Set(['rate_spike', 'domain_volume', 'drift']);
  // What the last mute did: kept on the page, because the finding it muted leaves the list.
  let muted = $state<S['ConfigChange'] | null>(null);
  let removedKeepInGit = $state<string | null>(null);
  const muteDef = (e: S['ConfigEntry']) => (e.definition ?? {}) as unknown as MuteDef;
  const noteOf = (name: string) => {
    const e = mutes.find((m) => m.name === name);
    return e ? muteDef(e).note : undefined;
  };
  const ended = (e: S['ConfigEntry']) => {
    const x = muteDef(e).expires;
    return !!x && Date.parse(x) <= Date.now();
  };
  // REQ: OPS-005 (ADR-048) — acknowledging findings is operational state (stays enabled under GitOps);
  // anomaly mutes are configuration (`[[anomaly_mute]]`), so editing them is gated on `gitops.writable`.
  const writable = $derived(can('operator'));
  const canEditMutes = $derived(writable && gitops.writable);
  let busy = $state(false);
  let actionError = $state<unknown>(null);
  let reloadTick = $state(0);
  // REQ: OBS-009 (T7.14) — first-seen domains, with how machine-generated each name looks.
  let fresh = $state<S['NewDomain'][]>([]);
  let suspiciousOnly = $state(false);
  const shown = $derived(suspiciousOnly ? fresh.filter((d) => d.dgaScore >= 0.6) : fresh);
  let error = $state<unknown>(null);
  let loaded = $state(false);
  let range = $state('-7d');

  // A kind's name; the kind comes from the server: read with `Object.hasOwn`, and one the UI doesn't
  // know shows as it is.
  const titles: Record<string, string> = {
    rate_spike: t('Many more queries than usual'),
    domain_volume: t('Unusual traffic to one domain'),
    drift: t('Many new domains'),
    beacon: t('Regular phone-home'),
    chatty_loop: t('Chatty loop'),
    nxdomain_storm: t('Burst of failed lookups'),
    reverse_sweep: t('Sweep of local addresses'),
    dga: t('Machine-generated-looking domains'),
  };
  const title = (kind: string) => (own(titles, kind) ?? kind);
  // Findings measured against an absolute bar, not the device's usual value.
  const absolute = new Set(['nxdomain_storm', 'reverse_sweep', 'dga']);
  // The mute of bursts that a counted sweep names (`stormMute`), while it still lists
  // nxdomain_storm and not reverse_sweep: before 0.9 a sweep counted as a burst, so the mute was
  // probably made for it, and it no longer covers the sweep.
  const stormMuteOf = (f: S['AnomalyFinding']) => {
    if (f.kind !== 'reverse_sweep' || f.mutedBy || !f.stormMute) return undefined;
    const e = mutes.find((m) => m.name === f.stormMute);
    const kinds = e ? (muteDef(e).kinds ?? []) : [];
    return e && kinds.includes('nxdomain_storm') && !kinds.includes('reverse_sweep') ? e : undefined;
  };
  const windowText = (s: number) => (s >= 86400 ? t('{n} day', { n: s / 86400 }) : s >= 3600 ? t('{n} h', { n: s / 3600 }) : t('{n} min', { n: s / 60 }));

  function onMuteSaved(change: S['ConfigChange']) {
    muted = change;
    removedKeepInGit = null;
    muteFor = null;
    addingMute = false;
    editingMute = null;
    reloadTick++;
    window.dispatchEvent(new Event('telltale:anomalies-changed'));
  }

  function openFindingMute(id: string) {
    addingMute = false;
    editingMute = null;
    relearnFor = null;
    muteFor = muteFor === id ? null : id;
  }

  function openRelearn(id: string) {
    muteFor = null;
    relearnFor = relearnFor === id ? null : id;
  }

  function openAddMute() {
    muteFor = null;
    editingMute = null;
    addingMute = !addingMute;
  }

  function openEditMute(entry: S['ConfigEntry']) {
    muteFor = null;
    addingMute = false;
    editingMute = editingMute?.name === entry.name ? null : $state.snapshot(entry);
  }

  async function removeMute(name: string) {
    busy = true;
    actionError = null;
    try {
      const change = await api.deleteEntry('anomaly-mutes', name);
      if (editingMute?.name === name) editingMute = null;
      removedKeepInGit = change.keepInGit ?? null;
      if (change.keepInGit) muted = null;
      reloadTick++;
      window.dispatchEvent(new Event('telltale:anomalies-changed'));
    } catch (e) {
      actionError = e;
    } finally {
      busy = false;
    }
  }

  async function change(ids: string[], ack: boolean) {
    if (ids.length === 0) return;
    busy = true;
    actionError = null;
    try {
      await (ack ? api.acknowledgeAnomalies(ids) : api.unacknowledgeAnomalies(ids));
      reloadTick++;
      // The sidebar badge counts unacknowledged findings: let it refresh now.
      window.dispatchEvent(new Event('telltale:anomalies-changed'));
    } catch (e) {
      actionError = e;
    } finally {
      busy = false;
    }
  }

  $effect(() => {
    void refreshGitops();
  });

  $effect(() => {
    void range;
    void reloadTick;
    api
      .anomalies(range, undefined, true)
      .then((r) => {
        all = r.items;
        loaded = true;
      })
      .catch((e) => (error = e));
    api
      .configEntries('anomaly_mute')
      .then((r) => (mutes = r.items))
      .catch(() => (mutes = []));
    api
      .newDomains(range === '-24h' ? '-24h' : range, 500)
      .then((r) => (fresh = r.items))
      .catch(() => (fresh = []));
  });
</script>

{#snippet b(x: string)}<b translate="no">{x}</b>{/snippet}
{#snippet i(x: string)}<i>{x}</i>{/snippet}

<div class="page">
  <div class="page-head">
    <h1>{t('Anomalies')}<HelpButton id="anomalies" /></h1>
    <label class="pill-field">
      {t('Show')}
      <select bind:value={range} aria-label={t('Time range')}>
        <option value="-24h">{t('last 24 hours')}</option>
        <option value="-7d">{t('last 7 days')}</option>
        <option value="-30d">{t('last 30 days')}</option>
      </select>
    </label>
  </div>
  <ErrorNote {error} />
  <ErrorNote error={actionError} />
  {#if relearned}
    <!-- Success is said only when something was reset; what wasn't is always said. -->
    <div class="notice small {relearned.applied ? 'ok' : 'warn'}" data-testid="relearn-done">
      {#if relearned.applied}{t('Relearning {name}. Findings already listed stay.', { name: relearned.client })}{/if}
      {#each relearned.warnings ?? [] as w, i (i)}<div translate="no">{w}</div>{/each}
      <button class="link small" onclick={() => (relearned = null)}>{t('Dismiss')}</button>
    </div>
  {/if}
  {#if muted}
    <div class="notice ok small" data-testid="mute-saved">
      {t('Muted. {impact}', { impact: muted.impact ?? '' })}
      <button class="link small" onclick={() => (muted = null)}>{t('Dismiss')}</button>
    </div>
    {#if muted.keepInGit}<KeepInGit toml={muted.keepInGit} />{/if}
  {/if}
  {#if removedKeepInGit}
    <KeepInGit toml={removedKeepInGit} />
  {/if}
  <p class="muted small">
    {t('Each device is compared with its own usual behavior, learned over its first week. Findings only inform you; to act, open the device\'s queries or move it to a stricter group. Acknowledge a finding once you\'ve looked at it: it stops counting as new, on every node. Mute a kind of finding for a device that does it harmlessly, over and over.')}
  </p>
  <div class="row toolbar">
    <span class="switch-track"><label class="switch"><input type="checkbox" role="switch" bind:checked={showAcked} data-testid="show-acknowledged" />{t('Show acknowledged ({n})', { n: ackedCount })}</label></span>
    <span class="switch-track"><label class="switch"><input type="checkbox" role="switch" bind:checked={showMuted} data-testid="show-muted" />{t('Show muted ({n})', { n: mutedCount })}</label></span>
    <span class="spacer"></span>
    {#if writable && open.length > 1}
      <button class="small" disabled={busy} onclick={() => change(open.map((f) => f.id), true)} data-testid="ack-all"
        >{t('Acknowledge all {n}', { n: open.length })}</button
      >
    {/if}
  </div>
  {#if loaded && items.length === 0}
    <section class="card">
      <p class="empty">
        {#if ackedCount > 0}{t('Nothing new: every finding in this period is acknowledged.')}{:else if mutedCount > 0}{tn('Nothing unusual: {n} muted finding is hidden.', 'Nothing unusual: {n} muted findings are hidden.', mutedCount, { n: mutedCount })}{:else}{t('Nothing unusual. New devices are quiet here for their first 7 days while TelltaleDNS learns them.')}{/if}
      </p>
    </section>
  {/if}
  {#each items as f (f.id)}
    <section class="card finding" class:acked={!!f.acknowledged} class:muted-finding={!!f.mutedBy} data-testid="anomaly">
      <div class="row">
        <span class="badge {f.informational ? '' : f.kind === 'beacon' || f.kind === 'drift' ? 'warn' : 'bad'}">{title(f.kind)}</span>
        {#if f.informational}<span class="muted small" data-testid="informational">{t('for your information: not counted as an anomaly')}</span>{/if}
        <strong>{f.clientName ?? f.client}</strong>
        {#if f.domain}<span class="mono">→ {f.domain}</span>{/if}
        <span class="spacer"></span>
        <span class="muted small">{dateTime(Date.parse(f.windowStart) / 1000)}</span>
      </div>
      {#if f.kind === 'reverse_sweep'}
        <p class="muted small" data-testid="sweep-explained">
          {t('This device looked up the names of many addresses on your network. Network scanners do this, and so do some TVs and NAS boxes, on their own, often once an hour.')}
        </p>
      {/if}
      <p translate="no">{f.detail}</p>
      {#if writable}
        {@const old = stormMuteOf(f)}
        {#if old}
          <p class="notice small" data-testid="storm-mute-hint">
            <T ctx="anomalies" msg={"<b>{name}</b> mutes <i>Burst of failed lookups</i> for this device. Before 0.9 a sweep counted as one, so that mute was probably made for it: it now hides only this device's real bursts. Mute the sweep, then remove <b>{name}</b> if the sweep was its only reason."} params={{ name: old.name }} {b} {i} />
            {#if old.source === 'file'}
              <span class="muted">{t("It's in the config file: change its kinds there.")}</span>
            {:else if canEditMutes}
              <button class="link small" disabled={busy} onclick={() => removeMute(old.name)} data-testid="remove-storm-mute">{t('Remove {name}', { name: old.name })}</button>
            {/if}
          </p>
        {/if}
      {/if}
      {#if (f.kind === 'beacon' || f.kind === 'chatty_loop') && f.rhythm && f.domain}
        <!-- REQ: OBS-031 — the beacon's rhythm when it was reported. -->
        <RhythmStrip rows={[{ domain: f.domain, recent: f.rhythm }]} client={f.client} toggle={false} />
      {/if}
      {#if f.mutedBy}
        {@const note = noteOf(f.mutedBy)}
        <p class="small ack-line" data-testid="muted">
          <span class="badge">{t('Muted')}</span>
          {#if note}
            <T ctx="anomalies" msg={'by <b>{by}</b>: not counted in the badge, the alerts or the metrics: “{note}”'} params={{ by: f.mutedBy, note }} {b} />
          {:else}
            <T ctx="anomalies" msg={'by <b>{by}</b>: not counted in the badge, the alerts or the metrics'} params={{ by: f.mutedBy }} {b} />
          {/if}
        </p>
      {/if}
      {#if f.acknowledged}
        {@const when = dateTime(Date.parse(f.acknowledged.at) / 1000)}
        <p class="small ack-line" data-testid="acknowledged">
          <span class="badge ok">{t('Acknowledged')}</span>
          {#if f.acknowledged.note}
            {t('by {by}, {when}: “{note}”', { by: f.acknowledged.by, when, note: f.acknowledged.note })}
          {:else}
            {t('by {by}, {when}', { by: f.acknowledged.by, when })}
          {/if}
        </p>
      {/if}
      <dl class="evidence small">
        <dt>{t('Observed')}</dt><dd>{num(Math.round(f.observed * 10) / 10)}</dd>
        {#if f.kind === 'nxdomain_storm'}
          <dt>{t('Queries')}</dt><dd>{num(f.baseline)}</dd>
        {:else if f.kind === 'reverse_sweep'}
          <dt>{t('Reverse lookups')}</dt><dd>{num(f.baseline)}</dd>
        {:else if !absolute.has(f.kind)}
          <dt>{t('Usual')}</dt><dd>{num(Math.round(f.baseline * 10) / 10)} ± {num(Math.round(f.spread * 10) / 10)}</dd>
        {/if}
        <dt>{t('Threshold')}</dt><dd>{num(Math.round(f.threshold * 10) / 10)}</dd>
        <dt>{t('Window')}</dt><dd>{windowText(f.windowSeconds)}</dd>
      </dl>
      <div class="row actions">
        <a class="small" href={href('/queries', { client: f.client, name: f.domain ?? undefined, match: f.domain ? 'suffix' : undefined })}>{t('Show these queries')}</a>
        <!-- REQ: OBS-034 — the device's day around it. -->
        <a class="small" href={href('/clients', { device: f.client, view: 'timeline' })} data-testid="see-the-day">{t('See the day')}</a>
        {#if f.nodes && f.nodes.length > 0}<span class="muted small">{t('Found by {nodes}', { nodes: f.nodes.join(', ') })}</span>{/if}
        <span class="spacer"></span>
        {#if writable && volume.has(f.kind)}
          <button class="link small" disabled={busy} onclick={() => openRelearn(f.id)} aria-expanded={relearnFor === f.id} data-testid="relearn">{t('Relearn this device…')}</button>
        {/if}
        {#if canEditMutes}
          {#if f.mutedBy}
            <button class="link small" disabled={busy} onclick={() => removeMute(f.mutedBy ?? '')} data-testid="remove-mute-here">{t('Remove mute')}</button>
          {:else}
            <button class="link small" disabled={busy} onclick={() => openFindingMute(f.id)} aria-expanded={muteFor === f.id} data-testid="mute">{t('Mute for this device…')}</button>
          {/if}
        {/if}
        {#if writable}
          {#if f.acknowledged}
            <button class="link small" disabled={busy} onclick={() => change([f.id], false)}>{t('Undo acknowledge')}</button>
          {:else}
            <button class="small" disabled={busy} onclick={() => change([f.id], true)} data-testid="ack">{t('Acknowledge')}</button>
          {/if}
        {/if}
      </div>
      {#if relearnFor === f.id && writable}
        <RelearnForm
          finding={f}
          oncancel={() => (relearnFor = null)}
          onsaved={(r) => {
            relearned = r;
            relearnFor = null;
          }}
        />
      {/if}
      {#if muteFor === f.id && canEditMutes}
        <MuteForm
          finding={f}
          similar={all.filter((x) => x.client === f.client && x.kind === f.kind && !x.mutedBy).length}
          oncancel={() => (muteFor = null)}
          onsaved={onMuteSaved}
        />
      {/if}
    </section>
  {/each}

  {#if mutes.length > 0 || writable}
    <section class="card" data-testid="mutes">
      <div class="row head">
        <h2>{t('Mutes')}<HelpButton id="anomaly-mutes" /></h2>
        <span class="spacer"></span>
        {#if canEditMutes}
          <button class="small" onclick={openAddMute} aria-expanded={addingMute} data-testid="add-mute">{t('+ Add mute')}</button>
        {/if}
      </div>
      <GitopsNotice />
      <p class="muted small">{t('Kinds of finding that stop counting for these devices. They are still recorded: turn on Show muted to see them.')}</p>
      {#if addingMute && canEditMutes}
        <MuteForm oncancel={() => (addingMute = false)} onsaved={onMuteSaved} />
      {/if}
      {#if mutes.length === 0}
        <p class="empty">{t('No anomaly mutes.')}</p>
      {:else}
        <div class="table-wrap">
          <table>
            <thead><tr><th>{t('Name')}</th><th>{t('For')}</th><th>{t('Kinds')}</th><th>{t('Until')}</th><th>{t('Why')}</th><th></th></tr></thead>
            <tbody>
              {#each mutes as m (m.name)}
                {@const d = muteDef(m)}
                <tr data-testid="mute-row" class:ended={ended(m)}>
                  <td class="mono">
                    <span translate="no">{m.name}</span>
                    {#if m.source === 'override'}<span class="badge warn">{t('overrides the file')}</span>{/if}
                    {#if m.source === 'hidden'}<span class="badge bad">{t('hidden')}</span>{/if}
                  </td>
                  <td class="small">{m.definition ? [...(d.devices ?? []), ...(d.groups ?? []).map((g) => t('group {name}', { name: g }))].join(', ') : t('left out of the configuration')}</td>
                  <td class="small">{(d.kinds ?? []).map(title).join(', ')}</td>
                  <td class="small">{#if !m.definition}{:else if d.expires}{@const when = dateTime(Date.parse(d.expires) / 1000)}{ended(m) ? t('ended {when}', { when }) : when}{:else}{t('until removed')}{/if}</td>
                  <td class="small">{d.note ?? ''}</td>
                  <td class="num mute-actions">
                    {#if canEditMutes}
                      {#if m.source !== 'hidden'}
                        <button class="link small" disabled={busy} onclick={() => openEditMute(m)} data-testid="edit-mute">{t('Edit')}</button>
                      {/if}
                      {#if m.source === 'file'}
                        <span class="muted small">{t('in the config file')}</span>
                      {:else if m.source === 'override' || m.source === 'hidden'}
                        <button class="link small" disabled={busy} onclick={() => removeMute(m.name)} data-testid="revert-mute">{t('Revert to the file')}</button>
                      {:else}
                        <button class="link small" disabled={busy} onclick={() => removeMute(m.name)} data-testid="remove-mute">{t('Remove')}</button>
                      {/if}
                    {:else if m.source === 'file'}
                      <span class="muted small">{t('in the config file')}</span>
                    {/if}
                  </td>
                </tr>
                {#if editingMute?.name === m.name && canEditMutes}
                  <tr data-testid="mute-edit-row">
                    <td colspan="6">
                      <MuteForm initialEntry={editingMute} oncancel={() => (editingMute = null)} onsaved={onMuteSaved} />
                    </td>
                  </tr>
                {/if}
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </section>
  {/if}

  <section class="card" data-testid="new-domains">
    <div class="row head">
      <h2>{t('New domains')}<HelpButton id="new-domains" /></h2>
      <span class="spacer"></span>
      <span class="switch-track"><label class="switch"><input type="checkbox" role="switch" bind:checked={suspiciousOnly} />{t('Only machine-generated-looking')}</label></span>
    </div>
    <p class="muted small">{t('Domains each device contacted for the first time (after its first day), newest first. The score says how generated the name looks (0.6 and up is suspicious).')}</p>
    {#if shown.length === 0}
      <p class="empty">{t('No new domains in this period.')}</p>
    {:else}
      <div class="table-wrap">
        <table>
          <thead><tr><th>{t('First seen')}</th><th>{t('Device')}</th><th>{t('Domain')}</th><th class="num">{t('Score')}</th></tr></thead>
          <tbody>
            {#each shown.slice(0, 200) as d, i (i)}
              <tr>
                <td class="small">{dateTime(Date.parse(d.time) / 1000)}</td>
                <td>{d.clientName ?? d.client}</td>
                <td class="mono"><a href={href('/queries', { client: d.client, name: d.domain, match: 'suffix' })}>{d.domain}</a></td>
                <td class="num">{#if d.dgaScore >= 0.6}<span class="badge bad">{d.dgaScore.toFixed(2)}</span>{:else}<span class="muted">{d.dgaScore.toFixed(2)}</span>{/if}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
  </section>
</div>

<style>
  .finding .row {
    gap: 10px;
    flex-wrap: wrap;
  }
  .finding.acked,
  .finding.muted-finding {
    opacity: 0.75;
  }
  .ended {
    opacity: 0.6;
  }
  .ack-line {
    margin: 4px 0;
  }
  .actions {
    align-items: center;
  }
  .mute-actions {
    white-space: nowrap;
  }
  .mute-actions button + button,
  .mute-actions button + span {
    margin-inline-start: 10px;
  }
  .toolbar {
    gap: 10px;
    align-items: center;
    margin-bottom: 8px;
  }
  .evidence {
    display: grid;
    grid-template-columns: max-content 1fr;
    gap: 2px 12px;
    margin: 6px 0;
  }
  .evidence dt {
    color: var(--muted);
  }
  .evidence dd {
    margin: 0;
  }
  .head {
    gap: 10px;
    align-items: center;
  }
  .head h2 {
    margin: 0;
  }
</style>
