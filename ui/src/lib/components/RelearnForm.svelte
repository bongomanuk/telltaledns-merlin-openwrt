<script lang="ts">
  // REQ: OBS-049 (ADR-318) — make a device learn its usual traffic again, from a volume finding's
  // card. The preview is a dry run, so what would be reset, and on which nodes, shows before it is
  // done; how long each detector is then quiet comes from the server.
  import { api, ApiError, type S } from '../api';
  import { num } from '../format';
  import ErrorNote from './ErrorNote.svelte';
  import { tr } from '../i18n';
  import T from '../i18n/T.svelte';
  const { t, tn } = tr('relearnForm');

  let { finding, onsaved, oncancel }: { finding: S['AnomalyFinding']; onsaved: (r: S['AnomalyRelearnResult']) => void; oncancel: () => void } = $props();

  // A named device means all its addresses, as for a mute. A name that means a whole network, or
  // that the server doesn't know as a device (from a router, say), leaves the finding's address.
  let choice = $state<'auto' | 'one' | 'all'>('auto');
  const named = $derived(!!finding.clientName && finding.clientName !== finding.client);
  let target = $state('');
  let preview = $state<S['AnomalyRelearnResult'] | null>(null);
  let error = $state<unknown>(null);
  let saving = $state(false);

  $effect(() => {
    const name = named && choice !== 'one' ? finding.clientName! : null;
    const address = finding.client;
    const auto = choice === 'auto';
    let stale = false;
    preview = null;
    error = null;
    const ask = async (client: string): Promise<void> => {
      try {
        const r = await api.relearnDevice(client, true);
        if (stale) return;
        // Nor may a name another device also announces stand for this one.
        if (auto && client !== address && (r.nodes.some((n) => n.coversNetwork) || !r.nodes.some((n) => n.devices?.includes(address) || (n.deviceCount ?? 0) > (n.devices?.length ?? 0)))) return ask(address);
        target = client;
        preview = r;
      } catch (e) {
        if (stale) return;
        if (client !== address && e instanceof ApiError && e.status === 404) return ask(address);
        error = e;
      }
    };
    void ask(name ?? address);
    return () => (stale = true);
  });

  const reached = $derived((preview?.nodes ?? []).filter((n) => n.deviceCount));

  async function save() {
    saving = true;
    error = null;
    try {
      onsaved(await api.relearnDevice(target, false));
    } catch (e) {
      error = e;
    } finally {
      saving = false;
    }
  }
</script>

{#snippet b(x: string)}<b>{x}</b>{/snippet}

<div class="relearn small" data-testid="relearn-form">
  <p>{t('For a device whose steady traffic has changed for good: it is learned again from what it does next. Findings already listed stay.')}</p>
  <p>{t('Relearn while it is at work: after an idle first day it is reported again. So is a job that runs only now and then; mute that.')}</p>
  <p>{t('This finding saw {observed}; the usual value was {usual}.', { observed: num(Math.round(finding.observed)), usual: num(Math.round(finding.baseline)) })}</p>
  {#if preview}
    {@const q = preview.quiet}
    {@const days = q.rateSpikeHours / 24}
    <p>{t("While it learns, these findings can't be raised for this device:")}</p>
    <ul>
      <li><b>{t('Many more queries than usual')}</b>: {tn('about {n} day', 'about {n} days', days, { n: days })}</li>
      <li><b>{t('Unusual traffic to one domain')}</b>: {tn('about {n} hour', 'about {n} hours', q.domainVolumeHours, { n: q.domainVolumeHours })}</li>
      <li><b>{t('Many new domains')}</b>: {tn('about {n} day', 'about {n} days', q.driftDays, { n: q.driftDays })}</li>
    </ul>
    <p>{t('Phone-home, chatty loop, failed-lookup, sweep and generated-name detection keep watching.')}</p>
    <p class="notice warn">{t('Only do this if you know why the traffic changed: if the device has been compromised, that becomes its usual too.')}</p>
    <div class="notice" data-testid="relearn-preview">
      {#if target !== finding.client}
        <T ctx="relearnForm" msg={'<b>{name}</b>: all its addresses.'} params={{ name: target }} {b} />
        <button type="button" class="link small" onclick={() => (choice = 'one')}>{t('Only this address')}</button>
      {:else}
        <span translate="no">{target}</span>
        {#if named && choice !== 'all'}<button type="button" class="link small" onclick={() => (choice = 'all')}>{t('All addresses of the device')}</button>{/if}
      {/if}
      <ul translate="no">
        <!-- How many, per node: the reach shows also when the list is cut at 32. -->
        {#each reached as n, i (i)}<li>{n.node ?? ''} ({n.deviceCount}): {(n.devices ?? []).join(', ')}{(n.deviceCount ?? 0) > (n.devices?.length ?? 0) ? ', …' : ''}</li>{/each}
      </ul>
      {#each preview.warnings ?? [] as w, i (i)}<div class="notice warn" translate="no">{w}</div>{/each}
    </div>
  {/if}
  <ErrorNote {error} />
  <div class="row">
    <button type="button" class="primary" disabled={saving || reached.length === 0} onclick={save} data-testid="relearn-save">{saving ? t('Saving…') : t('Relearn')}</button>
    <button type="button" class="link" onclick={oncancel}>{t('Cancel')}</button>
  </div>
</div>

<style>
  .relearn {
    border-top: 1px dashed var(--border);
    padding-top: 10px;
    margin-top: 8px;
  }
  .row {
    display: flex;
    gap: 8px;
    align-items: center;
  }
</style>
