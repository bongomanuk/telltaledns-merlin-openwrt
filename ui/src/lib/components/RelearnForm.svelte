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

  // A named device means all its addresses, as for a mute. A name the server doesn't know as a
  // device (from a router, say) leaves the finding's address.
  let onlyThis = $state(false);
  const named = $derived(!!finding.clientName && finding.clientName !== finding.client);
  let target = $state('');
  let preview = $state<S['AnomalyRelearnResult'] | null>(null);
  let error = $state<unknown>(null);
  let saving = $state(false);

  $effect(() => {
    const name = named && !onlyThis ? finding.clientName! : null;
    const address = finding.client;
    let stale = false;
    preview = null;
    error = null;
    const ask = async (client: string): Promise<void> => {
      try {
        const r = await api.relearnDevice(client, true);
        if (stale) return;
        // A name another device also announces must not stand for this one.
        if (client !== address && !r.nodes.some((n) => n.devices?.includes(address) || (n.deviceCount ?? 0) > (n.devices?.length ?? 0))) return ask(address);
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
  const failed = $derived((preview?.nodes ?? []).filter((n) => n.error));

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
  <p>{t("For a device whose traffic has changed for good, for example by a new backup job: what it does from now on is learned as its usual. Findings already listed stay.")}</p>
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
        <button type="button" class="link small" onclick={() => (onlyThis = true)}>{t('Only this address')}</button>
      {:else}
        <span translate="no">{target}</span>
        {#if named && onlyThis}<button type="button" class="link small" onclick={() => (onlyThis = false)}>{t('All addresses of the device')}</button>{/if}
      {/if}
      <ul translate="no">
        {#each reached as n, i (i)}<li>{n.node ? `${n.node}: ` : ''}{(n.devices ?? []).join(', ')}</li>{/each}
        {#each failed as n, i (i)}<li>{n.node ? `${n.node}: ` : ''}{n.error}</li>{/each}
      </ul>
      {#if reached.length === 0}<p>{t('No node has anything to relearn for this device.')}</p>{/if}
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
