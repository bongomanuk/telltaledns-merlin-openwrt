<!-- REQ: OPS-014 (ADR-288) — Settings → System → Version and updates: the "Update now" control is a lazy-loaded chunk, fetched
  only when the card shows it (an admin, a standalone native node, a newer build on its channel), so the entry bundle does not
  carry it. A tab opened before an upgrade asks for a chunk the new server no longer has: it says to reload (as the settings
  transfer's stub does). -->
<script lang="ts">
  import type { Component } from 'svelte';
  import { tr } from '../i18n';

  const { t } = tr('updateNowStub');

  let { latest }: { latest: string } = $props();

  let Card = $state<Component<{ latest: string }> | null>(null);
  let stale = $state(false);
  void import('./UpdateNow.svelte').then(
    (m) => (Card = m.default),
    () => (stale = true),
  );
</script>

{#if Card}
  <Card {latest} />
{:else if stale}
  <div data-testid="update-now-stale">
    <p role="status" class="small">{t('TelltaleDNS was updated: reload this page.')}</p>
    <button type="button" class="small" onclick={() => location.reload()}>{t('Reload')}</button>
  </div>
{:else}
  <p class="muted small" aria-busy="true">{t('Loading…')}</p>
{/if}
