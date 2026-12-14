<!-- REQ: API-014 (T47.3) — Settings -> Backup & restore: the card for the settings export and import is a lazy-loaded chunk,
  fetched when the tab opens, so the entry bundle does not carry it. A tab opened before an upgrade asks for a chunk the
  new server no longer has: it says to reload (as the API explorer's stub does). -->
<script lang="ts">
  import type { Component } from 'svelte';
  import { tr } from '../i18n';

  const { t } = tr('settingsTransferStub');

  let Card = $state<Component | null>(null);
  let stale = $state(false);
  void import('./SettingsTransfer.svelte').then(
    (m) => (Card = m.default),
    () => (stale = true),
  );
</script>

{#if Card}
  <Card />
{:else if stale}
  <section class="card" data-testid="settings-transfer-stale">
    <p role="status">{t('TelltaleDNS was updated: reload this page.')}</p>
    <button type="button" onclick={() => location.reload()}>{t('Reload')}</button>
  </section>
{:else}
  <section class="card" aria-busy="true">
    <p class="muted small">{t('Loading…')}</p>
  </section>
{/if}
