<script lang="ts">
  // REQ: OPS-005 (ADR-048, ADR-069, ADR-280) — informs operators/admins when configuration is
  // managed by GitOps so UI edits never silently contend with Argo CD / Flux.
  import { can } from '../session.svelte';
  import { gitops } from '../gitops.svelte';
  import { tr } from '../i18n';
  const { t } = tr('gitopsNotice');

  let {
    role = 'operator',
    mode = 'auto',
  }: {
    role?: 'operator' | 'admin';
    mode?: 'auto' | 'locked' | 'node';
  } = $props();

  const effective = $derived(
    mode === 'auto' ? (gitops.locked ? 'locked' : gitops.nodeManaged ? 'node' : null) : mode === 'locked' ? (gitops.locked ? 'locked' : null) : gitops.nodeManaged ? 'node' : null,
  );
  const show = $derived(can(role) && effective !== null);
</script>

{#if show}
  <p class="notice warn small gitops-notice" role="note" data-testid="gitops-notice" data-gitops={effective}>
    {#if effective === 'locked'}
      {t('This cluster\'s configuration is managed in Git. Edit it in your Git repository so changes do not drift — editing from the UI is disabled.')}
    {:else}
      {t('This node\'s configuration comes from Git. Changes saved in the UI override the Git file locally and can drift on sync until copied into your Git repository.')}
    {/if}
  </p>
{/if}

<style>
  .gitops-notice {
    margin: 0 0 10px;
  }
</style>
