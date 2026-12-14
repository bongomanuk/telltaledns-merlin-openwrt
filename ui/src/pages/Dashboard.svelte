<script lang="ts">
  // REQ: API-005 (ADR-274) — the dashboard has one version. A choice of the previous page that an
  // earlier build kept in this browser (`dashboard.view`) is cleared here, and `?view=legacy` or
  // `?view=new` in the address changes nothing: the one dashboard is shown.
  import DashboardCalm from './DashboardCalm.svelte';

  try {
    localStorage.removeItem('dashboard.view');
  } catch {
    // Private windows and blocked storage: nothing was kept.
  }
</script>

<DashboardCalm />
