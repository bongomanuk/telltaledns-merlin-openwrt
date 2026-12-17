<script lang="ts">
  // REQ: OPS-014 (ADR-182, ADR-288) — Settings → System → Version and updates: "Update to {latest}" for a standalone native node whose
  // root update service is on. A chunk of its own (`UpdateNowStub.svelte`); the page mounts it only for an administrator, a native
  // install outside a cluster, and a newer build on the node's channel. The page asks for no password: the service installs only a
  // signed build newer than the node's own, on its own channel, and the request is audited.
  //
  // The steps: read the node's state (`GET /nodes/local/update`); a dry run when the dialog opens (every check the node makes, nothing
  // written); a confirmation that says what happens to the node; the request; then a read every 2 seconds until the service records
  // the run (`last.id` equal to the id of the request) or the run's own 16 minutes are over (the node's `RUNNING_MS`). A moment with
  // neither a waiting request nor a matching run is "waiting", not an error; so is a read that fails while the node restarts. The
  // page never offers a version other than the one the index names for this node's channel, and none while one is held back.
  import { onDestroy, tick } from 'svelte';
  import { api, ApiError, type S } from '../api';
  import { dateTime } from '../format';
  import { poll } from '../poll';
  import { tr } from '../i18n';
  import T from '../i18n/T.svelte';
  import Drawer from './Drawer.svelte';
  import ErrorNote from './ErrorNote.svelte';
  import HelpButton from './HelpButton.svelte';
  const { t } = tr('updateNow');

  let { latest }: { latest: string } = $props();

  /** The read's interval. */
  const EVERY_MS = 2000;
  /** A run's own limit (the update service's 16-minute unit limit: `RUNNING_MS` in `node_update.rs`). */
  const RUN_MS = 16 * 60 * 1000;
  /** Reads that all fail for this long: the node may be rolling back on its own. */
  const SILENT_MS = 5 * 60 * 1000;
  /** A request still waiting after this long: the update service has not picked it up. */
  const PICKUP_MS = 60 * 1000;

  type Phase = 'idle' | 'checking' | 'blocked' | 'confirm' | 'sending' | 'running' | 'done';
  type Outcome = 'updated' | 'mismatch' | 'rolled_back' | 'failed' | 'refused' | 'unavailable' | 'up_to_date' | 'timeout';

  /** The states of a run that end it, other than `updated`. */
  const ENDED: Outcome[] = ['rolled_back', 'failed', 'refused', 'unavailable', 'up_to_date'];

  let node = $state<S['NodeUpdate'] | null>(null);
  let loaded = $state(false);
  let loadError = $state<unknown>(null);
  let open = $state(false);
  let phase = $state<Phase>('idle');
  let problem = $state<unknown>(null);
  let target = $state('');
  let step = $state<'waiting' | 'installing' | 'restarting'>('waiting');
  let pendingStale = $state(false);
  let silent = $state(false);
  let signedOut = $state(false);
  let outcome = $state<Outcome | null>(null);
  let run = $state<S['NodeUpdateRun'] | null>(null);
  let runVersion = $state('');
  let trigger = $state<HTMLButtonElement | undefined>();
  let showBtn = $state<HTMLButtonElement | undefined>();

  let requestId: string | null = null;
  let startedAt = 0;
  let failingSince: number | null = null;
  let stop: (() => void) | undefined;
  let reloadTimer: ReturnType<typeof setTimeout> | undefined;
  let opened = 0;

  const ms = (rfc3339: string, otherwise: number) => {
    const v = Date.parse(rfc3339);
    return Number.isFinite(v) ? v : otherwise;
  };

  async function load() {
    try {
      node = await api.nodeUpdate();
      loadError = null;
    } catch (e) {
      loadError = e;
    } finally {
      loaded = true;
    }
    // A request that waits, or a run that is under way (a page reloaded, or a second tab): the card follows it (its status line and "Show
    // progress"; the dialog is not opened for the person). Times here are the node's (`requestedAt`, `at`) read against this browser's clock, so
    // a clock that is off by minutes shifts the 16 minutes: a request older than that is left to the button (the dry run says why it
    // cannot be asked again until the node drops the request) and is never followed, so shutting the dialog cannot bring it back.
    if (node && phase === 'idle') {
      const now = Date.now();
      const p = node.pending;
      const l = node.last;
      if (p && now - ms(p.requestedAt, now) < RUN_MS) begin(p.id, p.to, ms(p.requestedAt, now));
      else if (l && l.state === 'installing' && now - ms(l.at, 0) < RUN_MS) begin(l.id, l.to, ms(l.at, now));
    }
  }
  void load();

  /** The request is with the service: read its state until it is recorded. */
  function begin(id: string | null, to: string, since: number) {
    requestId = id;
    target = to;
    startedAt = since;
    failingSince = null;
    step = 'waiting';
    pendingStale = false;
    silent = false;
    signedOut = false;
    outcome = null;
    run = null;
    problem = null;
    phase = 'running';
    stop?.();
    stop = poll(tick_, EVERY_MS);
  }

  function finish(o: Outcome, r: S['NodeUpdateRun'] | null, version: string) {
    stop?.();
    stop = undefined;
    run = r;
    runVersion = version;
    outcome = o;
    phase = 'done';
    // The embedded UI changed with the binary: load the new one.
    if (o === 'updated') reloadTimer = setTimeout(() => location.reload(), 1500);
  }

  async function tick_() {
    const now = Date.now();
    if (now - startedAt > RUN_MS) {
      finish('timeout', null, '');
      return;
    }
    let n: S['NodeUpdate'];
    try {
      n = await api.nodeUpdate();
    } catch (e) {
      if (phase !== 'running') return;
      // The node is restarting (the read fails), or the session is gone: keep trying until the run's time is over.
      signedOut = e instanceof ApiError && e.status === 401;
      failingSince ??= now;
      silent = now - failingSince >= SILENT_MS;
      step = 'restarting';
      return;
    }
    if (phase !== 'running') return;
    failingSince = null;
    silent = false;
    signedOut = false;
    const l = n.last;
    const mine = l && (requestId ? l.id === requestId : l.to === target && ms(l.at, 0) >= startedAt - 5000);
    if (l && mine) {
      if (l.state === 'installing') {
        step = 'installing';
        run = l;
        return;
      }
      if (l.state === 'updated') return finish(n.version === target ? 'updated' : 'mismatch', l, n.version);
      const o = ENDED.find((s) => s === l.state);
      if (o) return finish(o, l, n.version);
    }
    step = 'waiting';
    const p = n.pending;
    // `requestedAt` is the node's clock, `now` this browser's: a skew moves the minute, no more.
    pendingStale = !!p && (!requestId || p.id === requestId) && now - ms(p.requestedAt, now) > PICKUP_MS;
  }

  async function openDialog() {
    const mine = ++opened;
    target = latest;
    problem = null;
    outcome = null;
    run = null;
    phase = 'checking';
    open = true;
    try {
      const a = await api.nodeUpdateDryRun(latest);
      if (mine !== opened || phase !== 'checking') return;
      if (a.state === 'up_to_date') {
        outcome = 'up_to_date';
        phase = 'done';
      } else phase = 'confirm';
    } catch (e) {
      if (mine !== opened || phase !== 'checking') return;
      problem = e;
      phase = 'blocked';
    }
  }

  async function send() {
    problem = null;
    phase = 'sending';
    try {
      const a = await api.requestNodeUpdate(target);
      if (a.state === 'up_to_date') {
        outcome = 'up_to_date';
        phase = 'done';
        return;
      }
      begin(a.pending?.id ?? null, target, Date.now());
    } catch (e) {
      problem = e;
      phase = 'confirm';
      // Another request is already with the service (a second tab, `ctl upgrade`): follow that one instead of asking again.
      if (e instanceof ApiError && e.code === 'update_in_progress') {
        phase = 'idle';
        void load();
      }
    }
  }

  function close() {
    // The request is on its way: shutting the dialog now would leave an answer with nowhere to go.
    if (phase === 'sending') return;
    open = false;
    // A run goes on while the dialog is shut (the card says how it is going), and the page is about to reload after a success.
    if (phase === 'running' || outcome === 'updated') {
      void tick().then(() => showBtn?.focus());
      return;
    }
    ++opened;
    const refresh = phase === 'done';
    phase = 'idle';
    problem = null;
    outcome = null;
    run = null;
    if (refresh) void load();
    void tick().then(() => trigger?.focus());
  }

  onDestroy(() => {
    stop?.();
    clearTimeout(reloadTimer);
  });

  /** `install.sh` options for the node's own update channel (from the node, not the build): an edge node says so, and a stable node that runs an edge build must say which. */
  const installCmd = $derived.by(() => {
    const edgeBuild = (node?.version ?? '').includes('-edge.');
    const onEdge = (node?.channel ?? (edgeBuild ? 'edge' : 'stable')) === 'edge';
    return `sudo sh install.sh ${onEdge ? '--edge ' : edgeBuild ? '--stable ' : ''}--cluster-updates`;
  });
  const until = $derived(node?.held ? dateTime(ms(node.held.until, Date.now()) / 1000) : '');
</script>

{#snippet ver(x: string)}<span class="mono" translate="no">{x}</span>{/snippet}
{#snippet cmd(x: string)}<code translate="no">{x}</code>{/snippet}

<!-- What the update is doing, or how it ended: the dialog's live region, and the card's line while the dialog is shut. -->
{#snippet status()}
  {#if phase === 'checking'}
    <T ctx="updateNow" msg={'Checking that this node can install <ver>{version}</ver>…'} params={{ version: target }} {ver} />
  {:else if phase === 'sending'}
    {t('Sending the request…')}
  {:else if phase === 'running'}
    {#if signedOut}
      {t('Your session ended. Sign in again to see how the update went.')}
    {:else if silent}
      {t('The node has not answered for over 5 minutes. It may be rolling the update back on its own: do not power-cycle it.')}
    {:else if step === 'restarting'}
      {t('The node is restarting. This page asks again every 2 seconds.')}
    {:else if step === 'installing'}
      <T ctx="updateNow" msg={'Installing <ver>{version}</ver>. The node restarts when the files are in place.'} params={{ version: target }} {ver} />
    {:else}
      {t('Waiting for the update service to pick up the request.')}
      {#if pendingStale}
        <T ctx="updateNow" msg={'It has not picked it up yet: on the node, check <cmd>systemctl status telltale-update.path</cmd>.'} {cmd} />
      {/if}
    {/if}
  {:else if phase === 'done'}
    {#if outcome === 'updated'}
      <T ctx="updateNow" msg={'Updated to <ver>{version}</ver>. Reloading this page…'} params={{ version: target }} {ver} />
    {:else if outcome === 'mismatch'}
      <T
        ctx="updateNow"
        msg={'The update service recorded <ver>{to}</ver> as installed, but this node still runs <ver>{version}</ver>: its restart may have failed. On the node, as root, run <cmd>systemctl restart telltale</cmd>.'}
        params={{ to: target, version: runVersion }}
        {ver}
        {cmd}
      />
    {:else if outcome === 'rolled_back'}
      <T
        ctx="updateNow"
        msg={'The new build did not come up healthy, so the update service put the previous build back: this node runs <ver>{version}</ver> again. <ver>{to}</ver> is held back for 24 hours.'}
        params={{ to: target, version: runVersion }}
        {ver}
      />
    {:else if outcome === 'failed'}
      <T ctx="updateNow" msg={'The update failed. On the node, <cmd>journalctl -u telltale-update</cmd> has the details.'} {cmd} />
    {:else if outcome === 'refused'}
      {t('The update service refused the request.')}
    {:else if outcome === 'unavailable'}
      {t('That build is no longer available.')}
    {:else if outcome === 'up_to_date'}
      <T ctx="updateNow" msg={'This node already runs <ver>{version}</ver>.'} params={{ version: target }} {ver} />
    {:else if outcome === 'timeout'}
      <T ctx="updateNow" msg={'The node reported no result within 16 minutes. On the node, <cmd>journalctl -u telltale-update</cmd> shows what happened.'} {cmd} />
    {/if}
  {/if}
{/snippet}

<div class="update-now" data-testid="update-now">
  {#if !loaded}
    <p class="muted small" aria-busy="true">{t('Checking the update service…')}</p>
  {:else if loadError}
    <ErrorNote error={loadError} />
  {:else if node}
    {#if phase === 'running' || phase === 'done'}
      {#if !open}
        <p class="small" role="status" data-testid="update-card-status">{@render status()}</p>
        <button type="button" class="small" bind:this={showBtn} onclick={() => (open = true)} data-testid="update-show">{phase === 'running' ? t('Show progress') : t('Show result')}</button>
      {/if}
    {:else if !node.enabled}
      <p class="small" data-testid="update-service-off">
        {t('Updates from the web UI need the update service. If this node was installed with install.sh, run as root:')}
        <code class="mono" translate="no">{installCmd}</code>
        <HelpButton id="updates" />
      </p>
    {:else if node.held && node.held.to === latest}
      <p class="small" data-testid="update-held">
        <T ctx="updateNow" msg={'<ver>{version}</ver> is held back on this node until {when}.'} params={{ version: node.held.to, when: until }} {ver} />
        <span class="muted" translate="no">{node.held.why}</span>
      </p>
    {:else}
      <button type="button" class="primary small" bind:this={trigger} onclick={openDialog} data-testid="update-now-btn">
        <T ctx="updateNow" msg={'Update to <ver>{version}</ver>'} params={{ version: latest }} {ver} />
      </button>
    {/if}
  {/if}

  {#if open}
    <Drawer title={t('Update this node')} onclose={close}>
      <div class="dialog" data-testid="update-dialog">
        {#if phase === 'confirm' || phase === 'sending'}
          <p>
            <T ctx="updateNow" msg={'This installs <ver>{version}</ver> on this node, which runs <ver>{current}</ver> now.'} params={{ version: target, current: node?.version }} {ver} />
          </p>
          <ul>
            <li>{t('The node restarts, which interrupts DNS on this node for a moment.')}</li>
            <li>{t('If the new build does not come up healthy, the update service puts the previous one back, and this node then holds that version back for 24 hours.')}</li>
            <li>{t('Alerts about this node may fire while it restarts: there is no maintenance window.')}</li>
          </ul>
        {/if}
        <div class="state" role="status" aria-live="polite" data-testid="update-status">{@render status()}</div>
        {#if phase === 'done' && run?.error}
          <div class="detail" translate="no" data-testid="update-error">
            <ErrorNote error={run.error} quiet />
          </div>
        {/if}
        {#if problem}<ErrorNote error={problem} />{/if}
        <div class="row">
          {#if phase === 'confirm' || phase === 'sending' || phase === 'running'}
            <button
              type="button"
              class="primary"
              disabled={phase !== 'confirm'}
              aria-busy={phase !== 'confirm'}
              onclick={send}
              data-testid="update-confirm">{phase === 'confirm' ? t('Update now') : t('Updating…')}</button
            >
          {/if}
          <button type="button" disabled={phase === 'sending'} onclick={close} data-testid="update-close">{phase === 'confirm' ? t('Cancel') : t('Close')}</button>
        </div>
      </div>
    </Drawer>
  {/if}
</div>

<style>
  .dialog {
    display: grid;
    gap: 12px;
  }
  .dialog ul {
    margin: 0;
    padding-inline-start: 20px;
    display: grid;
    gap: 4px;
  }
  .state:empty {
    display: none;
  }
  .row {
    display: flex;
    gap: 8px;
  }
  .detail {
    overflow-wrap: anywhere;
  }
</style>
