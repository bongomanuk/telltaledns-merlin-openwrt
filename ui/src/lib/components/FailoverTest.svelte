<script module lang="ts">
  // REQ: UPS-014, API-004 (ADR-277, T44.8) — the results dismissed in this browser tab, by id. They live as long as the page (leaving the
  // Upstreams page and coming back finds them) and in `sessionStorage` (a reload finds them too); a browser that keeps nothing keeps
  // them for the page only.
  const DISMISSED = 'telltale.failoverDismissed';
  function remembered(): string[] {
    try {
      const v: unknown = JSON.parse(sessionStorage.getItem(DISMISSED) ?? '[]');
      return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];
    } catch {
      return [];
    }
  }
  const dismissed = new Set<string>(remembered());
  function remember() {
    try {
      sessionStorage.setItem(DISMISSED, JSON.stringify([...dismissed].slice(-20)));
    } catch {
      // Not kept: the set above still holds for the page.
    }
  }
</script>

<script lang="ts">
  // REQ: UPS-014, API-004 (ADR-277, T44.8) — an admin starts a timed failover test of a group's backups from the Upstreams page: the
  // panel runs the dry run when it opens, each time a choice changes and on the page's own rhythm, and shows the server's preview and
  // checks as it composed them; a bar shows the running test (the server's status line) with End test now; when it ends the result
  // stays until it is dismissed. Everything the server composes (preview, checks, status line, summary, verdict) is shown as it sent it.
  import { tick } from 'svelte';
  import { api, type S } from '../api';
  import { nodeChoice } from '../nodes';
  import { duration, ms, num } from '../format';
  import { own, tr } from '../i18n';
  import { poll } from '../poll';
  import { useBusy } from '../ui-helpers.svelte';
  import ErrorNote from './ErrorNote.svelte';
  const { t } = tr('failoverTest');

  let {
    groups,
    words,
  }: {
    /** The groups that have backups (the page asks for none else). */
    groups: string[];
    /** Words the Upstreams page already has: the page reads them in its own context. */
    words: { group: string; node: string; upstream: string; failures: string; backupOf: (group: string) => string };
  } = $props();

  type Result = S['FailoverTestResult'];
  const LENGTHS = [30, 60, 120, 300];
  // A result found when the page opens is shown only while it is this fresh.
  const FRESH_MS = 10 * 60 * 1000;
  const tone: Record<string, string> = { passed: 'ok', partly: 'warn', failed: 'bad' };

  // The panel: the choices, the answer to the dry run for them, and the refusal of a start.
  let open = $state(false);
  let group = $state('');
  let node = $state('local');
  let secs = $state(60);
  let probesOnly = $state(false);
  let nodes = $state<S['ClusterNode'][]>([]);
  let preview = $state<S['FailoverTestStart'] | null>(null);
  let previewError = $state<unknown>(null);
  let startError = $state<unknown>(null);
  let opener = $state<HTMLButtonElement | undefined>();
  const chosen = $derived(groups.includes(group) ? group : (groups[0] ?? ''));
  // A witness only votes and a node that is down cannot take a test.
  const offered = $derived(nodes.filter((n) => !n.witness && (n.up || n.thisNode)));
  const ready = $derived(!!preview && preview.checks.every((c) => c.ok));
  const starting = useBusy();
  const ending = useBusy();
  const request = () => ({ group: chosen, forSecs: secs, probesOnly });

  // What the nodes this page reads say, by the id the API takes (`local`, or a node's ID): this node, the one the panel looked at, the
  // one a test was started on from here. The page asks no node for a test it was not told of.
  let states = $state<Record<string, S['FailoverTestState']>>({});
  let finished = $state<Record<string, Result>>({});
  let readError = $state<unknown>(null);
  const watched = new Set<string>(['local']);
  const seen = new Set<string>();
  const running = $derived(Object.entries(states).flatMap(([at, s]) => (s.active ? [{ at, test: s.active }] : [])));
  const shown = $derived(Object.values(finished).sort((a, b) => Date.parse(b.ended) - Date.parse(a.ended)));

  /** The newest result of a node is shown when this page saw its test run, or when it ended a few minutes ago. */
  function keep(r: Result) {
    if (dismissed.has(r.id) || r.id in finished) return;
    if (seen.has(r.id) || Date.now() - Date.parse(r.ended) < FRESH_MS) finished[r.id] = r;
  }
  async function load() {
    const ids = [...watched];
    const read = await Promise.allSettled(ids.map((id) => api.failoverTest(id)));
    const next: Record<string, S['FailoverTestState']> = {};
    let failed: unknown = null;
    read.forEach((r, i) => {
      if (r.status === 'fulfilled') next[ids[i]] = r.value;
      else failed ??= r.reason;
    });
    for (const s of Object.values(next)) {
      if (s.active) seen.add(s.active.id);
      if (s.recent[0]) keep(s.recent[0]);
    }
    states = { ...states, ...next };
    readError = failed;
  }
  // Every 2 s while a test is shown as running, else with the page's own rhythm (a boolean: the timer is set again only when it flips).
  // Each turn reads the nodes and, while the panel is open, asks the dry run again: a check that has come right since the panel opened
  // turns Start test on without a new choice.
  const fast = $derived(running.length > 0);
  async function turn() {
    await load();
    if (open) ask(true);
  }
  $effect(() => poll(turn, fast ? 2000 : 10_000));

  function watch(at: string) {
    if (watched.has(at)) return;
    watched.add(at);
    void load();
  }

  // The dry run: when the panel opens and whenever a choice changes the question (the old answer goes at once); the page's rhythm asks the
  // same question again (`again`) and keeps the old answer until the new one comes. The answer to an earlier question that comes late
  // is dropped, a preview and a refusal alike.
  let asked = 0;
  function ask(again: boolean) {
    const body = request();
    const at = node;
    const mine = ++asked;
    if (!again) {
      preview = null;
      previewError = null;
      startError = null;
      watch(at);
    }
    api.startFailoverTest(at, body, true).then(
      (r) => {
        if (mine !== asked) return;
        preview = r;
        previewError = null;
      },
      (e) => {
        if (mine !== asked) return;
        preview = null;
        previewError = e;
      },
    );
  }
  $effect(() => {
    if (open) ask(false);
  });

  let nodesRead = false;
  function toggle() {
    open = !open;
    if (!open || nodesRead) return;
    nodesRead = true;
    api
      .cluster()
      .then((v) => (nodes = v.enabled ? (v.nodes ?? []) : []))
      .catch(() => (nodes = []));
  }
  const go = () =>
    starting.run(async () => {
      startError = null;
      const at = node;
      try {
        const r = await api.startFailoverTest(at, request(), false);
        seen.add(r.id);
        watched.add(at);
        open = false;
        opener?.focus();
        await load();
      } catch (e) {
        startError = e;
      }
    });
  /** The button that was pressed goes with its bar or its result: the focus moves to the opener, not to the page. */
  async function refocus(from: Element | null) {
    await tick();
    if (from && !from.isConnected) opener?.focus();
  }
  const endNow = (at: string) =>
    ending.run(async () => {
      const from = document.activeElement;
      try {
        const r = await api.endFailoverTest(at);
        if (dismissed.delete(r.id)) remember();
        finished[r.id] = r;
        await load();
      } catch (e) {
        await load();
        readError = e;
      }
      await refocus(from);
    });
  function dismiss(id: string) {
    const from = document.activeElement;
    dismissed.add(id);
    remember();
    delete finished[id];
    void refocus(from);
  }
</script>

<div class="failover" data-testid="failover">
  {#each running as { at, test } (`${at}|${test.id}`)}
    <div class="notice bar" data-testid="failover-bar">
      <span data-testid="failover-status">{test.statusLine}</span>
      <button onclick={() => endNow(at)} disabled={ending.on} data-testid="failover-end">{t('End test now')}</button>
    </div>
  {/each}
  {#each shown as r (r.id)}
    {@const frame = (r.verdict && own(tone, r.verdict)) || ''}
    <div class="notice {frame} result" role="status" data-testid="failover-result">
      <p data-testid="failover-summary">{r.summary}</p>
      <div class="row small">
        {#if r.verdict}<span class="badge {own(tone, r.verdict) ?? ''}" translate="no" data-testid="failover-verdict">{r.verdict}</span>{/if}
        {#each r.probeResults ?? [] as p, i (i)}<span class="chip" translate="no" data-testid="failover-probe">{p.backup}: {p.result}, {ms(p.ms)}</span>{/each}
      </div>
      <div class="table-wrap">
        <table class="compact" data-testid="failover-upstreams">
          <thead>
            <tr><th>{words.upstream}</th><th class="num">{t('Answers')}</th><th class="num">{words.failures}</th></tr>
          </thead>
          <tbody>
            {#each r.upstreams as u (u.name)}
              <tr>
                <td><strong translate="no">{u.name}</strong> {#if u.role === 'backup'}<span class="chip">{words.backupOf(r.group)}</span>{/if}</td>
                <td class="num">{num(u.won)}</td>
                <td class="num">{num(u.failures)}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
      <button class="link small" onclick={() => dismiss(r.id)}>{t('Dismiss')}</button>
    </div>
  {/each}
  <ErrorNote error={readError} />
  <div class="row">
    <button bind:this={opener} aria-expanded={open} onclick={toggle} data-testid="failover-open">{t('Test failover')}</button>
  </div>
  {#if open}
    <div class="notice panel" role="group" aria-label={t('Test failover')} data-testid="failover-panel">
      <div class="row">
        <label class="field">
          {words.group}
          <select value={chosen} onchange={(e) => (group = e.currentTarget.value)} data-testid="failover-group">
            {#each groups as g (g)}<option value={g} translate="no">{g}</option>{/each}
          </select>
        </label>
        {#if offered.length > 1}
          <label class="field">
            {words.node}
            <select bind:value={node} data-testid="failover-node">
              {#each offered as n (n.nodeId)}<option value={n.thisNode ? 'local' : n.nodeId} translate="no">{nodeChoice(n)}</option>{/each}
            </select>
          </label>
        {/if}
      </div>
      <div class="row presets" role="radiogroup" aria-label={t('Test failover')}>
        {#each LENGTHS as s (s)}
          <label class="seg-item"><input type="radio" name="failover-secs" value={s} bind:group={secs} /> {duration(s)}</label>
        {/each}
      </div>
      <label class="check"><input type="checkbox" bind:checked={probesOnly} data-testid="failover-probes-only" /> {t('Probes only')}</label>
      {#if preview}
        <div class="preview" data-testid="failover-preview">
          <p>{preview.preview}</p>
          <ul class="checks">
            {#each preview.checks as c (c.code)}
              <li class:fail={!c.ok} data-testid="failover-check"><span aria-hidden="true">{c.ok ? '✓' : '✗'}</span> {c.detail}</li>
            {/each}
          </ul>
        </div>
      {/if}
      <ErrorNote error={previewError ?? startError} />
      <div class="row">
        <button class="primary" onclick={go} disabled={!ready || starting.on} data-testid="failover-start">{t('Start test')}</button>
      </div>
    </div>
  {/if}
</div>

<style>
  .failover {
    display: grid;
    gap: 8px;
    justify-items: start;
  }
  .failover > * {
    max-width: 100%;
  }
  .bar,
  .result,
  .panel {
    max-width: 680px;
    overflow-wrap: anywhere;
  }
  .bar {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    align-items: center;
  }
  .result p,
  .preview p {
    margin: 6px 0;
  }
  .presets {
    gap: 10px;
    margin: 8px 0;
  }
  .seg-item {
    display: inline-flex;
    gap: 4px;
    align-items: center;
  }
  .field {
    display: flex;
    flex-direction: column;
    gap: 4px;
    margin: 4px 0;
  }
  .check {
    display: flex;
    gap: 6px;
    align-items: baseline;
    margin: 8px 0;
  }
  .checks {
    list-style: none;
    padding: 0;
    margin: 6px 0;
  }
  .checks li.fail {
    color: var(--bad);
  }
  .chip {
    display: inline-block;
    padding: 0 6px;
    margin: 1px 4px 1px 0;
    border-radius: 999px;
    background: var(--surface-2);
  }
</style>
