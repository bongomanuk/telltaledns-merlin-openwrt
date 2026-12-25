<script lang="ts">
  // REQ: OBS-050 (ADR-320) — "What caused this?": for the stretch chosen on the dashboard's chart, the
  // clients and names that added the most queries against the usual (the median of the four equal
  // stretches just before), the answers, and the changes made then. Read on demand from the query log.
  // A client's name narrows the answer to that client, so the names are its names.
  import { untrack } from 'svelte';
  import { api, type S } from '../api';
  import { merge, type Marker } from '../annotations.svelte';
  import ErrorNote from '../components/ErrorNote.svelte';
  import { clock, monthDay, num } from '../format';
  import { own, tk, tr } from '../i18n';
  import { href } from '../router.svelte';
  import { appLink } from '../routes';
  import { logRead } from './logRead';
  import { parseName } from './names';
  const { t, m } = tr('whatChanged');

  let {
    from,
    to,
    scope = '',
    onrange,
    onclose,
  }: {
    /** Unix seconds, `to` exclusive. */
    from: number;
    to: number;
    scope?: string;
    onrange: (from: number, to: number) => void;
    onclose: () => void;
  } = $props();

  const LONGEST = 6 * 3600;
  // The server explains whole minutes and at most six hours.
  const start = $derived(Math.floor(from / 60) * 60);
  const end = $derived(Math.min(Math.ceil(to / 60) * 60, start + LONGEST));
  const length = $derived(end - start);

  let client = $state<{ key: string; name: string } | null>(null);
  let report = $state<S['ChangesReport'] | null>(null);
  let error = $state<unknown>(null);
  // The changes of the stretch itself: it may lie before the chart's own window. `null`: not read.
  let marks = $state<Marker[] | null>(null);
  let seq = 0;
  // The panel takes the focus when it opens, and Close gives it back.
  const opener = document.activeElement as HTMLElement | null;
  const take = (el: HTMLElement) => el.focus({ preventScroll: true });
  function close() {
    onclose();
    opener?.focus();
  }

  const iso = (s: number) => new Date(s * 1000).toISOString();

  async function load(a: number, b: number, sc: string, c: string | undefined) {
    const mine = ++seq;
    // Never the old numbers under the new heading.
    report = null;
    error = null;
    marks = null;
    api
      .annotations({ from: iso(a), to: iso(b), scope: sc || undefined, limit: 500 })
      .then((p) => {
        if (mine === seq) marks = merge(p.items).sort((x, y) => x.time - y.time);
      })
      .catch(() => {});
    try {
      const r = await logRead(
        () => mine === seq,
        () => api.changes({ from: iso(a), to: iso(b), scope: sc || undefined, client: c, limit: 25 }),
      );
      if (mine === seq && r) report = r;
    } catch (e) {
      if (mine === seq) error = e;
    }
  }
  $effect(() => {
    const args = [start, end, scope, client?.key] as const;
    untrack(() => void load(...args));
    return () => void seq++;
  });

  const today = new Date().toDateString();
  const when = (s: number) => (new Date(s * 1000).toDateString() === today ? clock(s) : `${monthDay(s)} ${clock(s)}`);
  const signed = (n: number) => (n > 0 ? `+${num(n)}` : num(n));
  const log = (params: Record<string, string>) => href('/queries', { ...params, from: iso(start), to: iso(end) });

  // The node whose log begins last, when it limits the comparison.
  const who = $derived(report?.limitedBy ? ` (${report.limitedBy})` : '');
  const used = $derived(report?.stretches.filter((s) => s.used).length ?? 0);
  const WHY = {
    before_log: m('the query log does not reach back that far'),
    cut_short: m('not read in time'),
    no_data: m('nothing recorded'),
    partly_logged: m('the log holds only part of it'),
  };
  const why = $derived([...new Set(report?.stretches.flatMap((s) => (s.skipped ? [s.skipped] : [])) ?? [])].map((c) => { const w = own(WHY, c); return (w ? tk(w) : c) + (c === 'before_log' ? who : ''); }).join(', '));

  const STATUS = { blocked: m('blocked'), cached: m('cached'), refreshed: m('refreshed'), forwarded: m('forwarded'), local: m('local'), stale: m('stale') };
  const statusText = (s: string) => {
    const x = own(STATUS, s);
    return x ? tk(x) : s;
  };

  // A pod's search suffixes turn one question into several names: one row, as in the top lists.
  interface NameRow {
    shown: string;
    query: Record<string, string>;
    count: number;
    usual: number | null;
    added: number | null;
    new: boolean;
  }
  const names = $derived.by((): NameRow[] => {
    const rows = new Map<string, NameRow>();
    for (const n of report?.names ?? []) {
      const p = parseName(n.name);
      const key = p.kind === 'expansion' ? `~${p.main}` : n.name;
      const r = rows.get(key);
      if (r) {
        r.count += n.count;
        r.usual = r.usual == null ? null : r.usual + (n.usual ?? 0);
        r.added = r.added == null ? null : r.added + (n.added ?? 0);
        r.new &&= n.new;
        r.query = { name: p.main, match: 'substring' };
      } else {
        rows.set(key, {
          shown: p.kind === 'expansion' ? p.main : n.name,
          query: { name: n.name, match: 'exact' },
          count: n.count,
          usual: n.usual ?? null,
          added: n.added ?? null,
          new: n.new,
        });
      }
    }
    return [...rows.values()].sort((a, b) => (b.added ?? b.count) - (a.added ?? a.count)).slice(0, 10);
  });
  const clients = $derived((report?.clients ?? []).slice(0, 10));
  const compared = $derived(report?.total.usual != null);
  const step = (a: number, b: number) => onrange(Math.floor(a / 60) * 60, Math.ceil(b / 60) * 60);
</script>

<section class="card wc" data-testid="what-changed" aria-label={t('What caused this?')} aria-busy={!report && !error} tabindex="-1" use:take>
  <div class="head">
    <h2>{t('What caused this?')}</h2>
    <span class="range" data-testid="what-changed-range">{when(start)} – {clock(end)}</span>
    <span class="spacer"></span>
    <div class="seg" role="group" aria-label={t('Move or resize the stretch')}>
      <button type="button" onclick={() => step(start - length, end - length)}>{t('Earlier')}</button>
      <button type="button" disabled={end >= Date.now() / 1000} onclick={() => step(start + length, end + length)}>{t('Later')}</button>
      <button type="button" disabled={length >= LONGEST} onclick={() => step(start - length / 2, Math.min(end + length / 2, start - length / 2 + LONGEST))}>{t('Wider')}</button>
      <button type="button" disabled={length <= 120} onclick={() => step(start + length / 4, end - length / 4)}>{t('Narrower')}</button>
    </div>
    <button type="button" class="link" onclick={close}>{t('Close')}</button>
  </div>
  {#if to - start > LONGEST}
    <p class="small muted">{t('At most 6 hours are explained at once: this is the start of the stretch you chose.')}</p>
  {/if}
  {#if client}
    <p class="small">
      {t('Only {client}', { client: client.name })}
      <a href={log({ client: client.key })}>{t('In the query log')}</a>
      · <button type="button" class="link" onclick={() => (client = null)}>{t('Every client')}</button>
    </p>
  {/if}

  {#if error}
    <p class="small muted">{t('This is read from the query log.')}</p>
    <ErrorNote {error} />
    <button type="button" onclick={() => load(start, end, scope, client?.key)}>{t('Try again')}</button>
  {:else if !report}
    <p class="muted" role="status">{t('Reading the query log…')}</p>
  {:else}
    <p class="headline" data-testid="what-changed-total">
      {#if report.total.usual != null}
        {t('{n} queries, usually {usual} ({difference})', { n: num(report.total.count), usual: num(report.total.usual), difference: signed(report.total.count - report.total.usual) })}
      {:else}
        {t('{n} queries. There is nothing earlier to compare with, so these are the busiest.', { n: num(report.total.count) })}
      {/if}
    </p>
    {#if used === 4}
      <p class="small muted">{t('Usual: the middle value of the 4 stretches of the same length just before.')}</p>
    {:else if used > 0}
      <p class="small muted">{t('Usual: the middle value of {n} of the 4 stretches just before. Left out: {why}.', { n: used, why })}</p>
    {:else}
      <p class="small muted">{t('The 4 stretches just before are left out: {why}.', { why })}</p>
    {/if}
    {#if report.truncated}
      <p class="notice warn small">{t('Partial: {reason}.', { reason: report.truncatedReason ?? '' })}</p>
    {/if}
    {#if report.missingNodes.length}
      <p class="notice warn small">{t('Without {nodes}: they didn’t answer, so their queries are not counted here.', { nodes: report.missingNodes.join(', ') })}</p>
    {/if}
    {#if report.coveredFromUnixSeconds != null && report.coveredFromUnixSeconds > start}
      <p class="notice warn small">{t('The query log read here reaches back only to {time}.', { time: when(report.coveredFromUnixSeconds) })}{who}</p>
    {/if}
    {#if report.loggedPercent != null && report.loggedPercent < 90}
      <p class="small muted">{t('The query log holds {n}% of the queries counted in this stretch. Excluded names and devices are counted but not logged, and the newest queries take some seconds to be written.', { n: num(Math.round(report.loggedPercent)) })}</p>
    {/if}

    <div class="cols">
      {#if !client}
        <div data-testid="what-changed-clients">
          <h3>{compared ? t('Clients that rose') : t('Busiest clients')}</h3>
          {#if report.clientsHidden}
            <p class="small muted">{t('The query log’s privacy level hides clients.')}</p>
          {:else if !clients.length}
            <p class="empty">{compared ? t('No client asked more than usual.') : t('Nothing logged.')}</p>
          {:else}
            <ul>
              {#each clients as c (c.client)}
                <li>
                  <button type="button" class="link who" title={c.client} translate="no" onclick={() => (client = { key: c.client, name: c.name ?? c.client })}>{c.name ?? c.client}</button>
                  {#if c.nameCurrent}<span class="badge warn" title={t('Who holds {address} now. Another device may have held it then.', { address: c.client })}>{t('name as of now')}</span>{/if}
                  {#if c.new}<span class="badge info">{t('new')}</span>{/if}
                  <span class="nums">
                    {#if c.added != null}<b>{signed(c.added)}</b> <span class="muted">{num(c.usual)} → {num(c.count)}{#if c.sharePercent != null}{' · '}{t('{n}% of the rise', { n: num(Math.round(c.sharePercent)) })}{/if}</span>
                    {:else}<b>{num(c.count)}</b>{/if}
                  </span>
                  <a class="small" href={log({ client: c.client })}>{t('Queries')}</a>
                </li>
              {/each}
            </ul>
          {/if}
        </div>
      {/if}
      <div data-testid="what-changed-names">
        <h3>{compared ? t('Names that rose') : t('Most asked names')}</h3>
        {#if report.namesHidden}
          <p class="small muted">{t('At this privacy level the query log stores names as hashes, so none are shown.')}</p>
        {:else if !names.length}
          <p class="empty">{compared ? t('No name was asked more than usual.') : t('Nothing logged.')}</p>
        {:else}
          <ul>
            {#each names as n (n.shown + (n.query.match ?? ''))}
              <li>
                <a class="who" translate="no" href={log(client ? { ...n.query, client: client.key } : n.query)}>{n.shown}</a>
                {#if n.new}<span class="badge info">{t('new')}</span>{/if}
                <span class="nums">
                  {#if n.added != null}<b>{signed(n.added)}</b> <span class="muted">{num(n.usual)} → {num(n.count)}</span>
                  {:else}<b>{num(n.count)}</b>{/if}
                </span>
              </li>
            {/each}
          </ul>
        {/if}
      </div>
      <div data-testid="what-changed-answers">
        <h3>{t('Answers')}</h3>
        <ul>
          {#each report.statuses as s (s.status)}
            <li>
              <span class="who">{statusText(s.status)}</span>
              <span class="nums"><b>{num(s.count)}</b>{#if s.usual != null} <span class="muted">{t('usually {n}', { n: num(s.usual) })}</span>{/if}</span>
            </li>
          {/each}
        </ul>
        <h3>{t('Changes in this stretch')}</h3>
        {#if !marks}
          <p class="small muted">{t('Not read.')}</p>
        {:else if !marks.length}
          <p class="small muted">{t('None recorded.')}</p>
        {:else}
          <ul>
            {#each marks.slice(0, 8) as c, i (i)}
              {@const link = appLink(c.href)}
              <li>
                <span class="muted">{clock(c.time)}</span>
                <span class="who" translate="no">{#if link}<a href={link}>{c.summary}</a>{:else}{c.summary}{/if}{#if c.actor} · {c.actor}{/if}</span>
              </li>
            {/each}
          </ul>
        {/if}
      </div>
    </div>
    <p class="small muted">{t('From the query log of each node that answered, and the logs delivered to it. Device names are the ones each address has now.')}</p>
  {/if}
</section>

<style>
  .wc {
    padding: 14px 18px;
    display: grid;
    gap: 8px;
    min-width: 0;
  }
  .wc p {
    margin: 0;
  }
  .head {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px 12px;
  }
  .head h2 {
    margin: 0;
    padding: 0;
    font-size: 14px;
  }
  .head h2::before {
    display: none;
  }
  .range {
    font-variant-numeric: tabular-nums;
  }
  .headline {
    font-size: 17px;
    font-weight: 600;
  }
  .cols {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(min(100%, 270px), 1fr));
    gap: 8px 28px;
  }
  .cols > div {
    min-width: 0;
  }
  h3 {
    margin: 8px 0 4px;
    font-size: 13px;
  }
  ul {
    list-style: none;
    margin: 0;
    padding: 0;
  }
  li {
    display: flex;
    flex-wrap: wrap;
    align-items: baseline;
    gap: 2px 8px;
    padding: 5px 0;
    border-bottom: 1px solid var(--surface-2);
  }
  .who {
    min-width: 0;
    overflow-wrap: anywhere;
    text-align: start;
  }
  .nums {
    margin-inline-start: auto;
    font-variant-numeric: tabular-nums;
    font-size: 12.5px;
  }
</style>
