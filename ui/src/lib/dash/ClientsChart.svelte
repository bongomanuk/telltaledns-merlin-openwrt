<script lang="ts">
  // REQ: OBS-051 (ADR-321) — the dashboard chart by client: the 6 busiest clients of the range stacked,
  // and everyone else. Read from the query log when this view is shown, and then at most once a minute
  // (never at the dashboard's own pace). Where it can't be drawn, it says why.
  import { api, type S } from '../api';
  import type { Marker } from '../annotations.svelte';
  import ErrorNote from '../components/ErrorNote.svelte';
  import { clock, monthDay } from '../format';
  import { tr } from '../i18n';
  import { poll } from '../poll';
  import { href } from '../router.svelte';
  import { appLink } from '../routes';
  import type { Range } from './data.svelte';
  import { logRead } from './logRead';
  import SmoothChart from './SmoothChart.svelte';
  import type { RawSeries } from './smooth';
  const { t } = tr('clientsChart');

  let {
    range,
    scope = '',
    group = '',
    markers = [],
    onselect,
    selected = null,
  }: {
    range: Range;
    scope?: string;
    /** The "Top lists for" group, which does not narrow this view. */
    group?: string;
    markers?: Marker[];
    onselect?: (from: number, to: number) => void;
    selected?: { from: number; to: number } | null;
  } = $props();

  const LONGEST = 48 * 3600;
  const tooLong = $derived(range.secs > LONGEST);
  let report = $state<S['BreakdownReport'] | null>(null);
  let error = $state<unknown>(null);
  let seq = 0;

  $effect(() => {
    const from = range.from;
    const sc = scope;
    report = null;
    error = null;
    if (tooLong) return;
    const mine = ++seq;
    let at = 0;
    const stop = poll(async () => {
      // Coming back to the tab does not read again within the minute.
      if (Date.now() - at < 60_000) return;
      at = Date.now();
      try {
        const r = await logRead(
          () => mine === seq,
          () => api.breakdown({ by: 'client', from, scope: sc || undefined, top: 6 }),
        );
        if (mine !== seq || !r) return;
        report = r;
        error = null;
      } catch (e) {
        if (mine !== seq) return;
        error = e;
      }
    }, 60_000);
    return () => {
      seq++;
      stop();
    };
  });

  const series = $derived.by((): RawSeries[] => {
    const r = report;
    if (!r?.times.length) return [];
    const from = new Date(r.times[0] * 1000).toISOString();
    const to = new Date((r.times[r.times.length - 1] + r.bucketSeconds) * 1000).toISOString();
    const out: RawSeries[] = r.series.map((s, i) => {
      const name = s.name ?? s.key;
      const link = href('/queries', { client: s.key, from, to });
      return {
        key: s.key,
        label: s.nameCurrent ? t('{name} (name as of now)', { name }) : name,
        named: true,
        color: `--cat-${i + 1}`,
        values: s.values.map((v) => v ?? null),
        // A very long workload name leaves no room for the times in a link.
        href: appLink(link) ? link : href('/queries', { client: s.key }),
      };
    });
    if (r.other.some((v) => (v ?? 0) > 0)) out.push({ key: '~other', label: t('Other clients'), color: '--s-other', values: r.other.map((v) => v ?? null) });
    return out;
  });
  const drawn = $derived(series.length > 0);
  const day = (s: number) => `${monthDay(s)} ${clock(s)}`;
  const late = $derived(report?.coveredFromUnixSeconds != null && report.coveredFromUnixSeconds > (report.times[0] ?? 0) + report.bucketSeconds);
</script>

<div data-testid="clients-chart">
  {#if tooLong}
    <p class="empty">{t('The view by client covers 15 min to 48 h. Choose a shorter range.')}</p>
  {:else if error && !report}
    <p class="small muted">{t('This view is read from the query log.')}</p>
    <ErrorNote {error} />
  {:else if !report}
    <p class="muted" role="status">{t('Reading the query log…')}</p>
  {:else if !drawn}
    <p class="empty">{report.coveredFromUnixSeconds == null ? t('The query log holds nothing yet.') : t('No logged query in this range.')}</p>
  {:else}
    <SmoothChart title={t('Queries by client')} times={report.times} {series} mode="stack" height={260} axes="minimal" {markers} {onselect} {selected} />
  {/if}
  {#if report && !tooLong}
    <ErrorNote {error} />
    {#if report.missingNodes.length}
      <p class="notice warn small">{t('Without {nodes}: they didn’t answer, so their queries are not drawn.', { nodes: report.missingNodes.join(', ') })}</p>
    {/if}
    {#if report.truncated}
      <p class="notice warn small">{t('Partial: {reason}.', { reason: report.truncatedReason ?? '' })}</p>
    {/if}
    <p class="small muted caption">
      {t('From the query log: the 6 busiest clients and the rest, read again once a minute. Names are the ones each address has now.')}
      {#if late && report.coveredFromUnixSeconds != null}{t('The log reaches back to {time}.', { time: day(report.coveredFromUnixSeconds) })}{#if report.limitedBy} ({report.limitedBy}){/if}{/if}
      {#if group}{t('The “Top lists for” group does not narrow this view.')}{/if}
    </p>
  {/if}
</div>

<style>
  .caption {
    margin: 4px 0 0;
  }
</style>
