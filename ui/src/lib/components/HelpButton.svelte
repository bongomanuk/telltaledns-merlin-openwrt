<script lang="ts">
  // REQ: API-011, ADR-036 — the "?" beside a setting: opens a side panel with the topic in a
  // fixed order (summary, diagram, when, example, caution, term, docs). It never blocks the
  // form underneath (Escape or ✕ closes it).
  import { onMount } from 'svelte';
  import { docsUrl, topic } from '../help';
  import { helpText, loadHelp, type HelpField } from '../help-text.svelte';
  import Drawer from './Drawer.svelte';
  import FlowDiagram from './FlowDiagram.svelte';
  import { tr } from '../i18n';
  import T from '../i18n/T.svelte';
  // REQ: API-012 — the topic's own text is data beside the messages (ADR-189); the panel's words are
  // messages (`tx`: `t` is the topic here). Each text field shows the language's help translation where the
  // build has one (ADR-333), else the English, which on a page in another language is marked as such
  // (`lang="en"` on the title and on each element that shows English topic text, and on nothing else: the
  // panel's headings, the sentence around the DNS term, the flow diagram and the link are the page's own words
  // and keep its language); English, and the pseudo-locale (English computed from the messages), have nothing
  // to mark.
  const { t: tx, english } = tr('helpButton');
  const lang = english ? undefined : 'en';

  let { id }: { id: string } = $props();
  const t = $derived(topic(id));
  const translation = $derived(helpText(id));
  const text = (f: HelpField) => translation[f] ?? t[f];
  const mark = (f: HelpField) => (translation[f] ? undefined : lang);
  let open = $state(false);
  onMount(() => loadHelp());
</script>

<button
  type="button"
  class="help-btn"
  aria-label={tx('Help: {title}', { title: text('title') })}
  title={text('title')}
  data-help={id}
  onclick={(e) => {
    e.preventDefault();
    e.stopPropagation();
    open = true;
    loadHelp(true);
  }}>?</button
>

{#if open}
  <Drawer title={text('title')} titleLang={mark('title')} onclose={() => (open = false)}>
    <div class="help" data-testid="help-panel">
      <p class="lead" lang={mark('summary')}>{text('summary')}</p>
      {#if t.diagram}<FlowDiagram highlight={t.diagram} />{/if}
      {#if t.when}<h3>{tx('When you\'d use it')}</h3><p lang={mark('when')}>{text('when')}</p>{/if}
      {#if t.example}<h3>{tx('Example')}</h3><p lang={mark('example')}>{text('example')}</p>{/if}
      {#if t.caution}<h3>{tx('Careful')}</h3><p class="notice warn" lang={mark('caution')}>{text('caution')}</p>{/if}
      {#if t.term}<p class="muted small">
          <T ctx="helpButton" msg={'The DNS term for this is <b>{term}</b>.'} params={{ term: text('term') }}>{#snippet b(x: string)}<b translate="no" lang={mark('term')}>{x}</b>{/snippet}</T>
        </p>{/if}
      {#if docsUrl(t)}<p><a href={docsUrl(t)} hreflang="en" target="_blank" rel="noreferrer">{tx('Full documentation')}</a></p>{/if}
    </div>
  </Drawer>
{/if}

<style>
  .help-btn {
    display: inline-grid;
    place-items: center;
    width: 20px;
    height: 20px;
    min-height: 20px;
    flex: none;
    margin-left: 6px;
    padding: 0;
    border-radius: 50%;
    border: 1px solid var(--border);
    background: var(--surface);
    color: var(--muted);
    font-size: 12px;
    font-weight: 700;
    line-height: 1;
    cursor: pointer;
    vertical-align: middle;
  }
  .help-btn:hover,
  .help-btn:focus-visible {
    color: var(--accent);
    border-color: var(--accent);
  }
  .help .lead {
    font-size: 1.05em;
  }
  .help h3 {
    margin: 16px 0 4px;
    font-size: 14px;
  }
</style>
