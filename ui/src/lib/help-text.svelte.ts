// REQ: API-012 (ADR-333) — the in-app help in the page's language. English is in the bundle (`help.ts`); a
// language's help translation is a file of its own, fetched once after the page is drawn, when the first "?"
// mounts, and only where the build has one for the page's language. A field it does not give, or that does not
// agree with the bundle's English, shows the English; so does a file that cannot be fetched, which is asked
// for again when a panel is opened.
import { knownTopic } from './help';
import { agreesAtRuntime } from './i18n/safe';

const FIELDS = ['title', 'term', 'summary', 'when', 'example', 'caution'] as const;
export type HelpField = (typeof FIELDS)[number];
export type HelpText = Readonly<Partial<Record<HelpField, string>>>;

/** The help file of the installed language (its exact tag in the build's table), set before the mount. */
export const helpFile: { url?: string; dir: 'ltr' | 'rtl' } = { dir: 'ltr' };

let texts = $state.raw<Record<string, HelpText>>();
let pending = false;
let tried = false;

const isObject = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);

/** Reads a shipped help file: known topics, the six text fields only, non-empty strings, each agreeing with
 * the English it replaces (the build's check is the gate; this is a second look). Null prototype. */
function read(json: string): Record<string, HelpText> {
  const table: Record<string, HelpText> = Object.create(null);
  const raw: unknown = JSON.parse(json);
  if (!isObject(raw)) return table;
  for (const [id, fields] of Object.entries(raw)) {
    const english = knownTopic(id);
    if (!english || !isObject(fields)) continue;
    const out: Partial<Record<HelpField, string>> = {};
    for (const f of FIELDS) {
      const v = Object.hasOwn(fields, f) ? fields[f] : undefined;
      const en = english[f];
      if (typeof v === 'string' && v !== '' && en && agreesAtRuntime(en, v, helpFile.dir, { built: true })) out[f] = v;
    }
    table[id] = out;
  }
  return table;
}

/** Fetches the help file: once for all the "?" buttons; `again` (a panel opens) retries one that failed. */
export function loadHelp(again = false): void {
  const { url } = helpFile;
  if (!url || pending || (tried && !(again && !texts))) return;
  tried = pending = true;
  // As `load()` of `lib/i18n` gives up: `AbortSignal.timeout` is newer than the browsers the build targets.
  const abort = new AbortController();
  const timer = setTimeout(() => abort.abort(), 15_000);
  fetch(url, { credentials: 'same-origin', signal: abort.signal })
    .then(async (r) => {
      if (r.ok) texts = read(await r.text());
    })
    .catch(() => {
      // English stays.
    })
    .finally(() => {
      clearTimeout(timer);
      pending = false;
    });
}

/** The translated fields of a topic (none until the file has arrived). */
export function helpText(id: string): HelpText {
  return texts?.[id] ?? {};
}
