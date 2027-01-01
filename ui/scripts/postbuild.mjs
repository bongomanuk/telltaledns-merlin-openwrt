// Precompresses dist/ for the embedded server and enforces the bundle budgets (`spec/07` §3, API-005,
// API-012, ADR-283, ADR-309, ADR-320, ADR-326, ADR-331): the UI with English (everything outside `assets/locales/`) ≤ 448 KiB gzipped, each
// language file there ≤ 96 KiB (ADR-333) and all of them together ≤ 400 KiB. A text file is replaced by its
// `x.gz` (when that is smaller): the binary embeds what dist/ holds, so a raw copy beside its `.gz`
// cost about the file's gzip size again in the image (NFR-001, ADR-168). The server sends the `.gz`
// to a browser that accepts gzip, and inflates it for any other client.
// REQ: API-012 (ADR-189) — it also fails if `assets/locales/` holds anything but the files the
// i18n prebuild step emitted (its list, one per manifest locale), if a `.json` sits elsewhere under
// `assets/`, or if text of another language (one of the three longest translated values of each
// catalog) is found in a core file. The list may name one pair-file template (`template: true`):
// it has a line and a budget of its own, 64 KiB gzipped, outside the UI with English and outside
// the languages' total, and the entry chunk (the module `index.html` loads) must hold its file
// name, so that the entry's hashed name changes whenever the English does.
// REQ: API-012 (ADR-333) — the list may also name one help translation per language (`help: true`), and must
// name one for each `docs/help/<tag>.json`: at most 40 KiB gzipped each and 200 KiB together
// (`help-budgets.mjs`), outside the UI with English and outside the languages' total. Their longer
// translated values are probed for in the core files as the catalogs' are.
// Usage: node scripts/postbuild.mjs [dist-dir] [locales-dir] [emitted-list] [help-dir]
//   (defaults: dist/, src/locales/, src/lib/i18n/emitted.gen.json and ../docs/help/)
import { existsSync, readdirSync, readFileSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { gzipSync, constants } from 'node:zlib';
import { HELP_BUDGET, HELPS_BUDGET } from './help-budgets.mjs';

const DIST = process.argv[2] ?? new URL('../dist/', import.meta.url).pathname;
const LOCALES = process.argv[3] ?? new URL('../src/locales/', import.meta.url).pathname;
const EMITTED = process.argv[4] ?? new URL('../src/lib/i18n/emitted.gen.json', import.meta.url).pathname;
const HELP = process.argv[5] ?? new URL('../../docs/help/', import.meta.url).pathname;
// A shorter translated help value (a term kept as it is, one word) may well stand in the English UI too.
const HELP_PROBE_MIN = 40;
const CORE = 448 * 1024;
const LOCALE = 96 * 1024;
const LOCALES_TOTAL = 400 * 1024;
const TEMPLATE = 64 * 1024;
const TEXT = /\.(html|js|css|svg|json|txt|map)$/;
const LOCALE_DIR = `assets${sep}locales${sep}`;

function* walk(dir) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) yield* walk(p);
    else yield p;
  }
}

const errors = [];
const manifest = existsSync(join(LOCALES, 'manifest.json')) ? JSON.parse(readFileSync(join(LOCALES, 'manifest.json'), 'utf8')) : {};
const tags = Object.keys(manifest);
// What prebuild wrote: [{ file, tag }], and { file, template: true } for the template. No list: nothing
// may be in assets/locales/.
const emitted = existsSync(EMITTED) ? JSON.parse(readFileSync(EMITTED, 'utf8')) : [];
const listedTemplates = emitted.filter((x) => x.template === true);
if (listedTemplates.length > 1) errors.push('the i18n prebuild step lists more than one template');

// The entry chunk holds the template's file name (the URL table is in it).
const entryOf = (html) => /<script\b[^>]*\btype="module"[^>]*\bsrc="\/([^"]+)"/.exec(html)?.[1];
const entry = existsSync(join(DIST, 'index.html')) ? entryOf(readFileSync(join(DIST, 'index.html'), 'utf8')) : undefined;
for (const t of listedTemplates) {
  if (!entry || !existsSync(join(DIST, entry)) || !readFileSync(join(DIST, entry), 'utf8').includes(t.file))
    errors.push(`${entry ?? 'index.html'}: the entry chunk does not hold the template's file name (${t.file}): the web UI build's name would not follow the English`);
}

// The three longest translated values of each catalog, skipping values equal to their English.
const probes = [];
for (const tag of tags) {
  const p = join(LOCALES, `${tag}.json`);
  if (!existsSync(p)) continue;
  const values = [];
  for (const [ctx, pairs] of Object.entries(JSON.parse(readFileSync(p, 'utf8')))) {
    if (ctx === '~leftover') continue;
    for (const [english, tx] of pairs) {
      const en = Array.isArray(english) ? english : [english];
      for (const v of typeof tx === 'string' ? [tx] : Object.values(tx)) if (v && !en.includes(v)) values.push(v);
    }
  }
  values.sort((a, b) => b.length - a.length);
  for (const v of values.slice(0, 3)) probes.push({ tag, v });
}
// REQ: API-012 (ADR-333) — and the three longest of each help translation.
const helpTags = tags.filter((tag) => existsSync(join(HELP, `${tag}.json`)));
for (const tag of helpTags) {
  let cat;
  try {
    cat = JSON.parse(readFileSync(join(HELP, `${tag}.json`), 'utf8'));
  } catch {
    continue; // The i18n check fails a file it cannot read.
  }
  const pairs = Object.values(cat ?? {}).flatMap((fields) => (fields && typeof fields === 'object' ? Object.values(fields) : []));
  const values = pairs.filter((p) => Array.isArray(p) && typeof p[1] === 'string' && p[1].length >= HELP_PROBE_MIN && p[1] !== p[0]).map((p) => p[1]);
  values.sort((a, b) => b.length - a.length);
  for (const v of values.slice(0, 3)) probes.push({ tag, v });
}
const escaped = (v) => [...v].map((c) => (c.charCodeAt(0) > 126 ? `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}` : c)).join('');

let core = 0;
let localesTotal = 0;
const rows = [];
const seen = new Set();
const seenHelp = new Set();
let helpTotal = 0;
let template = null;
for (const file of [...walk(DIST)]) {
  if (file.endsWith('.gz')) continue;
  const rel = relative(DIST, file);
  const raw = readFileSync(file);
  let size = raw.length;
  const inLocales = rel.startsWith(LOCALE_DIR);
  let isTemplate = false;
  let isHelp = false;
  if (inLocales) {
    const name = rel.slice(LOCALE_DIR.length);
    const e = emitted.find((x) => x.file === name);
    if (e?.template === true && listedTemplates.length === 1 && !template) isTemplate = true;
    else if (e?.help === true && tags.includes(e.tag) && !seenHelp.has(e.tag)) {
      isHelp = true;
      seenHelp.add(e.tag);
    } else if (!e || e.template === true || e.help === true || !tags.includes(e.tag) || seen.has(e.tag))
      errors.push(`${rel}: assets/locales/ holds the files the i18n prebuild step emitted, one catalog and one help file per manifest locale and one template, only`);
    else seen.add(e.tag);
  } else {
    if (rel.startsWith(`assets${sep}`) && rel.endsWith('.json')) errors.push(`${rel}: a .json under assets/ outside assets/locales/`);
    if (TEXT.test(file) && probes.length) {
      const text = raw.toString('utf8');
      for (const { tag, v } of probes) {
        const esc = escaped(v);
        if (text.includes(v) || text.includes(esc) || text.includes(esc.replace(/\\u([0-9a-f]{4})/g, (_, h) => `\\u${h.toUpperCase()}`)))
          errors.push(`${rel}: holds text of ${tag} ("${v.slice(0, 40)}"): another language belongs in assets/locales/`);
      }
    }
  }
  if (TEXT.test(file)) {
    const gz = gzipSync(raw, { level: constants.Z_BEST_COMPRESSION });
    size = gz.length;
    if (gz.length < raw.length) {
      writeFileSync(`${file}.gz`, gz);
      unlinkSync(file);
    }
  }
  if (isTemplate) {
    template = { rel, size };
    if (size > TEMPLATE) errors.push(`${rel}: ${(size / 1024).toFixed(1)} KiB gzipped, over the ${TEMPLATE / 1024} KiB the template may take`);
  } else if (isHelp) {
    helpTotal += size;
    if (size > HELP_BUDGET) errors.push(`${rel}: ${(size / 1024).toFixed(1)} KiB gzipped, over the ${HELP_BUDGET / 1024} KiB a language's help may take`);
  } else if (inLocales) {
    localesTotal += size;
    if (size > LOCALE) errors.push(`${rel}: ${(size / 1024).toFixed(1)} KiB gzipped, over the ${LOCALE / 1024} KiB a language may take`);
  } else core += size;
  rows.push([rel, raw.length, size]);
}
for (const tag of tags) if (!seen.has(tag)) errors.push(`assets/locales/: no file for the manifest locale ${tag}`);
if (listedTemplates.length && !template) errors.push(`assets/locales/: no file for the template ${listedTemplates[0].file}`);
for (const x of emitted) if (x.help === true && !seenHelp.has(x.tag)) errors.push(`assets/locales/: no file for the help translation ${x.file}`);
for (const tag of helpTags) if (!emitted.some((x) => x.help === true && x.tag === tag)) errors.push(`assets/locales/: no help file for ${tag}, though docs/help/${tag}.json is there`);
rows.sort((a, b) => b[2] - a[2]);
for (const [f, raw, gz] of rows) {
  console.log(`${f.padEnd(40)} ${String(raw).padStart(9)} B  ${String(gz).padStart(8)} B gz`);
}
const kib = (n) => (n / 1024).toFixed(1);
console.log(`core ${kib(core)} KiB gzipped (budget ${kib(CORE)} KiB): everything outside assets/locales/`);
console.log(`each language at most ${kib(LOCALE)} KiB gzipped: ${seen.size} file(s) in assets/locales/`);
console.log(`all languages ${kib(localesTotal)} KiB gzipped (budget ${kib(LOCALES_TOTAL)} KiB)`);
if (template) console.log(`template ${kib(template.size)} KiB gzipped (budget ${kib(TEMPLATE)} KiB): ${template.rel}, outside the UI and the languages`);
console.log(`each help file at most ${kib(HELP_BUDGET)} KiB gzipped: ${seenHelp.size} file(s) in assets/locales/`);
console.log(`all help translations ${kib(helpTotal)} KiB gzipped (budget ${kib(HELPS_BUDGET)} KiB)`);
if (helpTotal > HELPS_BUDGET) errors.push('the help translations together are over their size budget');
if (core > CORE) errors.push('the UI with English is over its size budget');
if (localesTotal > LOCALES_TOTAL) errors.push('the languages together are over their size budget');
if (errors.length) {
  for (const e of errors) console.error(`error: ${e}`);
  process.exit(1);
}
