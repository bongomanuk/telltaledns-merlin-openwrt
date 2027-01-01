// REQ: API-012 (ADR-333) — translated in-app help. A translator edits `docs/help/<tag>.json`, beside the English
// `docs/help/topics.json`: topic id -> field -> [English, translation], with a third item that keeps an older
// pair when the English changed. This module reads and checks those files, says what each language ships, and
// runs `sync-help` and `carry-help` (`scripts/i18n.mjs`). As with the UI's packs, FAIL is kept for what the
// author of a file controls: missing, outdated and left-over translations are REPORT, so an edit of the English
// never fails a check. Only the six text fields are read from a translation: ids, links and diagrams always
// come from the English file. `root` is the UI folder.
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { gzipSync, constants } from 'node:zlib';
import { agree } from '../src/lib/i18n/agree.ts';
import { normalize } from '../src/lib/i18n/ident.ts';
import { PairFileError, parse } from '../src/lib/i18n/pairs.ts';
import { lengthFailure } from '../src/lib/i18n/strict.ts';
import { HELP_BUDGET, HELPS_BUDGET } from './help-budgets.mjs';

export const HELP_FIELDS = ['title', 'term', 'summary', 'when', 'example', 'caution'];
/** The English file, in the same folder as the translations. */
export const HELP_SOURCE = 'topics.json';
const GUIDE = 'https://paimonsoror.github.io/telltaledns/dev-languages.html#help';

export const helpDir = (root) => join(root, '..', 'docs', 'help');
const englishTopics = (dir) => JSON.parse(readFileSync(join(dir, HELP_SOURCE), 'utf8')).topics;
const fieldsOf = (topic) => HELP_FIELDS.filter((f) => typeof topic[f] === 'string' && topic[f] !== '');
const own = (o, k) => (Object.hasOwn(o, k) ? o[k] : undefined);
const isObject = (v) => !!v && typeof v === 'object' && !Array.isArray(v);

function where(text, at) {
  const before = text.slice(0, at).split('\n');
  return { line: before.length, column: before[before.length - 1].length + 1 };
}

const isOld = (v) => isObject(v) && Object.keys(v).sort().join() === 'oldEnglish,oldTranslation' && Object.values(v).every((s) => typeof s === 'string');
const isPair = (p) => Array.isArray(p) && (p.length === 2 || p.length === 3) && typeof p[0] === 'string' && p[0] !== '' && typeof p[1] === 'string' && (p.length === 2 || isOld(p[2]));

/** A translation file's contents, or what is wrong with it: `{ cat }` or `{ problems: [{ msg, line?, values }] }`.
 * A translator's own keys and texts are in `values` only, never in `msg`. */
export function readHelpFile(text) {
  let cat;
  try {
    cat = parse(text);
  } catch (e) {
    if (!(e instanceof PairFileError)) throw e;
    const { line, column } = where(text, e.at);
    const what = e.reason === 'duplicate' ? 'a key appears twice' : e.message.replace(/ at offset \d+$/, '');
    return { problems: [{ line, msg: `not acceptable JSON: ${what} (line ${line}, column ${column})`, values: e.key === undefined ? [] : [e.key] }] };
  }
  const problems = [];
  const bad = (msg, ...values) => problems.push({ msg, values });
  if (!isObject(cat)) bad('a help translation maps each topic id to its fields');
  else
    for (const [id, fields] of Object.entries(cat)) {
      if (id === '$comment') {
        if (typeof fields !== 'string') bad('"$comment" is a text');
      } else if (!isObject(fields)) bad('a topic maps each field to a pair', id);
      else for (const [field, pair] of Object.entries(fields)) if (!isPair(pair)) bad('a field is ["English", "translation"] (and, after sync-help, the older pair as a third item)', id, field);
    }
  return problems.length ? { problems } : { cat };
}

/** One language's file against the English: what ships (`table`), the counts and the findings' data. */
function compare(cat, topics, options) {
  const table = Object.create(null);
  const fails = [];
  const outdated = [];
  const leftover = [];
  let total = 0;
  let translated = 0;
  let missing = 0;
  for (const topic of topics) {
    for (const field of fieldsOf(topic)) {
      total++;
      const pair = own(own(cat, topic.id) ?? {}, field);
      if (!pair || pair[1] === '') {
        missing++;
        continue;
      }
      // A current translation is held to the English it is shown in place of; an outdated one to its pair's own
      // half, so that an edit of the English alone never fails.
      const [half, translation] = pair;
      const current = normalize(half) === normalize(topic[field]);
      const english = current ? topic[field] : half;
      const long = lengthFailure(english, translation);
      const found = long ? [long] : agree(english, translation, options).fails;
      for (const finding of found) fails.push({ id: topic.id, field, english, translation, finding });
      if (!current) outdated.push(`${topic.id}.${field}`);
      else if (!found.length) {
        (table[topic.id] ??= Object.create(null))[field] = translation;
        translated++;
      }
    }
  }
  const byId = new Map(topics.map((t) => [t.id, t]));
  for (const [id, fields] of Object.entries(cat)) {
    if (id === '$comment') continue;
    const topic = byId.get(id);
    if (!topic) leftover.push(id);
    else for (const field of Object.keys(fields)) if (!fieldsOf(topic).includes(field)) leftover.push(`${id}.${field}`);
  }
  return { table, total, translated, missing, outdated, leftover, fails };
}

/**
 * The check of every `docs/help/<tag>.json`. Returns `{ findings, shipped }`; `shipped`: tag -> { json } for
 * every committed file of a manifest language (`{}` when nothing of it can be shown). A tree without
 * `docs/help/` has none, and that is not a failure.
 */
export function checkHelp(root, { manifest, glossary, completion }) {
  const findings = [];
  const shipped = Object.create(null);
  const dir = helpDir(root);
  const names = existsSync(dir) ? readdirSync(dir).filter((f) => f.endsWith('.json') && f !== HELP_SOURCE) : [];
  if (!names.length) return { findings, shipped };
  let topics;
  try {
    topics = englishTopics(dir);
  } catch (e) {
    findings.push({ level: 'fail', rule: 'malformed', file: `docs/help/${HELP_SOURCE}`, msg: `the English help cannot be read: ${e.message}` });
    return { findings, shipped };
  }
  let sum = 0;
  for (const name of names.sort()) {
    const tag = name.slice(0, -'.json'.length);
    if (!Object.hasOwn(manifest, tag)) {
      findings.push({ level: 'fail', rule: 'stray', file: 'docs/help', msg: `docs/help/ holds ${HELP_SOURCE} and one <tag>.json per language of src/locales/manifest.json only`, values: [name] });
      continue;
    }
    const file = `docs/help/${name}`;
    const add = (level, rule, msg, values, more) => findings.push({ level, rule, file, msg, ...(values?.length ? { values } : {}), ...more });
    const read = readHelpFile(readFileSync(join(dir, name), 'utf8'));
    if (read.problems) {
      for (const p of read.problems) add('fail', 'malformed', p.msg, p.values, p.line ? { line: p.line } : undefined);
      shipped[tag] = { json: '{}' };
      continue;
    }
    const r = compare(read.cat, topics, { glossary, dir: manifest[tag]?.dir === 'rtl' ? 'rtl' : 'ltr' });
    for (const { id, field, english, translation, finding: x } of r.fails)
      add('fail', 'agreement', `${id}.${field}: ${x.rule}: ${x.detail}${x.at >= 0 ? ` at ${x.at}` : ''}`, [english, translation, x.token], { check: x.rule });
    add('report', 'help-coverage', `help ${JSON.stringify(tag)}: ${r.translated} of ${r.total} fields (${completion(r.translated, r.total)}%), ${r.missing} missing, ${r.outdated.length} outdated (English is shown)`, r.outdated);
    if (r.leftover.length) add('report', 'help-left-over', `${r.leftover.length} entries are for a topic or field that ${HELP_SOURCE} does not have: they are not shipped`, r.leftover);
    const json = JSON.stringify(r.table);
    const gz = gzipSync(json, { level: constants.Z_BEST_COMPRESSION }).length;
    sum += gz;
    if (gz > HELP_BUDGET) add('fail', 'size', `${(gz / 1024).toFixed(1)} KiB gzipped; a language's help may take ${HELP_BUDGET / 1024} KiB`);
    shipped[tag] = { json };
  }
  if (sum > HELPS_BUDGET) findings.push({ level: 'fail', rule: 'size', file: 'docs/help', msg: `all help translations: ${(sum / 1024).toFixed(1)} KiB gzipped; together they may take ${HELPS_BUDGET / 1024} KiB` });
  return { findings, shipped };
}

// ---------------------------------------------------------------------------------------------
// Commands that write

/** The language's name in English, for the file's first line. */
function languageName(tag) {
  const loc = new Intl.Locale(tag);
  return new Intl.DisplayNames(['en'], { type: 'language' }).of(loc.script ? `${loc.language}-${loc.script}` : loc.language);
}

const comment = (tag) =>
  `Write ${languageName(tag)} in the second place of each pair. Leave "" if unsure: English is shown. Keep addresses, domain names, numbers, times, [sections], setting_names and \`commands\` as they are. A " inside a text is written \\". Guide: ${GUIDE}`;

/** The layout `sync-help` writes: a topic to a block, a field to a line. `topics`: [[id, [[field, pair]]]].
 * The check does not ask for it: a hand edit never fails on its spacing. */
function serializeHelp(head, topics) {
  const pair = (p) => `[${p.map((x) => JSON.stringify(x)).join(', ')}]`;
  const block = ([id, fields]) => `  ${JSON.stringify(id)}: {\n${fields.map(([f, p]) => `    ${JSON.stringify(f)}: ${pair(p)}`).join(',\n')}\n  }`;
  return `{\n${[`  "$comment": ${JSON.stringify(head)}`, ...topics.map(block)].join(',\n')}\n}\n`;
}

/** A file a command is about to rewrite: refused, never rewritten, when it cannot be read whole. */
function load(path) {
  const read = readHelpFile(readFileSync(path, 'utf8'));
  if (read.problems) throw new Error(`${path}: ${read.problems.map((p) => `${p.msg} ${(p.values ?? []).map((v) => JSON.stringify(v)).join(' ')}`.trim()).join('; ')}`);
  return read.cat;
}

/** What `sync-help` makes of a field: the pair as it stands for the English of now. A translation of an older
 * English is kept in the third item, and an older one kept there is never replaced by an empty one. */
function synced(english, pair) {
  if (!pair) return [english, ''];
  const [was, translation, old] = pair;
  if (normalize(was) === normalize(english)) return translation === '' && old ? [english, '', old] : [english, translation];
  if (translation !== '') return [english, '', { oldEnglish: was, oldTranslation: translation }];
  return old ? [english, '', old] : [english, ''];
}

/** `sync-help <tag> [--prune]`: every field of the English is in the file, in the order of `topics.json`;
 * what the English no longer has is kept at the end while it holds a translation (dropped with `prune`). */
export function syncHelp(root, tag, { prune = false } = {}) {
  const manifest = JSON.parse(readFileSync(join(root, 'src', 'locales', 'manifest.json'), 'utf8'));
  if (!Object.hasOwn(manifest, tag)) throw new Error(`"${tag}" is not in src/locales/manifest.json: add the language there first`);
  const dir = helpDir(root);
  const topics = englishTopics(dir);
  const path = join(dir, `${tag}.json`);
  const cat = existsSync(path) ? load(path) : {};
  const holds = ([, pair]) => pair[1] !== '' || !!pair[2];
  const out = [];
  for (const topic of topics) {
    const had = own(cat, topic.id) ?? {};
    const fields = fieldsOf(topic).map((f) => [f, synced(topic[f], own(had, f))]);
    if (!prune) fields.push(...Object.entries(had).filter(([f, p]) => !fieldsOf(topic).includes(f) && holds([f, p])));
    if (fields.length) out.push([topic.id, fields]);
  }
  const ids = new Set(topics.map((t) => t.id));
  if (!prune)
    for (const [id, had] of Object.entries(cat)) {
      if (id === '$comment' || ids.has(id)) continue;
      const fields = Object.entries(had).filter(holds);
      if (fields.length) out.push([id, fields]);
    }
  writeFileSync(path, serializeHelp(own(cat, '$comment') ?? comment(tag), out));
}

/** `carry-help <id> <field> [--from "<old English>"]`: an edit of the English that keeps the meaning keeps the
 * translations (with `from`, only those written against that English). Returns what was rewritten. */
export function carryHelp(root, id, field, { from } = {}) {
  const dir = helpDir(root);
  const topic = englishTopics(dir).find((t) => t.id === id);
  if (!topic || !fieldsOf(topic).includes(field)) throw new Error(`${HELP_SOURCE} has no ${id}.${field}`);
  const manifest = JSON.parse(readFileSync(join(root, 'src', 'locales', 'manifest.json'), 'utf8'));
  const rewritten = [];
  for (const tag of Object.keys(manifest).sort()) {
    const path = join(dir, `${tag}.json`);
    if (!existsSync(path)) continue;
    const cat = load(path);
    const pair = own(own(cat, id) ?? {}, field);
    if (!pair || normalize(pair[0]) === normalize(topic[field])) continue;
    if (from !== undefined && normalize(pair[0]) !== normalize(from)) continue;
    rewritten.push({ tag, was: pair[0] });
    pair[0] = topic[field];
    const topics = Object.entries(cat).filter(([k]) => k !== '$comment');
    writeFileSync(path, serializeHelp(own(cat, '$comment') ?? comment(tag), topics.map(([k, fields]) => [k, Object.entries(fields)])));
  }
  return rewritten;
}
