// REQ: API-012 (ADR-333) — the rules of the agreement rule (`agree.ts`) for the parts of a text it reads apart:
// a translation has the same domain names and IPv6 addresses as its English and the same count of `<`, and
// its length is bounded. Part of `agree()`: the check, the build and the check of a test language pack apply
// it; the runtime's first-use check does not. Pure; its imports name their files
// (`.ts`), as Node's own type stripping needs. Every pattern runs on a translator's text: a text is
// cut into runs first and each run is then tested, so any text is read in linear time.
import { prepare, type Finding } from './safe.ts';

/** A translation may be three times its English, or 60 characters longer: a short English word often
 * takes a whole phrase. */
export const maxLength = (english: string) => Math.max(3 * english.length, english.length + 60);

/** The length rule, apart from the others: a caller runs it first and reads no further in a text that fails. */
export function lengthFailure(english: string, translation: string): Finding | null {
  const max = maxLength(english);
  if (translation.length <= max) return null;
  return { rule: 'length', token: `${translation.length} characters`, at: -1, detail: `longer than the ${max} this English allows` };
}

// What a dotted name is written with: Latin, Cyrillic and Greek letters (with the digits and marks).
// Other scripts end a run, so a name between Chinese words is read on its own.
const NAME_RUN = /[\p{Script=Latin}\p{Script=Cyrillic}\p{Script=Greek}\p{Nd}\p{M}_.-]+/gu;
const LETTER = /\p{L}/u;
// How a last label may begin after labels that are all numbers.
const ANY_START = /^\p{L}/u;
const LOWER_START = /^\p{Ll}/u;
const DIGITS = /^\p{Nd}+$/u;

/** `s` without dots and hyphens at either end. */
function trimmed(s: string): string {
  let a = 0;
  let b = s.length;
  while (a < b && (s[a] === '.' || s[a] === '-')) a++;
  while (b > a && (s[b - 1] === '.' || s[b - 1] === '-')) b--;
  return s.slice(a, b);
}

/** Two labels or more, none empty or edged by a hyphen; the last at least two characters with a letter
 * (`e.g.` is no name). After labels that are all numbers, the last label begins with a letter (`2.4GHz`
 * is no name); where the dot may be a full stop that ended a sentence (`sentence`), with a lower-case
 * one (`465。Telegram`). */
function isName(s: string, sentence: boolean): boolean {
  const labels = s.split('.');
  if (labels.length < 2 || labels.some((l) => l === '' || l.startsWith('-') || l.endsWith('-'))) return false;
  const last = labels[labels.length - 1];
  if ([...last].length < 2 || !LETTER.test(last)) return false;
  return !labels.slice(0, -1).every((l) => DIGITS.test(l)) || (sentence ? LOWER_START : ANY_START).test(last);
}

/** The dotted names of one run, in lower case (two dots or more end a name: an ellipsis). */
const namesOfRun = (run: string, sentence = false): string[] =>
  run
    .split(/\.{2,}/)
    .map(trimmed)
    .filter((n) => isName(n, sentence))
    .map((n) => n.toLowerCase());
const namesOf = (s: string, sentence = false): Set<string> => new Set((s.match(NAME_RUN) ?? []).flatMap((run) => namesOfRun(run, sentence)));

/** The second reading: the punctuation kept and folded (NFKC, the ideographic full stop to `.`). */
const folded = (s: string) => s.replace(/\u3002/g, '.');

/** The dotted names a translation lacks or adds. Missing is read with CJK punctuation as spaces (a name
 * stays as written); added also with it folded, each of the English's own names set off by a space, so
 * that an ideographic full stop after one of them does not join it to the next word. */
function names(english: string, translation: string): { missing: string[]; added: string[] } {
  const inEnglish = new Set([...namesOf(prepare(english)), ...namesOf(folded(english.normalize('NFKC')))]);
  const plain = namesOf(prepare(translation));
  const rest = translation.normalize('NFKC').replace(NAME_RUN, (run) => {
    const found = namesOfRun(run);
    return found.length && found.every((n) => inEnglish.has(n)) ? `${run} ` : run;
  });
  return {
    missing: [...namesOf(prepare(english))].filter((n) => !plain.has(n)),
    added: [...new Set([...plain, ...namesOf(folded(rest), true)])].filter((n) => !inEnglish.has(n)),
  };
}

// A `.` beside a letter of a script other than those of `NAME_RUN`, with a letter on the other side:
// an address written in another script (`例子.公司`).
const OTHER = '(?:(?![\\p{Script=Latin}\\p{Script=Cyrillic}\\p{Script=Greek}])\\p{L})';
const OTHER_DOT = new RegExp(`${OTHER}\\p{M}*\\.\\p{L}|\\p{L}\\p{M}*\\.${OTHER}`, 'u');
const WORD_RUN = /[\p{L}\p{N}\p{M}.]+/gu;
const dotted = (s: string) => new Set((s.normalize('NFKC').match(WORD_RUN) ?? []).filter((w) => OTHER_DOT.test(w)));

// The characters an IPv6 address is written with; a letter outside them beside a run is a word.
const HEX_RUN = /[0-9A-Fa-f:.]+/g;
const WORD_LETTER = /[G-Zg-z_]/;
const GROUP = /^[0-9a-f]{1,4}$/;
const IPV4_TAIL = /:\d{1,3}(?:\.\d{1,3}){3}$/;

/** Whether `s` (lower case) has the shape of an IPv6 address, `::` included. */
function isIpv6(s: string): boolean {
  if (s.length > 45 || !s.includes(':')) return false;
  // An IPv4 address in the last 32 bits counts as two groups.
  const t = s.replace(IPV4_TAIL, ':0:0');
  const halves = t.split('::');
  if (halves.length > 2) return false;
  const groups = halves.flatMap((h) => (h === '' ? [] : h.split(':')));
  return groups.every((g) => GROUP.test(g)) && (halves.length === 2 ? groups.length <= 7 : groups.length === 8);
}

/** The IPv6 addresses of a text (NFKC, so a fullwidth colon counts), in lower case. */
function ipv6(s: string): Set<string> {
  const text = s.normalize('NFKC');
  const out = new Set<string>();
  for (const m of text.matchAll(HEX_RUN)) {
    let a = 0;
    let b = m[0].length;
    const run = m[0];
    // The end of a word before or after the run is not part of an address (`IPv6:fe80::1`, `std::fs`).
    let cut = false;
    if (WORD_LETTER.test(text[m.index - 1] ?? '')) {
      while (a < b && run[a] !== ':' && run[a] !== '.') a++;
      cut = true;
    }
    if (WORD_LETTER.test(text[m.index + b] ?? '')) {
      while (b > a && run[b - 1] !== ':' && run[b - 1] !== '.') b--;
      cut = true;
    }
    // Sentence punctuation: a `.` or a single `:` at either end.
    while (a < b && (run[a] === '.' || (run[a] === ':' && run[a + 1] !== ':'))) a++;
    while (b > a && (run[b - 1] === '.' || (run[b - 1] === ':' && run[b - 2] !== ':'))) b--;
    const t = run.slice(a, b).toLowerCase();
    if (isIpv6(t) && !(cut && t === '::')) out.add(t);
  }
  return out;
}

const angles = (s: string) => s.normalize('NFKC').split('<').length - 1;

/** The findings of the rules above but the length (`lengthFailure`, which the caller runs first).
 * `positions: false`: no finding says where it is in the translation. `exemptAdded`: the tokens a
 * maintainer's exemption allows a translation to add; a name or address inside one is allowed too. */
export function strictFailures(english: string, translation: string, o: { positions?: boolean; exemptAdded?: readonly string[] } = {}): Finding[] {
  const out: Finding[] = [];
  const exempt = (o.exemptAdded ?? []).join(' ');
  const allowed = new Set([...namesOf(prepare(exempt)), ...dotted(exempt), ...ipv6(exempt)]);
  const add = (rule: string, token: string, detail: 'missing' | 'added') =>
    (detail === 'added' && allowed.has(token)) ||
    out.push({ rule, token, at: detail === 'missing' || o.positions === false ? -1 : translation.indexOf(token), detail });
  const { missing, added } = names(english, translation);
  for (const n of missing) add('name', n, 'missing');
  for (const n of added) add('name', n, 'added');
  const otherDots = dotted(english);
  for (const w of dotted(translation)) if (!otherDots.has(w)) add('name', w, 'added');
  const a = ipv6(english);
  const b = ipv6(translation);
  for (const x of a) if (!b.has(x)) add('ipv6', x, 'missing');
  for (const x of b) if (!a.has(x)) add('ipv6', x, 'added');
  const e = angles(english);
  const t = angles(translation);
  if (e !== t) add('angle', '<', t > e ? 'added' : 'missing');
  return out;
}
