// REQ: API-014 (ADR-268, T47.3) — what the page tells about a settings file it has just downloaded: the header
// (`[telltale_settings]`: what was left out and why, which values were taken out) and how many entries of each kind follow.
// The file is the server's own output (`settings_file::render`: `key = value` lines, strings in quotes, an array on one line),
// so a reader of that one shape is enough; anything else gives `null`, and the page says the header could not be read. It
// decides nothing: the server reads a file again, in full, when it is imported.

/** The kinds a settings file holds, in the order an import applies them (the API's names). */
export const KINDS = ['upstream', 'upstream_group', 'list', 'service', 'schedule', 'group', 'client', 'record', 'forward', 'rule', 'anomaly_mute'] as const;

/** What the export and the import read when no kind is named: all but the mutes, which are about particular devices. */
export const byDefault = (k: string): boolean => k !== 'anomaly_mute';

/** The most a settings file may be (the server's limit too). */
export const MAX_BYTES = 2 << 20;

export type LeftOut = { kind: string; name: string; reason: string };
export type Removed = { kind: string; name: string; fields: string[] };
export type Info = {
  format: number;
  /** The kinds that were asked for, in file order. */
  kinds: string[];
  /** A primary promoted from a replica: what it inherited from the cluster is not in the file. */
  inherited: boolean;
  left: LeftOut[];
  removed: Removed[];
  /** ADR-313: the file lists what differs from the config files (`differing = true`), and which entries replace a file's own. */
  differing: boolean;
  overrides: Removed[];
  /** Entries per kind (a local name once, whatever its number of records). */
  counts: Record<string, number>;
};

/** Text from a file, for the screen: control characters and text-direction controls shown as `?`, cut at 160 characters. */
export function shown(s: string): string {
  let flat = '';
  for (const ch of s) {
    const c = ch.codePointAt(0) ?? 0;
    const control = c < 0x20 || (c >= 0x7f && c <= 0x9f) || c === 0x61c || c === 0x200e || c === 0x200f || c === 0x2028 || c === 0x2029 || (c >= 0x202a && c <= 0x202e) || (c >= 0x2066 && c <= 0x2069);
    flat += control ? '?' : ch;
  }
  if (flat.length <= 160) return flat;
  // Not inside a character that takes two code units: the cut is before its first half.
  const half = flat.charCodeAt(158);
  return `${flat.slice(0, half >= 0xd800 && half <= 0xdbff ? 158 : 159)}…`;
}

const ESCAPES: Record<string, string> = { b: '\b', t: '\t', n: '\n', f: '\f', r: '\r', '"': '"', '\\': '\\' };

/** A basic (`"..."`) or literal (`'...'`) string at the start of `s`: its text, and what follows it. */
function quoted(s: string): [string, string] | null {
  const q = s[0];
  if (q !== '"' && q !== "'") return null;
  let out = '';
  for (let i = 1; i < s.length; i++) {
    const c = s[i];
    if (c === q) return [out, s.slice(i + 1)];
    if (q === '"' && c === '\\') {
      const n = s[++i];
      if (n !== undefined && n in ESCAPES) out += ESCAPES[n];
      else if (n === 'u' || n === 'U') {
        const len = n === 'u' ? 4 : 8;
        const cp = parseInt(s.slice(i + 1, i + 1 + len), 16);
        if (Number.isNaN(cp) || cp > 0x10ffff) return null;
        out += String.fromCodePoint(cp);
        i += len;
      } else return null;
    } else out += c;
  }
  return null;
}

/** An array of strings on one line (`["a", "b"]`). */
function strings(s: string): string[] | null {
  const out: string[] = [];
  let rest = s.slice(1).trimStart();
  while (rest && rest[0] !== ']') {
    const q = quoted(rest);
    if (!q) return null;
    out.push(q[0]);
    rest = q[1].trimStart();
    if (rest[0] === ',') rest = rest.slice(1).trimStart();
    else if (rest[0] !== ']') return null;
  }
  return rest[0] === ']' ? out : null;
}

const text = (v: string) => quoted(v)?.[0] ?? '';

/** The header of a settings file and the number of entries of each kind, or `null` when it is not what the export writes. */
export function readExport(file: string): Info | null {
  const info: Info = { format: 0, kinds: [], inherited: false, left: [], removed: [], differing: false, overrides: [], counts: {} };
  const known: readonly string[] = KINDS;
  const records = new Set<string>();
  let at: 'none' | 'header' | 'left' | 'removed' | 'over' | 'body' | 'other' = 'none';
  let kind = '';
  let multiline = '';
  for (const raw of file.split('\n')) {
    const line = raw.trim();
    if (multiline) {
      if (line.includes(multiline)) multiline = '';
      continue;
    }
    if (!line || line.startsWith('#')) continue;
    if (line.startsWith('[')) {
      const array = line.startsWith('[[');
      const name = line.replace(/^\[+/, '').replace(/\].*$/, '').trim();
      if (name === 'telltale_settings') at = 'header';
      else if (name === 'telltale_settings.left_out') {
        info.left.push({ kind: '', name: '', reason: '' });
        at = 'left';
      } else if (name === 'telltale_settings.values_removed') {
        info.removed.push({ kind: '', name: '', fields: [] });
        at = 'removed';
      } else if (name === 'telltale_settings.overrides') {
        info.overrides.push({ kind: '', name: '', fields: [] });
        at = 'over';
      } else if (array && known.includes(name)) {
        kind = name;
        at = 'body';
        if (kind !== 'record') info.counts[kind] = (info.counts[kind] ?? 0) + 1;
      } else at = 'other';
      continue;
    }
    const eq = line.indexOf('=');
    if (eq < 1) continue;
    const key = line.slice(0, eq).trim();
    const value = line.slice(eq + 1).trim();
    const open = value.slice(0, 3);
    if ((open === '"""' || open === "'''") && !value.slice(3).includes(open)) {
      multiline = open;
      continue;
    }
    if (at === 'header') {
      if (key === 'format') info.format = Number(value) || 0;
      else if (key === 'kinds') info.kinds = strings(value) ?? [];
      else if (key === 'inherited_left_out') info.inherited = value.startsWith('true');
      else if (key === 'differing') info.differing = value.startsWith('true');
    } else if (at === 'over') {
      const o = info.overrides[info.overrides.length - 1];
      if (key === 'kind') o.kind = text(value);
      else if (key === 'name') o.name = text(value);
      else if (key === 'fields') o.fields = strings(value) ?? [];
    } else if (at === 'left') {
      const l = info.left[info.left.length - 1];
      if (key === 'kind') l.kind = text(value);
      else if (key === 'name') l.name = text(value);
      else if (key === 'reason') l.reason = text(value);
    } else if (at === 'removed') {
      const r = info.removed[info.removed.length - 1];
      if (key === 'kind') r.kind = text(value);
      else if (key === 'name') r.name = text(value);
      else if (key === 'fields') r.fields = strings(value) ?? [];
    } else if (at === 'body' && kind === 'record' && key === 'name') {
      records.add(text(value));
    }
  }
  info.counts.record = records.size;
  return info.format > 0 ? info : null;
}
