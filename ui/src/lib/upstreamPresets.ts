// REQ: UPS-004 (ADR-281) — what saving a suggested set would do, worked out from what is stored: which of its
// servers are already there (under any name), which would replace a server of the same name, and what the
// group holds afterwards. It holds no text: the page words what it finds.
import type { S } from './api';

export type Entry = S['UpstreamPresetEntry'];
/** `there`: the same address (and TLS name) is stored, under `name`; `changes`: `name` is stored with another address (`old`; `more`: it also has
 * settings of its own, which a save replaces with the defaults, as saving an entry replaces the whole server). */
export type Row = { entry: Entry; state: 'new' | 'there' | 'changes'; name: string; old?: { url: string; tls: string; more: boolean } };
export type GroupMode = 'add' | 'replace' | 'create' | 'none';
/** Why a group cannot be saved as chosen: `fanout` (a parallel group with fewer members than its fanout), `backup` (a member that is also a backup). */
export type Blocked = { kind: 'fanout'; have: number; need: number } | { kind: 'backup'; names: string[] };
export type GroupPlan = { mode: GroupMode; strategy: string; members: string[]; changed: boolean; blocked: Blocked | null; body: Record<string, unknown> };

/** The group a set or a provider goes into: the one queries use when no route says otherwise. */
export const GROUP = 'default';

const DEFAULT_PORT: Record<string, string> = { udp: '53', tcp: '53', tls: '853', quic: '853', https: '443', h3: '443' };

/** An address as the server reads it: scheme and host in lower case, the scheme's own port left out, and DNS over HTTPS's default path written. */
export function normal(url: string): string {
  const m = /^([a-z][a-z0-9+.-]*):\/\/([^/?#]*)(.*)$/i.exec(url.trim());
  if (!m) return url.trim();
  const scheme = m[1].toLowerCase();
  let authority = m[2].toLowerCase();
  const port = /:(\d+)$/.exec(authority)?.[1];
  if (port !== undefined && port === DEFAULT_PORT[scheme]) authority = authority.slice(0, -(port.length + 1));
  const rest = (scheme === 'https' || scheme === 'h3') && m[3] === '' ? '/dns-query' : m[3];
  return `${scheme}://${authority}${rest}`;
}

const same = (a: { url: string; tls: string }, b: { url: string; tls: string }) =>
  normal(a.url) === normal(b.url) && a.tls.trim().toLowerCase() === b.tls.trim().toLowerCase();

const definitionOf = (e: S['ConfigEntry']) => (e.definition ?? undefined) as Record<string, unknown> | undefined;

// REQ: UPS-004 (ADR-281) — what the server writes for a stored upstream even when nobody set it (the values `telltale-config` gives a new one):
// a setting equal to these, or empty, is nothing the person chose, so a replaced server that has no other is not said to lose any.
const UNSET: Record<string, unknown> = { weight: 1, timeout_ms: 400, http_version: 'auto', pool_size: 4, idle_timeout_ms: 30000, loop_tag: true, max_backoff_secs: 300 };
const AS_ENTRY = new Set(['name', 'url', 'tls_server_name', 'bootstrap']);
const isUnset = (key: string, v: unknown) =>
  v === null || v === undefined || v === false || v === '' || (Array.isArray(v) && v.length === 0) || (typeof v === 'object' && !Array.isArray(v) && Object.keys(v).length === 0) || UNSET[key] === v;
/** Does a stored upstream carry a setting that a suggested entry (an address, a TLS name and bootstrap servers) does not give it? */
export const hasOtherSettings = (d: Record<string, unknown>) => Object.entries(d).some(([k, v]) => !AS_ENTRY.has(k) && !isUnset(k, v));

/** Each entry against the stored upstreams (an entry the files define and an override hides has no definition: it is not there). */
export function rowsFor(entries: Entry[], stored: S['ConfigEntry'][]): Row[] {
  const have = stored.flatMap((e) => {
    const d = definitionOf(e);
    return d ? [{ name: e.name, url: String(d.url ?? ''), tls: String(d.tls_server_name ?? ''), more: hasOtherSettings(d) }] : [];
  });
  return entries.map((entry) => {
    const want = { url: entry.url, tls: entry.tls_server_name ?? '' };
    const there = have.find((h) => same(h, want));
    if (there) return { entry, state: 'there', name: there.name };
    const taken = have.find((h) => h.name === entry.name);
    if (taken) return { entry, state: 'changes', name: entry.name, old: { url: taken.url, tls: taken.tls, more: taken.more } };
    return { entry, state: 'new', name: entry.name };
  });
}

/** The stored definition of the group, if there is one in effect. */
export const groupOf = (stored: S['ConfigEntry'][]) => {
  const g = stored.find((e) => e.name === GROUP);
  return g ? definitionOf(g) : undefined;
};

const strings = (v: unknown) => (Array.isArray(v) ? v.map(String) : []);

/** What the group would be after: `add` appends the new members, `replace` and `create` hold the set's alone; `body` is what `PUT /upstream-groups/{name}` takes
 * (the stored definition with its other keys, or a new one with the strategy `strategy`). */
export function groupPlan(rows: Row[], mode: GroupMode, def: Record<string, unknown> | undefined, strategy: string): GroupPlan {
  const names = [...new Set(rows.map((r) => r.name))];
  const old = strings(def?.members);
  const members = mode === 'add' ? [...old, ...names.filter((n) => !old.includes(n))] : names;
  const kept = def ? String(def.strategy ?? 'failover') : strategy;
  const backup = strings(def?.backup);
  const overlap = names.filter((n) => backup.includes(n));
  const need = Number(def?.parallel_fanout ?? 2);
  const blocked: Blocked | null =
    mode === 'none' ? null : kept === 'parallel' && members.length < need ? { kind: 'fanout', have: members.length, need } : overlap.length ? { kind: 'backup', names: overlap } : null;
  const { name: _name, ...rest } = def ?? { strategy };
  return { mode, strategy: kept, members, changed: mode === 'create' || members.join('\n') !== old.join('\n'), blocked, body: { ...rest, members } };
}

/** The body of `PUT /upstreams/{name}`: the entry without its name, and without a key it leaves out. */
export function upstreamBody(e: Entry): Record<string, unknown> {
  const { name: _name, ...rest } = e;
  return Object.fromEntries(Object.entries(rest).filter(([, v]) => v !== null && v !== undefined));
}
