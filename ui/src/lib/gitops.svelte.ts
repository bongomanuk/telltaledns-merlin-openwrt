// REQ: OPS-005 (ADR-048, ADR-069, ADR-280) — shared GitOps state for all UI config editors.
// Distinguishes:
// - `locked`: cluster config_authority === "gitops" (backend rejects all config writes with 409 gitops_managed).
// - `nodeManaged`: node config_source === "gitops" without cluster gitops authority (writes override the Git
//   file locally in state.db and return keepInGit TOML; warn proactively so UI edits do not silently drift from Argo CD / Flux).
// - `known`: the configuration source has been read (answered or failed): until then an editor draws no write control, so a
//   Git-managed cluster never shows Add / Edit buttons that then disappear.
import { api, type S } from './api';

let infoSource = $state<string | null>(null);
let clusterAuthority = $state<string | null>(null);
let clusterNodeSource = $state<string | null>(null);
let known = $state(false);
let inflight: Promise<void> | null = null;

// A read of the cluster that never answers must not keep the editors hidden for good: the server still refuses a write
// under Git authoritatively (409 gitops_managed).
const GIVE_UP_MS = 5000;
let giveUp: ReturnType<typeof setTimeout> | null = null;

function settle(): void {
  known = true;
  if (giveUp !== null) {
    clearTimeout(giveUp);
    giveUp = null;
  }
}

export const gitops = {
  get locked(): boolean {
    return clusterAuthority === 'gitops';
  },
  get nodeManaged(): boolean {
    return !this.locked && (infoSource === 'gitops' || clusterNodeSource === 'gitops');
  },
  /** The configuration source has been read once (the answer or its failure). */
  get known(): boolean {
    return known;
  },
  /** Configuration can be written from here: the source is known and the cluster's configuration is not from Git. */
  get writable(): boolean {
    return known && clusterAuthority !== 'gitops';
  },
};

export function syncGitopsFromInfo(info: S['SystemInfo'] | null | undefined): void {
  const src = info?.configSource;
  if (typeof src === 'string') infoSource = src;
}

/** Takes what a read of `/cluster` says. Any part of the answer may be missing (a partial answer is still an answer). */
export function syncGitopsFromCluster(c: S['ClusterView'] | null | undefined): void {
  if (c) {
    clusterAuthority = typeof c.authority === 'string' ? c.authority : null;
    const self = Array.isArray(c.nodes) ? c.nodes.find((n) => n?.thisNode) : undefined;
    if (typeof self?.configSource === 'string') clusterNodeSource = self.configSource;
  }
  settle();
}

/**
 * Reads `/api/v1/cluster` to refresh the GitOps authority and the node's configSource. A read in flight is shared
 * (`fresh` asks for a new one). Never rejects: a failed read makes the source "known, not Git" (the server refuses a
 * write under Git on its own).
 */
export function refreshGitops(fresh = false): Promise<void> {
  if (inflight && !fresh) return inflight;
  if (!known && giveUp === null) giveUp = setTimeout(settle, GIVE_UP_MS);
  const read: Promise<void> = api
    .cluster()
    .then((c) => syncGitopsFromCluster(c))
    .catch(() => settle())
    .finally(() => {
      if (inflight === read) inflight = null;
    });
  inflight = read;
  return read;
}

/** Starts the first read when no one has (the editors call this as they open). */
export function ensureGitops(): Promise<void> {
  return known ? Promise.resolve() : refreshGitops();
}
