// REQ: CLU-008, API-012 (ADR-340, GitHub issue #266) — what the pages call a cluster node: the
// server's label, which every other answer uses too (pod, else `[node] name`, else site, else ID,
// told apart by a short ID when two would match). Pages don't build their own.
import type { S } from './api';

type Node = S['ClusterNode'];

export const nodeLabel = (n: Node): string => n.label || n.pod || n.site || n.nodeId;

/** For a picker: the label, with the short node ID unless the label already carries it. */
export const nodeChoice = (n: Node): string => {
  const label = nodeLabel(n);
  const id = n.nodeId.slice(0, 8);
  return label.includes(id) ? label : `${label} (${id})`;
};
