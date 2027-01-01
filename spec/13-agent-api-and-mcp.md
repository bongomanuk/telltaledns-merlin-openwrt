# 13 — Agent Interface: Agent-Ready API and MCP Server

## 1. Why
The owner expects AI agents to manage the platform and run analytics:
- "Why is the TV slow?"
- "Block whatever the new IoT camera keeps calling home to."
- "Weekly report of new domains per kid's device."
- "Fail over to the Pi and promote it."

Neither Pi-hole nor Technitium is designed for this. TelltaleDNS treats agents as a first-class client type with the same security model as humans: **least privilege, preview before change, full audit.**

## 2. Requirements
| ID | Pri | Requirement |
|---|---|---|
| AGT-001 | P0 | **Agent-ready REST API:** every operation in OpenAPI has a summary, a description, examples, and enum docs written for LLM consumption. Responses include units in field names (`latencyMs`, `ttlSeconds`). Errors are problem+json with actionable `hint`s. |
| AGT-002 | P0 | **Dry-run on every mutation:** `?dryRun=true` returns the computed config diff, a validation result, and an *impact estimate* (e.g., "would block 1,243 queries/day from 3 clients, based on the last 7 days"), without applying. |
| AGT-003 | P0 | **Idempotency:** `Idempotency-Key` header on all POST/PATCH/DELETE; replays return the original result for 24 h. |
| AGT-004 | P0 | **Agent principals:** API tokens with `kind=agent`, a human owner, permissions (`scopes`: `analytics:read`, `querylog:read`, `config:read`, `config:write:<area>`, `ops:<operation>`, `cluster:admin`, and the others the server's catalogue lists: `GET /api/v1/tokens/scopes` gives each one's id, description, the role it needs, whether it is a default, and its group `read`, `change` or `wide`, and the Settings page draws its checklist from it; ADR-279), an optional group restriction, rate limits, and expiry. The default permission set is read-only. |
| AGT-005 | P0 | **Audit attribution:** audit entries record `actor = agent:<token-name> (owner: <user>)`, the MCP client name/version when present, and the agent-supplied `reason` string (required on writes). |
| AGT-006 | P0 | **Built-in MCP server, read-only tools** (§3.1) over Streamable HTTP at `/mcp`, plus `telltale mcp --stdio` (a local stdio bridge that authenticates to a node with a token). |
| AGT-007 | P1 | **MCP write tools with plan/apply** (§3.2): a write tool returns a plan + `planId`. `apply_plan(planId)` executes it only if the config version hasn't changed and the plan hasn't expired (10 min). Optionally, a policy requires human approval: the plan appears in the UI "Pending agent changes" inbox (and via alert destinations) before apply succeeds. |
| AGT-008 | P0 | **MCP auth:** Bearer agent tokens. The OAuth 2.1 flow per the MCP authorization spec (protected-resource metadata at `/.well-known/oauth-protected-resource`) uses the configured OIDC provider as the authorization server (P1), so a user can connect an agent with SSO and consent to scopes. |
| AGT-009 | P0 | **Guardrails:** result-size caps with pagination cursors (default 200 rows / 32 KiB per tool result), privacy level enforcement identical to the UI, per-token rate limits, and a cluster-wide kill switch (`agents.enabled=false`). Tool descriptions state side effects explicitly. |
| AGT-010 | P1 | **MCP resources and prompts:** resources for cluster status, config (redacted), and the daily summary report; prompts for "investigate device", "weekly network report", "tune blocklists", and "upstream health review". |
| AGT-011 | P1 | **Scope-aware federation:** every analytics tool accepts `scope` (cluster/site/node) and reports `missingNodes`, matching `12 §6`. |
| AGT-012 | P2 | **Agent-friendly analytics query language:** a constrained, safe query DSL (`vqlog`) over the query log and rollups (filter, group by, top-K, percentiles, time bucket), with a cost estimate, exposed as one tool. This avoids dozens of narrow tools and never allows arbitrary SQL. |

## 3. MCP tool catalog
Implement with the official Rust MCP SDK (`rmcp`) or a minimal compliant implementation (tools/resources/prompts + Streamable HTTP; spec revision pinned in `Cargo.toml` and documented). **Tools are thin wrappers over the REST API handlers. No separate business logic.**

### 3.1 Read-only (P0)
| Tool | Purpose |
|---|---|
| `get_overview` | KPIs for a window: queries, blocked %, cache hit %, latency p50/p95/p99, active clients, node health |
| `top_items` | Top domains / blocked domains / clients / NXDOMAIN / upstreams for a window, optionally per client or group |
| `search_queries` | Query-log search (client, group, qname pattern, status, qtype, rcode, upstream, min latency, node, time range; each of qname, client, status, qtype, and rcode can be negated with its `...Not` flag; `client` is an address, the name of a device (a device recognized by client ID too: this node's own rows, ADR-301) or a workload), paginated; or the one query a trace ID names (`trace`, OBS-017) |
| `explain_decision` | `explain` for name + client + qtype: rules matched, winner, upstream route; what decided the filtering step (`decidedBy`), the deciding quick rule, `overridden` rules, and the node that worked it out (OBS-048) |
| `get_client_profile` | Device profile: identity, groups, traffic, top/new domains, latency, protocols, when it last asked |
| `latency_breakdown` | Percentiles by stage / upstream / client / qtype |
| `upstream_health` | Per-upstream health, breaker history, latency percentiles |
| `list_effectiveness` | Hits, unique contribution, overlap, dead lists. Lists by name in pages (`limit`, `cursor`, `nextCursor`, `total`), never past the 32 KiB; with `name`, that list and every list it overlaps, each with its `entries`, the overlaps paged the same way (AGT-009). Every share has the other list's `kind` and `mode`. An overlap counts names both lists mention at the same scope, in block or exception rules, allow and shadow lists included, so it is not what the other list blocks |
| `list_services` | The services a group or schedule can block: `id`, `name`, `category`, `source` (`builtin`, `custom`, `extended`, `replaced`) and `domainCount`, in pages by ID (`limit`, `cursor`, `nextCursor`, `total`); with `id`, its domains in pages (FLT-019, AGT-009) |
| `find_anomalies` | New domains, NXDOMAIN storms, sweeps of private reverse names (`reverse_sweep`, with `stormMute` when a mute of storms covers the device; ADR-186), DGA-suspicious names, rate anomalies, per-domain volume anomalies, behavior drift, beaconing (OBS-013), with evidence, over a window; every node's, each with its ID and acknowledgement (OBS-014), optionally only unacknowledged |
| `health` | One level for the deployment (healthy, degraded, severe) and every reason with its node and where to look (OBS-015) |
| `traffic_changes` | What caused a jump: for a stretch of 1 minute to 6 hours, the clients and names that added the most queries over the median of the four stretches before it, the answers by status, and what could not be compared; with `client`, that client's names (OBS-050, ADR-320; `querylog:read`) |
| `health_overview` | The Service health overview in brief, at most 4 KB: the level and its reasons in one sentence, a problem that cleared within the range, the signals (resolution, latency, nodes answering, upstreams serving, distinct clients), the nodes whose part is missing and why, and the 10 newest changes, each as its kind, node, time and English sentence (OBS-040, OBS-045) |
| `shadow_lists` | Per list in shadow mode: what it would have blocked (queries, devices, top names), to judge it before enforcing (OBS-018) |
| `overblocking_suspects` | Blocked names someone seems to want (answered soon after a block, retry bursts), with the deciding lists (OBS-018) |
| `upstream_checks` | Per node and upstream: DNSSEC verdicts, EDE codes returned, second-opinion outcomes, and the latest disagreements with both answers (OBS-019) |
| `probe_status` | Every node's synthetic probes of its own listeners (and extra targets): answering, latency, failures in a row, certificate days left (OBS-020) |
| `sink_status` | Per sink and node: type, format, streams, on or off, events sent, dropped and failed, bytes waiting on disk, last success, last error (without addresses, URLs, paths or credentials). The route's rules apply: `config:read` and a permission that gives the operator role (`config:read` with `ops:annotate` is the least), no group restriction (OBS-010, API-016, ADR-298) |
| `cache_advice` | Per node: hit rate, memory, the estimated extra hits a 25/50/100% larger cache would serve, peak use, and grow/shrink/ok advice (OBS-021) |
| `slo_status` | The service-level objectives: target, SLI and error budget left over the window, burn rates over 5m–3d, and whether the budget burns fast enough to warn (OBS-016) |
| `simulate_change` | What a change *would have done* to the logged queries over a window (default 24 h): newly blocked and newly allowed, by device and name, changed routes, with the rows read and whether the result is partial. Takes the same change kinds as the plan tools (block/allow a domain, add a list, assign a device, update a group) without creating a plan (OBS-024) |
| `identify_device` | What a device looks like: class and product (likely / possibly / unknown) with the evidence (MAC vendor, announced name, the domains it talks to), the suggested group, and any explicit override (OBS-025); for an address, how it is recognized now and, for callers who may read the devices, the MAC it could be named by (`recognition`, ADR-183), or, when a router lists the address but no MAC is offered, why (`macWithheld`, ADR-210: for the same callers as `mac`). `config:read`, a default agent scope, is what "may read the devices" means for an agent not restricted to a group: a default agent token sees MACs through `identify_device` and explain, while `/api/v1/dhcp/leases` stays closed to agents |
| `list_workloads` | The Kubernetes workloads named as devices (`namespace/kind/name`): group and where it came from, pods and addresses, 24-hour queries and blocks, last seen; by namespace or group (FLT-017) |
| `get_workload` | One workload's profile by name: the workload, its identity (class `workload`, certain), rhythm, and recent and slow queries across every pod address it held (FLT-017) |
| `rollout_status` | The current rollout (version, stage, canaries and what each runs, bake time left, guard readings), whether the cluster is pinned and to which version and why, and the kept versions with provenance and outcome (CLU-013) |
| `cluster_status` | Members, roles, epochs, lag, versions, primary reachability; each node's maintenance window when set (OPS-010). Each node's machine as its latest sample and warnings, without the hour of samples; the 20 newest events, and each node's newest `sync_failed` when older than those (at most 5 such), with `eventsOmitted` for the rest; the 5 newest `conflicts`, each with at most 20 changed settings (`conflictsOmitted`, `changedOmitted`), so that a small cluster's answer fits the 32 KiB (AGT-009); the resource `telltale://cluster/status` is the same, and `GET /api/v1/cluster` keeps both |
| `drill_report` | Failover drills, newest first (coverage, verdict counts), or one report: per device followed / stuck / quiet / elsewhere, unanswered queries, time to failover, returned or sticky; queries per node (CLU-014) |
| `failover_test_status` | The failover test running on a node, if any (group, seconds left, the probes so far and their verdict), and the last 5 results kept in memory: per backup its answers, failures and probes, and the answers a regular upstream gave when a backup was slow or failed (UPS-014, ADR-277; `analytics:read`) |
| `get_config` | Config section (secrets redacted) + current version. For `groups`, `lists` and `upstreams` also `entries`: `{kind, name, source}` for each entry, `source` being `file`, `added`, `override` or `hidden` (where it comes from, relative to the node that answers; no definitions; at most 200 rows, then `entriesTruncated` and `entriesTotal`; API-016, ADR-271). `forwards` shows plain suffix routes; `[[route]]` has no resource |
| `settings_diff` | How the settings saved through the web UI or API differ from the config files, by kind and name: `state` (added, override, hidden, stale_hidden, shadowed; `same` only with `includeSame`, after the differences) and the names of the fields that differ, never values; `applied: false` when the node doesn't apply stored settings; `counts`, `reloadPending`, `notCompared`, `leftOut`. At most 200 rows and never past the 32 KiB an answer holds (`entriesTruncated`, `entriesTotal`). Same access as `sink_status`; a replica answers 409 naming the primary (OPS-005, API-014, API-016, ADR-298) |
| `test_resolution` | Resolve a name through a given upstream/group *without* caching or logging, to diagnose |

### 3.2 Write (P1, plan/apply)
`plan_block_domain`, `plan_allow_domain`, `plan_add_list`, `plan_update_group`, `plan_assign_client`, `plan_rename_client` (API-010), `plan_update_upstreams`, `plan_remove_upstream` / `plan_remove_upstream_group` / `plan_remove_list` / `plan_remove_group` / `plan_remove_forward` (API-016, ADR-271: the REST delete of the entry, with its scope; an entry a config file defines is hidden, an override goes back to the file's entry, a hidden entry is brought back; the plan says which; removing the upstream group `default` only where a person approves each plan), `plan_set_schedule`, `plan_set_service` / `plan_remove_service` (FLT-019; `config:write:lists`; `rules` is the whole list; the preview says what stops being blocked, and its rule lists are cut with `rulesTotal`), `plan_set_anomaly_mute` / `plan_remove_anomaly_mute` (OBS-038), `plan_relearn_device` (OBS-049, ADR-318; `config:write:anomalies`; the preview lists what each node would reset), `plan_set_ratelimit`, `plan_set_exclusions` (OBS-022), `plan_set_reverse_dns` (API-015; `config:write:reverse_dns`), `plan_pin_version` / `plan_unpin` (CLU-013; `cluster:admin`), `plan_failover_drill` (CLU-014; `ops:drill`, never a default scope; the preview lists the preconditions, the baseline, and the devices), `plan_failover_test` (UPS-014, ADR-277; `ops:failover_test`, an admin's and never a default; one group on one node asks its backups first for 15 to 300 s, `probesOnly` plans only the probes; a reason is required; the preview says what the group will do and lists every check) → `apply_plan`, `discard_plan`. Plans that change filtering or policy carry an `impact` (OBS-024) when the agent passes `simulate` (a window, e.g. `"24h"`) or `[simulate] plans_by_default` is on, and the node could simulate within its budget; they say so when it couldn't.
Immediate low-risk ops (scope-gated, still audited, no plan): `pause_blocking` (max 60 min for agents), `resume_blocking`, `flush_cache`, `acknowledge_anomalies` (`ops:anomalies`; `undo` takes it back; OBS-014), `start_maintenance` / `end_maintenance` (`ops:maintenance`; agents at most 2 h, a reason required; OPS-010). Checks that change nothing and need the entry's write scope: the pre-save checks `check_upstream` and `check_list` (T9.12), and `check_configured_list`, a check of a saved list (FLT-004, ADR-206: Check now, on the node that downloads lists; `config:write:lists`). Refresh now of a list (`POST /api/v1/lists/{name}/refresh`) is an operator's button: agent tokens are refused (403, whatever they hold), and it has no tool.
`cluster_promote` is excluded from agents unless `cluster:admin` scope **and** human approval are both configured.

### 3.3 Example interaction
> **User → agent:** "Why is the living-room TV slow tonight?"
> **Agent:** `get_client_profile(client="living-room-tv", window="-6h")` → p95 latency 840 ms (normally 30 ms), 92% of misses go to the `quad9-doh` upstream
> → `upstream_health(window="-6h")` → `quad9-doh` breaker flapping since 19:40
> → `plan_update_upstreams(group="default", strategy="fastest", reason="quad9 degraded")` → plan shows the diff + impact
> → the user approves in the UI → `apply_plan`.

## 4. Implementation notes
- Crate: `telltale-mcp` (depends on `telltale-api` service layer). It is mounted in the same axum router on every node, so any node is an MCP entry point (single management plane).
- Tool JSON Schemas are generated from the same Rust types as the OpenAPI document (`schemars`), so they cannot drift. A CI test diffs the tool catalog against a committed snapshot.
- Tests:
  - an MCP conformance test with the reference inspector/client in CI;
  - golden transcripts for §3.3-style flows using a scripted fake agent;
  - authorization tests proving each tool honors scopes and privacy levels.
- Footprint: the MCP layer is a feature flag (`mcp`, default **on**) adding ≤ 1 MiB to the binary.
