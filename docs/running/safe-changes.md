# Changing things safely

Trying a change against past traffic, staged rollouts, pinning a version, maintenance and failover drills.

Back to [running.md](../running.md).

## Trying a change against yesterday's traffic
Explain answers for one name. A simulation answers for a whole change: before you save it, the queries already in the query log are decided again with the change and without it, and only the differences are reported.

- **In the UI:** the quick-rule form, the device drawer ("Add to group…"), and the checked preview of a list, group, upstream, or schedule have a **What would this have done?** button. It shows four counts (newly blocked, newly allowed, a changed route, a changed answer), the names behind each with the list or rule that decided, and the devices and groups. A name links to the query log. Nothing is saved until you save the change.
- **Any dry run:** add `simulate` to a change's `?dryRun=true`. The value is a window, or `true` for the default one. The response gains `simulation`:
  ```sh
  curl -X PUT 'https://dns.example.com/api/v1/rules/kids-tiktok?dryRun=true&simulate=24h' \
    -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
    -d '{"action":"block","domain":"tiktok.com","groups":["kids"]}'
  # "simulation": {"rows": 183204, "newlyBlocked": {"queries": 412, "devices": 2,
  #   "topNames": [{"name": "www.tiktok.com", "queries": 300, "devices": 2, "list": "quick rule: tiktok.com"}]}, ...}
  ```
  The window ends now, including the second the request arrives in, so a query logged a moment ago is replayed. `simulateUntil` moves the end back (`-24h`, or an RFC 3339 time); `now` is the same as leaving it out. A change that can't affect an answer, such as an alert rule or the exclusions, answers `"applicable": false` instead of replaying anything.
- **A whole configuration:** `POST /api/v1/simulate` takes the shared sections as JSON, the way a Git commit's TOML becomes. `telltale config simulate` reads the TOML for you, so you can test a commit before pushing it:
  ```sh
  TELLTALE_TOKEN=... telltale config simulate shared.toml --window 24h --url https://dns.example.com:8053
  # 183204 logged queries from 2026-10-08T12:00:00.000Z to 2026-10-09T12:00:00.000Z
  #                  QUERIES  DEVICES
  # newly blocked    412      2
  # ...
  ```
  Node-local sections in the file are ignored.

How it works, and its limits:
- **Only the change is compiled.** The running filter is reused. Lists the change adds or edits are compiled on the side, in a temporary snapshot that is removed afterwards, and their matches are merged with the running ones by the usual precedence. A list being removed simply stops taking part.
- **What is decided again:** who may query, local records and zones, quick rules (at each query's own time), schedules (likewise), list rewrites, the lists, the AAAA filter, group rewrites and safe search, and the upstream group a query would go to. Rate-limited, malformed, and dropped queries never reached those steps and count as unchanged. A pause of blocking isn't replayed: both sides are decided as if nothing were paused.
- **Devices** are recognized again by address. A device that was recognized by its MAC address or client ID when it asked keeps the group its queries were logged with, and the result notes it. A quick rule for a device named only by its MAC address (no address among its keys) isn't counted for it, because the log holds the address a query came from, not the MAC the device was recognized by.
- **Bounds:** one simulation runs at a time per node (a second one gets `409 simulation_busy`, retry in a few seconds). Each node reads at most `[simulate] max_rows` queries, newest first, for at most `max_secs` seconds, at background priority; past either bound the answer says `partial`. The window is at most 7 days.
- **Clusters:** every node replays its own log, and a controller also replays the logs its resolver pods ship to it. The counts are added up, and a node that didn't answer is listed in `missingNodes`.
- **Local files:** a simulation run by someone who isn't an administrator can name only the local files (a list's `path`, a zone's `file`, `[local] hosts_files`, an upstream's `tls_ca`, `tls_client_cert` and `tls_client_key`) and plugin upstreams that the configuration in effect already names. Anything else is refused before it's read: `POST /api/v1/simulate` answers 422 naming the field, and a dry run's simulation answers `"available": false, "reason": "local_file"` (the dry run itself is unchanged). An administrator's simulation is unchanged (ADR-180).
- **Downloads follow this node's rules:** a list the candidate adds or changes is fetched and compiled with this node's `[filter]` settings for link-local addresses, size, time, `compile_memory` and `max_regexes` (a candidate's `[filter]` applies only after a restart), and a list's own `max_bytes` can't go past what this node allows for that list now. One simulation reads at most 4 added or changed lists by URL or from a file, whose size limits add up to no more than 4 times this node's `max_list_bytes` (the default `fetch_concurrency` is 4, so it holds no more list text than the node's own refresh does). Past that, `POST /api/v1/simulate` answers 422 naming the limit and a dry run's simulation answers `"available": false, "reason": "download_limit"`, before anything is fetched: simulate fewer list changes at a time. The one-at-a-time bound covers the downloads too. That holds for every caller (ADR-180).
- **Privacy:** at query-log privacy level 1 names are stored hashed, so a change that depends on names can't be replayed (`"available": false, "reason": "privacy_level"`). Moving a device between groups still can: its queries count as unchanged when the new groups decide alike, else as undetermined. At level 2 and above nothing can be replayed.
- DNS answering never waits for a simulation, and a simulation never asks an upstream or touches the cache. It's about decisions: it can't count names nobody asked, and it doesn't predict latency or what an upstream would answer.

Settings: `[simulate]` (Settings → Query handling → Change simulation in the UI): `enabled`, `plans_by_default` (agents' plans simulate even when they don't ask, see [Plans and approval](../running/web-ui-api-and-agents.md#plans-and-approval)), `max_secs` (1 to 300, default 20), `max_rows` (at least 1,000, default 2,000,000), and `default_window` (default `24h`, at most `7d`). Metrics: `telltale_simulations_total{outcome}`, `telltale_simulation_duration_seconds`, `telltale_simulation_rows_total`.

## Rolling a change out in stages
A bad change (a typo in an upstream, a list that blocks the bank) normally reaches every node
within seconds. With **canary nodes** set, a change reaches them (and the primary) first, and
every other node only after a **bake** of 5 minutes, and only if nothing went wrong meanwhile.
If something did, the cluster is **pinned** to the version before the change (next section)
and you're told why, while the other nodes never saw the bad version.

**Off until you set it.** `[cluster.rollout] canaries` is empty by default: changes reach
every node at once, as before. Name canaries in **Settings → Cluster → Staged rollouts** (a
picker with the cluster's nodes, each site, and "resolver pods"), in the config file, or in
the Helm chart's `cluster.rollout`:

```toml
[cluster.rollout]
canaries = ["ephemeral"]   # node IDs, "site:<name>", or "ephemeral" (the Kubernetes resolver pods)
bake_secs = 300            # at least 5
servfail_pct = 5           # fail when the canaries' SERVFAIL share is over max(before + 2 points, this)
require_traffic = false    # true: keep baking until the canaries answered 50 queries, then judge
max_bake_secs = 3600       # the longest bake (with require_traffic, or waiting for a canary to apply)
fail_on_disconnect = true  # a canary gone for a minute after applying fails the change
history = 20               # versions the primary keeps for pinning back to
```

`[cluster.rollout]` is shared, so every node knows the canaries. A change to these settings
is published at once and never staged itself, so a bad canary list can always be fixed.

**The primary runs a change at once.** It's where the change was made, and it serves the
version it publishes, so it's judged with the canaries. During the bake the Cluster page says
"version 125 runs on k8s-resolver-0, k8s-resolver-1 and the primary; the others stay on 124".

**The guard.** Every 5 seconds the primary looks at what each canary reports in its heartbeats.
These fail a version at once:
- a canary that can't apply it;
- a canary not ready for 15 seconds after applying it;
- a canary whose listener checks fail after applying it;
- a canary gone for a minute after applying it (with `fail_on_disconnect`).

The SERVFAIL share of the canaries and the primary during the bake is compared with their share
in the same length of time before it, as soon as there are 50 answers: the version fails when
it's over `servfail_pct` and over the earlier share by more than 2 points, so a bad change is
usually pinned back seconds after it went out, before the bake ends. A version passes at the end
of the bake. With fewer than 50 answers by then there's nothing to compare: it passes (only the
checks above apply), unless `require_traffic` keeps it baking until there are 50, or until
`max_bake_secs`, when it fails.
Latency isn't judged: a Pi and a Kubernetes pod differ too much for "slower than before" to mean
anything.

A pass gives the version to every node, as a new version number with the same content. A fail
pins the cluster to the version before it, fires the `rollout_failed` alert, and records the
reason and the readings with the version.

**Promote or abort by hand.** On the Cluster page while a version bakes: **Promote now**
(everyone gets it without waiting) or **Abort** (pin to the version before it; the primary and
the canaries ran the change, so they go back too). Both need an admin.

**Good to know:**
- **A newer change during a bake** replaces the version baking: the canaries get the newer one,
  and the bake starts over.
- **Users, tokens, and the member list** wait for the bake to end before they're published (a
  version for everyone would carry the canary's configuration).
- **No canary online:** a change waits up to a minute after the primary starts (a canary may
  still be reconnecting), then goes to every node at once ("rollout skipped: no canary online"
  in the log and on the Cluster page). Canaries set but none online for 10 minutes is the
  health condition `rollout_stuck`: changes are reaching every node without a bake.
- **A restart of the primary during a bake** starts the rollout over.
- **Older nodes** (from before this release) are never canaries, even when their site is named:
  they get each change after the bake.
- **Kubernetes** (`mode: scaled`): with `canaries: [ephemeral]` the resolver pods take each change
  at once with the controller, under the guard's watch, and nodes outside Kubernetes (a Pi that
  joined) wait out the bake. A pod rescheduled during a bake counts as a canary gone; unpin to
  try again.

```sh
telltale ctl rollout status     # the version baking, the canaries and what each runs, the time left, the guard
telltale ctl rollout promote
telltale ctl rollout abort
```

Over the API: `GET /api/v1/cluster/rollout`, `POST /api/v1/cluster/rollout/promote` and
`/abort` (admin; audited as `rollout.promote` and `rollout.abort`); the settings are
`PUT`/`DELETE /api/v1/cluster/rollout-settings/default`. AI agents read `rollout_status`.

**Metrics** (the primary reports them): `telltale_cluster_rollout_stage` (1 while a version
bakes), `telltale_cluster_rollout_info{version,started}`, and
`telltale_cluster_rollouts_total{outcome}` (`started`, `promoted`, `failed`, `aborted`,
`skipped`, `pinned`, `unpinned`). The Helm chart's PrometheusRule has `TelltaleDNSRolloutFailed`.

## Pinning the cluster to a version
A pin makes every node serve an older version again: its shared configuration and its filter
snapshot. The guard pins by itself when a rollout fails; an admin can pin any kept version.

- **A pin is a new version.** Pinning to version 124 publishes, say, version 131 with 124's
  content (version numbers never go backwards), and the primary serves it too.
- **While pinned, changes wait.** Configuration changes (the UI, the API, agents' plans) answer
  409 `cluster_pinned`, with a `diff` of what the pin holds back (JSON Patch, and in the hint one
  sentence per section). A dry run still works. A Git source keeps checking the repository but
  publishes nothing; list updates still download, but no new filter snapshot goes out.
- **It's loud.** A banner on the Cluster page (pinned to what, since when, by whom, why, and what
  it holds back), the health condition `cluster_pinned`, and the alert `cluster_pinned` (a rule
  with `when = "cluster_pinned"`; the Helm chart's `TelltaleDNSClusterPinned` fires after an hour).
- **It survives failover.** A replica promoted to primary keeps the pin, and keeps serving the
  pinned version until someone unpins it there.
- **Unpin** publishes the current configuration again, through a staged rollout when canaries are
  set. A pin doesn't rewrite your files, the entries made in the UI, or Git: undo the bad change
  there (the diff says what it was), or right after unpinning, while the new version bakes on the
  canaries.

On the Cluster page: the **Versions** table lists the kept versions (when, what made each, its
outcome and the guard's readings), with **Pin…** on each (a reason, then a preview of what
changes on every node). The pin banner has **Unpin**.

```sh
telltale ctl versions                                           # newest first; * = what every node runs
telltale ctl pin 3.124 --reason "the new list blocks the bank" --dry-run
telltale ctl pin 3.124 --reason "the new list blocks the bank"
telltale ctl unpin
```

Over the API: `GET /api/v1/cluster/versions`, `POST /api/v1/cluster/versions/{epoch}.{seq}/pin`
with `{"reason": "…"}` (`?dryRun=true` shows the diff), and `DELETE /api/v1/cluster/pin` (admin;
audited as `cluster.pin` and `cluster.unpin`). Problems: `version_unknown` (404),
`version_blobs_missing` (409, its files are no longer kept), `no_rollout` (409, promote or abort
with nothing baking). AI agents use `plan_pin_version` and `plan_unpin` (`cluster:admin`), only
where an operator approves each plan (`[agents] require_approval = true`), as for promotion.

**What's kept.** The primary keeps the last `history` versions (20) in
`<data_dir>/cluster/versions.json`, and their files in its blob store: a configuration is a few
kilobytes, and filter files that didn't change between versions are stored once. A node promoted
to primary starts its own history (plus the version it was running), so versions only the old
primary kept can't be pinned there.

**Metrics:** `telltale_cluster_pinned` (0/1) and `telltale_cluster_pinned_to{version}`.

## Taking a node down for maintenance
Swapping a Pi's SD card, moving a box, or upgrading a node by hand: put the node in maintenance
first. For a bounded time (an hour by default, a day at most) it:

- **reports not ready:** `/readyz` answers 503 with `{"ready":false,"reason":"maintenance"}`, so
  load balancers and Kubernetes stop sending it new queries;
- **keeps answering** every query that still arrives (a router's secondary DNS entry, a device
  with the address typed in): no listener closes;
- **is left out** of alerts (`node_down`, `sync_lag`, `probe_failing`, `cert_expiring`,
  `disk_full`, and its share of `servfail_rate`), the health level, and the Cluster page's
  checks; an alert about it that was firing resolves with "(maintenance)";
- **isn't elected** primary (it still votes);
- **stays in maintenance across a restart:** the window is in `<data_dir>/maintenance.json`,
  so a node rebooted inside it comes back not ready until the window ends or someone ends it.

Everything else carries on: the cache, lists, replication, the query log, probes (they keep
measuring), the API and UI. The Cluster page, `cluster_status`, and the health panel show the node,
its window, and its real figures the whole time.

```sh
telltale ctl maintenance start --for 30m --reason "SD card swap"           # this node
telltale ctl maintenance start --for 2h --reason "kernel upgrade" --node pi   # another node
telltale ctl maintenance status
telltale ctl maintenance end --node pi
```

Or on the Cluster page: a node's **Maintenance…** (how long, why) and **End maintenance**.
Over the API it's `POST /api/v1/nodes/{id}/maintenance` with `{"forSecs": 1800, "reason": "…"}`
and `DELETE` to end it (`id` is `local`, or a node's ID, [label](cluster.md#node-names), name, pod, or site). Maintenance is the
node's own state, not configuration: any node passes the request to the node it's for (a node
that's down answers 503 `node_unreachable`), it works in a GitOps-managed cluster, and it's
audit-logged as `node.maintenance.start` and `.end` on that node. AI agents use
`start_maintenance` and `end_maintenance` (`ops:maintenance`, at most 2 hours). Starting again
replaces the window. `[node] maintenance_default_secs` sets the default length.

**The primary.** Under automatic failover with another eligible node online, maintenance on the
primary hands the role over first: the primary stops renewing its lease, another node is elected
within the lease window (configuration changes pause for about 30 s, as in any failover), and the
old primary follows for the rest of the window and after it: it applies every version the new
primary publishes, changes made after the handover included. The form shows this as a checked box
("hand the primary role to another node first"; `handover: false` over the API keeps the role).
In manual failover, or with no other eligible node online, the primary stays primary and keeps
publishing; the answer says so. Promote another node first if you're taking it offline.

**Moving the primary back.** The role doesn't return to a node by itself when it is back, and
**Promote this node…** doesn't move it: under automatic failover a manual promotion is refused.
To move the primary back, put the current primary in maintenance (with the handover): another
eligible node that is online and not in maintenance is elected, and with two eligible nodes that
is the one you want. End the maintenance once it is elected. Under manual failover, stop the
current primary and promote the node you want instead (see *Moving the role back* under manual
failover).

**Kubernetes.** One readiness probe serves every Service that selects a pod. A resolver pod in
maintenance leaves the DNS Service, which is the point. The controller pod in maintenance also
leaves the API Service: use another node's UI or `kubectl port-forward`. A StatefulSet rollout
waits for readiness, so a pod in maintenance holds a rollout until its window ends. The chart's
startup probe asks `/readyz?startup=1`, which leaves maintenance out, so a pod restarted inside
its window isn't killed for it. For routine controller work, `kubectl drain` and rollouts remain
the usual path; maintenance mode is for the Pi and individual pods.

**Docker Compose.** The healthcheck uses `/readyz`, so the container shows as unhealthy during
maintenance (Compose doesn't restart it for that).

**Alerts and metrics.** An alert rule with `when = "maintenance"` tells a destination when a node
enters maintenance and when it leaves (not in the defaults). `/metrics` has
`telltale_node_maintenance` (0/1), `telltale_node_maintenance_until_seconds`, and
`telltale_node_maintenance_total`, plus `telltale_cluster_peer_maintenance_until_seconds{node,site}`
for peers. The Helm chart's node alerts leave out a node whose last reported window is still open
(also when it stopped reporting), and the Grafana dashboard has a **Maintenance** timeline.

A node that's really failing during its window stays quiet until the window ends: keep windows
short.

## Failover drills
Your router hands devices two DNS servers, say the Pi and a second machine. On a healthy network
a device only ever uses its first one: most systems switch to the second only when the first stops
answering. So nothing shows whether the second one works for every device, until the day the Pi's
SD card dies. A **drill** finds out on purpose, for a short time.

For 15 seconds to 5 minutes (60 by default), one node stops answering the devices you choose
(some devices, a group, or everyone) while the other nodes keep serving:

- **UDP queries get no answer** and TCP and DoT connections are closed without one: to a device,
  the node looks dead. DoH and DoQ queries get no answer (their connections stay open, since
  other queries share them). Each such query is logged with the status **drilled**.
- **Never left unanswered:** the node itself (`127.0.0.1`, `::1`: its probes and local programs),
  its infrastructure (the default gateways, `TELLTALE_NODE_IPS`, `[clients] infrastructure`), the
  cluster's nodes, and [excluded](../running/monitoring.md#keeping-names-and-devices-out-of-the-log) devices.
- **It's a maintenance window too:** the node reports not ready, its alerts pause, and a primary
  hands its role over first (as for [maintenance](#taking-a-node-down-for-maintenance)). Unlike
  maintenance, **a restart cancels a drill**: the node comes back answering everyone.

Every node keeps a record of who asked it while the drill runs, including nodes the drilled one has
no direct connection to (a resolver pod only talks to the controller, and a node outside
Kubernetes to no resolver pod): the primary passes the notice and the request for the records on
to them. A minute after the drill ends, the
drilled node gathers them into a **report**:

| Verdict | Meaning |
|---|---|
| **followed** | another node answered it after its first unanswered query, before the drill ended or within 5 seconds after: its second server works. With the time it took (`timeToFailoverMs`). |
| **stuck** | 3 or more unanswered queries and no such answer: it has no working second server, or its second server is the same node. |
| **quiet** | nothing unanswered, or too little to tell (it may have been idle, or asked only the other node). An answer elsewhere after the drill is over proves nothing: the drilled node answers again by then. |
| **elsewhere** | not targeted, but it asked another node during the drill: for information. |

**Coverage** is followed / (followed + stuck). Fifteen minutes after the drill, the report also
says whether each device that followed **came back** to the drilled node or **stayed** on the other
one (Windows stays for about 15 minutes; that's normal).

Start small: one device of your own for 30 seconds, then a group, then everyone. Devices without
a working second server lose DNS for the drill's length.

**REFUSED instead of silence.** With `"mode": "refused"` (the form's "REFUSED at once"), the
node answers its targets REFUSED (extended error 14, "failover drill") instead of nothing. It's
faster: no device waits out a timeout. It's also less realistic: some devices try their next
server on REFUSED, others just fail the lookup, so a device that is `stuck` here may still fail
over from a dead server. Use the default for the real question.

**Every month, at night.** A `[drill]` section schedules drills:

```toml
[drill]
schedule = "monthly"      # "off" (the default)
nodes = ["home-pi"]       # the nodes that drill themselves: sites, pod names, or node IDs
for_secs = 30             # 15 to 300
hour = 3                  # local hour it starts in
tz = "Europe/Berlin"      # default: the system's zone
# group = "iot"           # or clients = ["192.168.1.20"]; neither: everyone
# mode = "refused"        # default "drop"
```

Each named node drills itself once a month, during that hour, on a day in the first week picked
from its name and the month (so the day moves, and two nodes rarely share it). It tries once a
minute through the hour; if a precondition fails all hour, it skips the month. It never drills
within 7 days of another drill on the same node. To get the report, add an alert rule with
`when = "drill_report"` (it covers drills started by hand too), for example to an email
destination.

```sh
# on the Cluster page: a node's Drill… (how long, whom, why), Preview, then Start drill
curl -X POST https://pi:8443/api/v1/nodes/pi/drill?dryRun=true -d '{"forSecs":30,"targets":{"clients":["192.168.1.20"]},"reason":"does the second server work?"}'
```

A drill is refused (409 `drill_refused`, with the reason) when no other node is ready and
answering (a drill would be an outage), the node is in maintenance, a drill ran in the cluster in
the last 10 minutes, a rollout is baking or the cluster is pinned, or health is severe. Unknown
targets, or targets no device seen on the node in the last hour matches, are 422 `drill_targets`.
`?dryRun=true` runs every check and lists the devices without dropping anything. `DELETE
/api/v1/nodes/{id}/drill` ends it early (the report still comes); the **Drills** tab on the Cluster
page lists every node's reports (`GET /api/v1/drills`, `GET /api/v1/drills/{id}`). Drills are
audited as `drill.start` and `drill.end`, leave `drill.started` and `drill.ended` markers on the
charts, and need an operator; AI agents plan one with `plan_failover_drill` (the `ops:drill`
scope, which no token has by default) and read reports with `drill_report`. At privacy level 2 and
above, reports have counts only.

**Kubernetes.** A drill on a resolver pod behind one balancer address tests the balancer, not the
devices: they never see a server change. The pod reports not ready, the Service stops sending it
queries, and the report's `balancerSwitchMs` says how long that took: about 4 seconds with the
chart's readiness probe (every 2 seconds, 2 failures). For two real servers (the Pi and the
cluster's address), drill the Pi.

**Metrics.** `telltale_drill_active`, `telltale_drill_dropped_total`,
`telltale_drill_last_coverage_percent`, `telltale_drill_last_stuck`,
`telltale_drill_last_failover_ms{quantile}`, and `telltale_drills_total{result}`. A drill never
changes the health level. An alert rule with `when = "maintenance"` hears about drills too (the
reason starts with "failover drill").

**Which servers devices use.** In the Advanced view, the Clients page has a **Servers** column:
each device's queries per node over the last week, and its share on the node it uses most ("mostly
pi", "both"; `GET /api/v1/clients/affinity?window=7d`). A device that has only used one server
may still have a second one configured; most systems use their first server until it stops
answering. Run a drill to find out.
