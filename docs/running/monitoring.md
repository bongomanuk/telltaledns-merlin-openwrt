# Monitoring and alerts

Charts and maps, the query log, service-level objectives, checks, OpenTelemetry and dnstap, device anomalies and alerts.

Back to [running.md](../running.md).

## Monitoring
**The dashboard across restarts and upgrades.**
- Charts over time come from `<data_dir>/rollups.db`, kept by minute (7 days), hour (400 days)
  and day. That includes traffic by group, which is stored by group name, so renaming or
  reordering groups doesn't mislabel history. Minutes saved before this release have no group
  breakdown.
- The top lists (Top domains, Top blocked, Top clients) and **Active clients** follow the time
  range, by whole hours: each hour's busiest 100 are saved in `rollups.db` (400 days), and the
  hours the range overlaps are added up, with this hour from memory. So **15 min** and **1 h**
  show the hours they touch ("since 14:00"). Stored hours keep their busiest 100 only, so over
  long ranges a name or device that was never in an hour's top 100 is missing, and Active
  clients undercounts on networks with more than 100 devices an hour. With **Top lists for**
  set to a group, the lists cover this hour only (groups' lists aren't saved).
- The current and previous hour's top lists and latency are rebuilt at start from the query
  log, in the background within seconds. This needs the query log on, kept locally, at
  privacy level 0. Otherwise they start empty, and completed hours still come from the
  rollups.
- Prometheus counters restart from zero, as Prometheus expects.

### What caused this?

On the dashboard, **drag across the chart** to choose a stretch, or **click** (or tap) a point to choose its
interval. **What caused the peak?** under the chart chooses the busiest one, and the chart's **Table** view has a
button on every row, so no mouse is needed. A panel opens under the chart:

- how many queries the stretch had, and how many are usual: the middle value (median) of the 4 stretches of the
  same length just before it;
- **Clients that rose** and **Names that rose**, ranked by the queries they added, not by how many they ask in
  total. A link opens them in the query log for the same stretch. A client's name narrows the panel to that
  client, so the names listed are *its* names;
- the answers by status, now and usually (many forwarded or SERVFAIL answers from one client is often a retry
  loop, not new demand), and the [change markers](#change-markers) in the stretch.

**Earlier**, **Later**, **Wider** and **Narrower** move and resize the stretch (1 minute to 6 hours). Dragging
needs a mouse: on a touch screen, tap a point and use **Wider**.

It is read from the [query log](#query-log), by each node from its own log and the logs delivered to it, when you
open it and not before. The panel says when it can't tell you something:

- an earlier stretch the log does not reach, or holds only in part, or that had no query at all, is left out of
  "usual" (with none left, the lists are simply the busiest);
- **name as of now** marks a pod address whose workload at the time is not known: the name is the workload that
  holds the address today;
- nodes that did not answer are named (a node that keeps its log to itself and is down, or runs an older
  version);
- when one node's log begins later than the others' (a new node, or a log that was cleared), stretches before
  its beginning are left out of "usual" and the node is named; resolver pods, which come and go, do not count
  here;
- excluded names and devices are counted by the dashboard but not logged;
- clients are counted by the address each query came from. A device recognized by client ID shows as that
  address (behind a router, as the router), though the query log page names the same rows by the device;
- at privacy level 1 there are no names, at level 2 no clients; at level 3, or with the query log off, the panel
  says the log is off.

Agents and scripts: `GET /api/v1/analytics/changes?from=-2h&to=-1h` (add `client=` for one client's names), or the
MCP tool `traffic_changes`; both need `querylog:read`. One such read runs on a node at a time (`409` while
this node, or another node of the read, is busy with one; the dashboard asks again by itself), reads at most 5 million logged queries or 8 seconds, and says when it stopped early.

### The chart by client

The **Clients** view of the dashboard chart (beside **Totals** and **Status**) stacks the 6 busiest clients of
the range and everyone else, for ranges of 15 minutes to 48 hours. A client's name in the legend opens its
queries in the query log, and a stretch of this view is explained like any other ([What caused
this?](#what-caused-this)). It is counted from the [query log](#query-log) when you choose it, and again at most
once a minute, so it shows logged queries: excluded names and devices are not in it. Names are the ones each
address has now; **(name as of now)** marks a pod address whose workload at the time is not known, and a device
recognized by client ID shows as the address its queries came from. When one node's log begins later than the
others', the caption says from when every node is in it, and names that node. Where it
can't be drawn it says why: a range over 48 hours, privacy level 2 and above (the log keeps no clients), the
query log off, or a log that holds nothing yet. **Top lists for** does not narrow it.

Agents and scripts: `GET /api/v1/analytics/breakdown?by=client&from=-6h` (`querylog:read`).

**Top clients' colours.** Each device's bar in the dashboard's **Top clients** is split the way
the status chart is: red for blocked, green for answered from the cache (stale and refreshed
answers included), blue for forwarded to an upstream, and grey for the rest (local records,
special names, refused queries). Hover over a bar for the numbers. They come from the same
hourly top list as the bar's length, so a device that only just made the list (common on networks
with more than 1,000 devices) shows the queries before it joined in grey. A node on an older
version sends no split: in a cluster view its queries count in the grey. Each hour's split is
saved with its top lists in `rollups.db`.

An HTTP listener (default `0.0.0.0:9153`, set with `[telemetry.metrics] listen`) serves:

| Path | Use |
|---|---|
| `/metrics` | Prometheus scrape |
| `/livez` | the process is alive (Kubernetes liveness) |
| `/healthz` | the process is healthy |
| `/readyz` | 200 once every DNS listener is bound, 503 while starting, shutting down, or in [maintenance](safe-changes.md#taking-a-node-down-for-maintenance), or without the site it requires (`site_missing`: `TELLTALE_CLUSTER_SITE_REQUIRED=true` and `TELLTALE_CLUSTER_SITE` unset or empty; the startup view ignores it), or, on a Kubernetes resolver pod with `kubernetes.enabled`, until the workload table arrives from the cluster (`workloads_pending`, 30 seconds at most: see [Kubernetes workloads as devices](kubernetes.md#kubernetes-workloads-as-devices); the startup view ignores it), with the reason as JSON (Kubernetes readiness); `?startup=1` leaves maintenance out (the startup probe) |

This listener needs no sign-in and answers only clients inside `[access] allowed_networks`. The same `/metrics` is on the API port for signed-in users (a viewer token, or HTTP Basic for scrapers that can't send one).

Main metrics:

| Metric | What it tells you |
|---|---|
| `telltale_queries_total{proto,status}` | queries by outcome: `cached`, `refreshed` (an expired answer given at once while it's refreshed), `forwarded`, `stale`, `local`, `special`, `blocked`, `refused`, `rate_limited`, `malformed`, `servfail`, `dropped` |
| `telltale_query_duration_seconds{path}` | latency histogram per path (`cache`, `upstream`, `local`, `synthesized`) |
| `telltale_stage_duration_seconds{stage}` | time spent waiting for upstreams, per query that waited (`stage="upstream"`); and, within it, the DNSSEC validation's own time for the query's own miss, after its answer arrived, per validated miss that finished before its answer (`stage="dnssec"`; one still running when its client's wait ends, and one that asked nothing, aren't counted here) |
| `telltale_dnssec_questions_total{type}`, `telltale_dnssec_question_seconds_total{type}` | the DNSSEC validator's questions to the upstream group and the time they waited, by `type`: `question` (the query's own), `ns`, `ds`, `dnskey`, `soa` (the lookups the proof needs, and link-by-link questions of those types), `other` (any other type: link-by-link validation's CNAME and end questions); also those of a validation that ends after the client's wait. The seconds' rate over the questions' rate is the average wait per question |
| `telltale_dnssec_prefetch_total{type,result}`, `telltale_dnssec_prefetch_plans_total`, `telltale_dnssec_prefetch_in_flight` | the questions the validator asked together ahead of its validation library (`[dnssec] prefetch`), by `type` (`ns`, `ds`, `soa`) and `result`: `asked` (sent upstream), `used` (taken by the validation that planned them), `skipped` (planned, not asked: the question cache already held the key, or the window, the plan's keys, the pool or the deadline had no room), `late` (answered after their validation ended); the validations that made a plan; and the questions in flight now. `asked` minus `used` is the waste. They count questions, not packets (a question to a recursive upstream is several), and they are also in `telltale_dnssec_questions_total`, whose seconds can now add up to more than the wall time |
| `telltale_dnssec_question_cache_total{type,result}`, `telltale_dnssec_question_cache_entries`, `telltale_dnssec_question_cache_bytes` | the validator's question cache: its own NS, DS, DNSKEY and SOA questions by `type`, answered from it (`result="hit"`, also the outcome of the same question in flight) or sent upstream (`miss`); and the answers it keeps, and their bytes |
| `telltale_responses_total{rcode}`, `telltale_queries_by_qtype_total{qtype}` | answers by RCODE; queries by type |
| `telltale_cache_*` | hits, misses, stale answers served, prefetches, entries, bytes, evictions |
| `telltale_upstream_requests_total{upstream,outcome}` | attempts per upstream, `outcome` = `success` or `failure` (timeouts, errors, SERVFAIL/REFUSED) |
| `telltale_upstream_won_total{upstream}` | queries whose winning answer came from this upstream (excluding lost hedged or raced attempts) |
| `telltale_upstream_failures_total{upstream,kind}` | the failures by kind: `timeout` (for a `recursive://` member also a lookup that ran out of time with nothing heard), `network` (connection, TLS, socket), `bad_response` (mismatched or malformed; for a `recursive://` member a lookup in which no server replied at all), `unresolved` (the upstream's hostname), `servfail` (for a `recursive://` member also a lookup that failed after at least one server replied: it counts like a forwarder's SERVFAIL, not toward the three failures in a row), `refused`, `other_rcode` (FORMERR, NOTIMP and any other code; `servfail`, `refused` and `other_rcode` are the upstream's own answers: they are errors in the rolling window and not toward the three failures in a row) |
| `telltale_upstream_duration_seconds{upstream,protocol}` | exchange-time histogram per upstream (p50/p95/p99 in Grafana) |
| `telltale_upstream_breaker_state`, `telltale_upstream_latency_ewma_seconds` | circuit breaker (0 closed = healthy, 1 half-open = probing, 2 open = benched; the web UI says Healthy, Probing, Benched); smoothed latency |
| `telltale_upstream_breaker_opens_total{cause}` | how often an upstream was benched since start, over all upstreams: `consecutive` (three failures in a row that its own answers don't explain; a timeout while it answered something else doesn't count, and attempts that ran together count once) or `rate` (more than half of its last 50 attempts failed). Each opening is also one log line at INFO that names the upstream, the cause, and the seconds it stays open, and each return is one more (`upstream recovered: its circuit breaker closed`, naming the upstream). A benched upstream is checked again after 10 seconds, then after twice as long each time, up to its `max_backoff_secs` (300 by default). A failed trial that benches it again is not counted. See [Routing](encrypted-dns-and-upstreams.md#routing-conditional-forwarding) |
| `telltale_upstream_group_on_backup{group}`, `telltale_upstream_group_backup_answers_total{group}` | only for groups that have [backup upstreams](encrypted-dns-and-upstreams.md#backup-upstreams): the gauge is 1 while no regular member's circuit breaker is closed (the group's backups are asked, a half-open member counts as benched) and 0 otherwise, so a switch shorter than a scrape can be missed; the counter counts the queries whose winning answer came from one of the group's backups, so a switch is never missed. Alert on either (the rule below), and on `telltale_upstream_breaker_state` of the members to see which |
| `telltale_upstream_group_failover_test_seconds{group}`, `telltale_failover_tests_total{result}` | a [failover test](encrypted-dns-and-upstreams.md#testing-the-failover): the gauge (only for groups that have backups) is the seconds left of a test of the group, rounded up, and 0 while none runs; the counter is the tests this node ran since it started, `result` being `started`, `completed` (ran its time, or its probes came back), `ended_early` (an admin ended it) or `interrupted` (a change rebuilt the router, or maintenance started). A test doesn't move `telltale_upstream_group_on_backup` and adds no health reason |
| `telltale_upstream_connections_opened_total{upstream,outcome}`, `telltale_upstream_connect_seconds_total{upstream}` | connections opened to TCP, DoT, DoH (HTTP/2), and DoQ upstreams (`ok` or `failed`), and the time spent opening them: their ratio is the mean connect time, TCP and TLS together (for DoQ, the QUIC handshake). Many opens per minute mean the pool keeps closing them (see below) |
| `telltale_upstream_tls_handshakes_total{upstream,kind}` | TLS handshakes, `full` or `resumed` (from a stored session, a round trip shorter); not for DoQ, whose QUIC library doesn't tell |
| `telltale_upstream_connections_closed_total{upstream,reason}`, `telltale_upstream_connections{upstream}` | pooled TCP and DoT connections, and DoQ's connection, ended: `idle` (unused for `idle_timeout_ms`; for DoQ, QUIC's idle timeout with no unanswered queries), `server` (closed or reset by the upstream), `write_failed`, `unanswered` (for TCP/DoT, queries waited 3 s with nothing at all coming back; for DoQ, closed on transport silence — no answers, resets, or QUIC ACKs — or an idle timeout while queries went unanswered; in-flight queries retry once on a new connection), `unused` (the configuration changed); and how many are open |
| `telltale_upstream_connection_retries_total{upstream}` | queries sent again on a new connection because the pooled one closed just before answering, or because the DoQ connection a query reused turned out to be closed, reset, timed out, or closed for silence |
| `telltale_group_queries_total{group,status}` | queries by the client's primary group and outcome (the statuses of `telltale_queries_total`). Queries counted under a group number the configuration no longer has (just after a reload) are `group="other"` with `shared="true"`, so `sum by (group)` adds them to a group you named `other` unless the query filters on `shared!="true"` |
| `telltale_blocked_total{group,list}` | blocks by the client's group and the deciding list (`list` is `quick`, `schedule`, or `answer_ip` when a quick rule, a schedule, or rebinding protection decided instead; `unknown` for a group or list number the configuration no longer has, and `other` past the cap of 4,096 pairs). A list or a group named like one of these labels (or `none`) shares its series with that row |
| `telltale_client_queries_total{client}` | queries per client: off by default; turn on with `[telemetry.metrics] per_client = true` (at most `per_client_cap` clients, default 100; the rest are `client="other"`) |
| `telltale_list_entries{list}`, `telltale_list_regex_skipped{list}`, `telltale_filter_*` | list sizes, regex rules a list ships that the snapshot leaves out (over `max_regexes`), snapshot version, rule count, compile time, and `telltale_filter_lookup_mode{mode="indexed"|"walk"}` (1 for the lookup in use; `walk` is the slower fallback when a snapshot has more distinct list combinations than the index holds, 65,536, which is also logged as a warning) |
| `telltale_telemetry_dropped_total`, `telltale_qlog_*`, `telltale_ratelimited_total` | analytics that fell behind (answers never wait), query-log writes, rate limiting |
| `telltale_udp_*`, `telltale_tcp_*` | listener counters |
| `telltale_proxy_protocol_rejected_total`, `telltale_proxy_protocol_no_address_total{kind}` | `tcp`, `dot`, and `doh` listeners with `proxy_protocol = true`: connections closed for a missing or malformed PROXY header, and connections whose header named no client address (`kind` = `local`, `unspec`, `unix`), which keep the socket address; the dashboard's "PROXY headers without a client address" panel |
| `telltale_doh_forwarded_refused_total{reason}` | `doh` listeners with `plain_http`, `trusted_proxies`, or `x_forwarded_for` ([Behind a reverse proxy](encrypted-dns-and-upstreams.md#behind-a-reverse-proxy)): connections from an address `trusted_proxies` doesn't list, closed at accept (`reason` = `unlisted_peer`), and PROXY headers or `X-Forwarded-For` headers that name no usable client, refused (`no_client_address`); the log line names the same `reason` and the `kind`; the dashboard's "DoH refusals behind proxies" panel |
| `telltale_resident_memory_bytes`, `telltale_uptime_seconds`, `telltale_build_info` | process |
| `telltale_config_seq`, `telltale_annotations_total{kind}`, `telltale_annotation_write_failures_total` | the configuration sequence this node applied; [change markers](#change-markers) written, and those that couldn't be |
| `telltale_config_file_differences{kind,state}`, `telltale_config_file_compared` | how many of the settings saved from the web UI or API differ from your config files, by `kind` (`client`, `list`, `upstream`, ...) and `state` (`added`, `override`, `hidden`, `stale_hidden`, `shadowed`; `same` is not a difference), and whether the node compared at all (see [Saved settings that differ from the files](#saved-settings-that-differ-from-the-files)) |
| `telltale_rollup_errors_total{op}` | errors of the history store (`rollups.db`) since start: `open` (it couldn't be opened, so only the last 48 hours in memory are kept), `write` (a minute flush failed, or a slot's set of distinct clients couldn't be stored or purged), `read` (a read for a chart or the API failed, or an hour or API read couldn't read the distinct-clients table). Three failed flushes in a row, a failed read in the last 5 minutes, or a store that couldn't be opened make the health reason `history_unavailable` ([Health](web-ui-api-and-agents.md#health)); a distinct-clients set that couldn't be stored, read, or purged is counted and logged at most once a minute, but never fails the flush and doesn't make history unavailable: the minutes, hours and days are kept. DNS doesn't depend on it |
| `telltale_client_set_errors_total{kind}` | distinct-clients set errors since start, by `kind`: `damaged` (reads of damaged rows skipped as unreadable when reading `client_set`) or `refused` (closed-slot sets rejected by the store on write); each also logs a warning at most once a minute and never affects DNS |
| `telltale_peer_client_set_invalid_total{node}` | distinct-clients sets received from cluster peers in overview parts that failed validation since start, by peer `node`; treated as lower bounds, logged once per peer, and never affects DNS |
| `telltale_process_starts_total`, `telltale_process_unclean_starts_total` | starts on this data directory, and those after a run that didn't stop cleanly (a crash, an OOM kill, a power cut); kept in `<data_dir>/runs.json`, so they count across restarts (a new pod with an empty volume starts from 1). Settings → System shows them too. |
| `telltale_cluster_site_empty` | 1 while `TELLTALE_CLUSTER_SITE` is empty (a Kubernetes `valueFrom` that resolved to nothing, such as [`resolvers.site.valueFrom`](kubernetes.md), or `TELLTALE_CLUSTER_SITE=` left in a Compose file), or unset where `TELLTALE_CLUSTER_SITE_REQUIRED=true`, so the node uses its `[cluster] site`. Its devices get that site's groups; the health reason is `site_empty` |
| `telltale_dhcp_file_up{source}`, `telltale_dhcp_file_leases{source,identifies}`, `telltale_dhcp_file_age_seconds{source}` | for each `[[dnsmasq_leases]]` entry ([Names from dnsmasq's lease file](routers.md#names-from-dnsmasqs-lease-file)): 1 while the last look worked and its read was taken (0 while the file is missing, unreadable, empty, cut off or not a lease file), the IPv4 leases the set holds and whether their MAC addresses may identify devices (`identifies="true"`: asked for, and the file is owned by root or the node's user and not writable by others), and the seconds since the last good read (absent before the first). Nothing while no entry is configured. A file that is down changes names only, so no health reason: alert on `telltale_dhcp_file_up == 0` |
| `telltale_reverse_dns_lookups_total{result}` | reverse-DNS lookups of devices' addresses ([Names from reverse DNS](routers.md#names-from-reverse-dns)), by `result`: `named` (a name was kept), `unnamed` (no PTR record, or a name that isn't used), `failed` (no usable answer; the address is asked again after five minutes). Each node counts its own; the three series are always present and count lookups since the node started |
| `telltale_host_*`, `telltale_cgroup_*`, `telltale_data_*`, `telltale_open_fds` | the machine it runs on: see [Host resources](#host-resources) |

Counters are kept per thread and summed on scrape, so recording never slows a query or allocates memory. The per-upstream, per-list, and per-client series are built by the analytics thread from query events, off the query path.

The per-group series, `telltale_group_queries_total` and `telltale_blocked_total`, follow the group's name across a reload: a group you add starts at zero, the others keep their counts wherever the new configuration puts them, and a group you remove has its series end (renaming a group removes one name and adds another). Every group has series of its own, since a configuration holds at most 63 `[[group]]` entries (plus the implicit `default`). One limit: a few queries answered at the moment of the reload can count under the previous numbering (under `group="other"` with `shared="true"` when the new configuration has no group of that number, and blocks under `group="unknown"`, each label set written once; a group you name `other` keeps its own series, without that label). The built-in live views (the per-second and per-minute counts by group and upstream, the traffic flows, and each group's top lists for the hour) are still counted by position: after a reload that renumbers the groups or upstreams they can disagree with `/metrics` until those minutes and hours age out, and the stored minute that spans the reload is kept under the new names.

`telltale_upstream_duration_seconds` follows the upstream's name the same way. The router's own per-upstream counters (`telltale_upstream_requests_total`, `telltale_upstream_breaker_opens_total`, and the others) start again from zero when a reload rebuilds the router, and an upstream that keeps its name but changes protocol carries its history into its new `protocol` series.

**Alerting on a group that runs on its backup.** Nothing else tells you that a group's [backup upstreams](encrypted-dns-and-upstreams.md#backup-upstreams) are answering: its clients get answers. The Health page and `GET /api/v1/system/health` carry the degraded reason `group_on_backup`, and a Prometheus rule can watch the two series (the gauge is read at scrape time, the counter catches a switch shorter than the scrape interval):
```yaml
groups:
  - name: telltale-backup-upstreams
    rules:
      - alert: TelltaleDNSGroupOnBackup
        expr: telltale_upstream_group_on_backup == 1
        for: 2m
        labels: {severity: warning}
        annotations:
          summary: "{{ $labels.instance }}: group {{ $labels.group }} has had no regular member answering for 2 minutes (it runs on its backup upstreams, or nothing in it answers)"
      - alert: TelltaleDNSBackupAnswered
        expr: increase(telltale_upstream_group_backup_answers_total[15m]) > 0
        labels: {severity: info}
        annotations:
          summary: "{{ $labels.instance }}: a backup upstream answered for group {{ $labels.group }} in the last 15 minutes"
```
The first rule fires for a node that stays on its backups; the second also for a member that keeps being benched and closed again. The gauge is also 1 while the backups are benched too (nothing in the group answers), so the first rule fires then as well; the alert kinds `group_on_backup` and `upstream_group_down` ([Groups on their backups](#groups-on-their-backups)) tell the two apart.

### Saved settings that differ from the files
A node takes its settings from your config files and from what you saved in the web UI or through the API. `telltale ctl config-diff` (and `GET /api/v1/settings/diff`) compares the two when you ask; two gauges let Prometheus watch it:

| Metric | Meaning |
|---|---|
| `telltale_config_file_differences{kind,state}` | the number of saved settings of that `kind` in that `state` against the files. Only series that are not zero exist, so when `telltale_config_file_compared` is 1, no series means no difference (without that, no series can also mean the node has none of the two gauges, see "Where it exists"). `added`: the files have no entry of that name (normal on a node you run from the web UI). `override`: it replaces a file's entry and differs from it. `hidden`: it hides a file's entry (deliberate). `stale_hidden`: it hides an entry the files no longer have. `shadowed`: the files' entry wins, so the saved one has no effect (remove it). A setting equal to the file's is not counted. |
| `telltale_config_file_compared` | 1 when the node compared. 0 when it applies none of its saved settings (so no count would say what runs): the files could not be read at start-up, the saved settings were refused at the last reload (Health says `stored_settings_not_applied`), the node is a primary that serves a pinned cluster version, or its configuration comes from Git; also 0 if the comparison itself failed (the settings database could not be read, or it holds a saved row this node cannot decode, which `telltale ctl config-diff` lists as `undecodable`; the log has one line per failed comparison, naming no entry, and says it again at debug level when the reason has not changed). While it is 0 no counts are shown at all: one saved row this node cannot decode hides the counts of all the others too, until you remove or fix it. |

- **Files the node holds.** The gauges compare with the files as the node last loaded them, at start-up or on a reload. A file you edited and have not reloaded is not in them; `telltale ctl config-diff` reads the files again and says `reloadPending`. After you reload (`kill -HUP` or a restart), the gauge follows within about two scrapes. A reload that fails (the node keeps running its previous configuration) leaves the previous answer in place; the comparison is made again after five minutes at the latest, and then counts the rows saved by then, which the node may not be running yet.
- **A scrape reads no file and no database.** The comparison is made on a background thread, never while Prometheus waits. It starts at the first scrape after the node reloaded (or after five minutes, whatever happened), that scrape still serves the previous answer, and the next one serves the new one; nothing is served until the first comparison has ended (the first scrape after start-up starts it). Only one comparison runs at a time. It has nothing to do with answering DNS.
- **Where it exists.** On a standalone node and on a cluster's primary, including one promoted from a replica (it compares with the files plus the cluster version it builds on; for the moments between the promotion and the reload that follows, it compares with the files alone). A replica, an emergency primary (the node elected while no Git-managed node can be primary, which publishes no new configuration) and a witness have no series at all, not a 0: they use the primary's settings. During a failover no instance has the series for a while, and it moves to the new primary: alert on conditions that exist (`telltale_config_file_compared == 0`, `telltale_config_file_differences{...} > 0`) with a `for:` longer than a failover, not on `absent()` of the series.
- **Other places the series appear.** The OTLP metrics export and the support package's metrics text carry the same two gauges, because they use the same metrics page (counts only, as above).
- **What it shows.** Counts and kind names, never a name or a value. The kinds only an administrator reads (`access`, `agents`, `updates`, `probe`, `drill`, `clients_settings`, `telemetry_sink`) are not counted, because the plain metrics listener has no sign-in; `config-diff` lists them for an administrator.
- **No default alert.** The chart's alerts (the ones behind `prometheusRule.enabled`) include none for this: `added` is how a node run from the web UI normally looks, and `hidden` is deliberate. A later, separately switched-off chart option may add one `info` alert for `override` and `shadowed`; it is not there yet. If you keep your settings in files and want to hear about a saved setting that replaces one or has no effect:
```yaml
groups:
  - name: telltale-config-files
    rules:
      - alert: TelltaleDNSSavedSettingsDifferFromFiles
        expr: sum by (instance) (telltale_config_file_differences{state=~"override|shadowed"}) > 0
        for: 15m
        labels: {severity: info}
        annotations:
          summary: "{{ $labels.instance }}: saved settings replace or are ignored by your config files (run telltale ctl config-diff)"
      - alert: TelltaleDNSSavedSettingsNotApplied
        expr: telltale_config_file_compared == 0
        for: 15m
        labels: {severity: info}
        annotations:
          summary: "{{ $labels.instance }}: this node applies none of its saved settings, so it cannot compare them with the files"
```

### Service health page
**Monitor → Health** answers "is the service working, and if not, what and since when?" on one page, in about ten seconds. It reads the [Service health overview](web-ui-api-and-agents.md#service-health-overview) of the node you are signed in to (the whole cluster, with every node's part), puts no health model of its own on top of it, and links to the page that is for looking into each part. `#/health?range=1h`, `6h` (the default), `24h` or `7d` sets the range.
- **The verdict** is the [health](web-ui-api-and-agents.md#health) level (the same as the icon in the sidebar, whose panel has an **Open Service health** link) with one sentence for the most serious reason, up to two more, and **Earlier:** the newest problem in the range that has cleared. A node in [maintenance](safe-changes.md#taking-a-node-down-for-maintenance) is listed under it, not counted as a problem. Right after an install it says **Collecting since** and the charts fill in as data arrives.
- **Five signals**, each a button that scrolls to its evidence, each with its own level and a shape (circle with a check, triangle, octagon, circle with a dash) as well as a colour: **Resolution** (the share of the last 5 minutes' queries answered without an error, with answers served stale counted against it; it says when there were too few queries to judge), **Latency p95** (with p50 and the [latency objective](#service-level-objectives)), **Nodes** (how many answer, and how many don't, aren't heard from, have a link problem or are in maintenance), **Upstreams** (how many serve, and which are benched) and **Active clients** (distinct clients in the last closed 5-minute slot, merged across nodes without counting a device twice: exact up to a dozen, "about N" past a dozen, "N or more" when a lower bound, or a dash with the reason when unavailable or when no slot closed in the last 15 minutes; no level). A tile's level is the server's own, so it can differ from the verdict's in the way [the overview](web-ui-api-and-agents.md#service-health-overview) describes: each health condition is judged where it happens, so one small node failing makes Resolution red even when every node together is under the thresholds.
- **Resolution over time** draws answers per second (stacked by node), failed answers (SERVFAIL from an upstream, from this resolver, or not split, and answers served stale, as a share of all answers), latency (p50, p95, p99) and distinct clients (with hollow rings on the curve and "N or more" in tooltips and the table for lower-bound slots), with the [change markers](#change-markers) of every node on them and a table behind each chart. A bucket nobody has data for is a gap, "no data" in the legend, the tooltip and the table, never a 0; the charts start at the first bucket any node has data for. On a phone, latency and distinct clients are folded under **More charts**, and the tile of each opens the fold.
- **Nodes** says what each node says about itself and whose observation it is: **Answering** (heard from, ready, and its own listener checks pass), **Not answering** (it says it can't: not ready, or a listener check fails), **Not heard from by any node** (no node that could be asked hears it, so nothing says whether it answers DNS: the page doesn't call it down), **Link problem** (linked to the node you ask and not heard there, heard by another), **In maintenance**, **Reachable** (a witness that is heard) and **Left** (a resolver pod that went away). It adds the age of the last heartbeat, which node heard it, its lag, its version (and that it differs from the primary's), and why its history is missing: a node on an older version has none, one whose part didn't arrive says why, one whose history store fails says so. A **Partial results** notice names the nodes whose part of the read is missing: their charts leave out their numbers and their DNS state still comes from heartbeats.
- **Upstreams** draws answers per second by upstream (for the busiest of each node; the others are in the table only) and lists each upstream by name: its transport, its circuit breaker and where it is benched, its share, its success and its p95. An upstream no node is configured with any more, that still has answers in the range, says so.
- **What changed** lists the newest changes (7, and the rest on request): configuration applied, builds, restarts, blocklists refreshed, rollouts, upstreams benched and answering again, notes, with a **Look** link to the page where each is seen (a link in the server's data is a link only when it is one of the web UI's own pages; otherwise the sentence is text). A change whose sentence needs more than the overview carries (a note, maintenance, blocking, cache and drill changes, and any kind a newer server adds) is shown in the server's English, marked as English, until the server sends its parts. **Supporting checks** lists the slower-moving ones (certificates, blocklists, storage, listeners, dropped query events, alerts, configuration, clocks, Kubernetes) where a source exists, each at the level of the health conditions it covers.
- **Estimates.** A latency percentile is the upper edge of the latency band the answers fell in (50 µs … 500 ms, 1 s, 2.5 s, 5 s), so the page writes it with **≈** and no more digits than a band edge has ("≈ 250 µs", "≈ 2.5 ms"); 5 s and over is "5 s or more".
- **Refreshing.** While the tab is visible the page reads the overview when it opens and then 30 seconds after the last read started, never two at once; a hidden tab reads nothing and shows the page again with one read at most, and one that fails is not retried sooner (the next in 30 s, in 60 s after three failures in a row). A read that is not answered in 30 seconds is given up and counts as a failed read. The last answer stays on screen, and after two failed reads in a row the header reads **Stale since** in the warning tone and the verdict says **Not refreshed since** the time of that answer. A click on a range reads that range now, at most once in 10 seconds for each range, and shows a range it already holds at once; a click made while a read runs waits for it (one click waits, the newest takes its place) and is read as soon as it ends. Four ranges at 10 seconds each are at most 4 reads in any 10 seconds, 0.4 a second, 12 times the steady 1 in 30 seconds. The verdict and the five signals are always those of the newest answer held, whatever the range: a range that is not held yet shows its charts and tables as its answer arrives, or says its read failed there. The server works an answer out at most once every 10 seconds for a range, however many pages and agents ask, on a thread apart from DNS: the page adds nothing to answering queries.
- **Distinct clients.** Each node builds a keyed HyperLogLog sketch (p = 10, standard error at most 3.25 %) once per closed 5-minute slot from its per-client analytics table (the same keys as the Clients page, including client-ID device keys and Kubernetes workload keys; `[telemetry] exclude` exclusions apply going forward only). Counts are shown exact up to a dozen and as "about N" past a dozen; if the newest closed slot is older than three 5-minute slots (15 minutes), the tile shows a dash ("none in last 15 min") while keeping the range's peak. Counts clamp at 4,096; a slot where the table refused a new client, was partial after a restart/gap/clock step, dropped events, lacked a node or set, thinned sketches to stay within the part budget, or spanned multiple keys is flagged as a lower bound ("N or more" / "at least N"). Ranges up to 24 hours merge sketches across cluster members without counting a device twice (repeating each 5-minute slot across its 5 one-minute buckets on `1h`); over `7d`, hour rollups hold counts rather than sets, so two or more nodes show "at least N" (and day rollups keep the busiest hour's count, not distinct clients of the day). Sets are kept in `<data_dir>/rollups.db` (`client_set`) for 7 days whatever the query-log retention is (including with the query log off), and travel only between cluster members over mTLS inside overview reads (never in the HTTP API or shipped minutes); every cluster member holds the shared privacy key and can request other members' sketches over mTLS, the same trust boundary as shipped query logs and federated query searches, and every value received from a peer is bounded (counts clamped to 4,096, flags masked, array lengths capped, sketches validated, and `last.slot_s` accepted only up to one slot ahead of now). A backup carries `rollups.db` without `privacy.key`: without the key no address can be tested, while someone holding both `privacy.key` and `rollups.db` can test whether a known address appeared in a sparse slot (false-positive rate about `nz/1,024`). At [query-log privacy level](#keeping-names-and-devices-out-of-the-log) 2 and 3, no sets are built, every API and MCP path refuses to read or serve client counts, and the writer purges `client_set` on its next minute tick with `PRAGMA secure_delete = ON` followed by `PRAGMA wal_checkpoint(TRUNCATE)` whenever rows were removed (overwriting the deleted pages in `rollups.db` and truncating `rollups.db-wal`; older `.ttbk` backups, volume snapshots, and wear-leveled flash blocks outside SQLite's files are not overwritten). Counts of hours that ended before the raise stay on disk (400 days for hour rows, without limit for day rows; never served at level 2 or above), apart from the hour in progress and, in the first 3 minutes of an hour, the hour before it (whose tail is re-flushed and recomputed without sets). A member that was offline while privacy was raised purges its own stored sets on its first minute tick after it returns and applies the level (a member offline across a whole raise-and-lower cycle does not see level 2 and keeps its earlier sets).
- **When a block is empty.** Before the first 5-minute slot closes (or without a privacy key), or at [query-log privacy level](#keeping-names-and-devices-out-of-the-log) 2 and above, distinct clients show a dash and say why, and the card where its chart would be shrinks to one line. With no answers recorded for the range (the history store can't be read) the charts give way to one notice that names the cause, and the tiles, nodes, upstreams, changes and checks still show. A node's strip of states over time and the WAN read are not in this version.
- **What it can't see**: answers a client rejects while the server reports success, a standalone node's own absence (ask from elsewhere, or watch `up` in Prometheus), and whether your devices fall back to a second resolver (run a [failover drill](safe-changes.md#failover-drills)).

### Traffic map
**Monitor → Traffic map** answers "what is the network reaching right now?" in one picture, which suits a wall screen:
- Each tile is a service, a site, or a name, sized by how often it was looked up this hour (or the previous clock hour). Blue tiles were answered, red ones were blocked; a stronger colour means busier.
- **Services** folds names into the services of the [blocked-services](devices-and-groups.md#blocked-services) catalog (all of YouTube's names make one YouTube tile) and shows other names by site. **Sites** folds each name into its base domain (`rr3.googlevideo.com` → `googlevideo.com`). **Names** shows them as devices asked.
- It refreshes every 5 seconds. The five tiles that grew most since the previous refresh get an amber ring and a `+N`.
- Point at a tile for the names behind it; select it to open them in the query log.
- It draws the busiest 100 names (less their blocked queries) and the busiest 100 blocked names, every node of a cluster, from the same approximate top lists as the dashboard, so it adds no work to answering queries. Each hour starts every count again, so the map looks sparse just after the hour.
- Uptime monitors, phones checking their connection, and other background lookups can crowd it: [keep them out](#keeping-names-and-devices-out-of-the-log).

### Where does time go?
The dashboard's **Where time goes** section (Advanced view) has two views:
- **Percentiles:** this hour's p50, p90, p99, and max per answer path and transport, and the time spent waiting for upstreams.
- **Heatmap:** answers over time (minutes for 1 to 24 hours, hours for 7 days) in the bands of `telltale_query_duration_seconds` (50 µs to 5 s, and slower), darker where more answers landed; one path or several (**cache**, **upstream**, **local names**, **blocked & special**). The dashed line is the [latency objective](#service-level-objectives)'s threshold. Dots are real queries (exemplars): select one to open it in the query log. The ticks along the top are [change markers](#change-markers). **Table** lists the counts.
- On the **Upstreams** page, **Answer time over time** shows the same for one upstream.
- `GET /api/v1/stats/latency/heatmap?from=-6h&by=path|upstream&step=minute|hour` (minutes back 48 hours, hours back 400 days) and `GET /api/v1/stats/latency/exemplars` (the last 512 per node, newest first; agents need `querylog:read`) return the data; the MCP tool `latency_breakdown` with `histogram: true` adds the last hour's bands. Each node counts its answers into the bands as it already does for `/metrics`, once per minute bucket; older builds' minutes have no bands and the answer says `partial`.

### Heatmap
**Monitor → Heatmap** shows when queries happen: one row per day (or, with **Typical week**, one per weekday, each cell the mean of those days), one column per hour, 15 minutes, or minute of the day, in your browser's local time.
- **Network** counts every query exactly, from the dashboard's per-minute and per-hour counts: hours back 400 days, 15-minute and minute slots back 7 days. **Blocked** colours blocked queries instead.
- **Device** (an address) and **Name** come from each hour's top lists (the busiest 100), by hour. While it's in the list the count is exact; hatched hours had it below the list, so its count there is unknown, not zero. Open one from the Clients page (**When**) or the Traffic map.
- Point at a cell (or move with the arrow keys) for its count; select it (or press Enter) to open the query log from that time. The bars on the right and at the bottom sum each row and column; the small ticks are [change markers](#change-markers). **Table** shows it by hour.
- `GET /api/v1/stats/heatmap?from=-7d&grain=15m` (`kind=client|name`, `key`, `measure=blocked`) and the MCP tool `activity_heatmap` return the same as parallel arrays. A name needs privacy level 0, a device level 1 or lower.

### Flow
**Monitor → Flow** shows where queries go, as one diagram: **groups** → **decision** (cached, forwarded, blocked, local, …) → **upstream** → **response code**. The width of each band is the number of answers, and red bands end in a SERVFAIL.
- Every band is a count kept for exactly that pair as queries were answered, never an estimate: each minute counts group → decision for every answer, then decision → upstream → response code for the answers an upstream was asked for, and decision → response code for the rest. A dropped query has no response code, so it ends at its decision.
- **Network** reads those minute counts, every node of a cluster (15 minutes to 7 days). Minutes from a build before 0.5 have no flow counts: the card says some answers are missing.
- **Device** (an address) reads that device's queries in the query log, at most the last 24 hours. If the read stops early, the card says so. It needs query-log privacy level 1 or lower.
- Point at a band for its count and share (of every answer, and of where it comes from); select a node to open what's behind it (a group's settings, the lists for **blocked**, the upstreams, or the query log for a decision or a response code). Nodes under 0.5 % fold into **other** until you tick **Show small**. **Live** refreshes it every 15 seconds and shows when it last did. **Table** lists every band. On a phone the stages run top to bottom.
- `GET /api/v1/stats/flow?from=-6h` (`client` for one device) and the MCP tool `query_flow` return the nodes and links. Grafana has no built-in Sankey panel; a community Sankey plugin can draw the same from that endpoint.

### Wall display
`#/wall` (the **Wall display** button at the top right, between pause and the theme, in the Advanced view) is a full-screen page for a monitor on the wall or a tablet on a shelf: no menu, one panel at a time on a timer, and the live query stream as a ticker along the bottom.
- Panels: `map` (this hour's busiest names as tiles that move as they grow), `flow` (the last hour's query flow, with dots travelling along the bands), `slo` (each service-level objective's budget left as a ring, the last hour's burn rate under it (amber from 1×, red from 6×), and the devices that spent it), `latency` (the last hour's answer-time heatmap), and `heat` (the network's week).
- The address chooses them: `#/wall?panels=slo,flow&every=30` shows those two, in that order, 30 seconds each (default: all six, 20 seconds; 5 to 600). The sixth, `kpi`, is the "right now" tile: the last hour's queries per second, blocked share, answers from the cache, and the health word.
- **The layout fits the screen** (`?layout=auto`, the default), from the wall's size:
  - a phone or small tablet (shorter side under 600 px): one panel at a time, as before;
  - a portrait screen: two panels stacked;
  - a TV (16:9 or 16:10): a large panel and two small ones beside it (the "right now" tile and the service level);
  - an ultrawide screen (more than 2.1 × as wide as tall): a large panel in the middle and four around it;
  - a large screen (2560 × 1300 and up): all six at once, nothing rotating, and the live queries as a column beside them.

  Panels that don't fit rotate in the large panel every `every` seconds; the arrow keys move it. `?layout=single` keeps one panel at a time on any screen, `?layout=grid` the large screen's grid, and `?layout=portrait` (or `compact`, `standard`, `ultrawide`, `large`) forces one. A wall display's link can carry it. `?motion=off` (or the system's reduced-motion setting) stops every animation; the panels still change.
- **Space** pauses, the arrow keys move between panels, **Esc** or a click goes back to the dashboard. Nothing animates while the tab is hidden. Resizing or zooming the window keeps the panel you are on (unless it changes the layout); a new address or a new layout starts again from the first.
- It needs a signed-in session like any page. For a screen nobody sits at, make it a **wall display** instead (**Settings → Users → Wall displays**, admins): give it a name and, best, the screen's address or network (`192.168.2.40`, `192.168.2.0/24`), and open the link it shows once on that screen's browser. The screen then stays signed in until you revoke it (**Revoke** asks twice: the button then reads **Really revoke?**) or until the days you set run out, with no idle sign-out, but it can only show the wall: the traffic map, the flow, the service level, the heatmaps, the change markers, and the live queries (it does see live query names, like a viewer). Every other page and every change is refused, and from an address outside its networks it's refused too. The link is shown once; making, opening, and revoking one is in the audit log. In a cluster, make it on the primary; every node accepts it. `POST /api/v1/displays` makes one from a script; the code only works as a link, never as an API token.
- The Grafana dashboard is the other wall.

### Change markers
Every time chart (the dashboard's, the Cache page's) draws a thin line for each thing that was done to a node, or that the node did to itself, so a change lines up with what it did to the graph:

| Marker | When it's written |
|---|---|
| Configuration applied | a change took effect: its version, where it came from (`ui` for a signed-in user, `api` for an API token, `agent`, `gitops`, `file` when the config files were reloaded), who made it, and which sections changed. On a cluster replica: the version, and `gitops` or `cluster` (a replica can't tell who; the primary's marker says) |
| Build started, node restarted | every start, and a new build the first time it starts (`uncleanShutdown` after a crash, an out-of-memory kill, or a power cut) |
| Lists refreshed | a list download changed the rules: which lists, and how many blocked names were gained or lost (a refresh that changed nothing writes none) |
| Rollout | a [staged rollout](safe-changes.md#rolling-a-change-out-in-stages) reached its canaries, was promoted, failed and was pinned back, aborted, pinned, or unpinned (the primary's) |
| Maintenance, pauses, cache flushes | [maintenance](safe-changes.md#taking-a-node-down-for-maintenance) entered or left; blocking paused or resumed; the cache flushed (the node asked, naming the nodes it applied to) |
| Upstream benched or recovered | an upstream was benched (its circuit breaker opened) or is answering again (at most one per upstream every 5 minutes) |
| Failover test | a [failover test](encrypted-dns-and-upstreams.md#testing-the-failover) of an upstream group started (`failover_test.started`) or ended (`failover_test.ended`, saying how: by itself, by an admin, by a change that rebuilt the router, or by maintenance). The text names the group, the node and the seconds, never the reason |
| Note | what an operator or an agent wrote (below) |

- **Hover** a marker (or tab to it) for what happened, when, who, and on which nodes; select it to open where it happened (Settings, Cluster, Lists, Upstreams). A marker's link comes from the server's data, and only the app's own pages are links: any other link is dropped and the marker is shown without one. One change applied on several nodes is one marker naming them. Where more than 40 would crowd a chart, close ones share a marker with a count (`×3`).
- **Changes** in the dashboard header turns them off and on (remembered in this browser). In the Advanced view, chips pick the kinds. The node picker shows one node's markers only.
- **Settings → System → Changes** lists the last 200 from every node, filterable, 25 rows at a time (a choice of 25, 50 or 100, with Previous and Next under the table when more than 25 rows match; the 30-second refresh keeps the page you are on): the table view of every chart's markers. `GET /api/v1/annotations?from=-24h&kinds=config.applied,note` returns them (newest first, at most 2,000 a page, `nextBefore` for the next page), and the MCP tool `list_annotations`; `get_overview` includes how many fell in its window and the latest three.
- **Notes:** the **Note…** button (operators) puts your own marker on every chart of every node: a new access point, an ISP outage, a migration. 1 to 200 characters on one line, now or up to 7 days back. `POST /api/v1/annotations` with `{"text": "moved the AP", "time": "2026-10-16T14:05:00Z"}` does the same, and so does the MCP tool `annotate` (agents need the `ops:annotate` scope, which isn't in the default set). Notes are audit-logged (`annotation.note`) and can't be edited or deleted: add a correcting note. They aren't configuration, so a GitOps-managed cluster takes them too.
- Each node keeps its own in `<data_dir>/annotations.jsonl`: at most 20,000 lines and 90 days, trimmed at start and once a day. They're written beside the work they describe, never on the query path. If the file can't be written (a full or read-only disk), the node logs it once an hour, counts it in `telltale_annotation_write_failures_total`, and carries on.
- **Prometheus and Grafana:** `telltale_config_seq` is the configuration sequence the node applied (the cluster's, or a standalone node's configuration version), and `telltale_annotations_total{kind}` counts the markers written. The Grafana dashboard draws `changes(telltale_config_seq[5m]) > 0` (configuration), `changes(telltale_filter_snapshot_version[5m]) > 0` (lists), and `changes(telltale_process_starts_total[5m]) > 0` (restarts) as annotations on every panel, with no Grafana credentials.

### Host resources
Every node samples its machine every 15 seconds (off the DNS path, from `/proc`, `/sys`, and the cgroup files) and shows it on the **Cluster** page, one card per node, with the last hour as a line under each bar. A standalone node shows its own card there too. In a cluster, the samples travel in the nodes' heartbeats, so any node's page shows every machine.

| What | Where it comes from | Metric |
|---|---|---|
| Memory: total, available, swap | `/proc/meminfo` | `telltale_host_memory_bytes{kind}` |
| The container's memory limit and use, OOM kills | cgroup v2 (`memory.max`, `memory.current`, `memory.events`) or v1 | `telltale_cgroup_memory_bytes{kind}`, `telltale_cgroup_oom_kills_total` |
| CPU busy, load average, cores | `/proc/stat`, `/proc/loadavg` | `telltale_host_cpu_busy_ratio`, `telltale_host_load{window}`, `telltale_host_cpus` |
| The container's CPU quota, and how often it throttles | `cpu.max`, `cpu.stat` (v1: `cpu.cfs_*`) | `telltale_cgroup_cpu_quota_cores`, `telltale_cgroup_throttled_ratio` |
| Free space where the data lives; query log and list sizes; write rate | `statvfs` of `data_dir`; `/proc/self/io` | `telltale_data_filesystem_bytes{kind}`, `telltale_data_bytes{kind}`, `telltale_write_bytes_per_second` |
| Temperature (the hottest sensor; a Pi's SoC) | `/sys/class/thermal` | `telltale_host_temperature_celsius` |
| Open files against the limit, threads | `/proc/self` | `telltale_open_fds`, `telltale_max_fds`, `telltale_threads` |
| OS, kernel, architecture, machine uptime | `/etc/os-release`, `/proc` | `telltale_host_info{os,kernel,arch}`, `telltale_host_uptime_seconds` |
| Clock offset between nodes | heartbeat timestamps and round-trip time | (Cluster page) |

The card says what looks wrong, and the Cluster page's `host_resources` check turns red with it:
- the data disk 90% full or more;
- the host's memory, or the container's limit, 90% used or more;
- an out-of-memory kill in the last hour;
- 80 °C or more;
- a clock 2 s or more away from this node's.

With `prometheusRule.enabled`, the chart adds matching alerts:
- `TelltaleDNSDataDiskLow` (under 10% free for 10 minutes);
- `TelltaleDNSMemoryPressure` (over 90% of the limit);
- `TelltaleDNSOutOfMemoryKill`;
- `TelltaleDNSCpuThrottled` (over 25% of periods);
- `TelltaleDNSRunningHot`.

`deploy/helm/alerts-test.sh` checks them with `promtool`.

**What a node can't read is left out, not shown as zero:**
- the `FROM scratch` image has no `/etc/os-release`;
- most PCs and VMs have no temperature sensor;
- outside a container there's no cgroup limit.

The card lists what's unavailable. Older nodes in a mixed-version cluster simply show no card.

**Grafana:** import `deploy/grafana/telltale-dashboard.json` (service level, traffic by status, answer-time percentiles, where time goes, upstream latency/share/failures/breakers, blocks by list and group, cache, top clients, and the health of TelltaleDNS itself). Pick the Prometheus data source, job, and instance at the top.

**History:** once a minute, completed minutes are saved to `<data_dir>/rollups.db` (SQLite): per-minute counts for 7 days, per-hour for 400 days, per-day forever, and each hour's top domains, blocked names, NXDOMAIN names, clients, and latency percentiles. The dashboard's 7- and 30-day views, `GET /api/v1/stats/timeseries?step=hour|day`, and long `stats/summary` ranges read them, and they survive restarts. If the file can't be opened, history is limited to the 48 hours kept in memory; DNS is unaffected.

### Service-level objectives
Two promises about DNS, each with an **error budget**: the bad answers it still allows over a window (30 days by default).
```toml
[slo]
enabled = true
availability_target = 99.9   # percent of answers that aren't SERVFAIL
latency_target = 99          # percent of answers sent within latency_ms
latency_ms = 250             # 1, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, or 5000
window_days = 30             # 1 to 90
```
- **What counts:** availability counts every answer (any response code) and the SERVFAIL ones; latency counts every query that got an answer and the ones slower than `latency_ms`. Queries dropped without an answer (rate limits, junk) count for neither. DNSSEC failures and domains broken at their own servers are SERVFAIL too: that's what your devices saw.
- **Burn rate:** how fast a budget is being spent. 1 spends exactly the budget over the window; 14.4 spends 2% of a 30-day budget in an hour. Each objective shows it over 5 minutes, 30 minutes, 1 hour, 6 hours, and 3 days.
- **When it warns:** a long and a short window both burn too fast (the Google SRE workbook's pairs): **fast**, 14.4× over 1 hour and 5 minutes; **slow**, 6× over 6 hours and 30 minutes; **ticket**, 1× over 3 days and 6 hours (shown only). Fast and slow turn the [health](web-ui-api-and-agents.md#health) icon amber (`slo_burn`) and fire `slo_burn` [alert rules](#alerts). A pair needs at least 50 answers in its short window and 10 bad answers in its long one, so a single SERVFAIL on a quiet network doesn't warn.
- **Where:** the dashboard's **Service level** card (in the Advanced view: the Simple | Advanced switch at the top; in the menu on a phone), `GET /api/v1/stats/slo`, and the MCP tool `slo_status`. In a cluster the objectives cover every node's answers. They're worked out from the per-minute and per-hour counts the dashboard already keeps, so they cost nothing on the query path; slow answers are counted in the rollups from this release on (older hours count none).
- **Prometheus:** `telltale_slo_objective_ratio{slo}` and `telltale_slo_latency_threshold_seconds` publish the settings. With `prometheusRule.enabled`, the Helm chart adds recording rules (`telltale:slo_availability_errors:ratio_rate5m` … `_3d`, and `telltale:slo_latency_errors:…`) and alerts (`TelltaleDNSSLOAvailabilityBurnFast`, `…BurnSlow`, `…BurnTicket`, and the same for latency) with the same windows and minimums; set `prometheusRule.slo` to the same targets as `[slo]`. Without Kubernetes, load `deploy/prometheus/telltale-slo-rules.yaml` (the same rules, for a scrape job named `telltale-metrics`). The Grafana dashboard's **Service level** row shows the SLIs, the budget left over the dashboard's time range, and the burn rate.

#### Who spent it?
**Who spent it?** under each objective on the Service level card (or **Analyze → Error budget**) breaks the window's bad answers down:
- **Budget left** over the window as a line (one per node below it), with the [change markers](#change-markers), so a drop lines up with what changed.
- **Clients** and **names** that got the bad answers: approximate top lists (each count may be up to its "±" over, Space-Saving's bound), kept per hour for 400 days. Select one to open its bad answers in the query log, where the log still has them (it keeps fewer days than the window).
- **Upstreams** (`none`: no upstream on the answer, such as a SERVFAIL served from the cache), **status** (`refreshed`, `forwarded`, ...), **response code**, and **nodes**: exact, from the per-minute counts.
- In a cluster every node is asked. A node on an older build, or a resolver pod that's gone (counted from the minutes it shipped, 7 days), adds to the totals without client and name lists, and is named as partial. The lists follow the query log's privacy level: names as hashes at 1, no clients at 2, only the timeline at 3.
- `GET /api/v1/stats/slo/attribution?objective=availability&from=-30d` returns it, and the MCP tool `slo_attribution`. Counting it costs nothing on the query path: the analytics thread counts bad answers only.

### Listener checks
A listener can be bound and still not answer: a stuck TLS stack, a firewall rule, a load balancer in front of it. So every node asks each of its own DNS listeners a question the way a device would, through the listener's own protocol:
```toml
[probe]
enabled = true
interval_secs = 30
timeout_ms = 2000
cert_warn_days = 14                      # a certificate expiring sooner degrades the health level
targets = ["udp://192.168.5.112:53"]     # extra: by IP, e.g. a load balancer's address
```
- **What's asked:** `probe.telltale.invalid`, type A, which TelltaleDNS answers NXDOMAIN itself (no upstream). Any well-formed answer counts. A listener bound to `0.0.0.0` or `[::]` is asked on loopback; DoH on its `path`. Targets take `udp://`, `tcp://`, `tls://`, `https://…/dns-query`, `h3://`, and `quic://` with an IP address. Certificates aren't checked by name (probes connect by IP); a listener with `proxy_protocol = true`, `x_forwarded_for = true`, `plain_http = true`, or a non-loopback `interface` is skipped, since local probes connect over loopback without proxy headers or a TLS-terminating reverse proxy — add an external or proxy address under `[probe] targets` to check it end to end.
- **Certificates:** each DoT/DoH/DoH3/DoQ listener's certificate file is read for its expiry, its SHA-256 fingerprint, and the names it covers.
- **The web UI:** with `[api] tls`, the web UI and API are checked too (`proto="api"`): a `GET /livez` over HTTPS, and their certificate like a listener's. A self-signed one shows as such (it doesn't expire); compare its fingerprint on this page with the one your browser shows before trusting it. Your own certificate's expiry warns and alerts like a DNS listener's.
- **Health:** a probe that fails twice in a row degrades the level (`probe_failing`); when every DNS listener of a node fails, the node isn't serving DNS (`not_serving`, severe unless other nodes serve; the web UI's check doesn't count toward it). A certificate within `cert_warn_days` degrades (`cert_expiring`); an expired one is severe (`cert_expired`), since encrypted clients can't connect.
- **Alerts:** `probe_failing` and `cert_expiring` rules (below); with `prometheusRule.enabled`, the Helm chart adds `TelltaleDNSListenerNotAnswering` (2 minutes) and `TelltaleDNSListenerCertExpiring` (under `prometheusRule.certExpiryDays` days, default 14; see [short-lived certificates](#short-lived-certificates)).
- **Where:** **Settings → System → Listener checks**, `GET /api/v1/system/probes` (every node), the MCP tool `probe_status`, and `/metrics`: `telltale_probe_success{target,proto}`, `telltale_probe_duration_seconds`, `telltale_probe_failures_total`, and `telltale_listener_cert_expiry_timestamp_seconds{target}`.
- **Cost:** a handful of queries a minute, from a background task. They count in `telltale_queries_total` like any query, but stay out of the query log, the dashboard's top lists, device analytics, and event sinks. dnstap still sees them as client queries from loopback.

#### Short-lived certificates
A certificate valid for less than 14 days (Let's Encrypt's 160-hour `shortlived` profile, say) is always "expiring" at the default. Each warning has its own threshold:

| Warning | Setting |
| --- | --- |
| The chart's `TelltaleDNSListenerCertExpiring` and `TelltaleDNSClusterCertExpiring` alerts | `prometheusRule.certExpiryDays` (one value for both; 1 to 365, default 14) |
| The health level (`cert_expiring`) | `[probe] cert_warn_days` (default 14) |
| A `cert_expiring` [alert rule](#alerts) | its `threshold` (default 14) |
| The Cluster page's certificate check, and the highlight under **Settings → System → Listener checks** | fixed at 14 days |

```yaml
prometheusRule:
  enabled: true
  certExpiryDays: 2   # a 160-hour certificate renewed two thirds through still has a little over 2 days
```
Set each below the days your certificate has left when it is renewed, so that the warning means a renewal didn't happen. The cluster certificate is different: it lasts 90 days and renews with 30 left ([Certificates renew themselves](cluster.md)), so a low `certExpiryDays` also delays the cluster alert. With 2, a node whose renewal keeps failing alerts in Prometheus only 2 days before its certificate expires; the Cluster page's check still turns red below 14 days. Keep the value under 30: from 30 on, the cluster alert fires before a normal renewal.

### Upstream truth checks
Are your upstreams telling the truth? The **Upstreams** page's **Answer quality** card (and `GET /api/v1/analytics/upstream-checks`, the MCP tool `upstream_checks`) shows, per node and upstream since start:
- **DNSSEC verdicts** on its answers, when `[dnssec] mode` validates: secure, unsigned, bogus, undecided. An upstream with bogus answers others don't have may be tampering, or broken.
- **Error codes** it attached to its answers (Extended DNS Errors, RFC 8914). EDE 15 (Blocked), 16 (Censored), and 17 (Filtered) mean the upstream filters names itself: expected from a family filter, a surprise from a "plain" resolver.
- **Second opinions** (off by default):
  ```toml
  [upstream_check]
  sample_every = 1000          # one forwarded question in 1,000 is asked again (0 = off)
  # reference = "quad9-only"   # an upstream group to ask; default: another member of the same group
  keep = 100                   # disagreements kept
  ```
  After the device has its answer, a background task asks another upstream the same question and compares: **same**; **other addresses** (both had addresses, none in common: CDNs and geo-DNS answer differently per resolver, usually harmless); **other response** (a different response code); **filtered** (one side had addresses, the other none, or only `0.0.0.0`, `::`, or loopback: one of them filters that name); **no second answer**. The latest disagreements are listed with both answers; names follow the query log's privacy level. A group with a single upstream gets no second opinions unless `reference` names another group. At most 8 run at once; more are skipped.
- **Privacy:** the second upstream sees the sampled names, which is why it's off by default. One in 1,000 adds 0.1% to upstream traffic.
- `/metrics`: `telltale_upstream_dnssec_total{upstream,result}`, `telltale_upstream_ede_total{upstream,code}`, `telltale_upstream_check_total{upstream,result}`.
- Cost: on the path to an upstream only (never for cached or blocked answers): one look for an EDE in each upstream answer and a counter per DNSSEC verdict.

### Query events
Besides counters, every query also produces a detailed **event**: the time, the client and its group, the name and type, the outcome, the response code, which list and rule blocked or allowed it, and the timings. Every upstream exchange produces one too. Events feed the query log, top lists, and per-client analytics, which the web UI and the API (`GET /api/v1/queries`, `/api/v1/stats/...`) read.
- Each thread writes events into its own buffer without waiting or locking, and a background thread collects them every 25 ms. If a buffer ever fills, events are dropped and counted, and DNS answers are never held back. Counters and the metrics above never drop.
- `[telemetry] ring_slots` sets the buffer size per thread, in events of about 128 bytes (default `4096`, 512 KiB). That's about 170 ms of a fully loaded worker. Raise it if `telltale_telemetry_dropped_total` ever grows.
- Collected so far, in memory: per-second counts for the last 15 minutes and per-minute counts for the last 48 hours; for the current and previous hour, the top domains, blocked domains, NXDOMAIN names, clients, and each recent client's top domains; and latency percentiles by path, query type, client, and upstream.

| Metric | What it tells you |
|---|---|
| `telltale_telemetry_events_total{ring}` | events written, per thread name (`udp-<port>-<n>` for the UDP workers; Tokio's workers share `telltale-rt` and are summed) |
| `telltale_telemetry_dropped_total{ring}` | events dropped because a buffer was full (should stay 0) |
| `telltale_clock_steps_total`, `telltale_clock_last_step_seconds` | times the event clock followed a step of the system clock (a Pi setting its clock from NTP after TelltaleDNS started, a resume from suspend), and the latest step. Events, the query log, and the rollups stay on the wall clock across a step. |

### Query log
Every query event is also written to the **query log** on disk, in `<data_dir>/qlog/YYYY/MM/DD/HH-<node>-<part>.seg`: one file per hour, compressed by column, about 14 bytes per query (50 million queries take about 690 MB).
```toml
[telemetry.qlog]
enabled = true
retention_days = 30          # delete older hours
retention_bytes = "2GiB"     # and the oldest hours beyond this total (shipped logs: all senders together)
privacy_level = 0            # 0 full; 1 hide domains; 2 hide domains and clients; 3 no per-query log
flush_interval_secs = 10     # write at least this often (a crash loses at most this much detail)
fsync = false                # true: sync every write (slower on SD cards)
```
- Writes are sequential and batched, about one every 10 seconds on a quiet network, so it's gentle on SD cards. A slow or full disk never slows DNS: if the writer falls behind, rows are dropped and counted (`telltale_qlog_rows_dropped_total`). The store reports on itself too: `telltale_qlog_block_write_seconds` (the time block writes take; `rate(..._sum) / rate(..._count)` is the average), `telltale_qlog_segments` (segment files on disk), and `telltale_qlog_write_errors_total`. `telltale_qlog_rows_dropped_total` also counts the rows of a block the writer couldn't write. When blocks can't be written (the volume is full or read-only, a permission is missing), the writer cuts the part back to its last good block and starts a new one, logs the first failure at once and then at most once a minute (`query log: a block couldn't be written ...`, with the cause), and says when writes work again. After two failed blocks in a row, or two within 5 minutes, the node raises the degraded [health reason](web-ui-api-and-agents.md#health) `query_log_failing` and sets the gauge `telltale_qlog_writer_failing` to 1; both clear a minute after the last failure once a block has been written again (a node that gets no queries writes no block, so they stay until its next one). DNS and `/readyz` are not affected. Alert on `telltale_qlog_writer_failing == 1` to be told.
- Logs other nodes ship to this one expire by `retention_days` and share one `retention_bytes` (see [ship mode](../running.md)). Their metrics: `telltale_qlog_received_bytes`, `telltale_qlog_received_removed_segments_total{reason}` and `telltale_qlog_received_removed_bytes_total{reason}` (`expired` or `budget`), `telltale_qlog_received_last_sweep_timestamp_seconds`, `telltale_qlog_received_dropped_total{reason}` (`ahead`: a part dated over a day past this node's clock; check the clocks), and on a sender `telltale_qlog_ship_oldest_pending_age_seconds`.
- `privacy_level = 1` stores each name as a hash, so identical names still group together but can't be read back; `2` also drops client addresses; `3` keeps no per-query log at all (counters, top lists, and graphs still work).
- What the levels cover: everything TelltaleDNS keeps or shows, as on Pi-hole. The query log, the live tail, [event sinks](#event-sinks), the dashboard's top lists, a device's page, and the hourly top lists kept in `rollups.db` all show hashed names at 1 and above, and no client addresses at 2 and above (every query then counts as one client). Anomaly detection and new-device alerts are off at 1 and above: their findings name domains and devices. The masked-client warning is off at 2 and above. Counts, graphs, and latency keep working at every level.
- What level 1 protects against: the hash is keyed with a random key kept in `<data_dir>/privacy.key` (in a cluster, the primary's, which every node adopts so logs group the same everywhere). Someone holding the log but not the key can't check whether a name they suspect was queried. Anyone with the key and the log can; keep the data directory private, or use level 3.
- Search it in the web UI's **Query log**, through the API (`GET /api/v1/queries`), or from the command line:
  ```sh
  telltale qlog search doubleclick -c telltale.toml                  # names containing "doubleclick"
  telltale qlog search --client 192.168.1.50 --status blocked --since 3600
  telltale qlog search '*.example.org' --match glob -t AAAA --json    # JSON lines
  telltale qlog search --min-ms 500 --limit 20                      # slow queries
  telltale qlog search doubleclick --not-name --since 3600          # the last hour, except names containing "doubleclick"
  telltale qlog search --status blocked --not-status --since 600    # everything that was not blocked
  ```
  Results come newest first; the last line prints a `--cursor` for the next page. `--match` is `substring` (default), `exact`, `suffix` (the name or anything below it), `glob`, or `regex`.
- **"Everything except":** each filter can be turned around to keep the queries that do *not* match it: `--not-name`, `--not-client`, `--not-status`, `--not-qtype` on the command line; `nameNot`, `clientNot`, `statusNot`, `qtypeNot`, `rcodeNot` (`=true`) on `GET /api/v1/queries` (the Live stream takes all but `rcodeNot`); and on the Query log page the **Match** menu's "does not contain", "is not", "is not, or under", "does not match wildcard", "does not match regex", the **not** boxes beside Client, Type, and Rcode, and the **not** chip before the statuses. A flag needs its filter (`nameNot` needs `name`). A negated `rcode` also keeps the queries that got no response code. A negated search can't use the per-block name index (that only says "maybe here", never "not here"), so it reads every block the time range and the other filters leave, like a "contains" search does: on a long log, add a time range or another filter. In a cluster, nodes older than this version don't answer a negated search or Live view and are listed as not reached, rather than answering rows that weren't negated.
- Searching is fast because it looks at the list of names first and skips whole files that can't match: on a Raspberry Pi 4, finding a rare name in 50 million queries over 30 days takes about 0.2 s, and the slowest searches about 2 s. Searches use up to 4 threads at the lowest CPU priority, so they never slow DNS down.
- Metrics: `telltale_qlog_rows_written_total`, `_rows_dropped_total`, `_bytes_written_total`, `_segments_removed_total`, `_write_errors_total`.

### Keeping names and devices out of the log
Noise drowns out what matters: phones checking their connection, time servers, a monitoring probe asking every few seconds. Keep them out of the log and the statistics:
```toml
[exclusions]
enabled = true                                           # off keeps the lists, logs everything again
names = ["connectivitycheck.gstatic.com", "ntp.org"]     # each with its subdomains
clients = ["192.168.1.10", "10.20.0.0/24"]               # addresses or networks
```
- Their queries are still answered as usual and still counted in Prometheus (`telltale_queries_total`), but left out of the query log, the live view, the dashboard and top lists, device pages, anomalies, the event sinks, OTLP traces, and exemplars. `telltale_queries_excluded_total` counts them.
- The dashboard's totals leave them out, so they'll be lower than Prometheus's.
- From the next query on, on every node of a cluster (`[exclusions]` is shared). Queries logged before stay (and the top lists rebuilt after a restart skip them too).
- In the UI: **Settings → Query handling → Kept out of the log**, with a toggle, checked before it's applied, and *Revert to the file*. Under a Git-managed configuration, change `[exclusions]` in Git; the UI shows the TOML to commit. API: `PUT /api/v1/exclusions/default`; MCP: `plan_set_exclusions`.

### Internal names
Some names are your own network talking to itself: reverse lookups of private addresses (`20.1.168.192.in-addr.arpa`) and, in Kubernetes, the cluster's names (`postgres.db.svc.cluster.local`). A pod's search list alone turns one lookup of `api.github.com` into three failed ones under `cluster.local` first. These **internal names** get their own top list, so the dashboard's **Top domains** shows what your network reaches outside:
- The dashboard's **Top domains** list switches between **Internet** and **Internal**. The NXDOMAIN list leaves internal names out too.
- Long names stay on one line. A Kubernetes service shows as its name with the namespace beside it (`postgres` and `db` for `postgres.db.svc.cluster.local`); a pod's search-list variants of one name are a single row marked **search suffix ×3**; long hash labels are shortened and reverse lookups show the address. Tap a row's count for the full name (with a **Copy** button) and, for a merged row, each variant with its count.
- They're still in the query log, the live view, a device's own top domains, the blocked list, exports, and Prometheus: nothing is hidden, only sorted.
- Internal by default: reverse lookups of private and local addresses (the same ranges as `[special] private_ptr_nxdomain`), and `cluster.local` with `[kubernetes] enabled`. Add your own, each with its subdomains, per node (`[telemetry]` isn't shared):
  ```toml
  [telemetry]
  internal_names = ["lan", "home.arpa"]   # a Kubernetes cluster domain other than cluster.local goes here too
  ```
- API: `GET /api/v1/stats/top?kind=internal`; MCP: `top_items` with `kind: internal`. At privacy level 1 and above the list holds hashed names, sorted the same way. Top lists rebuilt from a privacy-hashed query log after a restart count those names as domains.

### OpenTelemetry (OTLP)
Push the metrics to an OpenTelemetry collector (the OpenTelemetry Collector, Grafana Alloy, a hosted backend) instead of, or as well as, having Prometheus scrape them:
```toml
[telemetry.otlp]
endpoint = "http://otel-collector:4318"    # OTLP/HTTP; metrics go to <endpoint>/v1/metrics
interval_secs = 60
# headers = { "x-api-key" = "..." }        # for hosted collectors
```
- The metric set is exactly what `/metrics` serves: counters become cumulative monotonic sums, gauges stay gauges, and histograms keep their buckets. Resource attributes: `service.name = telltaledns`, `service.version`, `host.name` (the node name).
- Encoding is OTLP/HTTP with JSON, which every OTLP receiver accepts.
- For **query events as OpenTelemetry logs**, add an event sink with `format = "otlp_logs"` (below), pointed at `<collector>/v1/logs`. Each record has a one-line body (`A example.com from 192.168.1.5: blocked`) and attributes (`dns.question.name`, `dns.question.type`, `dns.response_code`, `client.address`, `client.name`, `telltale.status`, `telltale.list`, ...); blocks are `WARN`, the rest `INFO`.
- A collector that's down costs only that interval's points; DNS never waits for it.

### Exemplars and traces
From a latency graph to the query behind it.

- **Exemplars:** each bucket of `telltale_query_duration_seconds` carries an *exemplar*, a recent query that landed in it (its trace ID, its latency, and when it happened). They're in the OpenMetrics format, which Prometheus asks for by default. Prometheus keeps them when started with `--enable-feature=exemplar-storage`, and Grafana then shows them as dots on the latency panels (the bundled dashboard turns them on). Each bucket's exemplar is replaced at most once a second, so it's a recent example from that bucket, not the slowest query. `[telemetry.metrics] exemplars = false` turns OpenMetrics off; `/metrics` then always answers the plain Prometheus text format.
- **From the dot to the query:** in Grafana's Prometheus data source, under *Exemplars*, add a link with label name `trace_id` and URL `https://<your TelltaleDNS>/#/queries?trace=${__value.raw}` (or point it at your Tempo data source when traces go there).
- **The query behind a trace ID:** open the query log with `#/queries?trace=<ID>` (or `GET /api/v1/queries?trace=<ID>`, the MCP tool `search_queries` with `trace`). The ID holds the query's start time and a hash of its query-log fields, keyed with the cluster's privacy key, so it finds the row on whichever node logged it and can't be used to confirm a guessed name.
- **Traces:** send some queries to your OpenTelemetry collector as traces (Grafana Tempo, Jaeger, and the like):
  ```toml
  [telemetry.otlp]
  endpoint = "http://otel-collector:4318"   # traces go to <endpoint>/v1/traces
  traces_sample_every = 1000                # 1 query in 1,000 (0: none, the default)
  traces_slow_ms = 250                      # and every query that took at least 250 ms (0: none)
  ```
  Each query is a server span (`DNS A`, with `dns.question.name`, `dns.question.type`, `dns.response_code`, `client.address`, `network.transport`, `telltale.status`, `telltale.group`, `telltale.node`) and, when upstreams were asked, a client span for the wait (`upstream quad9`, with `telltale.upstream` and `telltale.attempts`; it's placed at the end of the query, since the event records how long the wait was, not when it began). A SERVFAIL marks the span as an error. Its trace ID is the same as the exemplar's and the query log's.
- Spans are built from the query event on the analytics thread and sent every 5 seconds, at most 512 queries per request. At most 4,096 wait; more are dropped, never slowing DNS. `telltale_traces_total{result="sent"|"dropped"|"failed"}` counts them.
- Names and clients follow the query log's privacy level: names hashed at 1 and above, no client address at 2 and above.

### dnstap
Stream client queries and responses, as the DNS messages themselves, to a dnstap reader (`dnstap-read`, `fstrm_capture`, Vector, Logstash, a network-security monitor):
```toml
[telemetry.dnstap]
socket = "/run/dnstap.sock"     # a reader listening on a Unix socket, or:
# address = "tcp://10.0.0.5:6000"
sample_every = 1                # 1 = every query; 10 = one in ten
buffer = 10000                  # copies held while the reader is slow
```
- Each sampled query becomes a `CLIENT_QUERY` and a `CLIENT_RESPONSE` message with the client's address, the transport (UDP, TCP, DoT, DoH, DoQ), the times, and the full query and response messages.
- Frame Streams with the usual handshake; if the reader isn't there, TelltaleDNS keeps retrying (every few seconds) and drops copies meanwhile. A reader that accepts the connection but stops reading is given up on after 5 seconds and reconnected, with a warning in the log. DNS never waits for it: copies go through a bounded queue (`buffer`), and with dnstap off the query path does nothing extra. Dropped copies are counted in `telltale_dnstap_dropped_total`.
- **Upstream traffic too** (`forwarder = true` under `[telemetry.dnstap]`): each query TelltaleDNS sends to an upstream and its answer become `FORWARDER_QUERY` and `FORWARDER_RESPONSE` messages with the upstream's address, port, and protocol (UDP, TCP, DoT, DoH, DoQ, DNSCrypt), sampled like client messages. The built-in recursive resolver's own queries aren't included.
- Read at startup: restart after changing it.

### Event sinks
Ship DNS queries, audit logs, device anomalies, and change annotations asynchronously to your own SIEM or log pipeline (**Splunk HEC**, **Grafana Loki**, **Elasticsearch / OpenSearch**, **OpenTelemetry OTLP/HTTP**, **Syslog RFC 5424 JSON / CEF**, generic HTTP webhooks, container `stdout`, or rotated local files). Configure network and `stdout` sinks in **Settings → Audit & logs → External log shipping & SIEM** (admin, with guided SIEM presets, live delivery health, and one-click **Send test**), via the API (`/api/v1/telemetry/sinks/{name}`, `/api/v1/telemetry/sinks/{name}/test`, `GET /api/v1/system/sinks`, which needs the operator role), or in `telltale.toml`:
```toml
[[telemetry.sink]]
name = "splunk"
type = "webhook"                         # batched HTTP/HTTPS POST with keep-alive
url = "https://splunk.local:8088/services/collector/event"
format = "splunk_hec"                    # json_lines, json_array, otlp_logs, splunk_hec, loki, elastic_bulk
streams = ["queries", "audit", "anomalies"] # default: ["queries"]; also "annotations"
token_file = "/run/secrets/splunk-hec"   # or inline token (redacted in API/UI); re-read every 60 s & on 401/403
token_scheme = "Splunk"                  # default: "Bearer" (e.g. "Splunk", "ApiKey")
compression = "gzip"                     # none (default), gzip, or zstd
sourcetype = "telltale:dns"              # Splunk HEC (also index, source); Loki uses labels = { ... }
batch = 500                              # events per POST
flush_secs = 2                           # or whatever arrived in 2 s
# spill_max_bytes = "64MiB"              # keep refused batches on disk until the collector is back
# use_proxy = true                       # route through [outbound] proxy
# node_only = true                       # keep on this node instead of replicating to cluster peers

[[telemetry.sink]]
name = "siem-cef"
type = "syslog"                          # RFC 5424
address = "tls://siem.local:6514"        # udp://, tcp://, tls:// (RFC 5425), or unix:// (config file only)
format = "cef"                           # json (default) or cef (Sentinel / QRadar / Wazuh)
# tls_ca_pem = "-----BEGIN CERTIFICATE-----\n..." # inline PEM (replicates across cluster); tls_ca = path (file only)
# tls_cert_file = "/run/secrets/siem-client.crt"  # mTLS client cert (auto-reloads on disk rotation)
# tls_key_file = "/run/secrets/siem-client.key"   # mTLS client private key (or inline tls_cert_pem / tls_key_pem)
# tls_server_name = "siem.internal"               # optional TLS SNI / SAN hostname override
facility = 16                            # local0
streams = ["queries", "audit", "anomalies"]
statuses = ["blocked"]                   # query pre-filters: statuses, rcodes, groups, min_latency_ms, sample_every

[[telemetry.sink]]
name = "stdout"
type = "stdout"                          # NDJSON to stdout (Kubernetes DaemonSets, Fluent Bit, Vector)
streams = ["queries", "audit"]

[[telemetry.sink]]
name = "archive"
type = "file"                            # JSON lines, rotated (config file only)
path = "/var/log/telltale/queries.jsonl"
max_bytes = "100MiB"                     # then queries.jsonl.1, .2, ...
keep = 3
```
- **Four selectable streams (`streams`, default `["queries"]`):**
  - `queries`: the same JSON object as a row of `GET /api/v1/queries` (`time`, `client`, `clientName`, `group`, `name`, `qtype`, `status`, `rcode`, `proto`, `list`, `rule`, `totalMs`, `upstreamMs`, `answers`, `node`), with the query log's `privacy_level` applied (names hashed at 1, clients removed at 2, and DNS query events suppressed from external sinks at level 3).
  - `audit`: sign-in and configuration audit records (never sampled by `sample_every`).
  - `anomalies`: device anomaly findings (never sampled).
  - `annotations`: change markers and operator notes (never sampled).
- **Pre-filters (DNS query stream only):** narrow high-volume query traffic before encoding with `statuses` (`blocked`, `cached`, `forwarded`, `local`, `special`, `stale`, `refreshed`, `refused`, `rate_limited`, `malformed`, `servfail`, `dropped`; the same names as the query log's status; an empty list means every status), `rcodes` (e.g. `["SERVFAIL", "NXDOMAIN"]`), `groups`, `min_latency_ms`, and `sample_every` (1 in N matching queries).
- **Zero DNS hot-path impact:** query events are batched off the query path and routed on dedicated low-priority background threads. Each sink has its own bounded queue (`max_buffer`, default 10,000 events) and worker thread. When a destination is slow or unreachable, only that sink drops events (logged once a minute and counted in `telltale_sink_dropped_total{sink}`); DNS answering and the local query log never block. Webhook batches retry twice (1 s, 2 s) and expose `telltale_sink_sent_total{sink,stream}`, `telltale_sink_errors_total{sink}`, and `telltale_sink_spill_bytes{sink}`.
- **Spill to disk** (webhook sinks, `spill_max_bytes`): instead of dropping, refused batches append to `<data_dir>/sinks/<name>.spill` and replay oldest-first once the collector recovers (up to 20 batches per pass; survives restarts; capped at `spill_max_bytes`).
- **Mutual TLS (mTLS) & SNI override:** both `https://` webhooks and `tls://` syslog sinks support mTLS client certificates via either mounted files (`tls_cert_file` + `tls_key_file`, checked for a new pair every 60 s, and again, at most every 10 s, when the collector refuses the connection's TLS handshake, so a rotation by `cert-manager` or Vault is picked up without a restart; the key's and certificate's folders are checked as for other secret files, `ADR-179`) or inline PEM (`tls_cert_pem` + `tls_key_pem`; a key pasted on one line is read as lines). A new pair takes effect on the next connection; a pair whose files do not match (one of the two rotated) keeps the old identity. A certificate without its key, or a key without its certificate, is refused when the configuration is checked and again when the sink starts. `tls_key_pem` shows as `(hidden)` everywhere (API, UI, audit log, plans, diffs, support package) and is kept as stored only while the sink's target and SNI stay the same. Error texts never quote a key, a certificate, or a file path. A sink whose certificate or key file cannot be read yet keeps trying every 60 s and shows the error in its delivery status; its events are counted as dropped meanwhile. Set `tls_server_name` (a host name or an IP address, as a TLS client takes it) when connecting by IP or VIP to a collector whose certificate names a host. mTLS is not offered through an `[outbound] proxy`: a webhook with `use_proxy = true` and a client certificate or `tls_server_name` is refused.
- **Live hot reload & cluster sharing:** adding, editing, disabling (`enabled = false`), or removing sinks reloads live with no restart (unchanged sinks keep running without interruption). Non-`node_only` sinks replicate across a cluster from the primary; host-path sinks (`type = "file"`, `unix://`, `tls_ca` file path) stay config-file-only and are withheld on replicas (`ADR-251`). Link-local and cloud-metadata addresses are refused for both webhooks and syslog: a syslog host name that resolves to one of them is refused as a whole. A `tcp://` or `tls://` host that resolves to several addresses is tried address by address (IPv6 and IPv4) until one connects, within 15 seconds in all; a `udp://` host uses the first address that accepts the send and cannot tell whether anything listens there. A replica keeps its own sinks when the primary shares none, and logs once when the primary's list replaces sinks in the replica's own files. The delivery status (`GET /api/v1/system/sinks`, the table on the card) is for operators and administrators, and shows an error without the addresses, URLs, paths, and host names it names (a sink's own errors never carry the host it is configured with); an agent token needs `config:read` and the operator role. **Send test** gives up after about 22 seconds (one test of a sink runs at a time; a second answers `409` until the first ends), and on a TLS syslog sink it waits a moment to catch a collector that refuses the client certificate. Under GitOps authority (`authority = "gitops"`), write controls lock while **Send test** and delivery health stay active.

## Device anomalies
TelltaleDNS learns how each device usually behaves and points out when that changes (the **Anomalies** page, `GET /api/v1/analytics/anomalies`, and the metric `telltale_anomalies_total{kind}`, with `telltale_anomalies_muted_total{kind}` for findings a [mute](#muting-a-kind-of-finding-for-a-device) matched):
- **Many more queries than usual** (`rate_spike`): this hour's queries against the device's usual count for this hour of the day.
- **Unusual traffic to one domain** (`domain_volume`): queries to one registrable domain in an hour against that device's usual volume for it. A spike one domain explains is reported once, as this.
- **Many new domains** (`drift`): registrable domains the device has never contacted, per day, against its usual number of new ones.
- **Regular phone-home** (`beacon`): a domain queried at a regular interval (low jitter) for at least 4 hours, when it wasn't periodic while the device was being learned.
- **Burst of failed lookups** (`nxdomain_storm`): in one minute, at least 30 NXDOMAIN answers to a device that are at least half its queries (malware probing generated names, or a broken app). In a minute whose reverse lookups of private addresses are a sweep (next), it's judged on the device's other lookups. This one needs no learning period; it's reported at most once an hour per device.
- **Sweep of local addresses** (`reverse_sweep`): in one minute, a device's reverse lookups of private addresses (the names under `in-addr.arpa` of `10/8`, `172.16/12`, `192.168/16`, `100.64/10`, `169.254/16`, `127/8` and `0/8`, and under `ip6.arpa` of `fc00::/7`, `fe80::/10` and `::1`) clear the same bar on their own: at least 30 NXDOMAIN answers, at least half of those lookups, and at least 16 different names answered NXDOMAIN. This device looked up the names of many addresses on your network: network scanners do this, and so do some TVs and NAS boxes, on their own, often once an hour. Those lookups then leave the burst check, which is judged on the device's other names, so you can [mute](#muting-a-kind-of-finding-for-a-device) the sweep for a device and still hear about a real burst of failed lookups from it. It counts and alerts like a burst, at most once an hour per device. Not a sweep: one name asked over and over (that stays a burst), a sweep of public addresses (a burst, as before), or one slower than 30 failed lookups a minute or spread over the minute's boundary (not seen, as before).
- **Chatty loop** (`chatty_loop`, for your information): a device asks one domain at a steady rhythm faster than every 30 seconds for an hour, such as a time-sync client every 2.5 s (at least 120 queries in the hour, 80 % of the gaps in one [rhythm](#a-devices-rhythm) column from 1 to 25 seconds). Reported once until the loop stops and starts again, with its rhythm strip. It's not counted as an anomaly: the sidebar badge and the `anomaly` alert leave it out, and an alert rule with `when = "chatty_loop"` asks for it.
- **Machine-generated-looking domains** (`dga`): new domains whose names look generated (`xjwqkzpvb.com`, `a8f3k2j9x1.org`), at least 2 in an hour. The score (0 to 1) uses how English-like the letter pairs are, letter/digit mixing, consonant runs, and character variety; 0.6 and up counts (0.75 at `low` sensitivity, 0.5 at `high`). Names made of real words score low even when generated.

**New domains:** the Anomalies page also lists each device's first-seen domains (after its first day), with their scores; `GET /api/v1/analytics/new-domains?since=-24h&client=<ip>` and the MCP tool `new_domains` return the same.

Every finding shows its evidence (what was seen, the usual value ± spread, the threshold, the window). Devices are quiet for their first `learning_days` (7) while their baseline forms. An hour (or a day) that is over the bar isn't learned, so a spike doesn't become the new normal; if the higher level is the new normal, [relearn the device](#relearning-a-device). Findings never block anything: act on them yourself (look at the device's queries, move it to a stricter group).
```toml
[telemetry.anomaly]
enabled = true
learning_days = 7
sensitivity = "normal"         # low | normal | high
ignore_domains = ["apple.com"] # never reported (e.g. expected connectivity checks)
nxdomain_per_minute = 30       # NXDOMAIN storm: answers per minute...
nxdomain_percent = 50          # ...that are at least this share of the device's queries
                               # (a sweep of local addresses: the same two, over its own lookups)
disabled_kinds = []            # kinds to switch off, e.g. ["drift", "dga"] (see below)
volume_floor = 0               # rate_spike and domain_volume: at least this many queries in the hour
```
The engine runs on the telemetry thread, never on the query path, keeps a few KiB per device (at most `max_clients`, 1024 by default), and saves its baselines to `<data_dir>/anomaly.json` hourly and on shutdown, so restarts don't restart the learning period. It's off when `[telemetry.qlog] privacy_level` is 1 or above (names and devices are hidden). Replaying the same queries always gives the same findings (fixed arithmetic on event timestamps, no machine learning).

### Switching a kind off, and the volume floor
Two settings, both off by default, change what the engine reports for the whole deployment. A [mute](#muting-a-kind-of-finding-for-a-device) is the narrow tool (one kind, for named devices, with a note and an end date); these are the wide ones.
- **`disabled_kinds`** lists the kinds that are not reported at all: any of `rate_spike`, `domain_volume`, `drift`, `beacon`, `nxdomain_storm`, `reverse_sweep`, `dga`, `chatty_loop`. A switched-off kind makes no new findings, adds nothing to `telltale_anomalies_total` or `telltale_anomalies_muted_total` (a mute still counts what it hides; a switch does not), and sends nothing to the `anomalies` stream of an [event sink](#event-sinks). Nothing else changes: the other kinds report exactly as before, and the baselines keep learning, so switching a kind back on needs no new learning period.
- **`volume_floor`** (0 to 65,535 queries, 0 means none) is the fewest queries in the hour that a `rate_spike` or `domain_volume` finding may have. Those two already have built-in minimums (300 queries for a rate spike, 200 to one domain); the floor raises the minimum to the larger of the two numbers, so `volume_floor = 250` changes `domain_volume` to 250 and leaves `rate_spike` at 300. The floor only removes findings: a spike must still be well above the device's own usual level, and the floor is checked last. `sensitivity` is separate: it moves the bar relative to the device's baseline, the floor is an absolute number of queries.

**What stays listed.** Findings made before a kind was switched off stay in the list until they age out, can be acknowledged, and count in the sidebar badge and the `anomaly` alert rule as before; each is marked `kindDisabled` in `GET /api/v1/analytics/anomalies` while its kind is off. Only new findings are left out. Switching the kind back on clears the mark. The mark follows the settings of the node that answers.

**Things to know before you set them**
- **A switch removes one kind and changes nothing else.** A rate spike that one domain explains is reported as that domain's `domain_volume`; with `domain_volume` off it is not turned into a `rate_spike`. If you switch one of the two volume kinds off, consider switching both off, or neither.
- **The floor and a domain that explains a spike.** With `volume_floor = 500`, an hour of 700 queries of which 480 went to one domain raises nothing: the 480 to one domain is under the floor, and the rest of the spike is still counted as explained by that domain, so it is not reported as a rate spike either. An hour above the floor is not always reported; a finding under it never is.
- **A floored hour is not learned.** As with an alerted spike, an hour the floor hides does not become part of the device's usual level. A device that sends 800 queries every morning with a floor of 500 still looks like a spike to the detector every morning; the floor hides it, it does not teach the baseline ([relearning the device](#relearning-a-device) does).
- **A switched-off `reverse_sweep` stays a sweep.** Its lookups still leave the burst check, so they do not turn into `nxdomain_storm` findings.
- **A switched-off `beacon` or `chatty_loop` is not reported or listed**, and no rhythm strip is kept for it. A beacon that is still regular when you switch the kind back on is reported at the next hour.
- **Which kinds `sensitivity` moves.** `low` raises the spread multiplier of `rate_spike`, `domain_volume` and `drift` from 6 to 8 (`high` lowers it to 4), and the score `dga` needs from 0.6 to 0.75 (`high`: 0.5). It does not change `beacon`, `nxdomain_storm`, `reverse_sweep` or `chatty_loop`. On a device with a quiet baseline the built-in minimums, not the sensitivity, decide, so a different `sensitivity` changes nothing there; use the floor.
- **Choosing a floor.** Start with the lowest number that quiets the noise (about 500 is a good first try for a home network), and look at the Anomalies page again after a week. Everything under the floor is gone from the list, so a high floor also hides a small real change.
- **All kinds off.** Listing every kind is not the same as `enabled = false`: the engine still runs and still learns. To turn device anomaly detection off, set `enabled = false`.

```toml
[telemetry.anomaly]
disabled_kinds = ["drift"]   # no "many new domains" findings
volume_floor = 500           # rate_spike and domain_volume need 500 queries in the hour or more
```
**In the web UI (administrators):** **Settings → Audit & logs → Anomaly detectors** shows what is switched off ("all on" when nothing is) and the volume floor when one is set (for example "all on · floor 500"), and edits both keys, with the same preview before saving as other settings. **Through the API (administrators):** `PUT /api/v1/anomaly-settings/default` with `{ "disabled_kinds": ["drift"], "volume_floor": 500 }` (add `?dryRun=true` to preview; the answer lists warnings, such as the number of findings that stay listed), `DELETE` to go back to the configuration file's values, and `GET /api/v1/config/entries?kind=anomaly_settings` to read them (operators may read; `source` is `file` or `override`). A write replaces both keys: a body with only `volume_floor` leaves `disabled_kinds` empty, even if the file lists some. The file's other `[telemetry.anomaly]` keys are not part of it. Agent tools can read the entry but not change it. Changes are audited as `anomaly_settings.put` and `anomaly_settings.delete`. The keys in the configuration file are read at a reload and need no restart (`enabled` still does). `/metrics` shows `telltale_anomaly_kind_enabled{kind}` (1 or 0 for each kind) and `telltale_anomaly_volume_floor`, so a quiet kind and a switched-off kind are told apart.

**In a cluster** the two keys are shared like the other settings: on the primary, from the configuration file or the API, they reach every node, and each node applies them to what it sees. They travel together, and only when either one is not at its default. A primary at the defaults sends nothing, so a replica whose own file lists non-default values keeps them; when the primary's values replace a replica's own, the replica logs it once. In a cluster whose configuration comes from Git, the API answers 409 `gitops_managed`: put the keys into the repository's `[telemetry.anomaly]` (or the Helm values' `config:`) instead. **Upgrade order:** a node older than 0.14 refuses a configuration file that names the keys and ignores a value made through the API. Upgrade every node first, then set the keys in a file or in `config:`; while the cluster is mixed, use the API, which older nodes ignore without refusing the version (they keep recording the kind until they are upgraded). Before going back to 0.13, take the keys out of the files.

### A device's rhythm
**Clients → Last hour → Rhythm** shows how regularly a device asks for each domain it talks to most (the ones the engine tracks, up to 16): one row per domain, one column per gap between two queries, on a log scale from under a second to two hours and longer, darker where more of the gaps fall.
- A timer is one dark, outlined cell with its period in words: a time-sync loop every 2.5 s, a phone-home every 5 min. A person browsing is a smear across many columns.
- **Recent** (the default) weighs the last couple of hours (each hour's close halves what was there and adds that hour); **This hour** shows only this hour. **Table** lists the counts.
- **usual** marks a rhythm the device already had while it was being learned; **new rhythm** one that has been regular for 4 hours or more and wasn't (the beacon detector reports it on the Anomalies page, where a beacon finding shows its own strip as it was when reported).
- Select a row for that device's queries to the domain. In a cluster, every node's view of the device is added together.
- It's measured, not judged: what alerts is still the beacon detector (30 s to an hour, low jitter, 4 hours). `GET /api/v1/clients/<ip>/rhythm` returns the bins and the words; the MCP tool `get_client_profile` includes the period and share per domain, and `find_anomalies` a beacon's bins. It needs the anomaly engine, so privacy level 0.

### A device's day
**Clients → Last hour → Day** (or **See the day** on an anomaly finding, or **Day timeline** on a device's heatmap) shows one device over a window (6 hours to 7 days) as swimlanes, from the query log:
- One lane per domain it talks to (the 30 busiest; the rest in **other**), one cell per bin (5 minutes over a day), darker for more queries. A red underline marks blocked answers, an amber tick answers slower than the latency objective. A **new** tag marks where a domain was first contacted.
- Under the lanes, the device's p99 answer time per bin; above them, dots for first contacts (hollow), anomaly findings (amber), blocked bursts (red, 10 or more blocked in a bin), and a diamond when the device's [identity](devices-and-groups.md#what-is-this-device) changed (it now looks like a different product or class: "now looks like Roku player (was unknown)"), and grey ticks for changes. Select a dot for the page behind it, a lane's name for that device's queries to it.
- Point at a cell for its numbers. **Table** sums the bins into at most 24 columns. Nothing older than the query log keeps can be shown: that part is grey. If a read stops early, the drawer says so.
- In a cluster it reads the query log of the node you're on, with every node's rows that reach it. The same view within 30 seconds is answered from memory. At privacy level 1 the lanes have no names; from level 2 it isn't available.
- `GET /api/v1/clients/<ip>/timeline?from=-24h` and the MCP tool `device_timeline` (24 bins by default: hours over a day) return the lanes and the events; agents need `querylog:read`.

### Acknowledging findings
Once you've looked at a finding, acknowledge it: **Acknowledge** on its card (or **Acknowledge all**), `POST /api/v1/analytics/anomalies/acknowledge` with its `id`, or the MCP tool `acknowledge_anomalies`. It stops counting as new: the sidebar badge and anomaly alerts skip it, and the page hides it unless **Show acknowledged** is on, where it shows who acknowledged it, when, and the note. **Undo acknowledge** takes it back. Acknowledging blocks nothing and changes no configuration.
- It needs the operator role (agents: `ops:anomalies`) and is recorded in the audit log as `anomaly.ack` or `anomaly.unack`.
- **In a cluster** every node learns from the queries it answers, and the Anomalies page shows every node's findings (**Found by** names them; the same finding on two nodes is one entry). An acknowledgement made on any node is recorded by the primary and reaches every node within seconds, with the next configuration version; a node that was down gets it when it reconnects. It works in a GitOps-managed cluster too. On a replica that can't reach the primary, acknowledging fails with 503, like other changes.
- Acknowledgements are kept for 60 days from the finding's window.

Acknowledging does not change what the device is compared with.

### Relearning a device
A device whose traffic changes for good (a new backup job, a new app, a new role) is reported again and again: an hour that is over the bar is not learned, so the usual level never moves up to it. When you know why it changed, make the device learn its usual traffic again: **Relearn this device…** on a `rate_spike`, `domain_volume` or `drift` finding. The form shows what would be reset on each node before you confirm.

This resets the three **volume** baselines of that one device. They are learned again from what the device does next, and until a baseline has its samples that kind can't be raised for the device:

| Kind | Learns from | Quiet for about |
|---|---|---|
| Many more queries than usual (`rate_spike`) | 3 days of each hour of the day | 3 days |
| Unusual traffic to one domain (`domain_volume`) | 24 hours | 24 hours |
| Many new domains (`drift`) | today and the next 2 days (UTC) | 3 days |

Beaconing, chatty loop, bursts of failed lookups, sweeps and machine-generated-looking domains are not touched, and neither are the learned domains, the learning period, or the findings already listed. A device still in its learning period stays quiet until that ends too.

- **Only relearn when you know the reason.** Whatever the device does now becomes its usual, also if it has been compromised.

**What it will not fix.** Relearning is for a lasting, steady change. These can be reported again afterwards:
- **Something that runs only now and then**, such as a nightly backup to one domain. Most of its hours are quiet, so the usual volume to that domain stays low and each run is reported. [Mute](#muting-a-kind-of-finding-for-a-device) it instead. (Each hour of the day is judged again after 3 days, so something weekly can be reported too.)
- **A device that is idle or off on the first day** after a relearn (a laptop over a weekend, or a node that sees none of its traffic meanwhile): the quiet hours are learned as its usual, and its normal traffic is then reported. Relearn while it is doing its usual work; relearning again puts it right.

**What is covered.**
- A **device name** (`[[client]]`) covers the addresses the resolver gives that device when you ask: by client ID, MAC, address, then the narrowest network, so an address that a more specific device claims is left alone. An **address** covers that address only. The card's form starts with the named device, unless the name means a whole network: then it starts with the finding's address, and offers the rest, listing how many addresses each node would reset.
- A device named by its **MAC** is covered only on a node that knows which address has that MAC now. A node that doesn't says so in `warnings`: relearn again once it sees the device, or give the address.
- Beacon history is kept, with one exception: a tracked domain that is quiet in the first hour after a relearn can make room for a new one if the device already has 16 tracked, and its history goes with it.
- It needs the operator role, like a mute (agents: `config:write:anomalies`, not `ops:anomalies`), and is recorded in the audit log as `anomaly.relearn`. It changes no configuration, so it works in a GitOps-managed cluster too.
- **In a cluster** each node keeps its own baselines, and the request goes to every node the one you ask has a link to, as a cache flush does (`node` limits it to one). **Ask the primary**: every node keeps a link to it. A replica has no link to sibling replicas (with manual failover) or to resolver pods. Every node of the member list that wasn't reached, or runs a version without relearning, is named with why and keeps its old baselines, in the preview and in the result: relearn again on the primary, or once it is back or upgraded.
- If a node can't save the reset to disk, it says so: a restart before the next save would bring the old baselines back. Fix the disk and relearn again, which saves it.
- **API:** `POST /api/v1/analytics/anomalies/relearn` with `{"client": "192.168.1.20", "note": "new backup job"}`; `?dryRun=true` previews, and `Idempotency-Key` and `If-Match` work as on other changes. **MCP:** `plan_relearn_device`, then `apply_plan`.
- There is no undo. The old level is learned again if the device goes back to it: a baseline that comes down is learned as any other change is.

### Muting a kind of finding for a device
Acknowledging clears one finding; a device that does something harmless every hour makes a new one every hour (two TVs that look up the reverse name of every address on the network get a few hundred NXDOMAINs a minute, which is a sweep of local addresses to the detector and nothing to worry about). A **mute** says: this kind of finding, for this device, stops counting. On the Anomalies page choose **Mute for this device…** on a finding: the device and the kind are filled in, you pick how long (a day, a week, or until you remove it) and write why, and the preview says what it will do before you save. The list of mutes below the findings has **Remove**.
```toml
[[anomaly_mute]]
name    = "lg-tv-reverse-sweep"
devices = ["lg-tv-living", "lg-tv-bedroom"]   # device names ([[client]]), IPs or CIDRs
# groups  = ["iot"]                           # or groups: their networks and the devices that name them
kinds   = ["reverse_sweep"]                   # rate_spike, domain_volume, drift, beacon, nxdomain_storm, reverse_sweep, dga, chatty_loop
expires = "2026-12-31T00:00:00Z"              # optional: it stops applying (a finding created later counts again)
note    = "hourly reverse-DNS sweep"
```
- **Recorded, not counted.** The finding is made as before and listed (turn on **Show muted** on the page, or `GET /api/v1/analytics/anomalies?muted=true`), marked with the mute that matched (`mutedBy`). It isn't counted in the sidebar badge, the `anomaly` alert rule, the health level, or `telltale_anomalies_total`; `telltale_anomalies_muted_total{kind}` counts it, so a mute never hides that something happened. The same kind of finding for any other device counts as usual.
- **Decided when the finding is created.** Removing a mute or letting it expire doesn't change findings already recorded; ones made afterwards count. Muting is not blocking: nothing about the device's queries changes.
- **Kinds are explicit.** A mute covers the kinds it lists and no other: one of `nxdomain_storm` doesn't cover `reverse_sweep`, and one of `reverse_sweep` leaves a real burst of failed lookups from the device counted.
- **Mutes made before 0.9.** Until 0.9 a sweep of local addresses counted as a burst of failed lookups, so a mute made to quiet one lists `nxdomain_storm`. After the upgrade that mute keeps meaning exactly that: it now mutes only the device's real bursts, and its sweeps count again. Change its kinds to `reverse_sweep` (or add it). On such a sweep the Anomalies page names the mute (`stormMute` on the finding) and says why, with **Mute for this device…** (the sweep ticked) and **Remove** for the old mute. If you raised `nxdomain_per_minute` to quiet a sweep, set it back and mute the sweep instead. An Alertmanager silence on `kind="nxdomain_storm"` doesn't cover `kind="reverse_sweep"` either.
- **Narrow on purpose.** A mute names at least one device or group and at least one kind: there is no mute for everyone or for every kind (to switch the detector off, `[telemetry.anomaly] enabled = false`, or one kind, [`disabled_kinds`](#switching-a-kind-off-and-the-volume-floor)). A MAC address isn't accepted: a device's address changes with its lease, and findings are made from addresses. Name the device (a `[[client]]` with an IP or network in its `match`, or a client ID: such a device has [a row of its own](devices-and-groups.md#devices-recognized-by-client-id-in-the-per-device-views)) or give its IP: a device named only by its MAC address can't be muted by name, because it has no address to match findings against (keep an address among its keys if you need a mute). A group means its networks and the devices that name it.
- **In a cluster** a mute is shared like groups and schedules: set on the primary, it reaches every node, including ones that were down. In a cluster whose configuration comes from Git the page and the API refuse the change (409 `gitops_managed`): add the `[[anomaly_mute]]` block to the repository (or the Helm values' `config:`) instead. On a single node that loads its configuration from Git, a mute made here is saved and the response includes the TOML to keep. Name `reverse_sweep` in a mute only once every node runs 0.9: a node on an older version refuses a shared configuration that names it, and an older build won't start with it in its own file. Such a node keeps serving the last version it took (DNS isn't affected), and it takes no later shared change either. Until it's upgraded, it logs `cluster configuration not applied (will retry)` with `unknown variant reverse_sweep` every few seconds. Its `sync_errors` cluster check ("Last sync failed: …") and `telltale_cluster_sync_error` show the same. Until every node is upgraded, one sweep can show twice: as a burst of failed lookups from an older node and as a sweep from a newer one.
- **Going back to an older version** after naming `reverse_sweep`: take it out of the mutes in your files first (one made on the page or through the API is skipped, with a warning, by the older version). Anomaly baselines saved after a sweep was found can't be read by an older version, so its devices learn again for 7 days; DNS isn't affected.
- **Through the API:** `PUT /api/v1/anomaly-mutes/<name>` with the same fields (add `?dryRun=true` to preview), `DELETE` to remove, `GET /api/v1/config/entries?kind=anomaly_mute` to list. The operator role; agents need `config:write:anomalies` (a mute can hide a compromised device, so it isn't part of any other scope, though `config:write:*` includes it) and use `plan_set_anomaly_mute` / `plan_remove_anomaly_mute`. Every change is audited as `config.anomaly_mute`.

## Alerts
TelltaleDNS can tell you when something needs attention: by email, on your phone through [ntfy](https://ntfy.sh) or Gotify, in Telegram, in a Slack-compatible channel (Slack, Mattermost, Discord's `/slack` webhook URL), or on any webhook.
```toml
[alerts]
interval_secs = 30                       # how often rules are checked

[[alerts.destination]]
name = "phone"
type = "ntfy"                            # webhook | ntfy | gotify | telegram | slack | email
url = "https://ntfy.sh/my-home-dns"
# token_file = "/run/secrets/ntfy-token" # an access token, kept out of the config

[[alerts.rule]]
name = "Upstream down"
when = "upstream_down"                   # an upstream is benched (its circuit breaker is open)
for_secs = 60                            # only if it lasts a minute
to = ["phone"]

[[alerts.rule]]
name = "Too many failures"
when = "servfail_rate"
threshold = 5                            # percent of queries over the last 5 minutes
to = ["phone"]
```
Rules watch:

| `when` | Alerts when | One alert per |
|---|---|---|
| `upstream_down` | an upstream is benched (its circuit breaker is open) | upstream |
| `group_on_backup` | every regular upstream of a group is benched and one of its [backups](encrypted-dns-and-upstreams.md#backup-upstreams) answers (see [Groups on their backups](#groups-on-their-backups)) | node and group |
| `upstream_group_down` | nothing in a group answers: its regular upstreams and its backups are all benched, or a group without backups has all its upstreams benched | node and group |
| `node_down` | a cluster node isn't connected | node |
| `list_failing` | a list fails to update | list |
| `list_stale` | a URL list's content hasn't changed in `stale_after_days` (default 30; see [Lists that stopped changing](blocking.md#lists-that-stopped-changing)) | list |
| `servfail_rate` | SERVFAIL above `threshold` % (default 5) over 5 minutes, at least 50 queries | cluster |
| `anomaly` | a [device anomaly](#device-anomalies) is found, unless it is acknowledged or [muted](#muting-a-kind-of-finding-for-a-device) | finding |
| `update_available` | a newer TelltaleDNS build is out | version |
| `sync_lag` | a replica (never a witness) is behind the primary's configuration (set `for_secs`, say 300, so a normal sync stays quiet) | node |
| `new_device` | a device TelltaleDNS has never seen starts asking, on any node (quiet for the first day after a fresh start, while every device is new) | device |
| `disk_full` | a node's data disk is more than `threshold` % full (default 90); a change the API refuses with `507 storage_unwritable` ("nothing was changed ... the volume is full") is the same condition | node |
| `plan_pending` | an AI agent's change waits for approval (`[agents] require_approval`) | plan |
| `slo_burn` | a [service-level objective](#service-level-objectives) spends its error budget fast (14.4× over 1 hour and 5 minutes, or 6× over 6 hours and 30 minutes) | objective |
| `probe_failing` | a [listener check](#listener-checks) (or an extra target) got no answer twice in a row, on any node | node and target |
| `cert_expiring` | a DoT/DoH/DoQ listener's certificate expires within `threshold` days (default 14), on any node | node and listener |
| `maintenance` | a node is in [maintenance](safe-changes.md#taking-a-node-down-for-maintenance) (resolves when it leaves; use `for_secs = 0` to hear at once) | node |
| `rollout_failed` | a [staged rollout](safe-changes.md#rolling-a-change-out-in-stages)'s guard failed a version and pinned the cluster to the one before, with the reason | version |
| `cluster_pinned` | the cluster is [pinned](safe-changes.md#pinning-the-cluster-to-a-version) to an older version, so changes wait (raise `for_secs` if you pin on purpose for long) | cluster |
| `chatty_loop` | a device asks a domain at a steady rhythm faster than every 30 s (an informational finding the `anomaly` rule leaves out; see [Device anomalies](#device-anomalies)) | finding |
| `drill_report` | a [failover drill](safe-changes.md#failover-drills)'s report is ready, scheduled or started by hand: followed, stuck, quiet, coverage | drill |

- **Nodes in maintenance** are left out of the per-node conditions, and an alert about one that was firing resolves with "(maintenance)". When the window ends, `for_secs` counts from zero. The Alerts page says whose alerts are paused, until when.
- A condition must hold for `for_secs` (60 by default) before the alert goes out, so a short blip stays quiet; when it clears, a "Resolved" message follows. Anomalies, updates, new devices, pending plans, and failed rollouts go out once each.
- **`upstream_down` follows the open state only:** while a benched upstream is probed again (by its health check, which starts within a quarter of a second of the backoff running out, or by a query if the check hasn't started within 3 seconds or was answered with a refusal) it shows as half-open for that one attempt, so a check of the rules that lands then resolves the alert, and it fires again `for_secs` later if the upstream is still down.
- In a cluster, the primary checks the rules and sends the alerts, so you get one message, not one per node. Most kinds read the whole cluster's data; `upstream_down` reads the primary's own upstreams, and the two kinds for [a group on its backups](#groups-on-their-backups) read every node's.
- Formats: `webhook` posts JSON (`rule`, `status` = `firing` or `resolved`, `subject`, `summary`, `node`, `time`); `ntfy` posts the text with a title and priority (a token from `token_file` as a Bearer token); `gotify` posts to `<url>/message` with the application token from `token_file`; `slack` posts `{"text": ...}`, with `&`, `<` and `>` in the text escaped as Slack's documentation asks, so Slack shows names as they are written; `telegram` posts `chat_id` and `text` to the Bot API's `sendMessage`, with the bot's token from `bot_token_file`. `webhook` and `slack` send no token, so they don't read a `token_file`.
- Alerts never affect DNS: a destination that's down is logged (`alert not delivered`) and skipped.
- **In the UI:** **Alerts** (under System) shows what's firing now and how the last delivery to each destination went, and adds, changes, or removes destinations and rules like other configuration (a dry run first; on a Git-managed cluster it says what to add to Git). **Send test** on a destination sends a test message and shows the result, a wrong password or an unreachable server included. When an email destination's private CA file (`tls_ca`) can't be used, only an administrator is told why (ADR-180). **An agent token** (`config:write:alerts`) that tests a destination is told only that the message wasn't delivered, whatever the kind, and the same goes for the error of a failed delivery in `GET /api/v1/alerts` (the `deliveries` list); an operator and an administrator see why, and the audit record (`alert.test`) keeps the test's for everyone (ADR-255).
- **API:** `GET /api/v1/alerts` (firing alerts and deliveries), `PUT`/`DELETE /api/v1/alerts/destinations/{name}` and `/api/v1/alerts/rules/{name}` (same fields as the configuration, with `?dryRun=true`, `If-Match`, and `Idempotency-Key`), and `POST /api/v1/alerts/destinations/{name}/test`. Agent tokens need `config:write:alerts`. Passwords and tokens stay in files on the node: only their paths go through the API.
- **Credential files are set by an administrator.** The node reads `token_file`, `password_file` and `bot_token_file` when it sends and passes what they hold to the destination, so a destination that names one, before or after the change, is added or changed in the UI or the API only by an administrator (an admin's sign-in or API token; no agent token, whoever owns it). Anyone with the operator role (agents: `config:write:alerts`) keeps every destination without one, can delete any destination, and can send a test to any. Destinations in the config files aren't affected (ADR-179).
- **Credential files set in the UI or the API live in a folder meant for secrets:** `/run/secrets/` (Docker and Compose secrets), `/etc/telltale-secrets/` (the Helm chart's `secretMounts`), or the data directory's `secrets/` folder (`/var/lib/telltale/secrets/` by default; create it with mode 0700 and the file with 0600, owned by the service's user). Give an absolute path, without `.` or `..`; links are followed, so a Kubernetes Secret's files work, and one that leads out of the folder doesn't. Anything else is refused (422, saying which field). The file doesn't have to exist yet. The folders bound where a file may be, not which secret it is: `/etc/telltale-secrets/` also holds the chart's other mounts (an OIDC client secret), and a Compose host's `/run/secrets/` can hold other services' secrets, so give a destination a file of its own.
- **Which destinations are checked when they send:** every one that names a credential file, unless this node's own config files (or, on a Git-managed primary, the commit in use) define it exactly the same way; those keep any path. So the check also covers an API override of a file's destination, a replica's **Send test**, a primary promoted after a failover (its destinations came from another node), and a primary pinned to a version (its destinations come from an earlier version of its own configuration). One that fails isn't read or sent to: the log names it once per configuration change (`not sent: ...`), and the Alerts page and **Send test** show why. **On a node that follows another,** a destination from the primary's config files whose file is outside the folders isn't sent from this node unless its own files define it the same way, and **after a failover the new primary doesn't send to it** until its file moves into a folder or that node's own files define it the same way. With the Helm chart every pod mounts the same ConfigMap, so that case doesn't arise there. **While the cluster is pinned,** editing a config-file destination whose file is outside the folders stops it being sent until the pin ends: the pinned version still has the old definition. If the check itself can't run, no destination with a credential file is sent until it can; if the config files couldn't be read at start-up, every destination with a credential file is held to the folder rule until a reload reads them.
- **After upgrading,** a destination made in the UI or the API whose file is somewhere else stops sending until an administrator saves it with a file in one of those folders. Review the destinations made in the UI or the API that have a credential file (**Alerts**, or `GET /api/v1/config/entries?kind=alert_destination`), and look in the audit log for `alert_destination.put` by someone who isn't an administrator.
- **Prefer `https://` for a destination with a credential file.** On a node whose own resolver is TelltaleDNS, anyone who may add local names or forwarded domains can change where an `http://` destination's host resolves, and a token sent over `http://` would go to that address. `https://`, `smtps://` and STARTTLS check the server's certificate.

### Groups on their backups
Two kinds follow the Health page's reasons of the same names (`group_on_backup` and `upstream_group_down`) for a group with [backup upstreams](encrypted-dns-and-upstreams.md#backup-upstreams): the first when every regular upstream of a group is benched and a backup answers, the second when nothing in a group answers (a group without backups too). The example waits about two minutes for the first and 30 seconds for the second:
```toml
[[alerts.destination]]
name = "lan-ntfy"
type = "ntfy"
url = "http://ntfy.lan/my-home-dns"      # a server on your own network

[[alerts.rule]]
name = "Backup in use"
when = "group_on_backup"                 # every regular upstream of a group is benched and a backup answers
for_secs = 120                           # only if it lasts about two minutes
to = ["lan-ntfy"]                        # the destination above

[[alerts.rule]]
name = "Nothing answers"
when = "upstream_group_down"             # nothing in a group answers
for_secs = 30
to = ["lan-ntfy"]
```
- **What they mean.** Both read the same decision as the Health page, for every node: "benched" is an open or a half-open circuit breaker, so the moments a benched upstream is probed again don't resolve the alert and start the wait again. For one group on one node they never hold together. When a group on its backup loses its backups too, `group_on_backup` resolves and `upstream_group_down` goes out after its own `for_secs`: send both rules to one destination so the two messages read as one story.
- **Next to `upstream_down`.** `upstream_down` is unchanged: it fires for every open breaker of the node's own upstreams, so a group on its backup also raises it for the member that is down. To hear once per group, use these kinds instead of it; keep it to learn that a backup, or one member of several, is down.
- **One alert per node and group.** In a cluster each node's group is its own alert: the subject is `node|group` (`pi|default`), the message starts with the node's name, and the webhook's `node` field is the node that checks the rules, not the one the alert is about, so read `subject`. A rule covers every group (`group_on_backup` only a group that has backups). A node in maintenance, or in a [drill](safe-changes.md#failover-drills), is left out.
- **When they go out and when they end.** `for_secs` counts from the first check that sees the condition (the checks are `interval_secs` apart), after the circuit breaker has opened, so the time to the message is about `for_secs` plus up to one check plus what the breaker takes. The alert ends when the member's breaker closes, which can be up to the upstream's `max_backoff_secs` (5 minutes by default) after the upstream is back, plus one check (the probe that closes it follows the breaker's backoff), not at the moment it recovers. A condition that doesn't hold for `for_secs` in a row sends nothing; the breaker stays open until its next check, so a short outage can keep it open longer than the outage.
- **A message is tried once.** If your internet connection is down, a destination on the internet can't be reached, so for `upstream_group_down` use one on your own network (a local ntfy or Gotify, or a mail server on your LAN).
- **In a cluster, upgrade every node before adding either rule:** `[alerts]` is shared, and a node on an earlier version doesn't know these two kinds and refuses a shared configuration that has a rule with one: it keeps serving the last version it took and takes no later change. Remove the rule, and let the removal replicate, before a node is rolled back. A rule made in the web UI or the API is skipped, with a warning in the log, by an earlier version; a rule in a node's own file stops it from starting. A write of such a rule in the web UI, the API or the agent tools warns about the nodes on an earlier version; a change made in a file, in Git or in Helm values gets no warning.

### Telegram
Messages come from a bot of yours, sent to one chat (a destination each for more):
```toml
[[alerts.destination]]
name = "telegram-ops"
type = "telegram"                        # no url: always https://api.telegram.org
chat_id = "-1001234567890"               # a group's ID starts with -; a public channel can be "@name"
bot_token_file = "/run/secrets/telegram-bot-token"
```
- **The bot:** make one with [@BotFather](https://t.me/BotFather) and put the token it gives you in `bot_token_file`. Then add the bot to the group or channel (with permission to post), or open a private chat with it and press Start: a bot can't write first.
- **The token file** is a regular file of at most 4 KiB (a token is about 46 characters). The node checks that before it opens the file, and reads it on a thread of its own within the delivery's 10 seconds: a FIFO, a device or a larger file is refused, and the delivery says why without showing what the file holds.
- **The message** is plain text, the title and the summary, when an alert fires and when it clears, sent with link previews off: a name in an alert (a device's, a domain a device asked for) doesn't make Telegram fetch that site. Over 4096 characters it isn't sent, and the delivery says so.
- **When Telegram refuses a message,** the Alerts page, **Send test** and the log show the status code and why, in its words (`HTTP 400: Bad Request: chat not found`, `bot was blocked by the user`, `Too Many Requests: retry after 5`), on one line. Telegram's description is cleaned first (control characters become spaces; bidirectional text controls, the Arabic letter mark and the line and paragraph separators are left out), then cut to 200 characters, so the whole line is at most 210 with the `HTTP 400: ` in front. A description with nothing left after cleaning shows the status alone (`HTTP 400 Bad Request`). The token is never shown, even where Telegram's description quotes it.
- **In a cluster, upgrade every node before adding a Telegram destination:** `[alerts]` is shared, and a node on an earlier version refuses a shared configuration with `type = "telegram"` (it keeps serving the last one it had). Remove the destination before going back to an earlier version: an older node with it in its own file doesn't start, and an older replica takes no further shared change until it is upgraded.

### Email
Any mail account that allows SMTP sign-in works; you don't need a mail server of your own:
```toml
[[alerts.destination]]
name = "inbox"
type = "email"
url = "smtp://smtp.gmail.com:587"        # STARTTLS; smtps://host:465 for TLS from the start
from = "you@gmail.com"
to = ["you@gmail.com"]                   # one or more
username = "you@gmail.com"
password_file = "/run/secrets/smtp-password"
```
- **Gmail:** turn on 2-Step Verification, then make an app password (Google Account → Security → App passwords) and put it in `password_file`. Outlook.com, Fastmail, iCloud, and most providers work the same way with their SMTP host and an app password.
- **Encryption is required** whenever a password is sent: `smtp://` must offer STARTTLS (there's no fallback to plain), and `smtps://` is TLS from the first byte. Certificates are checked against the built-in public roots; for a private mail server, give its CA in `tls_ca`.
- `smtp+insecure://host:port` sends without encryption and without a password: only for a local mail catcher such as [Mailpit](https://mailpit.axllent.org) while testing (`docker run -p 8025:8025 -p 1025:1025 axllent/mailpit`, then `url = "smtp+insecure://127.0.0.1:1025"` and open http://127.0.0.1:8025).
- **Where it connects (ADR-255):** the host's name is looked up on the node and the connection goes to the address found, as for the other destinations. Loopback and private addresses work (a mail catcher on the node, a relay on your network); link-local addresses (`169.254.0.0/16`, `fe80::/10`) and the cloud metadata address (`fd00:ec2::254`) are refused, and a test says so. When a host has several addresses they are tried in turn, each for up to 10 seconds, within a 20-second step. A mail server's reply is read up to 2 KiB a line and 100 lines; a reply that isn't an SMTP reply shows as `not an SMTP reply`, without its text. When a server answers with a code that isn't the one expected (for example `550 relay not permitted`), an operator sees up to 200 characters of what it said after the code, so that the reason is not lost.
- The message is plain text: the summary, then the rule, status, subject, node, and time (UTC). The subject starts with `[TelltaleDNS]`, which makes a mail filter easy.
- In Kubernetes, keep the password in a Secret mounted as a file, never in the values or Git.
