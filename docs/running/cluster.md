# Running a cluster

Clusters, failover and upgrading a cluster.

Back to [running.md](../running.md).

## Clusters

Nodes can form a cluster: the first node creates it and holds the cluster's certificate
authority (it's the **primary**); others join with a token and then keep an encrypted,
mutually authenticated link (mTLS over HTTP/2) to it. **The primary's configuration and
blocklists reach every node within seconds.** Failover is manual, or automatic with a third
voter such as a small witness (below), and **every node's
dashboard and query log show the whole cluster**. Changes made in any node's UI or API go to
the primary. DNS never depends on the cluster: a node answers the same whether its peers are
up or not.

**Finding the primary.** A node dials the addresses it joined with and the ones the primary
advertises; if none answers, it attaches to another eligible node, so it still gets the
cluster's state. While it is attached to a node that isn't the primary, it looks for the
primary again every 2 to 30 seconds (jittered, backing off; the first look comes 1 to 2
seconds after the link has said Hello, or, if it hasn't within 10 seconds of the node starting
to connect, 1 to 2 seconds after that) and moves back as soon as it answers, with
`cluster: the primary answers again` in the log (`leaving=` is the link it leaves,
`next=` the address that answered, which it tries first). It never moves to an address
of a node it knows is not the primary. Only the node's own link counts: the primary also opens
links to eligible nodes, and one of those doesn't stop the search. Configuration and blocklist
files always come from the primary (another replica has none to give), over the node's own
link when that's to the primary, else from the primary's addresses directly. That is the node
the version itself names (versions are signed), at the addresses the cluster's registry lists
for it, so it holds right after an election too. Each time the
link comes up the log says where: `cluster: linked to a peer` with its URL and node ID.
A node that is elected, or steps down, while its links stay open (after a drill, a maintenance
handover, or an election without a restart) says so on every link it has, so its peers know at
once. Only a node that can lead counts as primary: one the registry lists as eligible, not a
witness. A node on 0.9.0 or earlier says so only on links that open afterwards; its peers still fetch its
versions from it.
Once it has moved back, the two replicas drop each other from their peer lists within about
18 seconds: a replica keeps a silent peer it has no stream to only if it expects to hear from
it, the primary (the node that said so when its stream opened, or the one named by the last
version the replica applied, which covers a node promoted since) and, under automatic failover,
the other voters. So a link like this one doesn't leave `TelltaleDNSClusterPeerDown` firing. A
replica that is really down is reported by the primary.

This is true of the Prometheus metrics and the peers in `/api/v1/system/info`. The Cluster
page, `/api/v1/health` and the in-app node-down alert also list the nodes the cluster registry
has and this node has no entry for, as down with no link.
On a replica that includes the other replica once it has been forgotten, as it already does for
a replica that never had a stream to it. The link-less row appears after the node you're on has
been up for about a minute and a half.

**One view of the whole cluster.** Open any node's UI and the dashboard, top lists, latency,
groups, query log, and live query stream cover every node:
- The node you're on asks its peers over the cluster link and merges what they send:
  - counts add up;
  - top lists merge their counts and error bounds;
  - latency percentiles are exact: the nodes send their latency histograms, and the merged
    histogram gives the percentiles (a node on an older version sends percentiles, which are
    weighted by its query count instead);
  - query-log rows interleave by time, and each row shows the node that answered it.
- A node that doesn't answer within 2 seconds is left out, and the page says so ("Partial
  results: pi didn't answer"). It never hangs. The API lists those nodes in `missingNodes`.
  A witness (see automatic failover, below) holds no data, so it is never asked and never
  listed.
- Other nodes are asked about a range of time up to a limit: a request for more than 256
  windows of 240 buckets a node (over 17 hours of seconds, 42 days of minutes, or 7 years of
  hours) is answered from this node alone, with the other nodes in `missingNodes`. Every range
  the API documents (15 minutes of seconds, 7 days of minutes, 400 days of hours, and every
  day) is well under it. Reads that ask many nodes about many windows are limited by count as
  well: one read makes at most 4,096 calls (a node and a window of time is one call, so all of
  history by the day is 87 calls a node, and a cluster of 48 nodes, this one and 47 others, can
  ask for it whole; the range gains a window every 240 days, and the number of nodes is 4,096
  divided by the windows, rounded down, plus this node, so it falls by one every one or two
  windows), and all the reads together have at most 32,768 calls running or holding an answer
  their read hasn't taken yet. They are limited in bytes too: the answers the other nodes send to
  one read can be at most 20 MiB, and the answers all reads hold 40 MiB. An answer that would
  pass that is dropped as it arrives, and its node is listed in `missingNodes` as one that didn't
  answer; the rest of the read is kept. On a cluster of 3 or more nodes that happens to the API's
  longest ranges (7 days of minutes or 400 days of hours, about 15 MiB of answers from each other
  node). The dashboard at 48 hours makes two minute reads on each refresh (the summary and the
  chart), each up to 2,881 buckets from every other node; a refresh stays whole while those
  buckets average under about 3.6 KB each as JSON on 3 nodes, 2.4 KB on 4 or 1.8 KB on 5 (a
  4-node home cluster measured 0.5 to 0.9 KB, about 1.8 MiB a read), and comes back partial
  above that. Two viewers refreshing at the same moment share the 40 MiB, so one of them can see
  a partial refresh, which the next poll heals. The limit is there because reading a range takes
  the node that merges it about 7 times the answers' bytes in resident memory (4 to 6 times in
  heap): on a node with no data of its own, one read at 20 MiB took it to about 185 MiB. It
  bounds the other nodes' answers only, not this node's own part of the read and not reads that
  merge at the same moment, so two such reads, or one on a node with a week of its own minutes in
  big buckets, can still pass the 256 MiB the Pi's service may use. A read over the 4,096 is
  answered from this node alone, with the other nodes in `missingNodes`, every time, and so is
  the part of a read over 20 MiB: narrow the `scope`, or ask for a coarser `step` or a shorter
  range. A read that finds too many reads waiting, the call limit spent, or the 40 MiB held is
  answered the same way, and works again a moment later. In Kubernetes, the controller counts
  each resolver pod as a node. A node that refuses cluster reads, for any of these reasons,
  says so in its log as a warning, once a minute at most, and counts them in
  `telltale_federated_refused_total{reason}` (`waits`, `spent`, `ceiling`, `bytes`).
- `scope` on a stats or query-log request narrows it: `cluster` (the default, every node),
  `site:<name>` (the nodes of one site, e.g. `site:k8s`), `node:<name or ID>` (one node, by
  node ID, label, `[node] name`, pod, or site; see [Node names](#node-names)), or `node:local` (the node you're asking). For example
  `GET /api/v1/stats/summary?scope=site:home-pi`. An unknown site or node is a 400;
  `missingNodes` lists only nodes inside the scope that didn't answer.
- The live query stream follows every node too, about half a second behind for other nodes,
  each row naming its node. The rate cap is shared between the nodes. `scope=node:local`
  watches only the node you're on.
- Settings and Explain are always this node's own.
- Nodes answer each other's reads whether or not their own API is on.

**What a node answers, and how much at once.** A node answers the requests its peers send on
their links (reads for the dashboard and query log, configuration writes forwarded to the
primary, shipped query logs, votes) within a bound: each link may have 512 requests being
answered at once, and the node 2,048 over all its links. The most one read sends a node at once
is a request for each window of a range of time (at most 256; 43 for 7 days of minutes), and the
dashboard refresh makes two such reads, so a link's 512 is five refreshes of 7 days of minutes at
once and the node's 2,048 is 23 nodes with a dashboard open on that range at the same moment:
the limit assumes that a cluster has a handful of nodes that serve a UI (a resolver pod serves
none). A request over the bound is answered `this node is busy answering other requests; try
again shortly`, and the dashboard lists that node as one that didn't answer for that read, with
those windows or nodes missing. Every such answer is counted in
`telltale_cluster_rpc_busy_total{lane}` and the log says `cluster: answered <n> request(s) in the
<lane> lane "busy"`, at most once a minute for each lane: a rate above zero for long means the
node is asked for more than it answers at once. The cluster's own upkeep has places of its own
(16 a link, 128 a node: votes and lease renewals, handovers, certificate renewals), and so does a
resolver pod leaving (8 a link, 64 a node; a leave told busy only means the pod shows as down
until `ephemeral_ttl_secs` has passed). The places isolate admission: a node whose reads fill
them still takes a vote or a renewal at once. The election's work also runs on threads of its
own and its frames on a channel of their own on a link, which the link's writer looks at first:
a vote's frame goes out next, after the frame being written, and doesn't wait behind the answers
of reads queued before it. A link whose peer reads nothing still delays everything sent to that peer. A resolver
pod is answered the top domains of the cluster, which its cache warm-up asks for at start, the
device names (every node names a client the same way) and the Kubernetes workload table, and
is refused every other read (the query log, devices, anomalies, configuration entries). A peer
the registry doesn't list is answered none of those three, nor a drill call: a node that has just
joined sees every peer that way until its first version arrives with the cluster's member list,
and its reads show the others as nodes that didn't answer for those seconds.

**Keeping a node's query log on another node (ship mode).** A node with little or
wear-sensitive storage, such as a Pi on an SD card or a pod without a volume, can hand its
query log to another node:
```toml
[telemetry]
mode = "ship"
[telemetry.ship]
# to = "k8s"            # a node ID or site; default: the primary
# buffer_bytes = "64MiB" # kept here while the target is unreachable; the oldest goes first
# interval_secs = 300    # how often the log is closed and sent
```
- The node writes its query log as usual, but keeps at most `buffer_bytes`. At least every
  `interval_secs` it closes the current file and sends it to the target over the cluster
  link. Once the target has checked and stored the whole file, the node deletes its copy.
- The file is closed when `interval_secs` has passed since it opened, whether or not queries
  keep coming (the first query after a quiet spell opens the next file), and the node sends
  it at its next check, which runs every 15 seconds. A pod replaced without its data volume (a
  rollout, for one) loses what its open file held, up to `interval_secs` of rows; a shorter
  interval narrows that. A node that is stopped and started again with its data folder closes the
  file on the way down and sends it after the start.
- The target keeps shipped logs under `<data_dir>/qlog-nodes/<node-id>/`. Its query-log search
  includes them, and each row shows the node it came from.
- Shipped logs expire: about two minutes after start and then hourly, the target removes parts
  older than `retention_days` (also those of a node that is gone for good) and, oldest first
  across all senders, whatever is over `retention_bytes`, which counts them apart from its own
  log (`0`: no byte limit for them). The first sweep after an upgrade can remove a lot and logs
  how much; to keep more, raise `retention_days` or run `telltale backup --include-qlog` first. A
  different part that arrives under a delivered part's name is kept beside it, up to 64 times.
  Keep `interval_secs` at 60 or more.
- A query-log search scoped to one node (`scope=node:<name or ID>`, or `node:local`) reads that
  node's rows wherever they are: its buffer on the node, and what it delivered on the node that
  keeps it (every other node is asked for what the node delivered to it; a node too old to know
  that read is listed in `missingNodes`, and so is every member that isn't connected, since it
  may keep part of that node's log). On the target itself, it reads only the target's own rows,
  not the logs others shipped to it. While the target runs an older version (a rolling upgrade),
  it still answers with the logs shipped to it too; those rows keep the node they came from.
  A search scoped to a site (`scope=site:<name>`) reads the rows of that site's nodes wherever
  they are, in up to two steps (each waits 2 s at most): the nodes answer what they hold, then
  each node that keeps delivered logs answers what that site's nodes delivered to it, and no
  row that nodes of other sites delivered. A member that keeps delivered logs and isn't
  connected is listed in `missingNodes`, in the site or not. A node that has left the cluster
  stays in the site it was in when it last delivered a part, while its logs are kept; its older
  history (before this was noted) is read with `scope=node:<ID>` or with no scope.
- Every row lives in one place at a time: the sender's buffer until it's delivered, then the
  target. So cluster-wide searches don't count a row twice (a row that both copies show in the
  instant a part is delivered is listed once), and recent rows are searchable from the sender
  through the cluster until they're delivered.
- If the target is down, files wait in the buffer and go out when it's back; beyond
  `buffer_bytes` the oldest are dropped. A part over 256 MiB is never sent (logged once); the
  parts behind it still go. Metrics: `telltale_qlog_ship_pending_segments`,
  `telltale_qlog_ship_errors_total`, and on the target `telltale_qlog_received_segments_total`;
  the others of the shipping and sweep are in [monitoring](../running/monitoring.md).
- Dashboard counts go too: every `interval_secs` (at most a minute) the node sends its last
  30 minutes of per-minute counts to the target, which keeps them for 7 days. While the node
  answers, the dashboard uses its own numbers; once it's gone (a Kubernetes resolver pod
  replaced in a rollout), the target's copy keeps its traffic in the cluster's history
  instead of the totals dropping. Ranges past 7 days use what each node kept itself.
- To spare an SD card entirely, put the buffer on a RAM disk: the query log lives in
  `<data_dir>/qlog`.

**What's shared and what stays per node.** The primary shares upstreams, routes, local
records, lists, groups, devices, access rules, rate limits, and special names, including
what was added in its UI or API. Each node keeps its own `[node]`, `[[listen]]`, `[cluster]`,
`[api]`, `[auth]`, `[telemetry]`, and `[cache]` from its own config file. So:
- **Change configuration in any node's UI or API.** On a replica, a change to devices, local
  names, or forwarded domains is passed to the primary:
  - the primary applies it, and it reaches every node within seconds (unless staged rollouts hold it back); a quick rule's end is fixed once, by the primary;
  - the answer you get is the primary's;
  - the primary's audit log shows who made it and where, e.g. `alice via pi`, and the
    replica's audit log shows it too.
  - `If-Match` uses the primary's configuration version, so it works the same on every node.
  - If the primary can't be reached, the change is refused with 503 and nothing changes; DNS
    keeps answering.
  - Config *files* are different: edit the primary's file. The shared sections of a
    replica's own file are ignored once it has synced.
- **Replicas don't download lists.** The primary compiles them, and replicas fetch only the
  parts that changed. A node that takes over as primary downloads them then
  ([lists after a failover](#lists-after-a-failover)).
- **A replica keeps serving what it last received** if the primary is down, including after a
  restart (it starts answering from `<data_dir>/cluster/applied.json` in milliseconds).
- **Every version is signed** by the cluster's key; a replica rejects anything else.
- **Users and tokens are the primary's, everywhere.** Users (passwords, roles, two-factor
  settings, recovery codes) and API and agent tokens are made and changed on the primary, and
  every node takes them within seconds, so you sign in to any node with the same account and a
  token works against any node. Only hashes travel, over the cluster's encrypted channel.
  - On a replica, changing a user, a password, two-factor settings, or a token is refused with
    a pointer to the primary.
  - Sessions stay per node: signing in to a second node is a second sign-in (with SSO, a silent
    redirect).
  - **Removals are carried to every node.** Deleting a user, or revoking a token, applies on all
    of them. Make the account or token again if you want it back. A node is never left without an
    enabled admin: if that would happen, its admin accounts are left as they are and its log says
    so; make an admin on the primary.
  - **A later primary's tokens count for the cluster's accounts.** A node that follows a newer
    primary removes tokens of those accounts that the primary doesn't have, such as one made just
    before a failover that no other node received, or one made on a node before it joined for an
    account of the same name. Make them again on the primary.
  - An emergency primary takes changes to users and tokens, but they aren't sent to other nodes,
    and the next Git-managed primary's users and tokens replace them. Make changes you want
    everywhere once a Git-managed node is back.
  - A removal made on a node that doesn't publish it (an emergency primary, or a primary that
    stopped before another node received it) stays on that node, and is carried to every node if
    that node becomes the primary. To have it everywhere now, make the removal on the current
    primary too. To keep the account instead, delete it and create it again on the current
    primary: the new account is a separate one.
  - Users that exist only on a replica (an admin made before it joined) keep working there. If
    the primary has a user of the same name, the primary's account (and password) takes over on
    every node. If that node becomes the primary, its accounts are shared with every node like
    any others, so delete the ones you don't want shared before you promote it.
  - A promoted replica becomes the place to manage users, with everything it had synced.
- **Acknowledged anomalies are the primary's, everywhere** too ([Acknowledging findings](../running/monitoring.md#acknowledging-findings)):
  any node takes an acknowledgement and passes it to the primary, and every node gets the set
  with the next version.
- **Records for one node only:** `node_only = true` on a `[[record]]` keeps it on the node whose
  file has it. The primary doesn't share it, and a replica keeps it next to the cluster's records.
  An example is a name that should only resolve on the Pi:
  ```toml
  [[record]]
  name = "pi.home.arpa"
  type = "A"
  value = "192.168.3.2"
  node_only = true
  ```
- **Upstreams and routes for one node only:** `node_only = true` works the same way on
  `[[upstream]]`, `[[upstream_group]]`, and `[[route]]`, for a server only some nodes can reach.
  The Helm chart marks its route to CoreDNS this way (`kubernetes.enabled`), so a Pi in the
  same cluster doesn't try to reach `cluster.local` it can't get to. A plugin upstream (`exec://`, `unix://`) meant for one node
  is `node_only = true` too: that is the supported way to run a program on one node without
  `accept_shared_plugins` (ADR-251). Nothing shared may point
  at a node-only entry: a shared group can't list a node-only upstream, and a shared route, a
  client group's `upstreams`, or `upstream_check.reference` can't name a node-only group. If a
  node's own node-only upstream or group has the same name as a shared one, the node's own is
  used.
- **An outbound proxy for one node only:** `[outbound]` (the proxy for the update check, blocklist
  downloads and sinks with `use_proxy`) is shared, so the primary's applies to every node, and a
  node's own is replaced. `node_only = true` under `[outbound]` keeps a node's own, for nodes at
  sites with different proxies (ADR-317):
  ```toml
  [outbound]
  proxy = "http://proxy.site-b.example:3128"   # leave out to connect directly
  node_only = true
  ```
  - Such a node keeps what its file says, whatever the primary sends and also after it is
    promoted. A proxy saved in the web UI doesn't replace it. Its Settings page shows its own,
    read-only, on a replica too.
  - **As primary** (after a failover, or a primary you add the key to), such a node goes on
    sharing the cluster's `[outbound]` as it last held it: the one it last received, or the one
    it published itself before it had the key, whichever is newer. This holds under any config
    authority and survives a restart. It uses its own for its own traffic, so the other nodes
    reach the internet as before. A proxy the cluster has since dropped isn't brought back.
    With a Git source the commit's `[outbound]` is what it shares, so change the cluster's proxy
    there; otherwise it can't be changed while that node is primary (a save is refused): move
    the role to a node without the key first. No page shows what such a node shares; check
    another node's Settings.
  - `keep_cluster_proxy = false` under `[outbound]` (only with `node_only = true`; default `true`)
    turns that off: as primary the node shares no `[outbound]`, so nodes without their own connect
    directly. While it is primary and holds a version with a cluster proxy, its log says so once
    and its health shows `cluster_proxy_not_shared` (degraded). Setting it back to `true` doesn't
    restore a proxy the node has since published without.
  - **Set the key on every node that needs a proxy of its own.** A primary with `node_only` that
    never held a cluster proxy shares none, so a node without its own gets no proxy. To have the
    cluster stop using a proxy, clear it while a node without the key is primary.
  - In a cluster only the primary downloads blocklists, so a replica's own proxy serves its update
    check and its sinks and sign-in providers with `use_proxy` (and list downloads once it is
    primary). **Test it** on a
    list uses the proxy of the node whose UI you're on, while the download runs on the primary with
    the primary's.
  - `telltale self-update` and the cluster's update service take `proxy` from the node's file
    only ([behind a proxy](install-and-operate.md#versions-and-updates)): a node that needs a proxy
    to upgrade has it in its own file, with `node_only = true` so that the running node uses the
    same one.
  - The keys are for node files. In a Git source `node_only` only leaves that `[outbound]` out of
    what the primary reads from it.
  - **Mixed versions:** upgrade a node before you add either key to its file, and take them out
    before you roll that node back: an older version refuses a file with a key it doesn't know,
    and doesn't start with it. The keys are never sent to other nodes. A newer replica with
    `node_only` keeps its own under an older primary. Under a primary that shares no
    `[outbound]`, an older replica gets no proxy and its own is replaced by none: before adding
    `node_only` to the primary's file, give every node that relies on a proxy its own section
    (which means upgrading it first). An older node promoted to primary doesn't have this
    behaviour: it shares what its version of the cluster's settings holds.
- **Leftovers in a replica's file:** if its file still sets shared sections (upstreams, lists,
  records, groups…), the primary's replace them. The node logs a warning naming them (once, and
  again after each change of role), and the Cluster page's **node_settings** check fails until
  they're removed.

**When the primary is gone: promote another node (manual failover).**
- **Who can be promoted:** a node joined with `--eligible` using a token made with
  `telltale cluster token create --eligible` (a plain token brings a plain member). The primary
  shares the cluster's signing key with eligible nodes once they connect, so one of them can
  take over. A node that joined with the Helm chart's bootstrap secret (a resolver pod) is
  always an ephemeral member: it can't be eligible or a witness, whatever its settings say.
  Give eligible nodes `--advertise` URLs, so a returning old primary can be reached and told
  to step down.
- **How:** use **Promote this node…** on the Cluster page (admin, live; it asks for your
  password again, and your authenticator code if you use two-factor sign-in), or stop the node,
  run `telltale cluster promote`, and start it. Through the API, a signed-in session sends
  `password` (and `totp`); an API token with admin scope doesn't need them. It's refused while the primary is up, except
  over an emergency primary: a node that can publish (a Git-managed node, under the `gitops`
  authority) may take over from it while it runs.
- **Moving the role back (failback):** promotion stays refused until the stopped primary has been
  silent for about 15 seconds (three missed heartbeats). Stop the current primary, wait until the
  Cluster page shows it as down, then promote the node you want. The node you stopped steps down
  by itself when it's back, as below. Under automatic failover, use maintenance instead (see
  *Moving the primary back*).
- **What happens:**
  - the node takes a new *epoch* and continues from the last version it applied;
  - so the shared sections of its own config file (upstreams, lists, local names, groups…) aren't
    used, as on a replica: that version has the cluster's. This holds whenever a node that has been
    a replica is the primary again, also when it is elected later (ADR-051). Add, edit, or remove
    entries through the UI or the API, which apply on top of that version (ADR-243). The node logs
    it once per version, and again after each change of role: `this primary carries on from the
    cluster version it applied as a replica`, naming the sections of its file that aren't used;
  - every node follows it;
  - an old primary that comes back steps down by itself when it sees the newer epoch;
  - for changes made in the UI or the API, every change is checked against that inherited version
    plus what the UI stored, and refused with the reason when the result wouldn't apply (such as a
    new device using an address another device already holds). Inherited devices, local names,
    plain forwarded domains, and quick rules can be edited, renamed, or deleted through the UI and
    API via overrides and tombstones in `state.db` (and expired inherited quick rules are swept
    automatically); per-group and per-type `[[route]]` entries remain read-only through
    `/api/v1/forwards`. Entries defined in a standalone node's or first primary's own config files
    remain read-only (`409`), and GitOps-managed clusters remain read-only as before.
- **Changes the old primary made in the meantime aren't applied anywhere.** They're listed under
  **Conflicts** on that node's Cluster page, with the settings they touched, so you can make them
  again on the current primary.
- **Settings a node saved while it was primary are set aside** once it follows a newer primary,
  where they differ from that primary's version: something changed or deleted since then doesn't
  come back when the node is primary again. [Settings set aside](#settings-set-aside).

#### Settings set aside

What you add, change, or delete in the web UI or the API is stored on the node that is primary.
When that node later follows a newer primary's version, it compares what it stored with it:

- **Entries that say the same as the version stay,** and you can edit them again if the node is
  primary later.
- **Entries that differ are set aside:** kept on the node, not in use. The log and the Cluster
  page's events name them (kind and name, no values). List them on that node with
  `telltale cluster set-aside`; `--json` adds their contents, which can include passwords and
  keys. To bring one back, make it again on the current primary.
- **A node's own settings stay:** its listening interfaces, `node_only` upstreams, groups and
  event sinks, and a proxy saved under `[outbound] node_only`.
- **A pin the node made** is removed too, unless the newer primary carries the same pin.
- The same applies to a standalone node that joins a cluster: what was saved in its web UI and
  differs from the cluster's settings is set aside.
- An emergency primary's version counts only if the version it keeps is newer than what this
  node published, so a node doesn't lose changes to a copy of its own.

A node also does this just before it is promoted. If what it stored can't be checked then (the
disk is full, or `state.db` can't be read or written), it isn't promoted, and the message says
what to do. While a follower can't finish it, the version is in use but doesn't count as applied:
the log and the node's sync error say why, and it tries again after 2 seconds, doubling to 5
minutes.

After an upgrade, a node that is a replica does this when it starts. Upgrade every node that can
become primary, replicas first, and check the current primary once for entries that had already
come back.

#### Lists after a failover

A replica has the compiled filter, not the lists it was compiled from. So a node that becomes
primary (promoted by hand, elected, or taking a failover drill's handover) keeps the filter it
took over, on every node, until it has a current copy of every list in that filter:

- **A current copy** is the same content the filter was compiled from, or content this node has
  confirmed with the list's source since it became primary. It asks for them at once, so with
  every source answering this takes as long as the downloads do.
- **A download that is much shorter doesn't count yet:** no rules where the filter has some, or,
  for a list of 1,000 entries or more, a larger share gone than `[filter] max_shrink_percent`.
  It counts once the source has served the same content again (the next scheduled refresh, or
  **Refresh now**), as a list that shrank does at any other time. A node that had an older copy
  of its own may need it served a third time.
- **A mirror's copy doesn't stand in for a much longer or newer list:** one that is that much
  shorter, or was published more than two days before the filter was compiled, doesn't count,
  however often it is confirmed, **Refresh now** included. The list waits for its own address; if
  the mirror's copy is the one you want, set `url` to the mirror's address (then, if it is much
  shorter, it counts once served again, as above).
- **While a source doesn't answer,** the new primary goes on serving the filter it took over, and
  retries as for any failed list. A copy it downloaded the last time it was primary is not used
  in its place. There is no time limit.
- **What waits:** every change that needs a compile. A new or changed list, a newly blocked
  service, other lists' updates, and disabling or removing a list that isn't waited for don't
  reach the filter yet. The answer to such a change (web UI, API, agent plans) carries a warning
  that says so. Quick rules, local records, devices, and which of the compiled lists and services
  a group uses apply at once.
- **What you see,** on the new primary: the health reason `filter_waiting_for_lists`
  (degraded), naming the lists; a log line; and on the Lists page, each list's download error.
  `telltale lists compile` refuses meanwhile.
- **How to get out:** make the source answer, change the list's address to one that answers, or
  disable or remove the list. For a list that really is shorter now, press **Refresh now** on the
  Lists page (twice, if the first press only downloads it). That does nothing for a copy from a
  mirror: set the list's `url` to the mirror's address to use it. Disabling or removing the last list
  that is waited for compiles the filter without it.

A node that follows a primary compiles nothing, `telltale lists compile` included.

**Not covered:**

- A node running an older version doesn't wait: upgrade every node that can become primary.
- A list that no address of its serves any more (moved, or closed by its host) keeps the cluster
  waiting after a failover until you change the address, or disable or remove the list. Check the
  Lists page for failing lists before you need a failover.
- A source that serves the same short content twice is believed. A list under 1,000 entries that
  lost most, but not all, of its rules is taken at once. A mirror's copy of about the same size,
  published no more than two days before the filter was compiled (or with no date), counts as
  current.
- A `path` list counts as the new primary's own file reads, and inline rules as configured.
- Removing a list that is waited for and adding it under another name compiles the filter before
  the new one has downloaded.
- A node that was a replica once and is already primary when it is upgraded may report the wait
  at its first start, until it has confirmed the lists that changed since its last compile.

**Removing a node.** A node that is gone for good stays in the member list as a down node on the
primary and, under automatic failover, on the other voters (any other replica forgets it within
about 18 seconds, as above, unless it was the primary: a primary that is rebuilt under a new node
ID stays listed as down on a replica until that replica restarts): it counts as a voter in
automatic failover and keeps `TelltaleDNSClusterPeerDown` firing there. This
happens when you rebuild a machine and join it again, because it comes back under a new node
ID. The Cluster page lists such a record as a down node (a record that hasn't connected since
the node you're looking at started appears after about a minute and a half). Remove it:
- **How:** **Remove** on the node's row of the Cluster page (admin), `telltale ctl remove-node
  <node-id>`, or `DELETE /api/v1/cluster/nodes/<node-id>`. Use the node ID the Cluster page
  shows, not the site name. Add `--dry-run` (`?dryRun=true`) to see what would happen first. It
  works from any node (a replica sends it to the primary) and under a Git config authority,
  since the member list isn't configuration.
- **A node that is up** is refused unless you add `--force` (`?force=true`; the page asks you to
  confirm). Its connection is closed, and every node refuses it from then on, even though its
  certificate is still valid for up to 90 days. Stop it and clear its cluster directory before
  it joins again with a new token.
- **The primary can't be removed.** Promote another node first.
- **Voters:** a removed node stops voting. Automatic failover needs three voters, so removing
  one of three turns it into manual until another eligible node or a witness joins; the answer
  says so.
- **The cluster key:** an eligible node holds a copy of it. Removing the node stops the cluster
  accepting it, but if the machine is lost or can't be trusted, also run `telltale cluster
  rotate-ca`. For a record whose machine is gone, there is nothing more to do.

**Upgrading a cluster.** Upgrade one node at a time, **replicas first, then the primary**.
DNS keeps answering throughout if your clients have two DNS servers (each node is one).
- Versions one cluster protocol apart work together (N and N−1, either way round), so a
  half-upgraded cluster is fine.
- The Cluster page's **versions** check lists the mix until the last node is upgraded.
- A replica older than its primary keeps working, unless the primary starts using settings
  the older version doesn't know. Then the replica keeps serving its last version, and its
  sync status says to upgrade it.
- `telltale ctl upgrade` does the native nodes in this order for you, and the Helm chart's
  `upgradeHook` runs it before the pods roll: see
  [Upgrading from the cluster](#upgrading-from-the-cluster).

**Certificates renew themselves.** Each node's cluster certificate lasts 90 days, and a node
renews it when fewer than 30 days remain (checked every 6 hours). It keeps its key and node
ID. Nodes holding the cluster key issue their own; others ask the primary over the cluster
link, which signs only for the node asking. A renewal that fails (for example, with the primary
down) is retried every 10 minutes, and shows in the Cluster page's events and in
`telltale_cluster_cert_expiry_timestamp_seconds`. The certificate check on the Cluster page warns
below 14 days, and so does the Helm chart's `TelltaleDNSClusterCertExpiring` alert unless you set
`prometheusRule.certExpiryDays`, which it shares with the listener certificate alert
([short-lived certificates](monitoring.md#short-lived-certificates)).

**Rotating the cluster CA.** The cluster CA lasts 10 years. To replace it (a suspected leak of
a node holding the cluster key, or policy), run on the primary while it runs:
```sh
telltale cluster rotate-ca            # start
telltale cluster rotate-ca --status   # phase, and which members it waits for
```
The primary drives three steps, each only when every member is ready, so no link breaks and
DNS keeps answering:
1. Every node trusts the new CA next to the old one (sent in the signed configuration).
   Eligible nodes also get the new key.
2. The new CA signs. Every node renews its certificate from it within a minute, keeping its
   key and node ID.
3. Every certificate is from the new CA, so the old one is retired and its key is deleted.

A member that's away holds the rotation until it's back; the Cluster page shows the rotation
and whom it waits for. Ephemeral members (resolver pods) don't hold it up. A node that's away
for the whole rotation can't connect afterwards and must join again with a token. Join tokens
made before a rotation pin the old CA, so make new ones afterwards.

Trust moves forward only. Each step comes with a new configuration version, and a node takes
the CAs of a version only if it isn't older than the one it last took them from (a new epoch,
after a failover, counts as newer whatever its number). It keeps that version in
`cluster/ca.version`; a file it can't read counts as none. So a step of an older version sent
again, by a node that was the primary or by any member, can't bring a retired CA back. One rare
case is left. A primary can crash, or fail to save `cluster/published.json`, right after it
publishes a step, and then publish the same version number again with other content. Someone who
kept both can then switch the nodes between the two until the next version.

If the primary's version goes backwards (its data directory put back from an older copy, or
`cluster/published.json` lost or unreadable, for example after its disk filled up and it
restarted), the other nodes take neither trust nor configuration from it until its version
passes theirs, and a rotation waits; DNS keeps answering. Promote another node: a new epoch
beats any version. If no other node can be promoted, stop each of the other nodes, delete its
`cluster/ca.version` and start it again. That is safe (with no mark, the next version is taken),
but configuration still waits until the primary's version passes what each node applied.

Rotation helps when the cluster key may have leaked but hasn't been used. Whoever holds the
current key can sign configuration and rotate trust to a CA of their own, exactly as the
primary does. If that may already have happened (configuration or a rotation you didn't make),
re-create the cluster: `telltale cluster init` on one node, and join the others with new tokens.

**Automatic failover (with a witness or three eligible nodes).** Two nodes can't tell "the
other node is down" from "the link between us is down", so automatic failover needs a third
vote: another eligible node, or a **witness**, a tiny vote-only process that can run on a NAS,
router, or small VM.
```sh
# On the witness host (a config with [node] data_dir and [cluster] listen is enough):
# The token from `telltale cluster token create --witness` on the primary.
telltale cluster join <token> --witness --advertise https://witness.lan:8443 -c witness.toml
telltale cluster witness -c witness.toml      # run it as a service
# On the primary, then restart it:
telltale cluster set-failover auto
```
- **How it decides:** every eligible node and witness is a voter. The primary renews a 15 s
  *lease* with a majority every 5 s, and publishes only while the lease holds. If it disappears,
  the eligible nodes wait for the lease to run out, and one is elected by a majority vote in a
  new epoch, typically within 15–25 s. When two nodes are free to stand at the same moment, the
  one whose node ID sorts first goes first and the other gives way. With three voters that
  means they don't split the vote, short of a lost or badly delayed message, a restart, or a
  disagreement over the epoch; with more voters (two witnesses, say) a split is rarer than it
  used to be but still possible. A split costs one more lease.
- **Never two primaries writing, while the voters' lists agree:** a voter votes once per epoch
  and won't vote for anyone else while the lease it granted runs. A primary that loses its
  majority (for example, cut off by a network split) stops taking changes before anyone else
  can be elected. Proven by a simulator that runs 10,000 random partition, crash, and
  clock-drift schedules on every CI run, with fixed sets of voters; see "Setting it up in
  order", below, for adding voters.
- **A vote survives a power cut.** A voter writes a new vote to disk, and syncs the directory the
  file is in, before it answers it, so a power cut doesn't make it forget the vote it gave. That
  holds on storage that honours sync: not `tmpfs`, an `emptyDir`, or a card that acknowledges
  flushes it hasn't made. A voter that can't store a vote answers none: the log says
  `can't store this node's ballot`, with the step and the directory, at most once a minute.
  While that lasts it answers no new vote, and after a restart no renewal either: with two such
  voters of three the primary loses its lease and stops taking changes, while DNS keeps
  answering.
- **A voter whose vote record can't be read doesn't vote.** If `ballot.json` in the cluster
  directory can't be read (a permission, an I/O error, a directory in its place) or isn't a vote
  record (damaged, cut off, empty), the voter can't tell what it voted before, so it answers no
  vote request (a pre-vote either), and doesn't stand itself after a restart. The log says
  `can't read this node's vote record`, with the file and the error, at most once a minute. It
  votes again by itself once the file reads. Fix the storage; or, only when no election is under
  way, remove the damaged file so the voter starts without a vote on record. DNS, and following
  the primary, are not affected.
- **A node that wins but can't store its role steps down.** The role is written to
  `cluster.json` in the cluster directory. If that write fails (a read-only or failing disk),
  the node isn't the primary: it stops renewing its lease and doesn't stand for election
  again for 30 seconds, then 60, 120 and so on up to 8 minutes while it keeps failing, so
  another eligible node is elected once the lease it was granted has run out (at most 15
  seconds) and the first node doesn't win the cluster back every few seconds. The log says
  `cluster: elected but can't store the new role (<error>): stepping down, and not standing
  again for <n> s`, once for each failure. It votes as before, and DNS is not affected. A node
  that stores its role is the primary and starts the waits over.
- **Clock changes don't matter.** Leases are timed on a clock that never jumps, so a Pi (no
  battery-backed clock) setting its time from NTP after boot, or a machine resuming from sleep,
  can't cut a lease short. A voter that restarts keeps any lease it granted for a full 15 s.
- **DNS never waits for any of this.** Every node keeps answering from its last configuration;
  only configuration changes pause (503) until a primary with a lease exists.
- **Seeing it:** the Cluster page's **Failover** line (voters reachable, the lease, the latest
  vote) and the `failover` check. Metrics: `telltale_cluster_primary`, `telltale_cluster_epoch`,
  `telltale_cluster_failover_auto`, `telltale_cluster_lease_held`.
- **A witness only votes.** What covers the whole cluster (the dashboard and the other views,
  pausing blocking, the cache's table and flushes, drills, simulations, a cluster support
  package) leaves it out, and never lists it as a node that didn't answer, up or down. The
  Cluster page and the node-down alert still show it. The Cluster page shows it as *votes
  only*, never counted as behind or not serving DNS, and the `sync_lag` alert leaves it out; a
  witness that's down still fails the `peers_up` check and raises the node-down alert.
- **Manual promotion is refused while automatic failover runs**; `telltale cluster
  set-failover manual` on the primary switches back. With fewer than three voters, `auto` acts
  as `manual`, and the Cluster page says so.
- **Setting it up in order.** A node takes its list of members from the first configuration
  version it applies, and a voter answers vote requests only from the nodes on its list. A node
  that has joined and applied no version yet has no list, so it grants votes to the node it
  joined through, and to no other node, until a version arrives. That is what lets `auto` be
  set, or the primary be restarted into it, before the others have started: the others can join
  and start before the first version is published. **Add voters one at a time**, and wait
  until the Cluster page shows the new node synced before adding the next: a voter that has just
  joined counts toward the primary's majority before the older members' lists have it. A node
  that joined with an older build needs one version first. **Join voters through the
  primary**: a replica that answers a join lists the new voter in its own list while the
  primary doesn't list it as a voter, so the two disagree on who votes.
- **If the primary never holds a lease.** When the primary shows no lease and changes answer
  503 although the voters are connected, run `telltale cluster set-failover manual` on the
  primary, wait until the voters have applied a version, then set `auto` again. A node that
  refuses a vote request says so in its log, and so does the node that was refused: look for
  `refused a vote request` (each is logged at most once a minute).
- **Under a Git config authority,** an elected node that isn't Git-managed becomes an emergency
  primary: it keeps the cluster coordinated on the last version. While a Git-managed node is
  up, the other nodes leave the election to it (they still vote), so the emergency primary
  exists only while no Git-managed node can be primary. When one is back, it takes the role
  back through the election: it asks the emergency primary to hand over (see *Where
  configuration comes from*, below).

**Configuration from a Git repository.** The cluster can take its shared settings
(upstreams, lists, groups, devices, records…) from one file in a Git repository. The primary
fetches it, checks it, and hands it to every node, so all nodes serve the same commit:
```toml
# On every node that may become primary:
[cluster.git]
repo = "https://github.com/me/homelab"
ref = "main"                              # branch, tag, or commit
path = "telltale/shared.toml"             # the shared settings, in TelltaleDNS's format
# credentials_file = "/etc/telltale/git-token"   # private repositories: a token, or user:password
# poll_secs = 60
# webhook_secret_file = "/etc/telltale/git-hook" # then add a push webhook to /api/v1/hooks/git
# require_signed = true                          # only SSH-signed commits by...
# allowed_signers_file = "/etc/telltale/allowed_signers"   # ...these keys (git's format)
# allow_rewind = false                           # refuse force-pushes and rewinds
```
- **Safe by default:** a commit is used only if its file loads and validates (merged with
  each node's own settings), and it descends from the commit in use. Anything else is
  refused: the cluster stays on the last good commit, and the Cluster page, the event log,
  and the `TelltaleDNSGitCommitRefused` alert say why.
- **Signed commits:** with `require_signed`, only commits SSH-signed by a key in
  `allowed_signers_file` are accepted (`git config gpg.format ssh`; Ed25519 keys).
- **Webhook:** point the repository's push webhook at `https://<node>/api/v1/hooks/git` with
  the secret from `webhook_secret_file`. Changes then apply within seconds, not at the next
  poll.
- **Outages don't matter to DNS:** with the repository unreachable, every node keeps serving
  the last commit (`telltale_cluster_git_failing` and an alert after 15 minutes).
- **What you see:** the Cluster page shows the repository, the commit in use (author,
  message, signer), and each node's commit. `telltale_cluster_config_commit{commit=…}` on
  every node should be the same.
- **Changes go through Git:** with a Git source the cluster is GitOps-managed, so the UI and
  API don't change shared settings (409 `gitops_managed`).
- **Failover:** any eligible node with the same `[cluster.git]` can take over and keep
  following the repository. A node configured with a different repository, ref, or path
  refuses to fetch, since the cluster is pinned to its source.
- No `git` program is needed: TelltaleDNS speaks Git's protocol over HTTPS and fetches only
  that one file.
- **Plain `http://` is for this machine only:** `repo` must be `https://`, except that
  `http://127.0.0.1`, `http://localhost` and `http://[::1]` (each with an optional `:port`, then
  `/` or the end of the URL, and no user information such as `user@`) are accepted for testing.
  A URL such as `http://localhost.example/` or `http://localhost@git.example/` names another
  host, so it needs `https://` and `telltale config check` says so.
- **What one fetch may cost:** a pack is read within a budget: each object up to `max_bytes`
  (at least 1 MiB for the history check and 4 MiB for the commit's own fetch), all of them
  together up to 16 times that, and at most 16,384 objects. A repository that goes past it fails
  the poll with a message that names the budget (on the Cluster page and in the event log, like
  any failed poll), and the cluster stays on the last good commit. Raise `max_bytes` for a
  repository whose files are larger; it can be set up to 64 MiB. With the default of 1 MiB the
  history check's pack may inflate to 16 MiB: a server without partial clone that sends more than
  that for the commits since the one in use (a deep history with large trees) fails the check
  until `max_bytes` is raised or the gap is shorter.
- **The file is a regular file:** `path` must name a file that Git stores with a mode of `100644`
  or `100755` (the two modes Git writes today). A symbolic link, a submodule, or any other entry
  in its place, as the last part of the path or on the way to it, is refused, and the cluster
  stays on the last good commit.
- **Plugin upstreams in the file** (`exec://`, `unix://`, or with `args`) run on the node that fetches it, as they do from its config files. The other nodes run them only when their own file defines the same upstream or their configuration has `[cluster] accept_shared_plugins = true`; otherwise they leave them out and apply the rest (see [Plugin upstreams](encrypted-dns-and-upstreams.md#plugin-upstreams)).

**Where configuration comes from (config authority).**
- **Choosing it:** `telltale cluster init --config-authority gitops` (or `telltale cluster
  set-authority gitops` on the primary, then restart) says the cluster's configuration comes from
  Git.
- **What it changes:**
  - only nodes whose own configuration is Git-managed (`[cluster] config_source = "gitops"`;
    the Helm chart writes it when `configSource: gitops` is set in its values) may then publish it;
  - configuration changes through the API or UI are refused on every node (409
    `gitops_managed`);
  - another node can only be promoted as an *emergency* primary, which keeps the cluster
    coordinated on the last version and publishes nothing new until a Git-managed node is back.
    When one is back, it takes over by itself after a minute (an eligible, Git-managed node
    that sees the emergency primary up), and the emergency primary steps down. With
    `failover = manual` you can also promote it right away from its Cluster page or with
    `telltale cluster promote`.

  The default is `api`: the primary's own file and UI.

- **Taking over with automatic failover.** With `failover = auto` a role can't be set by hand
  (the votes decide, and a promoted node would hold no lease, so it couldn't publish). The
  Git-managed node takes over through the election instead: after seeing the emergency primary
  up for a minute, it asks that node to hand over. The emergency primary stops renewing its
  lease, keeps answering DNS, and the Git-managed node is elected within the usual 15 to 25
  seconds (configuration changes wait for that, DNS doesn't). Nodes that aren't Git-managed
  don't stand in that election. If the Git-managed node can't win (for example it hasn't
  received the cluster key yet), the emergency primary keeps the role after a minute and is
  asked again later; the Cluster page's event list shows `takeover` and `handover` events.
  Only an eligible, Git-managed node that is up can ask.
- **Which failover mode?** With the `gitops` authority only a Git-managed node can publish, so
  `manual` failover is enough for many clusters: replicas keep serving the last version while
  that node is away, and you promote an emergency primary only if you need the cluster
  coordinated for a long outage (certificate renewal waits for a primary). `auto` does that
  without anyone present, and the Git-managed node takes the role back by itself.

Run these as the user telltale runs as (`sudo -u telltale` for native installs,
`docker compose exec telltale` for Compose), then restart telltale.

```sh
# On the first node: create the cluster. List every URL other nodes might use to reach it.
telltale cluster init --name home --advertise https://192.168.3.2:8443 --site home-pi

# Still on the first node: a join token (reusable until it expires; treat it like a password).
telltale cluster token create --ttl 1h              # brings a plain member (follows, can't be promoted)
telltale cluster token create --ttl 1h --eligible   # may bring a node that can be promoted
telltale cluster token list              # the tokens still valid: their IDs and expiry
telltale cluster token revoke 3f9c2a1b7d0e   # stop one early (nodes that joined stay members)

# On the joining node: join, then restart it.
telltale cluster join tt_join_... --site k8s

# On any node: this node's identity.
telltale cluster status
# Settings this node saved as primary that a newer primary replaced (--json for their contents).
telltale cluster set-aside
```

- **The cluster port** is `[cluster] listen` (default `0.0.0.0:8443`). It opens only once the node
  is in a cluster, and never on an ephemeral member (a Helm resolver pod), which only connects
  out. Only the first node's port must be reachable: joining nodes connect out to it, so they
  can sit behind NAT. If you also serve DoH on 8443, change one of them
  (`telltale config check` warns about the clash).
- **Connections on the cluster port:** a new connection has 5 s to send its TLS `ClientHello`
  and 10 s to finish its handshake. Then a connection whose client certificate is a member's (a
  cluster certificate naming a node that wasn't removed) keeps the port's HTTP/2 limits: up to 200
  requests at once, 1 MiB request windows, 16 KiB of request headers. Any other connection, a node
  joining or asking for the CA (it has no certificate yet) or a removed node, gets limits sized
  for a join: 2 requests at once, a 64 KiB request window (128 KiB for the connection), 4 KiB of
  request headers. It has 5 s from the end of its TLS handshake to send its first request, and 10
  s in all, a request body still coming in included: it is then sent GOAWAY and closed, and a
  request whose answer is still being made gets 2 s more. It may make 2 requests: after the
  second it is sent GOAWAY, and at a further request it is closed at once, without that request
  being handled or answered. A join takes one request and well under a second. These are
  constants, not keys.
- **Places on the cluster port:** it holds at most 256 connections whose TLS handshake isn't done
  (32 from one address: an IPv4 address, or an IPv6 /64) and 64 connections without a member
  certificate after theirs (16 from one address). A new connection that finds no room isn't
  turned away: an older one is closed at once to make room. When the new connection's address
  already holds its share, it is that address's oldest; otherwise it is the oldest connection of
  the address that holds the most places (of addresses that hold as many, the oldest of their
  connections). The rule is the same in both pools, whatever a
  connection has sent so far (its `ClientHello`, or a request). A closed connection counts until
  its socket is closed (only when the connections that could make room are all closing already is
  the new one closed instead). A member's connection holds a place only during its
  TLS handshake, so members behind one address (NAT, or a load balancer that hides client
  addresses) share that address's places only for that moment, and established member
  connections are never closed to make room.
- **Trust:** the token carries the fingerprint of the cluster's CA, so a joining node can't be
  tricked into joining another server; the token's secret proves the node may join. Each node
  gets a certificate valid for 90 days.
- **Joins:** the first node accepts at most 30 joins a minute; a node past that is told to try
  again in a minute (`429`). A join's secret is checked before the join counts toward them: a
  join whose secret is neither a join token still valid nor the Helm chart's bootstrap secret is
  refused (`403`) and doesn't count toward the 30. A join with a valid secret takes one of the
  30 places when one is free, also when it's then refused (for example a token that can't bring
  what the node asks to be).
- **State** lives in `<data_dir>/cluster/` (keys are readable only by their owner). Removing
  that directory takes a node out of the cluster.
- **The Cluster page** (and `GET /api/v1/cluster`) answers "is the cluster healthy and
  serving?" on any node. It shows:
  - every node's role and site, whether it's up, its link and round-trip time;
  - each node's configuration version and how far and for how long it's behind;
  - whether each node is serving DNS (ready, queries per second, SERVFAIL share, upstream p90),
    its version, uptime, and certificate expiry;
  - six checks (peers up, primary present, in sync, no sync errors, serving, certificate) with
    what to do when one fails;
  - a timeline of joins, connections, published and applied versions, and failures.

  The cluster's summary stays at the top; the rest is in tabs: **Nodes** (the topology and the
  node table, with Maintenance…), **Health** (checks, conflicts, machines), **Rollouts**
  (staged rollouts and versions), and **Events**. A tab with something wrong says so (failing
  checks and conflicts, a version baking or a pin, failures in the last hour), and a pin shows
  on every tab. The tab is in the address (`#/cluster?tab=health`), so it can be linked. The
  page refreshes every 5 seconds.
- **Metrics:**
  - `telltale_cluster_peers{state}`;
  - per peer: `telltale_cluster_peer_up`, `telltale_cluster_peer_rtt_seconds` and
    `telltale_cluster_peer_config_lag`. The primary lists every node; a replica lists the
    primary, the other voters under automatic failover, and any other node only while a link
    to it is open or it was heard from in the last 15 seconds;
  - this node: `telltale_cluster_config_seq`, `telltale_cluster_behind_seconds`,
    `telltale_cluster_sync_error` and `telltale_cluster_cert_expiry_timestamp_seconds`;
  - the cluster reads this node refused since it started: `telltale_federated_refused_total{reason}`,
    a counter. `waits`: too many reads were already waiting for a slow node; `spent`: the
    32,768 calls all reads may have were in use; `ceiling`: the read asked for too much at once
    (over 4,096 calls, or over 256 windows of time a node); `bytes`: it was sent, but an answer
    was dropped because it would have passed the 20 MiB a read may hold or the 40 MiB all may.
    The nodes it was for are in that read's `missingNodes`. A rate above zero for long means the
    pages show partial results: see "One view of the whole cluster" under [Clusters](#clusters);
  - the requests this node answered busy since it started: `telltale_cluster_rpc_busy_total{lane}`,
    a counter (`reads`: everything but the next two; `control`: votes, lease renewals,
    handovers, certificate renewals; `leave`: a resolver pod leaving), on every node;
  - the joins this node refused since it started: `telltale_cluster_join_refused_total{reason}`,
    a counter, on the node that holds the cluster CA (a join sent to another node is refused
    with "join through the primary" and isn't counted). `secret`: the secret is no join token
    still valid and isn't the bootstrap secret (these don't count toward the 30 joins accepted a
    minute); `limit`: 30 joins were accepted in the last minute; `request`: the rest (too large,
    unreadable, asking for more than its join token allows, or a certificate request that can't
    be signed). The log says the same, at most once a minute for each reason, with how many
    since its last line;
  - the cluster port's connections: `telltale_cluster_port_connections{kind}`, a gauge of those
    open now (`handshake`: its TLS handshake isn't done; `unauthenticated`: without a member
    certificate; `member`), and `telltale_cluster_port_ended_total{reason}`, a counter of those
    the port ended. `handshake`: its TLS handshake didn't finish in time; `unauthenticated_lifetime`:
    a connection without a member certificate reached its time limit (5 s to its first request,
    10 s in all); `request_budget`: such a connection made its 2 requests; `unauthenticated_limit`:
    such a connection, or one whose TLS handshake wasn't done, was closed for lack of room (see
    "Places on the cluster port"). The log says the same, at most once a minute for each reason,
    with how many since its last line.

  The Helm chart's PrometheusRule alerts on a peer down for over a minute, configuration behind
  for over 30 s, failing syncs, and a certificate within `prometheusRule.certExpiryDays` (default 14)
  days of expiry.

### Node names
Every page, API answer, alert, and audit entry calls a node the same way: its
Kubernetes pod name, else the `[node] name` set on it, else its site, else its node ID. Set
`[node] name` (or `TELLTALE_NODE_NAME`) on a node to name it; it takes effect within seconds of a
reload, without a restart. The host name isn't used here. When two nodes would be called the same
(two nodes at the site `default`, say), each carries the first 8 characters of its ID, as in
`default (1a2b3c4d)`. So does a node whose name is another node's pod, `[node] name`, or site, so
that a label always means one node. Wherever a request names a node you can give its ID, label, `[node] name`,
pod, or site; a name or site that more than one node has is refused with the labels to choose from,
and never taken to mean the node you're asking. The primary records each node's name, so a node
that is down keeps it. A node on an earlier version shows the old names (pod, else site, else ID)
and reports no `[node] name` to the others.

### Compare nodes
**Cluster → Compare** puts every node side by side over the same window (1 hour to 30 days), for when "something seems odd with that node":
- One row per measure: queries per second, the SERVFAIL share, the slow share (answers over the latency objective's threshold), the share answered from the cache, the share of upstream exchanges that failed, p50 and p99. Each cell has the window's number and a sparkline; the sparklines of a row share one scale.
- **A node that deviates is outlined**, with one line saying how and since when. With three or more nodes, a node is odd when it sits at least 3 robust standard deviations (from the median and MAD of the *other* nodes, with a floor) away from them and its own 95 % interval leaves their median out. **Since** is when its excess over the others began.
- **With two nodes, a difference is "differs", never odd** (a dashed outline, and the tab doesn't count it): the two 95 % intervals don't overlap by a clear margin, and the worse one is marked, with the same numbers and **since**. Every measure compared here follows who asks, and two nodes rarely see the same clients, so a difference between two nodes says more about their clients than about either node. "Two" counts the nodes with answers for that measure in the window: a third node that answered nothing doesn't make it a comparison of three. With three or more nodes, findings are as above, also when clients pick their own resolver: that remains a limit of the comparison.
- **A grey note** says when a node only looks worse: the same number of failures as the others on a much smaller base, such as a Pi with a tenth of the traffic.
- **Nodes only look alike when clients are split evenly between them**, which a resolver can't control: a different mix of clients (a test page, one busy app) changes a node's shares while nothing is wrong with it.
- **Each finding links to the query log** for that node and window (from when it started, else the window's start), with the answers behind it: SERVFAIL answers, answers slower than the latency objective's threshold, answers forwarded to an upstream (for the from-cache share), and, for p50 or p99, answers slower than the lower of the two values (the node's, and the other node's or, with three or more nodes, the others' median). The log filters whole milliseconds, so a p50 or p99 under 1 ms links to the answers of 1 ms and slower, and its link says so. The link for upstream failures is approximate: the share counts exchanges with upstreams, and the log counts answers (`servfail` and `stale` ones). The log shows the node as **Only node …** and the end as **Until …**, each with a × to remove it; for a node in ship mode it includes what the node already delivered to another node. A link whose node the cluster doesn't have now (a pod that was replaced, a node that was removed) shows every node, and says so. For SERVFAIL and slow answers, **Who is behind it?** reads that node's clients and names from the error budget's attribution (Analyze → Budget) for the window, when you ask; it says when the node's lists cover only part of the window.
- **Table** shows the same numbers with their 95 % intervals, such as `0.04 % (0.02–0.06 %)`: a wide interval means few answers. **Open in dashboard** opens the dashboard for that node alone. On a phone, pick one measure at a time.
- The tab says **1 odd** from any tab of the Cluster page, in plain colours. It's a lens, not an alarm: it doesn't change the health icon or alert. Nodes that don't answer are listed and the rest compared; one node alone has nothing to compare.
- `GET /api/v1/cluster/compare?from=-24h` and the MCP tool `compare_nodes` return the numbers and the findings. Grafana's **Nodes** row has the SERVFAIL and slow shares by node and a table that highlights a node with little traffic.

## Upgrading from the cluster
A cluster whose nodes run outside Kubernetes (installed with `install.sh`) can upgrade them for
you, one at a time, in the order a cluster needs: **replicas first, the primary last**, each back
on the new version, ready, and in sync before the next one starts. With the Helm chart's
`upgradeHook`, bumping the chart (or merging the Renovate pull request in a GitOps repository)
upgrades the native nodes first and the pods after them. It is off by default on both sides;
treat it as experimental until you have watched it upgrade (and roll back) a node of yours.

**How it works.** The node's service runs as the `telltale` user in a sandbox and can't replace
its own binary, so it doesn't: asked for a version, it writes
`/var/lib/telltale/update/request.json` (in the config's `[node] data_dir`) and nothing else. A
second, root unit installed next to it, `telltale-update.path`, sees the file and starts
`telltale-update.service`, which runs `telltale self-update --request …`. Of the data directory
it may write only that `update/` folder:
1. it reads the request (a small regular file written by `telltale`, opened without following a
   link or waiting on it) and removes it;
2. it refuses anything but a release or edge build **newer** than the one installed and on the
   node's **channel** (below), a request more than an hour old, and a version whose new build
   was installed on this node and didn't come up in the last 24 hours (a run that failed in the
   downloads doesn't count);
3. it checks that the binary sits where only root can write (owned by root, and neither it nor
   any folder above it writable by a group or others), and that the health check's address in
   its unit is one of this host's;
4. it downloads the version, checks the release signature and the checksum (the release's
   signed `releases.json` must be of the version's channel, name that version and list the same
   checksum), test-runs it, and swaps it in, keeping the old binary as `telltale.old`. All the
   downloads together get eight minutes; past that nothing is installed;
5. it restarts the node (`systemctl restart`, waited for a minute; if that command is slow or
   fails, the restart goes on in systemd and the health check decides) and waits up to **two
   minutes** for it to answer ready twice in a row (`/readyz?startup=1`) at the address
   `install.sh` wrote into its unit (below). If it doesn't, it puts `telltale.old` back and
   restarts once more: `rolled_back`;
6. it records the outcome in `/var/lib/telltale-update/result.json`: `installing`, `updated` (with
   how its health was checked), `up_to_date`, `rolled_back` (with why), `unavailable` (an edge
   build no longer served), `failed`, or `refused`, with the error. `journalctl -u
   telltale-update` has its lines. Who asked (`by`) is the node's word for it: the update service
   can't check it, and says so.

So what anyone who can write that file can do is have the node restarted on a newer signed build
of its channel. The whole run (at most about 15 minutes) fits in the unit's 16-minute limit with room to spare,
so systemd never stops it between the install and the check.

**The channel.** `install.sh` writes the node's update channel into its unit and the update
service's: `edge` when you install with `--edge`, otherwise the channel of the version it
installed (it prints which). A node on the **stable** channel takes only releases; a node on the
**edge** channel takes edge builds and newer releases, and stays on edge after a release (the next
edge build is still taken). The cluster never moves a node to the edge channel or backwards: to go
back, run `sudo telltale self-update --to <version> --restart` on the node; to move a node to
edge builds, run `sudo telltale self-update --channel edge --restart`, then
`sudo sh install.sh --edge --cluster-updates`. Without `--edge`, `install.sh` installs the newest
**release** and sets the stable channel, so on an edge node always give it `--edge`.

**Behind a proxy.** The update service downloads through `[outbound] proxy` of the node's own
configuration file, and uses no proxy saved in the web UI or sent by the primary (it reads neither
the database nor the cluster's settings). On a node that reaches the internet only through a proxy,
put the key in its file, with `node_only = true`, before you ask the cluster to upgrade it; the
details, and how the first upgrade goes, are under
[behind a proxy](install-and-operate.md#versions-and-updates).

**The health check's address.** `install.sh` writes it into the update service's unit
(`TELLTALE_UPDATE_HEALTH_URL`) from the config's `[api]`: the `listen` address and port, with a
wildcard (`0.0.0.0`, `[::]`) asked at loopback. The request never names one. Two things make every
update roll back, so `install.sh --cluster-updates` checks the address answers before it turns
the feature on: an `[access] allowed_networks` that leaves out this host's own address (loopback
for a wildcard listen), and an API that isn't up. With the API off (`[api] enabled = false`) there
is nothing to check, so updates from the cluster aren't available: `install.sh --cluster-updates`
refuses, and the update service installs nothing (`refused: no health check configured`). A node that takes longer than two minutes to come up (very large lists on an SD card) is
rolled back; upgrade such a node by hand.

**`rolled_back` is an incident.** It means the new build didn't answer ready in time, so the
previous one was put back. That can be the build, but it can also be the node's side: the node's
own process answers the check, and any local user can occupy the port first. `ctl upgrade` stops
at it; look at the node (`journalctl -u telltale -u telltale-update`) before you ask again. The
node refuses the same version for 24 hours from that run (`update_failed_recently`; `GET` shows
it as `held`, with until when), and says which run, when, and what failed; `sudo telltale
self-update --to <version> --restart` by hand isn't held back. A run that failed before anything
was installed (a network error, the eight-minute download limit, a signature or checksum, an edge
build moved on) holds nothing back: the next request tries again.

**Turning it on.** The update service is installed and **off**. On each native node:
```sh
sudo sh install.sh --cluster-updates          # on an edge node: sudo sh install.sh --edge --cluster-updates
```
It writes the units for the node's data directory, channel and API address, and turns them on
once the node answers at that address (it prints the address it tried). It refuses, and on an
existing install changes nothing, when the binary's folder isn't root's alone (a `TELLTALE_PREFIX`
others can write; older Debian and Raspberry Pi OS images have `/usr/local` as `root:staff 2775`:
check `stat -c '%U:%G %a' /usr/local /usr/local/bin`, and fix it with `sudo chmod g-w /usr/local
/usr/local/bin`), the data directory is under `/home` or `/root` or in a folder that isn't
root's, or the API is off. On a node that runs an edge build it also refuses unless you say which
channel: `--edge` to stay on edge builds, or `--stable` to move to releases (without either, a
re-run would install the newest release, an older version). A node installed before this feature needs one upgrade by hand first, on its own channel
(`sudo telltale self-update --restart`, with `--channel edge` on an edge node), then
`install.sh` as above. (`sudo systemctl enable --now telltale-update.path` also turns it on, but
skips the check.)

**Upgrading.** From anywhere with an admin's token (or an agent token with `analytics:read` and
`cluster:upgrade`):
```sh
telltale ctl --url https://dns.example.com upgrade --to 0.8.0 --dry-run   # the order, nothing asked
telltale ctl --url https://dns.example.com upgrade --to 0.8.0
```
- It reads the Cluster page's view and leaves alone Kubernetes pods (the chart's), witnesses
  (they only vote: upgrade them by hand), containers (pull the new image), and nodes already on the
  version or newer.
- Before it asks any node it reads each one's update state. A node that is up but can't take the
  request (its update service off, a request waiting or an update running, on the stable channel
  while you ask for an edge build, or refusing the version for a day after a rollback) stops it
  there, with nothing asked and every such node named, with why and how to fix it. A node that is
  down stops it too; `--skip-down` leaves out nodes that are down, and only those.
- Then it asks each node in turn and waits (`--timeout`, 15 minutes each by default: at least the update service's longest run) until the
  node's update service has recorded `updated` for that request **and** the node is back on the
  version, ready and in sync. A node that fails, is rolled back, or refuses stops it: the nodes
  after it keep their version, and the error is the node's own. One node: `--node dns-02`.
- Each request says why, for the audit log (`X-Telltale-Reason`; `--reason`, default
  `telltale ctl upgrade --to <version>`): an agent token must.
- The same call for one node is `POST /api/v1/nodes/{id}/update {"to": "0.8.0"}` (admin;
  `?dryRun=true` checks without asking), and `GET` on the same path shows the node's version,
  channel, whether its update service is on, a request it hasn't picked up yet, and the latest
  outcome. One request at a time per node: another gets `update_in_progress` until the first is
  done. The problems a node answers with: `update_unsupported` (a container, a pod, or a local
  build), `update_not_enabled`, `update_invalid`, `update_downgrade`, `update_channel`,
  `update_in_progress`, `update_failed_recently`.
- **No maintenance window.** The node restarts without one, so a `node_down` alert can fire for
  the few seconds it takes; put the node in maintenance first if that matters to you.

**Edge builds.** An edge build can be installed only while it is the newest on the edge channel:
edge binaries are replaced on every build. If a newer one was published since, the node records
`unavailable` ("the edge channel now serves …"): ask for that one, or wait for the release.
`--skip-unavailable` leaves such a node on its version, with a loud line, and goes on (the order is
then lost for that node in that run).

**With the Helm chart.** When the controller runs in Kubernetes and the other nodes don't, turn
on the chart's hook: a Job that runs before the pods roll (`helm.sh/hook: pre-upgrade`, a
PreSync hook in Argo CD), from the **new** image, with `telltale ctl upgrade --to-self`:
```yaml
image:
  tag: sha-1a2b3c4             # pin the build (the default tag, edge, can run an older cached image)
upgradeHook:
  enabled: true
  tokenSecret:
    name: telltale-upgrade   # key `token`: an agent token with analytics:read and cluster:upgrade
  whenUnavailable: fail      # or skip (see below)
```
- It upgrades every native node to the image's version and waits for each; only then does Helm
  (or Argo CD) roll the pods. A node that fails fails the hook, and the pods keep their version.
  The Job stays after a run (until the next one replaces it), so its log can be read: `kubectl
  logs job/<release>-telltale-upgrade`.
- **The image.** `--to-self` upgrades the nodes to the version of the image the hook runs. Pin
  `image.tag` to a build (`sha-…`, or a version): with the chart's default tag (`edge`) and
  `IfNotPresent`, a node can run an older cached `:edge` image.
- **The token.** Make it in Settings → API tokens (**Kind: chosen permissions (an agent token)**) as
  an admin, with the permissions `analytics:read` and `cluster:upgrade`. `cluster:upgrade` reaches only the update route;
  `analytics:read` reads every analytics route too. The hook reads the cluster on every sync, so a
  token that expires, is revoked, or stops working (`[agents] enabled = false`) fails **every**
  sync from then on, a values-only `helm upgrade` too: make it without an expiry for this narrow
  scope, or set yourself a reminder to rotate it (a new token in the Secret, then revoke the old
  one). A missing Secret fails the hook at once ("set TELLTALE_TOKEN"). An OAuth sign-in for MCP
  never gets `cluster:upgrade`.
- **https.** The hook asks the release's API Service over plain HTTP inside the cluster; when the
  API serves TLS (`[api] tls`), set `upgradeHook.url` to its `https://` address, and with a
  self-signed certificate put the certificate in a Secret and name it in `upgradeHook.caSecret`
  (`name`, and `key`, default `ca.crt`): without it the hook can't trust the API and fails.
- **Timeouts.** Helm waits for a hook only `--timeout` (5 minutes by default), while the hook allows
  15 minutes per node and 45 in all (`activeDeadlineSeconds: 2700`: two native nodes, the pre-flight and the pod's start; raise it for more): run `helm upgrade --timeout 45m` (or more), and give Argo CD's sync at least as long.
- A NetworkPolicy that limits the API (`networkPolicy.apiFrom`) gets a rule that lets the hook in
  (only while the hook is on).
- **The hook's pod is never an endpoint of a Service.** Its `app.kubernetes.io/name` is
  `<name>-upgrade-hook` (`telltale-upgrade-hook` by default), not the chart's own name; with the
  release (`app.kubernetes.io/instance`), `app.kubernetes.io/component: upgrade-hook` and
  `app.kubernetes.io/managed-by`, that matches no Service of the chart. Charts 0.8.0 to 0.9.0, and
  edge charts built before this fix, gave it the chart's own name: in `mode: scaled` it was then a
  ready endpoint of the DNS Service while it ran, without any of that Service's ports, and with
  `externalTrafficPolicy: Local` a load balancer can announce the DNS address from the hook pod's
  node, which drops DNS and the cluster port (`alsoServe.cluster`) at that address until the hook
  ends (GitHub issue #128). With one of those charts, running `telltale ctl upgrade --to <version>`
  before the sync only shortens that window: the hook then finds nothing to do and ends in seconds.
  To avoid it, keep the hook on the controller's node with a `nodeSelector` that matches that one
  node (for example `kubernetes.io/hostname`): it pins the controller to that node too.
- **A native primary whose replicas are the chart's pods:** the hook upgrades native nodes first,
  so it would upgrade that primary before its pod replicas. In that shape, run `telltale ctl
  upgrade` by hand instead of the hook.

**With Argo CD (GitOps).** Argo CD runs the hook as a PreSync hook on every sync:
- **Pinned to a release:** the first sync after the bump upgrades each native node behind it,
  then rolls the pods. Every later sync finds the nodes on it and asks nothing (no request, no
  download). A node on the edge channel stays on it and takes the next edge pin.
- **Pinned to an edge build:** the same while it is the newest edge build. Once main has
  published a newer one, a native node still behind the pin can't fetch it: with
  `whenUnavailable: fail` (the default) the sync stays blocked until you pin the newest edge
  build or a release; with `skip` that node stays on its version (the hook says so loudly) and the
  pods roll. Nodes already on the pin or newer are never asked, so a pin that has gone stale
  blocks only while a node is behind it. Pin a release, or set `skip`, if you don't want a sync
  to wait on that. A node on the stable channel stops the sync at an edge pin (said in full).
- **The first install:** there is no cluster yet to make the token in. Keep the hook off until
  the token exists, or create the Secret with a placeholder value: PreSync runs before anything of
  the app exists, so nothing answers (the API Service's name doesn't resolve, or nothing listens)
  and the hook succeeds and says so. Only that is skipped: a timeout, a TLS failure, packets a
  policy drops, or a refused token fail the hook. The real Secret must exist before the first
  sync that needs it (a PreSync hook runs before the app's own resources): create it outside the
  app, or with an ExternalSecret or SealedSecret that is applied before it (an earlier sync wave
  of another app, or a PreSync resource with a lower `argocd.argoproj.io/hook-weight`).
- **The controller up but not ready:** on some CNIs (Cilium) a Service with no ready endpoints
  drops the connection instead of refusing it, so the hook fails (it doesn't skip) and the sync
  waits until the controller answers. That is intended. With the hook on and the controller
  dead, turn the hook off in the chart to roll the fix.
- **A node down:** the hook fails before asking any node (the pods keep their version) unless
  `skipDown: true`. For the first 90 seconds after the node that answers starts, a native node
  that hasn't connected since isn't listed at all, so a hook run then can pass without it.
- **A node rolled back:** every sync stops at it for 24 hours from that run (the node refuses that
  version, and says until when) unless the pin moves on. A run that failed in the downloads (a
  GitHub or DNS outage) holds nothing: the next sync tries again. Look at the node; upgrade it by hand when it is fixed.

**A known limit.** If `systemctl` itself fails without restarting anything (its binary missing,
or a refusal on the system bus), the old process is still running and passes the health check,
so the run is recorded `updated` while the old build runs; the new binary is installed, so the
next request for that version answers `up_to_date`. `journalctl -u telltale-update` shows the
restart command's error, and `telltale --version` against `GET …/update`'s version tells. Run
`sudo systemctl restart telltale` on the node to start the new build. (Comparing the node's
process before and after the restart is the planned follow-up.)

**What it doesn't do.** It doesn't upgrade containers or Compose installs (pull the new image),
it doesn't choose a version for you (that's your chart bump, or `--to`), it never downgrades or
moves a node to edge builds, and it doesn't put the node in maintenance.
