# How queries are answered

The path of a query, special names, who can query, the cache and what clients get when a query fails.

Back to [running.md](../running.md).

## How a query is answered
```mermaid
flowchart LR
  Q[query] --> P{parse}
  P -- malformed --> E[FORMERR / NOTIMP / BADVERS]
  P --> C{cache}
  C -- fresh hit --> A[answer, TTLs counted down]
  C -- miss / expired --> U[upstream group]
  U -- answer --> S[cache + answer]
  U -- slow or failing, have stale data --> ST[stale answer + EDE 3]
  U -- all failed --> SF[SERVFAIL + EDE 22]
```
- **Cache:** answers are cached for their TTL (clamped by `[cache] min_ttl`/`max_ttl`). Negative answers are cached when the upstream includes an SOA. SERVFAIL is cached for 5 seconds, and never served stale afterwards: an expired failure is asked again. Hot entries are refreshed in the background just before they expire.
- **Upstreams:** if an upstream is slow, the next one is tried *in parallel* rather than after a timeout, and the first good answer wins. The last healthy upstream left to try (the only one, in a group of one) may wait for its answer for the rest of the query's 2 s (not just `timeout_ms`, 400 ms by default), so a name the upstream has to look up itself (often several hundred milliseconds) isn't cut short and answered SERVFAIL. With `strategy = "parallel"`, each healthy upstream in the race (`parallel_fanout`, 2 by default) may wait the same way, so the faster one's answer isn't thrown away. The price: one of them that stops answering is benched only after three of those waits, one after another, instead of almost at once (attempts that run at the same time count once: about 6 s under a slow steady stream for a group of one or a `parallel` race, about 1.2 s for one of several that others can take over from, and the first three queries when they come one after another; a faster stream, once ten of its attempts have ended, benches it through the "more than half" rule after about 2 s, or about 0.4 s for one of several), and until then a client whose other upstream answered SERVFAIL waits for it, up to the same 2 s (then up to its `timeout_ms`). An upstream that never answers costs each query up to those 2 s until three timeouts one after another bench it (every query started in those windows waits the full 2 s), and then up to its `timeout_ms` for each query for as long as it still doesn't answer. Attempts still running when the client gets its answer finish in the background, each within its own timeout, so that their failures are counted: how many are in flight depends on the cache-miss rate and the 2 s budget. An upstream that fails 3 times in a row that its own answers don't explain (or more than half the time) is benched for 10 seconds, doubling up to 5 minutes, then probed again by the node's own health check, within a quarter of a second of the time running out whether or not queries reach it (a query is the trial only if that check hasn't started within 3 seconds, or if the check was answered with a refusal: see "When an upstream is benched" below). A SERVFAIL, a REFUSED or any other error code from the upstream (FORMERR, NOTIMP, ...), and a `recursive://` upstream's lookup that fails for the name's own sake, count toward "more than half the time" but not toward "3 in a row", so a client retrying one broken domain can't bench a healthy upstream, forwarder or recursive. A recursive upstream counts as down only when nothing replied at all during the lookup: a lookup that fails after at least one server replied (the servers for a name answered without one of them answering usefully, which is a lame delegation: an error code, a referral that points back up, an empty answer that isn't authoritative; the servers of the name's zone don't reply after the root and its parent did; a delegation has no server address; a loop or a chain of referrals or aliases that is too long; or the lookup's own time, the attempt's, ran out after a server had replied) counts like a forwarder's SERVFAIL. A lookup that begins at a zone cut the resolver learned earlier (nearly every lookup, on a resolver that has run for a while) reserves up to 250 ms, a tenth of its time, at the end of its time for one more question: if the cut's servers say nothing, nothing has replied yet, so it asks the cut's parent once, when it ends or in that reserved time, and a reply there counts as a reply. A lookup that would have finished in that last tenth is stopped, and its attempt fails; clients see no other change. A recursive upstream in whose lookup nothing replied (timeouts, a network that reaches neither the root nor anything below it, a cut's parent that is silent too or too slow to answer in the time left) still counts a failure toward the three, as a forwarder's timeout does. A name an upstream takes longer than the 2 s to answer does count as a timeout, but only while the upstream answers nothing else in that time: a timeout during which it answered another query doesn't count toward the three, and attempts that ran at the same time count once. Three of them one after another, with no answer from it in any of the three windows (one lookup that is retried window after window, on a node nothing else uses), bench even a healthy upstream for 10 seconds, and while it's benched, names it takes longer than its `timeout_ms` to look up get SERVFAIL until it's probed successfully. The converse holds too: an upstream that times out on up to half of what it is asked and answers the rest is never benched by these rules (the "more than half" rule needs more than half), and a burst of fewer than ten timeouts that ended together, followed by silence, counts as one: the upstream is benched on the third window of later traffic, or after a minute or two through its health checks, when nothing else uses it. Ten or more that ended together are more than half of a fresh window and bench it through the "more than half" rule, as before. (Before 0.8.0 every attempt was cut at the shortest of `timeout_ms`, 3 × the upstream's usual time + 50 ms, and 1 s, often about 70 ms, so slower names counted the same way.) Identical concurrent questions share one upstream request.
- **When a shared request gets no answer,** every question waiting on it gets what a failure gets (a stale answer where one may be served, otherwise SERVFAIL). If one of them still has at least 100 ms left (its 2 s plus the 100 ms a client waits beyond it, counted from when it arrived), the request is tried once more within that time, and a question that arrives meanwhile gets that try's outcome. A request is never tried a third time.
- **Serve-stale:** if upstreams don't answer within 1.8 s (`[cache] stale_answer_client_timeout_ms`) and an expired answer is still in the cache (up to a day old by default), it's served with TTL 30 and Extended DNS Error 3 ("Stale Answer"), while the refresh continues in the background.
- **Answering recently expired names at once:** devices keep answers themselves, so most repeat questions reach the resolver just after the answer expired, and a plain cache misses them. With `stale_answer_client_timeout_ms = 0` an expired answer is given at once (TTL 30, EDE 3) while it's refreshed in the background, the way Pi-hole's cache optimizer works by default. `stale_max_age` bounds how old it may be (an hour matches Pi-hole), and `min_ttl` keeps short-lived answers a little longer (Technitium's default is 10 s):
  ```toml
  [cache]
  min_ttl = 10
  stale_answer_client_timeout_ms = 0   # answer an expired name at once, refresh it in the background
  stale_max_age = 3600
  ```
  These answers have the status `refreshed`, so `stale` keeps meaning "upstreams failed or were slow" (or the resolver was too busy to start the refresh). They cost about as much as a fresh cache hit. The trade-off is that a name whose address changed within the hour is answered once with the old address (for 30 s) while the new one is fetched. `[cache]` is per node: set it on every node of a cluster.
- **What the dashboard counts:** the **Cache hits** tile is every answer given from the cache: fresh, `refreshed`, or `stale`, out of the answers that weren't blocked or local. In the Advanced view its second line splits it ("41% fresh · 22% refreshed") and the status chart shows `refreshed` on its own. The Cache page's "Answered from the cache" is the same number per node, with the fresh share beside it. Prometheus counts a refreshed or stale answer as a cache miss plus one `telltale_cache_stale_served_total`; the Grafana dashboard's **Answered from cache** panel shows both lines.
- **Privacy:** queries to upstreams carry a fresh random ID and source port, and none of the client's EDNS options (no client subnet, cookies, or MAC addresses are forwarded).
- **Loop protection:** outbound queries carry a random per-process tag. If one comes back to us (an upstream that forwards to TelltaleDNS), it's dropped and an error is logged instead of looping forever. An upstream that drops queries carrying it can go without it: see [Forwarding loops](encrypted-dns-and-upstreams.md#forwarding-loops).

## Special names
Handled before anything else (each can be turned off under `[special]`):

| Name | Answer | Why |
|---|---|---|
| `localhost`, `*.localhost` | 127.0.0.1 / ::1 | RFC 6761 |
| `*.invalid` | NXDOMAIN | RFC 6761 |
| `use-application-dns.net` | NXDOMAIN | stops Firefox from silently switching to its own DoH (`block_firefox_canary`) |
| CHAOS class (`version.bind`, …) | REFUSED | no fingerprinting (`refuse_chaos`) |
| reverse lookups for private IPs | NXDOMAIN | your LAN layout stays off public resolvers unless a local record or a `[[route]]` covers it; a group's own `upstreams` doesn't (`private_ptr_nxdomain`) |
| `resolver.arpa`, `_dns.resolver.arpa`, … | NOERROR, no records | encrypted-DNS discovery (RFC 9462): answered here, never forwarded, unless a local record or a `[[route]]` for `resolver.arpa` or a name below it covers it (`resolver_arpa`) |

`.local` names are passed through unchanged (many Active Directory domains use them; route them with `[[route]]`).

Reverse lookups of private addresses (`20.1.168.192.in-addr.arpa`: the ranges `10/8`, `172.16/12`, `192.168/16`, `100.64/10`, `169.254/16`, `127/8`, `0/8`, `fc00::/7`, `fe80::/10` and `::1`) describe your network, so they don't leave it unless you say where they go. Local records and zones answer first. Any `[[route]]` that matches one forwards it: a route for your reverse zone (see [Routing](encrypted-dns-and-upstreams.md#routing-conditional-forwarding)), for `arpa` or `.`, or a `match_group` or `match_qtype` route. A group's own `upstreams` ([Upstream servers per group](devices-and-groups.md#upstream-servers-per-group)) doesn't: the group's devices get NXDOMAIN for them, as every other device does, while their other names go to the group's servers.
- **If a group's upstream servers know these names** (your router, an office resolver), add a route for that group. This one sends every PTR question of the group's devices to its upstream group, as releases before 0.9.0 did, for a device in that group only: a device that is also in a higher-priority group with its own upstreams follows this route for its PTR questions too (before, they went to that group's servers).
  ```toml
  [[route]]
  match_group = ["Office"]       # the group
  match_qtype = ["PTR"]
  upstream_group = "office"      # the group's `upstreams`
  ```
  To send only your reverse zone there, use `match_suffix = ["168.192.in-addr.arpa"]` with the same `match_group` instead of `match_qtype`; that also covers the zone's other record types. With `[dnssec] mode = "validate"`, use that reverse-zone route and add `dnssec_nta = true` (or list the zone under `[dnssec] negative_trust_anchors`): a route without `match_suffix` can't carry a trust anchor, so your resolver's answers for these names are validated, and can fail.
- **In the web UI,** **Send a domain to another server** with your reverse zone (`168.192.in-addr.arpa`) and these servers does the same for every device, not only the group's (it sets the trust anchor too).
- **`telltale config check`** warns about a group whose upstream servers are all at private addresses (given by address, not by name; loopback isn't counted) and that no route sends these lookups for. It names the route above and the web UI's way, and with `validate` the trust anchor.
- **During a rolling upgrade** to 0.9.0, nodes on an earlier version still send these lookups to the group's upstream servers, and upgraded nodes answer them here, so a device can get different answers from different nodes until every node runs 0.9.0. A route like the one above gives the same answer on both.
- **`[special] private_ptr_nxdomain = false`** turns the rule off: every reverse lookup goes where the routes send it, a group's own `upstreams` included.

`_dns.resolver.arpa` is the name a device asks to find an encrypted resolver (DDR). RFC 9462 says a resolver answers it itself, so TelltaleDNS doesn't pass it to your upstreams: their own answer, about their own encrypted endpoints, can't be validated (`[dnssec] mode = "validate"` would answer SERVFAIL). The answer says there's no encrypted endpoint to discover, and the device keeps asking TelltaleDNS as before. TelltaleDNS doesn't advertise encrypted endpoints of its own there yet.
- **To forward it anyway** (to your own DDR responder, say), add a `[[route]]` whose `match_suffix` is `resolver.arpa` (or `_dns.resolver.arpa`). Add `match_group` to forward it only for that group's devices. No other route forwards it: a route for `arpa` (every reverse lookup to your router, say) or for `.`, a group's own `upstreams`, and a `match_group` or `match_qtype` route without a suffix send their devices' other names to their upstream group, and `_dns.resolver.arpa` is still answered here, so your router's or its provider's discovery record doesn't reach your devices.
- **`[special] resolver_arpa`** (default `true`) turns this off: the name is forwarded again. It's shared by the cluster and applies without a restart. Don't write the key into a node's own file, `true` or `false`, until every node is upgraded: an older build refuses any `[special]` key it doesn't know, so it won't start with `resolver_arpa` in its file, and an older replica refuses a shared configuration that has it (`shared configuration: unknown field …`; it keeps serving the last one it had). What the primary shares has the key only when it's `false`, so at the default older nodes aren't affected.

## Who can query, and how often
```toml
[access]
# Default: private ranges, CGNAT/Tailscale (100.64/10), link-local, loopback. Everyone else: REFUSED.
allowed_networks = ["192.168.0.0/16", "fd00::/8", "127.0.0.0/8"]

[ratelimit]
queries = 1000          # per client per window (bursts allowed up to this)
window_secs = 60
action = "refused"      # or "drop"
exempt = ["127.0.0.0/8", "::1/128"]
ipv6_prefix = 64        # a device's rotating IPv6 privacy addresses share one budget
```
TelltaleDNS is never an open resolver by default. If you widen `allowed_networks` to everything, a warning is logged at startup.

Zone transfer requests (AXFR, IXFR) are answered `REFUSED` (with the extended error "Not Supported") and never forwarded: TelltaleDNS serves no zones to transfer. An old DNS server still trying to sync a zone through TelltaleDNS shows in the query log as `TYPE252` or `TYPE251`, status special.

`[ratelimit]` applies on reload, with no restart. The default of 1,000 queries a minute per address suits homes where each device has its own address. A router or proxy that forwards for a whole network shows up as one address, and would be refused above about 17 queries a second: add it to `exempt`, or raise `queries`. A forwarder in `[clients] trust_edns_ecs_from` doesn't: each client it names has its own limit, and the forwarder ten times `queries` for all of them.

The table of addresses the limit keeps track of has a fixed size: 32,768 entries, in 32 parts of 1,024 each (about 5 MiB when full; a forwarder takes a second entry beside its own address). Which part an address is in is decided by a hash with a random seed that the resolver draws when it starts. When a part is full, an entry whose budget is full again (the address has been quiet long enough that forgetting it changes nothing) makes room for a new one. If every entry in a part is still in use, each address in that part that has no entry (a new one, or one that was dropped) shares one budget with the others in the same part, ten addresses' worth (ten times `queries` per `window`: 10,000 a minute at the defaults), until entries are free again, and it can be refused while within its own limit. An entry stays in use until the budget it has used is refilled (`window` divided by `queries` for each query: 60 ms for one query at the defaults), so a part fills only while new addresses arrive faster than that: at the defaults about 17,000 a second into one part, about 546,000 a second for all of them; with `queries = 2` and `window = 3600`, about 0.6 a second per part and 18 a second in all. Entries in use are never dropped for a new address, so asking from many addresses does not reset anyone's limit (ADR-250).

- **Adjust it in the UI:** **Settings → Query handling → Rate limit** shows the limit in effect (from the config file, or changed here) and edits it: queries per window, the window, what a limited client gets (`refused` or `drop`), the addresses never limited, and in the Advanced view how clients are grouped (`ipv4_prefix`, `ipv6_prefix`). **Check** shows what the change does first. **Revert to the file** goes back to `[ratelimit]` in the configuration. A change replaces the whole section, so fields left out take the defaults, not the file's values, and the list of exempt addresses is replaced too (keep `127.0.0.0/8` and `::1/128`).
- **Through the API:** `PUT /api/v1/ratelimit/default` with the same fields as `[ratelimit]` (add `?dryRun=true` to preview), and `DELETE` to revert; `GET /api/v1/config/entries?kind=ratelimit` shows the limit in effect and its source. Agents need `config:write:ratelimit`, and AI agents can plan a change with the MCP tool `plan_set_ratelimit`. On a node whose configuration comes from Git, the response says what to add to the repository.

### The advertised UDP size
```toml
[dns]
edns_payload = 1232     # 512 to 4096; needs a restart
```
This is the UDP payload size announced in EDNS(0) answers (RFC 6891), and the largest UDP answer sent to a client that announces at least as much; bigger answers are cut and flagged truncated, and the client retries over TCP. 1232 is the DNS Flag Day 2020 value and avoids IP fragmentation on almost every path. Raise it only on a network known to carry larger datagrams (jumbo frames, an IPv6-only network that doesn't fragment). The ceiling is 4096, the size of the UDP workers' send buffer.

### Which node answered (NSID)
```toml
[dns]
nsid = true
```
Answers carry this node's name in the NSID option (RFC 5001) when a query asks for it, so you can tell which node or pod answered when several share one address (a load balancer, resolver pods):
```
$ dig +nsid example.com @192.168.5.112
; NSID: 74 65 6c 6c 74 61 6c 65 64 6e 73 2d 72 65 73 6f 6c 76 65 72 ... ("telltaledns-resolver-786d9bf5df-c6pr8")
```
- The name is `[node] name`, or the host name (a pod's name in Kubernetes). It's added only to answers whose query asked for NSID; others are unchanged.
- Off by default: any client allowed to query sees the name. In a cluster, `[dns]` is shared, so one setting turns it on everywhere, and each node answers with its own name.

## A warm cache after restarts
With `[cache] persist = true`, TelltaleDNS writes its cache to `<data_dir>/cache.bin` when it
stops, and reloads it when it starts. Upgrades and restarts then start with a warm cache
instead of a cold one.
- Only answers that can still be served come back (fresh, or within the serve-stale
  window), and the time spent down counts against them.
- They come back under the `[cache]` settings in force now: a `max_ttl` lowered before the
  restart bounds them, and their TTLs, as it bounds a new answer. A lowered `min_ttl` doesn't
  shorten them: the dump keeps their TTLs as they were stored, so they keep the rest of their
  life.
- A dump taken under different upstreams or routes, or another DNSSEC `mode` or negative trust
  anchors, isn't loaded, so an answer never reaches a client through the wrong upstream group
  or under another validation setting. The first start after an upgrade that adds a setting to
  this check doesn't load the dump of the version before it, and starts cold once.
- The file is owner-only, since it shows what was looked up. It's removed once loaded, so a
  crash never reloads old data.

**In a cluster**, a node that starts with an empty cache (a new resolver pod, a replica
after a restart) also asks the other nodes for their most-queried names, this hour and the
last, and resolves them in the background (20 a second, A and AAAA), so its first clients
find them cached. `[cache] warm_names = 300` sets how many; `0` turns it off.

## Cache tools
The **Cache** page (under System) shows each node's cache. In a cluster that's one card per
node; Kubernetes pods are told apart by pod name.
- **Per node:** the hit rate over the last hour and since start. How many answers it holds,
  and how much of its memory budget that uses. The last hour's lookups, prefetches, stale
  answers served, and evictions. Whether it started warm (how many answers it reloaded from
  the dump, or why it didn't). The `[cache]` settings in effect.
- **Charts:** the hit rate and the lookups per 15 s over the last hour, one line per node. A
  pod that just started shows a low hit rate while its cache fills.
- **What's cached:** what each cache holds by kind (answers, names that don't exist, no data,
  SERVFAIL, stale answers kept for serving stale, DNSSEC-validated: answers with the AD bit,
  which with [validation](encrypted-dns-and-upstreams.md#dnssec-validation) off is the upstream's claim, not a check made
  here; `validated` in the API), and its top 25 entries
  by hits, size, or nearest expiry. These walk the whole cache (a few milliseconds per 100,000
  entries, one shard at a time, off the query path), so they load when you open the page or
  press **Refresh**, not every few seconds. Select a name to look it up.
- The query log's **Why?** drawer has the same lookup for the name you clicked.

Each node samples its cache counters every 15 s and keeps an hour of samples (about 15 KiB).
API: `GET /api/v1/cache/stats` (with `settings`, `warmStart`, and `history`) and
`GET /api/v1/cache/entries?sort=hits|bytes|expiring&limit=25&node=`, which needs a viewer or
the agent scope `analytics:read`.
- **Look up** lists every cached answer for exactly that name: the query type (and the
  variants for clients that set DO or CD), the response code, the number of answers, whether
  DNSSEC validated it (the AD bit, `authentic` in the API: with validation off, the upstream's
  claim), how long it stays fresh (or how long it has been stale), and its hits.
  Looking doesn't count as a hit.
- **Flush this name** removes it; tick *and everything under it* to flush a whole subtree
  (`example.com` takes `www.example.com` with it). **Flush everything…** empties the cache
  after a confirmation. Flushing needs the operator role and is audit-logged as `cache.flush`.
- In a cluster, each node has its own cache. Stats and lookups show one row per node, and a
  flush applies to every node unless you pick one. A node that can't be reached is listed with
  the error, and the others still flush.
- Flushing doesn't clear devices' own caches; a phone or browser may keep the old answer for a
  few minutes. Blocked answers are never cached, so unblocking needs no flush. To change what a
  name resolves to, use a local record instead.

API: `GET /api/v1/cache/stats`, `GET /api/v1/cache/lookup?name=`, and
`POST /api/v1/cache/flush` with `{"name": "example.com", "subtree": true, "node": "pi"}` (every
field optional; an empty body empties every node's cache). Agents need `analytics:read` to
look and `ops:cache` to flush.

### Is the cache the right size?
Each node's card on the Cache page has a **Size** line: whether a bigger cache would answer
noticeably more lookups from memory, or a smaller one would do.
- **How it's estimated:** the cache follows a fixed sample of names (1 in 16) after they're
  evicted. When one of them is asked again while its answer would still have been fresh, the
  number of evictions in between says how much bigger the cache needed to be to still hold it.
  That gives the extra hits a cache 25%, 50%, and 100% larger would have had (the sample's count
  times 16). This is the SHARDS technique: a uniform sample of names keeps their reuse distances
  exact, so the estimate is good with a small fraction of the memory. It runs when an answer is
  stored or evicted, never on a lookup, and needs about 3 bytes per cached answer.
- **The verdict:** *could grow* when a size 25%, 50%, or 100% larger would have answered at least
  1% more lookups from memory (the smallest such size is suggested, with the `max_bytes` to set);
  *could shrink* when, after 100,000 lookups, nothing was ever evicted and the cache never held
  half its budget (it suggests the peak plus half, at least 4 MiB); *right size* otherwise;
  *learning* before 10,000 lookups.
- Since start: a restart starts the estimate over. In a cluster each node judges its own cache.
- `GET /api/v1/cache/stats` has it as `sizing`, the MCP tool `cache_advice` reads it, and
  `/metrics` has `telltale_cache_ghost_hits_total{size="1.25x"|"1.5x"|"2x"}` (estimated, cumulative)
  and `telltale_cache_peak_bytes`.

## Error responses
| Query | Response |
|---|---|
| Opcode other than QUERY | NOTIMP |
| Malformed (bad name, QDCOUNT ≠ 1, bad OPT, …) | FORMERR |
| EDNS version > 0 | BADVERS with an OPT record of version 0 (RFC 6891) |
| No upstream group applies (none configured) | REFUSED + EDE 14 "no upstreams configured" |
| Upstream answer carries an EDE (RFC 8914) | Forwarded with the upstream's numeric EDE info code only (no extra text, no other upstream EDNS options), for EDNS clients on both misses and cache hits |
| Shorter than a DNS header, or a response (QR=1) | Silently dropped |

When an upstream attaches an Extended DNS Error to its answer — whether a failure such as `SERVFAIL` with EDE 6 (`DNSSEC Bogus`) or a non-error answer such as `NXDOMAIN`/`NOERROR` with EDE 15 (`Blocked`) or EDE 17 (`Filtered`) — TelltaleDNS passes only the numeric info code on to clients that sent EDNS, without the upstream's extra text or any other upstream EDNS options. Cached answers (including 5-second cached `SERVFAIL`s) keep the code; clients without EDNS receive no OPT record or EDE; and TelltaleDNS's own EDE codes (such as EDE 3 on stale answers, EDE 6/7/8/10 on local DNSSEC failures, or EDE 15/17 on local blocks) always take precedence.

Responses larger than the client's UDP limit are truncated (TC=1) so the client retries over TCP. TCP follows RFC 7766: pipelined queries, answers in completion order, a 10-second idle timeout, at most 64 outstanding queries per connection, and at most 1024 connections.
