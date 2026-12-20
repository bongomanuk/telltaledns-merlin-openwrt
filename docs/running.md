# Running TelltaleDNS

> **Status:** stable releases are listed on the [releases page](https://github.com/paimonsoror/telltaledns/releases). This page describes `main`; each release's notes say what it contains. Releases before 1.0 can still change configuration keys and APIs, and their notes call out every such change. What stands between 0.x and 1.0 is tracked in [`docs/v1-gate.md`](v1-gate.md).

## Start
```sh
telltale run                         # uses $TELLTALE_CONFIG, else /etc/telltale/telltale.toml, else defaults
telltale run -c telltale.toml        # explicit config file(s); later files override earlier ones
```
A minimal working config:
```toml
[[listen]]
proto = "udp"
addr = "127.0.0.1:5300"

[[listen]]
proto = "tcp"
addr = "127.0.0.1:5300"

[[upstream]]
name = "cloudflare"
url = "udp://1.1.1.1"

[[upstream]]
name = "quad9"
url = "udp://9.9.9.9"

[[upstream_group]]
name = "default"          # queries that match no route use this group
members = ["cloudflare", "quad9"]
strategy = "fastest"      # failover | round_robin | weighted | fastest | parallel
```
```sh
telltale run -c dev.toml
dig @127.0.0.1 -p 5300 example.com
```
Defaults without `[[listen]]`: UDP and TCP port 53 on `0.0.0.0` and `[::]`, with one worker thread per available CPU (container CPU limits are respected). Ports below 1024 need root or `CAP_NET_BIND_SERVICE`. DoT, DoH, DoQ, and DoH3 listeners are described in "[Encrypted DNS for your devices](#encrypted-dns-for-your-devices-dot-doh-and-doq)".

The first thing `telltale run` does is draw a few bytes from the operating system's random source, before it reads the configuration, locks its data directory or binds a port. If that source is not available (a sandbox that blocks `getrandom` or `/dev/urandom`, for example) the node stops there and not at its first TLS connection; where the cryptography library reports the error it is logged as "the operating system's random source is not available: ...; refusing to start", and the library may instead print its own `getrandom` line and abort the process. A source that fails only later can still stop the process at that point.

<!-- index:begin -->
## Where to find things
Some topics have a page of their own, listed here; the rest is on this page, below. The headings of a topic that moved stay on this page and point to its new place.

- [Installing and operating](running/install-and-operate.md): The container image, Raspberry Pi and Linux, Unraid and OpenWrt, moving in from Pi-hole or Technitium, updates, backups, the support package, reload and stop.
- [Running on Kubernetes](running/kubernetes.md): The Helm chart, scaling the resolver pods, and Kubernetes workloads as devices.
- [Encrypted DNS, upstreams and DNSSEC](running/encrypted-dns-and-upstreams.md): Encrypted DNS for your devices, upstream servers and presets, recursive resolution, routing and DNSSEC validation.
- [Devices, groups and local names](running/devices-and-groups.md): Local records, groups of devices, per-group settings, when a device last asked and what it is.
- [Naming your devices](running/routers.md): Reading device names from UniFi, OPNsense, MikroTik and FRITZ!Box routers, dnsmasq leases, mDNS and reverse DNS, and naming devices in the UI.
- [Running a cluster](running/cluster.md): Clusters, failover and upgrading a cluster.
- [Monitoring and alerts](running/monitoring.md): Charts and maps, the query log, service-level objectives, checks, OpenTelemetry and dnstap, device anomalies and alerts.
- [Web UI, API and agents](running/web-ui-api-and-agents.md): The web UI and its health views, the API and the command line client, and the tools and plans for AI agents.
- [Users, roles and sign-in](running/users-and-sign-in.md): The first admin, roles, API tokens, two-factor and OpenID Connect sign-in, and the audit log.

**In trouble?**
- Port 53 is already in use: [Raspberry Pi and Linux](running/install-and-operate.md#raspberry-pi-and-linux)
- A node stops answering: [When a node stops answering (the watchdog)](running/install-and-operate.md#when-a-node-stops-answering-the-watchdog)
- You want to ask for help: [Support package](running/install-and-operate.md#support-package)
- What a client gets when a query can't be answered: [Error responses](#error-responses)
<!-- index:end -->

<!-- stubs:begin Container image -->
## Container image
Moved to [Installing and operating](running/install-and-operate.md#container-image).
<!-- stubs:end Container image -->

<!-- stubs:begin Raspberry Pi and Linux -->
## Raspberry Pi and Linux
Moved to [Installing and operating](running/install-and-operate.md#raspberry-pi-and-linux).
<!-- stubs:end Raspberry Pi and Linux -->

<!-- stubs:begin Unraid -->
## Unraid
Moved to [Installing and operating](running/install-and-operate.md#unraid).
<!-- stubs:end Unraid -->

<!-- stubs:begin OpenWrt -->
## OpenWrt
Moved to [Installing and operating](running/install-and-operate.md#openwrt).
<!-- stubs:end OpenWrt -->

<!-- stubs:begin Moving from Pi-hole -->
## Moving from Pi-hole
Moved to [Installing and operating](running/install-and-operate.md#moving-from-pi-hole).
<!-- stubs:end Moving from Pi-hole -->

<!-- stubs:begin Moving from Technitium -->
## Moving from Technitium
Moved to [Installing and operating](running/install-and-operate.md#moving-from-technitium).
<!-- stubs:end Moving from Technitium -->

<!-- stubs:begin Versions and updates -->
## Versions and updates
Moved to [Installing and operating](running/install-and-operate.md#versions-and-updates).
<!-- stubs:end Versions and updates -->

<!-- stubs:begin Backups and moving to a new machine -->
## Backups and moving to a new machine
Moved to [Installing and operating](running/install-and-operate.md#backups-and-moving-to-a-new-machine).

### Exporting settings
Moved to [Installing and operating](running/install-and-operate.md#exporting-settings).

### Comparing the saved settings with the config files
Moved to [Installing and operating](running/install-and-operate.md#comparing-the-saved-settings-with-the-config-files).

### Importing settings
Moved to [Installing and operating](running/install-and-operate.md#importing-settings).
<!-- stubs:end Backups and moving to a new machine -->

<!-- stubs:begin Support package -->
## Support package
Moved to [Installing and operating](running/install-and-operate.md#support-package).
<!-- stubs:end Support package -->

<!-- stubs:begin When a node stops answering (the watchdog) -->
## When a node stops answering (the watchdog)
Moved to [Installing and operating](running/install-and-operate.md#when-a-node-stops-answering-the-watchdog).
<!-- stubs:end When a node stops answering (the watchdog) -->

<!-- stubs:begin Kubernetes (Helm) -->
## Kubernetes (Helm)
Moved to [Running on Kubernetes](running/kubernetes.md#kubernetes-helm).

### Scaling in Kubernetes
Moved to [Running on Kubernetes](running/kubernetes.md#scaling-in-kubernetes).

### Kubernetes workloads as devices
Moved to [Running on Kubernetes](running/kubernetes.md#kubernetes-workloads-as-devices).
<!-- stubs:end Kubernetes (Helm) -->

<!-- stubs:begin Seeing real client IPs -->
## Seeing real client IPs
Moved to [Installing and operating](running/install-and-operate.md#seeing-real-client-ips).
<!-- stubs:end Seeing real client IPs -->

<!-- stubs:begin Upstream presets -->
## Upstream presets
Moved to [Encrypted DNS, upstreams and DNSSEC](running/encrypted-dns-and-upstreams.md#upstream-presets).

### Backup upstreams
Moved to [Encrypted DNS, upstreams and DNSSEC](running/encrypted-dns-and-upstreams.md#backup-upstreams).

#### Testing the failover
Moved to [Encrypted DNS, upstreams and DNSSEC](running/encrypted-dns-and-upstreams.md#testing-the-failover).
<!-- stubs:end Upstream presets -->

<!-- stubs:begin Encrypted DNS for your devices (DoT, DoH, and DoQ) -->
## Encrypted DNS for your devices (DoT, DoH, and DoQ)
Moved to [Encrypted DNS, upstreams and DNSSEC](running/encrypted-dns-and-upstreams.md#encrypted-dns-for-your-devices-dot-doh-and-doq).

### Behind a reverse proxy
Moved to [Encrypted DNS, upstreams and DNSSEC](running/encrypted-dns-and-upstreams.md#behind-a-reverse-proxy).
<!-- stubs:end Encrypted DNS for your devices (DoT, DoH, and DoQ) -->

<!-- stubs:begin Recursive resolution (no forwarder) -->
## Recursive resolution (no forwarder)
Moved to [Encrypted DNS, upstreams and DNSSEC](running/encrypted-dns-and-upstreams.md#recursive-resolution-no-forwarder).
<!-- stubs:end Recursive resolution (no forwarder) -->

<!-- stubs:begin Encrypted upstreams -->
## Encrypted upstreams
Moved to [Encrypted DNS, upstreams and DNSSEC](running/encrypted-dns-and-upstreams.md#encrypted-upstreams).

### DNSCrypt and DNS stamps
Moved to [Encrypted DNS, upstreams and DNSSEC](running/encrypted-dns-and-upstreams.md#dnscrypt-and-dns-stamps).

### Client subnet (ECS)
Moved to [Encrypted DNS, upstreams and DNSSEC](running/encrypted-dns-and-upstreams.md#client-subnet-ecs).

### Forwarding loops
Moved to [Encrypted DNS, upstreams and DNSSEC](running/encrypted-dns-and-upstreams.md#forwarding-loops).

#### Setting `loop_tag` in a cluster
Moved to [Encrypted DNS, upstreams and DNSSEC](running/encrypted-dns-and-upstreams.md#setting-loop_tag-in-a-cluster).

### Through a proxy (Tor)
Moved to [Encrypted DNS, upstreams and DNSSEC](running/encrypted-dns-and-upstreams.md#through-a-proxy-tor).

### Pinning and client certificates
Moved to [Encrypted DNS, upstreams and DNSSEC](running/encrypted-dns-and-upstreams.md#pinning-and-client-certificates).

### Plugin upstreams
Moved to [Encrypted DNS, upstreams and DNSSEC](running/encrypted-dns-and-upstreams.md#plugin-upstreams).
<!-- stubs:end Encrypted upstreams -->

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
- **Loop protection:** outbound queries carry a random per-process tag. If one comes back to us (an upstream that forwards to TelltaleDNS), it's dropped and an error is logged instead of looping forever. An upstream that drops queries carrying it can go without it: see [Forwarding loops](#forwarding-loops).

<!-- stubs:begin Local records -->
## Local records
Moved to [Devices, groups and local names](running/devices-and-groups.md#local-records).

### Local zones
Moved to [Devices, groups and local names](running/devices-and-groups.md#local-zones).
<!-- stubs:end Local records -->

## Filter lists
> **Status:** lists are downloaded, compiled, and **enforced** per client group, including names reached through a CNAME.

Open **Lists → Manage lists → Suggested lists** to browse the starter blocklists, or pick one from **Start from a suggested list** inside the **Add list** drawer. Choose **Add** to enforce a list, **Add in shadow mode** to count what it would block, or **Customize…** to pre-fill the **Add list** form before checking and applying. The picker recognizes configured lists by name or URL, including lists added in a file. Each choice saves a normal list configuration with its own URL. In a GitOps cluster, add the displayed URL to a `[[list]]` entry in Git (or use **Add list** to generate the TOML snippet).

```toml
[[list]]
name = "hagezi-pro"                     # ID: lowercase letters, digits, - and _
url = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt"

[[list]]
name = "family-allow"
kind = "allow"                          # block (default) or allow
match = "exact"                         # subtree (default: the name and everything below it) or exact
path = "/etc/telltale/allow.txt"        # a local file, re-read on every refresh

[[list]]
name = "manual"
rules = ["||ads.example.com^", "@@||cdn.example.com^"]

[filter]
refresh_secs = 86400                    # every 24 h (per-list `refresh_secs` overrides; minimum 900)
fetch_concurrency = 4
fetch_timeout_secs = 120                # per attempt, including the download
fetch_retries = 3                       # network errors, HTTP 5xx, and 429 are retried with backoff
max_list_bytes = "64MiB"                # per-list `max_bytes` overrides
max_invalid_percent = 50                # refuse a download if more than this % of its rule lines are invalid
max_shrink_percent = 50                 # hold a download that lost more than this % of the list's lines (100 = off)
compile_threads = 0                     # 0 = auto (first compile: half the cores, 1-4; recompiles: 1)
compile_memory = "128MiB"               # sort budget before spilling to disk
fsync = true                            # sync a compiled snapshot to disk before publishing it
max_regexes = 1000                      # regex rules kept per snapshot (0 = no limit); the rest are reported
allow_link_local_urls = false           # true: allow list URLs on 169.254.0.0/16 or fe80::/10
```
- **Link-local and cloud-metadata addresses are refused** (169.254.0.0/16, fe80::/10, AWS's fd00:ec2::254), whatever name or redirect leads there, so a list URL can't read what a cloud instance serves there. Private LAN addresses are fine. When an agent's pre-save check can't reach a list or an upstream, it's told only that it was unreachable; the UI and the audit log show why.
- **Downloads are polite:** after the first download, a refresh sends `If-None-Match`/`If-Modified-Since`, so an unchanged list costs one small request. Redirects are followed, except from `https` to `http`.
- **Behind an egress proxy:** `[outbound] proxy` (also under **Settings → System → Outbound proxy**) carries URL list downloads and the update check through an HTTP CONNECT or SOCKS5 proxy, with credentials in the URL if needed (sent verbatim, not percent-decoded, and never shown back in the UI/API). It is one setting for both, updates on reload without a restart, and leaves inline rules and local files unaffected. `http://` proxies tunnel via `CONNECT`, so `https://` list URLs are recommended (or the proxy must allow `CONNECT` on the target port). The list's size, invalid-line and shrink checks are unchanged.
- **A failed refresh never loses a list.** The last good copy stays in use. A failing list is retried after 5 minutes, then 10, 20, and so on up to hourly, instead of waiting a whole day. Inline rules that are refused (blank, or mostly not rules) have nothing to download again, so they're tried once and shown as failing until you change something: edit the rules, switch the list off and reload and then on and reload (the node has to see it off), restart, use **Refresh now** on the list, or send `SIGUSR1` (see below). An inline list that can't be stored (a full or read-only disk) isn't held: it's retried on the same 5-minute-to-hourly ladder. Responses that can't be a list are rejected: an empty body, an HTML page from a captive portal, a compressed body (`Content-Encoding` other than `identity`), or text that is mostly not rules (a JSON error from a CDN, a mirror that changed format). "Mostly" is `[filter] max_invalid_percent` (default 50: more invalid lines than rules); cosmetic and unsupported rules don't count as invalid, and `100` turns the check off.
- **A list that suddenly shrinks waits for a second look.** When a URL list's new download has lost more than `[filter] max_shrink_percent` of the stored copy's lines (default 50: a list of 2 million names arriving with fewer than 1 million), it isn't used yet: a truncated mirror or a source caught mid-rewrite would otherwise drop half your blocking. The previous copy keeps answering, the Lists page says why, and the next scheduled refresh accepts the smaller list if the source serves the same content again. **Refresh now** on the Lists page (or `SIGUSR1`, below) accepts it at once while the source still serves that content; **Check now** says first what a refresh would do. Lists under 1,000 lines, local files, and inline rules are never held; `100` turns the check off.
- Lists are stored compressed in `<data_dir>/lists/` (`<name>.src.zst` plus `<name>.meta.json`). Removing a list from the config deletes its files; `enabled = false` keeps them.
- **A list read from a local file (`path`) is an administrator's to set** when it's made in the UI or the API: a write that points a list at a file it didn't read before needs an admin's sign-in or an admin API token (no agent token, whoever owns it); others get 403. The operator role still covers URL lists, inline rules, a file list's other settings (on, off, kind, mode) while it reads the same file, and deleting any list. Lists in the config files are unaffected, and their files can be anywhere. When a local file can't be used, the Lists page and `GET /api/v1/lists` show an administrator the whole message and everyone else a generic one, and the health reason and the `list_failing` alert name the list without the message; the node's log always has it (ADR-180).
- List hostnames are looked up through the system resolvers (minus TelltaleDNS's own listeners). If the system resolver *is* TelltaleDNS, the lookup goes through it, which is safe because DNS is answering before downloads start.
- Downloads run in the background. DNS starts and answers without waiting for them, and a failing download never affects answers.
- Adding, removing, or editing lists applies on reload (`SIGHUP`). `[filter]` changes need a restart.
- **Check now and Refresh now, for one list** (the buttons on each row of the Lists page, for an operator; ADR-206):
  - **Check now** checks the saved list (**Test it** in the form checks a draft): it downloads the list's source once, the way its refresh would (the same size limit, timeout and refusal of link-local addresses; one attempt; without `If-None-Match`, so the whole list comes back), or reads its file or inline rules, then makes a refresh's checks and parses it. It shows, under the row, whether it works, what a refresh would do with it now (store new content, nothing because it is the same as the stored copy, hold it for a second look, or refuse it, with why), the rules, up to 10 lines it can't use, the time it took, and the node that ran it. It changes nothing: no stored copy, no state, no retry schedule.
  - **Refresh now** is the list's own refresh, at once and for that list only: a conditional request (an unchanged list costs one small request), stored and compiled into the filter only when the content changed. A success is recorded like a scheduled one: it clears the list's error, its failure count and its retry backoff. A failure (or a download held after shrinking) shows why at once, on the Lists page, in the health reason and in the `list_failing` alert, and counts no failure: the failure count, the retry ladder and the stored copy stay as they were, so pressing it while the source is down never pushes the next retry further out. After a failed press on a list that was fine until then and isn't held for a second look, the schedule refreshes it again 5 minutes later (sooner than its next refresh would have been, never later): that refresh clears the error if the source is back, and counts as a failure if it isn't. A held press schedules nothing, and cancels a refresh an earlier failed press brought forward; nor does a failed press on a list the schedule held: the held download's second look stays the next scheduled refresh, or another press. It makes one attempt (the schedule's refreshes keep `fetch_retries`). A list held after shrinking is taken while the source still serves the content that was held. A file list is read again and inline rules are taken again, as a scheduled refresh does. If a refresh of that list is already running (the schedule's, or `SIGUSR1`'s), Refresh now waits for it and shows its result instead of downloading the list a second time; that refresh counts as the schedule's.
  - **A Refresh now that waits too long** (a refresh of the list already under way, on a slow source) is answered 503 `unavailable` with `Retry-After: 30` after a download's time limit and a minute (180 seconds at the defaults); the refresh goes on, and its place among the two at once is held until it ends. A reverse proxy or ingress in front of the API with a shorter read timeout ends the request first: the refresh still goes on, and the Lists page shows its result.
  - A list that is off is checked and refreshed too (its copy is kept for when it's switched on), and the answer says it is off.
  - **In a cluster** both run where lists are downloaded: the primary (a replica that has synced takes the primary's compiled lists and downloads none; the cluster's lists always come from the primary). On a replica, the request goes to the primary over the cluster channel, and the answer names the primary as the node that ran it; with the primary unreachable it's refused with 503 `node_unreachable`, and with a primary on an older version (which doesn't know the request) with 503 `unavailable`.
  - **Limits:** one check and one refresh of a list every 10 seconds (counted apart, so Refresh now can follow a check at once), and two at once, per node (429 `rate_limited`, with `Retry-After`).
  - **API, agents and CLI:** `POST /api/v1/lists/{name}/check` and `POST /api/v1/lists/{name}/refresh` (404 for a list that isn't configured), audited as `list.check` and `list.refresh` (on a replica's request the primary's audit log names the user and the entry node). They need the operator role. An agent token may run Check now with `config:write:lists`, as for the pre-save check, and gets how many lines couldn't be used and why, never their text, nor why a check's download failed (the audit log has it); the MCP tool `check_configured_list` runs it. Likewise in `GET /api/v1/lists`, `GET /api/v1/system/health` and `GET /api/v1/alerts` (and the MCP tools `list_effectiveness` and `health`, which read them), an agent reads why a list's download was refused without the text of the line the reason quotes; people see the whole message, and so do the alerts sent to the destinations. Refresh now is an operator's button: agent tokens are refused (403), and it has no MCP tool. For a list read from a local file, only an administrator sees its lines and what went wrong reading it; anyone else is told only whether it worked (ADR-180). `telltale ctl lists check <name>` and `telltale ctl lists refresh <name>` do the same from a shell. The counter `telltale_list_manual_total{op,result}` counts them by `op` (`check`, `refresh`) and `result` (`updated`, `unchanged`, `held`, `failed`, or `refused` by the limits).
- To refresh every list now instead of waiting for `refresh_secs` (like `pihole -g`), send `SIGUSR1` (`kill -USR1 <pid>`, in Docker the same way as a [reload](#reload-in-docker), with `-USR1`). Unchanged lists cost one conditional request each, and the filter is recompiled only if something changed.

Fetch now, outside the server (same config and data directory):
```sh
telltale lists fetch -c telltale.toml
# list                     result            bytes      lines  note
# hagezi-pro               updated         5049934     227434
# manual                   unchanged            39          2
```
### List syntax
Every common format works, and formats can be mixed in one list:

| Line | Meaning |
|---|---|
| `0.0.0.0 ads.example.com` (any IP, several names allowed) | hosts file: block `ads.example.com` (`localhost` and similar lines are skipped) |
| `ads.example.com` | the name and everything below it (or only the name, with `match = "exact"`) |
| `*.example.com` or `.example.com` | everything below `example.com`, but not `example.com` itself |
| `\|\|ads.example.com^` | AdBlock: the name and everything below it |
| `\|ads.example.com^` | AdBlock: only the name |
| `@@\|\|cdn.example.com^` | exception: allow, even in a blocklist |
| `\|\|ads.example.com^$important` | wins over ordinary allow rules |
| `\|\|example.com^$dnstype=AAAA\|~A` | only for these query types (`~` excludes) |
| `\|\|example.com^$client=192.168.1.0/24\|'Kids tablet'` | only for these clients (`~` excludes) |
| `\|\|example.com^$denyallow=mail.example.com` | block `example.com` except these names below it |
| `\|\|ads.example.com^$badfilter` | cancels the same rule without `$badfilter` |
| `\|\|nas.example^$dnsrewrite=192.168.1.20` | answer with this address instead (also an IPv6 address, a name for a CNAME, `NXDOMAIN`/`REFUSED`, or the full `NOERROR;A;…`, `NOERROR;AAAA;…`, `NOERROR;CNAME;…`, `NXDOMAIN;;` forms) |
| `@@\|\|nas.example^$dnsrewrite` | turns rewrites off for these names |
| `/^ad[0-9]+\./` | AdBlock regex |
| `(^\|\.)doubleclick\.net$` | Pi-hole regex; add `;querytype=A,AAAA` (or `=!A` to exclude) or `;invert` |
| `# ...`, `! ...`, `[Adblock Plus 2.0]` | comments |

**Rewrites in lists** (`$dnsrewrite`, AdGuard's syntax): a matching rewrite wins over blocking, and `$client`, `$dnstype`, and `$denyallow` narrow it as for other rules. Several address rewrites for one name answer together. A name rewritten only to IPv4 answers an IPv6 question with an empty NOERROR (and the other way round). A CNAME rewrite is resolved like any name. The query log shows the list. Rewrites of other record types (MX, TXT, HTTPS, …) are counted as unsupported. Rewrites in the configuration (`[[group.rewrite]]`) are per group, and come after list blocking.

Names are lowercased, internationalized names are converted to punycode, and a trailing dot is ignored. Regexes match the lowercase query name and can't use backreferences or lookaround: the regex engine runs in linear time, so a pattern can't stall a query.

Rules that only make sense in a browser are counted as *unsupported* and skipped, not treated as errors: cosmetic rules (`##`), URL paths (`||example.com/ads.js`), wildcards inside names (`ads*.example.com`), IP rules (`||192.0.2.1^`, which filter answers rather than names), and modifiers such as `$third-party` or `$ctag`. A rule with a modifier TelltaleDNS doesn't support is skipped entirely. Applying it without the modifier would block more than the list author intended.

See what a list contains and which lines were skipped:
```sh
telltale lists check -c telltale.toml
# adguard-dns: 179561 lines, 177414 rules, 1658 comments, 0 ignored, 489 unsupported, 0 invalid
#   L79 unsupported: IP address rule (response IP filtering): ||194.63.143.96^
telltale lists check -c telltale.toml --list manual --rules   # every rule in canonical form
```
It exits non-zero if any list has invalid lines.

### Compiling
Whenever a list's content changes, a list is added or removed, or a list's `kind`/`match` changes, TelltaleDNS compiles every enabled list into a new **filter snapshot** in `<data_dir>/snapshots/<version>/`. The three newest snapshots are kept. A restart with unchanged lists reuses the newest snapshot instead of compiling again, and a failed compile keeps the previous one.

- Compiling runs in the background at the lowest CPU priority (`SCHED_IDLE` on Linux), and never pauses or locks query handling. The new snapshot replaces the old one atomically: queries in flight finish with the old one, and the old one is freed on a background thread.
- **A list change answers before the snapshot is written.** Once the lists are parsed and merged, the new rules start answering ("filter active (new rules from the merge; writing the snapshot)" in the log), and the snapshot's files are written after that; the finished snapshot then takes over with the same lookup index. If writing it fails (a full disk), the previous rules answer again, so a node never serves rules it has no snapshot of. Cluster replicas get the finished snapshot, as before.
- Thread count, `[filter] compile_threads`: the default, `0`, uses half the cores (between 1 and 4, so 2 on a Pi 4) when nothing is filtering yet, so blocking starts quickly on a first start. Once a filter is serving, a recompile (list refresh, reload) uses **one** thread: it takes longer, but nobody waits for it, and more threads compete with queries for cores and memory bandwidth even at the lowest priority. Set a number to use it for every compile.
- **Regex rules are capped.** `[filter] max_regexes` (default 1,000) is the most regex rules a snapshot keeps; the ones past it, in list order, are left out, counted per list on the Lists page ("N regex rules left out"), and named in the log (the first 20) and by `telltale lists compile`. Every query that no exact or suffix rule settles is tried against all the regexes, about a microsecond per thousand (200 cost 0.4 µs at the median, 1,000 cost 1.1 µs). The matcher's automaton does not scale past a few thousand patterns that share a prefix: in a synthetic test, 1,500 cost 1.6 µs per query and 41 MiB, but 2,000 grew past 5 GiB of memory within two minutes. Raise the limit only after measuring your own lists (`matcher_bench`), and prefer plain domain rules where a list offers both.
- **Power cuts.** A snapshot's files and its directory are synced to disk (`fsync`) before it counts as published, so a power cut can't leave a snapshot whose files are short; on an SD card that adds a few hundred milliseconds to a large compile, off the query path. `[filter] fsync = false` skips it. If the newest snapshot can't be opened at a start anyway (a snapshot made with `fsync = false` before a crash, say), it is renamed `<version>.broken`, the next newest is used, and the `.broken` directory is deleted after the next successful compile. Without an older snapshot, the resolver starts unfiltered until lists compile.
- Memory stays bounded. List entries are sorted within `[filter] compile_memory` (default `"128MiB"`), and anything beyond that spills to temporary files in the snapshot directory. Each list's text is read only while it's being parsed.
- **Sizing memory limits.** Steady state, the filter costs about 20 bytes per blocked name on top of a 13.7 to 16.1 MiB base: 30–35 MiB with HaGeZi Pro + OISD big + StevenBlack (430k names), about 50 MiB with 2.7M names on a Pi 4 (October 2026, [measurements](v1-gate.md)). Compiling needs much more for a few seconds: about 110 MiB peak for those three lists, and about 300 MiB for 2.7M names. If you set a container memory limit, leave room for that peak (at least 256 MiB for list sets over ~1M names), or the process can be killed mid-compile. Limiting compile memory automatically is planned (ADR-025).
- Size and speed: about 9 bytes per blocked name. On a Raspberry Pi 4, a recompile of 2 million names on one thread (the default) answers with the new rules after about 4.7 s and finishes writing the snapshot at about 12.8 s. A laptop-class machine makes 2.7M names answer in about 2 s on one thread.

```sh
telltale lists compile -c telltale.toml     # compile now and show per-list numbers
# snapshot 1 in /var/lib/telltale/snapshots/1
#   names 2597518 (subtree 2597518, exact 0, subdomains 0), regexes 0, modifier rules 0, list sets 7, $badfilter removed 0
#   8.98 bytes/name; 4.56s total (parse 2.03s, merge 2.49s, tables 9.10ms) on 1 thread(s); 0 sort runs spilled
#   hagezi-tif               entries   2376001  unique   2213895  unsupported      0  invalid      0
#   hagezi-pro               entries    227420  unique    102069  unsupported      0  invalid      0
#   oisd-big                 entries    244348  unique     55809  unsupported      0  invalid      0
```
`unique` counts the names no other list has. A list with few unique names adds little beyond your other lists.

The **Lists** page and `GET /api/v1/lists` show the same per list: `unique`, `hits` (queries it decided since each node started; in a cluster, every node's added up), and `overlap` (the lists it shares names with, and how many). A list that's 95% or more inside another is marked, and one with no hits is marked "none yet". When a node of the cluster did not answer, the page names it above the table and the hits leave its figures out; no list is marked "none yet" while a node is missing.

### Blocking
A query is checked against the filter after local records and before the cache, so a blocked name never reaches an upstream:
```
$ dig @192.168.1.53 ads.example.com
;; ->>HEADER<<- opcode: QUERY, status: NOERROR
; EDE: 15 (Blocked): (blocked by list hagezi-pro)
ads.example.com.   60   IN   A   0.0.0.0
```
How blocked names are answered is set per group (the client's highest-priority group decides):

```toml
[[group]]
name = "kids"
block_mode = "null_ip"      # default: A → 0.0.0.0, AAAA → ::, other types → no records
                            # or "nxdomain", "nodata", "refused", "custom_ip"
block_ips = ["192.168.1.2", "fd00::2"]   # for "custom_ip", e.g. a "blocked" page
block_ttl = 60              # how long clients may cache the block
ede = "filtered"            # "blocked" (EDE 15, default) or "filtered" (EDE 17: parental controls)
ede_text = true             # name the list in the EDE text (set false to hide list names)
```
`null_ip` is the default, as in Pi-hole and Technitium. Apps treat it as "unreachable" and give up quickly, while NXDOMAIN makes some apps retry or fall back to another resolver.

**CNAME inspection:** if an answer leads through a CNAME to a blocked name (`www.microsoft.com` → `…edgekey.net` → `….akamaiedge.net`), the answer is replaced with the client's block answer, with EDE text `CNAME target blocked by list …`. This also applies to answers served from the cache, which is shared by every group, so one group's policy never leaks into another's. A quick allow on the name that was asked does not cover the names its answer points to: each of them is decided on its own, quick rules first and then the lists, so a name you allowed can still fail because one of its targets is blocked. [Explain](#why-was-it-blocked-explain) lists those names from the cached answer and says which one blocks; the query log shows such a row as `cname`.

**Pause:** blocking can be paused for everyone or for one group, for a set time, and resumes on its own. Pause and resume through the API or `telltale ctl pause --minutes 10` (`ctl resume`); the metric `telltale_filter_paused_until_seconds{group}` shows active pauses. A pause is kept in each node's memory (in a cluster, every node that serves DNS is asked): a reload keeps it, and a restart ends it on the node that restarted, which blocks again while the others are still paused.
When rules disagree, the most important one wins:

| Wins | Rule | Example |
|---|---|---|
| 1 | important allow | `@@\|\|cdn.example.com^$important` |
| 2 | important block | `\|\|ads.example.com^$important` |
| 3 | allow (allowlists, `@@` rules) | `@@\|\|cdn.example.com^`, or a `kind = "allow"` list |
| 4 | block | everything else |

Among rules of the same kind, the one reported is an exact-name rule first, then the longest matching domain, then a regex, then the list listed first in the config.

Lookups take well under a microsecond: about 0.3 µs typically and under 1 µs at p99 on an x86 server with 2.6M blocked names. They use an in-memory index built from the snapshot (about 10 bytes per name, on top of the snapshot's 9). A new snapshot is served the moment it's loaded, and the index is swapped in about a second later, without pausing queries. Memory with HaGeZi Pro + TIF + OISD big + StevenBlack + AdGuard (2.7M names): about 50 MiB in total on a Pi 4 with a small cache (October 2026); HaGeZi Pro alone (227k names): about 10 MiB.

Metrics: `telltale_queries_total{status="blocked"}` (including CNAME blocks), `telltale_filter_paused_until_seconds{group}`, `telltale_filter_lookup_index_bytes` (0 while the index is being built), `telltale_filter_snapshot_version`, `telltale_filter_rules`, `telltale_filter_compile_seconds`, `telltale_list_entries{list}`, `telltale_list_source_bytes`, `telltale_list_last_success_timestamp_seconds`, `telltale_list_last_change_timestamp_seconds`, and `telltale_list_fetch_consecutive_failures`, each labeled `{list}`, and `telltale_list_manual_total{op,result}` (Check now and Refresh now run on the node). Inline lists (`rules = [...]`) are never fetched, so they have no `telltale_list_last_success_timestamp_seconds`. A list that is **disabled** (`enabled = false`) isn't exported at all: its fetch state is kept, so enabling it again brings the values back, but nothing alerts for a list nobody is fetching. The Helm chart has two alerts for a list that fails to refresh. `TelltaleDNSListStale` is for a list whose last good copy is over two days old and whose latest refresh failed:
```
(time() - telltale_list_last_success_timestamp_seconds > 172800)
  and on(instance, list) (telltale_list_fetch_consecutive_failures > 0)
```
Age alone isn't enough: a list with `refresh_secs` over two days is legitimately older than that between refreshes. `TelltaleDNSListNeverLoaded` is for a list that has never succeeded, which has a failure count but no last-success time:
```
(telltale_list_fetch_consecutive_failures > 0)
  unless on(instance, list) telltale_list_last_success_timestamp_seconds
```

What these alerts cover, so you know when to rely on them:
- `TelltaleDNSListStale` fires (after 30 minutes, with the chart's `for: 30m`) when the last success is over 48 hours ago **and** the latest refresh failed. It isn't a literal "failing for 48 hours": with the default `refresh_secs` (one day) it fires about a day after the first failed refresh, and for a list refreshed less often than every two days, shortly after its first failed refresh. The last good copy keeps blocking meanwhile.
- `TelltaleDNSListNeverLoaded` fires after an hour of failures (`for: 1h`) for a list that has never succeeded on that node: a new list with a mistyped URL, or a list whose data directory was empty (a pod restarted without a persistent volume) and whose source can't be reached. The failure count starts only once the first refresh, with its download attempts, has failed, so a node still on its first fetch doesn't count. After that a failing URL or file list is retried 5, 10, 20, and 40 minutes after its previous refresh started, then hourly. With fast failures the refreshes start about 0, 5, 15, 35, and 75 minutes after the first one (refreshes that time out stretch the gaps), so an hour of failures is four failed refreshes in a row. A network that is back in time for the refresh at about 35 minutes never alerts; one that returns later can start the alert at the hour, and it clears by itself when the next refresh (about 75 minutes after the first) succeeds. An inline list whose rules can't be loaded is reported the same way (it never exports a last success either); the retry times above are not promised for it.
- A list that succeeded once, however long ago, has a last-success time: it belongs to `TelltaleDNSListStale` and never to `TelltaleDNSListNeverLoaded`, so the two don't fire for the same list.
- A list **held** by `max_shrink_percent` isn't a failed refresh (its failure count stays 0), so neither alert covers it. The in-app alert rule `list_failing` reports it, and a list that has never loaded too, without the hour's wait.
- A **Refresh now** that fails isn't counted either: the failure count, and the retry times above, are what the scheduled refreshes made of them, so pressing it can't start, hasten or delay these alerts. Its error shows at once on the Lists page, in the health reason and in `list_failing`. After a failed press on a list that was fine and isn't held, the schedule refreshes it again 5 minutes later, so an error with a failure count of 0 ends within about 5 minutes of the press (plus the time that refresh takes): that refresh clears it if the source is back, or counts the failure, and the ladder above starts. A Refresh now that works clears the error and the failure count, and with them these alerts.
- A list that was failing when you disabled it stops alerting at once, since its metrics are no longer exported. If you enable it again and it still fails, the alerts start again.
- They are unrelated to the in-app `list_stale` (content unchanged for 30 days, see [Lists that stopped changing](#lists-that-stopped-changing)): that one is about a source that keeps answering with the same content.

### Lists that stopped changing
A list whose maintainer gave up can keep answering HTTP 200 with the same content forever: it downloads fine, so nothing fails, but it stops keeping up. A URL list whose content hasn't changed in 30 days is called **stale**:
- the **Lists** page says *unchanged for N days*, the health icon shows `list_stale` (degraded), and the alert rule `list_stale` can tell you;
- `GET /api/v1/lists` has `staleDays` for it.

Change the limit for every list, or for one that rarely changes on purpose (0 = never stale):
```toml
[filter]
stale_after_days = 30

[[list]]
name = "my-small-list"
url = "https://example.com/rarely-changes.txt"
stale_after_days = 0
```
Files and inline rules change when you change them, so they're never stale. The days count from the last time the content changed (identical downloads don't count), which is also `telltale_list_last_change_timestamp_seconds`.

### Trying a list first (shadow mode)
Not sure a list is safe for your network? Add it in **shadow mode**: it's downloaded and checked like any other, but never blocks.
```toml
[[list]]
name = "hagezi-ultimate"
url = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/ultimate.txt"
mode = "shadow"          # enforce (the default) or shadow
```
- **What you see:** the **Lists** page marks it *shadow*, and **Would have blocked** shows, per shadow list, how many queries it would have blocked, from how many devices, the names most often, and the last one. When those are names you want gone, change `mode` to `enforce` (or edit the list on the Lists page). `GET /api/v1/analytics/shadow-lists`, the MCP tool `shadow_lists`, and `telltale_list_shadow_hits_total{list}` have the same.
- **How:** shadow lists sit in the compiled snapshot but in no group's enforcing set. For each query answered normally, the telemetry thread asks the filter again with the device's group's lists plus its shadow lists; a block by a shadow list is counted. It respects groups (a shadow list only counts for groups that would use it), allow lists, and `$client`-style rules. It never runs on the query path; with no list in shadow mode it does nothing. A very busy server may skip some (dropped events are counted), never slow down. Counts start at each restart. In **explain**, a shadow list's rules say *shadow*.
- **Likely over-blocking** (on the same page, `GET /api/v1/analytics/overblocking`, the MCP tool `overblocking_suspects`): blocked names that someone seems to want. *Allowed soon after* counts devices that got the name answered within 10 minutes of a block (you paused blocking, or allowed it); *retry bursts* count devices asking for it 10 or more times within a minute while it was blocked (apps that break retry; ad libraries do too, so it's the weaker sign). With the lists that blocked them: candidates for an allowlist, or a sign a list is too aggressive.
- Names follow the query log's privacy level (hashed at 1 and above); devices aren't counted at 2 and above.
- Like every list, a shadow list is checked once the snapshot is compiled (a few seconds after start or a change): queries answered before that aren't counted. `telltale explain` marks its rules with `~`.

<!-- stubs:begin Groups and devices -->
## Groups and devices
Moved to [Devices, groups and local names](running/devices-and-groups.md#groups-and-devices).

### Devices recognized by client ID in the per-device views
Moved to [Devices, groups and local names](running/devices-and-groups.md#devices-recognized-by-client-id-in-the-per-device-views).

### Groups for your networks (VLANs)
Moved to [Devices, groups and local names](running/devices-and-groups.md#groups-for-your-networks-vlans).

### Several sites on one cluster
Moved to [Devices, groups and local names](running/devices-and-groups.md#several-sites-on-one-cluster).

### Upstream servers per group
Moved to [Devices, groups and local names](running/devices-and-groups.md#upstream-servers-per-group).

### Example: a home with VLANs
Moved to [Devices, groups and local names](running/devices-and-groups.md#example-a-home-with-vlans).

### Blocked services
Moved to [Devices, groups and local names](running/devices-and-groups.md#blocked-services).

### Rewrites
Moved to [Devices, groups and local names](running/devices-and-groups.md#rewrites).

### Different answers per network (split horizon)
Moved to [Devices, groups and local names](running/devices-and-groups.md#different-answers-per-network-split-horizon).

### DNS64
Moved to [Devices, groups and local names](running/devices-and-groups.md#dns64).

### No IPv6 addresses for a group
Moved to [Devices, groups and local names](running/devices-and-groups.md#no-ipv6-addresses-for-a-group).

### Rebinding protection
Moved to [Devices, groups and local names](running/devices-and-groups.md#rebinding-protection).

### Safe search
Moved to [Devices, groups and local names](running/devices-and-groups.md#safe-search).

### Schedules
Moved to [Devices, groups and local names](running/devices-and-groups.md#schedules).
<!-- stubs:end Groups and devices -->

<!-- stubs:begin Supported routers -->
## Supported routers
Moved to [Naming your devices](running/routers.md#supported-routers).
<!-- stubs:end Supported routers -->

<!-- stubs:begin Names from your router (UniFi, OPNsense, MikroTik, FRITZ!Box) -->
## Names from your router (UniFi, OPNsense, MikroTik, FRITZ!Box)
Moved to [Naming your devices](running/routers.md#names-from-your-router-unifi-opnsense-mikrotik-fritzbox).
<!-- stubs:end Names from your router (UniFi, OPNsense, MikroTik, FRITZ!Box) -->

<!-- stubs:begin Names from dnsmasq's lease file -->
## Names from dnsmasq's lease file
Moved to [Naming your devices](running/routers.md#names-from-dnsmasqs-lease-file).
<!-- stubs:end Names from dnsmasq's lease file -->

<!-- stubs:begin Names devices announce (mDNS) -->
## Names devices announce (mDNS)
Moved to [Naming your devices](running/routers.md#names-devices-announce-mdns).
<!-- stubs:end Names devices announce (mDNS) -->

<!-- stubs:begin Names from reverse DNS -->
## Names from reverse DNS
Moved to [Naming your devices](running/routers.md#names-from-reverse-dns).
<!-- stubs:end Names from reverse DNS -->

<!-- stubs:begin Naming devices in the UI -->
## Naming devices in the UI
Moved to [Naming your devices](running/routers.md#naming-devices-in-the-ui).
<!-- stubs:end Naming devices in the UI -->

<!-- stubs:begin When did a device last ask? -->
## When did a device last ask?
Moved to [Devices, groups and local names](running/devices-and-groups.md#when-did-a-device-last-ask).
<!-- stubs:end When did a device last ask? -->

<!-- stubs:begin What is this device? -->
## What is this device?
Moved to [Devices, groups and local names](running/devices-and-groups.md#what-is-this-device).
<!-- stubs:end What is this device? -->

## Quick rules
A quick rule allows or blocks a site, and everything under it, for one device, a group, or everyone. It can last for a while or until you remove it. Some uses:
- unblock a game's server on one phone for an evening;
- block a video site on the kids' tablets until tomorrow;
- allow something a list blocks by mistake while you report it.

**Making one:**
- In the **query log**, press **Why?** on a query and use **Make a quick rule**. The site is filled in, and so is who it's for (see below): the device TelltaleDNS recognizes at the address; when it recognizes none, a device you named that the log names, but only if its own IP (or network) holds the address or its MAC address could be this one (when TelltaleDNS knows the address's MAC, the device's MAC must be that one, and a device known only by a client ID is never taken this way); otherwise the address itself. Where TelltaleDNS can tell, a name that merely matches what a router calls another device doesn't count. For a Kubernetes workload the rule starts for its group, as it is now, only when an operator placed the workload in one (a pod or namespace label, or a rule: the form says which); a workload that falls to its network's group or `default` starts from the pod's address instead, because a rule for that group would cover every device in it. Put the workload in a group first (click its name, then **Add to group…**) to make a rule for all its pods. For a query of a device recognized by client ID (the row shows its name with a **client ID** tag), the rule starts for the device by its name, with no explanation: the address in the log may be a proxy's, which many devices share, and typing that address as the device shows a warning (see [Devices recognized by client ID in the per-device views](#devices-recognized-by-client-id-in-the-per-device-views)).
- On the **Quick rules** page (Filtering & DNS), which also lists what's in effect with a countdown, who made each rule, and Edit and Remove buttons.

**Who a rule can be for:**
- a **named device** (a `[[client]]`, or one you named with **Name this device…**), by its name in any case;
- an **IP address**, or a **network** such as `192.168.1.0/24`;
- a **group**, or everyone.

The name the query log shows for a device nobody named here (for example `LGwebOSTV`) is what your router's DHCP or the device itself over mDNS calls it. It's good for recognizing the device, but it isn't a device TelltaleDNS knows, so a rule can't be for it: the form fills in the address and shows that name beside it ("shown in the log as …"), and the API refuses it (422) with a hint that names the address, or, when that address is a device you named, says to use its name. A MAC address typed as the device gets words of its own: name the device with that MAC in its `match` list, then use the name. Whether a rule is accepted never depends on a node's own router or mDNS tables, so every node gives the same answer; only the hint reads them (an agent token without `querylog:read` gets the plain hint, also from a replica that forwards the change to the primary; during a rolling upgrade an older node shows the plain hint to everyone).

A rule for an address stops matching when the address changes (a new lease, a phone's private Wi-Fi address). Two ways to keep it:
- give the device a fixed address in your router (a DHCP reservation);
- **name the device** (click its address, then **Name this device…**) and make the rule for the name. Naming recognizes the device by the address it has now, so the name alone doesn't survive an address change, unless you name it by its MAC address, which follows the device when your router or the neighbor table sees it (**Name this device…** offers it when it knows the MAC: see [Naming devices in the UI](#naming-devices-in-the-ui)). What the name saves otherwise is the rules: change the device's `match` list once (in the config file, or `PUT /api/v1/clients/{name}`) instead of every rule. A device recognized by its MAC address (`match = ["aa:bb:cc:dd:ee:ff"]`) keeps its rules when its address changes, where TelltaleDNS can see MAC addresses (see **How a query's device is recognized** under Groups and devices).

In the **Why?** drawer, when the form holds an address and your router reports one MAC address for it (this node's router, or another full cluster member's), the form says so: name the device by its MAC address to make rules follow it. Its **Name this device…** opens the naming dialog with that MAC chosen, and once the device is named, the rule is for its name. There's no such hint for a MAC only this server's neighbor table holds (other servers, and a node in Docker or Kubernetes, don't see it), for a MAC reported at more than one address, or where the MAC isn't shown (query-log privacy level 2 and above).

**Changing one:** press **Edit** on the rule. The form opens filled in, with the same preview as for a new rule, and **Save changes** replaces the rule under the same ID, so it applies on the next query. The rule keeps who made it and when (the audit log records who changed it, with the rule before and after). The end time stays as it was (**Keep the current end**) unless you pick a new duration, which counts from now. There is no Edit for rules in a config file (change the file), or for a rule made through the API for several devices or groups (use `PUT /api/v1/rules/{id}`).

**How they decide:**
- Quick rules decide **before any list**, on the next query. The lists aren't recompiled.
- When several match, a rule for the **device** beats a rule for its **group**, which beats a rule for **everyone**.
- Within one of those, the more specific site wins (`docs.example.com` over `example.com`), then allow over block.
- They also decide CNAME targets, so blocking `videos.example` catches a name that's a CNAME to it.
- A group whose blocking is paused gets no blocks from quick rules either.

**Expiry and history:**
- A rule with an end time stops applying at that moment on every node, by each node's clock (the Cluster page flags clock drift).
- Within seconds it's removed, and the audit log records `rule.expire`.
- The query log shows decisions as **quick allow** or **quick block**, with the rule's note.

**Limits** (DNS can only do so much):
- DNS sees **sites, not pages**: blocking a page means blocking its whole site.
- An app often uses many sites, some shared with other apps. Unblocking one game server is precise; blocking a whole app is best done with a list.
- A rule follows a device only as well as TelltaleDNS **recognizes** it. Name the device by its MAC address (it follows the device where your router or the neighbor table reports the MAC), give it a fixed address (a DHCP reservation), or turn off its private Wi-Fi address for your network.
- Devices keep answers they already have for a few minutes, so a change can take that long to show on the device. Unblocking needs no cache flush, because blocked answers are never cached here.
- **Mobile data, a VPN, or a hard-coded DNS server** go around TelltaleDNS. To close that, have your router block outgoing DNS (ports 53 and 853) to anything but TelltaleDNS.

Quick rules aren't parental controls: there's no screen time and no content categories.

In a config file (useful with GitOps), `[[rule]]` takes the same fields. The API can't remove these rules.
```toml
[[rule]]
id = "kids-videos"
action = "block"                 # or "allow"
domain = "videos.example.com"    # and its subdomains
groups = ["kids"]                # or devices = ["Mom phone", "192.168.1.40"]; neither = everyone
expires = "2026-10-06T07:00:00Z" # optional (RFC 3339)
note = "school night"
```
An `expires` has to be a time that exists, checked against the calendar: the day has to be in its month (29 February only in a leap year: 2024 and 2000, not 2025, 2100 or 1900) and a UTC offset can be at most `±23:59`. `2026-02-31T00:00:00Z` is not read as 3 March: a config file that has one does not load (`rule[0].expires` is named, with the reason), so a node whose file already has one will not start after an upgrade: run `telltale config check` on your files first. The API refuses a rule or an anomaly mute with one. A rule that was stored through the API before this check, with such a time, counts as already ended: it never applies (it is not read as a rule without an end: a block rule stops blocking from the upgrade on, an allow rule stops allowing), the log says so once for each such rule while the node runs (`a quick rule's expires is not a time that exists`), and `GET /api/v1/rules` (and `telltale ctl rules`) show it as expired with the text as stored; the Rules page shows it as expired and offers Remove. The expiry sweep does not remove it, as it removes a rule whose end has passed: nobody can say when it was meant to end, so it stays in the list until you remove it or make the rule again with the end you meant. The same goes for an `expires` of an anomaly mute stored earlier: the mute stops muting (it stays in the list until you remove it). Nothing else stored with it is set aside. A Git source's commit that has one is refused when it is fetched (the cluster stays on its last good commit); a commit accepted before the upgrade is read back as stored, and the rule counts as ended.
Through the API (operators, or agent tokens with `config:write:rules`):
```sh
curl -X PUT https://dns.example.com/api/v1/rules/mom-game \
  -H "authorization: Bearer $TOKEN" -H "content-type: application/json" \
  -d '{"action": "allow", "domain": "game.example.com", "devices": ["Mom phone"], "forMinutes": 120, "note": "Mom'"'"'s game"}'
curl https://dns.example.com/api/v1/rules -H "authorization: Bearer $TOKEN"   # what's in effect
```
`?dryRun=true` shows what would change and how many recent queries it affects. `DELETE /api/v1/rules/{id}` removes a rule.

## Why was it blocked? (explain)
`telltale explain` shows what happens to a name for a given device, and why. It lists:
- who the device is recognized as, and its groups;
- every rule in every list that matches, with its file line, in precedence order;
- which rule decides;
- where the query would be forwarded.

It follows the same steps as the server, in the same order: access checks, local records and authoritative zones (a local CNAME to a name that is not local data is decided on its target), quick rules, a schedule that blocks everything for the group, list `$dnsrewrite` rules (which win over blocking), the lists, then the group's `[[group.rewrite]]` entries and safe search. When one of the later steps answers the query instead of a list, the outcome and summary say which.

```sh
telltale explain ad.doubleclick.net --client 192.168.1.50 -c telltale.toml
# ad.doubleclick.net A from 192.168.1.50
# client   tablet (identified by ip); groups: kids
# outcome  ALLOWED: allowed by list family-allow; resolved normally
# rules    snapshot 1, in precedence order (* decides, - list not used by this client, ~ shadow list: counted, never blocks)
#   * allow  family-allow         doubleclick.net (and subdomains)
#              family-allow:1  @@||doubleclick.net^
#   - block  stevenblack          ad.doubleclick.net (and subdomains)
#              stevenblack:7102  0.0.0.0 ad.doubleclick.net
# route    upstream group default (default)
```
- Options: `-t AAAA` for another query type, `--mac aa:bb:cc:dd:ee:ff` or `--client-id` to explain for a device recognized that way, and `--json` for the same data as JSON (the format the API's `GET /api/v1/explain` returns).
- **Recognized by a MAC address:** `identified by` says how: `neighbor_mac` (a MAC the kernel's neighbor table, or `--mac`, gave) or `router_mac` (a MAC a router reported, this node's or another full member's). The API's `GET /api/v1/explain` also says where the MAC comes from, in `client.macFrom`: `given` (the request's), `neighbor`, `router` or `peer`. `client.mac` and `client.macFrom` are shown only to a caller who may read the devices (a person signed in with a session or an API token of any role, or an agent token with `config:read` that isn't restricted to a group; a display session isn't one), unless the caller gave the MAC, and not at query-log privacy level 2 and above (another reason the MAC can be missing: the caller may not read the devices there, or the node's level hides clients). The command line reads the kernel's neighbor table only, and has no router lists: for a device a router recognizes, ask the server (`GET /api/v1/explain`, or the UI's Explain).
- `GET /api/v1/clients/{address}/identity` (and the agent tool `identify_device`) says how an address is recognized now, in `recognition`: the device, how, and the MAC a device at that address could be named by (`mac`, `macFrom`, `macShared`, `macRandomized`). The MAC is shown only to a caller who may read the devices (the same rule as for explain), `macShared` is true when a router reports the MAC at more than one address or the node's own neighbor table holds it at more than one, and `recognition` is left out at query-log privacy level 2 and above. When a router's entry for the address reaches the node but no MAC is offered, `macWithheld` says why (`router_stale`, `router_uncertain`, `unusable_mac`, `member_withheld` or `router_macs_off`, as [Naming devices in the UI](#naming-devices-in-the-ui) explains); it says that a router lists the address, so it goes only to a caller who may read the devices, as the MAC does. `macRandomized` (a made-up Wi-Fi address) is shown with `device` and `identifiedBy` to every caller who may read identities, including one who may not read MACs: one bit that names no device and no MAC.
- `-` marks rules from lists the device's groups don't use, so you can see what another group would get. `!` after `allow`/`block` marks `$important` rules.
- It reads the config and the data directory (the newest compiled snapshot and the stored lists), so it works whether or not the server is running. A server that hasn't loaded the newest snapshot yet may still be using the previous one.
- Line numbers come from the stored copy of each list. If a list was downloaded again after the snapshot was compiled, the output says so.
- **The names an answer points to (`chain`).** Besides the name you asked, Explain lists the names that the answer this node still has cached points to with CNAME records, in answer order, and decides each as the server decides a CNAME target (see [Blocking](#blocking)): quick rules first, then the lists, for the type asked. The first name that is blocked replaces the answer, and the names after it are `not_checked`. While blocking is paused for the client's group no list decides (the names say so), and a quick allow still applies. The API's `GET /api/v1/explain` has them in `chain`, a list of `{name, target, outcome, list, rule, note}`: `outcome` is `blocked`, `allowed`, `resolved` (no rule applies) or `not_checked`, `list` is the list or `quick rule: ...` that decides, `rule` is `domain`, `modifier`, `regex` or `quick`, and `note` names the listed name and, for a blocked one, its line. The explanation's own `outcome` stays about the name you asked; when a name it points to is blocked, `summary` starts with that ("the name is allowed, but the name it points to, `thirdparty.example`, is blocked by list `ads`..."). At most eight names are listed, the blocked one always.
- **Where `chain` comes from, and when it is empty.** It is read from the answer cached on the node that answers the request, so a name that was not asked on this node yet, or whose cached answer is no longer fresh, has none: `chainNote` says why. Explain reads only fresh answers: the server can still serve a stale answer (serve-stale, above), and the CNAME check applies to it as it does to any answer being served. Query the name again (from a device or with `dig`), then explain it. In a cluster it is that node's cache, and another node may hold another answer. It is not shown at query-log privacy level 1 and above (names are hashed there), when the explained name is blocked or answered here without an upstream, or when the answer has no CNAME. The answer comes from the cache entry for the client's upstream group, without DNSSEC-wanted (DO) or checking-disabled (CD) flags; an answer cached per client subnet (`ecs = "client"`) is whichever the cache finds first. The answer filter (`answers`, FLT-015) is not part of it: an answer that group replaced shows no blocked name. The command line `telltale explain` has no cache to read, so its `chain` is always empty; ask the server (the web UI or `GET /api/v1/explain`).
- **In the web UI.** A query log row that was blocked for a name its answer points to shows `cname` as its rule (hover for the hint), and its button, **Which name?**, opens **Explain & rule**. The drawer's **Names it points to** lists each name with what happens to it; for one a list blocks it offers **Allow {name} for everyone**, a global quick allow of that name (not of the name you asked), with **Undo**. The explanation does not change by itself: after you allow a name, explain again, because a name later in the chain may block too. A name a quick rule blocks links to **Quick rules** instead.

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

Settings: `[simulate]` (Settings → Query handling → Change simulation in the UI): `enabled`, `plans_by_default` (agents' plans simulate even when they don't ask, see [Plans and approval](running/web-ui-api-and-agents.md#plans-and-approval)), `max_secs` (1 to 300, default 20), `max_rows` (at least 1,000, default 2,000,000), and `default_window` (default `24h`, at most `7d`). Metrics: `telltale_simulations_total{outcome}`, `telltale_simulation_duration_seconds`, `telltale_simulation_rows_total`.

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

Reverse lookups of private addresses (`20.1.168.192.in-addr.arpa`: the ranges `10/8`, `172.16/12`, `192.168/16`, `100.64/10`, `169.254/16`, `127/8`, `0/8`, `fc00::/7`, `fe80::/10` and `::1`) describe your network, so they don't leave it unless you say where they go. Local records and zones answer first. Any `[[route]]` that matches one forwards it: a route for your reverse zone (see [Routing](#routing-conditional-forwarding)), for `arpa` or `.`, or a `match_group` or `match_qtype` route. A group's own `upstreams` ([Upstream servers per group](#upstream-servers-per-group)) doesn't: the group's devices get NXDOMAIN for them, as every other device does, while their other names go to the group's servers.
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

<!-- stubs:begin Routing (conditional forwarding) -->
## Routing (conditional forwarding)
Moved to [Encrypted DNS, upstreams and DNSSEC](running/encrypted-dns-and-upstreams.md#routing-conditional-forwarding).

### Stub zones (the zone's own servers)
Moved to [Encrypted DNS, upstreams and DNSSEC](running/encrypted-dns-and-upstreams.md#stub-zones-the-zones-own-servers).
<!-- stubs:end Routing (conditional forwarding) -->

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
  which with [validation](#dnssec-validation) off is the upstream's claim, not a check made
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

<!-- stubs:begin DNSSEC validation -->
## DNSSEC validation
Moved to [Encrypted DNS, upstreams and DNSSEC](running/encrypted-dns-and-upstreams.md#dnssec-validation).
<!-- stubs:end DNSSEC validation -->

<!-- stubs:begin Clusters -->
## Clusters
Moved to [Running a cluster](running/cluster.md#clusters).

### Compare nodes
Moved to [Running a cluster](running/cluster.md#compare-nodes).
<!-- stubs:end Clusters -->

<!-- stubs:begin Upgrading from the cluster -->
## Upgrading from the cluster
Moved to [Running a cluster](running/cluster.md#upgrading-from-the-cluster).
<!-- stubs:end Upgrading from the cluster -->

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
and `DELETE` to end it (`id` is `local`, or a node's ID, site, or pod name). Maintenance is the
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
  cluster's nodes, and [excluded](running/monitoring.md#keeping-names-and-devices-out-of-the-log) devices.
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

<!-- stubs:begin Monitoring -->
## Monitoring
Moved to [Monitoring and alerts](running/monitoring.md#monitoring).

### Service health page
Moved to [Monitoring and alerts](running/monitoring.md#service-health-page).

### Traffic map
Moved to [Monitoring and alerts](running/monitoring.md#traffic-map).

### Where does time go?
Moved to [Monitoring and alerts](running/monitoring.md#where-does-time-go).

### Heatmap
Moved to [Monitoring and alerts](running/monitoring.md#heatmap).

### Flow
Moved to [Monitoring and alerts](running/monitoring.md#flow).

### Wall display
Moved to [Monitoring and alerts](running/monitoring.md#wall-display).

### Change markers
Moved to [Monitoring and alerts](running/monitoring.md#change-markers).

### Host resources
Moved to [Monitoring and alerts](running/monitoring.md#host-resources).

### Service-level objectives
Moved to [Monitoring and alerts](running/monitoring.md#service-level-objectives).

#### Who spent it?
Moved to [Monitoring and alerts](running/monitoring.md#who-spent-it).

### Listener checks
Moved to [Monitoring and alerts](running/monitoring.md#listener-checks).

### Upstream truth checks
Moved to [Monitoring and alerts](running/monitoring.md#upstream-truth-checks).

### Query events
Moved to [Monitoring and alerts](running/monitoring.md#query-events).

### Query log
Moved to [Monitoring and alerts](running/monitoring.md#query-log).

### Keeping names and devices out of the log
Moved to [Monitoring and alerts](running/monitoring.md#keeping-names-and-devices-out-of-the-log).

### Internal names
Moved to [Monitoring and alerts](running/monitoring.md#internal-names).

### OpenTelemetry (OTLP)
Moved to [Monitoring and alerts](running/monitoring.md#opentelemetry-otlp).

### Exemplars and traces
Moved to [Monitoring and alerts](running/monitoring.md#exemplars-and-traces).

### dnstap
Moved to [Monitoring and alerts](running/monitoring.md#dnstap).

### Event sinks
Moved to [Monitoring and alerts](running/monitoring.md#event-sinks).
<!-- stubs:end Monitoring -->

<!-- stubs:begin Device anomalies -->
## Device anomalies
Moved to [Monitoring and alerts](running/monitoring.md#device-anomalies).

### A device's rhythm
Moved to [Monitoring and alerts](running/monitoring.md#a-devices-rhythm).

### A device's day
Moved to [Monitoring and alerts](running/monitoring.md#a-devices-day).

### Acknowledging findings
Moved to [Monitoring and alerts](running/monitoring.md#acknowledging-findings).

### Muting a kind of finding for a device
Moved to [Monitoring and alerts](running/monitoring.md#muting-a-kind-of-finding-for-a-device).
<!-- stubs:end Device anomalies -->

<!-- stubs:begin Alerts -->
## Alerts
Moved to [Monitoring and alerts](running/monitoring.md#alerts).

### Groups on their backups
Moved to [Monitoring and alerts](running/monitoring.md#groups-on-their-backups).

### Telegram
Moved to [Monitoring and alerts](running/monitoring.md#telegram).

### Email
Moved to [Monitoring and alerts](running/monitoring.md#email).
<!-- stubs:end Alerts -->

<!-- stubs:begin Web UI -->
## Web UI
Moved to [Web UI, API and agents](running/web-ui-api-and-agents.md#web-ui).

### Language
Moved to [Web UI, API and agents](running/web-ui-api-and-agents.md#language).

### Domain icons
Moved to [Web UI, API and agents](running/web-ui-api-and-agents.md#domain-icons).

### Language packs (for translators)
Moved to [Web UI, API and agents](running/web-ui-api-and-agents.md#language-packs-for-translators).

### Health
Moved to [Web UI, API and agents](running/web-ui-api-and-agents.md#health).

### Service health overview
Moved to [Web UI, API and agents](running/web-ui-api-and-agents.md#service-health-overview).

### Changing the configuration in the UI
Moved to [Web UI, API and agents](running/web-ui-api-and-agents.md#changing-the-configuration-in-the-ui).
<!-- stubs:end Web UI -->

<!-- stubs:begin API -->
## API
Moved to [Web UI, API and agents](running/web-ui-api-and-agents.md#api).

### From the shell: `telltale ctl`
Moved to [Web UI, API and agents](running/web-ui-api-and-agents.md#from-the-shell-telltale-ctl).
<!-- stubs:end API -->

<!-- stubs:begin AI agents and automation -->
## AI agents and automation
Moved to [Web UI, API and agents](running/web-ui-api-and-agents.md#ai-agents-and-automation).

### MCP (Model Context Protocol)
Moved to [Web UI, API and agents](running/web-ui-api-and-agents.md#mcp-model-context-protocol).

### Analytics in one query (vqlog)
Moved to [Web UI, API and agents](running/web-ui-api-and-agents.md#analytics-in-one-query-vqlog).

#### Removing things
Moved to [Web UI, API and agents](running/web-ui-api-and-agents.md#removing-things).

### Plans and approval
Moved to [Web UI, API and agents](running/web-ui-api-and-agents.md#plans-and-approval).
<!-- stubs:end AI agents and automation -->

<!-- stubs:begin Users and sign-in -->
## Users and sign-in
Moved to [Users, roles and sign-in](running/users-and-sign-in.md#users-and-sign-in).

### Audit log
Moved to [Users, roles and sign-in](running/users-and-sign-in.md#audit-log).
<!-- stubs:end Users and sign-in -->

<!-- stubs:begin Reload without restarting -->
## Reload without restarting
Moved to [Installing and operating](running/install-and-operate.md#reload-without-restarting).

### Reload in Docker
Moved to [Installing and operating](running/install-and-operate.md#reload-in-docker).
<!-- stubs:end Reload without restarting -->

<!-- stubs:begin Stop -->
## Stop
Moved to [Installing and operating](running/install-and-operate.md#stop).
<!-- stubs:end Stop -->

<!-- stubs:begin Logging -->
## Logging
Moved to [Installing and operating](running/install-and-operate.md#logging).
<!-- stubs:end Logging -->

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
