# Blocking and allowing

Filter lists, quick rules, and finding out why a name was blocked.

Back to [running.md](../running.md).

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
- **Behind an egress proxy:** `[outbound] proxy` (also under **Settings → System → Outbound proxy**) carries URL list downloads and the update check through an HTTP CONNECT or SOCKS5 proxy, with credentials in the URL if needed (sent verbatim, not percent-decoded, and never shown back in the UI/API). It is one setting for both, updates on reload without a restart, and leaves inline rules and local files unaffected. A cluster shares it; `node_only = true` under `[outbound]` keeps a node's own ([Running a cluster](cluster.md)). `http://` proxies tunnel via `CONNECT`, so `https://` list URLs are recommended (or the proxy must allow `CONNECT` on the target port). The list's size, invalid-line and shrink checks are unchanged.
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
- To refresh every list now instead of waiting for `refresh_secs` (like `pihole -g`), send `SIGUSR1` (`kill -USR1 <pid>`, in Docker the same way as a [reload](install-and-operate.md#reload-in-docker), with `-USR1`). Unchanged lists cost one conditional request each, and the filter is recompiled only if something changed.

Fetch now, outside the server (same config and data directory):
```sh
telltale lists fetch -c telltale.toml
# list                     result            bytes      lines  note
# hagezi-pro               updated         5049934     227434
# manual                   unchanged            39          2
```
### Mirrors

A URL list can have other addresses of the same list, tried when its `url` fails:

```toml
[[list]]
name = "ads"
url = "https://lists.example.org/ads.txt"
mirrors = ["https://mirror.example.net/ads.txt"]   # up to 4, https only
```

**Built-in mirrors.** HaGeZi's block lists need no `mirrors`: TelltaleDNS knows the author's addresses (GitHub, its spellings and jsDelivr; the author's mirrors on GitLab and Codeberg). A list configured at any of them gets the others, so it may be fetched from an address that isn't in your configuration. Only the author's own accounts are built in. To turn this off:

```toml
[filter]
known_mirrors = false
```

`mirrors = []` on one list turns it off for that list; a list of your own addresses replaces the built-in ones. Both apply without a restart, and both are in the web UI (**Lists**: the list's form, and **Download and limit defaults**).

**How it works.** `url` is asked first at every refresh. Another address is tried only when `url` fails (no answer, an HTTP error, a timeout) or serves something that isn't a list: not for an unchanged list, a download held after shrinking, one over the size limit, a full disk, or a proxy that is down. A dead `url` counts as a failure (health and alerts, as for any list) also while the copy you have stays because every mirror is behind it. A copy from another address is taken only if:

- it is a usable list, and it is not older than the copy you have (by the date in its header; up to 2 days older counts as a mirror lagging, and the newer copy simply stays);
- it isn't far smaller (`max_shrink_percent`) or more than twice the size of the last copy from `url`, so the limits hold in total and not only from one mirror copy to the next. When the list's error says **Refresh now takes it**, one press takes that copy (with several such mirrors, the one nearest in size). While another address has a copy nearly as new as yours a press doesn't take it, and the error says to set `url` to that mirror's address instead;
- from a built-in mirror, it holds plain block rules only: no exceptions, no regex rules, no modifiers other than `$denyallow` and `$dnstype`, and no rule for all of `com`, `net`, `org` or `arpa`. Your own `mirrors` aren't limited.

The addresses built in for a list count as the same list: changing `url` from one of them to another keeps these comparisons, and a much shorter download from the new address waits for a second look.

These checks limit what a mirror can do; they don't make one as good as the original. A built-in mirror that passes them could still add many names, including ones chosen to break something (up to double the rules), or leave out up to half. A node with no copy yet has nothing to compare with, so it takes a mirror's copy whatever its size and date.

**When `url` works again** it takes the list back. If its copy is older than the one in use, it is taken when that is what `url` publishes now: newer than anything this node got from `url` before, or the same as before if the switch was less than two days ago (or two refresh intervals, if longer). Otherwise (`url` rolled back to before what this node last saw there, or the same copy after a long absence) the list waits: up to two days behind, quietly; more, it says so, and **Refresh now** takes the older copy. The limit of this: an older copy that is still newer than the last one this node got from `url` is taken, however far behind the mirror's it is, and a node that never had a copy from `url` takes whatever `url` returns with in those first two days.

**What the page shows.** A list with mirrors says **Primary** or **Mirror** and the host the copy in use came from, also when that is simply its configured address. The suggested HaGeZi lists use the author's GitHub address, so they show **Primary: raw.githubusercontent.com** while it answers; a list configured on the GitLab or Codeberg address shows **Mirror**. When it came from another address than `url`, the row says since when and why. Under a list with mirrors, **2 mirrors (built-in)** or **(from your config)** opens their addresses in the order they are tried; the one that gave the copy in use is marked **in use** (none is when it came from `url`, the list is off, or two of them are on that host). The same is in `GET /api/v1/lists` (`mirrors`, `mirrorsFrom`, `servedFrom`), in the log (`from="mirror"`; a warning when a list leaves its own address), and in the metrics `telltale_list_mirror_in_use{list}` and `telltale_list_fallback_in_use{list}`. In a cluster, replicas show the primary's state.

**Going back to an earlier version:** remove `mirrors` and `known_mirrors` from your files and saved settings first; an earlier version refuses them. That includes `mirrors = []`, which the web UI saves when **Use the built-in mirrors, if there are any** is unticked: an earlier version skips a saved list that has it, so tick the box again first.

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
- **Sizing memory limits.** Steady state, the filter costs about 20 bytes per blocked name on top of a 13.7 to 16.1 MiB base: 30–35 MiB with HaGeZi Pro + OISD big + StevenBlack (430k names), about 50 MiB with 2.7M names on a Pi 4 (October 2026, [measurements](../v1-gate.md)). Compiling needs much more for a few seconds: about 110 MiB peak for those three lists, and about 300 MiB for 2.7M names. If you set a container memory limit, leave room for that peak (at least 256 MiB for list sets over ~1M names), or the process can be killed mid-compile. Limiting compile memory automatically is planned (ADR-025).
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
With `custom_ip`, a long `block_ips` list may not fit in a UDP reply: the client is then told to ask again over TCP (a truncated reply) and gets the block answer there. Only a list too long for any DNS message gives SERVFAIL.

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

Metrics: `telltale_queries_total{status="blocked"}` (including CNAME blocks), `telltale_filter_paused_until_seconds{group}`, `telltale_filter_lookup_index_bytes` (0 while the index is being built), `telltale_filter_snapshot_version`, `telltale_filter_rules`, `telltale_filter_compile_seconds`, `telltale_list_entries{list}`, `telltale_list_source_bytes`, `telltale_list_last_success_timestamp_seconds`, `telltale_list_last_change_timestamp_seconds`, `telltale_list_fetch_consecutive_failures`, and for lists with [mirrors](#mirrors) `telltale_list_mirror_in_use` and `telltale_list_fallback_in_use`, each labeled `{list}`, and `telltale_list_manual_total{op,result}` (Check now and Refresh now run on the node). Inline lists (`rules = [...]`) are never fetched, so they have no `telltale_list_last_success_timestamp_seconds`. A list that is **disabled** (`enabled = false`) isn't exported at all: its fetch state is kept, so enabling it again brings the values back, but nothing alerts for a list nobody is fetching. The Helm chart has two alerts for a list that fails to refresh. `TelltaleDNSListStale` is for a list whose last good copy is over two days old and whose latest refresh failed:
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
url = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/ultimate.txt"
mode = "shadow"          # enforce (the default) or shadow
```
- **What you see:** the **Lists** page marks it *shadow*, and **Would have blocked** shows, per shadow list, how many queries it would have blocked, from how many devices, the names most often, and the last one. When those are names you want gone, change `mode` to `enforce` (or edit the list on the Lists page). `GET /api/v1/analytics/shadow-lists`, the MCP tool `shadow_lists`, and `telltale_list_shadow_hits_total{list}` have the same.
- **How:** shadow lists sit in the compiled snapshot but in no group's enforcing set. For each query answered normally, the telemetry thread asks the filter again with the device's group's lists plus its shadow lists; a block by a shadow list is counted. It respects groups (a shadow list only counts for groups that would use it), allow lists, and `$client`-style rules. It never runs on the query path; with no list in shadow mode it does nothing. A very busy server may skip some (dropped events are counted), never slow down. Counts start at each restart. In **explain**, a shadow list's rules say *shadow*.
- **Likely over-blocking** (on the same page, `GET /api/v1/analytics/overblocking`, the MCP tool `overblocking_suspects`): blocked names that someone seems to want. *Allowed soon after* counts devices that got the name answered within 10 minutes of a block (you paused blocking, or allowed it); *retry bursts* count devices asking for it 10 or more times within a minute while it was blocked (apps that break retry; ad libraries do too, so it's the weaker sign). With the lists that blocked them: candidates for an allowlist, or a sign a list is too aggressive.
- Names follow the query log's privacy level (hashed at 1 and above); devices aren't counted at 2 and above.
- Like every list, a shadow list is checked once the snapshot is compiled (a few seconds after start or a change): queries answered before that aren't counted. `telltale explain` marks its rules with `~`.

## Quick rules
A quick rule allows or blocks a site, and everything under it, for one device, a group, or everyone. It can last for a while or until you remove it. Some uses:
- unblock a game's server on one phone for an evening;
- block a video site on the kids' tablets until tomorrow;
- allow something a list blocks by mistake while you report it.

**Making one:**
- In the **query log**, press **Allow…** on a blocked row, or **Explain & rule** on any query and use **Make a quick rule**. **Allow…** opens the form and saves nothing: it starts for the one device the row came from (or the group a placed workload is in), for 1 hour, and a rule for everyone is a choice you make on the form (with no end as well, a line says so before you save). The duration list starts at **5 minutes**. After you save a rule that has an end, the confirmation says when it ends and offers **End now**, **Keep for 1 hour** and **Keep until I remove it**; they act on the rule as it was saved, not on the fields as they are by then. A row with no recorded client address (query-log privacy level 2), or a device recognized by client ID that has no name now, starts with nothing chosen, and **Save rule** waits until you name a device or choose a group or everyone. When a device covers a network, the form says so ("covers a network"). If you change the form and save again, the first rule is still active: the drawer says so, and it is listed on Quick rules, where **End now** ends it. The buttons under a saved rule stay after its end time: **Keep** on a rule that has already ended and been swept makes it again, as a new rule with the same ID, so use it only while the rule is still listed. Making rules needs the Operator role, and the buttons are hidden while Git is the authority. The site is filled in, and so is who it's for (see below): the device TelltaleDNS recognizes at the address; when it recognizes none, a device you named that the log names, but only if its own IP (or network) holds the address or its MAC address could be this one (when TelltaleDNS knows the address's MAC, the device's MAC must be that one, and a device known only by a client ID is never taken this way); otherwise the address itself. Where TelltaleDNS can tell, a name that merely matches what a router calls another device doesn't count. For a Kubernetes workload the rule starts for its group, as it is now, only when an operator placed the workload in one (a pod or namespace label, or a rule: the form says which); a workload that falls to its network's group or `default` starts from the pod's address instead, because a rule for that group would cover every device in it. Put the workload in a group first (click its name, then **Add to group…**) to make a rule for all its pods. For a query of a device recognized by client ID (the row shows its name with a **client ID** tag), the rule starts for the device by its name, with no explanation: the address in the log may be a proxy's, which many devices share, and typing that address as the device shows a warning (see [Devices recognized by client ID in the per-device views](devices-and-groups.md#devices-recognized-by-client-id-in-the-per-device-views)).
- On the **Quick rules** page (Filtering & DNS), which also lists what's in effect with a countdown, who made each rule, and Edit and Remove buttons (**End now** instead of Remove for a rule that has an end).

**Who a rule can be for:**
- a **named device** (a `[[client]]`, or one you named with **Name this device…**), by its name in any case;
- an **IP address**, or a **network** such as `192.168.1.0/24`;
- a **group**, or everyone.

The name the query log shows for a device nobody named here (for example `LGwebOSTV`) is what your router's DHCP or the device itself over mDNS calls it. It's good for recognizing the device, but it isn't a device TelltaleDNS knows, so a rule can't be for it: the form fills in the address and shows that name beside it ("shown in the log as …"), and the API refuses it (422) with a hint that names the address, or, when that address is a device you named, says to use its name. A MAC address typed as the device gets words of its own: name the device with that MAC in its `match` list, then use the name. Whether a rule is accepted never depends on a node's own router or mDNS tables, so every node gives the same answer; only the hint reads them (an agent token without `querylog:read` gets the plain hint, also from a replica that forwards the change to the primary; during a rolling upgrade an older node shows the plain hint to everyone).

A rule for an address stops matching when the address changes (a new lease, a phone's private Wi-Fi address). Two ways to keep it:
- give the device a fixed address in your router (a DHCP reservation);
- **name the device** (click its address, then **Name this device…**) and make the rule for the name. Naming recognizes the device by the address it has now, so the name alone doesn't survive an address change, unless you name it by its MAC address, which follows the device when your router or the neighbor table sees it (**Name this device…** offers it when it knows the MAC: see [Naming devices in the UI](routers.md#naming-devices-in-the-ui)). What the name saves otherwise is the rules: change the device's `match` list once (in the config file, or `PUT /api/v1/clients/{name}`) instead of every rule. A device recognized by its MAC address (`match = ["aa:bb:cc:dd:ee:ff"]`) keeps its rules when its address changes, where TelltaleDNS can see MAC addresses (see **How a query's device is recognized** under Groups and devices).

In the **Why?** drawer, when the form holds an address and your router reports one MAC address for it (this node's router, or another full cluster member's), the form says so: name the device by its MAC address to make rules follow it. Its **Name this device…** opens the naming dialog with that MAC chosen, and once the device is named, the rule is for its name. There's no such hint for a MAC only this server's neighbor table holds (other servers, and a node in Docker or Kubernetes, don't see it), for a MAC reported at more than one address, or where the MAC isn't shown (query-log privacy level 2 and above).

**Changing one:** press **Edit** on the rule. The form opens filled in, with the same preview as for a new rule, and **Save changes** replaces the rule under the same ID, so it applies on the next query. The rule keeps who made it and when (the audit log records who changed it, with the rule before and after). The end time stays as it was (**Keep the current end**) unless you pick a new duration, which counts from now. There is no Edit for rules in a config file (change the file), or for a rule made through the API for several devices or groups (use `PUT /api/v1/rules/{id}`).

**How they decide:**
- Quick rules decide **before any list**, on the next query. The lists aren't recompiled.
- When several match, a rule for the **device** beats a rule for its **group**, which beats a rule for **everyone**.
- Within one of those, the more specific site wins (`docs.example.com` over `example.com`), then allow over block.
- They also decide CNAME targets, so blocking `videos.example` catches a name that's a CNAME to it.
- A group whose blocking is paused gets no blocks from quick rules either.

**Expiry and history:**
- A rule with an end time stops applying at that moment on every node, by each node's clock (the Cluster page flags clock drift). The end is a clock time, set once by the node that takes the change (the primary, in a cluster) and compared by each node with its own clock. A node whose clock is wrong ends a rule early or late: a Raspberry Pi without a battery-backed clock can run with a time far in the past after it starts, until it has set its clock (NTP or its time service); a timed rule is then still in force there when it should have ended, and it ends once the clock is set. A 5-minute rule is the most sensitive to this, so keep time synchronization running on every node. The Cluster page flags a node whose clock is 2 s or more away, and `telltale_clock_steps_total` counts the steps a node's event clock followed.
- A change reaches every node within seconds, unless staged rollouts are on: with canary nodes set, the other nodes take a change only after the bake (5 minutes by default), so a 5-minute rule may reach them about when it ends. **End now** and **Keep** are changes like any other and are held back the same way. Block answers carry the group's `block_ttl` (60 s by default) and devices keep answers on their own, so a rule this short may never be seen by a device that asks rarely.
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
- which rule decides, and a quick rule that decides before the lists (`decidedBy`, `decidingRule`), with the list rules it overrides marked `overridden` (the web UI dims them, as it dims the rules of a list this client doesn't use);
- where the query would be forwarded;
- what [rebinding protection](devices-and-groups.md#rebinding-protection) and `block_answer_ips` do with the answer, and whether the name is exempt.

It follows the same steps as the server, in the same order: access checks, local records and authoritative zones (a local CNAME to a name that is not local data is decided on its target), quick rules, a schedule that blocks everything for the group, list `$dnsrewrite` rules (which win over blocking), the lists, then the group's `[[group.rewrite]]` entries and safe search. When one of the later steps answers the query instead of a list, the outcome and summary say which.

```sh
telltale explain ad.doubleclick.net --client 192.168.1.50 -c telltale.toml
# ad.doubleclick.net A from 192.168.1.50
# client   tablet (identified by ip); groups: kids
# outcome  ALLOWED: allowed by list family-allow; resolved normally
# rules    snapshot 1, in precedence order (* decides, = overridden: matches but is not applied, - list not used by this client, ~ shadow list: counted, never blocks)
#   * allow  family-allow         doubleclick.net (and subdomains)
#              family-allow:1  @@||doubleclick.net^
#   - block  stevenblack          ad.doubleclick.net (and subdomains)
#              stevenblack:7102  0.0.0.0 ad.doubleclick.net
# route    upstream group default (default)
```
- Options: `-t AAAA` for another query type, `--mac aa:bb:cc:dd:ee:ff` or `--client-id` to explain for a device recognized that way, and `--json` for the same data as JSON (the format the API's `GET /api/v1/explain` returns).
- **Recognized by a MAC address:** `identified by` says how: `neighbor_mac` (a MAC the kernel's neighbor table, or `--mac`, gave) or `router_mac` (a MAC a router reported, this node's or another full member's). The API's `GET /api/v1/explain` also says where the MAC comes from, in `client.macFrom`: `given` (the request's), `neighbor`, `router` or `peer`. `client.mac` and `client.macFrom` are shown only to a caller who may read the devices (a person signed in with a session or an API token of any role, or an agent token with `config:read` that isn't restricted to a group; a display session isn't one), unless the caller gave the MAC, and not at query-log privacy level 2 and above (another reason the MAC can be missing: the caller may not read the devices there, or the node's level hides clients). The command line reads the kernel's neighbor table only, and has no router lists: for a device a router recognizes, ask the server (`GET /api/v1/explain`, or the UI's Explain).
- `GET /api/v1/clients/{address}/identity` (and the agent tool `identify_device`) says how an address is recognized now, in `recognition`: the device, how, and the MAC a device at that address could be named by (`mac`, `macFrom`, `macShared`, `macRandomized`). The MAC is shown only to a caller who may read the devices (the same rule as for explain), `macShared` is true when a router reports the MAC at more than one address or the node's own neighbor table holds it at more than one, and `recognition` is left out at query-log privacy level 2 and above. When a router's entry for the address reaches the node but no MAC is offered, `macWithheld` says why (`router_stale`, `router_uncertain`, `unusable_mac`, `member_withheld` or `router_macs_off`, as [Naming devices in the UI](routers.md#naming-devices-in-the-ui) explains); it says that a router lists the address, so it goes only to a caller who may read the devices, as the MAC does. `macRandomized` (a made-up Wi-Fi address) is shown with `device` and `identifiedBy` to every caller who may read identities, including one who may not read MACs: one bit that names no device and no MAC.
- `-` marks rules from lists the device's groups don't use, so you can see what another group would get. `!` after `allow`/`block` marks `$important` rules.
- It reads the config and the data directory (the newest compiled snapshot and the stored lists), so it works whether or not the server is running. A server that hasn't loaded the newest snapshot yet may still be using the previous one.
- Line numbers come from the stored copy of each list. If a list was downloaded again after the snapshot was compiled, the output says so.
- **The names an answer points to (`chain`).** Besides the name you asked, Explain lists the names that the answer this node still has cached points to with CNAME records, in answer order, and decides each as the server decides a CNAME target (see [Blocking](#blocking)): quick rules first, then the lists, for the type asked. The first name that is blocked replaces the answer, and the names after it are `not_checked`. While blocking is paused for the client's group no list decides (the names say so), and a quick allow still applies. The API's `GET /api/v1/explain` has them in `chain`, a list of `{name, target, outcome, list, rule, note}`: `outcome` is `blocked`, `allowed`, `resolved` (no rule applies) or `not_checked`, `list` is the list or `quick rule: ...` that decides, `rule` is `domain`, `modifier`, `regex` or `quick`, and `note` names the listed name and, for a blocked one, its line. The explanation's own `outcome` stays about the name you asked; when a name it points to is blocked, `summary` starts with that ("the name is allowed, but the name it points to, `thirdparty.example`, is blocked by list `ads`..."). At most eight names are listed, the blocked one always.
- **Where `chain` comes from, and when it is empty.** It is read from the answer cached on the node that answers the request, so a name that was not asked on this node yet, or whose cached answer is no longer fresh, has none: `chainNote` says why. Explain reads only fresh answers: the server can still serve a stale answer (serve-stale, above), and the CNAME check applies to it as it does to any answer being served. Query the name again (from a device or with `dig`), then explain it. In a cluster it is that node's cache, and another node may hold another answer. It is not shown at query-log privacy level 1 and above (names are hashed there), when the explained name is blocked or answered here without an upstream, or when the answer has no CNAME. The answer comes from the cache entry for the client's upstream group, without DNSSEC-wanted (DO) or checking-disabled (CD) flags; an answer cached per client subnet (`ecs = "client"`) is whichever the cache finds first. What the group's answer filter does with the addresses is said apart (next point). The command line `telltale explain` has no cache to read, so its `chain` is always empty; ask the server (the web UI or `GET /api/v1/explain`).
- **Rebinding protection and `block_answer_ips` (`answerFilter`).** For an address question (A, AAAA, HTTPS, SVCB) that is looked up, from a group that filters addresses, the summary and `answerFilter` say what happens: `refused` (with the address, from the answer this node has cached for the client's upstream group), `passes`, `unknown` (no fresh cached answer to check, so the addresses are only known after the lookup: the command line has no cache to read and says this), `paused`, or `not_checked` (a name the answer points to blocks it first). `exemptBy` is `rebinding_allow` or `route`, and `exemptDomain` the entry or the route's domain. An allow rule does not exempt a name. For a name answered through a local CNAME or a rewrite, it speaks of the target. When the cached answer is refused, its records are not listed as the answer (`records`).
- **In the web UI.** A query log row that was blocked for a name its answer points to shows `cname` as its rule (hover for the hint), and its button, **Which name?**, opens **Explain & rule**. The drawer's **Names it points to** lists each name with what happens to it; for one a list blocks it offers **Allow {name}…**, which opens the quick rule form for that name (not the name you asked), for the row's device and 1 hour, and saves nothing until you press **Save rule**. After you save, the drawer asks again and shows the hop as allowed; a name later in the chain may block too. The drawer has two parts: **Recorded**, from the log row alone (a name the server reads when the row is read, such as a list, group, upstream or device name, is marked "named now"), and **Decision now**, the answer the server gives today. A quick rule that decides is the starred row, with who it is for, when it was made and when it ends; a list rule that an earlier step supersedes is marked **overridden** and has no star (`winner` stays as it was for older clients). In a cluster the drawer says which node worked the answer out (`evaluatedOn`) and when the row comes from another node. At query-log privacy level 2 and above the names in the log are hashed, so the Recorded part shows what the log has. A name a quick rule blocks links to **Quick rules** instead.
