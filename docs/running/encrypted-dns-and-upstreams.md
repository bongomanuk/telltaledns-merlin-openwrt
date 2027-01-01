# Encrypted DNS, upstreams and DNSSEC

Encrypted DNS for your devices, upstream servers and presets, recursive resolution, routing and DNSSEC validation.

Back to [running.md](../running.md).

## Upstream presets
Instead of looking up addresses, start from a preset:
```sh
telltale presets list                                   # Cloudflare, Google, Quad9, AdGuard, Control D, NextDNS, AliDNS, DNSPod, DNS4EU, ...
telltale presets show quad9 --proto tls,https --group default >> telltale.toml
telltale presets show nextdns --param profile=abc123    # templated presets need your account ID
```
`show` prints explicit `[[upstream]]` entries plus a `fastest` group. Your config always lists exactly what's used and never depends on the catalog, which only helps you write it. The catalog covers every Pi-hole preset plus the common encrypted resolvers; a nightly job checks that every entry still answers. That includes the DoQ (`quic://`) endpoints.

The guided installer's upstream choices and the catalog's providers are also served as data, for the web UI and for scripts: `GET /api/v1/presets/upstreams` (any signed-in role, or an API token with the `config:read` permission) answers `{"sets": [...], "providers": [...]}` and stores nothing. A *set* is one of the installer's choices (1 to 7 and 9): its English wording, the strategy the installer writes for it (`failover` for one member, `fastest` for several) and the entries it writes, under the installer's names (`cloudflare`, `cloudflare-2`, ...), so a node set up with that choice already holds them. A *provider* is a preset of the catalog that needs no ID of your own (`nextdns` and `controld` are not listed), with the entries `telltale presets show` writes for each of DNS over TLS, DNS over HTTPS and plain DNS that it offers (plain DNS lists its IPv4 addresses only). An entry has the keys of `PUT /api/v1/upstreams/{name}`: `url` and, where it applies, `tls_server_name` and `bootstrap`. To use one, send each entry to that route and then the group to `PUT /api/v1/upstream-groups/{name}`, every call with `If-Match` set to the configuration version the last answer gave, so a change made meanwhile is refused instead of overwritten. Each call applies at once: if one fails, the upstreams already sent stay (they are not used for answers until a group lists them), and sending the same entries again changes nothing. In the web UI, the **Upstream servers** card does this on its **Suggested upstreams** tab (for operators; where the cluster's configuration comes from Git, the tab lists the same choices without buttons, and a note says to add what you want to the configuration in your Git repository): the sets, a **Your own server** card that opens the usual form, and the providers. **Choose** opens a preview of the exact entries, each marked *New*, *Already there* (the same address is stored under some name, so it is skipped and the group uses that name) or *Changes* a server of the same name (saving replaces the whole server, so its other settings go too; the preview shows the old address beside the new one and says so), and of the group `default`: add to its members, replace them, or leave it alone (it is created when it does not exist). **Add** makes the calls above, and the preview says why it cannot when a `parallel` group would have fewer members than its fanout or a new member is already a backup. If a call fails, the page names what was saved and what was not, nothing is rolled back, and **Add** again sends only the rest.

`alidns` (AliDNS, Alibaba Cloud) and `dnspod` (DNSPod Public DNS, Tencent) are free public recursive services. No filtering is documented for either, and the `FILTERS` column of `presets list` reads `none`. `alidns` lists the plain DNS addresses its provider documents for the free service, IPv4 and IPv6, and no encrypted endpoint: queries sent to it are not encrypted, and `telltale presets show alidns --proto tls,https` ends with the error `no usable endpoints for the chosen options` instead of printing plain DNS entries. `dnspod` adds DNS over TLS (`dot.pub`) and DNS over HTTPS (`doh.pub`), and its documentation places its first-level cache nodes in mainland China. `telltale presets show dnspod` without `--proto` puts the plain UDP addresses in the group next to those two; `--proto tls,https` gives only the two encrypted endpoints. Both are free services with limits and no availability commitment: AliDNS limits concurrent requests per source address and per resolver node, and DNSPod limits a single domain to 20 queries per second. A busy network can meet those limits, so give the group a second provider (`strategy = "fastest"` or `"failover"`). The `DNSSEC` and `ECS` columns of `presets list` follow what each provider documents: AliDNS states neither, DNSPod states ECS only.

[DNS4EU](https://joindns4.eu/for-public) is a free public recursive service for individuals in Europe. Its terms limit the free service to use in a personal capacity and exclude enterprises and connectivity providers, its page says it is not suited for organisations because rate limiting is in place, and its terms give no uptime guarantee, so give the group a second provider (`strategy = "fastest"` or `"failover"`). Five presets cover its variants: `dns4eu-protective` (blocks malware, phishing and command-and-control domains), `dns4eu-child` (also filters content that is not appropriate for children), `dns4eu-noads` (also blocks advertising and tracking domains), `dns4eu-child-noads` (both) and `dns4eu-unfiltered` (no content filtering). Court-ordered domain blocks apply to every variant, including unfiltered. Each offers plain DNS on two IPv4 and two IPv6 addresses, DNS over TLS and DNS over HTTPS. Its terms state DNSSEC validation; neither its terms nor its page mention ECS, and the `ECS` column of `presets list` reads `no`. `telltale presets show dns4eu-protective` without `--proto` puts the plain UDP addresses in the group next to the DoT and DoH endpoints; `--proto tls,https` gives only the two encrypted endpoints.

A group's `strategy` decides which members a query goes to:
- `failover`: the first healthy member, in the order of `members`.
- `round_robin`: each healthy member in turn.
- `weighted`: in turn, in proportion to each upstream's `weight`.
- `fastest`: the healthy member with the lowest recent response time, plus another one for 5% of queries so its time stays current.
- `parallel`: the `parallel_fanout` healthy members with the lowest response time at once (2 by default; between 2 and the number of members), and the first good answer wins. The rest start later, like hedges: each after about 3 × the last started member's usual time + 10 ms (at least 20 ms; 100 ms for a member that hasn't been measured yet, and never more than its attempt timeout), or as soon as an attempt fails. To ask every member at once, set `parallel_fanout` to the number of members.

With every strategy, a member that is slow to answer is hedged: the next one is asked as well, and the first good answer wins (see [How a query is answered](how-queries-are-answered.md#how-a-query-is-answered)). That holds for `failover` too: when the first member has not answered after its hedge delay (about 3 × its usual response time + 10 ms, never under 20 ms and never more than its attempt timeout; 100 ms for a member that hasn't been measured yet), the second is asked as well, so it sees that name even though the first member is healthy. Any answer other than NOERROR or NXDOMAIN (SERVFAIL, REFUSED, FORMERR, ...) from a member also sends the query on to the next one at once. There is no setting to turn either off.

### Backup upstreams
A group's `backup` lists upstreams that are asked only while no regular member of the group has a closed circuit breaker:
```toml
[[upstream_group]]
name = "default"
members = ["home-recursive"]
backup  = ["quad9-dot", "cloudflare-dot"]   # in the order they are asked
```
No backup gets a name while a regular member's breaker is closed (decided when the query starts): not as a hedge behind a slow member, not after a SERVFAIL or a timeout, not for a name the member can't resolve, not for a second opinion, not for the DNSSEC retry at another member, and `parallel` never races one, except while an admin has this group ask its backups first for a failover test (ADR-277). A name the members can't resolve gets the answer the members give. When every member is benched (its breaker is open or half-open), the backups are asked in the order listed; the strategy applies to the members only. When every member and every backup is benched, all of them are asked at once, a benched backup too, so a group always tries everything it has before it gives up. The group goes back to its members when a health check, or a query's probe, closes a member's breaker. A query's attempt order is built once, when it starts: one that started while every member was benched can still reach a backup, by a hedge or a probe up to its 2 s budget later, after a member's breaker has closed meanwhile.
- **What it costs.** A backup isn't asked until a member's breaker opens, and what opens it depends on how the member fails. A member that stops answering is benched by three timeouts or transport failures in a row (a connection or TLS error, an answer that doesn't match the query or doesn't parse), and each of those queries can wait for its 2 s. A member that is up and answers with error codes (SERVFAIL, REFUSED, FORMERR, NOTIMP, ..., or a `recursive://` member's lookup that fails after some server replied) isn't counted by that rule: those answers count only toward "more than half of its last 50 attempts, once at least 10 are recorded". That takes ten of them when its window holds no earlier successes (the window starts empty whenever a breaker opens or closes), and 26 in a row when its last 50 attempts were all good; the clients get those answers meanwhile, and no backup is asked. Where the second resolver has to answer at once, make it a member. A member that answers its health check but fails real names is benched, closed again by the check after its backoff (10 s, doubling up to 5 minutes) and benched again, by three timeouts or transport failures in a row or, for error codes, by the "more than half" rule: the group runs on its backup for about the backoff each time. A client can do that too: one that keeps sending names a member times out on (three one after another, with the member answering nothing else in those three windows) benches even a healthy member, and its group then runs on the backup until a health check closes the member again. `telltale_upstream_group_on_backup{group}` and `telltale_upstream_group_backup_answers_total{group}` show it, and the Health reason `group_on_backup` says which group runs on which backup.
- **What a backup sees.** Its health checks are the same as any upstream's: `. NS` to the root (a stub zone's SOA), about once a minute while it is idle, and no client name. It learns this node's address from them.
- **Rules.** Every name must be an upstream, listed once, and not a member of the same group; an upstream with `node_only = true` can be a backup only of a `node_only` group; an upstream with `ecs = "client"` can't be a backup. An upstream may be a backup of several groups and a member of others. Deleting an upstream takes it out of the groups' `backup`; a backup is never promoted to a member.
- **To another install.** [Exporting settings](install-and-operate.md#exporting-settings) writes a group with its `backup`, in order, and [importing](install-and-operate.md#importing-settings) checks it by the rules above.
- **Being told.** The alert kinds `group_on_backup` (every regular member is benched and a backup answers) and `upstream_group_down` (nothing in the group answers) send a message once per node and group: see [Groups on their backups](../running/monitoring.md#groups-on-their-backups).
- **In a cluster.** Set `backup` only after every node runs a version that has it: a node on an earlier version refuses the shared configuration that carries it, keeps serving its last version, and takes none of the changes made after it (the Cluster page shows it behind), and it refuses its own file with the key at start-up. A write that sets it through the web UI, the API, an agent's plan or an [import of a settings file](install-and-operate.md#importing-settings) warns about the nodes on an earlier version; a change made in a file, in Git or in Helm values gets no warning. An upstream's `max_backoff_secs` (see "When an upstream is benched" below) is written, and warned about, in the same way.
- **Going back to an earlier version.** Remove `backup` from every group, and `max_backoff_secs` from every upstream, and let the change replicate, before a node is rolled back. An earlier version doesn't know the keys, so it can't read what still carries them:
  - A group made in the web UI or the API that carries `backup` is skipped, with a warning in the log. If it changed a group of the files, that group is the files' again; if it exists only as a stored entry (for example `default`), it is gone, and a query that no route matches is then refused.
  - A stored client group or route that names a skipped group the files don't define makes everything made in the web UI or the API invalid. The node then runs on its configuration files only, answers from them, and ignores all of what was made in the UI or the API until that is fixed (it logs `ignoring config made in the UI until this is fixed; using the config files only`).
  - An upstream made in the web UI or the API that carries `max_backoff_secs` and that the files don't define is skipped the same way, and that is worse than a skipped group: every upstream group that lists it as a member or a backup then makes everything made in the web UI or the API invalid, and the node runs on its configuration files only until that is fixed.
  - A node that starts on an earlier version while the cluster version it last applied carries `backup` or `max_backoff_secs` can't use that version (it logs `cluster configuration seq N unusable`) and runs on its own configuration instead of the cluster's.

#### Testing the failover
An admin can make one group on one node ask its backups first for 15 to 300 seconds (60 by default), to see that they answer:
```sh
telltale ctl failover-test start default --secs 60 --reason "do the backups answer?"   # --dry-run lists the checks and sends nothing
telltale ctl failover-test status    # and: stop (ends it now)
```
The same is `POST`, `GET` and `DELETE /api/v1/nodes/{id}/failover-test` (`{"group": "default", "forSecs": 60}`; add `?dryRun=true` for a dry run), and the Upstreams page does it with **Test failover** (Advanced view, admins). Agent tools plan a test with `plan_failover_test` and read it with `failover_test_status`; the permission `ops:failover_test` is not in any default set, and only an admin's API token can hold it.
- **What it does.** The group's regular upstreams are asked only when a backup is slow (after its hedge delay) or fails. The names this node looks up through the group go to the backups meanwhile. Nothing is saved to the configuration or sent to other nodes, and a test opens or closes no circuit breaker itself (a backup whose attempts fail can open its own, as any upstream does; the probes are attempts too, so three failed probes in a row open it). One test runs per node; `{id}` names the node, and a pod's test is started through the primary.
- **Probes.** Unless you switch them off (`--no-probes`), the node also sends up to 6 lookups of made-up names under `example.com` straight to the backups, at most 3 each (with more than two backups, fewer each, so the total stays within 6; with more than six, only the first six are probed, once each). A probe passes on NOERROR or NXDOMAIN and fails as `timeout`, `network`, `refused`, `servfail`, `bad_answer` or `other`; the result's verdict is `passed`, `partly`, `failed` or `no_probes`. `--probes-only` sends only the probes: no name from your devices goes to a backup, the group's order doesn't change, and the test ends when the last probe has come back.
- **It ends** after its time, with `stop` or End now, when a change to upstream, group, route or listener settings (anywhere in the cluster) rebuilds the router, and when maintenance starts. A restart ends it and leaves no end entry in the audit log. The last 5 results stay in memory.
- **What it can't prove.** It shows that the backups answer while the group asks them first. It doesn't show how quickly the group notices a real failure (a few seconds of failing lookups at first), or how soon it goes back after the regular upstream returns. Names already in this node's cache are answered from the cache and never reach the backups, and what the backups answered stays cached after the test; a regular upstream still answers when a backup is slow or fails, and the result counts both.
- **In a cluster.** A test adds no configuration key, so a node on an earlier version refuses nothing: it has no such route (404), and a peer's call to it is answered "Upgrade it first."

## Encrypted DNS for your devices (DoT, DoH, and DoQ)
Phones, laptops, and browsers can reach TelltaleDNS over DNS over TLS (Android's "Private DNS", RFC 7858), DNS over HTTPS (browsers, iOS and macOS profiles, RFC 8484), or DNS over QUIC (RFC 9250; AdGuard and other apps, some routers), so nobody on the network path can read or change their lookups:
```toml
[[listen]]
proto = "dot"
addr = "0.0.0.0:853"
tls = { cert = "/etc/telltale/tls.crt", key = "/etc/telltale/tls.key" }

[[listen]]
proto = "doh"
addr = "0.0.0.0:443"
path = "/dns-query"                     # default; /dns-query/<client-id> also works
tls = { cert = "/etc/telltale/tls.crt", key = "/etc/telltale/tls.key" }

[[listen]]
proto = "doq"
addr = "0.0.0.0:853"                    # UDP 853 (DoT uses TCP 853: both fit)
tls = { cert = "/etc/telltale/tls.crt", key = "/etc/telltale/tls.key" }

[[listen]]
proto = "doh3"                          # DoH over HTTP/3: UDP 443 next to the TCP one
addr = "0.0.0.0:443"
tls = { cert = "/etc/telltale/tls.crt", key = "/etc/telltale/tls.key" }
```
- **Certificate:** a PEM chain (leaf first) and key, valid for the name devices use, e.g. `dns.example.com` from Let's Encrypt (DNS-01 works for internal names). Both files are re-read within 10 seconds of changing, so renewals (certbot, cert-manager) need no restart; a broken renewal keeps the old certificate and logs a warning.
- **Post-quantum key exchange:** every encrypted listener (DoT, DoH over HTTP/2 and HTTP/3, DoQ) and the API's HTTPS port offer the hybrid X25519MLKEM768 key exchange (classic X25519 combined with ML-KEM-768) first. For clients that offer the hybrid group (TLS 1.3), a recording of the traffic is not expected to be recoverable later by a quantum computer (certificates and their signatures are unchanged). A client that supports it uses it; any other client is served with the first classic group of its own list that the listener has (X25519, P-256 or P-384), in the same handshake and with no retry for a client that sends a key share for its first group, as clients do. TLS 1.2 clients are unaffected. The hybrid ClientHello is about 1.2 KiB larger, so it may no longer fit one packet: a middlebox that drops a ClientHello it can't reassemble breaks the handshake for clients that offer it, and is the thing to update or exempt. When the middlebox can't be changed, `[node] post_quantum_key_exchange = false` takes every ML-KEM group out of every TLS and QUIC handshake of the node (these listeners, the API's HTTPS port, the cluster channel, and everything the node dials, `telltale self-update` included; four short commands that talk to something else keep the built-in default, hybrid on: the setting is described under *Encrypted upstreams* below). The log then says so once at start-up, and not otherwise.
- **DoH** speaks HTTP/2 and HTTP/1.1, `GET ?dns=` and `POST application/dns-message`, and answers with `Cache-Control: max-age` set to the answer's smallest TTL. DoT uses ALPN `dot` with RFC 7766 pipelining, like plain TCP. With a `doh3` listener, DoH also speaks HTTP/3 (ALPN `h3`, the same paths and client IDs), and HTTP/2 answers carry `Alt-Svc: h3=":443"` so browsers and apps that support it switch. DoQ uses ALPN `doq`: each query has its own QUIC stream, so a slow answer never holds up the others, and a connection with no query open closes after about 30 s (even if it answers PINGs). 0-RTT is off (an early query could be replayed).
- **Devices identify themselves:** with a wildcard certificate (`dns.example.com` and `*.dns.example.com`), a device configured with `kids-tablet.dns.example.com` (Android Private DNS, DoT, DoH, or DoQ) or the URL `https://dns.example.com/dns-query/kids-tablet` gets the client ID `kids-tablet`, which `[[client]] match = ["id:kids-tablet"]` recognizes wherever the device is, even on mobile data. The path wins over the name.
- **Behind a load balancer:** `proxy_protocol = true` on a `tcp`, `dot`, or `doh` listener makes it read the client's address from a PROXY protocol v2 header (HAProxy, Traefik, AWS NLB, ...). Every connection must then start with one, so only enable it when the balancer sends it, and don't let clients reach the listener directly. `LOCAL` connections (the balancer's health checks) keep the socket address, and so do headers whose address family is `AF_UNSPEC` or `AF_UNIX` (no client address). Those connections are counted in `telltale_proxy_protocol_no_address_total{kind="local"|"unspec"|"unix"}`. When the socket address is loopback (a proxy on the same host), the log also says so, at most once a minute per listener (at info for `AF_UNSPEC` and `AF_UNIX`; for `LOCAL`, the health checks, at debug). Such a connection keeps the socket address, and the settings for that address apply. A `doh` listener with `trusted_proxies` refuses such headers instead (below).
- **Behind a reverse proxy** (Caddy, nginx, Traefik, HAProxy) in front of a `doh` listener: list the proxies in `trusted_proxies`, and the listener takes each client's address from them, from the PROXY header or from `X-Forwarded-For`; on the same host, `plain_http = true` also accepts loopback or a `unix:` socket without a second TLS hop. See [Behind a reverse proxy](#behind-a-reverse-proxy).
- **Slow and silent clients:** on `tcp` and `dot` listeners a connection that sends nothing for the idle timeout (10 s) is closed, and so is one whose client stops reading answers, so a stalled client can't hold one of the 1,024 connection slots. A query longer than 4,096 bytes (the UDP receive buffer's size; real queries are a few dozen bytes) closes the connection. Closures are counted in `telltale_tcp_idle_closed_total` and `telltale_tcp_stalled_closed_total`. On `doh` listeners (HTTP/2 and HTTP/1.1) a POST has 10 s to send its whole body, or it is answered 408 (Request Timeout) and the connection's other requests go on (on HTTP/1.1 the connection then closes). An answer has 10 s to find room for each next part of it (up to 16 KiB) to be handed to the connection. An HTTP/2 connection with no open request (a request is open from its headers until the last part of its answer is handed over) closes after 30 s even if it answers every PING; an HTTP/1.1 one closes after 10 s without a request. When an answer's next part waits past 10 s, or an HTTP/2 connection has had no open request for 30 s, the listener sends GOAWAY, gives the connection's other requests 10 s to finish, and closes it (ADR-215). Those closures are counted in `telltale_doh_stalled_closed_total` and `telltale_doh_idle_closed_total` (HTTP/1.1's 10 s idle close isn't), and a 408 in `telltale_doh_bad_requests_total`. On `doq` and `doh3` listeners a connection holds one of the `max_connections` places only once its handshake is done: until then it is one of at most 128 unfinished handshakes (one more is refused and counted with the connections refused at the cap; an address that is not yet validated is first asked for a Retry, below, and is refused only when it comes back to a pool that is still full), and a handshake that takes longer than 10 s is given up (counted in `telltale_doq_handshake_timeouts_total` on `doq` and in `telltale_tls_handshake_failures_total` on `doh3`). While at least half of those places are in use, a connection from an address the listener has not validated is first answered with a QUIC Retry (one more round trip, counted in `telltale_doq_retries_total` and `telltale_doh_retries_total`) and takes a place only when it comes back with the token (every new connection, while the places are busy); below half there is no Retry. A connection that finds no `max_connections` place after its handshake, or no place for its address, is closed with the excessive-load code (DoQ 0x4, HTTP/3 0x107). An established connection with no query or request open is closed, however many PINGs it answers, at an idle check (one per 30 s): normally about 30 s after its last query or request was opened. A query or request that is open at a check gives the connection another 30 s, so it can stay up for up to about 60 s after its last one ended, and a slow one that ended just before a check can be followed by a close at that check (counted in `telltale_doq_idle_closed_total` on `doq` and in `telltale_doh_idle_closed_total` on `doh3`). On `doq`, a stream whose query has not arrived in full after 30 s closes its connection (a protocol error), and an answer the client does not take within 30 s has its stream reset. A `doh3` request has the `doh` deadlines: 10 s for its headers, 10 s for the rest of a POST body (else 408), and 10 s for each next part of an answer (up to 16 KiB) to be taken. Its header list is at most 16 KiB (a request with more gets 431), but the HTTP/3 library reads a header block to its end before it checks that, so what bounds a header block is the 10 s, not its size. A request stream that the client resets before its body ends is not resolved: it is answered 400 and its stream is stopped (ADR-259).
- **Connection limits, per listener** (`tcp`, `dot`, `doh`, `doh3`, `doq`): `max_connections` (default 1,024) is how many connections it holds open at once, and `max_connections_per_address` (default 32, `0` = no limit) is how many one client address may hold, so a single host can't take every slot. An IPv6 client counts per /64, and with `proxy_protocol = true` the client's address is the one in the PROXY header. Connections over a limit are refused (counted in `telltale_tcp_rejected_per_address_total`, `telltale_doh_rejected_per_address_total`, `telltale_doq_rejected_per_address_total`, next to the `*_rejected_total` counters for the overall limit). **Behind a load balancer that hides client addresses** (no PROXY protocol, source NAT, or Kubernetes `externalTrafficPolicy: Cluster`), every client looks like the balancer, so raise `max_connections_per_address` or set it to `0`. Changing a limit restarts that listener (open connections finish first; a `doh` listener's get up to 10 s). A `doh` listener sets its main HTTP/2 limits itself rather than leaving them to its HTTP library, and they aren't keys: up to 200 queries at once on one connection, request headers up to 16 KiB (a request with more gets 431), and a connection is closed when it has more than 20 requests at once that it cancelled before they were read, or by the 1,025th of its requests that the listener has to refuse or reset (malformed ones, or ones over the 200 limit; a 431 doesn't count) (ADR-212).
  ```toml
  [[listen]]
  proto = "dot"
  addr = "0.0.0.0:853"
  tls = { cert = "/etc/telltale/tls.crt", key = "/etc/telltale/tls.key" }
  max_connections = 2048
  max_connections_per_address = 64
  ```
- Metrics: queries are counted per transport (`telltale_queries_total{proto="dot"|"doh"|"doq"}`), plus `telltale_doq_connections_total`, `telltale_doq_rejected_total` and `telltale_doh_rejected_total` (connections refused at the 1,024 cap, which `doq` and `doh3` enforce like `tcp`, `dot`, and `doh`), `telltale_doq_protocol_errors_total`, `telltale_doq_handshake_timeouts_total`, `telltale_doq_idle_closed_total`, `telltale_doq_retries_total`, `telltale_doh_retries_total`, `telltale_doh_requests_total`, `telltale_doh_bad_requests_total`, `telltale_doh_stalled_closed_total` and `telltale_doh_idle_closed_total` (slow and silent clients, above), `telltale_tls_handshake_failures_total`, `telltale_proxy_protocol_rejected_total`, `telltale_proxy_protocol_no_address_total{kind}`, and `telltale_doh_forwarded_refused_total` (behind a reverse proxy, below).
- In Kubernetes, enable `encrypted.dot` / `encrypted.doh` (plus `encrypted.doh.http3`) / `encrypted.doq` in the chart with a certificate from an existing Secret or cert-manager (`encrypted.tls.certManager`); the ports join the DNS LoadBalancer, so client addresses survive (`externalTrafficPolicy: Local`).

### Behind a reverse proxy
A reverse proxy in front of a `doh` listener (to share port 443 with other sites, to handle certificates, or to rewrite the path) makes every query look like it comes from the proxy: one client for the access list, the rate limit, groups and device statistics. Configure the listener to take each client's address from the proxy (ADR-194, GitHub issue #91). Across a network, the listener keeps its TLS (the proxy re-encrypts to it); on the same host, `plain_http = true` skips the second TLS hop over loopback or a Unix domain socket.

**A proxy on the same host, plain HTTP over a Unix socket or loopback** (Caddy, nginx, HAProxy — no second TLS hop):
```toml
# Caddy on the same host with PROXY protocol v2 over a Unix socket (preferred: file mode limits who connects)
[[listen]]
proto = "doh"
addr = "unix:/run/telltale/doh.sock"
plain_http = true
proxy_protocol = true
unix_mode = "0660"                                    # default; set after bind and before listen
```
With Caddy: `reverse_proxy /dns-query* unix//run/telltale/doh.sock { transport http { proxy_protocol v2 } }`. Or on loopback: `addr = "127.0.0.1:8053"` with `reverse_proxy /dns-query* 127.0.0.1:8053 { transport http { proxy_protocol v2 } }`. For nginx on the same host using `X-Forwarded-For`:
```toml
[[listen]]
proto = "doh"
addr = "127.0.0.1:8053"
plain_http = true
x_forwarded_for = true
trusted_proxies = ["127.0.0.1/32"]
max_connections_per_address = 0
```
With `plain_http = true`:
- Allowed only on loopback (`127.0.0.0/8`, `::1`) or an absolute `unix:` socket path (`config check` refuses any network-reachable address, relative `unix:` paths, or combining `plain_http` with `tls`).
- Requires `proxy_protocol = true` or `x_forwarded_for = true` (never neither, never both). On a Unix socket with `x_forwarded_for`, `trusted_proxies` is optional (it only skips intermediate hops).
- Speaks HTTP/1.1 only (no h2c, no upgrade). With `proxy_protocol = true`, each connection serves one request so a proxy's connection pool can never mix clients.
- On a Unix socket, `unix_mode` (default `0660`) is set after `bind` and before `listen`; an existing path is replaced only if it is a stale socket with no listener (a regular file, symlink, directory, or live socket is a bind error), and the socket file is removed on shutdown. `0666` (or any world-writable mode) is warned about. On loopback, any local process on the host can connect like the proxy — prefer a Unix socket with group permissions (`SupplementaryGroups=` in systemd, or a shared group in Compose).

**A proxy that sends `X-Forwarded-For`** (nginx, Caddy, Traefik, HAProxy, on this host or on other machines, over TLS):
```toml
[[listen]]
proto = "doh"
addr = "0.0.0.0:443"
tls = { cert = "/etc/telltale/tls.crt", key = "/etc/telltale/tls.key" }
x_forwarded_for = true
trusted_proxies = ["10.0.5.20/32", "10.0.5.21/32"]   # the proxies' own addresses
max_connections_per_address = 0                       # every connection is a proxy's
```
The client is the rightmost `X-Forwarded-For` entry that isn't one of the listed proxies, as for the web UI's `[api] trusted_proxies`; proxies in front of proxies work when each is listed. `X-Real-IP` and `Forwarded` are not read. The proxy must append the address it sees, not pass on what the client sent: in nginx, `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`, never `$http_x_forwarded_for`.

**A proxy or balancer that sends a PROXY protocol v2 header over TLS** (TLS passed through, or re-encrypted as Caddy's `reverse_proxy https://127.0.0.1:8443` with `transport http { proxy_protocol v2 }` does): keep `proxy_protocol = true` and add `trusted_proxies`, so that only that proxy connects:
```toml
[[listen]]
proto = "doh"
addr = "127.0.0.1:8443"
tls = { cert = "/etc/telltale/tls.crt", key = "/etc/telltale/tls.key" }
proxy_protocol = true
trusted_proxies = ["127.0.0.1/32"]
```
On a TLS listener, a proxy that sends PROXY headers on pooled connections must keep a connection per client (Caddy does), since the header names the connection's client. `X-Forwarded-For` names each request, so pooling and HTTP/2 are fine there.

What changes once `plain_http`, `trusted_proxies`, or `x_forwarded_for` is set:
- **Only the listed proxies connect** (on TCP listeners with `trusted_proxies`). A connection from any other address is closed at once, before anything is read. On a Unix socket, the socket file's mode controls who connects.
- **Nothing is answered without a client's address.** A PROXY header that is `LOCAL` or carries no address, an `X-Forwarded-For` that is missing or unreadable where the client should be (a port, brackets or a word such as `unknown` in that entry, only listed proxies, more than 16 entries), and an unspecified or loopback client (`0.0.0.0`, `::`, `127.0.0.0/8`, `::1`) are refused: the connection is closed, or the request gets `403` (on HTTP/1.1 its connection is closed; an HTTP/2 connection, which carries the proxy's other clients, stays). So a device on the proxy's own host can't use DoH through the proxy (it can use the local listeners), and a health check that sends `LOCAL` or asks the DoH path fails: point the proxy's health check at a TCP connect, or at the web UI's `/livez`.
- **The real client is the client everywhere:** `[access] allowed_networks`, the rate limit, groups and devices, the query log, analytics and dnstap. Clients outside your allowed networks are refused (EDE 18), where before they shared the proxy's address.
- **List only your proxies, never a whole network:** each listed address can name any client, so it chooses whose policy and rate budget a request uses. `config check` refuses a prefix of 0 (`0.0.0.0/0`) and warns about a network wider than one address, about an address a loopback listener can never see, and about `max_connections_per_address` left at 32 with `x_forwarded_for` on TCP (every connection is a proxy's; raise it or set 0).
- **Behind `plain_http` or `x_forwarded_for`** the listener sends no `Alt-Svc` (clients reach the proxy, not this node), takes client IDs from the URL path only (no SNI client IDs), and isn't probed: add the proxy's public URL to `[probe] targets` instead, which tests the whole path. `https://dns.example.com/dns-query/kids-tablet` still identifies the device through a proxy that keeps the path.
- **Refusals** are counted in `telltale_doh_forwarded_refused_total{reason="unlisted_peer"|"no_client_address"}` and logged at most once a minute per listener and reason, without the header's contents. The line carries the same `reason`, and a `no_client_address` line also its `kind`: `xff_missing`, `xff_unusable` (the entry that counts isn't a bare address: make the proxy write bare addresses), `xff_only_proxies`, `xff_too_many_entries`, `xff_not_a_client` (unspecified or loopback), or for a PROXY header `proxy_local`, `proxy_unspec`, `proxy_unix`, `proxy_not_a_client`. The line names the kind of the first refusal in that minute; the counter counts them all. A refused PROXY header is not counted in `telltale_proxy_protocol_no_address_total`, which counts only the connections that keep the socket address. The Grafana dashboard shows `telltale_doh_forwarded_refused_total` and `telltale_proxy_protocol_no_address_total` in its Transports row.
- **In a cluster,** listener settings stay on each node and are never shared: set them on every node's `[[listen]]`. An older version refuses a configuration file that has these keys (at start it doesn't run; on a reload it keeps the running configuration), so remove them before going back to one, including through the cluster's upgrades.
- **In Kubernetes,** passing TLS through with PROXY protocol v2 stays the recommended way. An HTTP ingress that re-encrypts needs the ingress controller's addresses in `trusted_proxies`; they change with its pods, so list them only with a NetworkPolicy that lets nothing but the ingress reach the listener. A TLS-terminating proxy sidecar in the same pod can talk to `plain_http = true` on `127.0.0.1` or a Unix socket on an `emptyDir`.

A listener without these keys behaves exactly as before.

## Recursive resolution (no forwarder)
TelltaleDNS can resolve names itself, from the root servers down, like `unbound` next to a Pi-hole, so no public resolver sees your lookups:
```toml
[[upstream]]
name = "recursive"
url = "recursive://"

[[upstream_group]]
name = "default"
members = ["recursive"]

# Optional (these are the defaults):
# [upstream.recursive]
# qname_minimization = true    # each server sees only as much of the name as it needs (RFC 9156)
# case_randomization = false   # 0x20: random letter case, checked in answers (spoofing defense)
# ipv6 = false                 # also ask servers over IPv6 (needs an IPv6 route)
# stub_zone / stub_servers     # start one zone at its own servers: see Stub zones
```
- **Private by default:** with QNAME minimization the root servers see only `com`, the `com` servers only `example.com`, and only `example.com`'s own servers see `www.example.com`. If a server mishandles the shortened question, the full one is sent (relaxed mode).
- **Safe:** a random port and ID per query; records are only accepted from servers responsible for them, and server addresses ("glue") only from the zone that delegates to them. With `case_randomization` (off by default), each query asks for a random mix of upper and lower case, and only an answer that echoes it exactly is accepted: it adds about one bit of entropy per letter to the 32 bits of ID and port an off-path spoofer must guess, so it is worth turning on for a recursive resolver. An answer with the case changed is ignored like any other stray packet while the real one is awaited; only a server that never echoes the case is remembered (after one timeout) and asked without it.
- **Fast after the first time:** zone cuts and server addresses are remembered (bounded, by their TTLs), answers go to the normal cache, and servers are picked by measured response time. A first lookup in a new zone takes a few round trips (about 30 to 400 ms); after that, one.
- **What it remembers about shortened questions:** a shortened question that found no delegation (`b.example.com` on the way to `a.b.example.com`) isn't asked again of the same zone's servers for the time the reply allows, at least 30 seconds and at most 15 minutes (4,096 names). This matters for deep names, IPv6 reverse names above all, and for DNSSEC validation, which asks about each level.
- **Hedged:** when a server is slower than usual (1.5 times its usual response time, at least 150 ms), the next server is asked too, and the first good answer wins, so one sluggish server doesn't hold up a lookup.
- **Root priming** (RFC 8109): on first use, the built-in root server addresses are only used to ask for the root's current list, which is then remembered for a day. A root server that changes address doesn't need a new TelltaleDNS.
- **DNSSEC:** with `[dnssec] mode = "validate"` the signatures come along and are checked from the root's trust anchor, as for forwarded answers. An answer that a signed zone makes from a wildcard (`*.example.com` answering `anything.example.com`) comes with the zone's proof that the name itself doesn't exist, which the check needs; the resolver keeps that proof (and only that) from the zone's reply, so these names validate. One case is not covered by this change and was not tested: a wildcard CNAME whose target then has no answer (NODATA or NXDOMAIN). The resolver does not carry the CNAME's proof along with that answer, the check asks for it link by link, and such a name may be refused.
- It's an upstream like any other: mix it into a group with forwarders (for example `strategy = "failover"` with a public resolver as the fallback), or route only some domains through it. A forwarder in the same group is asked about a name even while the recursive upstream is healthy: when the recursive upstream is slower than about three times its usual response time plus 10 ms (never under 20 ms; a first lookup in a new zone often is) or does not resolve the name. So a public resolver in the group sees those names: to keep every name away from public resolvers, don't put one in the group. To ask one only while the recursive upstream's breaker is open, list it as a `backup` of the group instead (see "Backup upstreams" above): no backup gets a name while a regular member's breaker is closed.
- Limits that stop loops and broken zones: 16 CNAME hops, 32 referrals, 96 queries per question; servers get at most 1.2 s each.
- Non-existent names that validated NSEC records already cover are answered without asking (RFC 8198; see DNSSEC below).
- Moving from Pi-hole with unbound, or from Technitium without forwarders: the importers note it (Technitium's import uses `recursive://` directly).

## Encrypted upstreams
```toml
[[upstream]]
name = "cloudflare-dot"
url = "tls://1.1.1.1"                       # DNS over TLS, port 853
tls_server_name = "cloudflare-dns.com"      # name on the certificate

[[upstream]]
name = "quad9-doh"
url = "https://dns.quad9.net/dns-query"     # DNS over HTTPS (HTTP/2)
bootstrap = ["9.9.9.9", "149.112.112.112"]  # how to look up dns.quad9.net itself

[[upstream]]
name = "google-h3"
url = "h3://8.8.8.8/dns-query"              # DoH over HTTP/3 (or https:// with http_version = "3")
tls_server_name = "dns.google"

[[upstream]]
name = "adguard-doq"
url = "quic://94.140.14.14"                 # DNS over QUIC, port 853
tls_server_name = "dns.adguard-dns.com"
```
- **Post-quantum key exchange:** outbound TLS and QUIC connections (DoT, DoH, DoQ, DoH over HTTP/3), list downloads, webhooks, mail and syslog over TLS, and node-to-node cluster connections offer the hybrid X25519MLKEM768 key exchange first, then X25519, P-256 and P-384 (the earlier release's order, behind the hybrid group), with key shares for the hybrid group and for X25519. A server that has X25519 (every node of the earlier release does) completes the handshake at once, with the hybrid group when it has it and X25519 when it doesn't, so nothing needs configuring and a cluster of mixed versions keeps working while it is upgraded. A server that has only P-256 or only P-384 costs one extra round trip (a HelloRetryRequest), once, and completes with that group. A network that drops large ClientHello packets would break the hybrid handshake: if an upstream stops connecting only after an upgrade, check that path first.
- **Turning the hybrid key exchange off:** `[node] post_quantum_key_exchange = false` (default `true`) removes every ML-KEM group (`X25519MLKEM768` and the other hybrid or pure ML-KEM groups the library has) from every TLS and QUIC provider of the node, listeners and clients alike, and one line in the log at start-up says so. The groups left are X25519, P-256 and P-384, in that order, and the ClientHello is as small as it was before the hybrid group was offered. It is a node setting (it isn't replicated, so each node of a cluster chooses for itself) and is read when the node starts: a change takes a restart, and the config reload says so. Of the commands, `telltale run`, `telltale cluster` and `telltale lists fetch` follow it with the configuration they are given, and `telltale self-update` (by hand, and as the root update service `telltale-update.service`) reads the default config file for it (`TELLTALE_CONFIG`, else `/etc/telltale/telltale.toml`; with no readable file it keeps the built-in default and still updates). Four commands that talk to something else always use the built-in default, with the hybrid group on, whatever the setting says, and there is no switch for them: `telltale ctl`, `telltale mcp` and `telltale support-package` (clients of the node's own API) and `telltale import technitium` (a Technitium server). The cost is real: the keys of a session recorded today are then no longer protected against a quantum computer later (certificates and their signatures are the same either way). A client that offers the hybrid group first and P-384 before X25519 (the library's own order; browsers offer X25519 right after the hybrid group) takes one extra round trip with a listener that has the setting off, because its key shares are for the hybrid group and X25519 (a `HelloRetryRequest`); it completes with a classic group. Turn it off only when a path can't be fixed.
- Certificates are verified against the built-in Mozilla root set, so no CA files are needed, even in a minimal container. `tls_insecure_skip_verify = true` turns verification off (a warning is logged; don't use it on untrusted networks).
- **Hostname upstreams** are looked up through `bootstrap` servers, or the system resolvers from `/etc/resolv.conf` when `bootstrap` is empty (never through TelltaleDNS itself), and the result is cached for its TTL. To skip the lookup, put the IP in the URL and set `tls_server_name`.
- Connections are kept open and reused: many queries share one DoT connection (`pool_size`, default 4; closed after `idle_timeout_ms`, default 30 s), and DoH multiplexes every query over a single HTTP/2 connection. A new connection finishes its handshake even when the query that started it runs out of time, so the next query finds it ready. A connection that stops answering altogether (queries waiting 3 s with nothing coming back, as when something along the way drops it silently) is closed, and its queries retry at once on a new one. The `telltale_upstream_connections_*` metrics show how often connections open, why they close, and whether TLS sessions resume. DoQ keeps one QUIC connection per upstream with a stream per query, reconnects when it closes, and never uses 0-RTT; DoH over HTTP/3 does the same with a request per query.
- **DoQ and DoH over HTTP/3 retries:** a query that finds the connection it reused already closed or reset by the server (or timed out) is sent once more on a new connection, within its own time; with `TELLTALE_LOG=debug` that logs one line. A query on a connection it just opened isn't sent again (a server that refuses a handshake isn't asked twice), and neither is one whose stream the server reset or stopped (for example `stream reset by peer: error 5`): that's the server's answer to that query, and the connection stays in use. A connection the server closes for excessive load (DoQ error 4, HTTP/3 `H3_EXCESSIVE_LOAD`) isn't answered with a retry either. A new DoQ connection finishes its handshake even when the query that started it runs out of time, so the next query finds it ready. The handshake gets 3 s, counted after the upstream's address is known (a bootstrap lookup has its own timeouts); one that takes longer is given up and the next query starts a new one. The pre-save check of a draft upstream and the synthetic probes give it their own, longer timeout (5 s, and `probe.timeout_ms`).
- **DoQ connection metrics:** DoQ connections are counted in the `telltale_upstream_connections_*` metrics like DoT's. `telltale_upstream_connection_retries_total` counts the queries that found the connection they reused gone (closed or reset by the server, timed out, or closed for silence) and were sent once more on a new connection, whether or not that one answered; `telltale_upstream_connections_closed_total{reason="server"}` counts closes and resets from the server. When a DoQ connection stops receiving anything at all from the server (no answers, no resets, and no QUIC ACKs across two non-overlapping timeouts spanning at least 1 s, or when `consecutive` opens the breaker), it is closed synchronously (at most once every 10 s, backing off up to 300 s while silent replacements do not answer), counted as `reason="unanswered"`, and in-flight queries retry once on a new connection; a QUIC idle timeout while queries went unanswered is counted as `reason="unanswered"` too, while quiet idle closes stay `reason="idle"`. A live connection whose server still acknowledges packets keeps serving even on slow names. With `TELLTALE_LOG=debug`, timeouts and connection closes log the connection's QUIC frame and path counters (never query names). Failed or slow new connections show in `telltale_upstream_connections_opened_total{outcome="failed"}` and `telltale_upstream_connect_seconds_total`. In one report, quiet DoQ upstreams to a public resolver failed far less often with `idle_timeout_ms = 600000` than with the default 30000, which keeps a connection open instead of opening new ones; whether that helps depends on the server and the network path, so compare these metrics before and after.
- `http_version = "3"` on an `https://` upstream uses HTTP/3 only; `"auto"` (the default) and `"2"` use HTTP/2.
- `doh_method = "get"` sends DoH queries, over HTTP/2 or HTTP/3, as `GET /dns-query?dns=…` (RFC 8484 §4.1) instead of POST, for providers or HTTP caches that prefer it. The query ID is 0 either way, so identical questions make identical URLs.
- **A DoH upstream that answers with an HTTP status other than 200** fails that query, and the log names the upstream and the status (a warning, at most once a minute per upstream). A `content-length` under `headers` isn't needed: over HTTP/3, TelltaleDNS sets it to the length of each query and replaces a configured one.
- **Credentials are not shown back.** A header's value (`headers`), a plugin's `args`, and the password and the query values of an address (`socks5://user:password@host:1080`, `https://host/dns-query?token=…`; in `url`, `proxy` and `relay`) are kept in the config file and in the UI's stored entries, and read `(hidden)` everywhere the API, the MCP resources, the audit log, an agent's plans and an alert show the definition, for an administrator too. The host, port and path stay, so the address still says where it goes. Writing the definition back as it was read keeps what is stored (the UI's editor does this) while the definition still goes where it went (the same address, resolver, proxy, relay and TLS settings); to change a credential, write the new value, and to remove it, leave the field out. A `(hidden)` that has nothing stored to keep (a new name, another header, another host, a changed `bootstrap`, `proxy` or `tls_*` field) is refused with `422`. The same holds for a list's `url`, an alert destination's `url` and the servers of a forwarded domain. See [Configuration](../configuration.md#credentials-in-definitions).

### DNSCrypt and DNS stamps
Use a DNSCrypt server (as dnscrypt-proxy does next to a Pi-hole), or any server from a DNS stamp list (the public list at dnscrypt.info), by pasting its `sdns://` stamp as the URL:
```toml
[[upstream]]
name = "adguard-dnscrypt"
url = "sdns://AQMAAAAAAAAAETk0LjE0MC4xNC4xNDo1NDQzINErR_JS3PLCu_iZEIbq95zkSV2LFsigxDIuUso_OQhzIjIuZG5zY3J5cHQuZGVmYXVsdC5uczEuYWRndWFyZC5jb20"
```
- **DNSCrypt stamps** become a DNSCrypt v2 upstream: the server's certificate is fetched and checked against the provider key in the stamp, then every query is encrypted (X25519 with XChaCha20-Poly1305 or XSalsa20-Poly1305, whichever the certificate offers) and padded, over UDP with TCP for large answers. Certificates are refreshed hourly and when they expire. The fetch has one deadline, the upstream's `timeout_ms` (or the query's, if that is longer), so a server that does not answer it (including over TCP, for a certificate set too large for UDP) fails that query at that time instead of holding up the others. While a refresh is under way, a certificate that has not expired is still used; when a refresh fails, the query that made it is answered with that certificate too, and the next refresh is tried after 30 seconds.
- **DoH, DoT, and DoQ stamps** become the matching `https://`, `tls://`, or `quic://` upstream, with the stamp's host name as the TLS name and its address (if any) pinned, so no bootstrap lookup is needed.
- **Certificate hashes in stamps are enforced:** when a DoH, DoT, or DoQ stamp lists hashes, some certificate in the chain the server presents (usually an intermediate CA) must match one of them, on top of the normal certificate check (and even with `tls_insecure_skip_verify`). If a provider changes CAs before its published stamp is updated, the upstream fails with "no certificate in the server's chain matches the stamp's hashes": take the newer stamp, or use the plain `https://` / `tls://` URL, which checks the certificate the usual way.
- Tested against AdGuard, OpenDNS, CleanBrowsing, Comodo, and cryptostorm's DNSCrypt servers. *Not supported:* DNSCrypt over IPv6-only paths without an IPv6 route.

**Anonymized DNSCrypt.** Add a relay, and the queries go through it: the relay sees your address but can't read the queries, and the resolver reads the queries but sees only the relay's address. Pick a relay run by someone other than the resolver (the public relay list at dnscrypt.info has stamps):
```toml
[[upstream]]
name = "adguard-anon"
url = "sdns://AQMAAAAAAAAAETk0LjE0MC4xNC4xNDo1NDQzINErR_JS3PLCu_iZEIbq95zkSV2LFsigxDIuUso_OQhzIjIuZG5zY3J5cHQuZGVmYXVsdC5uczEuYWRndWFyZC5jb20"
relay = "sdns://gQ8yMDMuMC4xMTMuNzo0NDM"     # a relay stamp (this one is 203.0.113.7:443), or "ip:port"
```
- Everything goes through the relay, the certificate fetch included, over UDP and over TCP for large answers.
- `relay` is only valid on a DNSCrypt (`sdns://`) upstream.

### Client subnet (ECS)
Some CDNs pick a server near the client by the subnet a resolver sends along (EDNS Client Subnet, RFC 7871). TelltaleDNS never sends your devices' subnets. When a far-away public resolver gets you slow CDN answers, you can send a subnet of your choice instead, for example your ISP's public block:
```toml
[[upstream]]
name = "quad9-ecs"
url = "tls://9.9.9.11"            # Quad9's ECS-enabled service
tls_server_name = "dns11.quad9.net"
ecs = "203.0.113.0/24"            # sent with every query (default: "strip", nothing sent)
```
- The same subnet goes with every query, so cached answers stay valid for everyone and no device's address leaves your network.
- ECS options from your devices are never forwarded, and an upstream's ECS reply never reaches them.

When TelltaleDNS serves clients on public addresses (a hosted resolver, or a VPS for a family spread over several ISPs), `ecs = "client"` sends each client's own subnet instead:
```toml
[[upstream]]
name = "quad9-ecs"
url = "tls://9.9.9.11"
tls_server_name = "dns11.quad9.net"
ecs = "client"                    # each client's /24 (IPv4) or /56 (IPv6)
```
- Only the subnet goes out: the address cut to /24 or /56, the privacy defaults RFC 7871 recommends.
- Clients on private, loopback, link-local, CGNAT (100.64.0.0/10), or ULA (fc00::/7) addresses send nothing, since their subnet would tell a CDN nothing. On a home network that's every device, so `"client"` only matters for public clients.
- Answers from an upstream group with a `"client"` member are cached per subnet, so one subnet's answer never reaches another. They're also left out of the cache file kept across restarts.
- The subnet comes from the client's address (after PROXY protocol, if enabled; for a forwarder in `[clients] trust_edns_ecs_from`, the address of the client it names). ECS options your clients send are still never forwarded.

### Forwarding loops
Every query TelltaleDNS forwards to an upstream carries an EDNS option (code 65429, from the range RFC 6891 keeps for local use) with a random tag the node picks when it starts. A query that arrives with the node's own tag has come back through an upstream that forwards to TelltaleDNS: it's dropped and an error is logged (`forwarding loop detected`), so it doesn't go round until it times out. If the log reports one, fix the upstream that sends queries back. The tag doesn't catch two TelltaleDNS nodes that forward to each other (directly, or through forwarders in between): a node never passes a client's EDNS options on, so a query that one node forwards reaches the other and comes back carrying only the other node's tag, and neither node recognizes it as its own; don't make two nodes each other's upstream.

A few resolvers drop every query that carries an EDNS option they don't know (RFC 6891 asks them to ignore it), so every query to them times out (over DoH, fails with an HTTP error) and their breaker stays open, while `dig` from the same host gets answers. Leave the option out for such an upstream:
```toml
[[upstream]]
name = "strict-resolver"
url = "udp://198.51.100.53"
loop_tag = false                  # default: true
```
- Its queries and health checks go without the option, and so do the lookups of its host name through its own `bootstrap` servers. The system resolvers that look up host names for upstreams without `bootstrap` are shared, and keep it: if they drop it too, give the upstream its own `bootstrap`.
- **`loop_tag = false` doesn't fix a loop, it hides one**: a query that comes back is no longer dropped, and goes round. Keep the option on for any upstream that can reach this node: a router or another resolver that forwards to TelltaleDNS, or this node's own address. Don't turn it off to quiet `forwarding loop detected`.
- The configuration refuses `loop_tag = false` toward this node, as far as it can tell, when a URL or a `bootstrap` server is:
  - a loopback address (127.0.0.0/8, `::1`, or one mapped into IPv6);
  - an unspecified address (`0.0.0.0`, `::`);
  - the name `localhost`, or a name under it;
  - or an address a `[[listen]]` entry uses, **on any port**, so a forwarder on another port of this host (say `127.0.0.1:5353`) is refused too.

  It's also refused on a `recursive://` upstream, which never sends the option.
- It still accepts, because it doesn't check them:
  - a DNS stamp (`sdns://`) whose address is this node;
  - this node's `[api]`, `[metrics]` and `[cluster]` addresses;
  - the machine's other addresses (a node listening on `0.0.0.0` doesn't name its LAN address, and nothing reads them from the host);
  - another name for this node;
  - a resolver that forwards back.

  **Test it** (`POST /api/v1/checks/upstream`) asks a draft without these checks, so it can say "Works" for an upstream that saving refuses. In a cluster each node checks against its own listeners: see [Setting `loop_tag` in a cluster](#setting-loop_tag-in-a-cluster).
- A domain forwarded in the UI or the API keeps the option. To forward a domain to such a resolver, define an `[[upstream]]` with `loop_tag = false`, an `[[upstream_group]]` for it, and a `[[route]]` with its `match_suffix`.

#### Setting `loop_tag` in a cluster
- **Upgrade every node before you set `loop_tag` on a shared upstream.** A node on an earlier version can't read a shared configuration that has the key (only `false` is written there). It refuses that version and keeps serving the configuration it has. It refuses every later version too while the key is in it, so it stops following the cluster's changes until it's upgraded or the key is removed. An earlier build also refuses the key in its own file, so don't write it, `true` or `false`, in a file such a build reads. An upstream that doesn't set the key is shared exactly as before.
- **Each node checks the shared upstreams against its own listeners.** The primary accepts `loop_tag = false` on an upstream at a replica's `[[listen]]` address. That replica refuses the version in the same way, and every later one while the upstream stays.
- **A node that refuses a version** logs `cluster configuration not applied`, shows the error in its sync status, and adds a `sync_failed` event to the cluster's timeline. After setting the key, check on [the Cluster page](cluster.md#clusters) that every node is on the new version.

### Through a proxy (Tor)
Send an upstream's traffic through a SOCKS5 or HTTP proxy, for example Tor, so the resolver never sees your address:
```toml
[[upstream]]
name = "quad9-tor"
url = "tls://dns.quad9.net"                 # the proxy resolves the name: no bootstrap, no leak
proxy = "socks5://127.0.0.1:9050"           # or "http://127.0.0.1:3128", with optional user:pass@
```
- Works with `tcp://`, `tls://`, and `https://` upstreams, and with `udp://` through a SOCKS5 proxy that supports UDP ASSOCIATE (RFC 1928 §7, e.g. Dante). A truncated UDP answer is asked again over TCP through the same proxy. A few associations are kept open and reused.
- Tor and HTTP proxies don't carry UDP: use `tcp://` (or `tls://`) with them.
- A hostname in the URL is passed to the proxy as a name, so the lookup happens at the proxy's end (with Tor, at the exit).
- Credentials in the proxy URL (`socks5://user:pass@host:port`) never appear in logs.

### Pinning and client certificates
```toml
[[upstream]]
name = "office-dot"
url = "tls://10.0.0.53"
tls_server_name = "dns.office.example"
tls_ca = "/etc/telltale/office-ca.pem"      # trust this CA for this upstream only
tls_client_cert = "/etc/telltale/client.pem" # servers that require a client certificate (mTLS)
tls_client_key = "/etc/telltale/client.key"
spki_pins = ["kXbB2F3...base64...="]        # the server's key must be one of these
```
- **Pins** are the base64 SHA-256 of the server certificate's public key (SPKI), checked after the usual verification. With `tls_insecure_skip_verify = true` only the pin is checked, which suits a self-signed server you pin. List two pins (current and next key) to rotate keys without an outage. To get a server's pin:
  ```sh
  openssl s_client -connect 10.0.0.53:853 -servername dns.office.example </dev/null 2>/dev/null \
    | openssl x509 -pubkey -noout | openssl pkey -pubin -outform der \
    | openssl dgst -sha256 -binary | base64
  ```
- The files are read when the configuration loads (and on every reload); a missing or unreadable file is a configuration error.

### Plugin upstreams
Anything that can answer DNS can be an upstream, in any language, without linking into TelltaleDNS: a plugin speaks plain DNS messages over a stream (a 2-byte length, then the message, as DNS over TCP does) on a Unix socket.
```toml
[[upstream]]
name = "magicdns-bridge"
url = "unix:///run/magicdns.sock"           # a socket another service listens on

[[upstream]]
name = "consul"
url = "exec:///usr/local/bin/consul-dns-plugin"
args = ["--datacenter", "home"]
```
- With `exec://`, TelltaleDNS starts the program and tells it where to listen in `TELLTALE_PLUGIN_SOCKET` (under `<data_dir>/plugins/`; `TELLTALE_UPSTREAM` has the upstream's name). If it exits, it's restarted after 1 s, then 2, 4, ... up to 60 s (back to 1 s once it has run for a minute). Its output goes to TelltaleDNS's log. It's stopped when the configuration changes or TelltaleDNS stops.
- A plugin can't hurt the resolver: it's another process, every exchange has the upstream's timeout, and a dead plugin is a failing upstream like any other (health, breaker, the group's other members).
- Queries carry the AD bit (RFC 6840 §5.7): build the answer's header rather than copying the query's, and set AD only on data the plugin validated. With [validation](#dnssec-validation) off, clients that set DO or AD see the plugin's AD bit.
- **The health check asks a plugin the root's NS records (`. NS`)** about once a minute while no query uses it, so a plugin passes it only by answering that question with NOERROR (no records needed) or NXDOMAIN: a REFUSED or SERVFAIL counts as a failure, and on a node that sends it few queries the plugin then stays benched for longer (a plain server that refuses `. NS`, such as an authoritative-only one, belongs in a [stub zone](#stub-zones-the-zones-own-servers) instead, `"stub": true` through the API).
- **Plugin upstreams are defined in the config file** (`telltale.toml`, the Helm values, or Git), since they name a program the node starts or a socket it connects to. The UI and the API refuse an upstream with `exec://`, `unix://` or `args`, and a forwarded domain with such a server, for every role, an administrator included (422, saying which field), and **Test it** (`POST /api/v1/checks/upstream`) refuses such a draft before anything is started (ADR-180).
- **After upgrading,** a plugin upstream made earlier in the UI or the API isn't used: nothing is started for it, and an upstream of the same name in the config files is the one in effect. A forwarded domain made there keeps its other servers, under the same names (`forward:<domain>#<n>` counts a server's place among the domain's servers); with none left it isn't used, and its names go to the `default` upstream group (or a route that matches them). What named such an upstream is adjusted, so everything else made in the UI or the API stays in effect: an upstream group made there loses it as a member (left with none, the group isn't used, and the config files' group of that name, if any, is back; a `parallel` group races the members it has left, or with one uses `failover`), and a client group made there that sent its queries to a group that isn't used now goes to the config files' choice or the default. The node logs one warning for each of these, naming it, and a new change that names one of them (an upstream group's member, a client group's upstream group) is refused (422). The entries stay until you remove them (`DELETE /api/v1/upstreams/{name}` or `/api/v1/forwards/{domain}`); define the plugin in the config file instead. In a cluster, **upgrade the primary first**: a replica can't tell an entry an older primary made through the API from one in that primary's config files. On a primary that was promoted from a replica, such an entry can come with the configuration it was promoted with; `DELETE` answers 404 there, and you replace the upstream with a plain one of the same name instead (`PUT /api/v1/upstreams/{name}` with, say, a `udp://` URL).
- **In a cluster, each node decides whether it runs the plugin upstreams the cluster shares** (ADR-251). A plugin upstream in the shared configuration (the primary's config files, or the Git source) is published to every node, but a node starts its program, or connects to its socket, only when its own configuration file defines the same upstream (the same name, `url` and `args`, and not `node_only`), or its configuration has `[cluster] accept_shared_plugins = true` (default `false`; a setting of that node, never sent to the others). **To run a plugin on every node, put the same definition in every node's file, or set `accept_shared_plugins = true`.** A plugin for one node only is `node_only = true` in that node's file (see "Upstreams and routes for one node only" under the cluster's per-node settings). Otherwise the node leaves the upstream out and adjusts what named it: an upstream group loses it as a member (a `parallel` group races the members it has left, or with one uses `failover`); a group left with no member is left out, with the routes to it, so **the names of those routes are answered by the `default` upstream group** (or another route that matches them; if `default` itself was only plugin upstreams it is left out too, and a name that no route matches then has no upstream, which the log line shows by naming `default` among the groups left out), a client group that sent its queries to it uses the default group, and `[upstream_check] reference` naming it is unset; the entries made through the API are adjusted the same way. The rest of the configuration applies as usual, so the node keeps following the cluster; it logs one warning for each version, naming the upstreams left out, the route suffixes that went with them (the first ten and how many more) and what would allow them. The identical definition decides only whether the plugin may run on that node: the entry that runs is the cluster's, so its other fields (timeout, ECS, headers, and the groups, routes and client groups that name it) still come from the cluster; of the entry, only the program path (`url`), the `args` and the `name` reach the plugin process, and the rest shapes the DNS exchange over its socket. The gate decides what a node runs, never what it publishes: a replica promoted to primary keeps publishing the plugin upstreams, groups and routes of the version it inherited, whether or not it runs them. The plugin upstreams of the node that is the source of the shared configuration (a single node, a primary reading its own files, or its Git source) run as before (a Git primary that has not fetched yet runs the last version the cluster published, which is another node's, as a replica does). The program has to be installed on each node that runs it. **After upgrading,** a replica whose file doesn't define the same plugin upstream and doesn't set the key stops running a shared one: define it in the file, or set the key once every node runs a version that knows it (an older version refuses a key it doesn't know, so a rolling upgrade or a Helm rollout sets it after the last node is upgraded, and going back to an older version means removing it first).

## DNSSEC validation
TelltaleDNS can check DNSSEC signatures on forwarded answers itself, instead of trusting the
upstream:
```toml
[dnssec]
mode = "validate"            # off (default) | validate | permissive
negative_trust_anchors = ["corp.example"]   # internal zones that aren't signed
```
- **Signed and valid:** the answer carries AD, for clients that ask (DO or AD set), whichever
  client asked for the name first.
- **Unsigned:** it's answered as usual, without AD.
- **The AD bit:** with validation on, only answers validated here carry AD; any other answer (a
  name in a zone proven unsigned, one whose validation left nothing to serve, a client that
  sets CD, a name under a negative trust anchor) never does, whatever the upstream set. With
  validation off, TelltaleDNS asks its upstreams for the AD bit on every query (RFC 6840
  §5.7) and passes it on to clients that set DO or AD. That AD bit is the upstream's own claim,
  not a check made here: it is only as trustworthy as the upstream and the path to it (an
  encrypted upstream protects the path), and a server or device on the path that copies a
  query's header bits into its answers makes every answer carry AD (the case RFC 4035 §4.6
  describes). Where that matters, turn validation on: then only answers validated here carry
  AD.
- **What AD speaks for:** signatures cover records, not the response code, so both have to
  agree. An NXDOMAIN that comes with records of the name it says doesn't exist is refused like
  any broken answer, and an answer with another error code is passed on without AD. In an answer
  with AD, the authority section holds only records that validated: others that an upstream put
  there are left out. The additional section is passed on as it came; AD says nothing of it
  (RFC 4035 §3.2.3).
- **Signed but broken** (forged, expired, or tampered): SERVFAIL with Extended DNS Error 6
  (DNSSEC Bogus). In `permissive` mode it's answered anyway and only counted, which is
  useful for trying validation out.
- **Zones without NS records of their own:** validation finds where a zone starts by asking for
  NS records. Some zones have none at their top, although their parent delegates to them: such a
  zone answers with its SOA record only, and TelltaleDNS takes that SOA, at the name asked, as
  the start of the zone too. It then asks for the zone's DS as usual, so only the parent's signed
  answer makes anything below it count as unsigned.
- **Delegations whose servers hold no zone of that name:** some names are delegated without a
  DS to a CDN or load balancer that serves no zone for them (it answers every question with a
  CNAME, say, or with the parent's SOA), so the name shows no SOA of its own. The parent's
  signed record at the name, listing NS and no DS, is enough to call it unsigned, and its
  answers are served without AD. Nothing less counts for such a name: under an NSEC3 Opt-Out
  parent (such as `.com`) with no record of the name itself, the answer is still refused, and a
  negative trust anchor for the name is the way to resolve it. It is also refused when the
  upstream doesn't hand on the parent's record: Google's `8.8.8.8` often answers the DS
  question for such a name with the name's own CNAME instead (seen with
  `www.vlaanderen.be`). Another upstream, `recursive://` or a negative trust anchor resolves
  it.
- **NXDOMAIN and "no such record"** answers are checked too, using the zone's NSEC or NSEC3
  proofs.
- **More than one signature:** a zone may sign each record set with several keys or
  algorithms, all the time or during a key rollover. One signature that verifies is enough:
  the answer is secure, with AD, and the others are passed on to clients that set DO. A record
  set with no signature that verifies is still bogus. One exception: in a signed zone that
  its parent delegates without a DS, such answers are served without AD and counted as
  indeterminate, not insecure (ADR-334).
- **Bounded:** a validation has a deadline, and asks at most 2,000 questions (ordinary names
  need far fewer, the longest names included). One that reaches the limit gives no answer:
  SERVFAIL, or an expired entry, in `permissive` mode too. It is counted in `telltale_dnssec_validations_capped_total` and warned about at most once a
  minute; with `TELLTALE_LOG=debug` its `DNSSEC: questions` line names it (`capped=true`). A
  negative trust anchor exempts a zone that needs it.
- **Opting out:**
  - a client that sets CD (checking disabled) gets the unvalidated answer;
  - names under a negative trust anchor, or under a route with `dnssec_nta = true`, aren't
    validated. Domains forwarded from the UI's "Send a domain to another server" set that
    automatically. An entry in `negative_trust_anchors` that isn't a domain name is left out
    (and logged); write internationalised names in their `xn--` form.
- **Changing the setting:** a reload that changes `mode`, or the trust anchors
  (`trust_anchors_file`, or the keys in it), empties the cache, and one that adds or removes a
  negative trust anchor drops the cached names under it. An answer still being fetched at that
  moment is served to its client but not cached.
- **Speed:** it works on cache misses only, and a validated answer is cached with its AD bit.
  The first lookup in a new zone fetches its keys, and a cold start fetches the root's and
  the TLD's; after that the proofs of the keys are cached, and so are the validator's own
  answers. The validator keeps its upstream group's answers to the NS, DS, DNSKEY and SOA
  questions it asks itself (where a zone is cut, its DS, its keys, whether a name is a zone's
  apex): for their TTL, no longer than their signatures are valid, and 15 minutes at most. So one
  validation, or the next, doesn't ask the same question twice: a name three CNAMEs deep in an
  unsigned zone asks the zone's NS and DS once instead of once per name in the chain, and
  questions asked at the same moment (a device's A, AAAA and HTTPS questions for one name) share
  them. Every answer it serves is validated again, as a fresh one is; a validation that ends bogus,
  undecided or without an answer drops the answers it used, so the next one asks again; a client's
  own question always goes upstream; and a reload starts it empty (ADR-217).
- **Questions asked together:** the first lookup of a name used to ask, one after another, the
  questions of its walk: where each unsigned name of the answer lives in a zone (NS questions at the
  name and at its parents) and, for each zone, its keys and then its DS. With `[dnssec] prefetch`
  (on by default), the validator works those that don't depend on each other's answers out from the
  question's own answer, as soon as it has arrived, and asks them together; the validation then
  finds them in flight or answered. Every answer is checked as before: for upstreams whose answers
  depend only on the question no verdict changes, only when its questions are asked; timing and
  transient faults can make two runs differ, and so can a member that answers wrongly while another is
  up, or an attempt timeout as long as the query budget (ADR-230).
  - **Bounds:** at most 8 questions of one validation are out at once, a validation claims at most
    16 keys, and a node has at most 32 questions of all its validations out at once; with none free
    a validation asks one after another, as before, and nothing starts in the last 100 ms of the
    validation's deadline. The bounds count questions, not packets: with `recursive://` upstreams a
    question for a name several labels below its zone is up to 11 queries (a label at a time, RFC
    9156) and, after a chain of referrals, up to 96 (the recursor's own cap), and a group that hedges
    can send a question twice, so one validation sends up to 16 × 96 queries, at most 8 questions at
    once. These questions sit outside `max_inflight`. Where the library would stop early (a failed
    question at an unsigned owner), the plan has asked the owner's whole chain of parents: up to 16
    times the questions of one cold query. A plan's questions that time out are counted in the
    member's failures but don't open its breaker (the member's next attempt hands over to the next
    member at once for 10 s, as it does after a failed question).
  - **What isn't needed:** a question that its validation didn't end up asking ends within its
    budget, detached from the validation, and its answer is kept for its TTL when the validation
    ended with a verdict (secure or insecure) and dropped when it ended bogus, undecided or
    without an answer (so is every answer that plan kept). `telltale_dnssec_prefetch_total{type,result}`
    counts them (`asked`, `used`, `skipped`, `late`): `asked` minus `used` is the waste.
  - **Cost:** the sum of `telltale_dnssec_question_seconds_total` can now add up to more than the
    time of a validation, since questions wait together. Cold validations save the round trips that
    now overlap; on a warm zone where no round trip can be saved, planning adds about 20 to 30 µs
    per validation (within 0.2% once upstream hops are 5 ms or more). Link-by-link validation of a
    CNAME chain (below) stays one link after another, and a cache hit never reaches the validator.
  - **Switching it off:** `prefetch = false` asks one after another, as before, from the next
    reload on (validations already running finish as they were; nothing is flushed from the
    cache), restoring the previous sequential behaviour and timing exactly. It isn't written while
    it is on, since the cluster shares `[dnssec]` and an older node refuses a key it doesn't know:
    set `false` only once every node runs a build that knows the key. After a reload the old
    validator's questions still out run to their end, up to 32 more at once for a moment.
- **A slow first lookup:** a validated miss waits as any miss does, the query budget plus
  100 ms (2.1 s by default). If its validation is still running then (a cold start with a
  slow upstream, or full recursion to distant servers), the client gets SERVFAIL with EDE 22
  and the text "validation still running" (or, where an expired answer may be served and one
  is cached, that answer with EDE 3); the validation goes on, within twice the budget, and its
  answer is cached for the next question. When no upstream answered, the text stays "no
  upstream answered". The validation's own time, after the question's answer arrived (the
  keys, the proofs, its own work), is in `telltale_stage_duration_seconds{stage="dnssec"}`,
  beside the wait for upstreams in `stage="upstream"` (validations that finished within the
  client's wait; one that asked nothing, for a zone already proven unsigned, isn't counted)
  (ADR-202). Which questions the validator asked, and how long each kind waited, is in
  `telltale_dnssec_questions_total{type}` and `telltale_dnssec_question_seconds_total{type}`:
  `question` (the query's own), `ns`, `ds`, `dnskey` and `soa` (the lookups the proof of its answer
  needs: where the zone is cut, its keys, whether a name is a zone's apex; a question of the
  link-by-link validation below of one of those types counts there too), and `other` (any other
  type: the link-by-link validation's CNAME and end questions). They count every validation, also
  one that ends after the client's wait, and each question once however many upstreams the group
  tries. With `TELLTALE_LOG=debug`, each validation also logs one line, `DNSSEC: questions`, with
  the name and type, the verdict, whether it is a bogus answer's second validation (`retry`), its
  questions by kind with the milliseconds each kind waited (`by_kind`, such as `question 1/310ms
  ns 5/1490ms ds 1/12ms +3 kept`, where `+3 kept` are answers from the question cache below, or
  from the same question in flight, also counted in `kept`), and its own time after the question's
  answer arrived (`own_ms`) (ADR-216).
- **A bogus answer from one upstream:** in a group with more than one upstream, an answer that
  ends bogus is validated once more through the other members, before it is refused (or, in
  `permissive`, served), within the same deadline, when another member's breaker is closed.
  - The upstream left out is the one that answered the question. Every lookup of the second
    validation (the question, the keys, and the unsigned-zone proof below) leaves it out, and
    the second validation has a validation cache of its own. With `failover`, the default,
    every lookup of a validation goes to that upstream; with `round_robin` (and partly
    `fastest` and `parallel`) a key lookup may have gone to another one.
  - Its answer is served only when it is secure or insecure; an indeterminate one is nothing to
    serve, and the first verdict stands. When it proves the zone unsigned without an answer of
    its own, the answer is then fetched without validation through the whole group, as every
    name of a zone proven unsigned is.
  - A question that is bogus without that upstream too isn't asked again without it for a
    minute, so a name that is broken everywhere costs at most one validation more per upstream
    a minute; one whose second validation always runs out of time is tried again on every
    question, within the same deadline. At most 8 run at once, and a group of one upstream
    asks nothing again.
  - The second validation can make a refused answer arrive after the client's wait: SERVFAIL
    with EDE 22, or an expired entry with EDE 3, in place of SERVFAIL with EDE 6; in
    `permissive`, a bogus answer that was served at once now comes after it.
  - Counted in `telltale_dnssec_retries_total{result="served|bogus|failed"}` (`failed`: nothing
    to serve, which is no answer in time, an indeterminate verdict, or an upstream failure);
    the per-upstream DNSSEC counts give the bogus verdict to the upstream that answered the
    question, one verdict per question (ADR-201).
  - An upstream that gives bogus answers still counts as healthy (it answered: a broken zone is
    bogus at every upstream), so with `failover` it stays first; a group without it, or a
    negative trust anchor, avoids the extra lookups.
- **Counted** in `telltale_dnssec_validation_total{result="secure|insecure|bogus|indeterminate"}`,
  once per question, with the verdict it ends with.
  In `permissive` mode each bogus answer is also logged at INFO with its name, type, and
  EDE code (`DNSSEC: bogus answer served (permissive mode)`), so a trial shows which names
  `validate` would refuse.
- **Indeterminate** (validation couldn't finish, such as the validator's depth limit, or an
  answer that doesn't reach its question, below): served without AD, in both modes; when
  validation left nothing to serve, the answer is fetched again without validation.
- **Unsigned zones:** before refusing an answer, TelltaleDNS proves whether its zone is
  simply unsigned, and if so serves it as insecure. The proof is the parent's signed denial
  of the zone's DS, made only of records of the parent zone (or of an unsigned top-level
  domain), which must also show that the name is a delegation: the record at the name lists
  NS and neither SOA nor DS; or, in an NSEC3 Opt-Out zone such as `.com` or `.org`, the
  record of the name's parent (which must not itself be a delegation) and an Opt-Out record
  covering the name. This corrects the validation library's verdict on CNAME chains in
  unsigned zones (`www.netflix.com`, `www.amazon.com`). Names below parked domains whose
  servers answer an SOA for every name (`www.smithsonianmag.org`) were corrected the same
  way; since hickory-net 0.26.4 the library judges them insecure itself. From v0.3.0 to
  v0.7.0 the proof didn't succeed under NSEC3 Opt-Out parents. Proven zones are remembered
  per upstream group, as long as the proof's records' TTL allows and at most 15 minutes
  (ADR-098, ADR-184), and names under them aren't validated again until then. A "no such
  name" or "no such record" answer that the validation library itself judges insecure starts
  the same proof for its zone, once (the answer's SOA only says where it ends; a top-level
  domain is never proven, and a signed zone never remembered), so the next names in that
  zone skip validation instead of each costing a walk of their own (ADR-203). That first
  denial in a zone waits for the proof (usually an SOA and a DS question, within the
  validation's deadline); the proof runs one at a time per zone, and only while more than
  half of the proofs' slots are free, so the proofs above always find some. When the memory
  of proven zones is full, zones whose proof expired make room first; if every zone in it
  still holds, the half that expires soonest goes. A name queried
  while TelltaleDNS hasn't cached its parent zone's keys
  yet (right after a start, say) can still fail for up to a minute, and works again after
  that minute; and
  a parent zone whose NSEC3 records use more than 100 iterations can't prove its unsigned
  zones. When a DS answer shows no usable proof (an upstream that drops the NSEC or NSEC3
  records, say), `TELLTALE_LOG=debug` logs one line per zone every 10 minutes, `DNSSEC: the DS
  answer shows no proof that the zone has no DS record`, with the zone, its parent name, a
  `reason` (`no_denial_proof` when the answer carries no NSEC or NSEC3 record, as when an
  upstream strips them; `denial_not_secure` or `denial_not_accepted` when it carries ones that
  prove nothing), the response code, the answer count, the authority section's record types
  and counts, and the AA and AD flags (no names, addresses, or record data). The answer is
  still refused.
  The whole validation, proof included, ends within twice the query budget (4 s by default),
  at most 8 proofs run at once, and a name that couldn't be proven isn't tried again for a
  minute: when it can't be proven, the answer stays bogus (or, with no answer at all, stale
  or SERVFAIL as for any upstream failure).
- **Memory:** each upstream group's validation cache keeps at most 8,192 record-set proofs,
  about 13 MiB at most; the least recently used go first (ADR-196). A record set validated
  again while its proof is still kept costs no key lookups. Each group's question cache (above)
  keeps at most 2,048 answers and 4 MiB, and no answer over 4 KiB; when it's full, expired answers
  go first, then the half that expires soonest. A bogus answer's second validation through the
  other upstreams has a question cache of its own per upstream it leaves out, an eighth of that,
  and never reads the group's (ADR-217). `telltale_dnssec_question_cache_total{type,result}`
  counts its answers (`hit`) and the questions it could have answered that went upstream (`miss`),
  and `telltale_dnssec_question_cache_entries` and `_bytes` what it keeps.
- **Denials behind a CNAME:** the validation library checks a "no such record" or "no such
  name" proof against the name that was asked, but after a CNAME the proof is about the chain's
  last name (`www.paypal.com AAAA`). Before refusing such an answer, TelltaleDNS validates it
  one link at a time, each as a question of its own (the CNAME at each name, then the question
  at its target), and serves only what those answers validate, with the weakest link's verdict:
  secure (with AD), or insecure when a link is in a zone proven unsigned as above
  (`c.pki.goog`). This only looks at answers the library refused or found bogus (also those
  the wildcard check below marks bogus), on cache misses, in both modes: at most 8 links, 4 such
  validations at once, within the same deadline. A link that doesn't validate, or gets no
  answer in time, leaves the answer bogus, and that question isn't validated this way again
  for a minute (ADR-188).
- **Answers that reach their question:** an answer with records is secure only when it holds
  the asked type at the name, or at the end of its CNAME chain, or a signed proof that that
  name has none (for a CNAME, DS or ANY question: a CNAME, a DS or CNAME, or any record at the
  name); otherwise it's served as it came, without AD, counted as indeterminate, and kept 300 s
  at most (its answer records' TTLs are lowered to 300 s; `[cache] min_ttl` above that, or
  serving stale answers, can keep it longer), in both modes. When validating link by link, a
  last link that holds neither leaves the answer bogus (ADR-195).
- **Wildcard answers:** every wildcard answer in a zone signed with NSEC is checked against
  RFC 4035 §5.3.4 before it is served: the zone's signed NSEC must show that no closer name
  exists, otherwise the answer is bogus and handled as any bogus answer (the unsigned-zone
  proof, then link by link when it starts with a CNAME). So an answer from a wildcard right
  above the name validates (`nasa-gov.go-vip.net A`, and `www.nasa.gov A` through its CNAME),
  and so does a wildcard CNAME further down whose chain ends in an answer, in one lookup (a
  NODATA behind one is validated link by link). A second signature that isn't verified
  (during a key or algorithm rollover) doesn't change that, as elsewhere.
  The check reads only the answer itself, on cache misses, in both modes. Zones signed with
  NSEC3 are left to the validation library: the check is skipped only beside a verified NSEC3
  record of the zone that signed the answer (ADR-188). In every zone, an answer with a record
  of another name made from a wildcard is validated link by link, each name for its own
  question; in a zone signed with NSEC3, a wildcard's record set at the name needs the zone's
  NSEC3 record covering its own next closer name, otherwise the answer is bogus (ADR-195).
- **Before switching to `validate`:** run `permissive` for a while and read the log; only
  names that are really broken (like `dnssec-failed.org`) should show up.
- **Non-existent names answered locally** (RFC 8198, `aggressive_nsec`, on by default): a validated "no such name" from a zone signed with NSEC proves a whole range of names absent. A later question inside a proven range is answered from it: NXDOMAIN (or NODATA for a missing type), signed, with AD, and without asking upstream. A typical win is a home network's stray queries for made-up top-level names (`printer.lan`, `wpad.home`), which the root zone's NSEC records cover. Only proofs that validated as secure are used, only for as long as their TTL and the zone's negative TTL allow, and never below a delegation. A `DS` question is never answered from the NSEC at a zone's own apex (a delegation's answer comes from the parent side), and a name that has names below it (an intermediate name with no records of its own) is asked upstream. Zones signed with NSEC3 (hashed names) still ask upstream. Counted in `telltale_dnssec_synthesized_total`; `[dnssec] aggressive_nsec = false` turns it off.
- **Why it failed:** a bogus answer's SERVFAIL says why when its signatures show it: EDE 7 (signature expired), 8 (signature not yet valid), 10 (signatures missing), else 6. A clock that's far off shows up as 7 or 8 everywhere, which is worth checking first.
- **Trust anchors:** the root's 2017 and 2024 keys are built in, so the root key rollover needs nothing from you. To use other anchors (a future key before TelltaleDNS is updated, or a test root), give a file of DNSKEY records in zone-file form, as `dig DNSKEY . +noall +answer` prints them or Unbound's `root.key` holds:
  ```toml
  [dnssec]
  mode = "validate"
  trust_anchors_file = "/etc/telltale/root.key"
  ```
  It replaces the built-in anchors; a file that can't be read or holds no key is logged and the built-in anchors stay. The file is for the root's keys: `telltale config check` warns when it holds keys of other names, and names them. Automatic tracking of key changes (RFC 5011) isn't done (ADR-086).

## Routing (conditional forwarding)
```toml
[[upstream]]
name = "home-router"
url = "udp://192.168.1.1"

[[upstream_group]]
name = "lan"
members = ["home-router"]

[[route]]
match_suffix = ["home.arpa", "168.192.in-addr.arpa"]   # local names and reverse lookups
upstream_group = "lan"
```
The longest matching suffix wins; routes can also match `match_qtype = ["PTR"]`.

**The health check of a forward.** While no query uses an upstream, the node checks it now and then
(and a benched one as soon as its time has run out) by asking it for the root's NS records
(`. NS`); a NOERROR or NXDOMAIN answer passes. A server
that answers only its own names (many routers, and a zone's authoritative servers) fails that
check when it answers that question with FORMERR or REFUSED, or not at all. With every member of
its upstream group failing, the group shows as down and the health level as severe, which also
holds back a [failover drill](safe-changes.md#failover-drills). (A server that answers FORMERR or REFUSED is up,
so its failed checks count toward "more than half the time" and not toward "3 in a row": on a
node nobody queries it is benched after ten of them, about ten minutes (after 26 of them, about
26 minutes, if its last 50 attempts before had all been good), where one that answers nothing is
benched after three.) Make such a server a
[stub zone](#stub-zones-the-zones-own-servers) instead: its check asks the zone's SOA.

**When an upstream is benched.** Its circuit breaker opens, and it sits out for 10 seconds
(doubling to 5 minutes, or to its `max_backoff_secs`, while it keeps failing), when more than half of its last 50 attempts
failed, or after three failures in a row that its own answers don't explain. A timeout during
which the upstream answered something else (a name it can't resolve in time, asked while it
answers the rest) is that name's doing and doesn't count toward the three, and attempts that ran
at the same time count once, so an upstream that is up isn't benched by one slow name asked as
A, AAAA and HTTPS. An upstream that answers nothing at all is benched after three windows one
after another: also when the only thing asked is one lookup that is retried window after window.
The converse holds as well: an upstream that times out on up to half of what it is asked and
answers the rest is not benched by these rules (the "more than half" rule needs more than half),
and a burst of fewer than ten timeouts that ended together, followed by silence, counts as one (ten or more that ended together bench it through the "more than half" rule).

Once the 10 seconds (or the doubled time) have run out, the node's own check, the question
above, decides whether the upstream is used again, within a quarter of a second, whether or not
queries reach it; a query is the trial only if that check hasn't started within 3 seconds. One
exception keeps a documented setup working: an upstream whose check was answered, but not with
NOERROR or NXDOMAIN (REFUSED, FORMERR or SERVFAIL for `. NS`: it is up, and it fails that
question, which is what a stub zone is for), is tried by the next query once its time has run
out, as before, so it recovers on a node with traffic; one whose check gets no answer at all
keeps the check as its trial. Each opening is counted by cause in
`telltale_upstream_breaker_opens_total{cause}` and written to the log once
(`upstream benched: its circuit breaker opened`, with the upstream, the cause, and the seconds
it stays open), and so is each return (`upstream recovered: its circuit breaker closed`, with the
upstream): see [Monitoring](../running/monitoring.md#monitoring).

**How long a benched upstream waits.** A benched upstream is checked again after 10 seconds, then
after twice as long each time the check fails, up to 5 minutes. `max_backoff_secs` on an
`[[upstream]]` (10 to 300, default 300, not written while it is 300) sets that last value: with
30, an upstream that comes back is noticed within about 30 seconds however long it was down; with
10, it is checked every 10 seconds, six checks a minute while it stays down. The first wait is
always 10 seconds, and a success starts it over. Set it in a configuration file, through the API
(`PUT /api/v1/upstreams/{name}`) or the agent tools (`plan_update_upstreams`), and only once every
node runs a version that has it (see "Backup upstreams": In a cluster, and Going back to an
earlier version).

A benched upstream that is a group's member is what puts the group's backups in play: they are
asked only while no member has a closed breaker (a half-open one counts as benched, decided when a
query starts; a [failover test](#testing-the-failover) is the one exception), and no query moves a benched backup's breaker until then (its own health check still
takes the half-open probe, and can close it). When every member and every backup is benched they are
all asked at once. See "Backup upstreams" above.

### Stub zones (the zone's own servers)
Forwarding asks a server to look the name up for you (recursion desired). A zone's own
**authoritative** servers won't: they answer only for their zones, refuse everything else,
and hand delegated sub-domains to other servers with a referral that a forwarder can't
follow. For those, make the domain a **stub zone** (BIND's `static-stub`, Unbound's
`stub-zone`): TelltaleDNS resolves names under it itself, starting at the zone's servers
instead of the root, and follows their delegations.
```toml
[[upstream]]
name = "corp-stub"
url = "recursive://"
[upstream.recursive]
stub_zone = "corp.example"
stub_servers = ["10.0.0.53", "10.0.0.54"]   # IP addresses, port 53

[[upstream_group]]
name = "corp"
members = ["corp-stub"]

[[route]]
match_suffix = ["corp.example"]
upstream_group = "corp"
dnssec_nta = true             # internal zones are usually unsigned
```
- **The configured servers win**, whatever the public delegation for the zone says, so an
  internal view (split horizon) is what clients get. They're asked without recursion, the
  fastest first, and a slow one is hedged.
- **Delegations are followed:** a sub-domain the servers delegate (`branch.corp.example` to
  `10.1.0.53`) is asked of its own servers, with the same bailiwick and glue checks as
  `recursive://`.
- **Names outside the zone** that an answer leads to (a CNAME to a cloud service, a server
  name in another domain) are resolved from the root servers, like `recursive://`. The root
  never sees the stub zone's own names.
- **Health checks** ask the stub's servers for the zone's SOA rather than the root's NS
  (which authoritative servers refuse, so a plain forward to them gets benched), and any
  answer except SERVFAIL counts as up, even REFUSED from servers that host only zones below
  it (a server that says it is failing for its own zone isn't up). A name under a delegated
  server that fails is a failed lookup, like with `recursive://`.
- From the UI: **Names on my network → Send a domain to another server**, and tick **These
  servers only know this domain**. Through the API:
  `PUT /api/v1/forwards/corp.example` with `{"servers": ["10.0.0.53"], "stub": true}`
  (agents: `plan_forward_domain` with `stub: true`).
- Unlike BIND's `type stub`, the zone's NS set isn't fetched from the servers: they're used
  as listed (`static-stub`). List every server you want asked.
