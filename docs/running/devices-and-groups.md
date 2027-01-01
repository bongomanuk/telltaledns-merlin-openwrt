# Devices, groups and local names

Local records, groups of devices, per-group settings, when a device last asked and what it is.

Back to [running.md](../running.md).

## Local records
Names on your network, answered by TelltaleDNS itself (authoritatively, before cache and upstreams):
```toml
[[record]]
name = "nas.home.arpa"
type = "A"                      # A, AAAA, CNAME, PTR, TXT, MX, SRV
value = "192.168.1.10"

[[record]]
name = "*.dev.home.arpa"        # wildcard: every name below dev.home.arpa
type = "A"
value = "192.168.1.20"

[[record]]
name = "_sip._udp.home.arpa"
type = "SRV"
value = "0 5 5060 pbx.home.arpa" # priority weight port target (MX: "preference exchange")

[local]
hosts_files = ["/etc/telltale/hosts"]   # "IP name [alias...]" lines
auto_ptr = true                          # reverse lookups for every A/AAAA (default)
default_ttl = 300
```
- A name with no record of the requested type gets an empty authoritative answer (NODATA). Names that aren't local go to the upstreams as usual.
- **A CNAME to a name that is not local data is resolved** for the device (issue #231). Say `service.example.com` is a CNAME to `abc-01.ad.example.com`, which no local record holds: a query for its address gets the CNAME and then the addresses of `abc-01.ad.example.com`, looked up like any name (a local record or zone for it first, then your forwarded domains, the cache and the upstreams), with the type that was asked and the device's flags. The answer is not authoritative (no AA bit) when the target came from an upstream, and each record keeps its own TTL.
  - **If the target cannot be resolved,** the device is told what the lookup said, never the bare CNAME: no such name is NXDOMAIN with the CNAME and the target's SOA; no records of that type is an empty answer with the CNAME and the SOA; a failure (SERVFAIL, REFUSED, no answer in time) is that failure, with the reason code of the lookup. SERVFAIL is also the answer for a chain of more than 8 CNAMEs that ends outside local data, for a chain that passes back and forth between local sources (a record and a zone) without end, and for a target whose own answer points back into the chain. A chain that stays inside one source is answered from that source, as before.
  - **What is filtered.** The name that was asked is local data and never filtered. The name it points to is looked up as if the device had asked for it: a quick rule for it, then the group's schedule that blocks everything, then the lists of the device's groups. A name that is blocked gets the block answer of the group, on the name that was asked, and the query log says it was blocked and by which list or rule. A target that is local data is not filtered. The target is looked up with the routes and groups of the device that asked, so a zone that only other groups see is not seen for this device. **Explain** and the change preview say the same.
  - **What stays as before:** a query for the CNAME itself (type CNAME) and the DNSSEC types (DS, RRSIG, NSEC, NSEC3) get the CNAME alone; so does AAAA for a group that filters IPv6 addresses (`filter_aaaa`), a target that is a name answered here (`localhost`, RFC 6761 names), a node with no upstream group for the target, and a CNAME chain that stays in local data.
  - **In the query log** one row is written for the name that was asked, with what the lookup of the target was (cached, forwarded, blocked, ...); it is `local` only when the whole answer came from local data.
  - **A domain only your VPN's resolver knows.** A record that points to such a name used to give the device the CNAME to follow itself. It is now looked up here: add a [`[[route]]`](#different-answers-per-network-split-horizon) for that domain to the server that knows it, or remove the record.
- Hosts files skip `0.0.0.0`, `::`, and loopback entries (those are blocklists or this machine, not network hosts).
- `telltale config check` validates record values and reads the hosts files.
- **In the web UI:** **Names on my network** lists every local name grouped by domain. Operators can add, edit, and remove names (A, AAAA, and CNAME in Simple; every type in Advanced), run **Set up my home domain** (home.arpa by default) for a first device, and **Send a domain to another server** (conditional forwarding). Each change is previewed in a sentence and a diagram before it's saved, and every name has a **Test** link to Explain. Names from the config files are shown read-only. Through the API: `GET /api/v1/records`, `PUT`/`DELETE /api/v1/records/{name}` with `{"records": [{"type": "A", "value": "192.168.1.10"}]}`, and `GET /api/v1/forwards`, `PUT`/`DELETE /api/v1/forwards/{domain}` with `{"servers": ["10.0.0.53"]}` (add `"stub": true` for a [stub zone](encrypted-dns-and-upstreams.md#stub-zones-the-zones-own-servers)); all take `?dryRun=true`, `If-Match`, and `Idempotency-Key` like devices.
- **Moving from another DNS server:** `telltale import zone exported.zone > records.toml` converts a zone file (Technitium's Zones → Export Zone, BIND, PowerDNS) into `[[record]]` entries for your config. The header lists anything with no local equivalent (SOA and NS aren't needed: TelltaleDNS answers these names itself). Names under the zone that you don't import still resolve normally, so a split-horizon domain keeps working: internal names answer locally, everything else publicly.

### Local zones
A zone makes TelltaleDNS the authority for a whole domain: names in it are answered from it, and names it doesn't have get NXDOMAIN (instead of going to the upstreams, as names not in `[[record]]` do).
```toml
[[zone]]
name = "lab.example.com"
file = "/etc/telltale/lab.example.com.zone"   # an RFC 1035 zone file (BIND, Technitium, PowerDNS)

[[zone]]
name = "corp.example.com"
groups = ["office"]                 # split horizon: only these groups see this zone
negative_ttl = 300
[[zone.record]]
name = "intranet.corp.example.com"
type = "A"
value = "10.10.0.5"
```
- Answers are authoritative (AA). The zone's apex and names that only have names below them exist (no data, not NXDOMAIN). Negative answers carry the zone's SOA, owned by its apex, with `negative_ttl`.
- **SOA and NS at the apex** (`dig SOA home.example`, `dig NS home.example`) answer with the zone file's own records. Without a file, or a file without them, they're made up as resolvers serving local zones do: `localhost.` as the name server, `hostmaster.<zone>` as the contact, and `negative_ttl` as the SOA minimum.
- **Split horizon:** with `groups`, only those groups' devices see the zone; everyone else resolves the domain normally (the public answer). Several zones for the same domain can serve different groups.
- The most specific zone wins (`a.corp.example.com` over `corp.example.com`). Zones are answered before filtering, like local records.
- **A zone answers before a `[[route]]`.** A name under a zone that the zone does not hold is NXDOMAIN, also when a route forwards that part of the domain: a zone for `example.com` covers `ad.example.com`, so a forwarded `ad.example.com` is not reached while that zone is served, from a direct query or from a CNAME that points there. To forward a subdomain, do not serve its parent as a zone: write the parent's names as local records, which let every other name go on to the routes. `telltale config check` warns about a route for a domain that a zone covers.
- A zone record that is a CNAME to a name outside the zones is resolved like a local record's (see [Local records](#local-records)); a target under a zone that does not hold it gets the zone's NXDOMAIN.
- Zone files use the record types local records support (A, AAAA, CNAME, PTR, TXT, MX, SRV), plus the apex's SOA and NS. Changes need a reload (`SIGHUP`).

## Groups and devices
Decide which lists apply to which devices:
```toml
[[group]]
name = "kids"
lists = ["hagezi-pro", "family-extra"]   # omit `lists` to use every list
priority = 10                            # highest-priority group's settings win

[[group]]
name = "default"                         # optional: what unknown devices get
lists = ["hagezi-pro"]                   # (without it, unknown devices get every list)

[[client]]
name = "Kids tablet"
match = ["aa:bb:cc:dd:ee:01", "192.168.1.50", "id:kids-tablet"]
groups = ["kids"]

[[client]]
name = "Office"
match = ["10.0.5.0/24"]                  # no groups: its network's group, else "default"
```
- A device in several groups gets every list of all of them. Other settings, such as block mode, come from its highest-priority group.
- The **Groups** page and `GET /api/v1/groups` add a group's queries, blocked counts and devices up over every node of the cluster; a device seen by several nodes counts once. Nodes that did not answer are named on the page, and their numbers are left out.
- **How a query's device is recognized,** first match wins: client ID (`id:…`, from the DoH URL path `/dns-query/<id>` or the DoT/DoH server name `<id>.dns.example.com`) → MAC address, from a trusted router's EDNS option or from the MAC table (the kernel's neighbor table, then the MAC addresses your routers report: see below) → exact IP → the most specific CIDR → `default`.
- **An address identifies one device.** A network is written with no bits set past its prefix (`192.168.1.0/24`, or `192.168.1.5` for that one host): a new `192.168.1.5/24` is refused, and the message says both. One already in a config file or stored by an earlier release still loads and still means the whole network, with a warning in the log. To fix a stored one, edit the device; a new device in a settings file with one is refused on import until you edit the file.
- **MAC addresses** survive DHCP changes and IPv6 privacy addresses, which makes them the most dependable key for a home network. Where a query's MAC address comes from, in this order (the first that has one for the address wins):
  1. **The kernel's neighbor table** (ARP and IPv6 NDP), read every 60 s (`[clients] neighbor_refresh_secs`) while `[clients] neighbor_table` is on (the default). It only holds devices on the node's own subnets, and only with host networking (as on a Pi): in a container's bridge network or a Kubernetes pod, every query appears to come from the gateway.
  2. **The MAC addresses this node's routers report** ([Names from your router](routers.md#names-from-your-router-unifi-opnsense-mikrotik-fritzbox)): UniFi's connected clients, OPNsense's DHCP leases, MikroTik's bound leases, a FRITZ!Box's active hosts in its `client_subnets`.
  3. **The ones another full cluster member's routers report.** Every node asks the members it has a direct stream to for what their routers know (once a minute, and every 5 seconds, for two minutes at most, until a member that reads a router has answered). A full member is one the cluster's member registry lists and that is not a resolver pod: what a node says about itself doesn't count. Replicas connect to the primary; under automatic failover (`failover = auto`, with three or more voters) the nodes that can be promoted also connect to each other, and in the default `manual` mode they don't. **A resolver pod connects to the primary alone**, so a pod gets the primary's own router view, not a replica's. A router read only by a replica reaches the primary (and, under automatic failover, the other voters), not the pods: **put the router's key on the primary** (and on the node a failover would promote).

  With a router on this node or on a member it hears, a device is also recognized by MAC where the kernel can't see it: in Docker's bridge network (rootful Docker on Linux, which keeps the device's address; rootless Docker, Podman and Docker Desktop hide it), in Kubernetes with `externalTrafficPolicy: Local` (the Helm chart's setting, which keeps the device's address; a pod through the primary's router), and on other VLANs. A device that has no entry in either table is recognized by its address, network or `default`, as before.
- **When a router's MAC doesn't count.** The kernel's table always wins over a router for an address. The routers' lists are IPv4 only (a device's IPv6 queries are recognized by MAC only through the kernel's NDP table). A router's MAC for an address is left out, and the address recognized as it would be without it (by address, network or `default`), when:
  - the client is offline;
  - the router or two of its rows give the address more than one MAC, or one MAC at two or more addresses (a range extender or bridge that shares its MAC: its devices can't be told apart, so a device named by that MAC is recognized at none of them);
  - UniFi gives only the address the client had before, not the one it has now, or MikroTik a bound lease without its active address or MAC;
  - the row's MAC is empty, all zeros, or a multicast one;
  - the router hasn't answered for 15 minutes. While a device is named by its MAC, each router is read at least every 10 minutes whatever its `interval_secs` says, so an answer is never much older than that, and a read that fails is tried again every 15 seconds, well before the 15 minutes are up (a FRITZ!Box whose reads fail in its host entries, and a MikroTik router that refuses a read, wait longer between tries, 15 seconds growing to 4 minutes, and still get five tries inside the 15 minutes: see [Names from your router](routers.md#names-from-your-router-unifi-opnsense-mikrotik-fritzbox)). Another node's answer counts for 15 minutes too, and only if the node is listed in the member registry as a full cluster member (not a resolver pod, and not a node that merely says it is the primary) and runs this version.

  A router never makes a device: a binding only identifies a `[[client]]` that lists that MAC in `match`. This node's own routers come first: an address they bind is theirs. For an address they don't bind, another member's answer is used only if every member that has one agrees and none of them withholds it. A MAC a member withholds still counts toward "one MAC at two addresses". The rows of a router that has gone silent for 15 minutes do not: they never veto fresh data on any node, so a device that moved while such a router stays configured is recognized at its new address; the node that reads that router keeps the stale row's own address withheld, and no other node does. The kernel's table has no such rule: behind a MAC-translating extender it holds one MAC at every address behind it, and a device named by that MAC is recognized at all of them; the naming dialog flags such a MAC as shared (several IPv4 addresses with one MAC: a device's IPv6 addresses are its own, not an extender's) and doesn't preselect it.
- **A block on a device named by its MAC applies only while the MAC is vouched for.** A private address that changes, an extender, 15 minutes of router silence, a restart, or a pod that doesn't hear the router all send the device back to its address, network or `default`, and a block on its name stops applying (an allowance is just as lost). A restriction you must enforce belongs on its network's group (**Groups for your networks**), not on a MAC alone.
- **`[clients] router_macs`** (default `true`) turns the routers' MAC addresses off, leaving the kernel's table and EDNS MACs only. It's shared by the cluster and applied on reload. Set it to `false` only after every node is upgraded: an older replica refuses a shared configuration that has it (`shared configuration: unknown field …`; it keeps serving the last one it had), and an older build won't start with it in its own file. At the default the setting isn't written into what the primary shares, so older nodes aren't affected.
- **Mixed versions.** A node on an earlier version recognizes a MAC-only device through its kernel table alone. During a rolling upgrade, devices are recognized by router data once the node that reads the router (usually the primary) runs this version.
- If devices are named by MAC and no router MAC reaches a node, its log says so once, after a minute, and again only after MACs have come and gone: `devices are named by their MAC address, but no router MAC reaches this node: no router of its own is read here ... and no other full cluster member passes one on` (on a resolver pod: `... no router MAC reaches this resolver pod: a pod hears only the primary ...`). The text also names the other causes, because the same message comes from each of them: its router (or a member's, or the primary's) is silent, the members or the primary run an earlier version or haven't sent the member list yet, or the node refuses its configuration (a replica that refuses a configuration, with invalid files or a newer schema, keeps no member's bindings: it never writes the member list). A node whose configuration has no `[[router]]` is never told, in a cluster too (routers are shared settings, so a cluster with none gives every node nothing to read). The log also says when router MACs start and stop being used (`client identification: N addresses recognized by the MAC their routers report`).
- If your router forwards queries with dnsmasq's `add-mac`, trust it explicitly. Any device could send that option and impersonate another, so it's ignored by default:
  ```toml
  [clients]
  trust_edns_mac_from = ["192.168.1.1/32"]
  ```
  Set `strip-mac` in dnsmasq too: without it, an option a device sends goes through unchanged.
- If CoreDNS (or another forwarder that can send each client's address in EDNS Client Subnet, ECS) asks TelltaleDNS for its clients, trust its addresses explicitly. Any device could send that option and impersonate another, so it's ignored by default:
  ```toml
  [clients]
  trust_edns_ecs_from = ["192.168.1.10/32"]
  ```
  In CoreDNS, replace the option with the client's whole address, and leave `cache` out:
  ```
  . {
      rewrite edns0 subnet set 32 128
      forward . 192.168.1.53
  }
  ```
  In dnsmasq, set `strip-subnet` next to `add-subnet`: without it, an option a device sends goes through unchanged.
  ```
  add-subnet=32,128
  strip-subnet
  ```
  A client is named by one ECS option with a whole address (/32 for IPv4, /128 for IPv6) and scope 0. That address then selects the device, group, filters and Kubernetes workload, and is the one in the query log and statistics. If the option is missing, partial, repeated or invalid, or names an address that can't be a client (unspecified, loopback, multicast, `0.0.0.0/8`, `240.0.0.0/4`, `::/96`, or one the analytics keep for keys: `100::/64`, `100:0:0:1::/64` and `100:0:0:ffff::`), the query is the forwarder's own. So is every query of a forwarder outside `[access] allowed_networks`: it is refused under its own address. Before you turn it on:
  - **Trust goes by the sender's address.** On UDP, a host that can forge the forwarder's address can name any client, without seeing the answers. TCP or DoT from the forwarder (CoreDNS `force_tcp`), or a firewall rule that lets only the forwarder reach the port, is the stronger setup.
  - **What listing a forwarder allows:** that address can take any device's group, rules and zones, spend its rate-limit budget, and put false clients in the query log.
  - **List only the forwarders' own addresses**, and only forwarders that replace the option their clients send. Every address listed can claim to be any client: with a pod network in the list, every pod can, by asking TelltaleDNS directly. A network is a warning in `config check`, and `0.0.0.0/0` or `::/0` is refused. CoreDNS pods whose addresses change need fixed ones (`hostNetwork`, for example), or a NetworkPolicy that lets only them reach TelltaleDNS.
  - **Turn off CoreDNS's `cache` for what it forwards here.** It caches by name and type, not by client, so one client would get the answer filtered for another, and a cached answer never reaches the query log. TelltaleDNS caches anyway.
  - **Give the forwarder's own address the strictest group.** CoreDNS replaces only the first ECS option of a query. A client that sends two is treated as the forwarder, with the forwarder's group.
  - **The forwarder's address still decides** the access list, trust in `add-mac`, and the peer in dnstap. Its clients needn't be in `allowed_networks` themselves: for one that isn't, `explain` gives the answer through the forwarder and notes that the client is refused when it asks directly.
  - **Each client has its own rate limit**, the same one as when it asks directly. The forwarder has one for all the clients it names, ten times `[ratelimit] queries`, so that a new name for every query doesn't escape the limit. With more than about ten busy clients, raise `[ratelimit] queries`. Adding the forwarder to `exempt` lifts the shared limit too, and with it the limit on how fast the forwarder can name new clients; each client keeps its own limit either way.
  - **`ecs = "client"` sends the client's subnet**, not the forwarder's, and nothing for a client on a private address ([Client subnet](encrypted-dns-and-upstreams.md#client-subnet-ecs)).
  - **Test it from a device.** Through the forwarder, `dig +subnet=203.0.113.9/32 example.com`: the query log must show the device's own address, not 203.0.113.9, because the forwarder replaces the option.
  - **A client ID and a trusted EDNS MAC still come first.** List a forwarder in both `trust_edns_mac_from` and `trust_edns_ecs_from` only if it replaces both options.
  - The list is shared by the cluster and applied on reload. Set it only after every node is upgraded: an older replica refuses a shared configuration that has it (it keeps serving the last one it had), and an older build won't start with it in its own file. An empty list isn't written into what the primary shares.
- `$client=` rules match the device's name (`$client='Kids tablet'`), its client ID, or its IP or CIDR.
- A group can also send its questions to its own upstream servers (for example, a family-filtering resolver): see [Upstream servers per group](#upstream-servers-per-group).
- Changes apply on reload (`SIGHUP`). Metrics: `telltale_neighbors` (entries from the kernel's neighbor table, 0 while it isn't read), `telltale_router_macs{source="router"|"peer"}` (the bindings in use that this node's routers, and other full members' routers, report: 0 until a device is named by its MAC), and `telltale_router_macs_unsure` (bindings withheld, each address once).

### Devices recognized by client ID in the per-device views
A device with a client ID in its `match` (`id:…`) is one device in every per-device view, under its name, wherever its queries come from: behind a reverse proxy or a tunnel, every such device used to be one row (the proxy's address), and a phone that roams a row per network.
- **Where it shows:** the dashboard's top clients, **Clients → Last hour** (with a **client ID** tag), the heatmap, the rhythm, anomalies, new devices and new domains, the reliability attribution's clients, and `telltale_client_queries_total`. It is shown by its name, never by its ID: the IDs stay in the configuration views (`GET /api/v1/clients`, which needs `config:read`), while the analytics need only `analytics:read`. `telltale config check` warns when a device's name shows a client ID: one of its own or another device's (in any case, with or without `id:`, with Unicode hyphens for `-`), or an ID of 4 characters or more inside the name.
- **Every query of such a device counts under it,** whatever recognized it: its ID, its MAC address, or its address. Its queries recognized by an address no longer count under that address's row. A client ID nobody configured is recognized as before (by MAC, address, network), so made-up IDs add no rows.
- **A device with a client ID and a network** (a CIDR wider than one address in its `match`) keeps its addresses: each host of the network stays a row of its own, as before, so one ID can't merge a whole network into one row. `telltale config check` says so; to count the ID's queries as one device, give the ID a device entry without the network.
- **Give it by its name** wherever an address is taken (`client=Kids%20phone` for its top domains, the heatmap's `key`, `/api/v1/clients/{name}/rhythm` and `/identity`, MCP's `top_items`, `activity_heatmap` and `get_client_profile`). A client ID itself (`id:…`) is never accepted there: the answer (`422 client_id_given`) is the same whether or not a device has that ID.
- **The query log names the device on this node's own rows, and keeps the address each query came from** (the proxy's, for many of these devices). A row shows the device's name (`clientName`, with `byClientId` true in the API; a **client ID** tag on the Queries page) and, beside it, the address the query came from; that is where you check what the device row adds up. The name is found when the row is read, from the node's own history of which device each number was (see *After a restart* below), so nothing is stored in the log and nothing is added to a query. The tag says the device has a client ID: a row of such a device that was recognized by its address or its MAC is named too. Not named, so showing addresses as before: rows another node shipped here (the node that wrote a row names it, so a row that is named there shows an address once it has shipped), rows from before the history or from before the device had a client ID, the second before and after a change of the device list, and every row read at query-log privacy level 2 and above (a row written at a lower level and read at 2 shows its address; a row written at level 2 holds none). A device is its name: after a rename, or when a device is removed, its old rows are unnamed; when two devices swap names, old rows show under the name the other device holds now; and a new device that takes an old device's name shows that device's old rows. A `qlog/` that is restored or copied onto a node is read through that node's own history. An API token restricted to a group sees a device's name on its group's old rows after the device has left the group (a row keeps the group it was logged with). The live view, dnstap, the event sinks and the exports keep addresses only. **Searching the query log by the device's name** (`client=Kids%20phone`, `telltale ctl queries --client`, the `search_queries` tool, and the profile's recent queries) finds the rows this node wrote that the log names as that device (`byClientId` true), from every network it used. It does not find rows another node shipped to this one: on a deployment where resolver pods ship their logs to the primary, a search by name through the primary finds the primary's own rows and what a pod has not delivered yet, and once a part is delivered its rows are no longer found by name, so the result shrinks as parts ship (the answer carries `shippedNotSearched: true` when the node holds shipped rows). It does not find rows from before this node's history of the device list or from before the device had a client ID, the second before and after a change of the device list, or the old rows of a device that was renamed or removed; search by the address its queries came from for those, and give a time range on a long log (a search by name reads two columns of every block in the range). In a cluster a node that is not upgraded yet, or does not recognize the name, is listed in `missingNodes`, never answered by its addresses. A `group` that does not contain the device answers as for a name nobody has (400). A device history file edited by hand into more than 1,024 separate stretches for one device is refused whole (`422 client_id_device_unsupported`, "the device's history is too long to search by name"): give a shorter `from` and `to`, or search by an address. The live view's client filter, a vqlog `client` condition, a device's day, its query flow and its timeline, and a negated search (`clientNot`) still refuse a device recognized by client ID, with the reason (`422 client_id_device_unsupported`; at privacy level 2 and above `privacy_level`). Explain and drills act on an address and can't take such a device yet: an explanation asked for the address its queries come from describes the device and groups that address is recognized as, and a drill by that address leaves these devices' queries out of its report (they count under the device; a drill is refused when nothing else comes from that address).
- **Why? on such a row** doesn't explain the query: the row says the device has a client ID, not how the query was recognized, and the address in the log may be a proxy's or a tunnel's, so the drawer says that and shows the address the query came from. **Make a quick rule** stays, filled in for the device by its name; it isn't tried on the query log, whose addresses don't say which queries were the device's. A rule for the proxy's address would apply to every query from it, whatever the device is, and an allow beats a block at the same rank; if you type that address as the device (in any spelling of it), the form says so. This covers the rows that are named. The Live view's rows carry no device, and neither does any row that isn't named (shipped to another node, older than the history, in the second around a change, from an older node), so there **Why?** still starts from the address, with the note that a rule for an address applies to every device that connects from it.
- **Links that end in that refusal for now:** on the Anomalies page, a finding's **See the day**, and a new domain's link; the rhythm strip's domain links; and the Clients drawer's **Timeline**. These views don't mark such a device yet. A finding's **Show these queries** opens the query log by the device's name and works.
- **It is only as sure as the ID is secret:** whoever uses the ID is counted as the device (and gets its group). Keep IDs like passwords, and check the query log's addresses when a row looks wrong.
- **When it last asked:** the device's latest query is counted under its key in a small table saved in `clients-seen.json`, and shown as **Last seen** on the Devices tab ([When did a device last ask?](#when-did-a-device-last-ask)).
- **Privacy:** at query-log privacy level 2 and above no device is kept in the analytics, these included, and no row of the query log is named (a row written at level 2 holds no address and no number); reads by its name answer `privacy_level`, the search of the query log included. [Exclusions](../running/monitoring.md#keeping-names-and-devices-out-of-the-log) leave queries out by domain or by the address they came from, so they can't leave one such device out yet; privacy level 2 is the way to keep none.
- **Renaming such a device** starts its per-device history afresh under the new name; the old name's rows leave the lists (a top list can then return fewer rows than its `limit` for a while). After the upgrade that brings this, and after each rename, each such device is a new device once: expect one new-device finding (and alert) per device.
- **Groups:** a device with a client ID and no `groups` of its own shows `default` in the last hour, even when its queries get their network's group; the last hour's group filter follows that label.
- **`telltale_client_queries_total`** names such a device by its name; a renamed device's earlier count is shown in `client="other"`, and its old slot stays taken until a restart. Don't name such a device `other`: it would share that label with the rest.
- **After a restart** the last two hours come back under these devices too: each node keeps `client-refs.json` in its data directory (which device each of its queries was, by time: numbers, times and keys, no IDs and no names; never copied to other nodes, backups or support packages). Without it, or with a file it can't read (said once in the log), those rows come back under their addresses. So do the rows logged after a start whose clock was behind the time the file last recorded (a board without a real-time clock that starts before NTP), until a start whose clock is past it. The node also holds this history in memory, and it is what names the query log's rows: a write that fails (said in the log) leaves the file behind, never the names, and the next change, or the next start, writes the whole history. A restart after a failed write names the rows since the unsaved change by the last saved span, as it does for the top lists, so a device that changed place meanwhile can show under the other device's name for those rows. After a crash, or after a run of a build that doesn't keep this history, the last span stays open over that time, and the rows of the last minutes can be named through the list that was last recorded.
- **A query whose source address is in `100::/64` or `100:0:0:1::/64`** (the prefixes the analytics use for Kubernetes workloads and for these devices; no real device has such an address) is counted under `100:0:0:ffff::`, never under a workload or a device.
- **In a cluster** a device's row adds up every node's queries. During a rolling upgrade, a node on an earlier version still counts the device's queries under the address they came from, so both rows show until every node runs this version; a node on an earlier version that serves the page shows the device's row by its name, without the tag. The rhythm and the identity ask the other nodes by the device's name: a node on an earlier version answers for the device's first configured address instead (its identity may then show a classification, and the rhythm adds that address's part) until it is upgraded.
- **An anomaly mute** that names such a device (or a group it is in) covers its row, even when its `match` has no address.

### Groups for your networks (VLANs)
A group can own networks: every device on them belongs to it, with no per-device setup. That
makes groups a way to see *which kinds of devices* make which traffic:
```toml
[[group]]
name = "IOT"
networks = ["192.168.2.0/24"]
color = "#22c55e"                        # optional: its color in charts and chips

[[group]]
name = "Surveillance"
networks = ["192.168.7.0/24"]

[[group]]
name = "Trust"
networks = ["192.168.10.0/24"]
```
- **Many devices at once:** [add them from a CSV](install-and-operate.md#adding-devices-from-a-csv).
  A row with no group keeps the device in its network's group.
- **Which group a device gets:** the group of the most specific matching network. A
  `[[client]]` entry with its own `groups` still wins. Naming a device (in the UI or with a
  `[[client]]` entry without `groups`) keeps it in its network's group. Devices outside every
  network are in `default`.
- **A device saved with no group has none:** the web UI with no group ticked, `PUT
  /api/v1/clients/{name}` without `groups` (or with `[]`), and a settings file or CSV without them
  all store no group. `["default"]` is a choice of its own: that device is in `default` whatever
  its network. Releases up to 0.14.0 stored `default` for a save with no group, in the web UI and
  the API. Those entries are left as they are, since they can't be told from a choice: to give one
  its network's group again, edit it, untick `default`, and save.
- **Filtering doesn't change** unless you give the group `lists`: a group without `lists` uses
  every list, like `default`.
- **A network belongs to one group:** the same CIDR in two groups is a configuration error,
  unless both groups apply at different sites (see [Several sites on one cluster](#several-sites-on-one-cluster)).
  Nested networks are fine; the most specific wins.
- **Where it shows:**
  - the dashboard's **Traffic by group** chart (in the Advanced view), and a group selector for its top lists;
  - each group's card on the **Groups** page: networks, queries and block rate over 24 hours,
    devices this hour, top names and top blocked;
  - a group chip on every query-log row, and a **Group** filter;
  - `group=` on `/api/v1/stats/top` and `/api/v1/queries`, and `byGroup` / `blockedByGroup` in
    timeseries buckets;
  - the metric `telltale_group_queries_total{group,status}`, a series for each group.
- **At most 63 `[[group]]` entries** (plus the implicit `default`): a configuration with more is refused.
- **In a cluster**, groups and networks are shared configuration, so every node attributes devices
  the same way, except for groups that apply at some sites only (next section).

### Several sites on one cluster
One cluster can serve several sites (homes, offices) that reuse an address range such as
`192.168.1.0/24`. Their devices have the same addresses, so one network can't say which group a
device is in. Give each site its own group for the range, with `nodes`:
```toml
[[group]]
name = "home1"
nodes = ["site:home1"]
networks = ["192.168.1.0/24"]

[[group]]
name = "home2"
nodes = ["site:home2"]
networks = ["192.168.1.0/24"]

[[group]]
name = "home1-rest"               # no networks: the default of the site
nodes = ["site:home1"]
```
- **A selector is `site:<name>`.** A node's site is the one it announced when it created or joined
  the cluster (its `[cluster] site` then): the one the Cluster page shows, and the one rollouts'
  `site:<name>` canaries and `scope=site:<name>` reads match. A node that is standalone, or hasn't
  joined yet, uses its own `[cluster] site`. Changing `[cluster] site` afterwards doesn't change
  the site: while a group has `nodes`, the node says so in its log, and in its health
  (`site_differs`). A site is matched without the spaces at its ends.
- **`nodes` and `networks` both have to match.** A group with `nodes` and no `networks` is the
  default of those sites: a device that no `[[client]]` entry with groups and no network group
  places gets it there, in place of `default`. A Kubernetes workload without a group of its own
  gets it too.
- **Decided when each node builds its groups**, so it costs nothing per query. No group is ever left
  out: the numbers the query log and the per-group statistics are kept under are the same on every
  node.
- **What is allowed:** the same network in two groups only when both have `nodes` and no site is in
  both; at most one default group per site; `default` itself can't have `nodes`. A mistake in a
  site's name shows on the Cluster page (the **group_sites** check): a `site:` no node announces
  gives its group to nobody (an ephemeral pod that left can make a site vanish until it is
  replaced), and a node whose site no group names has the groups without `nodes`.
- **`nodes` says where a network counts, not who may use the group.** A `[[client]]` with `groups`
  puts its device in them at every site, and a token restricted to a group acts at every site.
- **The group follows the node that answers.** Devices must reach their site's node with their own
  address: one LoadBalancer for each site, with `externalTrafficPolicy: Local`, announced from that
  site's node (with `Cluster` Kubernetes can send a query to a pod on another node, with another
  source address). A device that is moved to another site's LoadBalancer gets that site's group.
- **Address identity stays cluster-wide.** A `[[client]]` entry keyed by an address or network is
  the same device at every site (the configuration check warns about one inside a reused network),
  and per-device rows (top lists, a device's page) merge the sites' queries of one address. Name
  such devices by a client ID instead where you can.
- **MAC addresses that routers report identify devices only at the site of the router that listed
  them.** Inside a network that a group with `nodes` lists, a router's MAC list identifies no
  device; the configuration check warns about a site's default group while `[clients]
  router_macs` is on and a `[[client]]` is named by a MAC address, because the default lists no
  network.
- **Reads say which site they are for.** A device with no group of its own, at an address whose
  group depends on the site, has no one group. A site's default is also what a Kubernetes workload
  without a group gets, and a device named by client ID with none. Where a read decides who may see
  a device by its group, the device is in a group only when every site gives it that group:
  - `GET /api/v1/clients` (the Clients page) lists each site's group for such a device, and shows it
    to a token restricted to a group only then;
  - `GET /api/v1/stats/top?kind=clients&hour=rolling&group=` (the last hour's top clients of a
    group, which a token restricted to a group always reads) keeps such a device only then;
  - in `GET /api/v1/stats/top?kind=clients&group=` for the current or previous hour, a row is in the
    group's list because a node counted its query in the group, which each node decides for its own
    site; such a row names that group only.

  The list of the last hour and the Clients page, without a group, name every group an address
  gets at a site, once each. `explain` takes a `site` (`GET /api/v1/explain?site=`, and the MCP tool
  `explain_decision`): without one it answers for this node's site, says so, and lists every site's
  group; a site no group names is said. The change simulator decides each logged query with the
  group of the site of the node that logged it. The same routes serve the MCP tools that read them.
- **Set it only once every node runs a version that has it.** An older node refuses a configuration
  that sets `nodes` and keeps serving its last version. A write that sets `nodes` (the UI, the API
  and the MCP plan) warns, naming the members on an earlier version, and the sites it names that no
  member announces.
- **In Helm**, `resolvers.site` gives the resolver pods their site: a fixed `value`, or a
  `valueFrom` read for each pod, such as its node's name or its zone (see
  [Scaling in Kubernetes](../running/kubernetes.md#scaling-in-kubernetes) for the forms, what a site
  decides for a pod, and what an empty one does): the controller keeps `cluster.site`.

### Upstream servers per group
Each group can send its questions to its own `[[upstream_group]]` instead of `default`: a
family-filtering resolver for the kids, a privacy resolver for the trusted network, or the
ISP's resolver for streaming boxes that care where they're answered from. Make the upstream
groups first, from [presets](encrypted-dns-and-upstreams.md#upstream-presets) or by hand:
```sh
telltale presets show cloudflare-family --proto tls --group family >> telltale.toml
telltale presets show quad9 --proto tls,https --group privacy >> telltale.toml
```
Then point groups at them:
```toml
[[group]]
name = "Kids"
networks = ["192.168.20.0/24"]
upstreams = "family"
priority = 10

[[group]]
name = "Trust"
networks = ["192.168.10.0/24"]
upstreams = "privacy"
```
- **In the UI:** Groups → Edit → **Upstream servers**. *(default)* means the `default` upstream
  group. The group's card shows the choice.
- **What wins,** most specific first:
  1. a `[[route]]` for a domain (`match_suffix`), such as `home.arpa` to your router, applies
     to every group, so local names keep working;
  2. a `[[route]]` with `match_group` naming the group (for example, only its `TXT`
     questions);
  3. the group's `upstreams`;
  4. `default`.
- **A device in several groups** (a network group plus a `[[client]]` group) goes where its
  highest-priority group with `upstreams` says.
- **Reverse lookups of private addresses** (`20.1.168.192.in-addr.arpa`) from the group's
  devices are answered here, not sent to its upstream servers: those are often a public family
  or privacy resolver, and these names describe your network. Only a `[[route]]` sends them
  somewhere. If the group's servers are your own resolver that knows these names, add a route
  for the group: see [Special names](how-queries-are-answered.md#special-names).
- **Caching is per upstream group.** An answer one group got from its resolver is never served
  to a group that uses another, so a family resolver's answers stay with the family group.
- **Removing an upstream group** that a group (or a route) still uses is refused; pick other
  upstream servers for that group first. The group `default` takes the queries no route matches,
  so it can't be removed through the API, and a shared one can't be switched to `node_only`:
  change its members instead. With no `default` and no route that applies to every query, the
  health level is severe.
- **Changes apply on reload** (`SIGHUP`, the UI, or the cluster's next version): a group's
  `upstreams` or `priority`, a new group with its own `upstreams`, or a renamed one. The
  upstream servers keep their health and open connections (unless the same change edits
  upstreams, upstream groups, routes, or listeners).
- No cost on cached answers: the choice is made only when a question goes upstream.

### Example: a home with VLANs
Networks, lists, schedules, and upstream servers combine. Each VLAN gets its own rules, and
every chart and log line shows which one a question came from:
```toml
[[group]]
name = "Trust"                    # laptops and phones
networks = ["192.168.10.0/24"]
lists = ["hagezi-pro"]
upstreams = "privacy"

[[group]]
name = "Kids"
networks = ["192.168.20.0/24"]
lists = ["hagezi-pro", "family-extra"]
blocked_services = ["tiktok", "fortnite"]
safe_search = true
schedules = ["bedtime"]
upstreams = "family"
priority = 10

[[group]]
name = "IoT"                      # TVs, plugs, cameras
networks = ["192.168.30.0/24"]
lists = ["hagezi-pro", "smart-tv"]
rebinding_protection = true

[[group]]
name = "Guest"
networks = ["192.168.40.0/24"]
lists = ["hagezi-light"]
block_mode = "nxdomain"
```
- IoT has no `upstreams`, so it uses `default`.
- To see the effect, filter the query log by group, or ask
  `from -24h | where group = Kids | top 10 upstream` (see
  [Analytics in one query](../running/web-ui-api-and-agents.md#analytics-in-one-query-vqlog)).
- Devices must reach TelltaleDNS **with their own addresses** for their network to count: route
  the VLANs to it rather than through a forwarder that rewrites them (see
  [Seeing real client IPs](install-and-operate.md#seeing-real-client-ips)).

### Blocked services
Block a whole service for a group with one setting, without finding its domains:
```toml
[[group]]
name = "kids"
networks = ["192.168.20.0/24"]
blocked_services = ["tiktok", "roblox", "fortnite"]
```
- `GET /api/v1/services` (or the Groups page) shows every service with the domains it blocks, and `telltale services list` the built-in ones and those in your config files (not the ones made in the UI or through the API): social networks (TikTok, Instagram, Snapchat, ...), video and music (YouTube, Netflix, Twitch, Spotify, ...), games (Roblox, Fortnite, Minecraft, Steam, Xbox, PlayStation, Discord), messaging and AI chat.
- A service blocks its domains and everything under them, for that group only. A group that uses every list still doesn't get other groups' services.
- Blocks say which service did it: the query log shows the service, and the EDE text reads `blocked service TikTok`.
- In the UI: **Groups → Manage groups → Edit → Blocked services**. A schedule with `block_services` takes the same IDs.
- The built-in catalog is part of the binary (`presets/services/*.toml`); it changes with updates.

#### Your own services, and your domains on a built-in one
A `[[service]]` is a named set of domains. With a new `id` it is a service of your own; with a built-in's `id` its domains are **added** to that service:
```toml
[[service]]
id = "school-games"                  # your own
name = "School games"
category = "gaming"
rules = ["example.com", "||games.example.net^"]

[[service]]
id = "youtube"                       # a built-in: these are blocked too
rules = ["video-extra.example"]

[[service]]
id = "tiktok"
replace = true                       # only these: the built-in's domains are NOT blocked
rules = ["tiktok.example"]

[[group]]
name = "kids"
networks = ["192.168.20.0/24"]
blocked_services = ["school-games", "youtube"]
```
| Field | |
|---|---|
| `id` | 1-32 lowercase letters, digits, `-` or `_`, starting with a letter or digit. It can't be changed. |
| `name` | Optional, up to 64 characters: what the UI, the query log and the EDE text call it. Default: the built-in's name, else the ID. |
| `category` | Optional, lowercase letters, digits and `-`. Default: the built-in's, else `other`. |
| `rules` | At least one. A domain, or `||domain^`; both mean the name and everything under it. At least two labels; an internationalized name in its `xn--` form. |
| `replace` | `false` (default) adds to a built-in; `true` uses your domains only. |

- Nothing else is taken in `rules`: no `@@` exceptions, no `$` modifiers, no regular expressions, wildcards, hosts lines or IP addresses. A definition can only ever block the names it spells out. Use a [`[[list]]`](blocking.md#list-syntax) for the rest.
- At most 256 definitions, 1,000 rules each and 10,000 in all (512 KiB of rule text). Enabled lists and the services in use together can't be more than 1,024.
- `replace = true` is the only way a definition blocks less than the built-in, and later updates of the built-in list don't reach that service. A preview of the change lists what stops being blocked.
- If a later release adds a built-in with an ID you use, the two are combined (more is blocked, never less), unless you set `replace`.
- Another list's `@@` exception or `$badfilter` rule can override a service's rule, as it can any list's (built-in services included).
- **In the UI:** **Groups → Blocked services** has your definitions (**Yours**) and the built-in services (**Built-in**, with **Add domains**). The API is `PUT` and `DELETE /api/v1/services/{id}`; agents use `list_services`, `plan_set_service` and `plan_remove_service` (the `config:write:lists` scope, which can therefore also narrow what a built-in blocks).
- A definition made in the UI or API replaces the config files' definition of the same ID; removing it brings the file's back. A service of your own that a group or schedule still names can't be removed.
- A `[[group]]` or `[[schedule]]` in a **config file** can name only built-in services and services the files define: one made in the UI doesn't exist yet when the files are checked.

#### Upgrading and going back
- In a cluster, **upgrade every node before you define the first service**. A node on an earlier version refuses a shared configuration that has one and keeps serving its last version, taking no later changes. The UI, API and MCP warn when such a node is there. During an upgrade, make service changes once the primary is upgraded.
- **Before going back to an earlier version**, take your services out of every group and schedule, remove the definitions (from the config files and from the UI or API), and wait until every node shows the new configuration version. Only then roll back. Otherwise:
  - your domains added to built-in services through the UI or API stop being blocked, with no error;
  - a rolled-back replica that had applied a version with a service can't read it and runs on its own config files alone;
  - a group or schedule saved in the UI or API that names a service of your own makes the node set all its UI and API settings aside and run on the config files alone;
  - a config file with `[[service]]` is refused at start.
- **Before removing a `[[service]]` from a config file**, check the groups and schedules made in the UI or API: if one still names it, all settings made there are set aside until it no longer does (the health page says so).

### Rewrites
Answer a name differently for a group, for example a split-horizon name or a test server:
```toml
[[group]]
name = "default"

[[group.rewrite]]
domain = "nas.example.com"           # this name...
answer = "192.168.1.10"              # ...answered with this address (A, or AAAA for IPv6)

[[group.rewrite]]
domain = "*.dev.example.com"         # every name under dev.example.com
answer = "10.1.1.1"

[[group.rewrite]]
domain = "tv.example"
answer = "cdn.example.net"           # answered as a CNAME to that name, with its addresses
```
- An exact name wins over a wildcard; the most specific wildcard wins over others. A wildcard covers names under the domain, not the domain itself.
- An address rewrite answers the other address family and other record types with no data.
- Blocks still win: a blocked name isn't rewritten. For a name everyone should get, use [local records](#local-records) instead.
- A rewrite to a name and a local CNAME both end with the target's records after a CNAME, but they are not the same thing: a rewrite is for one group, comes after the lists, and looks its target up without consulting local records; a local record is for everyone, comes before the lists, and its target is filtered as a direct query for it would be.

### Different answers per network (split horizon)
The same name can get a different answer depending on the network a device is on: the LAN gets a server's LAN address, the VPN its VPN address. Three settings join up: a group per network ([`[[group]] networks`](#groups-for-your-networks-vlans)), the group's [rewrites](#rewrites) for single names and wildcards, and a [zone](#local-zones) that only some groups see (`[[zone]] groups`) for a whole domain of their own:
```toml
# A group per network: every device on it belongs to the group.
[[group]]
name = "lan"
networks = ["192.168.2.0/24"]

[[group.rewrite]]                    # belongs to the group above
domain = "*.internal.example.org"    # every name under internal.example.org...
answer = "192.168.2.177"             # ...answered with the reverse proxy's LAN address

[[group]]
name = "vpn"
networks = ["10.10.0.0/24"]

[[group.rewrite]]
domain = "*.internal.example.org"
answer = "10.10.0.132"               # the same names, the proxy's VPN address

# A whole domain only the LAN sees: its records, and "no such name" for the rest.
[[zone]]
name = "lab.example.org"
groups = ["lan"]

[[zone.record]]
name = "printer.lab.example.org"
type = "A"
value = "192.168.2.20"

[[zone.record]]
name = "_ipp._tcp.lab.example.org"
type = "SRV"
value = "0 5 631 printer.lab.example.org"
```
- **Devices on other networks** get the public answer for `internal.example.org` names, and resolve `lab.example.org` normally.
- **A rewrite or a zone?** A rewrite answers with an address (A, or AAAA for an IPv6 address) or a CNAME, and leaves every other name to the upstreams. A zone holds any type local records support (A, AAAA, CNAME, PTR, TXT, MX, SRV), and answers "no such name" for names it doesn't have, so the groups that see it never send that domain to a public resolver.
- **One domain for several networks, as a zone:** one `[[zone]]` with the same `name` per group, each with its own records. A zone without `groups` for the same domain answers everyone else (the groups' own zones are used first); without one, devices outside those groups resolve the domain normally. The same zone twice for the same groups is a configuration error.
- **Names from Gateway API routes:** a zone can also take names from the routes of your Kubernetes Gateways (`[zone.kubernetes]`, see [Names from Gateway API routes](kubernetes.md#names-from-gateway-api-routes)). The zone's own records win over those names, and a name the zone does not have is "no such name" once it has its first table, SERVFAIL before.
- **What answers first,** for one question: [local records](#local-records) (`[[record]]`, and names added in **Names on my network**), for every device; then the zones the device's groups see; then quick rules and blocking; then the rewrites of the device's highest-priority group. So don't also give a per-network name a local record, which every network would get, and remember that a blocked name isn't rewritten while a name in a zone is answered before blocking. A device in several groups sees the zones of all of them.
- **Devices must reach TelltaleDNS with their own addresses** for their network to count: a VPN that is routed, not hidden behind one address, and no forwarder that rewrites the sender (see [Seeing real client IPs](install-and-operate.md#seeing-real-client-ips)).
- **Check it** with `telltale explain nas.internal.example.org --client 10.10.0.5 -c telltale.toml`, or **Explain** in the UI, from an address on each network.
- **Where they are set:** zones in the configuration file (or Git); rewrites there too, or through `PUT /api/v1/groups/{name}` (its body is the whole group, with the same fields as `[[group]]`, `networks` and `rewrite` included, and it replaces a file's group of that name). In the web UI, **Names on my network** lists the zones and the groups that see them, and **Manage zones** edits them (the **Seen only by groups** field); on the Groups page a group's **Rewrites** field edits its rewrites. File changes apply on reload (`SIGHUP`).

### DNS64
For IPv6-only devices behind a NAT64 gateway: names without an IPv6 address get one made from their IPv4 address (RFC 6147), so the gateway can reach them.
```toml
[[group]]
name = "ipv6-only"
networks = ["2001:db8:64::/64"]
dns64 = true
# dns64_prefix = "64:ff9b::/96"     # the default (well-known prefix); your NAT64's /96 otherwise
# dns64_exclude = ["2001:db8:bad::/48", "198.51.100.0/24"]
```
- An AAAA question with no AAAA answer is asked again as A, and each A record becomes an AAAA in the prefix (`192.0.2.33` → `64:ff9b::c000:221`); CNAMEs come along. Names that have real AAAA records are left alone.
- Only for the group's devices, and never for clients that set CD (they validate DNSSEC themselves, and made-up records don't validate).
- Check it with `dig AAAA ipv4only.arpa`: through DNS64 it answers `64:ff9b::c000:aa` and `64:ff9b::c000:ab`.
- Addresses that can't work through NAT64 (`0.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`) aren't turned into AAAA.
- **Exclusions** (`dns64_exclude`, RFC 6147 §5.1.4): IPv6 addresses in these networks count as missing, for names whose IPv6 addresses your devices can't reach (a broken tunnel, a provider's unreachable range); the name gets made-up AAAA records instead, or keeps its other real ones. IPv4-mapped addresses (`::ffff:0:0/96`) are always excluded. IPv4 networks listed here are never turned into AAAA, so those destinations stay unreachable from IPv6-only devices.
- **Reverse lookups** for addresses in the prefix follow the IPv4 address: `dig -x 64:ff9b::c000:221` answers with a CNAME to `33.2.0.192.in-addr.arpa` and that name's PTR (RFC 6147 §5.3.1). Private IPv4 addresses inside the prefix get NXDOMAIN locally, as their in-addr.arpa names would.

### No IPv6 addresses for a group
The opposite of DNS64: a network whose IPv6 is broken or half set up (pages hang, then fall back to IPv4). Answer the group's IPv6 (AAAA) questions with nothing, so its devices use IPv4 at once:
```toml
[[group]]
name = "guest"
networks = ["192.168.50.0/24"]
filter_aaaa = true
```
- AAAA questions get NOERROR with no records, from TelltaleDNS itself (no upstream asked); A and every other type are unchanged. The query log shows them as `special`.
- Your [local records](#local-records) and zones still answer AAAA (you configured those addresses), and blocked names stay blocked.
- HTTPS records (type 65) can still carry IPv6 hints, which some browsers use; this setting leaves them alone.
- Not with `dns64` (which makes AAAA answers on purpose). In the UI: **Groups**, edit the group, *No IPv6 addresses* (Advanced view).

### Rebinding protection
A website can make your browser attack devices on your network by pointing its own name at a private address (DNS rebinding). Turn on the protection per group:
```toml
[[group]]
name = "default"
rebinding_protection = true                   # refuse private answers for public names
rebinding_allow = ["plex.direct", "home.example.com"]   # names allowed to answer private addresses
block_answer_ips = ["203.0.113.0/24"]         # answers in these networks are refused for any name
```
- With `rebinding_protection`, answers in private (10/8, 172.16/12, 192.168/16, fc00::/7, fec0::/10), loopback, link-local, CGNAT (100.64/10), and unspecified ranges are blocked, with the block answer and the reason in the query log. Cached answers are checked too, and a paused group isn't filtered.
- **What is checked:** the addresses of A and AAAA answers, and the `ipv4hint` and `ipv6hint` addresses of HTTPS and SVCB answers. An IPv6 address that carries an IPv4 one is judged by that one too, by the protection and by `block_answer_ips`: IPv4-mapped (`::ffff:0:0/96`), IPv4-compatible (`::/96`), IPv4-translated (`::ffff:0:0:0/96`), NAT64's well-known prefix (`64:ff9b::/96`), the group's own `dns64_prefix`, and 6to4 (`2002::/16`). [DNS64](#dns64) makes no address from an A answer that is refused.
- **Which names are exempt.** It is the name your device asked for that counts, not the names the answer passes through:
  - a name under a domain in the group's `rebinding_allow`;
  - a name under a domain that a `[[route]]` forwards (`match_suffix`, conditional forwarding to your router or AD server), **for the queries that route takes**: a route with `match_group` exempts for those groups' devices, and one with `match_qtype` for those types. A route for `.` (everything), and a route without `match_suffix`, exempt nothing.
  - Your [local records](#local-records) and zones are never filtered. A local CNAME to a name that is looked up is judged by that target's name.
- **A name of yours is refused?** Add it, or its domain, to `rebinding_allow`. Use the name your device asks for, also when that is a public alias (a CNAME) of another name. For a [local CNAME record](#local-records) or a rewrite to a name, add the **target** instead: that is the name that is looked up. [Explain](blocking.md#why-was-it-blocked-explain) says whether a name is exempt, and by what.
- `block_answer_ips` refuses answers in any network you list, whatever the name, exempt or not (a known-bad range, or your own WAN address).

### Safe search
Make search engines show only safe results for a group, whatever the browser's settings:
```toml
[[group]]
name = "kids"
networks = ["192.168.20.0/24"]
safe_search = true
youtube_restrict = "strict"                 # or "moderate", or "off" to leave YouTube alone
```
- Google (every country domain), Bing, DuckDuckGo, Yandex, and Pixabay answer as a CNAME to their own safe-search service (`forcesafesearch.google.com`, `strict.bing.com`, ...), with that service's addresses, so the engine enforces it. YouTube gets Restricted Mode (`restrict.youtube.com`, or `restrictmoderate.youtube.com`).
- HTTPS records for those names get no data, so browsers use the safe-search addresses rather than hints for the normal ones.
- It applies to the group's devices only; the table is part of the binary (`presets/safesearch.toml`).
- Browsers using their own encrypted DNS bypass it (as they bypass all filtering): TelltaleDNS answers `use-application-dns.net` with NXDOMAIN so Firefox turns its own DoH off.
- In the UI: **Groups → Manage groups → Edit → Safe search**.

### Schedules
Change a group's filtering by the time of day and the day of the week: block everything at bedtime, or add a list or a service only at certain times.
```toml
[[group]]
name = "kids"
networks = ["192.168.20.0/24"]
schedules = ["bedtime", "school-hours"]

[[schedule]]
name = "bedtime"
action = "block_all"                        # everything is blocked during the windows
tz = "Europe/Berlin"                        # default: the system's time zone
window = [
  { days = ["sun", "mon", "tue", "wed", "thu"], start = "21:00", end = "07:00" },
  { days = ["fri", "sat"], start = "22:30", end = "08:00" },
]

[[schedule]]
name = "school-hours"
action = "block_services"                   # or "enable_lists" with `lists = [...]`
services = ["tiktok", "youtube", "roblox"]
window = [{ days = ["weekdays"], start = "08:00", end = "15:00" }]
```
- **Windows** are weekly: the days they start on (`mon` … `sun`, `weekdays`, `weekends`, `daily`) and local `HH:MM` times. An end at or before the start runs past midnight, so `21:00`–`07:00` on Sunday covers Sunday night into Monday morning.
- **`block_all`** blocks every name for the group (the answer says `blocked by schedule bedtime`). Quick allow rules still win, so a homework site can stay reachable, and local names (`nas.home.arpa`) still answer. Pausing a group's blocking pauses its schedules too.
- **`enable_lists`** and **`block_services`** add lists or services during the windows. A list a schedule turns on is off outside its windows for every group, even one that uses every list, unless a group names it in its own `lists`.
- Schedules are checked every 15 seconds, so a window starts or ends within 15 s of its time. No query does any time maths, and nothing is recompiled.
- The Groups page shows each group's schedules and which are **on now**; the query log shows blocks as **schedule**.
- **In the UI:** **Groups → Schedules** adds, changes, or removes schedules (windows one per line, like `weekdays 21:00-07:00`), and a group's editor picks the schedules it follows. Through the API: `PUT`/`DELETE /api/v1/schedules/{name}` with the same fields as `[[schedule]]` (agents need `config:write:groups`, and AI agents can plan one with the MCP tool `plan_set_schedule`).

## When did a device last ask?
The **Devices** tab of the Clients page has a sortable **Last seen** column: when each device you configured last asked this server, looking back 30 days (the latest over every node of a cluster). It reads like the Workloads tab's column ("1h 4m ago"). The same time is `lastSeen` on each device of `GET /api/v1/clients` (RFC 3339), and the agent tool `get_client_profile` carries it for a caller who may read it. Use it to find the device that went quiet: a TV you moved, a camera someone unplugged, a phone that left the household.

**What is counted.** The queries the statistics count. A device recognized by a client ID (DoT or DoH) is counted under its own key, in a small table kept with the seen table (see [Failover drills](safe-changes.md#failover-drills): `clients-seen.json` in the data directory, saved every hour and at shutdown; only keys and times, no names or IDs). A device with single addresses takes the seen table's time for them. A device named only by its MAC address takes the time of the addresses where that MAC is recognized now. The time shown is the latest of these. A query left out of the statistics is not counted: one an [exclusion](../running/monitoring.md#keeping-names-and-devices-out-of-the-log) leaves out (by name or by client network), a probe, and an event dropped under overload. A device inside an excluded network therefore shows no counted query while it is alive.

**When there is no time.** The column says why, in words, and the API in `lastSeenState` (and `lastSeenSince`):
- **no query counted in 30 days** (`none_in_30_days`): every node answered, each has been counting for 30 days or more, and none counted a query of this device. It means "none counted", not "none sent": see the limits below.
- **no query counted since Dec 19** (`incomplete` with `lastSeenSince`): this node counts from the moment the version with this column started (there is no backfill from the query log), so for the first 30 days an absent time is not yet "nothing in 30 days". The tooltip says when counting began.
- **not known** (`incomplete`): a node did not answer (the column then says so; the API lists it in `missingNodes`), or runs a version without this read, or holds back at query-log privacy level 2 and above.
- **its MAC isn't seen now** (`mac_not_recognized`): the device is named by a MAC address only, and no address recognizes that MAC right now (the neighbor table or a router would). This is what an offline device looks like.
- blank (`not_applicable`): the device is matched by a network only, so there is nothing to count by.

**Who sees it.** The people and API tokens that may read the Last hour list (every signed-in role, and an agent token with `analytics:read` and `config:read`), on the devices they already see; never a display session. At query-log privacy level 2 and above no client is recorded: nothing is shown (stored times are kept, hidden), and counting restarts when the level is lowered, so times are complete only from then (a time older than that start is "at least this recent"). When no row has a time or a reason, the column is not drawn. Pickers and tools that do not show the time pass `?lastSeen=false` to `GET /api/v1/clients` and skip the cluster read behind it.

**Limits.**
- A shared address (a NAT, a proxy) shows the latest query of everyone behind it. The seen table holds 4,096 addresses; more are not tracked. A device with one address and a MAC counts the address only, and a MAC device is followed only while its MAC is recognized.
- The times are kept in `clients-seen.json`. A crash loses at most the last hour of times. The file is not in a backup, so a restored node starts counting again. A node with no data directory (a resolver pod of the Helm chart) counts from its start each time: on a chart install the latest over the running nodes still shows, but after a pod restart a quiet device reads "no query counted since …" again until it has counted 30 days. Downgrading to a version without this column drops the times (the older version rewrites the file without them): counting starts again at the next upgrade.
- A node whose clock was not set when it started (a Pi without a clock) takes the start of counting from the clock once it is set.
- At most 4,096 devices are tracked; a device past that is not counted, and reads "no query counted in 30 days" until a slot frees at the hourly expiry.
- A removed or renamed device keeps its stored time until 30 days pass; a renamed device starts afresh under its new name.

## What is this device?
TelltaleDNS guesses what each address is, so a new one isn't just a number. It uses what it already sees:
- the maker of the device's network card: its MAC address's vendor in the IEEE registry (from the neighbor table or your router);
- the name the device announces (to your router's DHCP, or over mDNS);
- the domains it talks to (a Roku asks `roku.com`, a Sonos speaker `sonos.com`).

These are scored against a catalog of common home devices that ships with TelltaleDNS (phones, TVs and streamers, speakers, cameras, plugs, consoles, printers, NAS boxes, network gear, and more). The Clients page then says, under the device: "Looks like a **Roku player** (likely) · Roku". **Likely** and **possibly** say how sure it is; when nothing fits, only the maker is shown. **Why?** lists the evidence: the domains that matched, the vendor and MAC prefix, the name, and a close second guess if there is one.

- **Naming:** "Name this device…" fills in the guess ("Roku player") when the device hasn't told your router a name, so you only add "living room". A guess never becomes a name by itself.
- **Groups:** give a group the kinds of device that belong in it, and devices of that kind that aren't in it yet get it suggested ("iot suggested"); "Add to group…" pre-selects it. Nothing moves on its own.
  ```toml
  [[group]]
  name = "iot"
  device_classes = ["camera", "doorbell", "plug", "bulb", "hub", "thermostat", "vacuum"]
  ```
  A kind belongs to one group at most.
- **Wrong guess?** Name the device and set **What it is** (`[[client]] kind = "camera"`, or `"unknown"` to stop guessing). That always wins and shows as set rather than guessed.
- **More devices:** `[identify] signatures_file = "/etc/telltale/devices.toml"` adds signatures in the catalog's own shape (`presets/devices.toml` in the source): an `id` the catalog uses replaces that signature, and `enabled = false` on it removes it.
  ```toml
  [[device]]
  id = "our-bike"
  name = "Exercise bike"
  class = "appliance"
  vendors = ["Acme Fitness"]          # words in the MAC vendor
  hostname_patterns = ["BIKE-*"]      # globs on the names it announces
  domains = [{ name = "acmefit.example", weight = 1.0 }]
  ```

How it works: every 10 minutes, on a thread of its own at background priority, each node scores the devices it saw in the last day (`[identify] max_clients`, 1,024 by default), from what it already keeps in memory; for a device it doesn't hold, it reads the query log (a few devices per pass). The score is 60% domains, 25% maker, 15% name: **likely** from 0.6, **possibly** from 0.35. Results are kept in `<data_dir>/devices.json` across restarts. In a cluster each node identifies the devices it sees, and the most confident guess per device is shown. It never changes how a query is answered.

Limits: phones use private Wi-Fi addresses, so their maker is unknown and the domains and name decide. Behind a router or proxy that hides client addresses, many devices look like one. It's off at query-log privacy level 1 and above, where names are hashed, and with `[identify] enabled = false`.

Through the API: `identity` on each device of `GET /api/v1/clients`, `GET /api/v1/clients/identities` for every device seen, and `GET /api/v1/clients/{address or name}/identity` with the evidence. Agents: `identify_device`, and `identity` in `get_client_profile`. New-device alerts and anomaly findings say what the device looks like. Metrics: `telltale_devices_by_class{class}`.

The MAC vendor table is built from the IEEE Registration Authority's public registry by `presets/build-oui.py`.
