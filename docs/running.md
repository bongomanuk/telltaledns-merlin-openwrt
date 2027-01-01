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
Defaults without `[[listen]]`: UDP and TCP port 53 on `0.0.0.0` and `[::]`, with one worker thread per available CPU (container CPU limits are respected). Ports below 1024 need root or `CAP_NET_BIND_SERVICE`. DoT, DoH, DoQ, and DoH3 listeners are described in "[Encrypted DNS for your devices](running/encrypted-dns-and-upstreams.md#encrypted-dns-for-your-devices-dot-doh-and-doq)".

The first thing `telltale run` does is draw a few bytes from the operating system's random source, before it reads the configuration, locks its data directory or binds a port. If that source is not available (a sandbox that blocks `getrandom` or `/dev/urandom`, for example) the node stops there and not at its first TLS connection; where the cryptography library reports the error it is logged as "the operating system's random source is not available: ...; refusing to start", and the library may instead print its own `getrandom` line and abort the process. A source that fails only later can still stop the process at that point.

<!-- index:begin -->
## Where to find things
Each topic listed here has a page of its own. The headings of a topic that moved stay on this page and point to its new place, so older links keep working.

- [Installing and operating](running/install-and-operate.md): The container image, Raspberry Pi and Linux, Unraid and OpenWrt, moving in from Pi-hole or Technitium, updates, backups, the support package, reload and stop.
- [Running on Kubernetes](running/kubernetes.md): The Helm chart, scaling the resolver pods, and Kubernetes workloads as devices.
- [Encrypted DNS, upstreams and DNSSEC](running/encrypted-dns-and-upstreams.md): Encrypted DNS for your devices, upstream servers and presets, recursive resolution, routing and DNSSEC validation.
- [How queries are answered](running/how-queries-are-answered.md): The path of a query, special names, who can query, the cache and what clients get when a query fails.
- [Blocking and allowing](running/blocking.md): Filter lists, quick rules, and finding out why a name was blocked.
- [Devices, groups and local names](running/devices-and-groups.md): Local records, groups of devices, per-group settings, when a device last asked and what it is.
- [Naming your devices](running/routers.md): Reading device names from UniFi, OPNsense, MikroTik and FRITZ!Box routers, dnsmasq leases, mDNS and reverse DNS, and naming devices in the UI.
- [Running a cluster](running/cluster.md): Clusters, failover and upgrading a cluster.
- [Changing things safely](running/safe-changes.md): Trying a change against past traffic, staged rollouts, pinning a version, maintenance and failover drills.
- [Monitoring and alerts](running/monitoring.md): Charts and maps, the query log, service-level objectives, checks, OpenTelemetry and dnstap, device anomalies and alerts.
- [Web UI, API and agents](running/web-ui-api-and-agents.md): The web UI and its health views, the API and the command line client, and the tools and plans for AI agents.
- [Users, roles and sign-in](running/users-and-sign-in.md): The first admin, roles, API tokens, two-factor and OpenID Connect sign-in, and the audit log.

**In trouble?**
- Port 53 is already in use: [Raspberry Pi and Linux](running/install-and-operate.md#raspberry-pi-and-linux)
- A DNS leak test shows a resolver you didn't configure: [Leak tests and a second DNS server](running/install-and-operate.md#leak-tests-and-a-second-dns-server)
- A node stops answering: [When a node stops answering (the watchdog)](running/install-and-operate.md#when-a-node-stops-answering-the-watchdog)
- You want to ask for help: [Support package](running/install-and-operate.md#support-package)
- What a client gets when a query can't be answered: [Error responses](running/how-queries-are-answered.md#error-responses)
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

### Carrying what differs into the config files
Moved to [Installing and operating](running/install-and-operate.md#carrying-what-differs-into-the-config-files).

### Importing settings
Moved to [Installing and operating](running/install-and-operate.md#importing-settings).

### Adding devices from a CSV
Moved to [Installing and operating](running/install-and-operate.md#adding-devices-from-a-csv).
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

### Names from Gateway API routes
Moved to [Running on Kubernetes](running/kubernetes.md#names-from-gateway-api-routes).
<!-- stubs:end Kubernetes (Helm) -->

<!-- stubs:begin Seeing real client IPs -->
## Seeing real client IPs
Moved to [Installing and operating](running/install-and-operate.md#seeing-real-client-ips).
<!-- stubs:end Seeing real client IPs -->

<!-- stubs:begin Leak tests and a second DNS server -->
## Leak tests and a second DNS server
Moved to [Installing and operating](running/install-and-operate.md#leak-tests-and-a-second-dns-server).
<!-- stubs:end Leak tests and a second DNS server -->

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

<!-- stubs:begin How a query is answered -->
## How a query is answered
Moved to [How queries are answered](running/how-queries-are-answered.md#how-a-query-is-answered).
<!-- stubs:end How a query is answered -->

<!-- stubs:begin Local records -->
## Local records
Moved to [Devices, groups and local names](running/devices-and-groups.md#local-records).

### Local zones
Moved to [Devices, groups and local names](running/devices-and-groups.md#local-zones).
<!-- stubs:end Local records -->

<!-- stubs:begin Filter lists -->
## Filter lists
Moved to [Blocking and allowing](running/blocking.md#filter-lists).

### Mirrors
Moved to [Blocking and allowing](running/blocking.md#mirrors).

### List syntax
Moved to [Blocking and allowing](running/blocking.md#list-syntax).

### Compiling
Moved to [Blocking and allowing](running/blocking.md#compiling).

### Blocking
Moved to [Blocking and allowing](running/blocking.md#blocking).

### Lists that stopped changing
Moved to [Blocking and allowing](running/blocking.md#lists-that-stopped-changing).

### Trying a list first (shadow mode)
Moved to [Blocking and allowing](running/blocking.md#trying-a-list-first-shadow-mode).
<!-- stubs:end Filter lists -->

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

#### Your own services, and your domains on a built-in one
Moved to [Devices, groups and local names](running/devices-and-groups.md#your-own-services-and-your-domains-on-a-built-in-one).

#### Upgrading and going back
Moved to [Devices, groups and local names](running/devices-and-groups.md#upgrading-and-going-back).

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

<!-- stubs:begin Quick rules -->
## Quick rules
Moved to [Blocking and allowing](running/blocking.md#quick-rules).
<!-- stubs:end Quick rules -->

<!-- stubs:begin Why was it blocked? (explain) -->
## Why was it blocked? (explain)
Moved to [Blocking and allowing](running/blocking.md#why-was-it-blocked-explain).
<!-- stubs:end Why was it blocked? (explain) -->

<!-- stubs:begin Trying a change against yesterday's traffic -->
## Trying a change against yesterday's traffic
Moved to [Changing things safely](running/safe-changes.md#trying-a-change-against-yesterdays-traffic).
<!-- stubs:end Trying a change against yesterday's traffic -->

<!-- stubs:begin Who can query, and how often -->
## Who can query, and how often
Moved to [How queries are answered](running/how-queries-are-answered.md#who-can-query-and-how-often).

### The advertised UDP size
Moved to [How queries are answered](running/how-queries-are-answered.md#the-advertised-udp-size).

### Which node answered (NSID)
Moved to [How queries are answered](running/how-queries-are-answered.md#which-node-answered-nsid).
<!-- stubs:end Who can query, and how often -->

<!-- stubs:begin Special names -->
## Special names
Moved to [How queries are answered](running/how-queries-are-answered.md#special-names).
<!-- stubs:end Special names -->

<!-- stubs:begin Routing (conditional forwarding) -->
## Routing (conditional forwarding)
Moved to [Encrypted DNS, upstreams and DNSSEC](running/encrypted-dns-and-upstreams.md#routing-conditional-forwarding).

### Stub zones (the zone's own servers)
Moved to [Encrypted DNS, upstreams and DNSSEC](running/encrypted-dns-and-upstreams.md#stub-zones-the-zones-own-servers).
<!-- stubs:end Routing (conditional forwarding) -->

<!-- stubs:begin A warm cache after restarts -->
## A warm cache after restarts
Moved to [How queries are answered](running/how-queries-are-answered.md#a-warm-cache-after-restarts).
<!-- stubs:end A warm cache after restarts -->

<!-- stubs:begin Cache tools -->
## Cache tools
Moved to [How queries are answered](running/how-queries-are-answered.md#cache-tools).

### Is the cache the right size?
Moved to [How queries are answered](running/how-queries-are-answered.md#is-the-cache-the-right-size).
<!-- stubs:end Cache tools -->

<!-- stubs:begin DNSSEC validation -->
## DNSSEC validation
Moved to [Encrypted DNS, upstreams and DNSSEC](running/encrypted-dns-and-upstreams.md#dnssec-validation).
<!-- stubs:end DNSSEC validation -->

<!-- stubs:begin Clusters -->
## Clusters
Moved to [Running a cluster](running/cluster.md#clusters).

#### Settings set aside
Moved to [Running a cluster](running/cluster.md#settings-set-aside).

#### Lists after a failover
Moved to [Running a cluster](running/cluster.md#lists-after-a-failover).

### Node names
Moved to [Running a cluster](running/cluster.md#node-names).

### Compare nodes
Moved to [Running a cluster](running/cluster.md#compare-nodes).
<!-- stubs:end Clusters -->

<!-- stubs:begin Upgrading from the cluster -->
## Upgrading from the cluster
Moved to [Running a cluster](running/cluster.md#upgrading-from-the-cluster).
<!-- stubs:end Upgrading from the cluster -->

<!-- stubs:begin Taking a node down for maintenance -->
## Taking a node down for maintenance
Moved to [Changing things safely](running/safe-changes.md#taking-a-node-down-for-maintenance).
<!-- stubs:end Taking a node down for maintenance -->

<!-- stubs:begin Failover drills -->
## Failover drills
Moved to [Changing things safely](running/safe-changes.md#failover-drills).
<!-- stubs:end Failover drills -->

<!-- stubs:begin Rolling a change out in stages -->
## Rolling a change out in stages
Moved to [Changing things safely](running/safe-changes.md#rolling-a-change-out-in-stages).
<!-- stubs:end Rolling a change out in stages -->

<!-- stubs:begin Pinning the cluster to a version -->
## Pinning the cluster to a version
Moved to [Changing things safely](running/safe-changes.md#pinning-the-cluster-to-a-version).
<!-- stubs:end Pinning the cluster to a version -->

<!-- stubs:begin Monitoring -->
## Monitoring
Moved to [Monitoring and alerts](running/monitoring.md#monitoring).

### What caused this?
Moved to [Monitoring and alerts](running/monitoring.md#what-caused-this).

### The chart by client
Moved to [Monitoring and alerts](running/monitoring.md#the-chart-by-client).

### Saved settings that differ from the files
Moved to [Monitoring and alerts](running/monitoring.md#saved-settings-that-differ-from-the-files).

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

#### Short-lived certificates
Moved to [Monitoring and alerts](running/monitoring.md#short-lived-certificates).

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

### Switching a kind off, and the volume floor
Moved to [Monitoring and alerts](running/monitoring.md#switching-a-kind-off-and-the-volume-floor).

### A device's rhythm
Moved to [Monitoring and alerts](running/monitoring.md#a-devices-rhythm).

### A device's day
Moved to [Monitoring and alerts](running/monitoring.md#a-devices-day).

### Acknowledging findings
Moved to [Monitoring and alerts](running/monitoring.md#acknowledging-findings).

### Relearning a device
Moved to [Monitoring and alerts](running/monitoring.md#relearning-a-device).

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

### Providers behind a proxy
Moved to [Users, roles and sign-in](running/users-and-sign-in.md#providers-behind-a-proxy).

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

<!-- stubs:begin Error responses -->
## Error responses
Moved to [How queries are answered](running/how-queries-are-answered.md#error-responses).
<!-- stubs:end Error responses -->

