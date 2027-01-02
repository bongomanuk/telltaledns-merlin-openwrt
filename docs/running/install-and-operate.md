# Installing and operating

The container image, Raspberry Pi and Linux, Unraid and OpenWrt, moving in from Pi-hole or Technitium, updates, backups, the support package, reload and stop.

Back to [running.md](../running.md).

## Container image
`ghcr.io/paimonsoror/telltale:latest` is the newest stable release (also `:X.Y.Z`, `:X.Y`, and `:X`; `:edge` is built from every commit on `main`), for `linux/amd64`, `linux/arm64` (Raspberry Pi 3/4/5 with a 64-bit OS), and `linux/arm/v7` (32-bit Pi OS). It contains one static binary and time-zone data, about 16 MiB compressed (15.4 to 16.2 MiB by architecture at v0.13.0; the build fails above 17.50 MiB), with no shell and no certificate bundle: TLS clients use the roots compiled into the binary (ADR-168). It runs as user `65532:65532`.
```sh
docker run -d --name telltale --restart unless-stopped \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  -p 53:53/udp -p 53:53/tcp -p 8053:8053 -p 9153:9153 \
  -v "$PWD/telltale.toml:/etc/telltale/telltale.toml:ro" \
  -v telltale-data:/var/lib/telltale \
  ghcr.io/paimonsoror/telltale:latest
```
The web UI and API use plain HTTP by default. Before using them beyond a network you trust, turn on HTTPS: `[api] tls = { self_signed = true }`.

- The config is read from `/etc/telltale/telltale.toml` when it exists; otherwise the built-in defaults apply. `/var/lib/telltale` is the only path written to.
- With `-p` (bridge networking), port 53 works with every capability dropped: Docker lets unprivileged users bind low ports inside the container's own network namespace.
- With `--network host` (useful on a Pi, so the logs show real client addresses), that exception doesn't apply. Let unprivileged users bind port 53 on the host:
  ```sh
  echo 'net.ipv4.ip_unprivileged_port_start=53' | sudo tee /etc/sysctl.d/50-telltale.conf && sudo sysctl --system
  ```
  Alternatively, run the container as root with only that one capability: `--user 0:0 --cap-drop ALL --cap-add NET_BIND_SERVICE`. Adding `NET_BIND_SERVICE` while running as `65532` doesn't work, because Docker doesn't pass added capabilities to non-root users.
- Reload with `sudo kill -HUP "$(docker inspect -f '{{with .State.Pid}}{{.}}{{end}}' telltale)"` (not `docker kill -s HUP`, see [Reload in Docker](#reload-in-docker)); stop with `docker stop` (a graceful drain, see [Stop](#stop)).

Build it yourself with `docker buildx build -t telltale:dev .` (add `--platform linux/amd64,linux/arm64,linux/arm/v7` for all three). The build cross-compiles, so it doesn't need QEMU.

## Raspberry Pi and Linux
Two ways, both with real client addresses (host networking) and port 53 without running as a full root process. Native is the simplest on a Pi or any Linux machine, because it needs no Docker; use the Docker Compose bundle (described after the native steps) if you already run Docker. Pi 3, 4, 5, and Zero 2 W are supported (64-bit or 32-bit OS); ARMv6 boards (Pi 1, Zero W) aren't.

**Native (systemd), recommended:** `deploy/systemd/install.sh` downloads the static binary for your CPU, checks the release signature (minisign) and its SHA-256, creates a `telltale` system user, installs a sandboxed systemd unit (`ProtectSystem=strict`, only `CAP_NET_BIND_SERVICE`, `MemoryMax=256M`) and the starter config (an existing `/etc/telltale/telltale.toml` is kept), then starts the service and waits until it's ready.
```sh
curl -fsSLO https://raw.githubusercontent.com/paimonsoror/telltaledns/main/deploy/systemd/install.sh
less install.sh                     # read before running as root
sudo sh install.sh                  # the latest release; --edge: builds from main
sudo -u telltale /usr/local/bin/telltale auth setup-token -c /etc/telltale/telltale.toml
```
The web UI and API use plain HTTP by default. Before using them beyond a network you trust, turn on HTTPS: `[api] tls = { self_signed = true }`.

**Guided setup.** Run in a terminal on a new machine, the installer asks one question first: press Enter for the recommended settings (the starter config: encrypted upstreams, one balanced blocklist, a 7-day query log), or choose **Walk me through the options**. Each step shows its default in `[brackets]`; Enter or `skip` keeps it:
1. **Builds:** releases or edge.
2. **Upstreams:** Cloudflare and Quad9 (encrypted, the default), one provider (Cloudflare, Quad9, Google, AdGuard), plain DNS for networks that block port 853, your own server, or Alibaba and Tencent together (AliDNS as plain DNS, which is how its provider documents the free service, and DNSPod encrypted; whichever is faster). Whichever you choose, each provider sees the names looked up through it, under its own terms, and the free public services have rate limits.
3. **Starting blocklists:** one or more of HaGeZi Pro (the default), Light, Pro++, Threat Intelligence, Steven Black's hosts, and OISD small, or none (add lists later on the Lists page).
4. **Where DNS listens:** every address, or one.
5. **systemd-resolved:** turn its stub listener off if it holds port 53.
6. **The first admin:** a setup token for the web UI (the default), or a username and password now.
7. **The query log:** how many days to keep, and how much it records (privacy level 0 to 3).

A summary comes before anything is installed. The answers become `/etc/telltale/telltale.toml`, checked with `telltale config check` before the service starts.
- **No guided questions** when stdin isn't a terminal (`curl … | sh`, automation), with `--yes`, or when `/etc/telltale/telltale.toml` already exists (a re-run upgrades the binary and keeps your config). One question can still come, in a terminal, even on a re-run or with `--yes`: when systemd-resolved is running with its stub listener on (Ubuntu and some Debian setups), the installer asks `[Y/n]` whether to turn the stub off. `--disable-resolved-stub` answers it in advance; without a terminal the installer leaves systemd-resolved as it is. To see the guided questions again on a machine that already has TelltaleDNS, run `sh install.sh --config-only /tmp/test.toml` (it changes nothing), or uninstall first (below).
- **Automation:** `--interactive` asks even without a terminal and reads the answers from stdin; `--config-only FILE` writes the config and stops (no root needed), to see what the answers produce. The menu numbers stay the same from one version to the next, so a fixed answer stream keeps its meaning: a new choice takes the next number (for the upstreams, 7 is plain DNS, 8 your own server, and 9 Alibaba and Tencent).
- **Language:** the installer's questions and messages, and the comments of a config the walk-through writes, are English, except with a Simplified Chinese locale (the starter config, which Enter, `--yes` and a piped run install, is the same in every language). With `LANG` or `LC_ALL` set to `zh_CN`, `zh_SG`, `zh_Hans` or `zh` the installer picks Chinese by itself, as the web UI does for a browser that asks for it (the installer lists the languages the web UI offers that it has a catalog for); any other locale, Traditional Chinese `zh_TW` and `zh_HK` included, stays English. `sudo sh install.sh --lang zh-Hans` (or `sudo TELLTALE_LANG=zh-Hans sh install.sh`: a variable set before `sudo` doesn't reach the installer) asks for Chinese on any machine, and `--lang en` or `TELLTALE_LANG=en` forces English on a Chinese one; the tag is case-insensitive and `--lang` wins. In Chinese, a yes/no question also takes `是` or `否` (or a full-width `ｙ` or `ｎ`) and asks again for anything it can't read. Other language tags are accepted as placeholders for now and print English. `--help` follows the same choice, with `--lang` before or after it.
- **The first admin "now"** is created on the service's first start from an Argon2id hash in a root-only systemd drop-in, which the installer removes once the service is up. The password itself isn't stored.

Re-running it upgrades the binary in place. `sudo telltale self-update --restart` does the same check-and-swap from the binary itself (`--channel edge` for builds from main, `--check` to only look): it verifies the signature with the release key built into the binary and the binary's SHA-256, test-runs the download, swaps it in atomically, and keeps the previous binary as `telltale.old`. In containers it refuses (pull a new image instead). `--to 0.8.0` installs that version only, from its own release page (older than the running one too: that's how to go back), and `--to 0.8.0-edge.393` an edge build while it is still the newest on the edge channel (edge binaries are replaced on every build, so an older one can't be downloaded); the release's signed `releases.json` must name the version and list the same checksum. To let the cluster upgrade the node for you, see [Upgrading from the cluster](cluster.md#upgrading-from-the-cluster) (`install.sh --cluster-updates`).

**Uninstalling:** `sudo sh install.sh --uninstall` stops and disables the service and removes its unit and the binary (`telltale.old` too).
- **The system resolver:** if the install turned off systemd-resolved's stub listener, it asks to restore it (the default). `/etc/resolv.conf` is put back as the install found it (the install records the link it replaced, or keeps a copy of the file), and systemd-resolved is restarted, so the machine resolves names again without TelltaleDNS. Without a terminal or with `--yes` it restores without asking; `--keep-resolver` leaves it as the install set it. Installs from before this was recorded get the usual stub link (`/run/systemd/resolve/stub-resolv.conf`).
- **Config and data** (`/etc/telltale`, `/var/lib/telltale`: users, query log, lists) are kept, so a later install picks them up. It asks whether to delete them; `--purge` deletes them and the `telltale` user without asking.
- Point your router's DNS setting back at your previous server if it handed out this machine.

**Docker Compose:** `deploy/compose/` has `compose.yaml` and a starter `telltale.toml` (encrypted upstreams, one balanced blocklist, a 7-day query log).
```sh
mkdir telltale && cd telltale
curl -fsSLO https://raw.githubusercontent.com/paimonsoror/telltaledns/main/deploy/compose/compose.yaml
curl -fsSLO https://raw.githubusercontent.com/paimonsoror/telltaledns/main/deploy/compose/telltale.toml
docker compose up -d
docker compose exec telltale telltale auth setup-token     # then open http://<host>:8053/
```
Check port 53 before the first start: `sudo ss -Hultpn 'sport = :53'` should print nothing. If it shows a program (on Ubuntu, systemd-resolved), the container stops at start with "Address in use" and Docker restarts it in a loop, with the reason only in `docker compose logs`: see **Port 53 already in use**, below.

The container uses the host network, a read-only root filesystem, and only `NET_BIND_SERVICE`, as root inside the container by default. To run it as the image's unprivileged user, set `net.ipv4.ip_unprivileged_port_start=53` on the host (`echo net.ipv4.ip_unprivileged_port_start=53 | sudo tee /etc/sysctl.d/50-telltale.conf && sudo sysctl --system`) and switch `user:` in `compose.yaml`. Updates: `docker compose pull && docker compose up -d`. Reload the config without a restart: see [Reload in Docker](#reload-in-docker).

**Port 53 already in use:** the default listeners are on `0.0.0.0` and `[::]`, and on Linux a program that listens on port 53 on any one address of the machine is enough to block them (always for TCP; for UDP, a program that also sets `SO_REUSEPORT` and runs as the same user doesn't block the bind, and then shares the port with TelltaleDNS). The start then stops with, for example, `telltale: Udp 0.0.0.0:53: Address already in use (os error 98)`, followed on the same line by what to do. To see which program holds the port (`sudo` shows the processes of every user):
```sh
sudo ss -lunp 'sport = :53'    # UDP
sudo ss -ltnp 'sport = :53'    # TCP
```
The usual ones are systemd-resolved's stub listener on `127.0.0.53` (below), `dnsmasq` (including the one libvirt starts for its virtual machine network, on the bridge's address, often `192.168.122.1` on `virbr0`), another resolver or ad blocker, and the built-in DNS service of a NAS or router. Stop the program if TelltaleDNS replaces it. To run beside it with a native install or host networking (the Compose bundle), listen on this machine's own address instead of on every address:
```toml
[[listen]]
proto = "udp"
addr = "192.168.1.2:53"   # this machine's LAN address

[[listen]]
proto = "tcp"
addr = "192.168.1.2:53"
```
To bind by network interface name instead of a static IP (useful with DHCP, SLAAC, IPv6 prefix delegation, VPN tunnels such as `wg0` or `tailscale0`, or multi-homed hosts where you want kernel-level interface isolation), set `interface` on `[[listen]]` (Linux `SO_BINDTODEVICE`; unprivileged on Linux 5.7+ for non-VRF interfaces, zero restart on IP changes):
```toml
[[listen]]
proto = "udp"
addr = "0.0.0.0:53"
interface = "eth0"

[[listen]]
proto = "tcp"
addr = "0.0.0.0:53"
interface = "eth0"
```
You can also choose which interfaces this node's wildcard DNS listeners bind to in the web UI under **Settings → System → Network interfaces** (node-local, never replicated across a cluster; `[api]` stays unchanged so you cannot lock yourself out of the UI). With Docker Compose this goes into the bundle's `telltale.toml`, which `compose.yaml` mounts as `/etc/telltale/telltale.toml` and which has this example commented out. With `[[listen]]` set, only the listed addresses answer: the machine itself on `127.0.0.1` and a device that reaches the machine on another of its addresses (a second network, a VPN, a virtual machine network) get no answer, so list every address that should answer, IPv6 ones included. Each listed address must exist when TelltaleDNS starts (a static address, or a DHCP reservation in the router); if it isn't there yet, the start fails and systemd (`Restart=on-failure`) or Docker (`restart: unless-stopped`) tries again. With published ports (`docker run -p`, as in "Container image") the address doesn't exist inside the container, so leave `[[listen]]` as it is and publish on the one address instead: `-p 192.168.1.2:53:53/udp -p 192.168.1.2:53:53/tcp`. A reload applies listener changes, binding the new listeners before it closes the old ones; a listener other than plain UDP (tcp, dot, doh, doq, doh3) that moves between the wildcard address and one address on the same port therefore needs a restart, because the old listener still holds the port. If a listed address can't be bound on a reload (a typo, or an address that isn't up yet), the reload keeps every listener of that protocol it would have closed, so the old addresses, IPv6 ones included, keep answering until a reload where everything binds (see "Reload without restarting"). After a failed start, a restart is the simplest way anyway (`sudo systemctl restart telltale`, `docker compose restart`).

On Ubuntu and some Debian setups, systemd-resolved's stub listener holds `127.0.0.53:53`. `install.sh` turns it off with the recommended settings of a new install in a terminal, asks in the walk-through (step 5), and asks `[Y/n]` on a re-run or with `--yes` in a terminal; without a terminal it leaves it as it is, unless `--interactive` feeds the answers of a new install; `--disable-resolved-stub` turns it off without asking (the walk-through still asks, and its answer wins). The machine then resolves through TelltaleDNS. After turning it off the installer waits up to 15 seconds for port 53 to be free before it starts the service; if something still holds it, the installer prints what (the `ss` line, with the process) and the next step; for Compose, add `DNSStubListener=no` under `[Resolve]` in `/etc/systemd/resolved.conf.d/telltale.conf` and `sudo systemctl restart systemd-resolved`.

**Small Pis and SD cards:** the query log writes continuously; keep `[telemetry.qlog] retention_days` short (the starter config uses 7) or put `/var/lib/telltale` on a USB SSD. On a Pi Zero 2 W (512 MB) also set `[node] workers = 2` and `[cache] max_bytes = "16MiB"`, and prefer smaller blocklists.

Then point your router's DHCP DNS server setting at the Pi's address so every device uses it.

## Unraid
`deploy/unraid/telltale.xml` is a Docker template for Unraid 6.10 and later, contributed and tested on Unraid by a user. From the Unraid terminal:
```sh
curl -fsSL -o /boot/config/plugins/dockerMan/templates-user/my-TelltaleDNS.xml \
  https://raw.githubusercontent.com/paimonsoror/telltaledns/main/deploy/unraid/telltale.xml
mkdir -p /mnt/user/appdata/telltale/config      # optional: the starter config from deploy/compose
curl -fsSL -o /mnt/user/appdata/telltale/config/telltale.toml \
  https://raw.githubusercontent.com/paimonsoror/telltaledns/main/deploy/compose/telltale.toml
mkdir -p /mnt/user/appdata/telltale/data /mnt/user/appdata/telltale/secrets
chown -R 99:100 /mnt/user/appdata/telltale      # the container runs as nobody:users
```
Then **Docker → Add Container**, pick **TelltaleDNS**, give it a fixed IP address, and **Apply**. Sign in to the web UI with the setup token in `/mnt/user/appdata/telltale/data/setup-token`, or set the template's bootstrap admin variables.
- The container uses `br0`, so it has its own LAN address: each device shows up as itself and port 53 doesn't clash with the server. Enable **Settings → Docker → Host access to custom networks** if the Unraid server itself should use it.
- `appdata/telltale/config` is mounted read-only at `/etc/telltale`, `appdata/telltale/data` at `/var/lib/telltale`, and `appdata/telltale/secrets` read-only at `/run/secrets` for `*_file` settings.
- Router keys: one pasted in the UI is saved in `appdata/telltale/data/secrets/` (the UI takes the key itself, not a file name). Key files for routers in `telltale.toml` go in `appdata/telltale/config` (`/etc/telltale/...`) or `appdata/telltale/secrets` (`/run/secrets/...`).
- It runs as `nobody:users` (`--user 99:100`, the owner of Unraid's appdata) with every capability dropped, a read-only root filesystem, and `no-new-privileges`; on `br0` port 53 needs no capability. If the log says "Permission denied" for `/var/lib/telltale`, run `chown -R 99:100 /mnt/user/appdata/telltale` and restart it. The image has no shell, so use `docker exec TelltaleDNS telltale ...` from the Unraid terminal instead of the Docker page's Console.

[deploy/unraid/README.md](../../deploy/unraid/README.md) has the details.

## OpenWrt
TelltaleDNS can run directly on an OpenWrt router with an `x86_64`, `aarch64`, or hard-float `armv7` CPU as a manual static-binary install managed by `procd` (MIPS and older ARM routers aren't supported, and there is no `.ipk`/`.apk` package feed or LuCI app).

- **Storage and memory:** allow about 30 MB for the static binary and set `[node] data_dir` to persistent flash or USB storage (on OpenWrt `/var` lives in `/tmp`, which is RAM). Bound `[telemetry.qlog]` (2 GiB by default) or turn it off on flash. Leave 256 MiB or more of RAM for compiling large blocklists.
- **Coexistence and WAN access:** keep `dnsmasq` for DHCP with its DNS port turned off (or forwarding `.lan` only), bind `[[listen]]`, `[api] listen`, and `[telemetry.metrics] listen` to the LAN address only, and keep ports 53, 8053, and 9153 blocked from the WAN zone.
- **Updates:** replace the verified binary and restart the `procd` service rather than running `telltale self-update` (which assumes `systemd` and keeps a second copy of the binary).

[docs/openwrt.md](../openwrt.md) walks through the full manual setup, `procd` script, `dnsmasq` options, and firewall rules.

## Seeing real client IPs
Per-device statistics, groups, and rules need each query's real sender. TelltaleDNS checks this continuously: when more than 90% of the last 10 minutes' queries (at least 100) came from 3 or fewer *infrastructure* addresses, the UI shows a "Client IPs appear masked" banner, `GET /api/v1/system/info` includes `clientIpsMasked` with the evidence, the metric `telltale_client_ips_masked` is 1, and the log says so once.

Infrastructure addresses are loopback, this host's default gateways (a Docker bridge or a Kubernetes pod's gateway; on the LAN, a router), the node addresses the Helm chart passes in `TELLTALE_NODE_IPS`, and any networks in `[clients] infrastructure`:
```toml
[clients]
infrastructure = ["10.42.0.0/16"]   # e.g. your cluster's pod network
```
Common causes and fixes:
- **Kubernetes, `externalTrafficPolicy: Cluster`**: the node rewrites the sender. Use `Local` (the chart's default) or `hostNetwork: true`.
- **Docker with a userland proxy** (IPv6 or `127.0.0.1` port publishing): run with `network_mode: host`, or publish on the LAN address.
- **A router that forwards DNS** (its own resolver points at TelltaleDNS and clients use the router): hand out TelltaleDNS's address in DHCP instead. If you can't, enable the router's EDNS MAC option (dnsmasq `add-mac`) and list the router in `[clients] trust_edns_mac_from` so devices are recognized by MAC.
- **CoreDNS or another forwarder that can send ECS**: let its clients ask TelltaleDNS directly. If they can't, have it send each client's whole address and list it in `[clients] trust_edns_ecs_from` ([conditions](devices-and-groups.md#groups-and-devices)).

## Leak tests and a second DNS server
A "DNS leak test" web page has your device look up random names and shows which resolvers' addresses reached the test's own name servers. Behind TelltaleDNS that should be your upstream resolvers: Cloudflare or Quad9 in the result is expected when they are your upstreams, and with a [`recursive://` upstream](encrypted-dns-and-upstreams.md) it is your own public address. TelltaleDNS sends a device's queries only to the upstreams you configure, so another resolver in the list, such as your internet provider's, most often means that some of the device's lookups went around it.

**Why a second DNS server bypasses filtering.** A device that is given two DNS servers need not keep the second as a spare: it may ask either one at any time. A public resolver, your router or your provider's server in the second place therefore gets some lookups while TelltaleDNS is running, and those are not filtered or logged. Hand out TelltaleDNS addresses only. For a spare, run [a second TelltaleDNS node](cluster.md).

**Look at IPv6 too.** A router often hands out DNS servers over IPv6 (router advertisements or DHCPv6), set apart from the DNS server in its IPv4 DHCP settings, and often naming the provider's servers. A device that gets one can use it beside the IPv4 address you set.

To find out what happens:
1. Run the test, then search the query log for the test site's domain. If the lookups are there with the status **refused**, see the access list below. If the test's lookups from that device are not there, they didn't reach TelltaleDNS, as long as the log can show them: at [query-log privacy level](monitoring.md#keeping-names-and-devices-out-of-the-log) 1 or higher names are stored as hashes, so a search by domain finds nothing although the lookups arrived (from level 2 the log holds no device either, and at 3 no queries at all). The same goes for a name or device you keep out of the log, and for a log that is turned off.
2. On the device, list its DNS servers, IPv4 and IPv6: `ipconfig /all` (Windows), `scutil --dns` (macOS), `resolvectl status` (Linux), or the Wi-Fi details on a phone. Also check for a browser's own "secure DNS", Android's Private DNS, a VPN or a relay service: each sends lookups elsewhere.
3. In the router, set the IPv6 DNS server to TelltaleDNS, or stop it handing one out. A device with no IPv6 DNS server still asks over IPv4, for IPv6 addresses (`AAAA`) as well.
4. If every lookup is in the query log and was answered by your upstreams, look at how they are reached: a provider can redirect plain `udp://` or `tcp://` queries to its own resolver on the way. `tls://` and `https://` upstreams rule that out.

**Which IPv6 address to hand out.** Use the machine's unique local address (it starts with `fd`), which needs your router to give the network a unique local prefix. By default TelltaleDNS refuses clients that come from a global IPv6 address (one that starts with `2` or `3`), so that it is never an open resolver ([who can query](how-queries-are-answered.md)), and a device that is refused may go on to another server. A device that asks a global address usually comes from a global address. If your network has no unique local prefix, either hand out no IPv6 DNS server, or add your own network's prefix to the access list. The list you write replaces the default one, so keep the ranges you use. A list saved in the web UI (**Settings → Query handling → Allowed networks**) replaces the one in the file: if you saved one there, change it there. In the file:
```toml
[access]
allowed_networks = [
  "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16",
  "127.0.0.0/8", "fc00::/7", "fe80::/10", "::1/128",
  "2001:db8:1234:5600::/56",   # example: your own prefix (change it if your provider changes it)
]
```
TelltaleDNS listens on IPv4 and IPv6 unless you set `[[listen]]`; if you did, list an IPv6 address there too.

## Moving from Pi-hole
`telltale import pihole PATH -o pihole.toml` turns a Pi-hole setup into TelltaleDNS configuration. PATH is a Teleporter export (Settings → Teleporter → Export: a `.zip` from Pi-hole v6, a `.tar.gz` from v5), a `gravity.db`, or a copy of `/etc/pihole`. The output is checked to load before it's written.

| Pi-hole | TelltaleDNS |
|---|---|
| Upstream DNS servers (`IP#port`) | `[[upstream]]` `pihole-N` in the `default` upstream group, strategy `fastest` (Pi-hole also prefers the fastest server) |
| Conditional forwarding (rev servers) | an upstream, an upstream group, and a `[[route]]` for the local domain and every reverse zone of the network (a /23 is two /24 zones), with a DNSSEC negative trust anchor |
| Local DNS records, CNAME records | `[[record]]` A/AAAA and CNAME (with the CNAME's TTL) |
| Adlists (`https://`, `file://`) | `[[list]]` named `pihole-<id>-<file>`, with `url` or `path`; switched-off ones stay with `enabled = false`; v6 allowlists become `kind = "allow"` |
| Allowed / denied domains, exact and regex | inline lists `pihole-allow-exact`, `pihole-deny-regex`, ..., one per set of groups. Exact entries match only that name (`match = "exact"`). Regexes keep `;querytype=` and `;invert` |
| Groups (Default → `default`) | `[[group]]` with exactly the lists Pi-hole gave it. A switched-off group gets no lists |
| Clients (IP, CIDR, MAC) | `[[client]]` named by the Pi-hole comment, in the same groups. Clients in no group (nothing is blocked for them in Pi-hole) go to `pihole-no-group`, which has no lists |
| DHCP reservations | named devices: the MAC and IP join a matching client, or become a new one named by the host name |
| DNSSEC, rate limit, blocking mode (NULL, NXDOMAIN, NODATA) | `[dnssec] mode = "validate"`, `[ratelimit]`, each group's `block_mode` |

The header lists what has no equivalent, by setting name (values, such as password hashes, are never copied):
- clients matched by host name or network interface (add their IP or MAC instead);
- the DHCP server (TelltaleDNS leaves DHCP to your router);
- privacy level, web-server, and other Pi-hole-only settings. From v6, only settings marked as changed from their defaults are listed;
- the `IP` blocking modes, entries switched off, and domain entries our regex engine can't run (backreferences and lookaround).

Query history, the admin password, and API tokens aren't imported. The output is a complete starting configuration: on a fresh install, use it as is next to your node settings (`telltale run -c telltale.toml -c pihole.toml`). Into an existing one, merge by hand: both define the `default` upstream group and group. Upstreams on the Pi-hole machine itself (`127.0.0.1#5335`, usually unbound) are flagged: keep that resolver running next to TelltaleDNS (a built-in recursive resolver is on the post-1.0 list). CI imports real exports from the official Pi-hole v6 and v5 images and checks the answers (`deploy/pihole-import-e2e.sh`).

## Moving from Technitium
`telltale import technitium http://192.168.1.2:5380 -o technitium.toml` reads a running Technitium DNS Server through its API and writes TelltaleDNS configuration. In Technitium, create an API token (Administration → Sessions → Create Token). Pass it in `TECHNITIUM_TOKEN`, or in a file with `--token-file`; it's never a command-line argument, so it doesn't show up in `ps`. The output is checked to load before it's written, and the token never appears in it.

| Technitium | TelltaleDNS |
|---|---|
| Forwarders (UDP, TCP, TLS, HTTPS; `name (ip:port)` pins the address) | `[[upstream]]` `technitium-N` in the `default` group; concurrent forwarding becomes `parallel` with the same fan-out |
| Primary zones | `[[record]]` A, AAAA, CNAME, PTR, TXT, MX, SRV, with their TTLs (SOA and apex NS aren't needed) |
| Forwarder zones (conditional forwarding) | upstreams by priority, a group, and a `[[route]]` for the zone. A negative trust anchor applies unless every forwarder of the zone validated |
| Block list URLs (`!` = allow list), blocked and allowed zones | `[[list]]`; the zones become inline lists `technitium-blocked` / `technitium-allowed` (subtree, like Technitium) |
| Blocking type (NXDOMAIN, custom address) | each group's `block_mode` |
| Advanced Blocking app groups | `[[group]]` with the group's URL lists (shared when groups use the same URL), names, and regexes. The group for `0.0.0.0/0` becomes `default`; other networks become the group's `networks`. Server-wide lists apply to every group |
| Blocking bypass list | a `technitium-bypass` group with those networks and no lists |
| DHCP reservations | named devices (MAC and IP) |
| DNSSEC validation, per-address rate limit, saving the cache | `[dnssec]`, `[ratelimit]` (queries per minute), `[cache] persist` |

The header lists what isn't imported:
- secondary and stub zones;
- forwarders given only by name;
- record types we don't serve locally;
- groups chosen by listener or DoH host name;
- per-list blocking answers;
- the DHCP server;
- encrypted listeners (set them up under Encrypted DNS for your devices);
- recursion ACLs, TSIG, zone transfers, the outgoing proxy, and other apps.

Technitium's backup files use a private binary format, so the importer reads the documented API instead (ADR-062). CI runs it against the official Technitium image (`deploy/technitium-import-e2e.sh`).

## Versions and updates
Every build says exactly what it is, the same way on every architecture:
```
$ telltale --version
telltale 0.1.0-edge.64 (commit 3f46fd4, built 2026-10-05T12:00:00Z, channel edge, aarch64-unknown-linux-musl)
```

**Version formats:**
- releases are `0.1.0`;
- builds of `main` are `0.1.0-edge.<run>`;
- a local build is `dev` with its commit.

The same build identity, and how the node was installed (`native`, `container`, or `helm`), shows in the web UI's sidebar (with the node's name and, in a cluster, whether it's the **primary** or a **replica**: changes saved on a replica's UI go to the primary) and **Settings → System → Version and updates**, in `GET /api/v1/system/info` (`build`, `update`), in `telltale_build_info{version,commit,channel,target}`, and on the Cluster page for every node.

**Update checks:**
- **How:** once a day, a node reads its channel's `releases.json` (published with every release, signed with the release key) and compares versions: `up_to_date`, `available`, `newer` (a dev build), or `unknown` (not checked yet, or failing). An index whose signature doesn't verify is ignored.
- **When:** a minute after the node starts, then every 24 hours (an hour after a failed check). To look now, an admin clicks **Check now** under **Settings → System → Version and updates** (`POST /api/v1/system/update-check`). It's handy on the edge channel, which publishes several builds a day. Clicks less than a minute apart show the last result without fetching again. Nothing is installed.
- **Where it shows:** an **update** pill next to the version in the sidebar, the Version and updates panel (with the step for your install, and a **What's new** link to the release notes: of the new version when one is available, of the running version on an up-to-date stable build), the Cluster page (each node's version), and `telltale_update_available` (1 when an update exists).
- **Behind a proxy:** `[outbound] proxy = "http://proxy.example:3128"` (also configurable in the web UI under **Settings → System → Outbound proxy**, admin-only) sends the check and URL blocklist downloads through an HTTP CONNECT proxy, or `socks5://…` through SOCKS5; credentials go in the URL (`http://user:password@…`, sent verbatim without percent-decoding) and are never logged, shown back in the UI/API, or included in a support package. An `https://` URL stays TLS end to end, and the release index's signature and each list's checks are unchanged. `http://` proxies tunnel via `CONNECT`, so `https://` list URLs are recommended (or the proxy must allow `CONNECT` on the target port). The key covers the check, **Check now**, and every URL list fetch (first download, schedule, `SIGUSR1`, **Refresh now**), including redirects, and takes effect on reload and cluster sync without a restart. `telltale self-update` and the cluster's update service use the key too, from the node's file only (next bullet), and a sign-in provider does when it sets `use_proxy` ([Sign-in providers behind a proxy](users-and-sign-in.md#providers-behind-a-proxy)). In a cluster the setting is shared: the primary's applies to every node. A node that needs its own (or none) adds `node_only = true` under `[outbound]` in its file, once every version involved is ready for it: see [An outbound proxy for one node only](cluster.md) in the cluster guide.
- **`telltale self-update` behind a proxy:** it and the cluster's update service (`telltale-update.service`) send their downloads through `[outbound] proxy`, taken from the configuration file only: the file named by `TELLTALE_CONFIG`, else `/etc/telltale/telltale.toml`. A proxy saved in the web UI, sent by a cluster primary, or set in the environment (`https_proxy`, `TELLTALE_OUTBOUND_PROXY`) is not used, so on a host that reaches the internet only through a proxy, write the key in the node's file. In a cluster, add `node_only = true` with it, so the running node and its update service use the same one.
  - **Another configuration file:** a node whose service reads another file needs a drop-in that tells the update service: `sudo systemctl edit telltale-update.service`, then `[Service]` and `Environment=TELLTALE_CONFIG=/path/to/telltale.toml`.
  - **Run as root** (with `sudo`, and the update service), a proxy is taken only from a file that root alone can write: the file and every folder above it owned by root and not writable by a group or others, named by an absolute path without `..`, with no link on the way (neither the file nor a folder above it). Otherwise nothing is fetched, and the message says what to change (for the usual install: `sudo chown root:telltale` and `sudo chmod 0640` on the file). With no proxy in the file none of this is asked, so a linked configuration file is read as before. A `TELLTALE_CONFIG` that names a file that isn't there is refused, proxy or not.
  - **Only `proxy`** of `[outbound]` is read, so nothing else in the file can stand in the way of an upgrade. A file that can't be read, or isn't valid TOML, stops the update; to upgrade without the proxy meanwhile: `sudo TELLTALE_CONFIG=/dev/null telltale self-update --restart` (with `--channel edge` on an edge node).
  - **No way around it:** with a proxy set, a proxy that is down or refuses fails the update, and nothing is fetched directly. The command's error and `journalctl -u telltale-update` name the proxy (`host:port`, never the credentials); the node's update result says only "the proxy set in FILE".
  - **What the proxy must allow:** `CONNECT` on port 443 to `github.com` and to the hosts GitHub sends release downloads from (`release-assets.githubusercontent.com`; GitHub has also used `objects.githubusercontent.com`). The signature and checksum checks are the same as without a proxy, and a proxy that intercepts TLS is refused.
  - **The first upgrade to this version** on a proxy-only host is by hand, since the installed binary still downloads directly: `sudo https_proxy=http://proxy.example:3128 sh install.sh` (add `--edge` on an edge node, and `--cluster-updates` if the update service is on). Set only `https_proxy`. If the installer asks for `minisign`, your package manager may need its own proxy setting. A version older than this one, installed with `--to`, downloads directly again.
- **Air-gapped:** `[updates] check = false` means nothing leaves the node; `[updates] index_url` points at a mirror (still verified with the built-in key).

**Checking what you run** (NFR-005):
- **Binaries:** `SHA256SUMS` is signed with the release key (minisign; `install.sh` and `telltale self-update` check it for you). The public key is `deploy/release/telltale-release.pub`.
- **Images** are signed with [cosign](https://docs.sigstore.dev/) through GitHub's keyless signing: the signature names the repository's image workflow, and is in Sigstore's public log.
  ```sh
  cosign verify ghcr.io/paimonsoror/telltale:0.5.0 \
    --certificate-identity-regexp '^https://github\.com/paimonsoror/telltaledns/\.github/workflows/image\.yml@' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
  ```
- **What's inside:** each binary carries its dependency list (`cargo audit bin telltale` reads it), and every release has a CycloneDX SBOM per binary (`telltale-<arch>-linux.cdx.json`, listed in the signed `SHA256SUMS`).
- **Rebuilding:** a release builds the same bytes from the same commit. The build date in `--version` is the commit's time. To compare, build the Dockerfile's `bin` stage with the build arguments `--version` shows (`TELLTALE_BUILD_VERSION`, `TELLTALE_BUILD_COMMIT`, `TELLTALE_BUILD_DATE`, `TELLTALE_BUILD_CHANNEL`) and `SOURCE_DATE_EPOCH` set to the commit's Unix time, then compare checksums. A nightly job builds every commit twice from scratch and fails if the two differ.

The node never replaces its own binary: a root update service does it on request. The panel shows the step for your install:
- **Native:** `sudo telltale self-update --restart` (`--channel edge` for edge). On a standalone node whose update service is on (`sudo sh install.sh --cluster-updates`, with `--edge` on an edge node), an administrator also sees **Update to {version}** there: a dry run, a confirmation, the request, and up to 16 minutes of following it. The node restarts, which interrupts DNS on this node for a moment; a build that does not come up healthy is rolled back and held for 24 hours.
- **Container:** `docker compose pull && docker compose up -d`.
- **Helm:** `helm upgrade`, or bump the chart version in your GitOps values.

In a cluster, upgrade replicas first; the panel shows no button there, and `telltale ctl upgrade` does it for the native nodes: see [Upgrading from the cluster](cluster.md#upgrading-from-the-cluster).

## Backups and moving to a new machine
```sh
telltale backup create -o pi.ttbk               # safe while TelltaleDNS runs
telltale backup create --include-qlog -o pi.ttbk # also the query log (can be large)
telltale backup show pi.ttbk                     # check it and list what's in it
telltale backup restore pi.ttbk                  # on the new machine, TelltaleDNS stopped
```
Admins can also download one in the web UI after signing in (**Settings → Backup & restore → Download a backup**), or with `GET /api/v1/backup` from a signed-in session (the session cookie). A backup holds the user database, so downloading one needs a signed-in session, like the other account changes: an API token or HTTP Basic gets `403`. For scripts and cron, run `telltale backup create` on the node. Each download is recorded in the audit log as `backup.create`. Downloads leave out the query log; use the command for that.

**In a backup:**
- the config files the node was started with;
- users (password hashes, two-factor secrets) and API tokens;
- devices, names, and forwarded domains made in the UI;
- the audit log, statistics history, and anomaly baselines;
- the query log, with `--include-qlog`.

**Left out:**
- sign-in sessions (everyone signs in again);
- downloaded lists, compiled snapshots, and the cache, which are rebuilt;
- the cluster identity and its CA key. A restored cluster member starts on its own: run `telltale cluster init` or join it again;
- router keys pasted in the UI (`secrets/` in the data folder): after a restore, each such router says **key missing: enter it again** until an administrator pastes it again. A copy of the whole data folder, a volume snapshot, or a Kubernetes PVC snapshot does hold those keys in plain text: keep `secrets/` at mode 0700 and its files at 0600, keep such copies private, and encrypt the volume or the snapshot storage.

The file is zstd-compressed tar with a manifest of BLAKE3 checksums, written owner-only (`0600`); keep it private.

**Restore:**
- Every file is checked before anything is written, so a damaged or truncated backup changes nothing.
- Existing files are only replaced with `--force`.
- Data goes back to the directory it came from, or `--data-dir`. Config files go back where they were, or `--config-dir`.
- It refuses while TelltaleDNS is running on that data directory (it can't take the directory's lock): stop the service first.
- Files are given the data directory's owner, so a restore run as root works for the `telltale` service user.
- If you restore into a different data directory, the restored config still names the old one: restore says so, and you set `data_dir` (or add a small file that does).

### Exporting settings
A backup moves a whole node. To carry only the settings a person made by hand (in the web UI or through the API) to another install, export them to one text file. It is read back with [`telltale ctl import-settings`](#importing-settings) (a preview first, then one change that cannot be undone).

```sh
telltale ctl export-settings -o settings.toml                      # the usual kinds
telltale ctl export-settings --kind client --kind record -o devices.toml
telltale ctl export-settings --kind anomaly_mute -o mutes.toml     # mutes only when asked for
telltale ctl export-settings --all-kinds -o everything.toml
```
It runs against a running node like the other `telltale ctl` commands (`TELLTALE_TOKEN` or `--token-file`, `--url`), needs an operator's or an administrator's API token, and writes the file owner-only (`0600`); it refuses to replace a file without `--force`. With `--force` the file is written next to the target (in the same directory, which must be writable) and renamed over it, so a failed write leaves the old file as it was and a symlink at the path is replaced, not followed; a process killed between the two steps leaves a file named `.NAME.PID-N.tmp` (owner-only, with the export in it) next to the target: delete it. The API call is `GET /api/v1/settings/export` (see [the API](../running/web-ui-api-and-agents.md#changing-the-configuration-in-the-ui)). Each export is recorded in the audit log as `settings.export`, with counts only.

**In the web UI.** An administrator finds the same export in **Settings → Backup & restore**, in the card below the backup (the tab is for administrators only; an operator uses the command line or the API). Tick the kinds (the same ones as `--kind`; anomaly mutes only when ticked) and press **Download the settings file**: the browser saves the file. The page then says what is in it without showing it: the entries per kind, what was left out and why (`left_out`), and which values were taken out (`values_removed`), and it repeats the privacy warning below. A replica refuses and names the primary, as the command does.

**Not a backup.** The file has no users, API tokens, sessions, audit log, statistics, query log, router keys, or cluster identity: `telltale backup` is the tool for a whole node.

**What it holds,** by kind: devices (`client`: their names, match keys and groups), local names (`record`), forwarded domains (`forward`), quick rules (`rule`, without who made them or when), upstreams (`upstream`), upstream groups (`upstream_group`), lists (`list`), blocked service definitions (`service`), groups (`group`), schedules (`schedule`), and, only when you ask for the kind, anomaly mutes (`anomaly_mute`: they are about particular devices). An upstream group is written with its `backup` list, in its order (see [Backup upstreams](encrypted-dns-and-upstreams.md#backup-upstreams)). Alert destinations and rules, the rate limit, the exclusions, the simulation and rollout settings, Kubernetes maps, routers, the outbound proxy and the listening interfaces are not in it, and neither are the sections of a node's own configuration file that name a path on that node: the lease files of `[[dnsmasq_leases]]` ([Names from dnsmasq's lease file](routers.md#names-from-dnsmasqs-lease-file)) are node-local, so the file holds neither their paths nor their names.

**Treat the file like a backup.** It has no login in an address, no query value and no header value, but it still names your devices with their MAC addresses and client IDs (`id:...`), local names, addresses, networks, and the notes people typed. The rest of an address is written as it is: its host, port and path, and a DNS stamp (`sdns://...`) whole, so a token or profile ID that stands in a path or in a stamp (a chat webhook's address, a resolver profile ID) is in the file. Keep it private, do not post it in an issue or a chat, and delete it when it has been used.

**Credentials are taken out, not marked.** The whole user part of an address (the user name and the password, or a token used as either: `https://user:password@host/`, `https://TOKEN:@host/` and `https://TOKEN@host/` are all written `https://host/`), every value of an address's query, an address's fragment (`#...`) and every header's value are left out of what is written: `https://dns.example/q?token=abc#frag` is written `https://dns.example/q?token=`, and a header is written with an empty value. This holds for an upstream's `url`, `proxy` and `relay`, a list's `url` and a forwarded domain's servers (a server written without `scheme://` is plain DNS and is read that way). An address that cannot be read well enough to tell where its credentials are (text before a `://` that is not a scheme, or a text with no scheme but with a `@`, `?` or `#`) leaves its whole entry out as `invalid`: it is never written as it is. The header of the file lists the entries and fields that were treated this way (`values_removed`), so you know what to supply again. The file never holds the `(hidden)` marker the web UI and the API show.

**Defaults are written.** An entry has all its fields, defaults included (an upstream's `weight`, `timeout_ms` and so on): the file says explicitly what the version that wrote it would do, and it pins those defaults. A later version may leave default values out of a newer format.

**Left out, and said so.** The header lists every entry that is not in the file, with its reason (`left_out`), and the command prints the counts:
- `file`: a config file defines the name, so it travels with the files. On a primary that was promoted from a replica, a row it stored under a name the cluster's earlier version defines counts as defined by files too: that entry was not "made here". The entries it inherited and never stored a row for are not rows at all, so nothing names them: its header says `inherited_left_out = true` and the command prints "entries inherited from the cluster version are not in this file". Export from a node that made those entries if you need them, or copy them by hand.
- `path`: it names a file on this machine (a list's `path`; an upstream's `tls_ca`, `tls_client_cert` or `tls_client_key`). A path means nothing on another install, and a file may not ask the install that reads it to read a path.
- `plugin`: an upstream that runs a program or uses a local socket (`exec://`, `unix://`), or a forwarded domain with such a server: these are defined in the config file only.
- `node_only`: it belongs to this node alone.
- `expired`: a quick rule or a mute whose end time has passed.
- `hidden`: a marker that hides a config file's entry on this install.
- `invalid`: the entry holds a value the file cannot carry: a control character in a local name's or a forwarded domain's text, an address in which the credentials cannot be told from the rest (see above; this includes an address whose host is empty or ends in a colon that is not part of an IPv6 address, and a program, socket or recursive-resolver address (`exec://`, `unix://`, `recursive://`) that has an `@` in it), or a rule's or mute's end time that is not a time.

**Where it runs.** On a standalone node or on the primary of a cluster, from the entries stored there. A replica refuses and says which node to ask: what a replica shows is the primary's, and it cannot tell which entries were made by hand. An agent token can read it only with `config:read` plus any other scope that gives the operator role (a `config:write:*` scope, an `ops:*` scope or `dhcp:push`; the cluster administration scopes give the administrator role), and with no group restriction: a token that has only `config:read` is refused, and so is a viewer's.

### Comparing the saved settings with the config files
Settings saved from the web UI, the API or an agent tool live in the node's database, next to the config files. To see how each saved row stands against the files (on a promoted primary, the files and the cluster version it builds on), without changing anything:

```sh
telltale ctl config-diff                      # a short table of the rows that differ
telltale ctl config-diff --kind client --kind record
telltale ctl config-diff --json               # the whole answer
telltale ctl config-diff --exit-zero          # for a script that only wants the text
```
Each row is `added` (no entry of that name in the files), `override` (it replaces the file's entry and differs from it; the names of the fields that differ are shown, never a value), `same` (it equals the file's entry, so it can be removed), `hidden` (it removes a file's entry), `stale_hidden` (it hides a name the files no longer have) or `shadowed` (the merge ignores it because the file's entry wins). Credentials are not compared and never shown, and neither are a zone's file or a router's sign-in name and key files; the answer says so. A stored row the node cannot read is listed as `undecodable`. The files are read when you ask: it says when they differ from the ones the node last read (a reload is pending) or could not be read. The command ends with 0 when nothing differs, 3 when something does, and 1 when it could not compare (an error, a replica, a settings database that cannot be read, or a node that does not apply its saved settings now: the answer then says `applied: false` and why). It needs an operator's or an administrator's API token. To carry what differs into your config files, see [Carrying what differs into the config files](#carrying-what-differs-into-the-config-files). The REST route and its fields are in [the API chapter](../running/web-ui-api-and-agents.md#api). An assistant with an API token that has `config:read` and `ops:annotate` can read the same comparison with the MCP tool `settings_diff` (and the log sinks' delivery with `sink_status`); see [API and agent tools](../running/web-ui-api-and-agents.md#api).

Prometheus can watch the same comparison without a command: `telltale_config_file_differences{kind,state}` counts the saved rows that differ, and `telltale_config_file_compared` says whether the node compared at all. They use the files the node last loaded (a file you edited and have not reloaded is not in them, which `config-diff` reads again), leave out the kinds only an administrator reads, and do not exist on a replica, an emergency primary or a witness. See [Saved settings that differ from the files](monitoring.md#saved-settings-that-differ-from-the-files).

### Carrying what differs into the config files
`config-diff` says what differs; `export-settings --differing` writes it out, so you can move it into your config file (`telltale.toml`) and keep it in Git or in your own files. **This node never writes your config file and never commits to Git**: the command only writes a file in the place you name, and you do the pasting.

```sh
telltale ctl export-settings --differing -o differing.toml
telltale ctl export-settings --differing --kind list --kind client -o differing.toml
```
The file has the same shape as a settings file, with `differing = true` in its `[telltale_settings]` header, and it holds what the comparison calls:

- `added` (a name the files do not have): written as a table, to be added to your config file.
- `override` (it replaces the file's entry of that name): written as a table, and named in the header (`overrides`: the kind, the name and the names of the fields that differ). **It replaces your file's table of that name: do not add a second one.** The command prints one sentence for each override (and the file has the same sentences in its first comment lines) saying which table it replaces, in which fields it differs, and which values to keep (see the next point).
- `same` (it equals the file's entry): not written and not named. Nothing differs.
- `hidden`, `stale_hidden` and `shadowed`: not written; named in the header under `left_out` with that reason. `hidden`: the node hides an entry your file defines, so remove that entry from your file if it should go. `shadowed` and `stale_hidden`: stored here and with no effect (the file wins, or there is nothing to hide); remove them here, there is nothing to carry over. A device, a local name, a forwarded domain or a quick rule whose name a file defines is always `shadowed`, never an override: the file wins for those.
- Entries that name a path on this machine, run a program, belong to this node alone, have expired, or hold a value a file cannot carry are left out with the reasons of the export above (`path`, `plugin`, `node_only`, `expired`, `invalid`), and an override among them is not named as one.

**Known credential values are left out, and the file is for review before you commit it.** The user part (name and password) of an address, also of a `proxy` or a `relay`, the query values, the fragment and the header values are taken out as they are in every export, and the header lists the fields (`values_removed`). **A token in an address path (a profile id such as `/dns-query/TOKEN`) and a DNS stamp (`sdns://`) are written**: look at the tables before you put them in a repository, especially a public one. What was taken out is not a placeholder: a header comes out empty (`Authorization = ""`, which loads and fails to authenticate) and a query keeps its names (`?key=`), so the table is valid to paste.

- For an **override**, the table would **delete your credentials from your file** if pasted as it is: keep your own value of every field the override's sentence names.
- For an **added** entry the file has nothing to keep: the command and the file say to **supply** the value yourself (one sentence for each such entry).
- The comparison does not compare credentials, so an entry that differs from your file's only in a credential (for example a token rotated on the node) **reads as the same** and is not exported: change that one by hand. The command, the file's first comment lines and the web UI say so.

**Forwarded domains** are written as `[[forward]]`, which is the settings file's table and not a table of `telltale.toml`. In your config file write the domain as an `[[upstream]]` for each server, an `[[upstream_group]]` that lists them, and a `[[route]]` whose `match_suffix` is the domain (see [Domain routing](encrypted-dns-and-upstreams.md)); the file's first comment lines say so.

**It is not a settings file.** `import-settings`, the import in the web UI and `POST /api/v1/settings/import` refuse a file with `differing = true`, whole. A reader that does not know the field refuses the file too.

**Where it runs.** Like the comparison: the files are read when you ask, a node that does not apply its saved settings now (`applied: false`: a refused merge, files unread at start-up, a Git source, a pinned version) refuses and says why, a replica refuses and names the primary, and on a primary promoted from a replica it refuses (with a count, no names) while an entry replaces one of the **cluster version it inherited**: that is not a file you could paste into, so ask for the other kinds with `--kind`. It needs an operator's or an administrator's API token (the same rules as the export), takes the comparison's one place on the node (a second one at the same moment gets `503`), changes nothing, starts no reload, and is recorded in the audit log as `settings.export` with counts only (and `differing`). An older node ignores the option and would answer with the full export: the command (and the web UI) check that the answer says `differing = true` and refuse it, writing nothing. There is no MCP tool for it: the file names your devices.

**In the web UI.** In **Settings → Backup & restore → Export** tick **Only what differs from the config files** before pressing **Download the settings file**. The page lists the entries that replace a table of your config file, and what was left out.

### Importing settings
The file `export-settings` wrote can be read back on another install (or on the same one after a clean start). An import is **a preview first, then one change**, and it **cannot be undone**: take a backup first (`telltale backup create`).

```sh
telltale backup create -o before-import.ttbk                 # first: an import has no undo
telltale ctl import-settings settings.toml                   # preview: says what it would add, changes nothing
telltale ctl import-settings settings.toml --apply          # shows the preview again, asks, then imports in ONE change
telltale ctl import-settings settings.toml --apply --yes    # the same without the question (for a script)
telltale ctl import-settings settings.toml --kind client --kind group   # only some kinds
```
Without `--apply` the command only checks the file against this node and prints what an import would do ("Nothing was changed"). With `--apply` it checks again and prints the same list. When you are at a terminal (standard input and standard error are both terminals) it then asks "Apply these changes? This cannot be undone: run `telltale backup create` first. [y/N]" and imports only on `y` or `yes`; anything else, an empty answer included, changes nothing. `--yes` skips the question. A script, a pipe, a CI job or a cron job (either stream is not a terminal) is never asked: it gets the list and the line "This cannot be undone: run `telltale backup create` first." and imports, as it did before the question existed. The import is made with the configuration version the check was made at: if anything changed on the node in between, nothing is stored and you preview again. The command needs an operator's or an administrator's API token (an agent's token is refused, see below) and reads a regular file of at most 2 MiB. It exits non-zero when an entry is refused or the node says no; a file with nothing new to add is not an error. The API call is `POST /api/v1/settings/import` (see [the API](../running/web-ui-api-and-agents.md#changing-the-configuration-in-the-ui)).

**In the web UI.** An administrator finds the import under the export, in **Settings → Backup & restore**. Choose the file (at most 2 MiB, UTF-8 text), optionally narrow the kinds under **Kinds to read** (the same as `--kind`), and press **Preview what it would do**: the page shows, per kind and for every entry, what an import would add, leave alone (it is here already), refuse, skip, or can't create because a credential was taken out (`needs_value`, with the fields to fill), and the reason of each; nothing is changed. **Import** stays off until the preview is of exactly the file and the kinds on the screen (choose another file, or change the kinds, and it asks for a new preview), shows at least one entry to add, and no entry is refused. It then asks once, says that the import can't be undone, and offers **Download a backup** (the same download as the Backup card); **Import now** makes the one change with the preview's configuration version, so a node that changed in between stores nothing and you preview again. The names of the entries to add are listed under the counts (open when there are ten or fewer, closed above that: press the heading to read them). The answer lists what was added and the new configuration version, and on a node whose configuration comes from Git it holds the TOML to keep there; if nothing was left to add by the time the import ran (a quick rule expired in between, say), the page says that nothing was imported, never "Imported". Every status of the API is explained on the page: a file that can't be read (`400`, with the server's own message), a body over the limit (`413`), refused entries (`422`), a replica or a Git-managed cluster (`409`), a busy node (`503`, try again), a change since the preview (`412`: the page says to preview the file again, and does not repeat the API's hint to retry with `If-Match`), and entries saved but not applied (`500`).

**What happens to each entry.** The kinds are read in the order they depend on each other (upstreams, upstream groups, lists, service definitions, schedules, groups, devices, local names, forwarded domains, quick rules, mutes), and each entry gets one of these:
- `add`: the name is new here and it passes the same checks as a change made in the web UI or the API (the same planners, unchanged), on top of what the entries before it add. An entry that refers to another one the file adds (a device in a group the file adds) works.
- `unchanged`: the same entry is already stored here (compared after names are normalised: case, a trailing dot, the order of match keys, and with every credential left out of both sides: the user part of an address, query values, fragments and header values, which the export never writes). Nothing is done, and a credential the file holds for it is not compared and not imported (the entry says so).
- `conflict`: an entry of that name exists and is not the same, or **a config file defines the name**, or, on a primary that was promoted from a replica, the cluster's earlier version defines it. **An import never replaces an entry**, whatever its origin (`stored`, `file`, `inherited` is shown), and there is no option that makes it. Change the entry by hand, or remove it first and import again.
- `refused`: it can't be imported. While any selected entry is refused, nothing is stored. The reasons: a path on this machine (a list's `path`, an upstream's `tls_ca`, `tls_client_cert` or `tls_client_key`: a path is **never imported, for anyone, an administrator included**: a file may not make the node that reads it read a path); a program or socket upstream or forwarded server (`exec://`, `unix://`, `args`); a list address that is not `http://` or `https://`; a rule that says who made it; a time that is not a time; and whatever the checks of its kind refuse (an unknown name it refers to, a value out of range). A file that names one entry twice, or has more than the limit below, is refused as a whole (`422`) before any entry is looked at.
- `needs_value`: the file was written with a user name, password, header value or query value taken out (its header lists them in `values_removed`) and the entry has none now. It is **not created**: the file cannot hold the credential, and an upstream that works only with it would be created broken. Put the credential into the entry (a query value in an address, such as `?key=...`, or a header value; a proxy's or a list's address takes a user part as well, an upstream's `url` does not) and import again, or create the entry in the web UI.
- `left_out`: an expired quick rule or mute is not created.

**What an import does not read.** Only the ten kinds of the export are read, and each entry only as a new one: no file, no path and no program comes in through an import. A table that is not one of them is an unknown table and the whole file is refused: `[[dnsmasq_leases]]` is a node's own configuration (a path on that node's disk, node-local) and is never read from a settings file, so a file that holds one is refused before any entry is looked at, and the lease files the node has configured are not touched by an import. An import takes only what the file holds, and the export never writes a credential, so a file you did not edit brings none; one you put into the file yourself (a query value, a header value, a proxy's or a list's user part) is stored with a new entry as you wrote it, and is never compared with, or written over, what an entry that is stored here holds. Mutes (`anomaly_mute`) are read only when you ask for them with `--kind anomaly_mute`, as in the export.

**References.** A reference that resolves to nothing once the import is done (a device in a group that is neither stored here, nor defined by a config file, nor in the file; an upstream that an upstream group names as a member or in its `backup`) makes that entry `refused`, with the reason: upstreams are read before upstream groups, so a group may come before the upstreams it names in the file, but a group asked for without the upstreams it names (`--kind upstream_group` alone) is refused when this node has none of them. A reference that resolves only to something a config file on this node defines stays `add`, with a warning that names it: the entry then relies on that file keeping the definition. An upstream group's `backup` list follows the same rules as in the web UI (every name an upstream, listed once, not also a member of the group, no `ecs = "client"` upstream): a group that breaks one is `refused` with that reason, and a group that differs from a stored one of its name only in its `backup` (another list, none, or the same names in another order) is a `conflict`, never replaced. A write of a group with `backup` warns when a node of the cluster is on an earlier version, as it does from the web UI: the warning is in the preview and in the answer to the apply.

**One change.** Every entry to add is stored in a single transaction with a single configuration version, then the node reloads once. It is all or nothing for what is stored. If the reload fails after the entries were stored (rare: disk or memory trouble), the node answers with an error that names the entries and says they are "saved but couldn't be applied": they apply at the next reload or restart. On a node whose configuration comes from Git (`config_source = "gitops"`) the answer also holds the TOML to add to Git, one block per entry, so the import survives the next sync.

**A file that cannot be read.** It is refused as a whole, before any entry is looked at. A file that is not TOML says where the syntax breaks (the parser's line and column). A file that is TOML but holds a value of the wrong kind, or a table or field this version does not know, names the entry and the key it is at, the way the configuration loader names one: `rule[0].action` is the `action` of the first `[[rule]]` in the file, `client[2].match` the `match` of the third `[[client]]`, `telltale_settings.kinds` a key of the header. It gives no line, so search the file for the entry. A date-time written without quotes in a rule's or a mute's `expires` (`expires = 2030-01-01T00:00:00Z`) is read as the text it was written as, as a quoted one is. A file nested more deeply than settings ever are is refused with the line it happens on: a dotted name has at most 8 parts (`a.b.c` has three), and at most 12 arrays and inline tables sit inside one another. A file that makes more than 150,000 tables is refused the same way, with the line of the table past the limit and the advice to split it into smaller files or fewer entries (for a settings file, to export fewer kinds at a time, with `--kind`). A table is counted for each part of a `[table]` or `[[array of tables]]` header (`[a.b.c]` makes three, and every `[[client]]` row is one table), for each inline table, and for each part of a dotted key but the last (`a.b.c = 1` makes two). A table that is named again is counted again, as the parent that a nested header repeats is (`[[group.rewrite]]` names `group` again). The export of a large install (20,000 devices, 5,000 local names, 2,000 forwarded domains and 500 rules) makes about 28,000, and a configuration of 10,000 devices and 20,000 local records about 37,000: the limit is four times either. Rows that each name their parent table again count two, so a settings file of 2 MiB made only of the `left_out` rows of the header (the densest rows an export writes) makes about 55,000, which is 2.7 times below the limit, and 2 MiB of the densest rows of any other kind that names its parent again (an upstream with a table of headers, a group's rewrites, a schedule's windows) makes up to about 90,000, which is 1.7 times below it; none is refused. The limit is on the number of tables. The memory that reading a file takes follows the size of the file and what its tables hold (about 2 KB for a table with one key, and a few hundred bytes more for each further key), and it is freed when the file has been read. For a text of at most 2 MiB, which is what a settings file is, reading takes up to a few hundred MiB; for a larger text no such figure holds. The configuration files, and a configuration kept in Git, are read with the same three limits, but they are not limited to 2 MiB as a settings file is (a file in Git has the `cluster.git.max_bytes` of its source, at most 64 MiB; a configuration file has no size limit), so for those the memory follows the size of the text.

**Limits.** A file has at most 500 entries of the kinds read (more is refused: split the file or read some kinds at a time), and checking one takes at most 20 seconds. The checking cost grows faster than linearly with the number of entries, because each entry is checked on top of the ones before it: for a file with many local names the 20 seconds, not the 500 entries, is the limit, and the answer says so (split the file, or read some kinds at a time). A node checks one import at a time (a second request gets `503` and `Retry-After`), a preview included; a check that has started runs to its end, and holds that one place until then, even if the one who asked has stopped waiting. A cluster's replica refuses and names the primary, a cluster whose configuration authority is Git refuses (change the repository), and a node whose configuration is pinned by a rollout refuses to apply. Every applied import is audited as `settings.import` with the counts and the names by kind, never the file.

**Who can import.** An operator or an administrator, as a person. **No agent token can import**, whatever its scopes, and there is no MCP tool for it: moving settings between installs is for a person at a keyboard.

**Treat the file like a backup** (see above): an import brings its device names, MAC addresses and local names into the node it is read on. Delete the file when it has been used.

### Adding devices from a CSV
To add many devices at once, with their names and groups, from a spreadsheet or a router's, DHCP server's or IPAM's export, give a CSV file instead of a settings file. It **only adds** devices, and like any import it **cannot be undone**: take a backup first.

```csv
name,ip,mac,group,kind
Living room TV,192.168.1.42,,kids,tv
nas,192.168.1.10,aa:bb:cc:dd:ee:10,,
printer,192.168.1.11,,,printer
```

```sh
telltale backup create -o before-import.ttbk
telltale ctl import-devices devices.csv                          # preview: says what it would add, changes nothing
telltale ctl import-devices devices.csv --apply                  # shows the preview again, asks, then adds in ONE change
telltale ctl import-devices - < devices.csv                      # preview rows from standard input (pasted or piped)
telltale ctl import-devices - --apply --yes < devices.csv        # from standard input, --apply needs --yes
```
The question, `--yes`, the token (an operator's or an administrator's; **no agent token**) and the refusals of a replica, a Git-managed cluster and a pinned cluster are those of [a settings file](#importing-settings). Through the API it is `POST /api/v1/settings/import?format=csv` with the CSV as the body. A preview answers with `configVersion` and a `planHash`; an apply sends them back (`dryRun=false&planHash=...` with `If-Match`), and stores what the preview showed or nothing (`412`: preview again).

**In the web UI**, an administrator chooses the CSV in **Settings → Backup & restore → Import**, as a settings file: a name ending in `.csv` or `.tsv` is read as a CSV. The preview lists each device it would add (with what would be stored) or leave out, those that are left out or carry a note first; devices that are here already and unchanged are only counted. **Import** makes the one change.

**The file.**
- UTF-8 (in a spreadsheet, save as "CSV UTF-8"), at most 256 KiB, 2,000 rows and 500 devices. Comma, semicolon or tab, as the header line uses. A cell may be wrapped in double quotes, with a quote inside written twice. Messages count lines, so the header is row 1.
- A header row is required. **`name`** (or `hostname`, or `device`) and at least one of **`ip`** (also `ip address`, `ipv4`, `ipv6`, and `address` when there is no other IP column), **`mac`** (also `mac address`, `hwaddr`) or **`match`** (any of an IP, a network, a MAC or `id:<client-id>`). Optional: **`group`** (or `groups`) and **`kind`** (`tv`, `printer`, ...). Other columns are ignored, and the preview names them, so a misspelled header shows. Lines starting with `#` are skipped only above the header.
- Several addresses or groups go in one cell, separated by `|` or `;`. Rows with the same name are one device. If rows of one name give different MAC addresses or different IPv4 addresses (exports repeat names such as `iPhone`), they are refused: give the devices their own names, or put all the addresses of one device in one row.
- A network must have no host bits set: `192.168.1.5/24` is refused (write `192.168.1.5` for that host, `192.168.1.0/24` for the network). A row with no name is skipped and counted.

**Groups.** A group must exist already: a name that is not a group here refuses the whole file, so nothing is half-grouped. **A row with no group stores no group:** the device keeps the group of the network it is in (`[[group]] networks`), else `default`. Editing it later (the web UI, `PUT /api/v1/clients/{name}`, a settings file) keeps it that way while no group is chosen ([which group a device gets](devices-and-groups.md#groups-for-your-networks-vlans)).

**What happens to each device.** The preview lists for each new device the addresses, groups and kind that would be stored.
- `add`: the name and addresses are new.
- `unchanged` or `conflict`: the name is here already (a config file's names included). Nothing is ever replaced. An address another device holds is a `conflict` too.
- `conflict` also when the new entry would **take an address out of a network device's groups**: with `kids-net` = `10.0.5.0/24` in the group `kids`, a row naming `10.0.5.7` without `kids` is skipped, because that host would leave the kids' lists. With the same group it is added, and the preview says that the network device's name and quick rules no longer apply to it.
- `refused`: a row that can't be read (a bad address, an unknown kind or group). Nothing is stored while there is one.

**MAC addresses and client IDs win over IP addresses** when a query is identified, so a new entry that has one can take another device's queries. A MAC address that this server sees at another device's address is a `conflict`. That check is **best effort**: it uses what this node sees at that moment (its neighbor table and your routers' lists), not other nodes', and in Kubernetes it may see nothing. A MAC address that is not seen at an IPv4 address (not at all, or over IPv6 only) can't be checked, and a client ID can't be checked at all: the preview says so. It also says when a device's name reads as an address, because a quick rule that lists that address would then apply to the device.

## Support package
When something goes wrong, the most useful thing to attach to an issue is a **support package**: one `.tar.gz` with what a maintainer needs to see, and nothing that identifies you. It holds build and platform facts; your settings without secrets; the cluster view and its timeline; health checks and listener checks; upstream state; list names and counts (no domains); a snapshot of the metrics; aggregate statistics; this node's recent log; and the newest [watchdog dump](#when-a-node-stops-answering-the-watchdog), if the node wrote one (without its log lines at the `strict` level). Nothing is uploaded: you make it, look it over, and attach it yourself.

**Making one**
- In the web UI: **Settings → Backup & restore → Support package** (admins). **Preview what it holds** lists every file with its size and what would be replaced; **Make the package** downloads it.
- From a shell: `telltale support-package` (it asks the running node, with an admin's API token in `TELLTALE_TOKEN` or `--token-file`). Add `--list` to see what it would hold and write nothing.
- With no token, or with `--offline`, it is made from the configuration files and the log files instead, without asking a running node: use that when the node won't start. It has no live state (no cluster, health, upstreams, or metrics), and says so.
- Over the API: `POST /api/v1/system/support-package` with `{"level": "strict"}` (admin; `?dryRun=true` answers with the manifest only; `"cluster": true` for every node's part). It isn't an MCP tool and no agent scope covers it.

```sh
telltale support-package                               # strict (the default): ./telltale-support-<node>-<time>.tar.gz
telltale support-package --level standard --query-sample 200 --reveal pi
telltale support-package --keep-map map.txt            # also write what each pseudonym stands for (keep it private)
telltale support-package --offline -c /etc/telltale/telltale.toml
telltale support-package --cluster                     # every node's part, in one package
```

**A package for the whole cluster** (`--cluster`, or "Every node in the cluster" on the page)
- The node you ask makes a key for this one package and sends it to every reachable node over the cluster's own authenticated connection (it is never stored). **Each node makes and redacts its own part**, so no real name or address crosses the network, and sends it back compressed. The package holds `nodes/<node>/` for each, laid out like a package from that one node, and a `MANIFEST.json` that lists every node and whether it answered.
- A device, group, or host has **the same pseudonym on every node** (`device-a3f9c2e1`: a few bytes of a keyed hash, so the nodes agree without comparing notes), and addresses are permuted the same way everywhere. A single-node package numbers its names instead (`device-3`).
- A node that doesn't answer in 45 seconds, is older than this feature, is busy making another package, or has no open connection is listed as missing, with a fixed reason; the rest of the package is complete. Ephemeral members (pods that come and go) are asked like the others but can't ask.
- The 20 MiB cap is shared: each node's part gets an equal share, the largest files are cut first, and a part is also cut to fit what the cluster connection carries (about a mebibyte compressed). The manifest says what was cut.
- Not with `--keep-map` (there is no map: the names never leave their nodes), and not with `--offline`.

**Levels** (`--level`, or the choice on the page)
| Level | What it does |
|---|---|
| `strict` (default) | IP and MAC addresses, host, device, client, group, node, pod and namespace names, e-mail addresses, URL hosts, home paths, account and token names, the cluster's name, cluster and node IDs, and the names of your block and allow lists become pseudonyms (`device-1`, `group-2`, `account-1`, `list-1`, `id-1`, `10.4.7.9`). No query names, no local zone contents, no free text (a maintenance or pin reason and a Git commit's message read `<omitted>`); the log has warnings and errors only. |
| `standard` | As strict, except that configured lists keep their names; plus the log's INFO lines, top lists with pseudonymized names, and (with `--query-sample N`, up to 1,000) a sample of recent queries with their names pseudonymized. Reasons typed by a person are kept, with the names in them replaced. |
| `none` | Real values. Secrets are still removed. Read it before you share it. |

At `strict` and `standard` an address, URL, host name, e-mail address or MAC address is always redacted whole; a configured secret inside one removes all of it (`<secret>`). Nodes' names and labels, the peers' included, are replaced too. An account or token name that is an everyday word of TelltaleDNS's (`admin`, `cluster`, `queries`, `primary`, ...), is all digits, or is shorter than three characters is replaced only where a log line or an event says it is a name. Only the first 1,000 account and token names are searched for everywhere (those the log mentions come first); with more, the manifest says so.

In every level **secrets are removed**: passwords and hashes, API and session tokens, two-factor secrets, OIDC client secrets, private keys, the bootstrap secret, and credentials in URLs. A setting that holds a secret (an OIDC `client_secret`, an upstream's extra headers) is dropped, a `*_file` setting keeps its path and never the file's content, and a setting nobody classified is dropped and named in the manifest. `--reveal NAME` (repeat for several) keeps one name readable.

**What stays readable:** the names of upstreams, upstream groups, routers, schedules and log sinks, and of sign-in providers. They are labels a maintainer needs to follow the package; `--level strict` does not hide them. Blocked services' IDs stay too. Your lists' names stay at `standard` and `none`; at `strict` each list is `list-N`, the same in every file, so a failing list can still be followed (`--reveal NAME` keeps one). A list called an everyday word (`ads`, `kids`, ...), shorter than three characters, or with the same name as an upstream, a router, a schedule, a log sink or an alert rule is replaced where the package says it is a list, not in every sentence. Names too common to identify anyone (`default`, `home`, `site`, `node`, `cluster`, ...) stay as they are too.

**Names the package can't know by their shape** (accounts, tokens, removed lists, nodes that have left) are taken from your settings database and from the places TelltaleDNS writes them in its own events and log lines. So are the names in [settings set aside](cluster.md#settings-set-aside); a package reads up to 1,000 of those entries, and the manifest says when there are more. A message that mentions one some other way is caught only if the name is also in one of those places. Account and token names that are ordinary words (`admin`, `root`, `read`, ...) are replaced where a line says they are a name, not everywhere. An offline package reads only the set-aside names from the database and otherwise uses the log's own wording. At `strict`, an error from saving or syncing a cluster's settings reads `<omitted>` where it quotes a value or names a file.

**Pseudonyms** are the same inside one package (`device-3` is one device in every file) and can't be turned back into the real value from the package. They keep what triage needs: two addresses on one /24 (or /64) stay on one, a private address stays private and a public one stays public, loopback, link-local and the well-known public resolvers (1.1.1.1, 8.8.8.8, 9.9.9.9, ...) stay as they are, and a MAC keeps its maker (its first three bytes) unless it is a randomized one. A public domain name keeps its last label (`site-4.com`); URL paths keep their words (`/dns-query`) and lose anything with a digit or a capital. `--keep-map FILE` writes the pseudonym map (`pseudonym<TAB>real value`) to a file only you hold; in the web UI **Let me download the key to the pseudonyms** keeps it in the node's memory for one download within ten minutes (never on disk). It has your real names: don't attach it.

**What's inside**
- `MANIFEST.json` lists every file, which part wrote it, whether it is whole (`ok`, `truncated`, or `missing`, with the reason), and how many values of each kind were replaced or removed (counts, never the values); `README.txt` says what the level means.
- A part that is slow or fails (each has five seconds; the whole run, 30) is marked `missing` and the rest is complete. The package is at most 20 MiB: over that, the largest files are cut first (the newest log lines are kept). It runs on a worker thread and never touches the query path.
- Free text (log lines, error messages) is redacted by pattern: the names and secrets your settings hold are replaced wherever they appear, then addresses, MACs, e-mail addresses, URLs, host names, home paths, PEM blocks and long token-looking strings are caught by shape. That is best effort, not a guarantee: look it over.

**The log.** No platform lets a process read its own stderr back (a systemd unit has no journal access, a container's log is outside it, the Helm chart's root file system is read-only), so TelltaleDNS keeps its own small log: the last 2,000 lines at INFO and above in memory from the first line it logs, whatever `TELLTALE_LOG` says, and two rotating files of about 1 MiB under `<data_dir>/logs/` (directory `0750`, files `0640`), so lines from before a restart reach the package. About 21 KB a day on a quiet node. The files are **not** redacted (they hold client addresses): the package redacts when it is made. `[support] persist_logs = false` keeps only the in-memory lines (read at start); a read-only data directory does the same on its own and the manifest says so. Writing the log never blocks DNS: a full queue drops the line and counts it.

**Who can, and the record.** Admins only. Each package is recorded in the audit log as `support.package` (the level and counts, never the content) and each map download as `support.package.map`. One package at a time per node (a second request gets 409).

## When a node stops answering (the watchdog)
Rarely, a process can hang with its service still `active`: DNS, the web UI, the metrics and the cluster port all go quiet and nothing exits, so nothing restarts it. A **watchdog** looks for that. A thread of its own, outside the runtime that serves everything, makes two checks every 5 seconds: the runtime can run a task, and this node's own first UDP listener answers a question (`probe.telltale.invalid`, the name the listener checks use; it is answered without asking an upstream and kept out of the query log and analytics). When a check hasn't passed for `stall_secs` (60 by default), the node is called stuck. The watchdog then writes a **dump** and, by default, ends the process with exit status 70 so its supervisor starts it again: systemd (`Restart=on-failure`, which the unit has), Docker or Podman Compose (`restart: unless-stopped`), or Kubernetes (a container restarts). A node started by hand in a terminal just exits. With `unless-stopped`, Docker doesn't start a container again once it has marked it as manually stopped, and a reload signaled through Docker sets that mark: see [Reload in Docker](#reload-in-docker).

```toml
[watchdog]                  # restart-only; each node has its own
enabled = true
stall_secs = 60             # 20 to 600
action = "restart"          # "dump": write the dump and keep running
max_restarts_per_hour = 6   # past it, no restart: the dump and the log say so; 0 never restarts
```

It watches only whether the node answers. A node that is slow, or busy for a few seconds, still passes; one that is stuck never does. A restart is limited to `max_restarts_per_hour` (counted from `<data_dir>/watchdog/restarts`), so a false alarm can't become an endless loop.

Know its limits. Past `max_restarts_per_hour` (6) restarts in an hour, a node that is still stuck stays stuck: it is not restarted again, and the watchdog says so. The dump's first line reads `TelltaleDNS watchdog dump: restart cap reached; not restarting`, the log gets one error line with the words `restart cap reached; not restarting` (again every hour while the node stays stuck, with no new dump) and one line when the node answers again by itself, and `telltale_watchdog_restart_cap_reached_total` counts these stalls since the process started (it starts again at 0 when the node restarts, so the log and the dump are the record, not the counter). A stuck runtime can't answer a scrape, so the counter shows after the node recovers, or while only its UDP listener is stuck; otherwise alert on the node's scrape failing, and read the log and the newest dump. A partial stall, where one worker of several is blocked and the others still run tasks, isn't seen, because the runtime check still passes. And recovery takes about a minute (`stall_secs` plus the restart), during which TCP, DoT, DoH, DoQ and every query the cache can't answer go unanswered. It is the backstop for a hang nobody has found yet. One cause is closed: a cluster read, such as a replica's read of its primary, can no longer wait on a stuck runtime for ever; it gives up at its deadline (ADR-174).

**The dump** is `<data_dir>/watchdog/hang-<UTC time>.txt` (directory `0750`, files `0640`, the newest five kept). It says which check failed and for how long, the build, the uptime, memory and load, every thread (its name, state, what the kernel has it waiting on, its CPU time), **each thread's stack as raw addresses**, the executable's mappings, and the last 200 lines of the log (see Support package). It holds no client data and no settings. A support package includes the newest dump. The log says at start when the previous run ended by the watchdog, and `telltale_watchdog_last_action_timestamp_seconds` holds the time.

**Reading the stacks.** The release binary is stripped, so the dump has addresses, not names. Every release and edge build publishes the matching debug file next to the binary, `telltale-<arch>-linux.debug.zst` (`x86_64`, `aarch64`, or `armv7`), covered by the signed `SHA256SUMS`. Take the one from the same release or edge build as `telltale --version` shows, then:

```sh
zstd -d telltale-x86_64-linux.debug.zst -o telltale.debug
addr2line -e telltale.debug -f -C -i 0x4a1b2c3 0x4a1b2d4      # function and file:line for each address
```
The addresses are the ones in the dump, as they are in a static (non-relocated) binary; if the mappings show the binary loaded at a base other than `00400000`, subtract that base first. The first frame of each thread is the call it is stuck in, and the next ones are who called it. A thread that shows "no answer" couldn't run the handler at all, which means it is stuck inside the kernel. Attach the dump (or the support package) to an issue.

**Metrics:** `telltale_watchdog_enabled`, `telltale_watchdog_check_age_seconds{check="runtime"|"listener"}` (seconds since each check last passed: near `stall_secs` means the node is about to be called stuck), `telltale_watchdog_last_action_timestamp_seconds`, and `telltale_watchdog_restart_cap_reached_total` (stalls that found the restart limit used up).

## Reload without restarting
Edit the config file, then send `SIGHUP` (`kill -HUP <pid>`; with Docker see [Reload in Docker](#reload-in-docker)). A `SIGHUP` sent while the node is still starting is kept, and the reload runs once it is up:
- The whole config is validated first. If anything is wrong, the errors are logged and the **previous configuration keeps serving**.
- Applied immediately, with no dropped queries: upstreams, groups, routes, local records and hosts files, `[access]` (the web UI, API and metrics listeners follow it too: DNS follows at once, and these listeners follow when the reload finishes, which can be up to the listener drain time later when the same reload also moves a `[[listen]]` entry. A list that leaves out your own network refuses you there as well: edit the file and send `SIGHUP` again (a signal, so it still works) or restart. The same listeners answer the health probes, Prometheus scrapes and the update health check, so keep those addresses in the list), `[ratelimit]`, `[special]`, and `[[listen]]` (new listeners are bound before removed ones are closed, so a listener other than plain UDP (tcp, dot, doh, doq, doh3) that moves between the wildcard address and one address on the same port needs a restart, and so does a change of protocol on one port, such as `tcp` to `dot`; see "Port 53 already in use").
- **A listener that can't bind** (a port another program holds, an address this machine doesn't have, a certificate file that isn't there yet) stops nothing else: every other `[[listen]]` entry is bound, and removed ones are closed. One error line names each listener that failed and why, then an info line, `DNS listeners after the reload`, lists every listener that serves.
  - **A protocol with a listener that could not be bound in a reload keeps all of its listeners that the reload would have closed:** a failed move (of UDP, TCP, DoT, DoH, DoQ, or DoH3) keeps the old address answering, also when that protocol has other addresses, such as one per address family. A warning and the error name each one kept (`... is kept: ... (fix the cause and reload)`). The cost: when two listeners of one protocol move in one reload and only one move fails, the other's old address is kept too (its port stays held) until a reload where everything binds. A listener that holds the port a failed one needs is kept the same way; a restart applies that change when the port was in use, and for any other failure the error says to fix the cause first.
  - **New certificate files are read first.** For a listener whose settings changed on the same address (dot, doh, doq, doh3), if its new certificate or key can't be read, the old listener keeps serving with its previous settings, untouched.
  - **Otherwise the old listener is closed just before the new settings bind**, since two sockets can't share the address. While its open connections finish (up to the idle timeout, 10 s by default, or about 30 s for a client that stalls in a PROXY header, a TLS handshake, or a write), new connections to that address wait and are then reset; only between the close and the bind (well under a millisecond) are they refused. A drain longer than a second is logged. If the new settings can't bind, the previous ones are bound again at once (for doq and doh3, once the old endpoint lets its UDP port go: usually within a second, but a client still connected during the close can hold the port longer) and the address serves as before; if even that fails, the error says that nothing serves it.
  - Fix the cause and reload again.
- Applied at the next restart (a warning names them): `[cache]`, `[telemetry]`, `[node]`. The cache is kept across reloads, so warm answers aren't lost.
- Upstream health starts fresh after a reload that changes `[[upstream]]`, `[[upstream_group]]`, `[[route]]`, or `[[listen]]`, and is re-learned within a few queries. Any other reload, a change of groups (their own `upstreams` or `priority`) included, keeps the running upstreams, with their health and open connections, and routes over them as the new configuration says.

### Reload in Docker
Signal the process from the host (Linux):
```sh
sudo kill -HUP "$(docker inspect -f '{{with .State.Pid}}{{.}}{{end}}' telltale)"
# with Compose, in the folder of compose.yaml:
sudo kill -HUP "$(docker inspect -f '{{with .State.Pid}}{{.}}{{end}}' $(docker compose ps -q telltale))"
```
The template prints the process ID only when there is one. For a container that is stopped, not started yet, or restarting, it prints nothing, and `kill` fails without signaling anything: a container that is restarting has nothing to reload yet, and reads the file when it starts.

**Not `docker kill -s HUP` or `docker compose kill -s HUP`:** Docker marks a container signaled that way as manually stopped, whatever the signal. It keeps running, but with `restart: unless-stopped` Docker then doesn't start it after a reboot, a Docker restart, or a crash. To see whether that has happened (as root): `grep -o '"HasBeenManuallyStopped":[a-z]*' /var/lib/docker/containers/$(docker inspect -f '{{.Id}}' telltale)/config.v2.json`. `docker restart telltale` (or stopping and starting it) clears the mark. Where the host can't signal the process (Docker Desktop), use `docker restart telltale`: that is a restart, not a reload, so the node stops answering while it restarts.

## Stop
`SIGTERM` or `SIGINT` (Ctrl-C) shuts down gracefully, also when it arrives while the node is still starting (it is kept, and the shutdown below runs once the node is up). A stop during a cluster join ends the join and stops the node at once (exit 0): it isn't ready yet, so there is nothing to drain. Otherwise:
1. `/readyz` turns 503, so load balancers stop sending new queries.
2. TCP listeners stop accepting and finish the queries already received.
3. Upstream lookups still in flight get up to 3 seconds to complete and reply.
4. UDP workers stop.

For planned downtime longer than a restart, [put the node in maintenance](safe-changes.md#taking-a-node-down-for-maintenance) first: balancers move away early, and no alert fires while it's off.

In Kubernetes, pair this with a short `preStop` sleep so endpoints are removed before the drain begins (the Helm chart will set this).

## Logging
Logs go to stderr. Set the level with `TELLTALE_LOG` (`error`, `warn`, `info` (default), `debug`, `trace`).
