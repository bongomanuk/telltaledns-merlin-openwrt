# Running on Kubernetes

The Helm chart, scaling the resolver pods, and Kubernetes workloads as devices.

Back to [running.md](../running.md).

## Kubernetes (Helm)
The chart is published with every release as an OCI artifact (k8s 1.26+, amd64 and arm64).
Use a release version, or `0.1.0-edge.<n>` builds that follow `main`. Its source is in
`deploy/helm/telltale`, and `helm install telltale deploy/helm/telltale` from a checkout works too:
```sh
helm install telltale oci://ghcr.io/paimonsoror/charts/telltale --version <version> \
  -n telltale --create-namespace \
  --set service.dns.annotations."metallb\.universe\.tf/loadBalancerIPs"=192.168.1.53
kubectl -n telltale get svc telltale-dns          # EXTERNAL-IP: point clients (DHCP) here
dig @<EXTERNAL-IP> example.com                    # check it answers before you point DHCP at it
```
A fresh install forwards the names it doesn't answer itself (see **Forwarding out of the box** below), so that `dig` answers.
**Every option** is in the chart's commented values file:
`helm show values oci://ghcr.io/paimonsoror/charts/telltale --version <version> > values.yaml`
(or [`deploy/helm/telltale/values.yaml`](../../deploy/helm/telltale/values.yaml); the site's
[Helm values](https://paimonsoror.github.io/telltaledns/helm-values.html) page lists each key
with its default). Keep only what you change in your own file and install with `-f my-values.yaml`;
the chart's schema rejects a mistyped value with its path.
- **One LoadBalancer Service, UDP and TCP 53**, with `externalTrafficPolicy: Local` so the query log and per-device rules see real client addresses (verified in CI: a query through the LoadBalancer is logged with the sender's address). `Cluster` hides clients behind node addresses, and the install notes warn about it. Use your LB's annotation for a fixed IP: MetalLB `metallb.universe.tf/loadBalancerIPs`, Cilium `io.cilium/lb-ipam-ips`, kube-vip `kube-vip.io/loadbalancerIPs`.
- **`hostNetwork: true`** answers on port 53 of the node itself (no LoadBalancer, MAC addresses visible). Binding 53 there needs root with only `NET_BIND_SERVICE` kept; on Ubuntu nodes turn off systemd-resolved's stub listener first. k3s's CoreDNS doesn't conflict.
- **The UI and API**: `service.api.type: LoadBalancer`, or `ingress.enabled` with `ingress.host` (set `[api] trusted_proxies` in `config` to your ingress's network; with `disable_local_login`, read **Break-glass sign-in** under Users and sign-in first: where the ingress hides the client address, address checks can't be trusted). Without `ingress.tls.secretName` the Ingress has no `tls` block and serves plain HTTP unless your ingress controller supplies a certificate: set it (with your issuer's annotation) before you create the first admin, whose password crosses the network as you reach it. The install notes say so as well.
- **Configuration**: `config:` is merged after the chart's own settings (listeners, data directory, ports): upstreams, lists, groups, `[auth.oidc]`, everything in `docs/configuration.md`.
- **Forwarding out of the box**: `defaultUpstreams.set` (default `cloudflare-quad9-tls`, the guided installer's first choice: `cloudflare` and `quad9` over DNS over TLS, group `default`, whichever answers faster) is added after `config` in the same file when `config` has no `[[upstream]]` and no `[[upstream_group]]` of its own. Only the array forms count (`[[upstream]]`, `[[ upstream ]]`, `upstream = [`): a route's `upstream_group = "x"` and a commented-out entry don't. Names the release doesn't answer itself, block or find in its cache then go from the release's address to Cloudflare and Quad9, which see them under their own privacy terms; the transport is encrypted, so the network between can't read them, and each query goes to whichever of the two answers faster, so both may see some. It needs outbound TCP 853: on a network that blocks it use `cloudflare-quad9-plain` (plain DNS on port 53). `defaultUpstreams.set: ""` keeps none, and a name that is not local, blocked or cached is then refused (the node still reports healthy). A `config` that names an upstream or a group gets no default set: its `10-values.toml` is your `config`, verbatim. The check reads the array forms with plain keys, so a quoted key (`[["upstream"]]`) is not read: the defaults are then added next to it, and a name used twice stops the node with "duplicate upstream name" (set `defaultUpstreams.set: ""` if you write it that way); and `[[upstream]]` at the start of a line inside a multi-line string counts, so the defaults stay out. Upstreams made in the web UI under other names work as before (the two defaults then show as extra "config file" upstreams), and a group `default` made there overrides the file's. Check with `dig @<EXTERNAL-IP> example.com` before you hand the address to DHCP.
- **Configuration from Git**: `configSource: gitops` (or `file`) writes `[cluster] config_source` in the chart's own settings file, so every pod says it; the default is empty, which writes nothing (the pods say `file`) and renders what the chart always rendered. With `gitops`, a change made in the web UI or the API shows the TOML to add to Git ([Keep it in Git](web-ui-api-and-agents.md#changing-the-configuration-in-the-ui)), and in a cluster whose configuration authority is `gitops` a node that doesn't say `gitops` only coordinates when it is elected. A `config_source` under `config:` wins over the value, since `config:` is read after the chart's own settings. The schema refuses any value but empty, `file` and `gitops`.
- **Volume size and the query log**: the volume (`persistence.size`, 2Gi by default) holds the filter snapshots, downloaded lists, `state.db`, the rollups and the query log, which is 15 to 25 bytes per logged query on disk on a busy node (a quiet resolver pod ships small parts, which cost several times more per query). So the log's days of history are about `retention bytes ÷ (queries a day × bytes per query)`, and the chart caps `[telemetry.qlog] retention_bytes` on a chart-created volume when the cap is under the node's default of 2 GiB (never under 64 MiB): half of the volume in `mode: allInOne`, a third in `mode: scaled` (the controller's own log and the logs its resolver pods ship share the volume). A 2Gi volume gets 1 GiB (715827882 bytes in `mode: scaled`); the cap applies up to a volume of under 4Gi (under 6Gi in `mode: scaled`). A larger volume, an `existingClaim` (the chart doesn't know its size) and `persistence.enabled: false` get no line, so the node's 2 GiB default and 30 days apply. Set `qlog.retentionBytes` (`512MiB`, or bytes) to write another size; a `[telemetry.qlog]` in `config` wins. The cap bounds each directory of the log (the controller's own and one per resolver pod that ships its log), not their sum, so in `mode: scaled` size the volume for the controller's log plus a share per pod. `resolvers.shipIntervalSeconds` (empty: the node's 300 seconds) sets how often a resolver pod ships its log: a shorter interval loses less when a pod is replaced and makes more, smaller parts.
- **Secrets**: `auth.bootstrapAdmin.existingSecret` creates the first admin (keys `username` and `password` or `password-hash`); `secretMounts` mounts Secrets at `/etc/telltale-secrets/<name>` (for example an OIDC `client_secret_file`).
- **Monitoring**: `serviceMonitor.enabled`, `prometheusRule.enabled` (down, all upstreams down, SERVFAIL rate, lists whose last good copy is over 48 hours old and whose latest refresh failed, lists that have never loaded, dropped telemetry, masked client IPs, device anomalies, expiring certificates), and `grafanaDashboard.enabled` (a ConfigMap for the Grafana sidecar). The listener certificate alert fires under `prometheusRule.certExpiryDays` days and the cluster certificate alert under `prometheusRule.clusterCertExpiryDays` (both default 14): lower the first for [short-lived certificates](monitoring.md#short-lived-certificates).
- **`networkPolicy.enabled`** limits who may query (`dnsFrom`), reach the UI (`apiFrom`), scrape (`metricsFrom`), and — in `mode: scaled` — join the cluster port (`clusterFrom`, on top of this release's own pods).
- **Encrypted DNS**: `encrypted.dot.enabled` (853), `encrypted.doh.enabled` (443, plus `encrypted.doh.http3`), and `encrypted.doq.enabled` add DoT, DoH, and DoQ to the DNS Service; the certificate comes from `encrypted.tls.secretName` or a cert-manager `Certificate` (`encrypted.tls.certManager.issuerRef` and `dnsNames`; add a wildcard for client IDs) and is reloaded when renewed. `encrypted.proxyProtocol` accepts PROXY protocol v2 on TCP, DoT, and DoH.
- **One replica or many.** `mode: allInOne` (the default) is one StatefulSet with a volume for lists, the query log, and users. **`mode: scaled`** adds resolver pods:
  ```sh
  helm install telltale deploy/helm/telltale -n telltale --set mode=scaled --set resolvers.replicas=3
  ```
  - The StatefulSet becomes the cluster's **controller**: it creates the cluster on first start, keeps the volume, and serves the UI and API.
  - Each **resolver pod** joins it automatically with a Secret the chart generates (48 random characters; with `cluster.bootstrapSecret.existingSecret`, use at least 32, or the log warns). It takes the controller's configuration and compiled lists, and ships its query log to the controller's volume.
  - Resolver pods are trusted less than the controller: they never get the cluster's signing key, can't vote or be promoted, can't step the primary down, and can't change anything on other nodes (forward configuration changes, pause blocking, or flush caches). Make those changes on the controller.
  - A resolver pod reports ready only once it has the configuration, so it never answers unfiltered. Pods come and go: one that's gone for `resolvers.ephemeralTtlSeconds` (default 600) leaves the cluster's list of nodes. The Cluster page shows them grouped by site ("k8s: 3 resolver pods").
  - The DNS Service spreads queries over the controller and every resolver pod by default. Set `service.dns.includeController: false` to send DNS exclusively to the resolver pods and keep the controller dedicated to the web UI, API, filter lists, and storage (see [Scaling in Kubernetes](#scaling-in-kubernetes)).
  - **A node outside Kubernetes** (a Pi) can join the same cluster:
    - expose the cluster port with `cluster.service.type: LoadBalancer`;
    - list that address in `cluster.advertise` (e.g. `["https://192.168.5.100:9443"]`);
    - create a token on the controller (`kubectl exec sts/telltale -- telltale cluster token create --url https://192.168.5.100:9443 -c /etc/telltale/00-chart.toml -c /etc/telltale/10-values.toml -c /etc/telltale/20-controller.toml`);
    - then run `telltale cluster join <token>` on the Pi.
  - **Staged rollouts** (off by default): `cluster.rollout.canaries: [ephemeral]` gives each change
    to the resolver pods (with the controller) first and to a node outside Kubernetes after a
    5-minute bake, pinning the cluster back if the pods start failing. See
    [Rolling a change out in stages](safe-changes.md#rolling-a-change-out-in-stages).
  - With Argo CD (which can't keep a generated Secret stable), create the join Secret yourself and set `cluster.bootstrapSecret.existingSecret`. A changed secret applies without restarting the controller.
  - **One resolver pod on every node:** `resolvers.kind: DaemonSet` runs the resolver pods as a
    DaemonSet (one on every node that `resolvers.nodeSelector`, `resolvers.affinity` and
    `resolvers.tolerations` allow) instead of a Deployment with `resolvers.replicas` pods. See
    [Scaling in Kubernetes](#scaling-in-kubernetes).
  - `mode: scaled` with `hostNetwork: true` is refused: the controller and a resolver pod on
    one node would both bind port 53.
  - **Don't raise the replica count of a workload that shares one volume.** Every copy would
    share one node identity, `state.db`, and query log. Each TelltaleDNS process locks its data
    directory (`<data_dir>/telltale.lock`) for as long as it runs. A second process pointed at
    the same directory waits up to 10 s for it, then exits with an error naming the holder (pid,
    host or pod, and since when). The lock is released when the process exits, even after a
    crash. Use `mode: scaled` for more pods. With your own manifests, give a single-volume
    Deployment `strategy: Recreate`, or the new pod can't start until the old one stops.
- **Upgrading to 0.14 from 0.13 or earlier.**
  - A release whose `config` has no upstream starts forwarding to Cloudflare and Quad9 over TLS (see **Forwarding out of the box**); `defaultUpstreams.set: ""` keeps none. A release whose `config` names an upstream or a group gets no default set; its ConfigMap differs from 0.13's only by the query-log cap below (a volume of the size that gets no cap, an `existingClaim` and `persistence.enabled: false` render it byte for byte as before).
  - In `mode: scaled`, the resolver Deployment gains the soft spread (its pods roll once) and a PodDisruptionBudget `<release>-resolver` appears. On a single-node cluster set `resolvers.podDisruptionBudget.enabled: false` in the same change as the chart bump, or `kubectl drain` of that node will wait. `mode: allInOne` renders every object as before, apart from the query-log cap below.
  - A chart-created volume gets a query-log cap: half of it in `mode: allInOne` when that is under 2 GiB (a volume of 2Gi to under 4Gi), a third in `mode: scaled` (a volume of 2Gi to under 6Gi, so a scaled 2Gi volume gets 715827882 bytes). If the log is larger than the new cap, the oldest segments go once, on the first retention pass after the upgrade. An `existingClaim`, `persistence.enabled: false` and larger volumes are unchanged.

### Scaling in Kubernetes
- **`allInOne` or `scaled`.** `allInOne` is one pod with one volume. It's simple, and it's
  enough for a home network: one pod answers tens of thousands of queries per second.
  `scaled` adds resolver pods for availability: a pod can restart or move while the others keep
  answering. The controller keeps the volume (users, the query log, lists) and the
  configuration. Resolver pods hold no state, so add or remove them freely
  (`resolvers.replicas`, or one on every node with `resolvers.kind: DaemonSet`, below).
- **Don't raise `replicas` on a workload with one volume.** The pods would share one node
  identity, `state.db`, and query log. The data-directory lock stops the second pod (see
  above), so use `mode: scaled` instead.
- **Each pod has its own cache and rate limits.** A new pod starts with an empty cache, so its
  hit rate is low for its first minutes. The Cluster page shows each pod's hit rate. Per-client
  rate limits apply per pod, so a client spread over three pods can send up to three times the
  limit.
- **Spread the pods.** With `externalTrafficPolicy: Local` (needed to see real client
  addresses), each Kubernetes node sends queries only to its own pods. A Deployment's pods
  carry a soft topology spread by default (`resolvers.spread`: `kubernetes.io/hostname`,
  `maxSkew: 1`, `ScheduleAnyway`), so the scheduler prefers different nodes and still places
  them on a cluster too small for it. Use `resolvers.affinity` (for example podAntiAffinity on
  `app.kubernetes.io/component: resolver`) to require it, or run one on every node with
  `resolvers.kind: DaemonSet` (next; it needs no spread). The Cluster page's **Load balance**
  check flags a pod that takes more than twice its fair share of its site's queries.
- **Node drains and the resolver PodDisruptionBudget.** A Deployment of two or more resolver pods
  gets a PodDisruptionBudget (`resolvers.podDisruptionBudget`, on by default): one pod may be
  down at a time (`maxUnavailable: 1`, or set `minAvailable`), and a pod that is not ready (the
  controller is down) stays evictable (`unhealthyPodEvictionPolicy: AlwaysAllow`, Kubernetes 1.27
  and later). On a multi-node cluster `kubectl drain` waits for a replacement pod to be ready on
  another node before it takes the next. **On a single-node cluster** the replacement can't be
  scheduled while the node is cordoned, so the drain waits for ever: set
  `resolvers.podDisruptionBudget.enabled: false` there, also under Argo CD or Flux. The chart
  decides this from its values alone (it never reads the cluster), so the same values render the
  same objects under `helm template`. A DaemonSet and a Deployment of fewer than two pods have
  none. The controller (one pod) has none by default, because `minAvailable: 1` on one pod
  refuses every eviction; set `podDisruptionBudget.enabled: true` to make automated node
  upgrades stop and ask.
- **Autoscaling.** The chart ships no HorizontalPodAutoscaler (ADR-295): resolver pods are
  ephemeral members with cold caches, joins are limited to 30 a minute, and
  `externalTrafficPolicy: Local` ties queries to nodes. Use `resolvers.kind: DaemonSet` for one
  pod per node, or run your own HPA on the resolver Deployment; Helm's `resolvers.replicas` then
  fights it on every upgrade (Argo CD: `ignoreDifferences` on `/spec/replicas`).
- **One resolver pod on every node (`resolvers.kind: DaemonSet`).**
  ```yaml
  mode: scaled
  resolvers:
    kind: DaemonSet          # Deployment (the default) or DaemonSet
    nodeSelector:
      topology.kubernetes.io/region: home
  service:
    dns:
      type: LoadBalancer
      externalTrafficPolicy: Local
  ```
  - **When to choose it.** When each Kubernetes node should answer the devices in front of it:
    the DNS address is announced from every node, each site has its own nodes and its own
    address, or a Service with `internalTrafficPolicy: Local` sends each node's queries to its
    own pod. A Deployment gets there only with a replica count kept equal to the node count, a
    required anti-affinity and a strategy without surge, and a new node gets no pod until you
    raise the count. With the DaemonSet a node that joins the cluster gets its resolver pod,
    and one that leaves loses it, without a values change. Stay with the Deployment when a few
    pods are enough for a cluster of many nodes. The controller accepts 30 joins a minute
    ([Joins](cluster.md#clusters)), so where a DaemonSet starts more than 30 pods at once
    (an install, a kind switch, a grown node pool), the rest join over the following minutes:
    stage a large cluster with `resolvers.nodeSelector`.
  - **Which nodes.** Every node that `resolvers.nodeSelector`, `resolvers.affinity` and
    `resolvers.tolerations` allow. Control-plane nodes usually carry a taint, so they get a pod
    only with a toleration for it. `resolvers.replicas` is not used. Leave out a required
    podAntiAffinity between resolver pods: a DaemonSet runs one pod per node already, and that
    rule would leave a rollout's new pod pending on the node of the pod it replaces.
  - **The same pods.** They join the controller, take its configuration and lists, and ship
    their query log, exactly as the Deployment's pods do, and the DNS Service, the
    NetworkPolicy, the metrics Service and the alert rules select them the same way. They are
    not on the host network: they listen on `dnsPort` and the DNS Service maps port 53 to it,
    so a namespace under the `restricted` Pod Security Standard can run them.
  - **Rollouts: the new pod first.** A rollout goes one node at a time: the node's new pod
    starts and joins, then the old one stops, as with the Deployment, so every node has a
    ready resolver pod throughout. A node runs two resolver pods for a few seconds and needs
    room for both; where it has none, the new pod stays pending, the old one keeps answering,
    and the rollout waits there. A pod that is deleted or crashes still leaves its node
    without one until it's back: give devices a second DNS server (another node's address, or
    a node outside Kubernetes) if that matters.
  - **Node maintenance.** `kubectl drain --ignore-daemonsets` leaves DaemonSet pods in place
    (without the flag drain stops at them), so a drained node keeps its resolver pod and keeps
    answering until it goes down. To take a node's DNS away first, put its pod in
    [maintenance](safe-changes.md#taking-a-node-down-for-maintenance), or label the node out of
    `resolvers.nodeSelector`.
  - **A LoadBalancer address per site with `externalTrafficPolicy: Local`.** With `Local` a
    load balancer announces the DNS Service's address only from nodes that have a ready pod of
    it, and each node answers with its own pods, so devices keep their addresses. With a pod on
    every node, every node can announce the address and answers what reaches it. For one
    address per site, add a LoadBalancer Service of your own for each site, with the selector
    of the chart's DNS Service (`kubectl get svc <release>-dns -o yaml`) and
    `externalTrafficPolicy: Local`, and have your load balancer announce it from that site's
    nodes only. The chart doesn't create those Services. With an address per site, the Cluster
    page's **Load balance** check compares pods of one cluster site, so it can flag the busiest
    site's pod although nothing is wrong, unless `resolvers.site` (below) gives each site's
    pods their own site.
  - **Changing the kind of an installed release.** Helm deletes the one object and creates the
    other in the same upgrade, and every old pod stops while the new ones start: for a moment
    (about 3 s on a three-node kind cluster, longer past 30 nodes as above) only the
    controller answers DNS — or, with `service.dns.includeController: false`, the DNS Service
    briefly has no endpoints until the new resolver pods start and join. The join Secret is
    kept, so the new pods join the same cluster. Do it when a short interruption is acceptable.
    A tool that applies the manifests without pruning (Argo CD with pruning off) leaves the old
    object next to the new one, two resolver pods per node: delete it by hand.
- **Keeping the controller off the DNS Service (`service.dns.includeController: false`).**
  By default (`true`), the DNS Service in `mode: scaled` selects both the controller and every
  resolver pod. Setting `service.dns.includeController: false` narrows the DNS Service selector
  to the resolver pods (`app.kubernetes.io/component: resolver`), so the controller stays
  dedicated to the web UI, API, filter list compiles, Kubernetes workload watches, and storage
  without taking client DNS queries. With `externalTrafficPolicy: Local`, the load balancer also
  announces the DNS address only from nodes running a ready resolver pod.
  - Has no effect in `mode: allInOne` (there is only one pod).
  - Refused when `service.dns.alsoServe.api` or `service.dns.alsoServe.cluster` is `true`: only
    the controller listens on those ports, so expose them through `service.api` / `ingress` and
    `cluster.service` instead.
  - Refused when `resolvers.kind` is `Deployment` (the default) and `resolvers.replicas` is `0`,
    because the DNS Service would have zero endpoints. Allowed with `resolvers.kind: DaemonSet`
    regardless of `resolvers.replicas`.
  - When changing `resolvers.kind` on an installed release with `includeController: false`, the
    DNS Service briefly has no endpoints while the new resolver pods start and join.
- **What one Kubernetes node protects against:** a pod crash, an upgrade, or a pod being
  rescheduled. The other pods keep answering. It doesn't protect against the node itself going
  down. For that, run pods on several nodes, or add a node outside Kubernetes (a Pi) as a
  replica that clients use as their second DNS server.
- **On the Cluster page**, the topology shows each site with its nodes and its pods grouped by
  Kubernetes node. Each line's thickness is that node's share of the queries; amber means not
  ready or behind on configuration, and red means down. Select a pod to jump to its row (pod
  name, Kubernetes node, share of queries, cache, and restarts) and its machine. The events
  count pods joining, pods gone, and restarts in the last hour.
- **One IP for DNS, the UI, and the cluster port.** Don't give the `api` or cluster Service
  the DNS Service's IP (Cilium's `lb-ipam-sharing-key`, MetalLB's `allow-shared-ip`). With
  `externalTrafficPolicy: Local`, both only share an IP between Services that select the same
  pods. In `mode: scaled` the DNS Service also selects the resolver pods, so it loses the IP
  and DNS stops on that address. Instead set `service.dns.alsoServe.api: true` (and
  `.cluster: true` for a node outside Kubernetes; requires `service.dns.includeController: true`,
  the default). The DNS Service then carries those ports
  too, but only the controller listens on them. Keep `service.api` on `ClusterIP` (it still
  serves the ingress). The install notes warn when an `api` or cluster Service is a
  LoadBalancer in scaled mode.
  - **With pods on more than one node, take care.** With `externalTrafficPolicy: Local`, the
    load balancer announces the IP from a node that has a ready pod of that Service, and that
    node delivers only to its own pods. If it's a node that runs only a resolver pod, DNS on
    port 53 keeps working but the UI and cluster ports go nowhere, and which node announces can
    change after any restart. A node outside Kubernetes that joined through that address then
    can't reach the controller.
  - **Safe setups:** a single-node cluster; the controller on every node that can announce
    the address (`affinity`); a LoadBalancer Service with its own address for the port
    (`cluster.service.type: LoadBalancer` for the cluster port, with the nodes' `--url` pointing
    at it, and `service.api.type: LoadBalancer` or an ingress for the UI); or no resolver pods
    (`resolvers.replicas: 0`, with the Deployment). With `resolvers.kind: DaemonSet` and more
    than one node, a node that runs only a resolver pod is the normal case, so use the
    LoadBalancer Service or the ingress. The install notes warn when `alsoServe` is combined
    with `externalTrafficPolicy: Local` and resolver pods.
- **The resolver pods' site: `resolvers.site`.** Every pod announces `cluster.site` (default
  `k8s`). `resolvers.site` gives the resolver pods another one, as a container's environment
  variable gives a value: `value` (a fixed site for every pod) or `valueFrom` (any `EnvVarSource`,
  read for each pod, copied into `TELLTALE_CLUSTER_SITE` as is; it wins over `value`):

  ```yaml
  resolvers:
    site:
      # each node is its own site
      valueFrom:
        fieldRef: { fieldPath: spec.nodeName }
  ```

  ```yaml
  resolvers:
    site:
      # every node of a zone shares the zone's site: a group says `nodes = ["site:<zone>"]` once,
      # and isn't edited when a node is added or replaced
      valueFrom:
        fieldRef: { fieldPath: "metadata.labels['topology.kubernetes.io/zone']" }
  ```

  The zone form needs no permission on the resolver pods: since Kubernetes 1.35 the
  `PodTopologyLabelsAdmission` admission plugin (beta, on by default) copies the node's
  `topology.kubernetes.io/zone`, `topology.kubernetes.io/region` and `kubernetes.io/hostname`
  labels onto each pod when it is scheduled; in 1.33 and 1.34 it is alpha, behind a feature gate.
  Groups with `nodes = ["site:<name>"]` then apply to the devices whose queries reach that site's
  pods: give each site its own LoadBalancer with `externalTrafficPolicy: Local`, announced from
  that site's nodes (see *Several sites on one cluster* under Groups and devices in
  [the running guide](devices-and-groups.md#several-sites-on-one-cluster), which also covers groups for
  two sites that reuse one network). Only the resolver pods get it: the controller keeps
  `cluster.site`, and it is a member like the others. A pod's site decides all of these, so
  choose it knowing each effect:
  - **its groups:** the groups with `nodes` that select it;
  - **staged rollouts:** a canary `site:<name>` in `cluster.rollout.canaries` matches the pods of
    that site;
  - **reads of the cluster:** `scope=site:<name>` of the API's cluster reads (a query-log read also
    lists what the site's pods delivered to the nodes that keep their logs), and the pods listed
    under each site on the Cluster page (in place of "k8s: 3 resolver pods");
  - **the shipped query log:** a `to` that names a site;
  - **alerts and metrics:** the `site` label of the alerts and of the cluster metrics.


  **A `valueFrom` that resolves to nothing** (a node without the label, a cluster before 1.35 or
  with the gate off, a pod bound before the plugin was on) is an empty `TELLTALE_CLUSTER_SITE`,
  which counts as unset: the pod
  takes `resolvers.site.value` when it is set, else `cluster.site`, and keeps serving with that
  site's groups. It says so in its log at start, in its health (`site_empty`, degraded: the
  health icon and the Service health page) and in `telltale_cluster_site_empty`. With
  `resolvers.site.required: true` (it needs `valueFrom`, or a `TELLTALE_CLUSTER_SITE` in
  `extraEnv`) such a pod doesn't become ready instead (`/readyz` says `site_missing`; it isn't
  restarted for it): behind `externalTrafficPolicy: Local`, a site's other ready pods keep
  serving, and no device lands in another site's groups. A new pod that never turns ready also
  holds up a rolling update (resolver pods are replaced with `maxUnavailable: 0`, with either
  `resolvers.kind`) until it gets a site or the change is rolled back; `helm upgrade --wait`
  fails at its `--timeout`. With a DaemonSet, a node without the label the site comes from
  keeps the rollout from completing while the other nodes are still updated; if that node's
  old pod was ready (the upgrade that sets `required`, or a label removed since), the nodes
  not yet updated wait behind it. Health stays degraded even when no resolver pod is ready
  (each still answers what reaches it): alert on the resolver pods' ready count (the
  Deployment's ready replicas, or the DaemonSet's `numberReady` against
  `desiredNumberScheduled`), or on `telltale_cluster_site_empty`.

  `extraEnv` still goes to the controller as well as the pods, so a site set there is the
  controller's too: use `resolvers.site` for the resolver pods alone. A
  `TELLTALE_CLUSTER_SITE` in `extraEnv` together with `resolvers.site.valueFrom` is the pods' site
  (the pod has one entry of that name).
- **Pods that shut down leave the cluster.** On SIGTERM (scaled in, replaced by a rollout,
  or deleted) a resolver pod tells the controller it's leaving, and it's dropped from the
  Cluster page at once (event **Left**). A pod that dies without shutting down (a crash, an
  out-of-memory kill, a lost node) can't say so: it shows as down and expires after
  `resolvers.ephemeralTtlSeconds`, as before. Only resolver pods leave this way; the
  controller and nodes outside Kubernetes stay members across restarts.
- **Rollouts without lost lookups.** On shutdown a pod reports not ready, then keeps answering
  for `drainDelaySeconds` (default 5; passed as `TELLTALE_DRAIN_DELAY_SECS`, which is
  `[node] drain_delay_secs`) while the Service stops
  sending it queries, and only then stops. Outside Kubernetes the default is 0.
- **Metrics.** With `serviceMonitor.enabled`, Prometheus scrapes the controller and every
  resolver pod (a headless `<release>-resolver-metrics` Service), so query, SERVFAIL, and
  latency metrics cover all the traffic, and so do the alerts and SLO rules of
  `prometheusRule.enabled` (both jobs, `<release>-metrics` and `<release>-resolver-metrics`;
  before 0.5.0 they watched only the controller). With the kube-prometheus-stack
  chart, give the rules its `release` label so Prometheus loads them
  (`prometheusRule.labels: {release: <its release name>}`). On the controller, per member:
  `telltale_cluster_peer_info{kube_node, pod}`,
  `telltale_cluster_peer_queries_per_second`, `telltale_cluster_peer_cache_hit_ratio`, and
  `telltale_cluster_peer_restarts`, per member.

### Kubernetes workloads as devices
Your cluster's pods can be devices like any laptop or TV: named by the workload that runs
them, grouped, filtered, and watched. TelltaleDNS reads each pod's owner and calls the pod's
address by its **workload**: `media/deploy/jellyfin` for the Deployment `jellyfin` in the
namespace `media`, and likewise `sts`, `ds`, `job`, `cronjob` (every run of a CronJob is one
device), and `pod` for a bare pod. A Deployment's three replicas are one device, before and
after every rollout, so its top domains, anomaly baseline, rhythm, and timeline carry on when
its pods are replaced.

A new pod often asks DNS before Kubernetes reports its address. The query log still names those
first queries by the workload. The dashboard and the anomaly engine wait up to 2 seconds for an
address they don't know yet, so a CronJob's short runs count under the CronJob. While this is on,
those numbers run up to 2 seconds behind for devices outside the cluster. A restart of
TelltaleDNS keeps all of it: each node saves its workload counts hourly and at shutdown
(`workload-counts.json` in the data directory), and the restored top lists name workloads, not
the pods' addresses.

Turn it on in the chart's values:
```yaml
kubernetes:
  enabled: true
  clusterDns: 10.43.0.10     # kubectl -n kube-system get svc kube-dns -o jsonpath='{.spec.clusterIP}'
  podCidr: 10.42.0.0/16      # optional: PTR lookups for pod and Service addresses go to CoreDNS too
  serviceCidr: 10.43.0.0/16  #   (leave both out if the nodes' own DNS includes TelltaleDNS, below)
service:
  dns:
    clusterIP: 10.43.0.53    # a fixed address inside the Service network, for the kubelet setting
```
The controller (or the `allInOne` pod) then gets a service-account token and a ClusterRole that
can only `get`, `list`, and `watch` pods and namespaces. Resolver pods get no token. The
controller sends the workload table to every node in the cluster (a Pi included, so it names
the rows it ships), and the nodes ask for it again every minute. A resolver pod that starts
(a rollout, a restart, a new node) answers queries at once but reports ready only once the
table is in (`/readyz` says `workloads_pending`, after `syncing`; it asks for the table every 2
seconds meanwhile): until then a pod's address is no workload, and its queries would land in the
group of the network or site the pod is in instead of the workload's. The table that counts is
one the controller built after its first list of the pods (of every namespace named in
`kubernetes.namespaces`, if you set it), even when that list found none: a controller that has
just started, or can't list them (its token lacks the rights, the API server is down), sends the
pods a table built from nothing, or built before the list came back, and marks it as such, and
the pods keep waiting. One namespace the token may not list is enough for that: with
`kubernetes.namespaces = ["a", "b"]` and no right to list `b`, the controller keeps marking its
table for as long as that is so, and every resolver pod waits its 30 seconds at each start and
then shows the table as missing; its own health shows the list error. A namespace added by a
reload is waited for in the same way until its first list is in. (A controller of an older version doesn't mark that table, so a resolver
pod that talks to one takes the first table for the real one, and the real one follows within
seconds, as it was before this wait existed.) After 30 seconds without a table
it turns ready anyway, says so in its log, and its health is degraded
(`kubernetes_table_missing`, which also shows on the Kubernetes line of the health
overview) until the table comes (it keeps asking meanwhile, after 5, 10, 20 and then every 30 seconds, and
every minute again once it has one), so a controller that can't send one never keeps every resolver
pod out of the Service. (A resolver pod gets the cluster's configuration
from the controller first, so with the controller down a pod stays in `syncing`, as before this
wait existed; the 30 seconds are for a controller that is up and has no table.) A new node's
resolver pod therefore has no ready endpoint in the Service for the time it waits, a few seconds
normally and up to 30, and a rollout of N pods takes N times that, one pod at a time (the chart
rolls with `maxUnavailable: 0`, so the pods that are running keep answering meanwhile). A
configuration change that turns `kubernetes.enabled` on doesn't make a ready pod unready: the
table follows within seconds. The chart also sends
`cluster.local` (and the reverse zones of `podCidr` and `serviceCidr`) on to CoreDNS, so
Service names keep working. That route is `node_only` (CLU-006): a Pi in the same cluster
doesn't get it, since it can't reach CoreDNS, and answers `cluster.local` like any other name.
Set Kubernetes options through these values, not as a `[kubernetes]` table in `config`: the
chart writes that table.

**Pods should ask TelltaleDNS directly.** If they ask CoreDNS and CoreDNS forwards to
TelltaleDNS, every query comes from CoreDNS's address, unless CoreDNS sends the pod's address
and TelltaleDNS trusts it (`[clients] trust_edns_ecs_from`, with its conditions: see
[Groups and devices](devices-and-groups.md#groups-and-devices)). Two ways to ask directly:
1. **The whole cluster (recommended).** Point the kubelet's cluster DNS at TelltaleDNS's DNS
   Service first and CoreDNS second. On k3s, in `/etc/rancher/k3s/config.yaml` on every
   node, then restart k3s:
   ```yaml
   kubelet-arg:
     - "cluster-dns=10.43.0.53,10.43.0.10"   # service.dns.clusterIP, then CoreDNS
   ```
   Use `kubelet-arg`, not k3s's own `cluster-dns` option, which also moves CoreDNS's
   Service (k3s keeps its own value in the kubelet's configuration file, and the flag wins).
   Restarting k3s leaves running pods running; new pods use the setting, so restart workloads
   (`kubectl -n media rollout restart deploy`) to move the ones that are running. On kubeadm
   clusters, set `clusterDNS` in the kubelet's configuration. TelltaleDNS keeps answering
   the cluster's names through CoreDNS, so Services resolve as before. CoreDNS second keeps
   lookups working if the DNS Service has no ready pods; images based on Alpine (musl) ask
   both servers at once, so some of their lookups arrive through CoreDNS and count under it.
   To start new clusters this way, have the install script write the file before installing
   k3s (`sudo install -D -m 0600 k3s-config.yaml /etc/rancher/k3s/config.yaml`).
   TelltaleDNS's own pods keep asking CoreDNS (`kubernetes.ownPodsUseClusterDns`, on by
   default), so they never depend on their own Service.
2. **One workload at a time** (a good first step before the whole cluster). Give its pods
   their own DNS settings:
   ```yaml
   spec:
     dnsPolicy: "None"
     dnsConfig:
       nameservers: ["10.43.0.53"]
       searches: ["media.svc.cluster.local", "svc.cluster.local", "cluster.local"]
       options: [{ name: ndots, value: "5" }]
   ```
**The nodes' own DNS.** CoreDNS sends everything outside the cluster to the node's DNS
servers (its `forward . /etc/resolv.conf`), so give each node two, for example a Pi and
TelltaleDNS's LoadBalancer address. On Ubuntu with NetworkManager, add the second to the
netplan file's `nameservers.addresses`, apply it without taking the link down (`sudo netplan
generate && sudo nmcli connection reload && sudo nmcli device reapply <interface>`), then
`kubectl -n kube-system rollout restart deploy/coredns`. Once the nodes' DNS includes
TelltaleDNS, leave `kubernetes.podCidr` and `serviceCidr` out: CoreDNS passes reverse names it
doesn't know (`fallthrough in-addr.arpa`) to the node's servers, so an unknown pod address's
PTR would loop between TelltaleDNS and CoreDNS.

Traffic from a pod to a Service address keeps the pod's own address (kube-proxy and Cilium don't
rewrite it), so "Client IPs appear masked" isn't affected. With `ndots: 5` you'll see
questions like `grafana.com.media.svc.cluster.local`. They go to CoreDNS and come back
NXDOMAIN: that's how Kubernetes searches, and the traffic map shows it as it is.

**Groups.** A workload's group is the first of:
1. the label `telltaledns.io/group=<group>` on its pods;
2. the same label on its namespace (`kubectl label namespace media telltaledns.io/group=media`);
3. the first matching rule of `kubernetes.map` (`[{namespace: "media*", group: "iot"}]`, with
   optional `kind` and `name`), or one made in the UI;
4. `kubernetes.defaultGroup`;
5. otherwise its network's group, or `default`, like any device you haven't named.

A label naming a group that doesn't exist is logged once and ignored. Labels take effect within
seconds, on every node, with no configuration change. Everything a group does then applies to
the namespace: lists, quick rules, blocked services, schedules, upstreams. A `$client` rule
names a workload by its name (`||ads.example^$client=media/deploy/jellyfin`).

**In the UI**, the Clients page gets a **Workloads** tab: each workload with its kind,
namespace, group and where it came from, its pods, its queries and blocks in the last 24 hours,
and when it last asked. Click one for its day on the timeline. Everywhere a device shows, a
workload has a small cube and its name, with the pod and address on hover. "Name this device…"
is off for workloads, because Kubernetes names them. "Add to group…" previews and then saves a
rule for exactly that workload. A label is the Git way to do the same. Explain says which
workload and pod asked and where the group came from. The query log keeps each pod's own
address. Each row is named by the workload that held that address when the query was made, so
an address reused after a rollout doesn't relabel the past. Filter it by workload with
`?client=media/deploy/jellyfin`.

**API and agents.** `GET /api/v1/kubernetes/workloads` lists the workloads (filter by
`namespace` or `group`), and `GET /api/v1/kubernetes/status` says whether this node watches or
takes the table from the cluster. `PUT /api/v1/kubernetes/map/{namespace}/{kind}/{name}` with
`{"group": "iot"}` writes a rule (`*` for any kind or name). The MCP tools are `list_workloads`
and `get_workload`. `plan_assign_client` with a workload's name plans a rule. A workload's name
works as `client` in the query log, the timeline, rhythm, identity, and explain.

**When the API server can't be reached**, DNS answers as always. Pods keep the names they had,
and new pods are plain addresses until the watch is back. After 15 minutes the health level
turns **degraded** (`kubernetes_stale`), and the `TelltaleDNSKubernetesWatchStale` alert
fires. A resolver pod that went ready without the table (see above) is degraded with
`kubernetes_table_missing` until it has one. Metrics: `telltale_kubernetes_pods`, `telltale_kubernetes_workloads`,
`telltale_kubernetes_table_age_seconds`, `telltale_kubernetes_watch_errors_total`,
`telltale_kubernetes_sync_total{result}`, and `telltale_kubernetes_watching`.

Limits: one Kubernetes API per cluster; pods on the host network are the node's address and
stay that; a deleted pod's address stays its own for 30 seconds (queries still in flight), then
the history keeps who held it for 30 days; at most 20,000 pod addresses (the metric
`telltale_kubernetes_addresses_dropped` says when more are left out). TelltaleDNS doesn't answer
`cluster.local` itself: CoreDNS does.

### Names from Gateway API routes
A zone can take names from the routes of your Gateways: the hostnames of the HTTPRoutes (and
GRPCRoutes, if you list them) that a chosen Gateway has accepted, each answered with the
addresses that Gateway reports. A tailnet or VPN Gateway that writes its addresses in its status
then gives every app behind it a name in your own zone, without a record per app.

Turn it on in the chart's values, and say in the configuration which zone takes which Gateways:
```yaml
kubernetes:
  gatewayApi:
    enabled: true            # adds one read-only ClusterRole; routes: [HTTPRoute, GRPCRoute] to add gRPC
config: |
  [[zone]]
  name = "home.example"
  [zone.kubernetes]
  gateway_classes = ["tailscale"]            # every Gateway of these classes, or
  # gateways = ["infra/lan-gateway"]         # namespace/name, one or more
  # ttl = 60                                 # seconds (default 60)
  [[zone.record]]
  name = "nas.home.example"
  type = "A"
  value = "192.168.1.20"
```
This is a switch of its own (`[kubernetes.gateway_api] enabled`): it needs neither
`kubernetes.enabled` nor the workloads, and `kubernetes.enabled` needs no Gateway API.
Outside the chart, set `[kubernetes.gateway_api] enabled = true` on the node that reads the API
(the controller, or an `allInOne` pod); it needs the same service-account access as the workloads
and `get`, `list` and `watch` on `gateways` and the route kinds, which the chart's second
ClusterRole gives.

**What becomes a name.** A hostname of a route counts for a Gateway when the route's own parent
reference names that Gateway (and its listener, if it says one) and the route's status says
`Accepted=True` for it. The route's hostnames are intersected with the listener's: a route
`app.home.example` on a listener `*.home.example` gives `app.home.example`; a route with no
hostname takes the listener's, and a route with no hostname on a listener with none matches
every name and gives nothing (counted as `matches_every_name`). Names outside the zone are left out. Each name is answered
with the addresses in the Gateway's `status.addresses` (IPv4 as A, IPv6 as AAAA, at most eight,
a listed address wins over a listed hostname in any order); a Gateway that reports only a
hostname gives a CNAME to it (never at the zone's apex). A Gateway that stops reporting
addresses keeps answering with its last ones for ten minutes. A name in `[[zone.record]]` of the
zone, or a wildcard record that covers it, wins over a cluster name; the names it hides are
counted. In a zone with groups, each network gets the addresses of its own zone's Gateways, as
for its other records.

**Before the first table.** A node that has not yet received its first table for a zone answers
**SERVFAIL** (extended error 14, "not ready") for a name the zone's own records do not hold,
rather than a NXDOMAIN that clients would cache; the zone's own records answer as always. A
resolver pod waits for the table before it turns ready, like it waits for the workload table
(`/readyz` says `workloads_pending`). Once a zone has a table, a name nothing holds is NXDOMAIN,
and the table is kept while the API server or the controller is unreachable, and across a
restart (the node saves it). Each read the controller makes of Gateways and of each route kind
must have listed completely before a zone is ready; a kind whose CRD is not installed counts as
listed with no routes.

**Limits.** At most 2,000 names across all zones, 16 hostnames per route, 8 addresses per name,
and 256 KiB of names on the wire to the other nodes (names go before the workloads when a table
would not fit). TLSRoute, Ingress and Services of type LoadBalancer are not read. A zone with a
`kubernetes` table is set in the configuration file only: the API refuses to write or replace
one. Route changes are not configuration changes (no new version, nothing to roll out).

**What it reads.** `gateway.networking.k8s.io/v1`: Gateway API 1.0 or newer, and 1.1 or newer for
`GRPCRoute`. A cluster that does not serve a kind answers 404, which counts as listed with no
routes of that kind (`crdsMissing` says so). A 404 after a list does not empty the names: the kind
keeps its objects for 10 minutes while the API server answers 404 (a server that is starting can),
and loses them only when it lasts.

**Upgrading.** Upgrade every node before you set `[kubernetes.gateway_api]` or a zone's
`[zone.kubernetes]`: an older node refuses keys it does not know. The keys are not written while
they are default, so a rolling upgrade is safe until you set them. An older node reading a newer
table ignores the names.

**Names do not expire.** A table stays in use until the next one replaces it, and the saved copy
(`workloads.json` in the data directory) is applied when the node starts, whatever its age: a node
that was down for weeks and restarts while the controller is out of reach answers the names it
had. Such a table has no `updatedSecondsAgo` until the controller confirms it. Some stub
resolvers cache a SERVFAIL for a moment, like a NXDOMAIN, so a name answered SERVFAIL before
the first table can linger briefly on a client.

**Seeing it.** `GET /api/v1/zones` shows, for such a zone, `kubernetes.names`, `hidden`, `ready`
and `updatedSecondsAgo`; a zone with `ready: false` answers SERVFAIL for the names its records do
not hold. `GET /api/v1/kubernetes/status` has a `gatewayApi` part with the Gateways and routes
read, the names built, why others were left out (`skipped`: `not_accepted`, `outside_zone`,
`matches_every_name`, `no_address`, `address_held`, `cname_at_apex`, `dropped`), `crdsMissing`, and
`errors` by resource (`gateways`, `httproutes`, `grpcroutes`): what that kind's last list or watch
failed with, for instance a refusal that says what the service account needs. A kind that fails
keeps its error until its own next list works; the other kinds' success does not clear it. Its
`enabled` is `[kubernetes] enabled`: a node that reads only routes reports `false` there.
Explain says when a name came from a Gateway or when the zone had no table yet. The metric is
`telltale_kubernetes_route_names{zone,groups}`. The API server being down or refusing the read
never affects answering.

**With the pod names on too.** The controller holds back its table's announcement for up to 20
seconds until every Gateway API kind has been listed, so a new resolver pod turns ready with the
names; after that the pod table goes out without them, so a missing permission on Gateways never
stops pods being named.
