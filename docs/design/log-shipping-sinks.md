# External Log & SIEM Shipping (Zero Hot-Path Penalty & Full UI Parity)

**Status:** Accepted (ADR-292, Milestone M59)  
**Requirements:** OBS-002, OBS-006, OBS-010, API-002, API-005, OPS-005, CLU-003, CLU-004, CLU-006, CLU-010, NFR-001, NFR-002

---

## 1. Motivation & Goals

TelltaleDNS stores query logs (`vqlog`), audit logs (`state.db`), device anomaly findings, and change markers locally so the tool works out of the box with no external dependencies. Operators running central log pipelines or SIEMs (Splunk, Grafana Loki, Elasticsearch / OpenSearch, Wazuh, Microsoft Sentinel, QRadar, Graylog, Datadog, OpenTelemetry Collector, Vector, Fluent Bit) also want to ship those streams externally.

`[[telemetry.sink]]` already exists for query logs (`file`, `syslog`, `webhook` with `json_lines` / `json_array` / `otlp_logs`), but had four limits (each is addressed below):

1. **Aggregator-thread bottleneck:** `EventSinks::record()` currently runs synchronously inside `Hub::spawn_aggregator()` while holding `Mutex<Aggregates>`, allocating 10–14 heap `String`s per query, re-running `policy.clients.identify()`, serializing JSON, cloning per sink, and—for `otlp_logs`—parsing the JSON string back into `serde_json::Value` and re-serializing it. Under heavy load or on Raspberry Pi hardware, this can stall the aggregator and trigger `telltale_telemetry_dropped_total`.
2. **Incomplete streams and SIEM formats:** Only `Record::Query` is shipped (audit logs, anomalies, and annotations are excluded). Native SIEM formats (`splunk_hec`, `loki`, `elastic_bulk`, syslog `cef`, syslog `unix://`, `stdout` JSONL) and production transport features (webhook/OTLP `tls_ca`, custom `headers` / `headers_file`, `gzip` / `zstd` compression, HTTP/1.1 keep-alive, credential caching) are missing.
3. **Correctness fixes:** sink rows resolve `clientName` through `ev.client_ref` (so MAC- and client-ID-matched devices carry their names); `privacy_level = 3` suppresses per-query sink emission; syslog destinations get the same link-local/metadata address check as HTTP fetches.
4. **No API/UI parity or hot reload:** `[[telemetry.sink]]` is config-file only, node-local only, and restart-required. Standard-install (non-GitOps) admins cannot configure, test, or monitor external log shipping from the Web UI.

### Non-negotiable constraints
- **Zero DNS hot-path penalty (OBS-002, NFR-001):** Zero added instructions, allocations, locks, or I/O on DNS worker threads (`telltale-net`, `telltale-cache`, `telltale-filter`, `telltale-policy`, `telltale-upstream`, `telltale-proto`).
- **Zero telemetry starvation (CLU-004):** Even if an external SIEM is unreachable or blackholed (TCP tarpit), DNS answering, `qlog`, rollups, anomalies, live tail, and `/metrics` must never stall or drop events (`telltale_telemetry_dropped_total == 0`, `telltale_qlog_rows_dropped_total == 0`). Only `telltale_sink_dropped_total{sink}` may increment.
- **Zero new runtime dependencies (`<= 16.25 MiB` compressed per arch, ADR-285):** Reuse crates already linked in `telltale` (`tokio`, `hyper`, `hyper-util`, `rustls`, `serde_json`, `miniz_oxide`, `zstd`, `rtrb`, `blake3`).
- **Config-as-code ↔ Web UI parity with GitOps guardrails (ADR-284):** Every network/collector sink option expressible in `telltale.toml` is configurable, hot-reloadable, and testable in the Web UI for standard installs, with full read-only GitOps enforcement under cluster GitOps authority (`409 gitops_managed`) and drift warnings + `<KeepInGit>` under node-level GitOps. Host filesystem paths follow `ADR-179` / `ADR-180` / `ADR-251` / `ADR-284`.

---

## 2. Zero-Penalty Data Path Architecture

```
DNS Worker Threads (HOT PATH — UNCHANGED)
  └─ QueryEvent ([u8; 320] on stack) ──► rtrb wait-free SPSC ring
                                                │
Aggregator Thread (25 ms drain, holds Aggregates lock)
  ├─ Rollups / qlog / tail / anomalies / shadow / traces (unchanged)
  └─ EventSinksDispatcher::record(Record::Query)
       ├─ AtomicBool active == false ──► immediate return (~0.5 ns)
       ├─ Privacy level 3 check (unless sink explicitly allows) ──► return
       ├─ Zero-alloc bitmask / integer pre-filter:
       │    statuses mask, rcodes mask, groups mask, min_latency_us, sample_every
       └─ Push Copy RawQueryEvent { ev: QueryEvent, wire: WireName } into
          pre-allocated Vec<RawQueryEvent> (cap 512)
       On batch full (256..512) OR tick(25 ms):
          └─ try_send(Batch) ──► bounded channel (cap = batches)
               └─ Full? Drop batch, increment dropped counter (Relaxed), never block.

Control-Plane Hooks (OFF HOT PATH)
  ├─ Audit log append (state/audit.rs) ──────► try_send(SinkEvent::Audit)
  ├─ Anomaly finding (anomaly.rs) ───────────► try_send(SinkEvent::Anomaly)
  └─ Change marker (annotations.rs) ─────────► try_send(SinkEvent::Annotation)
                                                │
Dedicated Low-Priority Sink Router Thread (telltale_net::background_thread())
  ├─ Resolves client_name (O(1) ev.client_ref first, then policy fallback)
  ├─ Resolves rule/list/upstream/group labels & applies privacy_level (0/1/2)
  ├─ Fans out structured SinkEvent to per-sink bounded channels (cap = max_buffer)
  └─ Each Sink Worker (thread or tokio task):
       ├─ Direct-encodes target wire format (NO double JSON round-trip)
       ├─ Optional gzip / zstd compression (existing miniz_oxide / zstd)
       ├─ Persistent HTTP/1.1 keep-alive pool (hyper) + cached credentials
       ├─ Retries (1s/2s/4s, bounded) + optional disk spill (<data_dir>/sinks/<name>.spill)
       └─ Atomic health counters: sent_total, dropped_total, errors_total,
          spill_bytes, last_ok_unix, last_error (bounded ring/string)
```

### Key performance invariants
1. **Disabled fast path:** When no sinks are active, the aggregator checks a single `AtomicBool::load(Ordering::Relaxed)` and returns immediately—zero allocations, zero locks.
2. **No formatting on the aggregator thread:** All string formatting, `QueryRow` materialization, `serde_json` encoding, CEF escaping, OTLP attribute construction, compression, and network I/O happen strictly on the low-priority sink router and per-sink worker threads, outside `Mutex<Aggregates>`.
3. **Eliminating double JSON serialization:** `otlp_logs`, `splunk_hec`, `loki`, `elastic_bulk`, and `syslog` (`json` / `cef`) encode directly from typed `ResolvedEvent` structs instead of serializing to a JSON `String`, reparsing into `serde_json::Value`, and re-serializing.
4. **Connection reuse & credential caching:** Webhook sinks use a persistent `hyper` HTTP/1.1 keep-alive client per sink (with custom `tls_ca` / `tls_ca_pem` and optional `[outbound] proxy`) instead of opening a new TCP+TLS handshake per batch. `token_file` and `headers_file` are cached in memory and refreshed every 60 s or immediately on HTTP `401`/`403` (rotation-friendly without per-POST `read_to_string`).
5. **Bug fixes included in Phase 1:**
   - **Device name lookup (`ev.client_ref`):** Resolve via `ev.client_ref` first (matching `qlog` / `tail`) before falling back to IP lookup, restoring `clientName` for MAC- and client-ID-matched devices (`by_client_id` accurately populated).
   - **Privacy level 3 consistency:** At `privacy_level = 3` (no query logging), query events are suppressed from sinks by default (while `audit`, `anomalies`, and `annotations` still ship if subscribed). An explicit `allow_at_privacy_3 = false` (default) keeps the privacy level in force for sinks.
   - **Syslog destination check:** Apply the same link-local / cloud-metadata guard (`169.254.169.254`, `fe80::/10`, etc.) used by HTTP fetches to syslog targets, while continuing to allow RFC 1918 / ULA private LAN SIEM collectors.

---

## 3. Out-of-the-Box Endpoints, Formats & Streams

Rather than adding vendor SDK crates, **five universal protocols** cover homelab and enterprise SIEM ecosystems out of the box:

### 3.1 Supported Sink Types & Formats

| `type` | `format` | Transports & Auth | Target SIEMs / Collectors |
|---|---|---|---|
| `syslog` | `json` (default), `cef` | `udp://`, `tcp://`, `tls://` (`tls_ca` / `tls_ca_pem`), `unix://` (file-only, e.g. `/dev/log`), `facility` (default `16`) | rsyslog, syslog-ng, Graylog, IBM QRadar, Microsoft Sentinel (AMA/CEF), ArcSight, Wazuh, FortiSIEM, Splunk SC4S |
| `webhook` | `otlp_logs` | `http://`, `https://`, `tls_ca` / `tls_ca_pem`, `token` / `token_file` + `token_scheme`, `headers` / `headers_file`, `compression` (`none` / `gzip` / `zstd`), HTTP/1.1 keep-alive, `[outbound] proxy`, disk spill | OpenTelemetry Collector, Grafana Alloy, Grafana Loki 3.x (`/otlp/v1/logs`), Datadog, Elastic, SigNoz, Honeycomb, VictoriaLogs, Axiom, New Relic |
| `webhook` | `splunk_hec` | Same HTTP transport (`token_scheme = "Splunk"` default when `format = "splunk_hec"`), optional `index`, `source`, `sourcetype` | Splunk Enterprise / Cloud HEC, Cribl Stream, Humio / Falcon LogScale HEC |
| `webhook` | `loki` | Same HTTP transport (`headers` for `X-Scope-OrgID`), Loki Push API (`/loki/api/v1/push`) with low-cardinality stream labels (`service_name`, `node`, `stream`) + structured JSON line | Grafana Loki 2.x & 3.x, VictoriaLogs Loki endpoint |
| `webhook` | `elastic_bulk` | Same HTTP transport (`ApiKey` or `Bearer` auth), NDJSON `_bulk` (`{"create":{"_index":"..."}}` + document) with configurable `index` (default `telltale-<stream>`) | Elasticsearch, OpenSearch, Wazuh Indexer, Quickwit |
| `webhook` | `json_lines` (default), `json_array` | Same HTTP transport | Vector, Fluent Bit, Logstash, Datadog HTTP Logs, Sumo Logic, Axiom, generic HTTP collectors |
| `stdout` | `json_lines` (default) | Writes one JSON object per line to process `stdout` (off aggregator, bounded channel; also documents `TELLTALE_LOG_FORMAT=json` for daemon logs) | Kubernetes DaemonSets (Fluent Bit, Alloy, Vector, Datadog Agent) |
| `file` | `json_lines` (default) | Rotating local file (`path`, `max_bytes`, `keep`) — config-file only for arbitrary host paths | Filebeat, Wazuh Agent, Promtail, local archival |

*Note:* `[telemetry.dnstap]` remains unchanged as the DNS-native Frame Streams wire capture option (strictly opt-in because raw wire capture touches the hot path).

### 3.2 Selectable Event Streams

Every sink declares `streams` (defaults to `["queries"]` for 100% backwards compatibility with existing configs):

| Stream | Source | Key Fields Shipped | Privacy Interaction |
|---|---|---|---|
| `queries` | Aggregator ring (`Record::Query`) | Same schema as `QueryRow` + `stream: "queries"` + optional `traceId` (for OTLP correlation with traces/exemplars) | Respects `privacy_level` (0/1/2/3) |
| `audit` | `state/audit.rs` write hook | `stream: "audit"`, `time`, `node`, `actor`, `actorKind`, `action`, `target`, `outcome`, `detail`, `chainHash` (redacted; never contains secrets) | Not affected by query privacy level |
| `anomalies` | `anomaly.rs` finding emission | `stream: "anomalies"`, `time`, `node`, `kind`, `severity`, `device`, `client`, `group`, `summary`, `score`, `evidence` | Respects `privacy_level >= 2` for client IP/name |
| `annotations` | `annotations.rs` change marker hook | `stream: "annotations"`, `time`, `node`, `kind`, `title`, `detail`, `actor` | Not affected by query privacy level |

### 3.3 Query Pre-Filters (Evaluated Zero-Alloc on Aggregator)

On `[[telemetry.sink]]`, query-stream filtering expands beyond `statuses`:
- `statuses: Vec<SafeString>` (existing — compiled to a `u16` bitmask)
- `rcodes: Vec<SafeString>` (e.g. `["NXDOMAIN", "SERVFAIL"]` — compiled to a `u32` bitmask)
- `groups: Vec<SafeString>` (client group names — resolved to a `u64` group-index bitmask on snapshot/policy change)
- `min_latency_ms: Option<u32>` (converted to `min_latency_us: u32`)
- `sample_every: u32` (default `1` = all queries; `N > 1` ships 1 in N matching queries via cheap per-sink counter)

---

## 4. Configuration Schema (`telltale.toml`)

All new fields are additive with `#[serde(default, skip_serializing_if = ...)]` so existing `telltale.toml` files remain valid and unchanged on upgrade (`CLU-010`):

```toml
[[telemetry.sink]]
name = "splunk-prod"
type = "webhook"                          # "webhook" | "syslog" | "stdout" | "file"
format = "splunk_hec"                     # webhook: "json_lines" | "json_array" | "otlp_logs" | "splunk_hec" | "loki" | "elastic_bulk"
                                          # syslog:  "json" | "cef"
                                          # stdout/file: "json_lines"
streams = ["queries", "audit", "anomalies", "annotations"]  # default: ["queries"]
enabled = true                            # default: true (allows toggling off in UI without losing settings)
node_only = false                         # default: false (true keeps this sink on this node only in a cluster)

# Transport — webhook
url = "https://splunk.internal:8088/services/collector/event"
token = "..."                             # inline secret (redacted in API/UI/diff/support; preferred for UI/standard installs)
token_file = "/run/secrets/splunk-hec"    # file-based secret (ADR-179 folder rules; config-file or admin-secret-dir)
token_scheme = "Splunk"                   # default: "Bearer" (or "Splunk" when format = "splunk_hec" and unset)
headers = { "X-Scope-OrgID" = "dns" }     # inline headers (values redacted as secrets)
headers_file = "/run/secrets/loki-hdrs"   # file of "Key: Value" lines (ADR-179)
tls_ca = "/etc/telltale/siem-ca.pem"      # CA bundle file path (config-file only)
tls_ca_pem = "-----BEGIN CERTIFICATE-----\n..." # inline PEM CA cert (API/UI-writable!)
compression = "gzip"                      # "none" (default) | "gzip" | "zstd"
use_proxy = false                         # default: false (true routes via [outbound] proxy)

# Format-specific metadata (optional)
index = "dns_prod"                        # splunk_hec / elastic_bulk index
source = "telltale"                       # splunk_hec source
sourcetype = "telltale:dns"               # splunk_hec sourcetype
labels = { env = "prod" }                 # loki extra static stream labels (max 8, validated)

# Transport — syslog
address = "tls://siem.internal:6514"      # "udp://", "tcp://", "tls://", or "unix://" (config-file only)
facility = 16                             # 0..=23, default 16 (local0)

# Transport — file (config-file only)
path = "/var/log/telltale/events.jsonl"
max_bytes = "100MiB"
keep = 3

# Batching, buffering & spill
batch = 500                               # 1..=10_000, default 500
flush_secs = 5                            # 1..=300, default 5
max_buffer = 10000                        # 64..=1_000_000, default 10_000
spill_max_bytes = "256MiB"                # optional disk spill cap (<data_dir>/sinks/<name>.spill)

# Query filters (applied only to the "queries" stream)
statuses = ["blocked", "servfail"]        # empty = all
rcodes = []                               # empty = all
groups = []                               # empty = all
min_latency_ms = 0                        # 0 = all
sample_every = 1                          # 1 = all, N = 1 in N
```

---

## 5. Config-as-Code ↔ Web UI Parity, Hot Reload & Cluster Sharing

Following the precedent established by **ADR-284** ("whatever exists as config as code is also available in the UI for users that have a standard install") and **ADR-179 / ADR-180 / ADR-251 / ADR-261**:

### 5.1 Live Hot Reload (No Restart Required)
Previously, `sinks::start()` was called once at startup and `DROPS` was stored in a `OnceLock`. We replace this with a live `SinkManager`:
- `SinkManager` holds an `ArcSwap<ActiveSinks>` snapshot and a `Mutex<HashMap<String, RunningSink>>` (touched **only** on startup/reload/config-write, never per query).
- When a sink is added, modified, toggled `enabled = false`, or removed—whether via Web UI / API (`PUT`/`DELETE`), cluster replication, or `SIGHUP` config reload—`SinkManager::reconcile(&cfg)` diffs by sink config equality:
  - Unchanged sinks keep their running worker thread, HTTP keep-alive pool, buffers, and counters undisturbed.
  - Changed or removed sinks receive a graceful shutdown signal (flush up to 2 s, then exit).
  - New or updated sinks spawn cleanly and swap into `ActiveSinks`.
- `DROPS` (`OnceLock`) is replaced by a snapshot read from `SinkManager` so `/metrics` and `GET /api/v1/system/sinks` always reflect the currently active sinks.

### 5.2 Cluster Replication & `CLU-010` Compatibility
In a TelltaleDNS cluster (e.g., primary + Pi replicas, or Kubernetes controller + resolver pods), peer query logs shipped via `[telemetry] mode = "ship"` write `.seg` files straight to `qlog-nodes/<peer>/` without re-entering the primary's aggregator (`ship.rs:218-302`). Therefore, **every node answering DNS queries must run the cluster's external sinks** so no queries are lost and nothing is duplicated.

- **Sharing rule (mirrors `[cluster.rollout]` in `shared.rs:116-124` and `ADR-251`):**
  - `NODE_LOCAL` keeps `"telemetry"` (so older `v0.12.x` replicas ignore `"telemetry"` in `shared` without rejecting the config version — `CLU-010`).
  - `shared_part(cfg)` includes `"telemetry": { "sink": [...] }` **only** when there is at least one non-`node_only` sink.
  - `with_shared(local, shared)` merges the primary's shared sinks with the replica's own `node_only = true` sinks (by unique name, node-only wins on conflict).
  - **Host-path withholding (mirrors `ADR-251`):** On a replica, a shared sink that references host filesystem paths (`type = "file"`, `syslog` `unix://`, `tls_ca` file path, or a `token_file`/`headers_file` outside the allowed secret directory) is withheld unless the replica's own config file defines the identical sink—so a replica reads or writes only the host paths its own files name. Network sinks with inline `token`, `headers`, `tls_ca_pem`, or `stdout` replicate cleanly and run immediately on every node.

### 5.3 Unified Redaction Table (`SINK_FIELDS`)
Following `crates/telltale-config/src/alert_fields.rs` (`ADR-156`, `ADR-179`, `ADR-261`), a single `crates/telltale-config/src/sink_fields.rs` declares every field of `SinkConfig` with:
- `Placement::{Tuning, Carrier, Routing}`:
  - **Carriers** (`token`, `headers`, `url` query/userinfo): redacted as `(hidden)` in `GET /api/v1/config/entries`, `GET /api/v1/settings/diff`, audit logs, `keepInGit`, and `Idempotency-Key` replays; restored automatically on edit **only** when no `Routing` field changed (a `(hidden)` value is only kept while the sink still goes where it went: changing `url` while keeping `token: "(hidden)"` is refused).
  - **Routing** (`type`, `format`, `url` scheme/host/port/path, `address`, `path`, `tls_ca`, `tls_ca_pem`, `token_file`, `headers_file`, `token_scheme`, `use_proxy`, `node_only`).
  - **Tuning** (`name`, `enabled`, `streams`, `statuses`, `rcodes`, `groups`, `min_latency_ms`, `sample_every`, `batch`, `flush_secs`, `max_buffer`, `spill_max_bytes`, `compression`, `facility`, `max_bytes`, `keep`, `index`, `source`, `sourcetype`, `labels`).
- `Support::{Word, Plain, Scan, Url, Secret}`: keeps `token`, `headers`, `tls_key_pem`, and URL credentials out of support bundles.
- **Host-path API guardrails (`ADR-180`, `ADR-284`):**
  - Arbitrary host paths (`type = "file"` with `path`, `syslog` with `unix://`, `tls_ca` file path) can only be set in `telltale.toml`. Attempting to set or modify them via the API returns `422` (`"can only be set in the configuration file"`). Existing file-defined sinks are shown read-only to administrators in the UI so operators always see the full active configuration.
  - `token_file` and `headers_file` follow `ADR-179` (administrator-only, restricted to configured secret directories, fail-closed on replicas).
  - Standard-install UI users configure inline `token`, `headers`, and `tls_ca_pem` directly in the UI—zero filesystem access required.
- **Schema drift test:** A unit test walks the `JsonSchema` of `SinkConfig` and fails if any field is missing from `SINK_FIELDS`.

### 5.4 API Surface & Permissions

| Endpoint | Method | Role | Agent? | Purpose |
|---|---|---|---|---|
| `/api/v1/config/entries?kind=telemetry_sink` | `GET` | **Admin only** | No (`Forbidden`) | List active sinks (file + `state.db`), credentials redacted |
| `/api/v1/telemetry/sinks/{name}` | `PUT` | **Admin only** | No (`Forbidden`) | Create/update sink in `state.db` (`If-Match`, `dryRun=true`, `Idempotency-Key`, `409 gitops_managed`, `keepInGit`) |
| `/api/v1/telemetry/sinks/{name}` | `DELETE` | **Admin only** | No (`Forbidden`) | Remove/hide sink (`If-Match`, `dryRun=true`, `409 gitops_managed`, `keepInGit`) |
| `/api/v1/telemetry/sinks/{name}/test` | `POST` | **Admin only** | No (`Forbidden`) | Send 1 synthetic `stream: "test"` event (22 s at most in all, 5 s of it for a webhook request; one test at a time per sink), return `{ ok, statusCode, latencyMs, error }`; **allowed under GitOps** (`ADR-048`) |
| `/api/v1/system/sinks` | `GET` | **Operator+** | `config:read` + operator role | Per-sink live delivery health (`name`, `type`, `format`, `streams`, `enabled`, `sentTotal`, `droppedTotal`, `errorsTotal`, `spillBytes`, `lastOk`, `lastError`, federated across cluster nodes); contains **no credentials or secret URLs**, and `lastError` is shown without the addresses, URLs, and file paths it names |

- `ManagedKind::TelemetrySink` integrates automatically into `state.db`, `GET /api/v1/settings/diff` (`ADR-287`), settings export/import (`ADR-268`), `telltale ctl config-diff`, and OpenAPI (`docs/api/openapi.json`).

### 5.5 Web UI Placement & UX (`Settings → Audit & logs`)
- **Location:** **Settings → Audit & logs** (admin-only card: **External log shipping & SIEM**, under the audit log; it sat on the System tab until M61; lazy-loaded component if needed to stay well within the 425 KiB gzipped core UI cap of `ADR-283`).
- **Built on `ConfigEditor` (`ADR-284`):**
  - Uses `kind="telemetry_sink"`, `path="telemetry/sinks"`, `role="admin"`.
  - Automatically renders `GitopsNotice.svelte`:
    - Under **cluster GitOps authority** (`authority === "gitops"`): Add, Edit, Remove, and Revert buttons are hidden/disabled; the **Send test** button and live delivery health table remain active.
    - Under **node-level GitOps** (`config_source === "gitops"`): proactive drift warning banner before editing + `<KeepInGit>` TOML snippet after saving.
  - **Guided presets / quick-fill templates** in the Add/Edit drawer (pure client-side defaults, no extra backend state):
    - *Splunk HEC*, *Grafana Loki*, *Elasticsearch / OpenSearch*, *OpenTelemetry (OTLP/HTTP)*, *Syslog (RFC 5424 / CEF)*, *Container stdout (JSONL)*, *Custom HTTP Webhook*.
    - Selecting a preset pre-fills `type`, `format`, `token_scheme`, `compression`, and placeholder URL/address while still letting the admin edit every field.
  - **Conditional field visibility:** Only shows transport-relevant fields (`url`/`token`/`headers`/`compression`/`batch` for `webhook`; `address`/`facility`/`format` for `syslog`; `index`/`source`/`sourcetype` for `splunk_hec`/`elastic_bulk`; `labels` for `loki`), with advanced tuning (`batch`, `flush_secs`, `max_buffer`, `spill_max_bytes`, `use_proxy`, `node_only`, query filters) tucked under Advanced disclosures—matching `Settings.svelte` and `Alerts.svelte`.
  - **Live delivery status strip** above/within the card (powered by `GET /api/v1/system/sinks`): shows sent count, dropped count, error count, spill disk usage, last successful delivery time, and last error message per node, plus a one-click **Send test** action on every row.
  - **File-defined host-path sinks (`file`, `unix://`)** appear clearly badged as `config file` (read-only for path fields, testable via **Send test**).
  - **i18n:** All new strings go through `tr('settings')` and locale files (`en-US`, `fr-FR`, `ru-RU`, `zh-Hans`).

---

## 6. Observability & Prometheus Metrics (`spec/06`)

All metrics have bounded cardinality (`sink` = configured sink count, typically 1–5):
- `telltale_sink_dropped_total{sink}` (existing counter — buffer full or refused after retries)
- `telltale_sink_sent_total{sink,stream}` (new counter — events successfully delivered)
- `telltale_sink_errors_total{sink}` (new counter — transport/HTTP/write failures)
- `telltale_sink_spill_bytes{sink}` (new gauge — current bytes queued on disk in `<data_dir>/sinks/<name>.spill`)

---

## 7. Image Size & Benchmark Acceptance Gate

### Image size (`<= 16.25 MiB` compressed per arch, ADR-285 / ADR-289 / ADR-290)
- Current headroom on `linux/amd64` (tightest arch) is **~329 KiB** after ADR-289 (-108.5 KiB) and ADR-290 (-36.6 KiB).
- Zero new runtime crate dependencies. Hand-written JSON/CEF/OTLP/Loki/Splunk/Elastic encoders + `SinkManager` + API routes + lazy Svelte chunk are estimated at **~40–75 KiB** compressed (well within budget).
- Verified with the stripped release binary `gzip -9` proxy before pushing and `make image-all` in CI.

### Performance gate (`bench/README.md` — "Comparing a change with its base")
Every Phase 1 / Phase 2 PR must pass a **3-binary rotated comparison** (`A` base `main`, `B` candidate, `C` noise control) across **three runtime modes** of `B`:
1. **`B-disabled` (no sinks configured):** Proves zero overhead on default installs (`|B - A| <= |A - C|`).
2. **`B-enabled-healthy` (high-throughput sink active at full sustainable QPS):** Proves zero DNS QPS/p99 regression beyond `|A - C|`, `telltale_telemetry_dropped_total == 0`, `telltale_qlog_rows_dropped_total == 0`.
3. **`B-enabled-blackholed` (webhook pointed at a TCP tarpit / blackhole):** Proves complete failure isolation (OBS-002, CLU-004): zero DNS QPS/p99 regression, `telltale_telemetry_dropped_total == 0`, `telltale_qlog_rows_dropped_total == 0`, bounded RSS (`bench/memprobe.py`), only `telltale_sink_dropped_total` increments.
4. **Hot-path allocation guard:** Existing `allocation-counter` tests pass with zero hot-path allocations added.
