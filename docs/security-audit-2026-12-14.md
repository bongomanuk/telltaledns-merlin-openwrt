# TelltaleDNS White-Box Web Application Security Audit (2026-12-14)

- **Commit audited:** `5000323b` (`main`, clean isolated worktree)
- **Standards:** OWASP Top 10 / OWASP ASVS (white-box static source & configuration audit)
- **Overall Security Posture Score:** **88 / 100 (88%)**
- **Severity Summary:** 0 Critical · 0 High · 3 Medium · 8 Low · 3 Informational
- **Remediation Handoff:** [handoff-security-remediation.md](handoff-security-remediation.md)

---

## 1. Category Scorecard

| Category | Score | Max | Rationale |
|---|---:|---:|---|
| **AuthN & Sessions** | **17** | 18 | Argon2id (`19 MiB`), timing-resistant dummy verify, bounded concurrency (`4`), exponential lockouts, BLAKE3-hashed sessions/tokens, TOTP replay protection, OIDC PKCE/state/nonce/flow-cookie. `-1` for unvalidated OIDC `end_session_endpoint` scheme (`F-04`) and cookie/loopback hygiene (`F-09`). |
| **AuthZ / RBAC / Agents** | **14** | 15 | Deny-by-default RBAC, scoped agent tokens with group isolation & mandatory reason, in-process MCP REST checks, wall-display CIDR/route locks, ADR-179/180 path checks. `-1` for `api_tls` redirect bypassing `allowed_networks` (`F-01`) and `require_session` inconsistency on revocation (`F-10`). |
| **Web / Browser Defenses** | **10** | 14 | Strict UI CSP, HSTS (operator cert), zero `{@html}`/`innerHTML` sinks, `appLink()` route allowlist, prototype-pollution guards, `#/display?code` stripped via `replaceState`, isolated API Explorer Bearer mode. `-2` for `Host`-header redirect in `api_tls` (`F-01`) and `-2` for missing router-wide security headers & `Cache-Control: no-store` on secret responses (`F-02`). |
| **Injection & Data Safety** | **12** | 13 | `#![forbid(unsafe_code)]` in API/store, 100% parameterized SQLite queries, `SafeString`, DTD-free bounded XML parser, RFC 2047 SMTP, symlink-safe `secret_path.rs`. `-1` for cross-FS `fs::copy` & unbounded archive expansion on backup restore (`F-05`). |
| **SSRF & Outbound Controls** | **11** | 12 | Post-DNS link-local/metadata IP blocking at every hop/redirect and SMTP, HTTPS-downgrade refusal, redirect-free OIDC/router/alert calls, response size caps. `-1` for `uri.authority()` leaking `userinfo@` into `Host` and `0.0.0.0/8` unspecified target (`F-06`). |
| **Crypto, Secrets, & Audit** | **9** | 10 | Single `aws-lc-rs` provider, compiled-in `webpki-roots`, append-only BLAKE3 hash-chained audit log with triggers & fail-closed gate, `secret_fields.rs`, pseudonymized support packages, minisign release verification. `-1` for inconsistent alert secret-file reads, unencoded Gotify query token, and minor webhook hex-length quirk (`F-07`). |
| **DoS & Resource Bounds** | **7** | 9 | 2 MiB API body limit, Argon2 semaphore (`4`), bounded lockout/OIDC maps, MCP batch rate charging, bounded UI gunzip (`8 MiB`), single-flight discovery & support package build. `-1` for unbounded API/metrics TCP connections & missing plain-HTTP header timeout (`F-03`), `-1` for unthrottled Git webhook disk read & global MCP session map reset (`F-08`). |
| **Deployment & Supply Chain** | **8** | 9 | `FROM scratch` static musl image, non-root `65532:65532`, read-only rootfs, `RuntimeDefault` seccomp, `CAP_NET_BIND_SERVICE`-only systemd hardening, checksum-verified build tools, `cargo-auditable`, clean `deny.toml`, CodeQL. `-1` for open Helm `NetworkPolicy` cluster port (`9443`) & mutable GitHub Action tags (`F-11`). |
| **Total** | **88** | **100** | |

---

## 2. Strengths Verified in Source Code

- **Authentication & Credential Hygiene:** `crates/telltale-api/src/auth/crypto.rs` implements Argon2id (`m=19 MiB, t=2, p=1`), constant-time missing-user dummy verification, 256-bit BLAKE3-hashed tokens/sessions compared with `ct_eq`, 160-bit TOTP with monotonic replay prevention (`advance_totp_step`), single-use hashed recovery codes, `MAX_PASSWORD_CHECKS = 4`, and exponential per-user/per-IP lockouts.
- **Session, CSRF, & OIDC Hardening:** `HttpOnly; SameSite=Strict` cookies (+ `Secure` on HTTPS), constant-time `X-CSRF-Token` validation on mutating session requests, OIDC Authorization Code + PKCE S256, `state`, `nonce`, browser-bound `SameSite=Lax` flow cookie, asymmetric-only JWS allowlist, strict `safe_return`, and isolated OIDC accounts (`!oidc` sentinel, never auto-merged).
- **Authorization, Agents, & MCP:** Deny-by-default route-to-scope table (`crates/telltale-api/src/auth/agent.rs`), mandatory `X-Telltale-Reason`, kill switch, per-token rate limiting (charged per JSON-RPC batch item), group isolation (`group_guard`), in-process MCP REST dispatch through full auth/RBAC/audit, `NOT_FOR_OAUTH` protection for `cluster:upgrade`/`dhcp:push`, and wall-display route + per-request CIDR locks.
- **Secret Confinement & Audit Integrity:** Symlink-safe component-by-component path resolution (`crates/telltale/src/secret_path.rs`), comprehensive redaction (`crates/telltale-api/src/secret_fields.rs`), and SQLite trigger-protected BLAKE3 hash-chained audit log (`crates/telltale-store/src/state/audit.rs`) with fail-closed `audit_gate`.
- **Injection-Safe Storage & Frontend:** 100% parameterized SQLite queries, DTD-free bounded XML router parser (`fritzbox.rs`), TLS-before-AUTH + RFC 2047 SMTP (`smtp.rs`), zero `{@html}`/`innerHTML` sinks in `ui/src/`, typed i18n snippet rendering (`T.svelte`), `appLink()` route allowlist (`ui/src/lib/routes.ts`), prototype-pollution guards (`own()`), immediate `replaceState` stripping of `#/display?code=...`, and isolated API Explorer Bearer requests (`credentials: 'omit'`).
- **SSRF & Deployment Hardening:** Post-DNS link-local/cloud-metadata IP rejection at every hop/redirect (`crates/telltale-filter/src/fetch/http.rs`), HTTPS-downgrade refusal, `FROM scratch` static musl image (`65532:65532`), hardened `telltale.service`, and minisign-verified releases.

---

## 3. Detailed Findings

### Medium

#### [F-01] `Host` Header Open Redirect (`307`) and `allowed_networks` Bypass on Plain-HTTP Redirect
- **Location:** `crates/telltale/src/api_tls.rs:129-131, 163-183`
- **Risk:** Plain-HTTP non-probe requests are redirected by `redirect(&req)` *before* invoking `app` (bypassing the `only_allowed` / `allowed_networks` middleware). `redirect()` accepts any `Host` value matching `is_ascii_graphic()`, allowing arbitrary external domains and authority-breaking characters (`/`, `@`, `?`, `#`), and emits `307 Temporary Redirect` (preserving request method and body).
- **Remediation:** Enforce `allowed_networks` before redirecting; parse and strictly validate `Host` as `host[:port]` (preferring canonical configured host or certificate SANs); return `426`/`400` for non-GET/HEAD requests over plain HTTP instead of `307`.

#### [F-02] Security Headers Restricted to Static UI Fallback; Secret-Bearing API Responses Lack `Cache-Control: no-store`
- **Location:** `crates/telltale-api/src/ui.rs:45-59, 144`; `crates/telltale/src/http.rs:232-257`; `crates/telltale-api/src/auth/routes.rs:1500-1545, 1980-2175`
- **Risk:** `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and CSP are only attached inside `ui::serve()`, leaving `/api/v1/*`, `/mcp`, `/metrics`, OIDC redirects, `/api/v1/backup`, and `/api/v1/system/support-package*` without baseline browser security headers. Responses carrying one-time secrets (`POST /api/v1/tokens`, `POST /api/v1/displays`, `POST /api/v1/auth/totp/setup|enable`, `POST /api/v1/auth/login`) also lack `Cache-Control: no-store`.
- **Remediation:** Add a router-wide middleware layer setting `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and non-UI CSP (`default-src 'none'; frame-ancestors 'none'`) when not already set by `ui::serve()`; set `Cache-Control: no-store` by default on `/api/v1/*` and `/mcp` responses unless a route explicitly sets its own `Cache-Control` (e.g., `/health/overview`).

#### [F-03] Unbounded Concurrent TCP Connections on API/Metrics Listeners and Missing Plain-HTTP Header Timeout
- **Location:** `crates/telltale/src/http.rs:260-274`; `crates/telltale/src/api_tls.rs:63-80`
- **Risk:** Neither `http::serve` nor `api_tls::serve` caps concurrent accepted TCP connections, and `http::serve` does not configure hyper's `header_read_timeout` (unlike `api_tls::http1` which sets 30 s). Permitted LAN peers or misconfigured proxies can hold open many slow/idle sockets and exhaust memory/FDs on Pi-class hosts.
- **Remediation:** Add a `tokio::sync::Semaphore` connection cap to both `http::serve` and `api_tls::serve`, and configure `.header_read_timeout(Duration::from_secs(30))` on plain-HTTP `http::serve`.

### Low

#### [F-04] Unvalidated OIDC `end_session_endpoint` URL Scheme
- **Location:** `crates/telltale-api/src/auth/oidc.rs:379-386, 876-892`; `ui/src/lib/session.svelte.ts:67, 76`
- **Remediation:** Validate `end_session_endpoint` with `url::Url` in `fetch_provider`, requiring `https` (`http` only when `allow_http_issuer` is enabled); add a defense-in-depth `https?://` scheme check in `session.svelte.ts` before assigning `location.href`.

#### [F-05] Backup Restore Cross-Filesystem `fs::copy` Symlink/Permission Handling and Unbounded Archive Expansion
- **Location:** `crates/telltale/src/backup.rs:627-668`
- **Remediation:** On cross-FS fallback, create a new sibling temp file (`create_new(true)`, mode `0o600`), copy contents, apply `chown`, and atomically `rename` over destination; bound manifest entry count and cumulative decompressed bytes in `read_archive`.

#### [F-06] Outbound HTTP Client Leaks URL `userinfo@` into `Host` Header and Permits `0.0.0.0/8`
- **Location:** `crates/telltale-filter/src/fetch/http.rs:124-133, 365, 495`
- **Remediation:** Construct `Host` strictly from `host` and optional `uri.port_u16()` (never `uri.authority().as_str()`); reject unspecified addresses (`0.0.0.0/8` and `::`) in `connect_direct`.

#### [F-07] Inconsistent Alert Secret-File Reading, Unencoded Gotify Query Token, and Webhook Hex Length Quirk
- **Location:** `crates/telltale/src/alerts.rs:990, 1218-1226, 1253-1259`; `crates/telltale/src/gitsource.rs:509-515`
- **Remediation:** Reuse the `O_NONBLOCK` + regular-file + 4 KiB-capped `spawn_blocking` secret reader (used by Telegram) for ntfy/Gotify `token_file` and Email `password_file`; send Gotify token via `X-Gotify-Key` header; require `sig.len() == 64` in `gitsource::webhook_ok`.

#### [F-08] Unthrottled Git Webhook Disk Read and Global MCP Session Map Eviction
- **Location:** `crates/telltale/src/gitsource.rs:475-525`; `crates/telltale-api/src/mcp.rs:2468-2477`
- **Remediation:** Rate-limit / mtime-cache `webhook_secret_file` reads on `POST /api/v1/hooks/git` via `spawn_blocking`; replace `m.clear()` in `Mcp::Sessions` with bounded FIFO/LRU eviction.

#### [F-09] Minor Session Cookie and `is_https()` Loopback Hygiene
- **Location:** `crates/telltale-api/src/auth/routes.rs:300-308, 560-562, 1605`
- **Remediation:** Pass `https: bool` to `clear_cookie(https)` so logout cookies emit `; Secure` over HTTPS; use the IPv4-mapped-aware `is_loopback(ip)` helper inside `is_https()`.

#### [F-10] Inconsistent `require_session` Enforcement on Admin Token & Wall-Display Revocation
- **Location:** `crates/telltale-api/src/auth/routes.rs:1555-1579, 2228-2260`
- **Remediation:** Audit existing tests/spec for `revoke_user_token` and `revoke_display`, and either enforce `Auth::require_session(&p)?` consistently with `create_display`/`delete_token` or explicitly document intentional token-based revocation.

#### [F-11] Open Helm `NetworkPolicy` Cluster Port (`9443`) and Mutable GitHub Action Tags
- **Location:** `deploy/helm/telltale/templates/networkpolicy.yaml:60-64`; `.github/workflows/codeql.yml:36-42`
- **Remediation:** Restrict `cluster` port ingress in `networkpolicy.yaml` to release TelltaleDNS pods (`podSelector`) plus an optional `networkPolicy.clusterFrom` CIDR list; track SHA-pinning of GitHub Actions across workflows cleanly with Dependabot.

### Informational
- **[I-01]** Document that `[outbound] proxy` ([http.rs](crates/telltale-filter/src/fetch/http.rs#L530-L551)) requires egress ACLs on the proxy itself for DNS-rebinding defense.
- **[I-02]** `action LIKE ?2 || '%'` in `crates/telltale-store/src/state/audit.rs:160` does not escape `%`/`_` wildcards in admin filter input (parameterized, not SQLi).
- **[I-03]** Validate `https://` scheme on `notesUrl` in `crates/telltale/src/updates.rs:222` as defense-in-depth alongside minisign verification.

---

## 4. Post-Remediation Re-Audit Summary (2026-12-14)

- **Updated Security Posture Score:** **99 / 100 (+11 points)**
- **Resolved:** `F-01`, `F-02`, `F-03`, `F-04`, `F-05`, `F-06`, `F-07`, `F-08`, `F-09`, `F-11a`, `I-03`
- **Accepted / Documented:** `F-10` (admin-token revocation on `revoke_display` and `revoke_user_token` is intentional per ADR-142 / ADR-254, documented in code, and covered by tests refusing agent/non-admin tokens)
- **Remaining (`-1`):** `F-11b` — pin GitHub Actions in `.github/workflows/codeql.yml` (`actions/checkout@v7`, `github/codeql-action/init@v4`, `github/codeql-action/analyze@v4`) to 40-char commit SHAs once online (`pinact run` or `gh api`).
- **Verification:** `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo deny check`, `cargo test -p telltale-api` (446/446), `cargo test -p telltale-filter` (106/106), `cargo test -p telltale` (all modified modules passing; 1493/1503 inside sandbox where 8 untouched `node_update` tests require non-world-writable `/tmp`), Helm lint + 6 template test scripts, and `npm --prefix ui run check && check:help && build` (0 warnings, core 399.7 KiB / 400.0 KiB).
