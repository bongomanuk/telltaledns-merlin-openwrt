# Remediation Handoff: Security Audit Findings (2026-12-14)

- **Source audit:** [security-audit-2026-12-14.md](security-audit-2026-12-14.md) (baseline `5000323b`, score **88 / 100**)
- **Target score:** **100 / 100** (resolve `F-01`–`F-11` and `I-03`)
- **Ground rules (`AGENTS.md`):**
  - No `unsafe` (except `telltale-net`); no `unwrap()`/`expect()` on runtime paths.
  - Reference requirement IDs in code comments (`// REQ: ...`) and test names.
  - Preserve existing API contracts and tests; run `cargo test`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo fmt --all --check`, `cargo deny check`, UI checks (if UI touched), and `make bench-smoke` (since `telltale-filter` is touched).

---

## Workstream Split (Disjoint File Ownership)

### Workstream 1 — HTTP Server, TLS Redirect, Security Headers & Connection Limits (`F-01`, `F-02`, `F-03`)
- **Owned files:**
  - `crates/telltale/src/api_tls.rs`
  - `crates/telltale/src/http.rs`
  - `crates/telltale/src/http_tests.rs`
  - `crates/telltale-api/src/lib.rs`
  - `crates/telltale-api/src/ui.rs`
- **Tasks:**
  1. **`F-01` (`api_tls.rs`):**
     - Pass the allowed-networks check into `api_tls::serve` / `http1` (or enforce `allowed_networks` before calling `redirect(&req)`) so disallowed IPs get `403` instead of a redirect.
     - Validate `Host` strictly as an HTTP authority (`host[:port]` via `http::uri::Authority` with no userinfo, path, query, fragment, or slash/backslash characters; reject malformed or untrusted hosts, and prefer a canonical configured hostname / certificate SAN when available).
     - Return `426 Upgrade Required` (or `400 Bad Request`) for non-`GET`/`HEAD` requests over plain HTTP instead of `307`, reserving `307`/`302` for safe `GET`/`HEAD` requests to a validated host.
  2. **`F-02` (`telltale-api/src/lib.rs`, `telltale-api/src/ui.rs`, `telltale/src/http.rs`):**
     - Add an outer middleware layer on `telltale_api::router` (and metrics router in `http.rs` if separate) that adds:
       - `X-Content-Type-Options: nosniff`
       - `X-Frame-Options: DENY`
       - `Referrer-Policy: no-referrer`
       - `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'` if the response did not already set `Content-Security-Policy` (so `ui::serve()` keeps its own strict UI CSP).
       - `Cache-Control: no-store` on `/api/v1/*` and `/mcp` responses when the handler has not already set a `Cache-Control` header (preserving intentional `private, max-age=10` on `/health/overview` and immutable asset caching in `ui::serve()`).
  3. **`F-03` (`http.rs`, `api_tls.rs`):**
     - Add a `tokio::sync::Semaphore` connection cap (e.g., `MAX_HTTP_CONNS = 256` or matching sensible appliance bound) in both `http::serve` and `api_tls::serve` so accepted connections release permits on drop and stop accepting while saturated (or immediately drop with a warning).
     - Configure hyper's `.header_read_timeout(Duration::from_secs(30))` on plain-HTTP `http::serve` (matching `api_tls::http1`).
- **Tests:** Add unit/integration tests covering `F-01` (disallowed IP rejected before redirect, crafted `Host` with `@`/`/` rejected, `POST` over plain HTTP not `307`-redirected), `F-02` (API/auth/token responses include security headers and `Cache-Control: no-store`, while UI keeps its CSP and `/health/overview` keeps its cache header), and `F-03` (connection cap / slow header timeout).

---

### Workstream 2 — Auth, OIDC, Cookies, MCP Sessions & Revocation (`F-04`, `F-08b`, `F-09`, `F-10`)
- **Owned files:**
  - `crates/telltale-api/src/auth/oidc.rs`
  - `crates/telltale-api/src/auth/routes.rs`
  - `crates/telltale-api/src/mcp.rs`
  - `ui/src/lib/session.svelte.ts`
  - Tests in `crates/telltale-api/src/auth/` and `crates/telltale-api/src/mcp.rs`
- **Tasks:**
  1. **`F-04` (`auth/oidc.rs`, `ui/src/lib/session.svelte.ts`):**
     - In `fetch_provider`, parse `end_session_endpoint` with `url::Url` and accept only `https` (or `http` when `allow_http_issuer` is true); ignore/reject invalid or non-HTTP(S) schemes.
     - In `ui/src/lib/session.svelte.ts`, verify `next` parses as `http:` or `https:` before setting `location.href = next`.
  2. **`F-09` (`auth/routes.rs`):**
     - Pass `https: bool` to `clear_cookie(https)` so logout cookies include `; Secure` when the request arrived over HTTPS.
     - Use the IPv4-mapped-aware `is_loopback(ip)` helper inside `is_https()` instead of `ip.is_loopback()`.
  3. **`F-08b` (`mcp.rs`):**
     - Replace `m.clear()` in `Mcp::Sessions::start` with bounded FIFO/LRU eviction (e.g., track insertion/last-seen order and evict the oldest entry when at capacity `1000`, never wiping active sessions globally).
  4. **`F-10` (`auth/routes.rs`):**
     - Inspect existing tests (`token_scopes_tests.rs`, `auth/tests.rs`) for `revoke_user_token` and `revoke_display`. If no spec/test requires token-based revocation, add `Auth::require_session(&p)?` to both for consistency with `create_display` and `delete_token`; if tests/spec intentionally allow admin-token revocation, document that explicitly in code comments and OpenAPI doc comments.
- **Tests:** Add tests for invalid `end_session_endpoint` schemes (`javascript:`, `data:`, `http:` without `allow_http_issuer`), HTTPS `clear_cookie` `; Secure`, `::ffff:127.0.0.1` loopback in `is_https`, MCP session bounded eviction without wiping active sessions, and `revoke_user_token`/`revoke_display` session policy.

---

### Workstream 3 — Outbound HTTP, Backup Restore, Alerts, Git Webhook & Updates (`F-05`, `F-06`, `F-07`, `F-08a`, `I-03`)
- **Owned files:**
  - `crates/telltale/src/backup.rs`
  - `crates/telltale-filter/src/fetch/http.rs`
  - `crates/telltale/src/alerts.rs`
  - `crates/telltale/src/gitsource.rs`
  - `crates/telltale/src/updates.rs`
- **Tasks:**
  1. **`F-05` (`backup.rs`):**
     - Replace cross-filesystem `fs::copy(&from, &to)` in `restore_staged` with atomic creation of a sibling temp file (`OpenOptions::new().write(true).create_new(true).mode(0o600)`), copy contents, apply `chown`, and `fs::rename` over `to`.
     - Enforce upper bounds on manifest entry count (e.g., `MAX_ARCHIVE_ENTRIES`) and cumulative decompressed bytes (e.g., `MAX_ARCHIVE_BYTES`) in `read_archive`.
  2. **`F-06` (`telltale-filter/src/fetch/http.rs`):**
     - Construct the `Host` header strictly from `host` and optional `uri.port_u16()` (formatting IPv6 hosts in brackets `[host]`), never `uri.authority().as_str()` (which includes `userinfo@`).
     - Reject unspecified IPv4 (`0.0.0.0/8`, i.e., `v4.octets()[0] == 0`) and IPv6 (`v6.is_unspecified()`) in `connect_direct` / `link_local` checks.
  3. **`F-07` (`alerts.rs`, `gitsource.rs`):**
     - Reuse a single hardened `O_NONBLOCK` + regular-file + 4 KiB-capped `spawn_blocking` secret-file reader for ntfy/Gotify `token_file`, Email `password_file`, and Telegram `bot_token_file`.
     - Send Gotify token via the `X-Gotify-Key` HTTP header instead of interpolating an unencoded `?token=` query parameter (and check existing alert tests!).
     - Require `sig.len() == 64` in `gitsource::webhook_ok`.
  4. **`F-08a` (`gitsource.rs`):**
     - Move `webhook_secret_file` reads off the async worker onto `spawn_blocking` with a small mtime-validated cache (or per-IP rate limit) and hardened bounded regular-file read so repeated `POST /api/v1/hooks/git` calls cannot drive unbounded disk I/O.
  5. **`I-03` (`updates.rs`):**
     - Validate that `ix.notes` (`notesUrl`) starts with `https://` (valid `https` URL) before surfacing it in `UpdateInfo`.
- **Tests:** Add unit tests covering each fix (`Host` header stripping `userinfo@`, `0.0.0.0/8` refusal, cross-FS atomic `0o600` restore + expansion bound, Gotify `X-Gotify-Key` header & bounded secret reads, `webhook_ok` odd/short hex rejection, `notesUrl` non-HTTPS rejection).

---

### Workstream 4 — Deployment & Supply Chain Hardening (`F-11`)
- **Owned files:**
  - `deploy/helm/telltale/templates/networkpolicy.yaml`
  - `deploy/helm/telltale/values.yaml`
  - `deploy/helm/telltale/values.schema.json`
  - `.github/workflows/codeql.yml` (check if SHA pinning is verifiable or note clearly)
- **Tasks:**
  1. **`F-11a` (Helm `NetworkPolicy`):**
     - Scope the `cluster` port (`9443`) ingress rule in `deploy/helm/telltale/templates/networkpolicy.yaml` to release TelltaleDNS pods (`podSelector` matching release/app selector labels) plus optional `networkPolicy.clusterFrom` peers in `values.yaml` / `values.schema.json` (matching the existing `apiFrom` / `metricsFrom` / `dnsFrom` pattern).
     - Render templates with `helm template` (if `helm` is installed) or validate YAML/schema consistency carefully.
  2. **`F-11b` (`.github/workflows/codeql.yml`):**
     - Only pin GitHub Actions to commit SHAs if exact SHAs can be verified; never fabricate SHAs. If offline, document exact `pin` instructions or leave a clear tracking note so Dependabot/CI stays green.

---

## Final Integration & Verification Gate (Coordinator)
After all 4 workstreams finish:
1. Inspect `git diff` across all modified files and check for any unintended side effects or style mismatches.
2. Run:
   - `cargo fmt --all --check`
   - `cargo clippy --workspace --all-targets -- -D warnings`
   - `cargo test --workspace`
   - `cargo deny check`
   - `npm --prefix ui run check && npm --prefix ui run check:help && npm --prefix ui run build`
   - `make bench-smoke` (since `telltale-filter` was modified)
3. Re-run `web-security-auditor` to verify the new security posture score!
