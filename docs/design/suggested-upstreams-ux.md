# Design Blueprint: Suggested Upstreams UX Redesign

- **Status:** Implementing (Option A approved 2026-12-14)
- **Requirements:** `UPS-004`, `API-005`, `API-011`, `API-012`
- **Related ADRs:** `ADR-036` (Guided UI: task-first names, Simple/Advanced), `ADR-281` (Suggested upstreams catalog & save flow), `ADR-282` (7 sets / 21 providers)
- **Scope:** Frontend-only redesign of `ui/src/lib/components/UpstreamPresets.svelte` (zero backend/API/OpenAPI schema changes; uses existing metadata already returned by `GET /api/v1/presets/upstreams`).

---

## 1. Problem Statement

On **Upstreams → Upstream servers → Suggested upstreams**, the original layout stacked two distinct CLI mental models using identical row chrome and identical **Choose** buttons:

1. **Top section (no heading):** The 7 complete installer combinations (`catalog.sets`, mirroring `deploy/systemd/install.sh`), followed by an 8th inline `Your own server` row (duplicating the card header's **Add upstream** button).
2. **Bottom section (`All providers`):** 21 individual provider×variant catalog entries (`catalog.providers`, mirroring `telltale presets list`), omitting the `filtering`, `protocols`, `dnssec`, and `ecs` attributes that `GET /api/v1/presets/upstreams` already returns.

This created four usability gaps:
- **No clear distinction between the two sections:** The top section had no heading or subtitle, and providers like Cloudflare, Quad9, Google, and AdGuard appeared twice with identical **Choose** buttons.
- **Hidden provider metadata:** Admins could not see which providers support DoT/DoH vs. plain unencrypted DNS only, or which filter malware/ads/family content, without opening each drawer one by one.
- **No "already configured" visibility on the tab:** Unlike **Suggested lists** (`Lists.svelte`), rows gave no indication whether a setup or provider was already in `default` or saved.
- **Simple / Advanced mismatch & drawer wording:** Raw `fastest: cloudflare, quad9` syntax appeared in Simple mode while DNSSEC/ECS stayed hidden in Advanced mode; the drawer's primary button always read **Add** even when replacing `default` members or overwriting an existing server.

---

## 2. Target Layout (Option A)

```text
┌─ Upstream servers ─────────────────────────────────────── [ Add upstream ] ─┐
│ [ Configured (2) | Suggested upstreams ]                                    │
│                                                                             │
│ Ready-made setups (?)                                                       │
│ Complete combinations ready in one step — the same choices as the installer.│
│                                                                             │
│ ┌────────────────────────────────────┐ ┌──────────────────────────────────┐ │
│ │ Cloudflare + Quad9   [Recommended] │ │ Cloudflare                       │ │
│ │ DNS over TLS · 2 servers (fastest) │ │ DNS over TLS · 2 servers         │ │
│ │ [ In default ]            [Choose] │ │                         [Choose] │ │
│ └────────────────────────────────────┘ └──────────────────────────────────┘ │
│ ┌────────────────────────────────────┐ ┌──────────────────────────────────┐ │
│ │ Quad9                              │ │ AdGuard                          │ │
│ │ DNS over TLS · Blocks malware      │ │ DNS over TLS · Blocks ads        │ │
│ │                           [Choose] │ │                         [Choose] │ │
│ └────────────────────────────────────┘ └──────────────────────────────────┘ │
│  (…remaining installer sets…)                                               │
│                                                                             │
│ ▸ Individual providers (21)  ← collapsed in Simple; open in Advanced        │
│   Pick a single provider and choose DoT, DoH, or plain DNS.                 │
│   Filter: [ All | Unfiltered | Malware | Ads | Family ]   [Encrypted only]  │
│   ───────────────────────────────────────────────────────────────────────── │
│   Quad9 (filtered, DNSSEC)  quad9.net                                       │
│     [Malware] [DoT · DoH · UDP] [DNSSEC*]                        [Choose]   │
│   Cloudflare for Families   one.one.one.one                                 │
│     [Family]  [DoT · DoH · UDP] [DNSSEC*]                        [Choose]   │
│   Level3 (Lumen)            lumen.com                                       │
│     [Unfiltered] [Plain DNS only ⚠]                              [Choose]   │
│                                                                             │
│ Need a custom server, NextDNS, or Control D?  [Your own server]             │
└─────────────────────────────────────────────────────────────────────────────┘
  (* DNSSEC / ECS pills shown in Advanced mode)
```

---

## 3. Detailed Specification

### A. Initial Tab Load & Configured-State Detection
- When the tab opens, fetch `api.upstreamPresets()` together with `api.configEntries('upstream')` and `api.configEntries('upstream_group')` (best-effort) so rows display live status badges immediately — and refresh stored state after a save.
- Keep ADR-281's GitOps contract intact: under `authority === 'gitops'`, show the exact Git warning note (`data-testid="suggested-git-note"`) for operators only (not viewers, and never before `/cluster` resolves) and hide mutation buttons (`Choose` / `Add`).

### B. Section 1 — Ready-Made Setups (`data-testid="suggested-sets"`)
- **Header:** `Ready-made setups` + `<HelpButton id="suggested-upstreams" />` (moved up from the bottom heading so it explains the whole tab), with a concise 1-line subtitle explaining these are complete combinations matching the installer.
- **Visual distinction:** Render `catalog.sets` in a responsive 2-column card grid (`.set-grid`, collapsing to 1 column on narrow viewports / 360 px) with bordered cards so curated bundles clearly read differently from the flat provider directory below.
- **Card metadata:**
  - Set title (`translate="no"` matching installer English text) + **`Recommended`** badge (`.badge.ok`) on `s.installerChoice === 1`.
  - Transport & server summary derived from `s.entries`:
    - Plain-language transport badge/text (`DNS over TLS`, `Plain DNS` with `.badge.warn`, or `Plain DNS + DoT` for mixed sets).
    - **Simple mode:** plain count/behavior (`{n} servers` / `1 server`).
    - **Advanced mode:** raw `<code translate="no">{s.strategy}: {names}</code>`.
  - **Configured badge:** using `rowsFor(s.entries, tabStored.upstreams)` and `groupOf(tabStored.groups)`:
    - Every entry `'there'` and all member names in `default` → `<span class="badge ok">In default</span>`.
    - Else every entry `'there'` → `<span class="badge">Added</span>`.
  - **Action:** `Choose` button (when `canAdd`).

### C. Section 2 — Individual Providers (`data-testid="suggested-providers"`)
- **Progressive disclosure:** `<details class="providers-box" open={providersOpen}>` with `<summary data-testid="suggested-providers-toggle">` displaying **`Individual providers`** and count (`({catalog.providers.length})`), plus a 1-line subtitle (*"Pick one provider and choose DoT, DoH, or plain DNS."*).
  - Defaults to **closed in Simple mode** and **open in Advanced mode** (`currentMode() === 'advanced'`), while respecting manual user toggling.
- **Filter controls (client-side, wraps cleanly at 360 px):**
  - Filtering pills (`.seg`): `All` | `Unfiltered` | `Malware` | `Ads` | `Family` (matches `p.filtering`: `'none' | 'malware' | 'ads' | 'family'`).
  - Toggle checkbox: `Encrypted only` (filters to providers supporting `tls` or `https`).
  - Empty filter state: concise muted message when no provider matches.
- **Provider rows (`data-testid="suggested-provider"`):**
  - Provider name (`translate="no"`) + external homepage link (`hostOf(p.homepage)`).
  - Metadata badges from existing API fields:
    - Filtering pill (when `p.filtering !== 'none'`): `Malware` / `Ads` / `Family` (`.badge`).
    - Protocol pill: `DoT · DoH · UDP` (or `.badge.warn` `Plain DNS only` when only `udp` is offered).
    - In **Advanced mode**: `DNSSEC` (when `p.dnssec`) and `ECS` (when `p.ecs`) badges.
    - Configured badge (`Added`) if all entries of any protocol of that provider are already stored.
  - **Action:** `Choose` button (when `canAdd`).

### D. Custom Server Footer (`data-testid="suggested-own"`)
- Remove the inline `Your own server` row from inside the sets grid.
- Render a clean footer strip below the providers section:
  - *"Your own server, NextDNS, or Control D?"* + **`Add`** button (when `canAdd`, calling `onown`). Preserves `data-testid="suggested-own"` and the `Add` button contract.

### E. Drawer Clarity & Safety Polish (`data-testid="suggested-drawer"`)
- Keep all existing preview badges (`New`, `Already there`, `Changes {name}`), `<del>`/`<ins>` diff, `If-Match` sequential writes, and parallel/backup blocking checks intact.
- **Explicit removal preview under `Replace`:** When `mode === 'replace'` and `def` has existing members not in `plan.members`, show a muted/warn note listing which members will be removed from `default`.
- **Truthful primary CTA label:**
  - `mode === 'replace'` → **`Replace in {group}`**
  - Else if any row to save has `state === 'changes'` → **`Save changes`**
  - Else → **`Add`**
- **Clear no-op state:** When `!canSave && !busy && !plan?.blocked && !outcome` (every entry is already there and `default` already holds them), display a short muted note (*"Already configured — nothing to change."*) beside the disabled button.

---

## 4. Constraints & Verification
- **Zero backend / OpenAPI changes.**
- **i18n (`API-012`):** Every new English string goes through `tr('upstreamPresets')`; `npm --prefix ui run check:i18n` and `8-i18n-pseudo.spec.ts` must pass with zero literal leftovers.
- **360 px mobile layout:** `8-i18n-fit.spec.ts` must pass with zero horizontal overflow.
- **Bundle budget (`API-005`, `ADR-283`):** Core gzipped bundle stays `≤ 425.0 KiB` (`npm --prefix ui run build`).
- **Tests:** Update `ui/tests/e2e/upstream-presets.spec.ts` and `ui/tests/e2e/8-i18n-pseudo.spec.ts` for the new disclosure, filter bar, configured badges, and truthful CTA labels, plus add coverage for Simple/Advanced mode and provider filters.
