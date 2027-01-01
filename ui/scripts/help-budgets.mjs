// REQ: API-012 (ADR-333) — the size budgets of the help translations, gzipped: one file per language, and all
// of them together. Read by the check (`help-lib.mjs`) and by `postbuild.mjs`; outside the UI with English and
// outside the language packs' budgets.
export const HELP_BUDGET = 40 * 1024;
export const HELPS_BUDGET = 200 * 1024;
