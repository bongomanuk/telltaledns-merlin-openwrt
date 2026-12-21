# Stability and compatibility

TelltaleDNS is pre-1.0. Releases before 1.0 can still change configuration keys and APIs, and each release's notes (on the [releases page](https://github.com/paimonsoror/telltaledns/releases)) call out every such change, under "Upgrading from 0.N" where there is one. This page says what has stayed compatible so far and how to check it, so you can plan an upgrade. It describes what the project has done; it is not a promise about the future, and it gives no date for 1.0.

## What has stayed compatible
- **The REST API.** Every operation is under `/api/v1`. From 0.7.0 to 0.13.0 the OpenAPI document grew from 141 to 201 operations, and no operation was removed or moved to another path or method (0.7.0: 141, 0.8.0: 145, 0.9.0: 145, 0.10.0: 148, 0.11.0: 154, 0.12.0: 196, 0.13.0: 201). To count them yourself in a clone of the repository:
  ```sh
  for t in v0.7.0 v0.13.0; do
    git show "$t:docs/api/openapi.json" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(sum(m in ("get","put","post","delete","patch") for i in d["paths"].values() for m in i))'
  done
  ```
  The OpenAPI document (`docs/api/openapi.json`) is generated from the code, and a test (`api_001_committed_openapi_matches_the_code`) fails when the file and the code differ. The list of agent tools has a committed snapshot too (`docs/api/mcp-tools.json`).
- **Configuration keys.** Releases have added keys. A node refuses a key its version does not know, in its own files and in the cluster's shared configuration (a replica then keeps serving its last version and the Cluster page shows it behind). So going back to an earlier version means taking out the keys that version does not know first; the notes and the "Going back" note of each feature in the [running guide](running.md) name them.
- **The state database.** Read from the code (a downgrade has not been drilled): the changes to `state.db` so far create tables, columns, indexes and triggers, and one starting row (the migrations in `crates/telltale-store/src/state.rs`). A binary that opens a file already past the migrations it knows leaves the file as it is: the newer columns stay, and the older binary does not use them.
- **Backups.** `telltale backup restore` refuses a backup whose format number is newer than the one it writes (`crates/telltale/src/backup.rs`). The format number has been 1 so far, so no backup has been refused for this reason yet.

## What was removed
Removals are named in the release notes of the version that made them. So far: the previous dashboard view (0.12.0, ADR-274), and the Mullvad presets after the provider ended its public encrypted DNS service (0.12.0, ADR-282).

## How a change is announced
A change, and a removal, is named in the release notes of the version that makes it. No separate warning period has been used so far.

## Fixes
Fixes ship in a new release of the latest stable line. The [supported-versions policy](../SECURITY.md#supported-versions) says which builds the project looks after.

## Upgrading and going back
In a cluster, upgrade the replicas first and the primary last ([Upgrading from the cluster](running/cluster.md#upgrading-from-the-cluster)). To go back, see [Recovery and rollback](recovery.md).
