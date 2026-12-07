#!/usr/bin/env bash
# Mechanical checks for the CLAUDE.md security invariants that the compiler cannot express.
# Run from the repository root. Exits non-zero on the first class of violation found.
set -euo pipefail

fail=0
report() { echo "invariant violated: $1"; echo "$2" | sed 's/^/    /'; fail=1; }

# 1. Process spawning: only test code and (Phase 2) crates/remediate/src/runner/.
hits=$(grep -rnE '(process::Command|Command::new|disallowed_methods)' crates --include='*.rs' \
        | grep -vE '^crates/[^/]+/tests/' \
        | grep -vE '^crates/remediate/src/runner/' || true)
[ -n "$hits" ] && report "process spawning outside crates/remediate/src/runner/" "$hits"

# 2. Network capability: minted only by the CLI's online paths (plus its definition and tests).
#    scan.rs (OSV), sync.rs (KEV/EPSS) and plan.rs (registry metadata, D13: the online branch of
#    `pkgw plan`, skipped by --offline and --no-registry; the scheduled run's staging and
#    `plan --refresh` reach it only through plan::build). Nothing else, including the TUI and
#    apply, which read only the caches.
hits=$(grep -rn 'grant_for_online_run' crates --include='*.rs' \
        | grep -vE '^crates/[^/]+/tests/' \
        | grep -vE '^crates/intel/src/net\.rs:' \
        | grep -vE '^crates/cli/src/cmd/(scan|sync|plan)\.rs:' || true)
[ -n "$hits" ] && report "NetCapability minted outside cli scan/sync/plan" "$hits"
# 2b. plan.rs mints it exactly once (the online registry branch).
n=$(grep -c 'grant_for_online_run' crates/cli/src/cmd/plan.rs || true)
[ "$n" != "1" ] && report "plan.rs must mint NetCapability exactly once (found $n)" "$(grep -n grant_for_online_run crates/cli/src/cmd/plan.rs || true)"
# 2b'. scan.rs (online OSV branch) and sync.rs (sync-db: KEV, EPSS and the offline OSV
#      database download, Phase 3a) each mint it exactly once.
for f in scan sync; do
  n=$(grep -c 'grant_for_online_run' "crates/cli/src/cmd/$f.rs" || true)
  [ "$n" != "1" ] && report "$f.rs must mint NetCapability exactly once (found $n)" "$(grep -n grant_for_online_run "crates/cli/src/cmd/$f.rs" || true)"
done
# 2d. The offline OSV bulk importer takes an Http; it never mints a capability or builds a client.
hits=$(grep -nE 'grant_for_online_run|Http::new' crates/intel/src/osv/bulk.rs || true)
[ -n "$hits" ] && report "osv bulk sync builds its own HTTP client" "$hits"
# 2c. Registry modules never mint a capability or follow metadata URLs (they take an Http).
hits=$(grep -rnE 'grant_for_online_run|Http::new' crates/intel/src/registry crates/cli/src/cmd/regfetch.rs crates/cli/src/cmd/remctx.rs || true)
[ -n "$hits" ] && report "registry code builds its own HTTP client" "$hits"

# 3. Never follow links during discovery.
hits=$(grep -rnE 'follow_links\(\s*true|canonicalize\(' crates/discovery/src || true)
[ -n "$hits" ] && report "link following in discovery" "$hits"

# 4. Discovery must not depend on an async runtime or HTTP client.
hits=$(grep -nE '^\s*(tokio|reqwest|hyper)\b' crates/discovery/Cargo.toml || true)
[ -n "$hits" ] && report "discovery depends on a runtime/network crate" "$hits"

# 5. Never invoke `uv cache` (D14) anywhere in shipped code.
hits=$(grep -rnE '"cache"' crates/*/src --include='*.rs' | grep -i 'uv' || true)
[ -n "$hits" ] && report "possible uv cache invocation" "$hits"

# 6. npm packages must never carry lifecycle scripts.
hits=$(grep -rln '"scripts"' packaging/npm --include='*.json' --include='*.tmpl' || true)
[ -n "$hits" ] && report "npm package declares scripts" "$hits"

# 7. The TUI never runs package managers or touches the network: no runner, no NetCapability,
#    and no async-runtime/HTTP/intel dependency (rescan goes through the CLI's scan path).
hits=$(grep -rnE 'HardenedRunner|CommandRunner|runner::exec|NetCapability|grant_for_online_run' crates/tui/src || true)
[ -n "$hits" ] && report "crates/tui uses the runner or the network capability" "$hits"
hits=$(grep -nE '^\s*(tokio|reqwest|hyper|pkgw-intel)\b' crates/tui/Cargo.toml || true)
[ -n "$hits" ] && report "tui depends on a runtime/network crate" "$hits"

# 8. Scheduler integration (Phase 3b/3c) is Level 0 plus proposal staging. It mints no network
#    capability (the scheduled run reuses the sync-db and scan paths, and the plan builder's one
#    registry grant in plan.rs), and it never applies, snapshots, issues grants or uses the runner.
#    Only install/uninstall may use the snapshot crate's no-follow file primitives; the scheduled
#    job itself (run.rs) may not touch pkgw_snapshot at all.
hits=$(grep -rnE 'grant_for_online_run|Http::new|NetCapability|pkgw_remediate|MutationGrant|issue_grant|PermissionLevel|L1Staged|L2ScopedAuto|plan::|apply::|execute_apply|execute_rollback|Snapshotter|HardenedRunner|CommandRunner|runner::' crates/cli/src/cmd/schedule || true)
[ -n "$hits" ] && report "schedule code reaches beyond Level 0 monitoring + staging" "$hits"
hits=$(grep -nE 'pkgw_snapshot' crates/cli/src/cmd/schedule/run.rs || true)
[ -n "$hits" ] && report "schedule run uses the snapshot crate" "$hits"
# 8b. The schedule reaches the proposals module only through `proposals::stage` (never refresh,
#     which stores a confirmable plan; that is a human's action).
hits=$(grep -rnoE 'proposals::[A-Za-z_{]+' crates/cli/src/cmd/schedule | grep -vE 'proposals::(stage|\{self)$' || true)
[ -n "$hits" ] && report "schedule code uses proposals beyond stage" "$hits"
hits=$(grep -rnE '\brefresh\(' crates/cli/src/cmd/schedule || true)
[ -n "$hits" ] && report "schedule code refreshes a proposal" "$hits"
# 8c. The read-only plan builder (plan.rs) and the staging module (proposals.rs) never reach
#     apply, rollback, the runner, snapshots or grants.
hits=$(grep -nE 'execute_apply|execute_rollback|issue_grant|MutationGrant|PermissionLevel|Snapshotter|HardenedRunner|CommandRunner|runner::exec|pkgw_snapshot|apply::' crates/cli/src/cmd/plan.rs crates/cli/src/cmd/proposals.rs || true)
[ -n "$hits" ] && report "plan builder / staging reaches apply, runner, snapshot or grants" "$hits"
# 8d. Staging builds exactly one plan, unstored (store_it = false), so it can never be confirmed.
n=$(grep -c 'plan::build(STAGE_TIER, None, false, RegistryMode::Online)' crates/cli/src/cmd/proposals.rs || true)
[ "$n" != "1" ] && report "proposals::stage must build its plan unstored exactly once (found $n)" "$(grep -n 'plan::build' crates/cli/src/cmd/proposals.rs || true)"

# 9. Level 2 (unattended auto-apply) is locked off by design (human in the loop). Nothing outside
#    the policy module that defines it and the policy tests names `L2ScopedAuto`; issue_grant
#    refuses it; no CLI flag can select a permission level.
hits=$(grep -rn 'L2ScopedAuto' crates --include='*.rs' \
        | grep -vE '^crates/policy/src/permission\.rs:' \
        | grep -vE '^crates/policy/tests/' || true)
[ -n "$hits" ] && report "L2ScopedAuto named outside policy (L2 is locked off)" "$hits"
n=$(grep -c 'L2ScopedAuto { .. } => return Err(GrantDenied::Level2Disabled)' crates/policy/src/permission.rs || true)
[ "$n" != "1" ] && report "issue_grant must refuse L2ScopedAuto" "(pattern not found in crates/policy/src/permission.rs)"
hits=$(grep -nE 'pub (level|permission[a-z_]*|auto[a-z_]*): ' crates/cli/src/main.rs || true)
[ -n "$hits" ] && report "a CLI flag could select a permission level / auto-apply" "$hits"

exit $fail
