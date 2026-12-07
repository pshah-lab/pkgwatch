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
hits=$(grep -rn 'grant_for_online_run' crates --include='*.rs' \
        | grep -vE '^crates/[^/]+/tests/' \
        | grep -vE '^crates/intel/src/net\.rs:' \
        | grep -vE '^crates/cli/src/cmd/(scan|sync)\.rs:' || true)
[ -n "$hits" ] && report "NetCapability minted outside cli scan/sync" "$hits"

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

exit $fail
