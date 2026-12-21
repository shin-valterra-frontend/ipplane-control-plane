#!/usr/bin/env bash
set -euo pipefail

echo "=== [1/7] cargo fmt ==="
cargo fmt --all -- --check

echo "=== [2/7] cargo check ==="
cargo check --workspace --all-targets

echo "=== [3/7] cargo clippy ==="
cargo clippy --workspace --all-targets -- -D warnings

echo "=== [4/7] cargo test ==="
cargo test --workspace --no-fail-fast

echo "=== [5/7] cargo doc ==="
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps

echo "=== [6/7] F1 DAG invariant ==="
cargo metadata --no-deps --format-version 1 >/dev/null
# Match package names at line start only: the checkout path itself may contain "ipplane-control-plane".
! cargo tree -p ipplane-domain --prefix none 2>/dev/null | grep -qE "^ipplane-(platform|ui|control-plane|proxy-adapters) " || { echo "FAIL: domain DAG violation"; exit 1; }
! cargo tree -p ipplane-ui     --prefix none 2>/dev/null | grep -qE "^ipplane-(domain|platform|proxy-adapters) " || { echo "FAIL: ui DAG violation"; exit 1; }

echo "=== [7/7] forbid(unsafe_code) in pure crates ==="
for c in domain control-plane ui proxy-adapters; do
  rg -q '#!\[forbid\(unsafe_code\)\]' "crates/$c/src/lib.rs" || { echo "FAIL: missing forbid(unsafe_code) in $c"; exit 1; }
done

echo "=== F2/F3/F4 spot checks ==="
for v in HardChallenge SoftChallenge Throttle NetFail Healthy; do
  rg -q "\b$v\b" crates/domain/src/error.rs || { echo "FAIL: missing Signal::$v"; exit 1; }
done
rg -q "Quorum::Webhook" crates/domain/src/challenge.rs
rg -q "ensure_flippable" crates/domain/src/

echo "✅ ALL CHECKS PASSED"
