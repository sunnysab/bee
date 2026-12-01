#!/usr/bin/env bash
# Workspace quality gate: formatting, feature checks, the fuzz crate, shell entry points,
# tests that can run without an owned network namespace or a physical host, and the release CLI.
set -euo pipefail
cd "$(dirname "$0")/.."

echo '== fmt'
cargo fmt --all -- --check

# The default feature set is what an operator installs, so it gets its own compile and clippy
# pass; `--all-targets` covers examples, benches and integration tests.
echo '== check (default features)'
cargo check --workspace --all-targets --locked
echo '== clippy (default features)'
cargo clippy --workspace --all-targets --locked -- -D warnings

echo '== check (all features)'
cargo check --workspace --all-targets --all-features --locked
echo '== clippy (all features)'
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings

# Explicitly lint the `bee` binary with no optional features at all to cover its minimal build.
echo '== clippy (bee-cli, no default features)'
cargo clippy -p bee-cli --no-default-features --all-targets --locked -- -D warnings

# The fuzz crate is its own workspace and is never built by the commands above.
echo '== check (fuzz)'
cargo check --manifest-path fuzz/Cargo.toml --locked

# Every shell entry point must at least parse; none of these are executed here.
echo '== bash -n (shell entry points)'
for script in scripts/*.sh scripts/harness/*.sh; do
    bash -n "$script"
done

# Exercise the non-lab CLI as well as the opt-in scenario commands.
echo '== test (bee-cli, default features)'
cargo test -p bee-cli --locked

# Library and integration tests for the protocol and CLI crates: no host network needed.
echo '== test (protocol and CLI, all features)'
cargo test -p bee-core -p bee-path -p bee-wire -p bee-cli --all-features --locked

# `bee-node` without extra features is the configuration every deployment shares.
echo '== test (bee-node, default features)'
cargo test -p bee-node --locked

echo '== test (bee-node lab targets)'
cargo test -p bee-node --features lab --locked --test recovery --example network-fixture

# `bee-node` integration tests with all features exercise the connectivity backends end to end.
# The all-features *library* suite is deliberately not run here: its fixture-namespace cases need
# an owned network namespace and a live public testnet, neither of which a plain checkout has.
# `.github/workflows/rust.yml` runs that suite in an isolated loopback namespace instead.
echo '== test (bee-node integration, all features)'
cargo test -p bee-node --all-features --locked --test '*'

echo '== verify (production release CLI)'
cargo build -p bee-cli --bin bee --release --features connectivity,connectivity-dht,connectivity-mapping --locked
bee="${CARGO_TARGET_DIR:-target}/release/bee"
commands() {
    awk '/^Commands:$/ {list = 1; next} list && /^  / {print $1; next} list {exit}'
}
if [[ $("$bee" --help | commands) != $'member\nguest\nnetwork\nidentity\nticket\nadmin\ntools' ]]; then
    echo 'Production help does not list exactly the seven command domains' >&2
    exit 1
fi
if [[ $("$bee" tools --help | commands) != control ]]; then
    echo 'Production tools help must list only control' >&2
    exit 1
fi

assert_rejected() {
    local status=0
    "$bee" "$@" >/dev/null 2>&1 || status=$?
    if [[ $status != 2 ]]; then
        echo "Expected bee $* to exit 2, got $status" >&2
        exit 1
    fi
}
assert_rejected tools scenario --help
assert_rejected tools scenario --json direct
# Give fixture a valid argument shape but a destination that already exists.
assert_rejected tools fixture "$bee" 2

echo 'check.sh: PASS'
