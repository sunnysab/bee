#!/usr/bin/env bash
# Workspace quality gate: formatting, every feature configuration, the fuzz crate, the shell
# entry points, and the test suites that can run without an owned network namespace, a TUN
# device or a physical host.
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

# The `bee` binary is also built and tested with no optional features at all: that is the only
# configuration that proves the `#[cfg(not(feature = ...))]` branches are warning-clean.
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

# Library and integration tests for the protocol and CLI crates: no host network needed.
echo '== test (protocol and CLI, all features)'
cargo test -p bee-core -p bee-path -p bee-wire -p bee-cli --all-features --locked

# `bee-node` without extra features is the configuration every deployment shares.
echo '== test (bee-node, default features)'
cargo test -p bee-node --locked

# `bee-node` integration tests with all features exercise the connectivity backends end to end.
# The all-features *library* suite is deliberately not run here: its fixture-namespace cases need
# an owned network namespace and a live public testnet, neither of which a plain checkout has.
# `.github/workflows/rust.yml` runs that suite in an isolated loopback namespace instead.
echo '== test (bee-node integration, all features)'
cargo test -p bee-node --all-features --locked --test '*'

echo 'check.sh: PASS'
