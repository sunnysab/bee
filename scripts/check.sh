#!/usr/bin/env bash
# Workspace quality gate: formatting, feature checks, the fuzz crate, shell entry points,
# tests that can run without an owned network namespace or a physical host, and the release CLI.
set -euo pipefail
cd "$(dirname "$0")/.."

echo '== fmt'
cargo fmt --all -- --check

echo '== versions'
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -1)
[[ -n $version ]] || { echo 'Cargo.toml has no workspace version' >&2; exit 1; }
expect_line() {
    local file=$1 line=$2
    if ! grep -Fqx -- "$line" "$file"; then
        echo "$file: expected '$line'" >&2
        exit 1
    fi
}
expect_line packaging/arch/bee-cli/PKGBUILD "pkgver=$version"
if [[ $(head -1 packaging/debian/changelog) != "bee ($version) "* ]]; then
    echo "packaging/debian/changelog: expected bee ($version) in the first entry" >&2
    exit 1
fi

# 管理端独立发版，不能用 CLI 的版本覆盖桌面或 Android 包版本。
apiary=$(python3 -c 'import json; print(json.load(open("apps/apiary/package.json"))["version"])')
expect_line apps/apiary/src-tauri/Cargo.toml "version = \"$apiary\""
expect_line apps/apiary/src-tauri/tauri.conf.json "  \"version\": \"$apiary\","
expect_line packaging/arch/bee-apiary/PKGBUILD "pkgver=$apiary"
expect_line apps/apiary/src-tauri/gen/android/app/build.gradle.kts "        versionName = \"$apiary\""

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
for script in scripts/*.sh scripts/harness/*.sh packaging/*.sh packaging/arch/*.sh packaging/arch/*/{PKGBUILD,*.install}; do
    bash -n "$script"
done

for script in packaging/debian/*.{postinst,postrm,prerm}; do
    sh -n "$script"
done

# Exercise the production CLI.
echo '== test (bee-cli, default features)'
cargo test -p bee-cli --locked

# Library and integration tests for the protocol and CLI crates: no host network needed.
echo '== test (protocol and CLI, all features)'
cargo test -p bee-core -p bee-path -p bee-wire -p bee-io -p bee-platform -p bee-provision -p bee -p bee-cli --all-features --locked

# `bee-node` without extra features is the configuration every deployment shares.
echo '== test (bee-node, default features)'
cargo test -p bee-node --locked

echo '== test (bee-lab, including network-fixture)'
cargo test -p bee-lab --locked

# `bee-node` integration tests with all features exercise the connectivity backends end to end.
echo '== test (bee-node integration, all features)'
cargo test -p bee-node --all-features --locked --test '*'

# The all-features *library* suite needs a network namespace of its own, so it runs inside a
# private user and network namespace with only loopback up. It is the same suite the CI
# `isolated-tests` job runs; running it here keeps a green local gate from hiding a red CI run.
# Set BEE_SKIP_ISOLATED=1 only when the host cannot create that namespace, and say so.
if [[ ${BEE_SKIP_ISOLATED:-0} != 1 ]]; then
    echo '== test (bee-node library, all features, isolated loopback)'
    # The test process must keep the caller's unprivileged identity: a user namespace that maps
    # it to root would let permission-denial cases succeed. Only the network is new, and sudo is
    # used to create it so no UID mapping is involved.
    if sudo -n unshare --net -- true 2>/dev/null; then
        sudo -n unshare --net -- bash -c '
            set -euo pipefail
            ip link set lo up
            exec setpriv --reuid "$1" --regid "$2" --init-groups \
              --bounding-set=-all --inh-caps=-all --ambient-caps=-all --no-new-privs \
              env HOME="$3" PATH="$4" CARGO_HOME="$5" RUSTUP_HOME="$6" \
              "$7" test -p bee-node --all-features --locked --offline --lib -- --test-threads=4
        ' bash "$(id -u)" "$(id -g)" "$HOME" "$PATH" "${CARGO_HOME:-$HOME/.cargo}" \
            "${RUSTUP_HOME:-$HOME/.rustup}" "$(command -v cargo)"
    else
        echo 'check.sh: sudo -n unshare --net unavailable; the isolated library suite was skipped' >&2
        echo 'check.sh: run it the way CI does, or accept that this gate does not cover it' >&2
        exit 1
    fi
fi

echo '== verify (production release CLI)'
cargo build -p bee-cli --bin bee --release --features connectivity,connectivity-dht,connectivity-mapping --locked
bee="${CARGO_TARGET_DIR:-target}/release/bee"
commands() {
    awk '/^Commands:$/ {list = 1; next} list && /^  / {print $1; next} list {exit}'
}
if [[ $("$bee" --help | commands) != $'member\nguest\nnetwork\nidentity\nticket\npeering\nadmin\ntools\nversion\ndoctor' ]]; then
    echo 'Production help does not list exactly the ten command domains' >&2
    exit 1
fi
if [[ $("$bee" peering --help | commands) != $'declaration\nobservation\napprove\ntransit-approve\ntransit-issue\ntransit-revoke\nrelay-approve\nrelay-revoke\nexpectation\ngrant\nput-relation\nput-discovery\nput-access\nremove-access\nput-relay-policy\nput-resources\ninstall-access-credential\ninstall-revocation\ninstall-issuer-delegation\nset-bootstrap-endpoint\nset-rendezvous-endpoint' ]]; then
    echo 'Production peering help does not list exactly its subcommands' >&2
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
