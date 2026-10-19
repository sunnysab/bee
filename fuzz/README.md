# mesh-wire fuzz targets

Standalone cargo-fuzz workspace (not a member of the root workspace) with two targets:

| target | exercises |
|---|---|
| `wire` | `mesh_wire::DataHeader::decode` and `mesh_wire::classify` on arbitrary bytes |
| `control` | `mesh_core::control::Payload::decode(code, body)` on arbitrary bytes and `Envelope::decode` with input bounded to `UDP_MAX` and an empty `Trust` member map |

Both harnesses only assert invariants that must hold for *any* input (no panic, decode
roundtrip, `0x11` prefix separation). A panic or abort is a fuzz failure.

## Running

Coverage-guided fuzzing needs a nightly toolchain and cargo-fuzz:

```
cargo install cargo-fuzz
cargo +nightly fuzz run wire
cargo +nightly fuzz run control
```

## Compilation is not a campaign

This workspace type-checks and builds on stable Rust 1.99.1 without cargo-fuzz:

```
cargo check --manifest-path fuzz/Cargo.toml
cargo build --manifest-path fuzz/Cargo.toml
```

The binaries (e.g. `target/debug/wire`) then run, but the stable build carries no
sanitizer coverage instrumentation (no `-Cpasses=sancov-module`), so libFuzzer reports
"no interesting inputs were found" and the run is a blind smoke test of random inputs,
not a coverage-guided campaign. Only `cargo +nightly fuzz run` produces a real campaign.
Seeds live in `corpus/<target>/`.
