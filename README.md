# loxi-ai-architect

Native Rust AI domain Architect over the generic Architect SDK. The
AI-domain contracts are owned by `contracts/`; the Principal/Coordinator
is optional. The caller chooses the exact operation/profile and offer.
Grid holds logical reservations; Node has physical custody and authority.
AI Architect validates AI semantics without ranking, fallback or semantic
coordination. No public server, production authority or worker runtime.

## Development candidate (LOXI-43)

The [current AI Architect contract](docs/AI-ARCHITECT.md) describes direct
consumption through the generic SDK, domain validation, history and authority
boundaries. Integration tests use the pinned Grid with synthetic authorities;
this candidate requires independent review and QA before integration and does
not establish physical execution or production authority. The [previous LOXI-36
document](docs/AI-ARCHITECT-V1.md) is historical evidence, not a current API.
The [AI contract leaf](contracts/docs/AI-CONTRACTS-V1.md) describes the
current domain contract and its independent verification.

## Toolchain and verification

Use exact Rust/Cargo 1.100.1 pinned in `rust-toolchain.toml`, with rustfmt
and wasm32-unknown-unknown, without changing the global default. Both
manifests and lockfiles pin the approved Core; the root also pins the
approved Architect SDK and dev-only Grid. No legacy composition.

```sh
rustc +1.100.1 --version
cargo +1.100.1 --version
export CARGO_HOME="$(cd ../loxi-orchestrator-contract/target/c2-contract/cargo-home && pwd -P)"
export CARGO_TARGET_DIR="$PWD/target/ai-architect-rust-1.100.1"
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
cargo +1.100.1 fmt --check
cargo +1.100.1 check --offline --locked --all-targets
cargo +1.100.1 test --offline --locked --all-targets -- --test-threads=1
cargo +1.100.1 doc --offline --locked --no-deps
cargo +1.100.1 test --offline --locked --doc
cargo +1.100.1 tree --offline --locked -i loxi-core
git diff --check
```

Use the existing authorized cache only; missing dependencies are a blocker.
The root integration suite is a required gate. Verify the leaf separately
using its documented native and WASM/JS
checks. No new dependencies, downloads or additional checkouts.
