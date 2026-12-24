# SAC

Sealed Artifact Container (`SAC1`): `#![forbid(unsafe_code)]` Rust library & CLI (`sac`), optional registry (`registry/`), and independent Python reference reader (`tools/sac1_recover.py`).

## Build and verification (`voss build`)

[build.voss](build.voss), [voss.lock](voss.lock), and [voss.config.voss](voss.config.voss) drive builds, CI pipelines, registry dev serving, and releases:

```sh
voss build --plan --json              # inspect build graph (`voss build pipeline list`, `voss lock audit`)
voss build                            # build default `sac` binary (with BinaryContract)
voss build dev-bins                   # fast dev binaries (`sac-dev`, `sac-registry-dev`)
voss build pipeline run dev           # fmt -> dev binaries -> workspace lib tests
voss build pipeline run ci            # core-only + feature matrix + package (`ci-full` adds Python + MSRV)
voss build dev                        # supervise local `sac-registry` on 127.0.0.1:8788
voss build ensure sac --bin sac --format path -- --locked
voss build daemon wrap --on-green auto -- cargo test --locked --lib
voss remote build --auto --keep --slot <slot> -- env RUST_TEST_THREADS=1 cargo test --locked --workspace --all-features
```

- `tools/ci.sh` delegates to `voss build` (`SAC_CI_NO_VOSS=1` selects the standalone POSIX fallback).
- Explicit `--profile release` requires `VOSS_ALLOW_RELEASE=1`. Set `RUST_TEST_THREADS=1` for full native store/CLI suites; use `SAC_TEST_BIN` / `SAC_TEST_BINARY` to pin a test executable.

## Authoring rules

- Keep `unsafe_code = "deny"` across crate and registry, enforce finite bounds on every decoder/reader input, and keep verification outcomes distinct (integrity, profile, publisher trust, durability).
- Wire-format changes must update `specs/`, regenerate `conformance/` (`tools/generate_conformance.py`), sync `tools/sac1_recover.py`, and update `CHANGELOG.md`.
- Registry storage or protocol changes must update `registry/FORMAT.md`, change the format identifiers, and keep an upgrade path for stored registries.
- Keep `build.voss` in idiomatic Voss 1.0 (unqualified names) and validate with `voss build --plan --json`, `voss build pipeline list`, and `voss lock audit`.
- Work in `main` (no ad-hoc branches/worktrees), never run destructive git commands, and commit only when asked.
