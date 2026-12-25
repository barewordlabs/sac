---
name: sac-build-and-verify
description: >-
  Build, test, serve, lock, and release the SAC crate, CLI, registry companion,
  feature matrix, and Python conformance reader using the repository's checked
  `build.voss` graph (`voss build`, `voss build pipeline`, `voss build dev`,
  `voss lock`), `voss build daemon`, and `voss remote build`.
---

# Building, serving, and releasing SAC (`voss build`)

`sac` is fully driven by [build.voss](../../../build.voss) (`voss.build/v2`),
[voss.lock](../../../voss.lock), and [voss.config.voss](../../../voss.config.voss).

## Pipelines (`voss build pipeline`)

| Pipeline | Stages | Purpose |
| :--- | :--- | :--- |
| `dev` | `dev-fmt` -> `dev-build` -> `dev-test` | Fast inner-loop fmt, dev binaries, and workspace lib tests. |
| `ci` | `ci-rust` -> `ci-matrix` | Full Rust CI: fmt, clippy, workspace tests, core-only, 6-feature matrix, and `cargo package`. |
| `ci-full` | `ci-rust` -> `ci-matrix`, `ci-python`, `ci-msrv`, `ci-windows`, `ci-fuzz`, `ci-perf` | Complete local CI including Python conformance, MSRV, Windows MinGW cross-check, bounded ASan fuzz soak, and `tools/performance`. |
| `release` | `ci-rust` -> `ci-matrix`, `ci-python`, `ci-msrv`, `ci-windows`, `ci-fuzz`, `ci-perf`, `ci-audit` -> `build-release` -> `bundle-release` -> `publish-github` | Full verification gate + release binaries, `SHA256SUMS` + manifest bundle, and secret-redacted GitHub Release upload (`GH_TOKEN`). |

## Supervised dev service (`voss build dev`)

- `registry`: builds `sac-registry-dev` and supervises `sac-registry --registry target/sac-registry-dev serve --listen 127.0.0.1:8788 --writable` with TCP readiness probe and automatic rebuild/restart on source edits (`voss build dev --plan`, `voss build dev`).

## Targets (`voss build`)

`sac` *(default, with `BinaryContract`)*, `sac-dev`, `sac-registry` *(with `BinaryContract`)*, `sac-registry-dev`, `dev-bins`, `rust`, `core-only`, `feature-{trust,compression,native,http,privacy-age,serde}`, `features`, `msrv`, `windows`, `fuzz-build`, `fuzz-smoke`, `perf-check`, `package`, `python`, `audit`, `ci`.

## Common commands

```sh
voss build --plan --json
voss build pipeline list
voss build pipeline run dev
voss build pipeline run ci
voss build dev
voss build affected HEAD~1 --plan
voss build sbom --format cyclonedx --out sac.cdx.json
voss lock audit
SAC_BIN=$(voss build ensure sac --bin sac --format path -- --locked)
voss remote build --auto --keep --slot sac-task -- cargo test --locked --workspace --all-features
voss remote close --slot sac-task
```

## Guardrails

- `voss.config.voss` enforces `require_release_opt_in = true`: pass `VOSS_ALLOW_RELEASE=1` for explicit `--profile release` builds.
- Keep `build.voss` in idiomatic Voss 1.0 (`fn`, unqualified names) and validate edits with `voss build --plan --json` and `voss build pipeline list`.
- For wire-format changes, update `specs/`, regenerate `conformance/`, run `voss build python`, and update `CHANGELOG.md`.
