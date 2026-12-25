# Contributing to SAC

SAC is prerelease software. The wire format and the Rust API can change.
Open an issue before you start a large change.

## License of contributions

The `sac` crate and CLI are licensed under the [MIT License](LICENSE); the
optional `sac-registry` companion in `registry/` is licensed under the
[Apache License, Version 2.0](registry/LICENSE) (see
[registry/NOTICE](registry/NOTICE)). When you submit a contribution, you agree
to license it under the license of the crate you modify.

## Report a problem

- Report a bug or request a function in a GitHub issue. Include the commit, the
  Cargo features, the command and a minimal input.
- Report a vulnerability in private. Obey [SECURITY.md](SECURITY.md). Do not
  open a public issue for a vulnerability.

## Build and test

You need a Rust toolchain. The minimum supported Rust version is 1.90.

GitHub Actions runs the full matrix automatically on pushes to `main` and pull
requests via [.github/workflows/ci.yml](.github/workflows/ci.yml) (native Linux,
macOS, and Windows test runs, core-only and optional feature matrix, MSRV 1.90,
independent Python conformance reader, `tools/performance`, bounded ASan fuzz
soak across all 8 targets, and `cargo audit`). Tagged releases (`vX.Y.Z`) build
and publish verified Linux, macOS, and Windows `sac` + `sac-registry` bundles
with `SHA256SUMS` via
[.github/workflows/release.yml](.github/workflows/release.yml). The same checks
run locally through the checked Voss build graph in [build.voss](build.voss) (or
`tools/ci.sh` in environments without `voss`). Run them before you open a pull
request:

```sh
voss build --plan --json    # inspect the build graph
voss build                  # build the `sac` CLI
voss build ci               # run rust, core-only, features, and package checks
voss build rust python --define python=.venv/bin/python
```

The HTTP and registry tests bind to loopback. If Voss denies the bind,
run the full suite on a trusted checkout with host networking enabled.
This disables child isolation for that invocation.

```sh
voss build --allow-host-network --define python=.venv/bin/python rust core-only features msrv fuzz-build package python
```

You can run all CI jobs, list them, or select individual jobs through the shell runner:

```sh
tools/ci.sh
tools/ci.sh --list
tools/ci.sh rust python
```

`tools/ci.sh` uses Voss when available. With `SAC_CI_NO_VOSS=1` or a custom
`CARGO` command, it uses the standalone runner and writes job logs to
`target/ci/<job>.log`. A failing job exits with a nonzero status. To offload
checks to a remote SSH build host with automatic local fallback, use
`voss remote build --auto --keep --slot <slot> -- ...`.

| Job | Checks |
| --- | --- |
| `rust` | Workspace format check, clippy and tests with all features, including the registry companion. |
| `core-only` | Clippy and tests with no default features. |
| `features` | Tests with each optional feature alone. |
| `msrv` | Build with the minimum supported Rust version. |
| `fuzz-build` | Build of the fuzz targets. Needs a nightly toolchain and `cargo-fuzz`. |
| `fuzz-smoke` | Build and bounded ASan smoke soak across all 8 fuzz targets (`tools/fuzz_smoke.sh`). |
| `perf-check` | Compile check of the `tools/performance` benchmark crate. |
| `package` | Build and file list of the crate package. |
| `windows` | Lint and link of the Windows build. Needs a MinGW-w64 linker and the `x86_64-pc-windows-gnu` target. To run the programs, use Windows. |
| `audit` | Dependencies with published advisories. Needs `cargo-audit` and network access. |
| `python` | The independent Python reader and the conformance vectors. |

If a required tool is missing, the job fails. The standalone runner prints
installation instructions for missing Python packages, Rust MSRV, and fuzz tooling.

Say in your pull request which jobs you ran and on which operating system.

The CLI and privacy integration tests accept `SAC_TEST_BIN` as an override for
the production executable. Use it to pin an already-built executable with the
matching feature set when running test binaries directly in a shared checkout;
concurrent builds with other features can replace the usual `target/debug/sac`.
For Python/native interoperability tests, set `SAC_TEST_BINARY` to the matching
production executable when running the `python` job.

## Independent Python reader

The Python reader in `tools/` is a second implementation of the format. A
change to the wire format must keep the two implementations in agreement. The
`python` job needs the packages in `tools/sac1-requirements.txt`:

```sh
python3 -m venv .venv
.venv/bin/pip install -r tools/sac1-requirements.txt
PYTHON=.venv/bin/python tools/ci.sh python
```

## Conformance vectors

The byte fixtures in `conformance/` are shared by the Rust tests and the Python
tests. If you change the wire format on purpose:

1. Update the specification in `specs/`.
2. Run `python3 tools/generate_conformance.py` to make the fixtures again.
3. Run the Rust tests and the Python tests.
4. Add an entry to [CHANGELOG.md](CHANGELOG.md).

## Fuzz targets

The fuzz targets are in `fuzz/`. They need a nightly toolchain and
`cargo-fuzz`.

```sh
cargo install cargo-fuzz --locked
cargo +nightly fuzz build --dev
cargo +nightly fuzz run hostile_graph
```

`read_sac1` reads its input as an archive. Nearly every change of it fails a hash,
so it tests admission. `hostile_graph` damages a graph of core objects before it
is hashed, and tests the rules behind the hashes.

## Rules for a change

- Keep `unsafe` code out of the crate. The crate denies `unsafe_code`. The only
  exception is the small native syscall adapter.
- Give each operation finite limits. A reader must not trust a length, a count
  or an offset from a file before it checks the value.
- Keep verification results separate. Do not report profile validation,
  publisher trust or durability from an operation that did not check it.
- Update the specification, the CLI guide and the changelog in the same change
  as the code.
