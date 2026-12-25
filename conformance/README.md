# SAC1 conformance vectors

This corpus describes the current immutable object-graph format. Earlier
prerelease section-format specifications and corpora have been replaced.

`manifest.json` binds each byte fixture's SHA-256, expected acceptance, selected
snapshot and exact `hello.txt` content. The independent Python fixture writer
produces sealed, live and compressed archives. Negative vectors cover trailing
bytes, corrupt trailer checksums, nonzero preamble reserved bytes with a valid
digest, a truncated magic-only file, and discarded prerelease signatures/layouts
including the former eight-byte signature. Valid files use exactly four ASCII
magic bytes `SAC1` followed by four reserved zero bytes.
Two immutable negative controls are complete historical archives. The May Koda
prototype writer at `42499d45c` emitted `koda-sac-prototype-256.sac` using its
original two-section test fixture. `sac-0.1.1-section-128.sac` is the minimal
archive from SAC `f7a1c0955:conformance/sac/valid/minimal/fixture.sac`. Both
original readers accepted their respective files. Rust and Python reject them
at the current preamble. The generator checks their fixed SHA-256 digests.

Hashes do not protect a reader from the author of an archive, so most negative
vectors are correct in every hash and break one rule of the canonical bodies:
the order, spelling and types of directory entries, their metadata bounds, exact
extent lengths, directory fences and heights, deterministic CBOR, and the
declarations of a snapshot. `structures` in the generator names each rule. Both
readers refuse each vector, although not always with the same category of error:
the Rust reader reports some excessive counts as a limit. `every-core-feature`
is their valid counterpart and guards against refusing too much.
Extension vectors cover opaque profile closures, unsupported schemas of known
core kinds beneath a profile, unknown optional core capabilities, and required
core versus profile capabilities. Generic core recovery does not claim profile
semantic validation.

The Rust `conformance` integration test and Python recovery tests consume these
same bytes. Core-only Rust builds exercise the mandatory pure-Rust Zstandard
decoder. This corpus checks admission, resource/core verification and exact
content; application-profile semantics, publisher trust and live durability
coordination remain separate. The owning Rust/Python suites additionally cover
faults, quotas, locator repair, profiles, extraction and publication interleavings.

Beyond the fixed vectors, `tools/test_sac1_hostile.py` damages random parts of a
graph before it is hashed and compares the answers of both readers.
`tests/sac1_hostile_graphs.rs` and the fuzz target `hostile_graph` do the same
within Rust, and check that what is accepted also lists, routes and reads.

```sh
python3 -m pip install -r tools/sac1-requirements.txt
python3 tools/generate_conformance.py --check
cargo +1.97.1 test --test conformance --all-features
cargo +1.97.1 test --test conformance --no-default-features
python3 tools/test_sac1_recover.py
SAC_TEST_BINARY=target/debug/sac python3 tools/test_sac1_hostile.py
```

Regenerate intentionally changed bytes with `python3 tools/generate_conformance.py`.
