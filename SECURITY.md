# Security policy

Report a vulnerability privately through the repository's GitHub security
advisories. Include a minimal input, the exact package revision and features,
and the operation and limits used. This implementation is prerelease.

## Boundaries

SAC1 authenticates immutable objects against IDs supplied by an admitted root
or authenticated parent. Physical locators remain checked hints. Bounded root
admission, requested content verification, full physical/core validation,
application-profile validation, publisher trust and coordinated live durability
are distinct outcomes. Only the owning operation may claim its completed scope.

Readers enforce frame size and child-count bounds, checked offset arithmetic,
strict deterministic CBOR limits and single-frame bounded Zstandard decoding.
Archive operations additionally receive finite source, decoded, logical-output,
frame, edge, memory, temporary-disk, depth and elapsed-work limits. A limit error
is incomplete verification. Store cache budgets exclude arbitrary caller-held
immutable views; callers must budget those separately.

Native writes hold exclusive publication authority and acknowledge only after
data and slot durability barriers. Failed or uncertain publication requires
reconciliation. Recovery never promotes an orphan commit from hash validity
alone. Extraction uses confined operations, fresh staging and no-clobber
installation. Contained extraction (`unpack`, `ArchiveReader::extract`) maps
names outside a portable set and applies no links or stored permissions; use it
for untrusted input. Tree extraction (`extract`, `ArchiveReader::extract_tree`)
restores recorded names, symbolic links whose targets can name paths outside
the tree, and permission bits without set-user-ID, set-group-ID or sticky.
Neither writes an entry through a link. `privacy-wrap` keeps its private copy
of the plaintext beside the input, without a name, and never at the wrapper's
destination. On Windows, extraction also refuses names with a meaning of their
own, such as devices, streams (`a:b`) and names with a backslash. Same-file
maintenance requires a Unix host.

Optional signature verification uses caller-supplied trust policy. age privacy
requires external post-quantum identities and refuses classic X25519 keys.
Neither content hashes nor included signatures alone establish publisher
authorization, freshness or application correctness.
Unsafe Rust is denied throughout the crate (`unsafe_code = "deny"`) except in
two small audited native syscall adapters: `src/v1/native/platform.rs` (Unix
read-ahead advice, effective UID, hole punching, and preallocated private
spill-file mapping) and `src/v1/native/windows.rs` (local NTFS volume/directory
checks, exclusive range locking, and no-clobber rename). No raw pointers escape
those modules, and mapped spill files are unlinked, preallocated, and owned by a
single table. Native compression and cryptographic dependencies
retain their own implementation boundaries. Same-file maintenance requires the
cooperating reader and journal contract in
[the maintenance documentation](docs/same-file-maintenance.md).

## Registry

The [SAC Registry](registry/README.md) validates a complete archive before a
release names it, and checks the digest of every stored part before it returns
any of its bytes. A release name never changes its meaning, also after deletion.

Release signatures establish the publisher. They cover the complete release
record, so neither a registry nor anyone who can write to it can move a signature
to another name, version or archive. Readers check signatures against their own
keys and do not depend on the registry for that. A trust policy fails closed: a
missing policy file, a name without a rule and a false signature are all errors.
A registry with a publisher policy applies it to every publication. Without one,
a write token permits publication under any name.

Signatures do not prevent a registry from withholding releases or from serving an
older version that was asked for by name. Revoking a key stops new publications
and is up to each reader's own policy for existing ones. Signing keys are files
that only their owner can read. They have no passphrase.

A service without tokens listens on loopback only and refuses requests for other
host names, which stops web pages that rebind their name. Tokens are compared in
constant time and never logged. Use a TLS reverse proxy for other machines.
Clients send credentials to the configured origin only. The HTTP client follows
no redirects. The OCI client follows them over HTTPS and removes credentials when
the origin changes. It reads the Docker configuration entry of the one host that
it contacts.

The registry directory is private to its operator. Anyone who can write to it can
withdraw releases, but cannot change bytes without failing their digest.

## Verification

```sh
cargo +1.97.1 test --all-features
cargo +1.97.1 test --no-default-features
python3 -m pip install -r tools/sac1-requirements.txt
python3 tools/test_sac1_recover.py
python3 tools/generate_conformance.py --check
```

See [the wire specification](specs/01-sac-core-v1.md),
[conformance vectors](conformance/README.md) and
[independent recovery](tools/SAC1_RECOVERY.md) for verification scopes.
