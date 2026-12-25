# Generic SAC1 command-line tools

## Build

Build the production tools with `cargo build --release --bin sac`. The default
features include the native file backend, compression, Ed25519 trust/signing,
age encryption, and bounded HTTP range reading. The Rust native
writer also supports `NativeStore::set_compression_level(0)` for raw,
latency-sensitive live appends; CLI compression defaults remain level 1.
All commands use current SAC1 archives and accept both `--option value` and
`--option=value` syntax. `sac inspect <archive|URL|->` reports selected-root
admission, the snapshot’s profile declarations (ID, version and root hash) and its
feature declarations (scope, ID, version and required flag). By default each profile
reports `unchecked`. Discovery reads the snapshot without following profile roots.

`sac inspect archive.sac --validate-profiles` (and `sac verify archive.sac --validate-profiles`
for combined physical, core, and profile verification) additionally runs all six built-in
profile validators (`sac.metadata.v1`, `sac.recovery.v1`, `sac.indexed_table.v1`,
`sac.live-map.v1`, `sac.memtable.v2`, and `sac.memtable.v1`). Each supported declaration reports `valid` or
`invalid`. A known profile with an unsupported version or required feature
reports `unsupported`. Other owners’ declarations stay `unchecked`. An invalid
profile produces the report on stdout and exit status 1. Unsupported or unchecked
profiles are informational in `inspect`, while `verify --validate-profiles` fails
closed on invalid or unsupported known profiles. Limit and I/O errors fail the
operation. Full core verification is available through `sac verify`.

The Rust `MemtableStore` API provides a WAL-backed key/value overlay with
periodic checkpoints; see [the API notes](api-notes.md#durable-memtable).
Generic CLI readers see its latest published checkpoint, with keys encoded as
`k` plus lowercase hexadecimal resource names. They do not replay its `.wal`
or transient `.wal.next` sidecars. Open the store through `MemtableStore` to
recover pending writes before using CLI tools, and keep the archive and all
present WAL sidecars together for backup or relocation. This
dedicated profile must be updated through the memtable API.

The development-only Merkle trie/dual-map comparison under
`tools/performance/PREFIX_TRIE.md` uses an application profile for its live view.
Generic CLI commands preserve that profile's authenticated closure but do not
interpret its overlay. This applies to the trie-delta, bucketed-trie-delta and paged-delta
profiles; their combined live view requires the owning reader. The benchmark's
incremental checkpoint/export produces
an ordinary resource snapshot for `list`, `read` and `verify`, retaining shared
payloads and untouched directory pages. It does not add a CLI backend or change
the default writer.

## Shell completion

`sac completions` prints a script that completes commands, options and file names
on Tab, also for `sac registry`. Add one line to the configuration file of your
shell:

| Shell | File | Line |
| --- | --- | --- |
| bash | `~/.bashrc` | `eval "$(sac completions bash)"` |
| zsh | `~/.zshrc`, after `compinit` | `source <(sac completions zsh)` |
| fish | `~/.config/fish/config.fish` | `sac completions fish \| source` |

## Command summary

```
sac pack ./files archive.sac
sac pack ./files - | sac unpack - ./received
sac pack ./files live.sac --live
sac keygen publisher.key
sac sign archive.sac signed.sac --key publisher.key --purpose org.example.release/v1
sac list archive.sac
sac verify signed.sac --trust-key ed25519:HEX --purpose org.example.release/v1
sac inspect archive.sac --validate-profiles
sac read archive.sac images/program.bin --offset 262130 --length 65536 > range.bin
sac read archive.sac images/program.bin --offset 262130 > tail.bin
sac pack ./files archive.sac --preserve
sac extract archive.sac ./restored
sac unpack archive.sac ./extracted
sac compact archive.sac compact.sac
sac recover damaged-slots.sac ./recovered-files
sac recover-live damaged-slots.sac recovered-live.sac
sac salvage damaged-locators.sac repaired.sac --snapshot TRUSTED_SNAPSHOT_HEX
sac recovery create archive.sac archive.sac.rr --redundancy-percent 10
sac recovery inspect archive.sac.rr
sac recovery repair damaged.sac archive.sac.rr repaired.sac
sac recovery embed archive.sac protected.sac --redundancy-percent 10
sac recovery inspect protected.sac --embedded
sac recovery repair damaged-protected.sac repaired.sac --embedded
```

## Recovery records

[Recovery records](../specs/03-recovery-records-v1.md) can reconstruct damaged
bytes using previously generated parity. `--redundancy-percent 1..100` sets
parity per 100 data blocks (default 10). `--block-size` selects a power of two
from 1024 through 1048576 (default 16384). Capacity is per stripe and includes
damaged parity blocks; concentrated damage can exhaust it. Hash tables and
block rounding add overhead beyond the percentage. Ordinary reads do no parity
work. Inputs remain untouched; outputs install without clobbering, under common
quotas. Commands require regular paths. Generate records from a quiescent image
and regenerate after each save or compaction. `recovery inspect` reports its source
digest, without asserting freshness or publisher trust. Run `verify` and then
`unpack` on repaired archives for core validation and extraction.

`recovery embed` creates a sealed archive with the optional `sac.recovery.v1`
profile. Resources, metadata and application profiles stay directly readable.
Live local attachments need explicit `--strip-local`. Embedded repair uses a
bounded physical scan and works without normal root admission; it restores the
sealed checkpoint before recovery was attached. The outer snapshot has a new
identity and does not inherit signatures over the protected snapshot, whose
commit/catalogue remain retained. Re-embedding replaces old recovery rather
than accumulating nested parity. Regenerate after later edits or compaction.

## Pack

`pack` stores directory contents relative to the selected source. A single-file
source uses its filename. Empty directories and raw Unix byte names survive;
symbolic-link targets are recorded without following them. Special files reject.
The source is read through confined directory handles. Inputs should be stable
while they are captured; the tool does not claim a filesystem snapshot of a
concurrently changing source tree. The builder's owned temporary directory is
excluded when it falls within the selected source. New archives store minimal
metadata; they do not implicitly grant permission to execute extracted files.
`pack --preserve` also records the core `mode` (permission bits, including
set-user-ID, set-group-ID and sticky) and `mtime` metadata of each file and
directory. The snapshot ID then depends on those values: two copies of the same
bytes with different modification times have different IDs. Without
`--preserve`, the ID depends only on names, bytes and link targets.
Payload chunks default to 256 KiB. `pack --chunk-size 1048576` selects fixed
1 MiB bulk boundaries; chunk size is checked against the canonical frame cap.

## Streams, staging and output installation

Sealed output uses a forward-only writer and can go to `-`. File input and
individual resource ranges use positional reads. Stdin is spooled to an owned
seekable file under its byte and disk budget, because selected-root verification
and shared object locators can refer to earlier bytes. The pack builder and
closure copier spill indexes to disk; they do not assemble the complete archive
in memory. A failed pipe write may leave an incomplete prefix on stdout, which
has no accepted final trailer.

Named archive outputs use private staging, actual-file verification, atomic
no-clobber installation and a parent-directory durability barrier. Existing
files, symlinks and directories are never overwritten. Live output additionally
uses the backend's publication fence, ordered data/extent and slot barriers,
and a fresh nonzero incarnation. Live output requires a named seekable path.
`compact` copies only the selected strong closure, preserving the snapshot ID
and its attestation catalogue. For named output, the copy walk verifies the
portable graph while writing to private staging. Source and staged output both
receive physical validation, and resource namespace validation still runs.
Native copy visits reuse bounded decoder and relocation storage. Borrowed
payloads remain valid only for their visit; direct child roles and destination
occurrences retain their ordinary checks. By default, sealing re-encodes at the
configured sealed compression level.
`compact --preserve-encoding` explicitly retains authenticated source payload
encodings when available, including raw frames, and rewrites only their physical
child locators. This avoids recompression and borrows only the active frame;
source and output validation and all quotas remain in force. A source with
another compression level can produce different sealed bytes from ordinary
compaction while retaining the same canonical identities. Sources without an
encoded-payload capability use ordinary encoding.
Sealed copying checks extent byte-leaf kinds and lengths during the leaf's
ordinary authenticated export visit. Repeated roles retain their full logical
frame, source-byte and decoded-byte charges. A bounded, spillable completion
table records the authenticated byte length for each exact physical occurrence;
shared leaves still check every incoming requirement, and another locator with
the same content ID must authenticate independently. This avoids an eager
payload read and owned cache admission for each byte role without changing
traversal or output order.
Physical validation shares child authentication with direct role checks within
one walk, while preserving logical validation charges. Namespace validation
borrows directory rows and still checks inherited fences, heights, file geometry
and each expanded resource route.
A commit with a local authority attachment
requires explicit `--strip-local` for sealed compaction or fresh live recovery.
That operation removes the local attachment and can change commit identity;
it retains snapshot identity and the snapshot's profile/optional closures.

## Unpack and recover

`unpack` and `recover` install a new directory containing `content/` and the
tool-owned `report.cbor`. They authenticate content and validate the core
namespace and physical selected extent before publication. Extraction creates
private directories and nonexecutable owner-only files. It records symlinks and
metadata rather than applying their behavior. Lowercase portable names are
preserved; other raw names use deterministic mapped names recorded with their
original components in the report. Archive names cannot select tool-owned report
paths. File operations are relative to confined directory handles, reject link
traversal, and install the completed directory atomically without clobbering an
existing empty directory. Unsupported confinement/publication hosts reject.

## Extract

`extract` installs a new directory that is the recorded tree. It validates the
physical selected extent and authenticates content before publication, as
`unpack` does. Entries keep their recorded names, and symbolic links are
created. Recorded `mode` permission bits and `mtime` are applied to files and
directories. The process file-creation mask applies, as it does to new files.
Set-user-ID, set-group-ID and sticky bits are never applied, and each directory
stays accessible to its owner. An archive packed without `--preserve` restores
with default permissions and no execute permission.

`extract` does not change an archive to fit the host. A name that the
destination filesystem cannot hold, or two names that it does not distinguish
(for example `A` and `a` on a case-insensitive filesystem), is an `Unsupported`
error, and nothing is installed. Use `unpack` for such archives. A symbolic link
target is restored as recorded and can name a path outside the tree; no entry is
written through a link. Use `unpack` for archives from a source that you do not
trust. The destination is staged privately and installed atomically without
clobbering an existing path. No `report.cbor` is written.

Both commands check the entry, byte and depth limits against the complete
expanded namespace before they create the first file. Each file is handed to the
storage device as it is written, and one durability barrier covers all of them
before installation.

## Damaged files: recover, recover-live and salvage

A damaged archive is refused as a whole. The error of `verify`, `extract`,
`unpack` and `recover` names the damaged files. The three commands that extract
take `--skip-damaged`, which leaves out what is damaged and restores the rest:

```sh
sac extract damaged.sac ./restored --skip-damaged
```

The result has a list `damaged`. Each entry has the `path`, a `scope` and a
`reason`. The scope is `file`, or `directory` if a part of the list of names in
that directory is lost; what was in that part is not known. Every file that is
written passed the same checks as always. The exit status is 1 when something was
left out, although the destination exists. If the archive has
[recovery records](#recovery-records), `sac recovery repair` can restore all of it.

Recovery follows the selected commit. A checksum-damaged live slot can leave
an older admitted commit with explicit diagnostics; recovery preserves the
source and those diagnostics. `recover-live` creates a new incarnation from
that selected snapshot and its attestations. It never promotes an orphan trailer
or guesses an uncommitted head. Corrupt selected roots and invalid locators
produce an explicit integrity failure in ordinary recovery. `salvage` is the
separate repair operation: it scans bounded physical records, authenticates
canonical objects and reconstructs locators into a new sealed file. It requires
a trusted `--snapshot` ID or an intact admitted selected commit. Candidate
objects alone cannot authorize promotion of an orphan commit. Its report states
the authority and preserves the source. Salvage copies the chosen snapshot
closure; it explicitly reports that original commit attestations are not
preserved. Use ordinary `compact` to preserve attestations when the original
commit and locators are intact.

## Verify, list and read

`verify` uses all processors for a sealed archive. `objects` and `decoded_bytes`
count each stored object once. It reports physical and core validation separately from profile semantics,
publisher trust, and whole-resource digest verification. When a snapshot declares
a required core feature owned by a built-in profile (such as `sac.live-map.v1`),
`verify` validates that profile as well and reports `profile: "verified"`, while
still rejecting unknown required core features. Resource extraction checks a
declared whole-resource digest before installing that file. For a program, `list`
emits one JSON record per entry, including raw hexadecimal path components, decimal-string
lengths and deterministic CBOR metadata. `read` streams binary payload directly to
stdout and fully authenticates boundary chunks at any `--offset`, with or without
`--length` (streaming through EOF when `--length` is omitted), bounded by
`--max-output-bytes`.

## HTTP range reads

HTTP range access is enabled in the default build (or explicitly with
`--features http`) and supports `read`, `list`, `inspect`, `verify`,
`metadata list`, and `metadata get`:

```
sac list https://example.test/archive.sac --http-statistics
sac inspect https://example.test/archive.sac --validate-profiles
sac verify https://example.test/archive.sac --trust-key ed25519:HEX
sac read https://example.test/archive.sac images/program.bin --offset 262130 --length 65536 --http-statistics > range.bin
```

`--token-env NAME` sends the bearer token in that environment variable. The URL
must use HTTPS or a loopback host. `sac` never reads a token without this option.

HTTP input uses one HEAD to pin a strong ETag and representation length, then
conditional exact byte ranges. Redirects, encoded representations, changed or
ambiguous pin headers, ignored ranges and full-download fallbacks reject. An
observed representation/integrity failure permanently invalidates the source,
including cached payloads. The raw range cache has a 1 MiB resident budget and
at most 256 entries; the CLI coalesces at most 32 KiB of earlier bytes for small
reads to reuse adjacent extent and payload frames. Large control reads remain
exact. Every object read still authenticates its expected ID. The input limit
bounds the pinned representation and aggregate requested response bodies;
conservative overflow-probe reservations may reject before the nominal limit.
A request is repeated up to four times after a lost connection or status 429,
502, 503 or 504. Each repetition names the same version of the archive and counts
toward the input limit. A request that reached its time limit is not repeated.
`--http-statistics` writes a separate JSON record to stderr: discovery and GET
counts, caller-requested raw bytes, requested range bytes, consumed response-body
bytes, cache hits and residency. These byte counts exclude HTTP/TLS headers and
are distinct from the logical resource bytes emitted on stdout. HTTP requests
have a timeout of at most 30 seconds, bounded by `--max-seconds`.

## Limits

Every command accepts finite limits:

```
--max-input-bytes N   --max-output-bytes N   --max-temp-bytes N
--max-entries N       --max-seconds N        --max-memory-bytes N
```

Values are unsigned decimal bytes/counts/seconds. Defaults are 64 GiB input,
64 GiB logical output/encoded output, 128 GiB temporary storage, one million
entries, one hour and 64 MiB auxiliary resident memory. Temporary budget includes
stdin spooling, private builder data, final staging, and disposable copy/index
files. Unpublished native staging uses one aggregate reservation for the file
extent and its index; sealing also counts simultaneous old and replacement
files and copy/validation scratch. Live packing and recovery install their
final destination only after the private staged archive validates, so a quota
failure leaves that destination absent. JSON listing bytes are also bounded by
`--max-output-bytes`. The native
adapter reserves finite portions for overlapping indexes and
copy work; a conservative reservation may reject a workload before consuming
the entire nominal quota. Raising the finite quota permits retry. Native
commands require at least 48 MiB; lower budgets return `LimitExceeded`.
Physical validation coalesces adjacent frame headers and padding in a bounded
64 KiB window. Read-ahead consumes the input-byte allowance; each frame,
canonical identity and direct child role still receives its ordinary checks.
Elapsed-time checks are cooperative between I/O operations; a blocked caller
pipe still follows the host's I/O cancellation behavior. Quota/integrity failures
do not publish a partial extraction or archive, and cleanup removes only owned
temporary files. Named output installation failure after a durability barrier
can leave the complete output name present and returns an error rather than a
false durable success.

## Diagnostics and exit codes

Results and diagnostics have two forms. A terminal shows text, and progress on
stderr when a command takes longer than half a second. Captured output is JSON:
results on stdout, and `sac.cli-error.v1` with stable error categories on stderr.
Each stream decides on its own, and `--json` selects JSON for both. (For
`metadata get` and `metadata set`, `--json` selects the format of the value.) No
environment variable changes the form, so a program always receives the JSON that
it parses. `pack` and `compact` print nothing when their output is captured,
unless `--json` asks for `sac.pack-result.v1` or `sac.compact-result.v1`.

`NotFound` means that an intact archive does not have the requested path.
`Integrity` means damage. Names from an archive cannot control the terminal:
text shows U+FFFD for their control characters, and JSON has their exact bytes.

Commands return zero on success, two for usage errors and one for failures. A
reader that closes the output early, such as `head`, causes no error.
Archive/read binary output has no mixed-in JSON. Earlier prerelease formats are
rejected; the CLI has no migration command. Run
`cargo test --test sac1_cli` for the actual-process pipe,
range, no-clobber, limit, identity and recovery tests.

## Attestations, keygen and signing

`sac keygen <new-key-file>` generates an Ed25519 signing key with owner-only
`0600` permissions in the same `sac-ed25519-secret:` / `ed25519:` key format
used by `sac registry`. `sac sign <archive|-> <new-archive|-> --key <file> [--purpose TEXT] [--strip-local]`
appends one or more COSE Sign1 Ed25519 attestations (preserving existing
attestations and source payload encoding) into a new sealed archive without
modifying snapshot identity.

Without `--trust-key`, `verify` reports each optional attestation independently
as `valid-structure`, `invalid`, or `unsupported`, and reports signatures and
trust as `unaccepted`. Malformed optional COSE material and unsupported
algorithms remain visible while ordinary content extraction remains available.
When one or more `--trust-key ed25519:HEX` options (and optional `--purpose`)
are supplied, `verify` verifies Ed25519 signatures strictly against the selected
snapshot and fails closed with `Untrusted` unless at least one matching
signature verifies.

## Same-file maintenance

`compact-in-place <live-archive>` slides the current closure into the same inode
with crash recovery. `reclaim <live-archive> [--no-punch]` retains active native
reader roots and durable heads, optionally releases filesystem blocks, and indexes
exact-size reusable byte frames. See [the native maintenance contract](same-file-maintenance.md)
before operating on a live file; raw and remote readers do not register pins.

If a compaction is interrupted, the next command that opens the file completes
it. There is nothing to run or to remove by hand.

## Generic container metadata

The optional [generic metadata profile](../specs/02-generic-metadata-v1.md)
coexists with application profiles and requires no application decoder:

```sh
sac metadata list archive.sac
sac metadata get archive.sac org.example.title --json
sac metadata get archive.sac org.example.custom > custom.cbor
sac metadata set archive.sac org.example.custom custom.cbor
sac metadata set archive.sac org.example.title title.json --json
sac metadata remove archive.sac org.example.title
sac metadata export archive.sac new-metadata-directory
```

`list` streams keys and encoded sizes without reading large values. `get` writes
only canonical CBOR to stdout. With `--json`, it emits a lossless typed JSON tree:
`["text","value"]`, `["bytes","hex"]`, `["uint","decimal"]`,
`["nint","decimal argument"]` (the number is `-1-argument`), `["bool",true]`,
`["null"]`, `["array",[...]]`, or `["map",[[key,value],...]]`.

`set` reads one CBOR value from a file or `-` for stdin. Its `--json` option
instead accepts ordinary JSON containing integers, strings, arrays, objects,
booleans and null; floating-point numbers are rejected. Typed JSON from `get`
is a presentation format; use default CBOR output for lossless round trips.
Keys must be namespaced IDs such as `org.example.title`. Unknown keys and nested
fields are preserved when editing another key. Setting a key explicitly replaces
its entire value. Export creates `content/` value files and `report.cbor` with
reversible original-key mappings; an existing destination is never overwritten.

Edits require a live archive. For a sealed archive, first create a new live copy
with `sac recover-live original.sac editable.sac`. Metadata changes snapshot
identity. The CLI refuses edits to attested snapshots; application-managed
transactions can deliberately manage their signatures. A local attachment
requires explicit `--strip-local` before editing. The snapshot API itself never
silently changes a commit's attachments. Ordinary quota options apply to metadata
commands. `verify` checks the known metadata profile and separately reports its
status, while other application-profile semantics remain unchecked.

## Live map compatibility

Live maps created through `NativeStore::live_map` declare the required
`sac.live-map` capability. Resource-only commands (`list`, `read`, `extract`,
`unpack`) reject that view; container-level commands (`verify`, `inspect`,
`compact`, `recover-live`, and `sign`) validate and preserve it. Use
`LiveMap::checkpoint` and explicitly publish its returned ordinary resource
snapshot before listing or extracting it with resource CLI commands.

## Artifact registry

`sac registry` runs the optional registry companion. Install it from the SAC
checkout with `cargo install --locked --path registry`. Run `sac registry --help`
for filesystem, HTTP, OCI and maintenance commands. See the
[registry guide](../registry/README.md) for access control and server setup, and
the [format](../registry/FORMAT.md) for storage and protocol details.
