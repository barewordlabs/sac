# SAC Registry storage and protocol

This document defines store format 2, layout format 2 and the HTTP and OCI
protocols. All JSON objects reject unknown fields. Digests are lowercase
hexadecimal SHA-256 unless stated otherwise. Integers are little-endian.

## Chunks

A sealed SAC1 archive is a 128-byte preamble, a sequence of frames and a 160-byte
trailer. The registry stores the frames in chunks. A chunk is a run of whole
frames, so its length equals the length of the archive range that it represents.

### Boundaries

Boundaries depend only on the archive, never on the state of a registry. For an
archive of `length` bytes, the target `T` is 128 KiB. It doubles for each
doubling of `length` above 512 MiB, up to 2 MiB. For each frame, in order:

1. If the frame has at least `T/2` bytes, or would make the current chunk longer
   than `2T`, end the current chunk before the frame.
2. Add the frame to the current chunk.
3. End the chunk if the frame has at least `T/2` bytes. Also end it if the chunk
   has at least `T/2` bytes and `w * T < k * span * 2^32`. Here `w` is the first
   32-bit word of the frame's object ID, and `span` is the frame's length. `k` is
   1/8 while the chunk has fewer than `T` bytes, and 8 after that.

The object ID is a BLAKE3 hash, so rule 3 ends a chunk after about `T` bytes, at
places that an edit elsewhere does not move. Chunks of similar size make an edit
cheap, because an edit lands in a large chunk more often than in a small one.

Writers follow this rule so that versions share chunks. A reader accepts every
layout that restores the archive. A registry that receives other chunks validates
them, and stores the archive in its own.

### Locators

A frame holds a 12-byte locator for each child: a 64-bit archive offset and a
32-bit length. Absolute offsets would change with every shift, so a chunk stores
them differently:

- If the child is in the same chunk, the offset is relative to the chunk's start.
  The length stays the same and is never zero.
- If the child is in an earlier chunk, all 12 bytes are zero. The locator moves
  to the link stream as three 32-bit integers: the distance to the child's chunk
  (at least 1), the child's position in that chunk, and the length.

A child after its parent is not supported. No SAC1 writer creates one.

The link stream has the entries of all chunks in order. It is stored in segments:

- A chunk's entries are never split between segments.
- A segment ends before a chunk whose entries would make it longer than 1 MiB.
- A segment also ends after a chunk if the segment has at least 16 KiB and the
  first hexadecimal digit of the chunk's digest is 0 or 1.

To restore a chunk, a reader takes its entries from the link stream and writes
the absolute offsets back. One chunk and its links are enough to serve any range
inside it.

## Layout

```json
{
  "format": "sac.registry.layout/v2",
  "artifact": {
    "sha256": "...", "bytes": 5737504,
    "snapshot_id": "...", "commit_id": "...",
    "profiles": [{"id": "splice.program-db", "version": 1, "root_id": "..."}],
    "annotations": {"sac.registry.title": "Sample"}
  },
  "chunks": [{"sha256": "...", "bytes": 131072, "links": 12}],
  "links": [{"sha256": "...", "bytes": 144}],
  "trailer": "320 hexadecimal digits"
}
```

`artifact.sha256` and `artifact.bytes` describe the complete archive. IDs of the
snapshot, commit and profile roots are SAC1 object IDs. The preamble has one
valid value for a sealed archive and is not stored. Chunk and segment lengths
must agree with `artifact.bytes` and with the link counts.

A release is `{"reference": "namespace/name@version", "artifact": {...}}` with an
optional `profile`. Each part of a reference has 1 to 128 lowercase ASCII
letters, digits, dots, underscores and hyphens, and is not `.` or `..`.

### Signatures

A release can have `"signatures": [{"key": "ed25519:HEX", "cose": "HEX"}]`, with 1
to 16 entries in ascending order of their keys, one for each key. `cose` is a
SAC1 [attestation](../specs/01-sac-core-v1.md): a tagged COSE Sign1 message with
algorithm -19 and the 32-byte public key as its protected key ID. Its payload
names the release's snapshot. Its purpose is `sac.registry.release/v1:` and the
SHA-256 digest of this statement in deterministic CBOR:

```text
["sac.registry.release/v1", reference, sha256, bytes, snapshot_id, commit_id,
 profile or null, [[id, version, root_id], ...], [[key, text or [text, ...]], ...]]
```

Digests and IDs are byte strings. Profiles and annotations have the order that
they have in the release. A verifier builds the statement from the release that
it received, and accepts a signature only if the purpose, snapshot, key ID and
Ed25519 signature all match. One signature that does not match makes the release
invalid.

Two records with equal references, artifacts and profiles are the same release.
A registry adds new signatures to an existing release and never removes any.

### Trust policy

```json
{
  "format": "sac.registry.trust/v1",
  "publishers": {
    "team": {"keys": ["ed25519:HEX"]},
    "team/secret": {"keys": ["ed25519:HEX"]},
    "scratch": {"unsigned": true}
  }
}
```

A scope is `*`, `NAMESPACE` or `NAMESPACE/NAME`. The most specific scope that
matches a release decides alone. It accepts the release if one of its keys signed
it, or if it has `unsigned`. A release without a matching scope is refused.

## Store

| Path | Content |
| --- | --- |
| `format` | `sac.registry.store/v2` |
| `lock` | Advisory lock file |
| `publishers` | Optional trust policy for publications |
| `objects/AB/DIGEST` | Chunk or link segment. `AB` is the start of its digest. |
| `archives/DIGEST` | Layout of the archive with this digest |
| `releases/+NAMESPACE+/+NAME+/+VERSION+` | Release record |
| `staging/` | Incomplete files |

A release record is a release with an optional `"deleted": true`. The `+` marks
keep names such as `con` or `1.` usable on every filesystem.

Writers hold a shared lock on `lock`. Deletion, collection, upgrades and changes
to an existing record or to the policy hold an exclusive lock. Readers take no lock.

A publication writes to `staging`, validates the complete archive, and then:

1. Renames new blobs into `objects`. Writes out every blob that the archive uses
   and its directory.
2. Writes the layout, and waits until all of this is on stable storage.
3. Creates the release record without replacing one, and waits again.

A crash can therefore leave unused files, but never a release without its data.
Files in `staging` have no owner while no writer holds the lock.

## HTTP

| Request | Result |
| --- | --- |
| `GET /healthz` | 200 when the store is readable. Needs no token. |
| `GET /metrics` | Request counts and latencies in the Prometheus text format. Needs a token if the service has one. |
| `GET /v1/releases` | `{"releases": [...], "next": "..."}`. Parameters: `profile`, `version`, `tag`, `prefix`, `after`, `limit`. |
| `GET /v1/releases/NAMESPACE/NAME/VERSION` | One release. 410 if it was deleted. |
| `POST /v1/blobs/missing` | Takes an array of `{"sha256", "bytes"}` and returns the subset to send. |
| `GET /v1/blobs/SHA256` | One blob. |
| `PUT /v1/blobs/SHA256` | Stores one blob. 201. |
| `GET /v1/layouts/SHA256` | The layout of the archive with this digest. |
| `PUT /v1/releases/NAMESPACE/NAME/VERSION` | Publishes. Requires `If-None-Match: *`. 201. |
| `GET`, `HEAD /v1/archives/SHA256` | The exact archive, with `ETag: "sha256:DIGEST"`, one byte range, `If-Match`, `If-None-Match` and `If-Range`. |

Releases are ordered by namespace, name and version. A page with `next` has a
successor, even if the page is empty. Pass `next` as `after`.
`damaged` lists references whose records could not be read.

A publication has one of two forms:

- `application/vnd.sac.registry.publication.v2+json` with
  `{"release": {...}, "layout": {...}}`, after the blobs were sent.
- The archive itself, with any other media type and an optional `Sac-Profile`.
  This form cannot carry signatures.

The server checks the signatures and its trust policy before it validates the
archive, and again with the record that it derives from the archive.

A long publication of the first form can return 202 with `Retry-After`. Send the
same request again until it returns another status. The server validates the
archive once.

An error has the body `{"error": {"code": "...", "message": "..."}}`:

| Code | Status | Meaning |
| --- | --- | --- |
| `invalid` | 400 | Malformed input |
| `integrity` | 400 | Content does not match its digest, layout or SAC1 rules |
| `unauthorized` | 401 | No valid token |
| `denied` | 403 | The token or the service does not permit this |
| `untrusted` | 403 | No key that may publish under this name signed the release |
| `not_found` | 404 | No such release or archive |
| `timeout` | 408 | The request body stalled |
| `conflict` | 409 | The name belongs to other bytes |
| `missing_blobs` | 409 | Repeat the inventory, send `missing` blobs, publish again |
| `deleted` | 410 | The release was deleted |
| `precondition_failed` | 412 | `If-Match` names another archive |
| `limit` | 413 | The input is too large |
| `range` | 416 | The range is not one satisfiable byte range |
| `precondition_required` | 428 | A publication needs `If-None-Match: *` |
| `internal` | 500 | The operator's log has the cause |
| `busy`, `unavailable` | 503 | Try again after `Retry-After` |

## OCI

A release is one image manifest with artifact type
`application/vnd.sac.registry.archive.v2` and the empty JSON config. Its layers,
in order, each digest once:

| Media type | Content |
| --- | --- |
| `application/vnd.sac.registry.release.v1+json` | Release |
| `application/vnd.sac.registry.layout.v2+json` | Layout |
| `application/vnd.sac.registry.links.v2` | Link segments |
| `application/vnd.sac.registry.chunk.v2` | Chunks |

The annotations `org.opencontainers.image.title` and
`org.opencontainers.image.version` hold `namespace/name` and the version. The tag
is `sac-release-` and the SHA-256 digest of `SAC registry release v1`, a zero
byte and the reference. The client uploads the manifest last, with
`If-None-Match: *` if the tag is new, and reads it again to see whose manifest the
registry kept.

A catalog comes from the tags with this prefix. The annotations give the order,
and a tag that does not match its annotations is not a release.
