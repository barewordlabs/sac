#!/usr/bin/env python3
"""Regenerate public SAC1 vectors with the independent Python fixture writer."""

import argparse
import hashlib
import json
from pathlib import Path

from test_sac1_recover import Builder, enc, h

# Original artifacts. Regeneration must preserve their independently recorded bytes.
HISTORICAL = {
    "koda-sac-prototype-256": "5e3c8585441802d1985c77ed41301909be789c5fbfc944112ee1e5819e1364c9",
    "sac-0.1.1-section-128": "a3bd424023aaf8b9a35d2add038eb8959261708a3d4d6156512d74bf8de20f1f",
}


HELLO = b"hello SAC1\n"


def hello(metadata=None, value=None):
    return [b"hello.txt", 0, metadata or {}, value or [len(HELLO), 0, HELLO]]


def structures():
    """Correctly hashed graphs that differ from a valid one in a single rule.

    Hashes do not protect a reader from the author of an archive, so each rule of
    the canonical bodies needs a vector of its own. Yields a name, whether the
    archive is valid, and its bytes.
    """
    def tree(name, valid, rows, children=()):
        builder = Builder()
        placed = [builder.add(*child[:2], [builder.add(*below) for below in child[2:]]) for child in children]
        builder.publish(builder.add(3, rows, placed))
        return name, valid, builder

    def body(name, encoded):
        """A root directory with exactly these bytes."""
        builder = Builder()
        builder.publish(builder.add(3, None, body_bytes=encoded))
        return name, False, builder

    def entry(name, *row):
        return tree(name, False, [hello(), list(row)])

    def metadata(name, value):
        return tree(name, False, [hello(value)])

    leaf = (3, [[b"a", 0, {}, [0, 0, b""]]])
    part = (7, HELLO)

    # One valid archive with every core feature, against readers that refuse too much.
    builder = Builder()
    digest = blake3(HELLO)
    data = builder.add(7, b"A" * 100)
    first = builder.add(5, [[100, 0], [28, None]], [data])
    second = builder.add(5, [[100, 0]], [data])
    extents = builder.add(6, [1, [[128, 0], [228, 1]]], [first, second])
    left = builder.add(3, [[b"a", 0, {}, [228, 1, 0]], [b"b", 1, {"mode": 0o755}, 1]],
                       [extents, builder.add(3, [])])
    right = builder.add(3, [[b"c", 2, {}, b"../hello.txt"], [b"\xff", 0, {}, [0, 0, b""]]])
    branch = builder.add(4, [1, [[b"b", 0], [b"\xff", 1]]], [left, right])
    attributes = {"byte_digest": digest, "media_type": "text/plain", "mode": 0o644,
                  "mtime": [-1, 999999999], "org.example.note": [None, True, -5, "x", {}]}
    builder.publish(builder.add(3, [hello(attributes), [b"tree", 1, {}, 0]], [branch]))
    yield "every-core-feature", True, builder

    # Directory entries.
    yield tree("directory-duplicate-name", False, [hello(), hello()])
    yield tree("directory-unsorted", False, [[b"z", 0, {}, [0, 0, b""]], hello()])
    for name, key in (("empty", b""), ("dot", b"."), ("dot-dot", b".."), ("slash", b"i/j"),
                      ("nul", b"i\0"), ("too-long", b"i" * 4097)):
        row = [key, 0, {}, [0, 0, b""]]
        yield tree(f"name-{name}", False, sorted([hello(), row], key=lambda row: row[0]))
    yield entry("name-is-text", "i", 0, {}, [0, 0, b""])
    yield entry("entry-type-unknown", b"i", 3, {}, [0, 0, b""])
    yield entry("entry-with-extra-field", b"i", 0, {}, [0, 0, b""], None)
    yield entry("inline-length-differs", b"i", 0, {}, [2, 0, b"x"])
    yield entry("inline-too-long", b"i", 0, {}, [49153, 0, bytes(49153)])
    yield entry("storage-unknown", b"i", 0, {}, [1, 2, b"x"])
    yield entry("link-too-long", b"i", 2, {}, b"t" * 4097)
    yield entry("child-index-out-of-range", b"i", 1, {}, 0)
    yield tree("child-unused", False, [hello()], [leaf])
    yield tree("child-kind-differs", False, [hello(), [b"i", 1, {}, 0]], [part])
    yield tree("empty-file-in-extents", False, [hello(None, [0, 1, 0])], [(5, [[1, None]])])

    # Metadata.
    yield metadata("mode-out-of-range", {"mode": 0o10000})
    yield metadata("mtime-nanoseconds-out-of-range", {"mtime": [0, 10**9]})
    yield metadata("mtime-seconds-out-of-range", {"mtime": [2**63, 0]})
    yield metadata("digest-with-wrong-length", {"byte_digest": bytes(31)})
    yield metadata("metadata-key-without-namespace", {"note": 1})
    yield metadata("metadata-key-in-capitals", {"Org.example": 1})
    yield metadata("metadata-too-long", {"org.example.note": bytes(16384)})
    yield tree("digest-on-a-directory", False,
               [hello(), [b"i", 1, {"byte_digest": bytes(32)}, 0]], [leaf])

    # Extents.
    for name, rows in (("extent-length-differs", [[len(HELLO) - 1, 0]]),
                       ("extents-shorter-than-file", [[1, None]]),
                       ("extents-empty", []),
                       ("extent-of-zero-bytes", [[len(HELLO), 0], [0, None]])):
        uses = [part] if any(child == 0 for _, child in rows) else []
        yield tree(name, False, [hello(None, [len(HELLO), 1, 0])], [(5, rows, *uses)])
    for name, height, ends in (("extent-ends-not-increasing", 1, [6, 6]),
                               ("extent-end-differs-from-child", 1, [5, 11]),
                               ("extent-height-differs", 2, [6, 11]),
                               ("extent-branch-with-one-child", 1, [11])):
        lengths = [6, 5] if len(ends) == 2 else [11]
        builder = Builder()
        leaves = [builder.add(5, [[n, None]]) for n in lengths]
        root = builder.add(6, [height, [[end, i] for i, end in enumerate(ends)]], leaves)
        builder.publish(builder.add(3, [hello(None, [11, 1, 0])], [root]))
        yield name, False, builder

    # Directory branches: fences are exact and heights decrease by one.
    for name, height, fences in (("fence-below-its-child", 1, [b"g", b"i"]),
                                 ("fence-above-its-child", 1, [b"hello.txz", b"i"]),
                                 ("fences-unsorted", 1, [b"i", b"hello.txt"]),
                                 ("height-differs", 2, [b"hello.txt", b"i"]),
                                 ("height-zero", 0, [b"hello.txt", b"i"]),
                                 ("height-too-large", 17, [b"hello.txt", b"i"])):
        builder = Builder()
        pages = [builder.add(3, [hello()]), builder.add(3, [[b"i", 0, {}, [0, 0, b""]]])]
        builder.publish(builder.add(4, [height, [[fence, i] for i, fence in enumerate(fences)]], pages))
        yield f"directory-{name}", False, builder
    builder = Builder()
    builder.publish(builder.add(4, [1, [[b"hello.txt", 0]]], [builder.add(3, [hello()])]))
    yield "directory-branch-with-one-child", False, builder
    builder = Builder()
    pages = [builder.add(3, [hello()]), builder.add(3, [])]
    builder.publish(builder.add(4, [1, [[b"hello.txt", 0], [b"i", 1]]], pages))
    yield "directory-empty-page-below-a-branch", False, builder

    # Deterministic CBOR.
    good = enc([hello()])
    yield body("cbor-trailing-item", good + b"\x00")
    yield body("cbor-indefinite-array", b"\x9f" + good[1:] + b"\xff")
    yield body("cbor-long-form", b"\x98\x01" + good[1:])
    yield body("cbor-cut-short", good[:-1])
    yield body("cbor-count-too-large", b"\x9b" + b"\xff" * 8)
    nested = enc({"org.example.note": 0})[:-1]
    for name, value in (("float", b"\xf9\x00\x00"), ("tag", b"\xc0\x00"), ("undefined", b"\xf7"),
                        ("invalid-utf-8", b"\x61\xff"), ("too-deep", b"\x81" * 70 + b"\x00"),
                        ("duplicate-key", b"\xa2\x61a\x00\x61a\x00"),
                        ("unsorted-keys", b"\xa2\x61b\x00\x61a\x00")):
        yield body(f"cbor-{name}", good.replace(b"\xa0", nested + value, 1))

    # Snapshots, profiles and commits.
    def snapshot(name, profiles, features=(), root=None):
        """`root` replaces the roots that belong to the profiles."""
        builder = Builder()
        directory = builder.add(3, [hello()])
        declared = [(*profile, builder.add(8, list(root or (profile[0], "root", 1, b""))))
                    for profile in profiles]
        builder.publish(directory, declared, features=features)
        return name, False, builder

    yield snapshot("profile-duplicate", [("org.example.a", 1), ("org.example.a", 1)])
    yield snapshot("profile-unsorted", [("org.example.b", 1), ("org.example.a", 1)])
    yield snapshot("profile-version-zero", [("org.example.a", 0)])
    yield snapshot("profile-root-of-another", [("org.example.a", 1)], root=("org.example.b", "root", 1, b""))
    yield snapshot("profile-root-with-another-version", [("org.example.a", 2)])
    yield snapshot("profile-root-with-another-type", [("org.example.a", 1)], root=("org.example.a", "node", 1, b""))
    yield snapshot("feature-of-undeclared-profile", [("org.example.a", 1)], [["org.example.b", "org.example.x", 1, False]])
    yield snapshot("feature-duplicate", [("org.example.a", 1)], [[None, "org.example.x", 1, False]] * 2)
    yield snapshot("feature-required-is-a-number", [("org.example.a", 1)], [[None, "org.example.x", 1, 0]])
    builder = Builder()
    builder.publish(builder.add(3, [hello()]), attestations=lambda _: [bytes(1025)])
    yield "attestation-too-long", False, builder
    builder = Builder()
    builder.publish(builder.add(3, [hello()]), attestations=lambda _: [b"x"] * 257)
    yield "attestations-too-many", False, builder


def blake3(data):
    from blake3 import blake3 as hasher
    return hasher(data).digest()


def vectors():
    cases = {}
    for name, live, compressed in (
        ("sealed", False, False),
        ("live", True, False),
        ("compressed", False, True),
    ):
        builder = Builder(live)
        content = b"hello SAC1\n" if not compressed else b"Z" * 1024
        if compressed:
            data = builder.add(7, content, compressed=True)
            extent = builder.add(5, [[len(content), 0]], [data])
            directory = builder.add(3, [[b"hello.txt", 0, {}, [len(content), 1, 0]]], [extent])
        else:
            directory = builder.add(3, [[b"hello.txt", 0, {}, [len(content), 0, content]]])
        snapshot = builder.publish(directory)
        cases[name] = (bytes(builder.data), True, snapshot[2].hex(), content.hex())
    sealed = cases["sealed"][0]
    cases["trailing-byte"] = (sealed + b"\0", False, None, None)
    corrupt = bytearray(sealed)
    corrupt[-1] ^= 1
    cases["trailer-checksum"] = (bytes(corrupt), False, None, None)
    cases["superseded-prerelease"] = (b"SAC2\r\n\x1a\n" + sealed[8:], False, None, None)
    old_signature = bytearray(sealed)
    old_signature[4:8] = b"\r\n\x1a\n"
    old_signature[96:128] = h("SAC1/preamble", old_signature[:96])
    cases["superseded-eight-byte-magic"] = (bytes(old_signature), False, None, None)
    cases["discarded-section-draft"] = (b"SAC1" + (1).to_bytes(4, "little")
                                         + (128).to_bytes(4, "little") + bytes(116), False, None, None)
    reserved = bytearray(sealed)
    reserved[6] = 1
    reserved[96:128] = h("SAC1/preamble", reserved[:96])
    cases["nonzero-preamble-reserved"] = (bytes(reserved), False, None, None)
    cases["truncated-magic-only"] = (b"SAC1", False, None, None)
    # Profiles preserve unknown closures, but cannot redefine a reserved core kind.
    for name, kind, schema, features, valid in (
        ("opaque-profile", 42000, 1, (), True),
        ("reserved-core-schema-in-profile", 7, 2, (), False),
        ("required-core-capability", 42000, 1, ((None, "example.unknown", 1, True),), False),
        ("optional-core-capability", 42000, 1, ((None, "example.unknown", 1, False),), True),
        ("required-profile-capability", 42000, 1, (("example.profile", "example.unknown", 1, True),), True),
    ):
        builder = Builder()
        directory = builder.add(3, [[b"hello.txt", 0, {}, [11, 0, b"hello SAC1\n"]]])
        opaque = builder.add(kind, b"opaque", body_bytes=b"opaque", schema=schema)
        profile = builder.add(8, ["example.profile", "root", 1, b""], [opaque])
        snapshot = builder.publish(directory, [("example.profile", 1, profile)], features=[list(f) for f in features])
        cases[name] = (bytes(builder.data), valid, snapshot[2].hex() if valid else None, b"hello SAC1\n".hex() if valid else None)
    for name, valid, builder in structures():
        if name in cases:
            raise SystemExit(f"two vectors are named {name}")
        cases[name] = (bytes(builder.data), valid, builder.snapshot[2].hex() if valid else None,
                       HELLO.hex() if valid else None)
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent / "conformance"
    outputs = {}
    rows = []
    cases = vectors()
    for name, digest in HISTORICAL.items():
        data = (root / "invalid" / f"{name}.sac").read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise SystemExit(f"historical fixture digest mismatch: {name}")
        cases[name] = (data, False, None, None)
    for name, (data, valid, snapshot, content) in sorted(cases.items()):
        relative = f"{'valid' if valid else 'invalid'}/{name}.sac"
        if name not in HISTORICAL:
            outputs[relative] = data
        rows.append({"file": relative, "valid": valid, "sha256": hashlib.sha256(data).hexdigest(),
                     "snapshot": snapshot, "content_hex": content,
                     "error_class": "corrupt" if name in HISTORICAL else
                     "unsupported" if name in ("reserved-core-schema-in-profile", "required-core-capability") else None})
    outputs["manifest.json"] = (json.dumps({"format": "SAC1", "vectors": rows}, indent=2) + "\n").encode()
    if args.check:
        mismatches = [name for name, data in outputs.items()
                      if not (root / name).is_file() or (root / name).read_bytes() != data]
        if mismatches:
            raise SystemExit("stale conformance vectors: " + ", ".join(mismatches))
        print(f"SAC1 conformance: {len(rows)} deterministic vectors match")
    else:
        for name, data in outputs.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        print(f"Wrote {len(rows)} SAC1 vectors")


if __name__ == "__main__":
    main()
