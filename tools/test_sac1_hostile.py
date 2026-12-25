"""Compare both SAC1 readers on correctly hashed archives with wrong contents.

Each seed builds one graph of all core objects and changes some of them before
they are hashed. The Rust command and the independent Python reader must agree on
whether the archive is valid, and what is valid must list and extract.

    SAC_TEST_BINARY=target/debug/sac python3 tools/test_sac1_hostile.py
    SAC_HOSTILE_SEEDS=5000:20000 ... python3 tools/test_sac1_hostile.py
"""
import concurrent.futures
import copy
import json
import os
from pathlib import Path
import random
import shutil
import subprocess
import tempfile
import unittest

import sac1_recover as sac
from test_sac1_recover import Builder

NUMBERS = [0, 1, 2, 3, 23, 24, 255, 256, 65535, 65536, 2**31, 2**32 - 1, 2**32, 2**63 - 1, 2**63,
           2**64 - 1, -1, -2**63]
STRINGS = [b"", b".", b"..", b"a/b", b"\0", b"a\0b", b"x" * 4096, b"x" * 4097, b"\xff\xfe", b"A", b"a"]


def anything(rng):
    return rng.choice([None, True, False, rng.choice(NUMBERS), rng.choice(STRINGS), "text", "org.a.b",
                       [], {}, [1, 2], {"mode": 0o755}, {"mtime": [0, 10**9]}])


def places(value, path=()):
    yield path
    if isinstance(value, (list, dict)):
        for key, item in enumerate(value) if isinstance(value, list) else value.items():
            yield from places(item, path + (key,))


def damage(value, rng):
    value = copy.deepcopy(value)
    path = rng.choice(list(places(value)))
    if not path:
        return anything(rng) if rng.random() < 0.2 else value
    owner = value
    for key in path[:-1]:
        owner = owner[key]
    key, chance = path[-1], rng.random()
    item = owner[key]
    if type(item) is int and chance < 0.7:
        owner[key] = rng.choice([item + 1, max(0, item - 1), rng.choice(NUMBERS)])
    elif isinstance(item, bytes) and chance < 0.6:
        owner[key] = rng.choice([item + b"\0", item[:-1], item + b"z", rng.choice(STRINGS)])
    elif isinstance(item, str) and chance < 0.6:
        owner[key] = rng.choice([item + "x", item.upper(), "", "a.b", "sac.metadata.v1", "\u00e9.b"])
    elif isinstance(owner, list) and chance < 0.85:
        kind = rng.random()
        if kind < 0.3:
            del owner[key]
        elif kind < 0.6:
            owner.insert(key, copy.deepcopy(item))
        else:
            rng.shuffle(owner)
    else:
        owner[key] = anything(rng)
    return value


class Damaging(Builder):
    """Damages one of the objects that it adds, or none."""

    def __init__(self, rng):
        super().__init__(live=rng.random() < 0.3)
        self.rng = rng
        self.target = rng.randrange(14) if rng.random() < 0.96 else None
        self.count = 0

    def add(self, kind, value, children=(), **options):
        rng, children = self.rng, list(children)
        if self.count == self.target and kind != 7:
            for _ in range(rng.randrange(1, 3)):
                value = damage(value, rng)
            chance = rng.random()
            if chance < 0.08 and children:
                children.pop()
            elif chance < 0.16 and children:
                children.append(children[0])
            elif chance < 0.22:
                rng.shuffle(children)
            elif chance > 0.95:
                options["schema"] = rng.choice([0, 2, 65535])
            elif chance > 0.9:
                kind = rng.choice([1, 2, 3, 4, 5, 6, 8, 9, 10, 42000])
        self.count += 1
        compressed = rng.random() < 0.3 and kind not in (1, 2)
        return super().add(kind, value, children, compressed=compressed, **options)


def archive(seed):
    b = Damaging(random.Random(seed))
    one, two = b.add(7, b"A" * 100), b.add(7, b"B" * 50)
    first, second = b.add(5, [[100, 0], [30, None]], [one]), b.add(5, [[50, 0]], [two])
    extents = b.add(6, [1, [[130, 0], [180, 1]]], [first, second])
    left = b.add(3, [[b"a", 0, {"mode": 0o644, "mtime": [5, 6]}, [5, 0, b"hello"]],
                     [b"b", 0, {}, [180, 1, 0]]], [extents])
    right = b.add(3, [[b"c", 2, {}, b"../t"], [b"d", 0, {"media_type": "text/plain"}, [0, 0, b""]]])
    branch = b.add(4, [1, [[b"b", 0], [b"d", 1]]], [left, right])
    root = b.add(3, [[b"dir", 1, {}, 0], [b"f", 0, {"org.a.b": [1, None]}, [3, 0, b"xyz"]]], [branch])
    profile = b.add(8, ["org.a.b", "root", 1, b"\x81\x00"], [one])
    b.publish(root, [("org.a.b", 1, profile)],
              features=[["org.a.b", "org.z.q", 1, True], [None, "org.x.y", 1, False]],
              attestations=lambda _: [b"\x01\x02", b""])
    return bytes(b.data)


def compare(binary, seed):
    """What is wrong with the answers for one seed, and whether it is valid."""
    try:
        data = archive(seed)
    except (TypeError, OverflowError):
        return None, []  # The fixture encoder cannot write this value.
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory, "hostile.sac")
        path.write_bytes(data)
        try:
            with sac.Archive(path) as reader:
                reader.verify()
            python = None
        except sac.SacError as error:
            python = str(error)

        def run(command, *arguments):
            result = subprocess.run([binary, command, path, *arguments], capture_output=True, timeout=60)
            if result.returncode not in (0, 1) or b"panicked" in result.stderr:
                problems.append(f"seed {seed}: {command} ended with {result.returncode}: {result.stderr[-300:]}")
            return result

        problems = []
        verified = run("verify")
        rust = None if verified.returncode == 0 else json.loads(verified.stderr)["error"]["message"]
        if (python is None) != (rust is None):
            problems.append(f"seed {seed}: Python says {python or 'valid'}, Rust says {rust or 'valid'}")
        for command in ("list", "unpack", "extract"):
            result = run(command, *([] if command == "list" else [Path(directory, command)]))
            # A host can be unable to hold a name. `unpack` maps those.
            refused = command == "extract" and b'"Unsupported"' in result.stderr
            if rust is None and result.returncode and not refused:
                problems.append(f"seed {seed}: valid, but {command} fails: {result.stderr[-300:]}")
        return rust is None, problems


class HostileArchives(unittest.TestCase):
    def test_both_readers_agree(self):
        binary = os.environ.get("SAC_TEST_BINARY") or shutil.which("sac")
        if not binary or not Path(binary).is_file():
            if os.environ.get("SAC_REQUIRE_NATIVE") == "1":
                self.fail("SAC_TEST_BINARY does not name a sac executable")
            self.skipTest("SAC_TEST_BINARY is not set")
        start, _, end = os.environ.get("SAC_HOSTILE_SEEDS", "0:600").partition(":")
        with concurrent.futures.ThreadPoolExecutor(min(8, os.cpu_count() or 1)) as pool:
            results = list(pool.map(lambda seed: compare(binary, seed), range(int(start), int(end))))
        self.assertEqual([problem for _, problems in results for problem in problems], [])
        valid = sum(accepted is True for accepted, _ in results)
        refused = sum(accepted is False for accepted, _ in results)
        # Both answers are common, so agreement means something.
        self.assertGreater(min(valid, refused), len(results) // 10, (valid, refused))


if __name__ == "__main__":
    unittest.main()
