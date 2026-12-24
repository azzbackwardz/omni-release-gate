#!/usr/bin/env python3
"""OMNI Release Gate | Public demonstration, v0.1.0.

Python 3.9+, standard library only, no network.
  python release_gate.py create ./dist ./manifest.json
  python release_gate.py verify ./dist ./manifest.json
  python release_gate.py self-test

Reports SHA-256 content integrity, not authorship, signature verification,
vulnerability scanning, production certification, or proof of payment.
SirFixAll LLC / AZZBACKWARDZ. All rights reserved.
"""
import argparse
import hashlib
import json
import os
import re
import stat
import sys
import tempfile
from pathlib import Path, PurePosixPath

VERSION = "omni-release-gate-demo/0.1.0"
HASH = re.compile(r"^[0-9a-f]{64}$")
CHUNK = 1024 * 1024


def digest(path):
    with path.open("rb") as f:
        before = os.fstat(f.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("not a regular file: " + str(path))
        h = hashlib.sha256()
        while True:
            block = f.read(CHUNK)
            if not block:
                break
            h.update(block)
        after = os.fstat(f.fileno())
        if (before.st_size, before.st_mtime_ns, before.st_ino) != (
                after.st_size, after.st_mtime_ns, after.st_ino):
            raise ValueError("file changed while reading: " + str(path))
    return {"sha256": h.hexdigest(), "size": after.st_size}


def inventory(root):
    root = Path(root).absolute()
    if root.is_symlink() or not root.is_dir():
        raise ValueError("root must be a real directory")
    entries = {}
    def walk(directory):
        for path in sorted(directory.iterdir(), key=lambda p: p.name):
            mode = path.lstat().st_mode
            if stat.S_ISLNK(mode):
                raise ValueError("symlinks are unsupported: " + str(path))
            if stat.S_ISDIR(mode):
                walk(path)
            elif stat.S_ISREG(mode):
                rel = path.relative_to(root).as_posix()
                if "\\" in rel or ":" in rel:
                    raise ValueError("unsupported path: " + rel)
                entries[rel] = digest(path)
            else:
                raise ValueError("unsupported file type: " + str(path))
    walk(root)
    return dict(sorted(entries.items()))


def locations(root, manifest):
    root, manifest = Path(root).absolute(), Path(manifest).absolute()
    if root.is_symlink() or manifest.is_symlink():
        raise ValueError("symlinks are unsupported")
    # Manifest must be external to the tree to avoid self-referential hashing.
    try:
        manifest.resolve().relative_to(root.resolve())
    except ValueError:
        pass
    else:
        raise ValueError("manifest must be outside the scanned root")
    return root, manifest


def create(root, manifest):
    root, manifest = locations(root, manifest)
    files = inventory(root)
    payload = {"format": VERSION, "files": files}
    # Refuse to replace existing evidence. Write, fsync, then hard-link atomically.
    manifest.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(dir=manifest.parent, prefix=".manifest-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(payload, f, sort_keys=True, indent=2)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.link(name, manifest)
    finally:
        Path(name).unlink(missing_ok=True)
    return {"status": "CREATED", "files": len(files)}


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate manifest key: " + key)
        result[key] = value
    return result


def load_manifest(path):
    data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)
    if not isinstance(data, dict) or set(data) != {"format", "files"}:
        raise ValueError("invalid manifest structure")
    if data["format"] != VERSION or not isinstance(data["files"], dict):
        raise ValueError("unsupported manifest format")
    for key, entry in data["files"].items():
        p = PurePosixPath(key)
        if (not key or p.is_absolute() or p.as_posix() != key or
                any(part in {"", ".", ".."} for part in p.parts) or
                "\\" in key or ":" in key):
            raise ValueError("invalid manifest path: " + key)
        if (not isinstance(entry, dict) or set(entry) != {"sha256", "size"}
                or type(entry["size"]) is not int or entry["size"] < 0
                or not isinstance(entry["sha256"], str) or not HASH.fullmatch(entry["sha256"])):
            raise ValueError("invalid manifest entry: " + key)
    return data["files"]


def verify(root, manifest):
    root, manifest = locations(root, manifest)
    expected, actual = load_manifest(manifest), inventory(root)
    missing = sorted(expected.keys() - actual.keys())
    unexpected = sorted(actual.keys() - expected.keys())
    changed = sorted(k for k in expected.keys() & actual.keys() if expected[k] != actual[k])
    return {"status": "FAIL" if missing or unexpected or changed else "PASS",
            "expected_files": len(expected), "actual_files": len(actual),
            "missing": missing, "unexpected": unexpected, "changed": changed}


def self_test():
    tests = []
    def check(name, condition):
        if not condition:
            raise AssertionError(name)
        tests.append(name)
    def rejects(name, action):
        try:
            action()
        except (ValueError, OSError):
            tests.append(name)
        else:
            raise AssertionError(name)
    with tempfile.TemporaryDirectory() as d:
        base = Path(d)
        root = base / "dist"
        root.mkdir()
        (root / "hello.txt").write_text("hello", encoding="utf-8")
        (root / "nested").mkdir()
        (root / "nested" / "sample.dat").write_bytes(b"\x00\x01\x02")
        manifest = base / "manifest.json"
        check("manifest creation", create(root, manifest)["files"] == 2)
        check("clean verification", verify(root, manifest)["status"] == "PASS")
        rejects("no overwrite", lambda: create(root, manifest))
        (root / "hello.txt").write_text("HELLO", encoding="utf-8")
        check("same-size tamper", verify(root, manifest)["changed"] == ["hello.txt"])
        (root / "hello.txt").unlink()
        check("missing file", verify(root, manifest)["missing"] == ["hello.txt"])
        (root / "hello.txt").write_text("hello", encoding="utf-8")
        (root / "extra").write_text("extra", encoding="utf-8")
        check("unexpected file", verify(root, manifest)["unexpected"] == ["extra"])
        (root / "extra").unlink()
        check("restoration", verify(root, manifest)["status"] == "PASS")
        rejects("self-reference", lambda: create(root, root / "manifest.json"))
        bad = base / "bad.json"
        bad.write_text('{"format":"'+VERSION+'","files":{"../escape":{"sha256":"'+'0'*64+'","size":1}}}')
        rejects("path traversal", lambda: verify(root, bad))
        bad.write_text('{"format":"'+VERSION+'","files":{},"files":{}}')
        rejects("duplicate keys", lambda: verify(root, bad))
    return {"status": "PASS", "tests": tests, "count": len(tests)}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("create", "verify"):
        p = sub.add_parser(command)
        p.add_argument("root")
        p.add_argument("manifest")
    sub.add_parser("self-test")
    args = parser.parse_args()
    try:
        result = (self_test() if args.command == "self-test" else
                  create(args.root, args.manifest) if args.command == "create" else
                  verify(args.root, args.manifest))
    except (ValueError, OSError, AssertionError) as exc:
        result = {"status": "ERROR", "error": str(exc)}
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["status"] in {"PASS", "CREATED"} else 1


if __name__ == "__main__":
    sys.exit(main())
