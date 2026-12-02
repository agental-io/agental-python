"""The copy hash against the test vectors, which the agental command and the build's guest are held to as well."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from agental._copy_hash import copy_hash

# The same file as the repository's test/copy-hash-vectors.json; its test/copy-hash.test.ts holds the two the same
# and runs the build guest's script over the same folder.
VECTORS = json.loads((Path(__file__).parent / "copy_hash_vectors.json").read_text(encoding="utf-8"))


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    """The vectors' folder. Modes are set after, deepest first, as a umask would change them."""
    root = tmp_path / "context"
    root.mkdir()
    for entry in VECTORS["entries"]:
        at = root / entry["path"]
        if entry["type"] == "folder":
            at.mkdir()
        elif entry["type"] == "file":
            at.write_bytes(entry["content"].encode())
        else:
            os.symlink(entry["target"], at)
    for entry in reversed(VECTORS["entries"]):
        if entry["type"] != "link":
            os.chmod(root / entry["path"], int(entry["mode"], 8))
    os.chmod(root, int(VECTORS["rootMode"], 8))
    return root


def test_each_list_of_sources_hashes_to_the_vectors_hash(folder: Path) -> None:
    for case in VECTORS["hashes"]:
        assert copy_hash(folder, case["sources"]) == case["hash"], case["sources"]


def test_sources_the_guest_would_read_otherwise_are_not_hashed(folder: Path) -> None:
    for case in VECTORS["notHashed"]:
        assert copy_hash(folder, case["sources"]) is None, case["why"]


def test_a_change_to_a_files_bytes_or_mode_or_a_links_target_changes_the_hash(folder: Path) -> None:
    before = copy_hash(folder, ["."])
    (folder / "app" / "lib" / "util.txt").write_bytes(b"changed\n")
    after_bytes = copy_hash(folder, ["."])
    os.chmod(folder / "app" / "main.py", 0o600)
    after_mode = copy_hash(folder, ["."])
    os.remove(folder / "app" / "current")
    os.symlink("lib/other.txt", folder / "app" / "current")
    after_link = copy_hash(folder, ["."])
    assert len({before, after_bytes, after_mode, after_link}) == 4


def test_a_files_time_does_not_change_the_hash(folder: Path) -> None:
    before = copy_hash(folder, ["app"])
    os.utime(folder / "app" / "main.py", (0, 0))
    assert copy_hash(folder, ["app"]) == before
