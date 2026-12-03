"""The copy hash against the test vectors, which the agental command and the build's guest are held to as well."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from agental._copy_hash import copy_hash
from agental._image_context import ContextEntry, PackedContext, list_context

# The same file as the repository's test/copy-hash-vectors.json; its test/copy-hash.test.ts holds the two the same
# and runs the build guest's script over the same folder.
VECTORS = json.loads((Path(__file__).parent / "copy_hash_vectors.json").read_text(encoding="utf-8"))


def make_folder(root: Path, entries: list[dict[str, str]]) -> Path:
    """The vectors' folder. Modes are set after, deepest first, as a umask would change them."""
    root.mkdir()
    for entry in entries:
        at = root / entry["path"]
        if entry["type"] == "folder":
            at.mkdir()
        elif entry["type"] == "file":
            at.write_bytes(entry["content"].encode())
        else:
            os.symlink(entry["target"], at)
    for entry in reversed(entries):
        if entry["type"] != "link":
            os.chmod(root / entry["path"], int(entry["mode"], 8))
    os.chmod(root, int(VECTORS["rootMode"], 8))
    return root


def vectors_context(folder: Path, entries: list[dict[str, str]]) -> PackedContext:
    """The vectors' folder as a packed context: its entries are the list the hash is computed over.

    It holds links out of the folder, which list_context refuses to pack, so that the vectors can say
    such a source is not hashed.
    """
    listed = [
        ContextEntry(entry["path"], "file", int(entry["mode"], 8), len(entry["content"].encode()))
        if entry["type"] == "file"
        else ContextEntry(entry["path"], "folder", int(entry["mode"], 8), 0)
        if entry["type"] == "folder"
        else ContextEntry(entry["path"], "link", 0o777, 0, entry["target"])
        for entry in entries
    ]
    return PackedContext(str(folder), "Dockerfile", int(VECTORS["rootMode"], 8), tuple(sorted(listed, key=lambda entry: entry.path.encode())))


@pytest.fixture
def context(tmp_path: Path) -> PackedContext:
    return vectors_context(make_folder(tmp_path / "context", VECTORS["entries"]), VECTORS["entries"])


@pytest.fixture
def packable(tmp_path: Path) -> Path:
    """The vectors' folder without its links out of it, which the packer refuses."""
    return make_folder(tmp_path / "context", [entry for entry in VECTORS["entries"] if entry["path"] not in ("out", "abs")])


def test_each_list_of_sources_hashes_to_the_vectors_hash(context: PackedContext) -> None:
    for case in VECTORS["hashes"]:
        assert copy_hash(context, case["sources"]) == case["hash"], case["sources"]


def test_sources_the_guest_would_read_otherwise_are_not_hashed(context: PackedContext) -> None:
    for case in VECTORS["notHashed"]:
        assert copy_hash(context, case["sources"]) is None, case["why"]


def test_the_hash_of_a_folder_as_it_is_packed_is_the_hash_of_its_list(packable: Path) -> None:
    listed = vectors_context(packable, [entry for entry in VECTORS["entries"] if entry["path"] not in ("out", "abs")])
    for sources in (["."], ["app"], ["*.txt"], ["shared"]):
        assert copy_hash(list_context(packable, "Dockerfile"), sources) == copy_hash(listed, sources), sources


def test_a_change_to_a_files_bytes_or_mode_or_a_links_target_changes_the_hash(packable: Path) -> None:
    def hashed() -> str | None:
        return copy_hash(list_context(packable, "Dockerfile"), ["."])

    before = hashed()
    (packable / "app" / "lib" / "util.txt").write_bytes(b"changed\n")
    after_bytes = hashed()
    os.chmod(packable / "app" / "main.py", 0o600)
    after_mode = hashed()
    os.remove(packable / "app" / "current")
    os.symlink("lib/other.txt", packable / "app" / "current")
    after_link = hashed()
    assert len({before, after_bytes, after_mode, after_link}) == 4


def test_a_files_time_does_not_change_the_hash(packable: Path) -> None:
    before = copy_hash(list_context(packable, "Dockerfile"), ["app"])
    os.utime(packable / "app" / "main.py", (0, 0))
    assert copy_hash(list_context(packable, "Dockerfile"), ["app"]) == before


def test_what_dockerignore_leaves_out_and_git_change_no_hash_as_the_hash_is_of_what_the_guest_unpacks(packable: Path) -> None:
    (packable / ".dockerignore").write_text("app/*.py\n*.log\n")

    def hashes() -> list[str | None]:
        context = list_context(packable, "Dockerfile")
        return [copy_hash(context, sources) for sources in (["."], ["app"], ["app/*"], ["*.log"])]

    before = hashes()
    (packable / "app" / "main.py").write_text("print('changed')\n")
    (packable / "app" / "new.py").write_text("print('new')\n")
    (packable / "build.log").write_text("a log\n")
    (packable / ".git").mkdir()
    (packable / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    assert hashes() == before
    (packable / "app" / "run.sh").write_text("#!/bin/sh\necho changed\n")
    after = hashes()
    assert after[0] != before[0]
    assert after[1] != before[1]
