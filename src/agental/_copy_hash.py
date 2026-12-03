"""The copy hash of a Dockerfile's COPY or ADD: a SHA-256 of what the step copies from the build's folder.

It is sent with a build (POST /v1/images/{name}/builds, copyHashes) so that the build's step cache can
find the step's disk by it. The build's guest computes it again over the folder it unpacked and fails
the build when the two differ (COPY_HASH_SCRIPT in the API's src/image-builds.ts); the agental command's
src/copy-hash.ts is the same, and the test vectors (tests/copy_hash_vectors.json, the same file as the
repository's test/copy-hash-vectors.json) hold the three to one another. docs/images.md ("The copy
hash") defines it: over the sources in order, the SHA-256 of NUL-ended records:

    "P" source
    for each path the source matches, as /bin/sh expands it, by its bytes:
      a folder  "D" path perm, then each path below it (links not followed), by its bytes:
                  "f" rel perm sha256 | "d" rel perm | "l" rel target
      a file    "F" path perm sha256

perm is the mode's lowest 12 bits in octal with no leading zeros. None is answered for sources that
cannot be hashed the way the guest hashes them: a wildcard other than * and ?, a backslash, a wildcard
in a part that starts with a dot, or a link to an absolute path or out of the folder. The sources are
as the parser gives them (normalised, their variables expanded).

The hash is of the folder as it is packed (_image_context.list_context), and only of that: as the guest
has it once it has unpacked the context, without .dockerignore's matches and .git. A file left out of
the context changes no hash; a file's bytes are read from the folder as the tar reads them.
"""

from __future__ import annotations

import hashlib
import os
import re
from collections.abc import Sequence

from ._image_context import ContextIndex, PackedContext


def copy_hash(context: PackedContext, sources: Sequence[str]) -> str | None:
    """The copy hash of a COPY's or ADD's sources, as the parser gives them, in the packed context; None when they cannot be hashed."""
    index = ContextIndex(context)
    digest = hashlib.sha256()
    for source in sources:
        matches = _expand(index, source)
        if matches is None:
            return None
        digest.update(_record(b"P", source.encode()))
        for match in sorted(matches, key=str.encode):
            real = index.resolve(match)
            if real is None or real == "missing":
                return None
            entry = index.entries[real]
            if entry.type == "folder":
                digest.update(_record(b"D", match.encode(), _perm(entry.mode)))
                prefix = f"{real}/" if real else ""
                below = [(each, each.path[len(prefix) :]) for each in context.entries if each.path.startswith(prefix)]
                for one, rel in sorted(below, key=lambda pair: pair[1].encode()):
                    if one.type == "file":
                        digest.update(_record(b"f", rel.encode(), _perm(one.mode), _file_sha256(context, one.path)))
                    elif one.type == "folder":
                        digest.update(_record(b"d", rel.encode(), _perm(one.mode)))
                    else:
                        digest.update(_record(b"l", rel.encode(), (one.target or "").encode()))
            else:
                digest.update(_record(b"F", match.encode(), _perm(entry.mode), _file_sha256(context, real)))
    return digest.hexdigest()


def _expand(index: ContextIndex, source: str) -> list[str] | None:
    """The paths a source matches in the packed folder, as /bin/sh expands an unquoted word; None when it cannot be hashed."""
    if "[" in source or "\\" in source:
        return None
    if not _wild(source):
        real = index.resolve(source)
        return None if real is None else [] if real == "missing" else [source]
    parts = source.split("/")
    if any(part == "" or (part.startswith(".") and _wild(part)) for part in parts):
        return None
    found = [""]
    for at, part in enumerate(parts):
        following: list[str] = []
        for prefix in found:
            if not _wild(part):
                following.append(f"{prefix}/{part}" if prefix else part)
                continue
            folder = "" if prefix == "" else index.resolve(prefix)
            if folder is None:
                return None
            if folder == "missing" or index.entries[folder].type != "folder":
                continue
            pattern = _part_pattern(part.encode())
            for name in index.names.get(folder, []):
                if not name.startswith(".") and pattern.fullmatch(name.encode()):
                    following.append(f"{prefix}/{name}" if prefix else name)
        found = following
        if at < len(parts) - 1 and not found:
            break
    existing: list[str] = []
    for match in found:
        real = index.resolve(match)
        if real is None:
            return None
        if real != "missing":
            existing.append(match)
    if existing:
        return existing
    # As /bin/sh leaves a word that matches nothing as it is, and COPY then takes it if a file is named so.
    named = index.resolve(source)
    return None if named is None else [] if named == "missing" else [source]


def _wild(part: str) -> bool:
    return "*" in part or "?" in part


def _part_pattern(part: bytes) -> re.Pattern[bytes]:
    """A part with * and ? as a pattern over a name's bytes, as /bin/sh matches it."""
    pattern = b""
    for byte in part:
        char = bytes([byte])
        pattern += b"[\\s\\S]*" if char == b"*" else b"[\\s\\S]" if char == b"?" else re.escape(char)
    return re.compile(pattern)


def _file_sha256(context: PackedContext, relative: str) -> bytes:
    """A packed file's bytes' SHA-256, read from the folder now, as the tar reads them."""
    digest = hashlib.sha256()
    with open(os.path.join(context.folder, relative), "rb") as file:
        for chunk in iter(lambda: file.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest().encode()


def _perm(mode: int) -> bytes:
    return format(mode & 0o7777, "o").encode()


def _record(kind: bytes, *fields: bytes) -> bytes:
    """A record's type and fields, each ended by a NUL."""
    return b"".join(one + b"\0" for one in (kind, *fields))
