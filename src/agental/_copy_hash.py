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
in a part that starts with a dot, a link to an absolute path or out of the folder, or a match that is,
or holds, something neither a file, a folder nor a link. The sources are as the API's parser gives them
(normalised, their variables expanded), and the folder is hashed as it is packed.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
from collections.abc import Sequence
from typing import Literal

# Links followed in a row before a path is taken for a loop, as Linux's ELOOP.
_MAX_LINKS = 40

_MISSING: Literal["missing"] = "missing"


def copy_hash(context: str | os.PathLike[str], sources: Sequence[str]) -> str | None:
    """The copy hash of a COPY's or ADD's sources, as the parser gives them, in the folder context; None when they cannot be hashed."""
    root = os.fsencode(os.path.abspath(context))
    digest = hashlib.sha256()
    for source in sources:
        matches = _expand(root, os.fsencode(source))
        if matches is None:
            return None
        digest.update(_record(b"P", os.fsencode(source)))
        for match in sorted(matches):
            real = _resolve(root, match)
            if not isinstance(real, bytes):
                return None
            info = os.stat(real)
            if stat.S_ISDIR(info.st_mode):
                digest.update(_record(b"D", match, _perm(info.st_mode)))
                if not _hash_entries(digest, real):
                    return None
            elif stat.S_ISREG(info.st_mode):
                digest.update(_record(b"F", match, _perm(info.st_mode), _file_sha256(real)))
            else:
                return None
    return digest.hexdigest()


def _hash_entries(digest: hashlib._Hash, real: bytes) -> bool:
    """The entries below the folder at real, links not followed, by their relative path's bytes; False where one is neither a file, a folder nor a link."""
    paths: list[bytes] = []

    def walk(relative: bytes) -> None:
        for name in os.listdir(os.path.join(real, relative) if relative else real):
            one = relative + b"/" + name if relative else name
            paths.append(one)
            if stat.S_ISDIR(os.lstat(os.path.join(real, one)).st_mode):
                walk(one)

    walk(b"")
    for one in sorted(paths):
        full = os.path.join(real, one)
        mode = os.lstat(full).st_mode
        if stat.S_ISREG(mode):
            digest.update(_record(b"f", one, _perm(mode), _file_sha256(full)))
        elif stat.S_ISDIR(mode):
            digest.update(_record(b"d", one, _perm(mode)))
        elif stat.S_ISLNK(mode):
            digest.update(_record(b"l", one, os.readlink(full)))
        else:
            return False
    return True


def _expand(root: bytes, source: bytes) -> list[bytes] | None:
    """The paths a source matches, as /bin/sh expands an unquoted word, that exist with links followed; None when it cannot be hashed."""
    if b"[" in source or b"\\" in source:
        return None
    if b"*" not in source and b"?" not in source:
        real = _resolve(root, source)
        return None if real is None else [] if real == _MISSING else [source]
    parts = source.split(b"/")
    if any(part == b"" or (part.startswith(b".") and _wild(part)) for part in parts):
        return None
    found = [b""]
    for index, part in enumerate(parts):
        following: list[bytes] = []
        for prefix in found:
            if not _wild(part):
                following.append(prefix + b"/" + part if prefix else part)
                continue
            folder = root if not prefix else _resolve(root, prefix)
            if folder is None:
                return None
            if folder == _MISSING or not os.path.isdir(folder):
                continue
            pattern = _part_pattern(part)
            for name in os.listdir(folder):
                if not name.startswith(b".") and pattern.fullmatch(name):
                    following.append(prefix + b"/" + name if prefix else name)
        found = following
        if index < len(parts) - 1 and not found:
            break
    existing: list[bytes] = []
    for match in found:
        real = _resolve(root, match)
        if real is None:
            return None
        if real != _MISSING:
            existing.append(match)
    if existing:
        return existing
    # As /bin/sh leaves a word that matches nothing as it is, and COPY then takes it if a file is named so.
    literal = _resolve(root, source)
    return None if literal is None else [] if literal == _MISSING else [source]


def _wild(part: bytes) -> bool:
    return b"*" in part or b"?" in part


def _part_pattern(part: bytes) -> re.Pattern[bytes]:
    """A part with * and ? as a pattern over a name's bytes, as /bin/sh matches it."""
    pattern = b""
    for byte in part:
        char = bytes([byte])
        pattern += b"[\\s\\S]*" if char == b"*" else b"[\\s\\S]" if char == b"?" else re.escape(char)
    return re.compile(pattern)


def _resolve(root: bytes, relative: bytes) -> bytes | Literal["missing"] | None:
    """Where a path in the folder leads, links followed as the guest would: the real path, "missing", or None for a link to an absolute path, out of the folder, or round too many times."""
    parts = [part for part in relative.split(b"/") if part not in (b"", b".")]
    current = root
    links = 0
    while parts:
        part = parts.pop(0)
        if part == b"..":
            if current == root:
                return None
            current = os.path.dirname(current)
            continue
        following = os.path.join(current, part)
        try:
            mode = os.lstat(following).st_mode
        except (FileNotFoundError, NotADirectoryError):
            return _MISSING
        if stat.S_ISLNK(mode):
            links += 1
            target = os.readlink(following)
            if links > _MAX_LINKS or target.startswith(b"/"):
                return None
            parts = [one for one in target.split(b"/") if one not in (b"", b".")] + parts
            continue
        if parts and not stat.S_ISDIR(mode):
            return _MISSING
        current = following
    return current


def _file_sha256(path: bytes) -> bytes:
    digest = hashlib.sha256()
    with open(path, "rb") as file:
        for chunk in iter(lambda: file.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest().encode()


def _perm(mode: int) -> bytes:
    return format(mode & 0o7777, "o").encode()


def _record(kind: bytes, *fields: bytes) -> bytes:
    """A record's type and fields, each ended by a NUL."""
    return b"".join(one + b"\0" for one in (kind, *fields))
