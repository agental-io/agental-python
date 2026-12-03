"""A build's context as images.build() packs it.

Ported from the agental command's src/image-context.ts by way of the TypeScript SDK's
sdk/typescript/src/image-context.ts, so that a folder packs to the same bytes from any of them: the
build's guest checks the context's hash, and each COPY's copy hash (_copy_hash.py) is of what it
unpacks. docs/images.md ("How a build works", 1) defines it. tests/dockerignore_vectors.json is the
same file as the repository's test/dockerignore-vectors.json; where this SDK is beside the API's
repository, tests/test_images_parity.py holds the bytes to the command's.

- What is left out is what BuildKit leaves out: the Dockerfile's own ignore file
  (<Dockerfile>.dockerignore) or else .dockerignore, read by moby/patternmatcher's rules, the folder
  walked as tonistiigi/fsutil walks it. A pattern Go's regular expressions read otherwise than
  .gitignore does is refused. .git at the top is always left out; the Dockerfile and its ignore file,
  and the folders they are in, always packed.
- Entries by their path's bytes, a folder before what is in it; files, folders and links (as links),
  each with its mode's lowest 12 bits; owner 0:0, one fixed time. A device, a fifo, a socket, a name
  that is not UTF-8 and a link to an absolute path or out of the folder are refused.
- A ustar archive, with a PAX header for a path or link over 100 bytes or a file of 8 GiB or more,
  ended by two empty blocks.
"""

from __future__ import annotations

import errno
import os
import re
import stat
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from typing import Literal

from ._dockerfile import normalize_posix
from .errors import AgentalError

#: Every file's time in the tar, 2000-01-01, as the agental command packs it.
CONTEXT_MTIME = 946_684_800

#: Links followed in a row before a path is taken for a loop, as Linux's ELOOP.
MAX_LINKS = 40

#: The most a file is read at once while it is packed.
_READ_BYTES = 1 << 20

_LARGEST_USTAR_SIZE = 0o77777777777

#: Windows' IO_REPARSE_TAG_MOUNT_POINT, a directory junction's reparse tag: stat names it on Windows alone.
_JUNCTION_TAG = 0xA0000003


@dataclass(frozen=True)
class ContextEntry:
    """One path the context packs."""

    #: Relative to the folder, by /.
    path: str
    type: Literal["file", "folder", "link"]
    #: The mode's lowest 12 bits. 0o777 for a link.
    mode: int
    #: A file's bytes; 0 for a folder or a link.
    size: int
    #: A link's target, as it is written.
    target: str | None = None


@dataclass(frozen=True)
class PackedContext:
    """What a folder packs to: its entries by their path's bytes. The folder itself is the tar's "./", with root_mode."""

    #: The folder, absolute.
    folder: str
    #: The Dockerfile's path in it, by /, normalised: the one the build is given.
    dockerfile: str
    root_mode: int
    entries: tuple[ContextEntry, ...]


class ContextRefused(AgentalError):
    """A folder that cannot be packed as it is: the message says what, and where."""


def _by_bytes(text: str) -> bytes:
    return text.encode("utf-8")


def _decoded(name: bytes) -> str | None:
    """The text of bytes that are UTF-8, or None for bytes that are not."""
    try:
        return name.decode("utf-8")
    except UnicodeDecodeError:
        return None


# --- Listing and packing ----------------------------------------------------------------------------------------------


def list_context(folder: str | os.PathLike[str], dockerfile: str) -> PackedContext:
    """Lists what the folder packs, with dockerfile (a path relative to the folder) in it.

    The ignore file is the Dockerfile's own (<dockerfile>.dockerignore) where there is one, and
    .dockerignore otherwise. Raises ContextRefused for an ignore file Docker would refuse, a
    Dockerfile that is not a file in the folder, or an entry that cannot be packed.
    """
    root = os.path.abspath(folder)
    dockerfile_path = normalize_posix("/".join(dockerfile.split(os.sep)))
    if dockerfile_path.startswith("/") or dockerfile_path in (".", "..") or dockerfile_path.startswith("../"):
        raise ContextRefused(f"the Dockerfile {dockerfile} is not in the folder {root}")
    root_info = os.stat(root)
    if not stat.S_ISDIR(root_info.st_mode):
        raise ContextRefused(f"{root} is not a folder")
    own_ignore = f"{dockerfile_path}.dockerignore"
    own_text = _read_ignore_file(root, own_ignore)
    ignore_file = ".dockerignore" if own_text is None else own_ignore
    text = own_text if own_text is not None else _read_ignore_file(root, ".dockerignore")
    ignore = parse_dockerignore(text or "", ignore_file)
    entries = walk_context(root, ignore, [dockerfile_path, ignore_file])
    context = PackedContext(root, dockerfile_path, stat.S_IMODE(root_info.st_mode), tuple(entries))

    index = ContextIndex(context)
    for entry in entries:
        if entry.type == "link" and not _link_stays_in(index, entry):
            raise ContextRefused(f"the link {entry.path} to {entry.target} leads out of the folder, or round in a loop: a build would read something else there")
    dockerfile_at = index.resolve(dockerfile_path)
    if dockerfile_at is None or dockerfile_at == "missing" or index.entries[dockerfile_at].type != "file":
        raise ContextRefused(f"the Dockerfile {dockerfile_path} is not a file in {root}, or what it links to is left out")
    return context


def walk_context(root: str, ignore: Dockerignore, always: Sequence[str]) -> list[ContextEntry]:
    """The entries of the folder that are packed, by their path's bytes, walked as BuildKit walks a context to send it.

    .git at the top is left out; always (paths relative to the folder) are packed whatever the
    patterns say, with the folders on their way. A folder left out is packed, with its own mode, when
    something below it is.
    """
    entries: list[ContextEntry] = []

    def walk(relative: str, parent: MatchInfo | None) -> bool:
        packed_below = False
        here = os.path.join(root, relative) if relative else root
        for raw in os.listdir(os.fsencode(here)):
            name = _decoded(raw)
            if name is None:
                raise ContextRefused(f"{here} holds a name that is not UTF-8, which a build cannot copy as it is")
            one = f"{relative}/{name}" if relative else name
            forced = one in always
            holds_forced = any(each.startswith(f"{one}/") for each in always)
            is_git = one == ".git"
            ignored, matched = ignore.match(one, parent)
            packed = forced or (not is_git and not ignored)
            info = os.lstat(os.path.join(root, one))
            if _is_junction(info):
                # A link by another name, which the agental command sees as a link to an absolute path and refuses.
                raise ContextRefused(f"the link {one} is a junction, to an absolute path: it leads out of the folder, and a build would read something else there")
            if stat.S_ISDIR(info.st_mode):
                walked = packed or holds_forced or (not is_git and ignore.walks_left_out(one))
                if walked and (walk(one, matched) or packed):
                    entries.append(ContextEntry(one, "folder", stat.S_IMODE(info.st_mode), 0))
                    packed_below = True
                continue
            if not packed:
                continue
            if stat.S_ISREG(info.st_mode):
                entries.append(ContextEntry(one, "file", stat.S_IMODE(info.st_mode), info.st_size))
            elif stat.S_ISLNK(info.st_mode):
                target = _decoded(os.readlink(os.fsencode(os.path.join(root, one))))
                if target is None:
                    raise ContextRefused(f"the link {one} has a target that is not UTF-8")
                entries.append(ContextEntry(one, "link", 0o777, 0, target))
            else:
                raise ContextRefused(f"{one} is neither a file, a folder nor a link (a device, a fifo or a socket), which a build cannot copy")
            packed_below = True
        return packed_below

    walk("", None)
    return sorted(entries, key=lambda entry: _by_bytes(entry.path))


def _is_junction(info: os.stat_result) -> bool:
    """Whether lstat found a Windows directory junction, which it reports as a folder: never elsewhere.

    os.path.isjunction says so from Python 3.12 alone; the reparse point's tag says so in every version.
    """
    attributes = getattr(info, "st_file_attributes", 0)
    return bool(attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT) and getattr(info, "st_reparse_tag", 0) == _JUNCTION_TAG


def pack_context(context: PackedContext) -> Iterator[bytes]:
    """The context as a tar, in chunks, in order.

    Raises ContextRefused when a file changed from what list_context found: another size, or no
    longer a file.
    """
    yield _tar_headers(ContextEntry(".", "folder", context.root_mode, 0))
    for entry in context.entries:
        yield _tar_headers(entry)
        if entry.type == "file":
            yield from _pack_file(context, entry)
    yield bytes(1024)


def _pack_file(context: PackedContext, entry: ContextEntry) -> Iterator[bytes]:
    """A file's bytes, as listed, then the zeros to its block's end. O_NOFOLLOW, so that a file swapped for a link is not followed."""
    changed = ContextRefused(f"{entry.path} changed while its folder was packed: pack it again")
    try:
        # O_NOFOLLOW and O_BINARY are each only where the system has them.
        descriptor = os.open(os.path.join(context.folder, entry.path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
    except FileNotFoundError:
        raise changed from None
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise changed from None
        raise
    with os.fdopen(descriptor, "rb") as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size != entry.size:
            raise changed
        read = 0
        while chunk := file.read(_READ_BYTES):
            read += len(chunk)
            if read > entry.size:
                raise changed
            yield chunk
        if read != entry.size:
            raise changed
    pad = (512 - entry.size % 512) % 512
    if pad:
        yield bytes(pad)


def _tar_headers(entry: ContextEntry) -> bytes:
    """An entry's header, with a PAX header before it when its path, its link or its size does not fit ustar's."""
    name = "./" if entry.path == "." else f"{entry.path}/" if entry.type == "folder" else entry.path
    target = entry.target or ""
    pax: list[tuple[str, str]] = []
    if len(name.encode()) > 100:
        pax.append(("path", name))
    if len(target.encode()) > 100:
        pax.append(("linkpath", target))
    if entry.size > _LARGEST_USTAR_SIZE:
        pax.append(("size", str(entry.size)))
    kind = "0" if entry.type == "file" else "5" if entry.type == "folder" else "2"
    header = _ustar_header(name, kind, entry.mode, 0 if entry.size > _LARGEST_USTAR_SIZE else entry.size, target)
    if not pax:
        return header
    records = b"".join(_pax_record(key, value) for key, value in pax)
    pad = (512 - len(records) % 512) % 512
    return _ustar_header("PaxHeader", "x", 0o644, len(records), "") + records + bytes(pad) + header


def _pax_record(key: str, value: str) -> bytes:
    """ "<length> key=value\\n", where the length counts itself."""
    body = len(f" {key}={value}\n".encode())
    length = body
    while len(str(length)) + body != length:
        length = len(str(length)) + body
    return f"{length} {key}={value}\n".encode()


def _ustar_header(name: str, kind: str, mode: int, size: int, target: str) -> bytes:
    """A ustar header block. A name or link over 100 bytes is cut there: the PAX header before it holds it whole."""
    block = bytearray(512)

    def put(text: str, at: int) -> None:
        block[at : at + len(text)] = text.encode("ascii")

    named = name.encode()[:100]
    block[0 : len(named)] = named
    put(_octal(mode, 7), 100)
    put(_octal(0, 7), 108)
    put(_octal(0, 7), 116)
    put(_octal(size, 11), 124)
    put(_octal(CONTEXT_MTIME, 11), 136)
    put(kind, 156)
    linked = target.encode()[:100]
    block[157 : 157 + len(linked)] = linked
    put("ustar\x0000", 257)
    put(_octal(0, 7), 329)
    put(_octal(0, 7), 337)
    block[148:156] = b" " * 8
    put(f"{_octal(sum(block), 6)} ", 148)
    return bytes(block)


def _octal(value: int, digits: int) -> str:
    """A number as digits octal digits, zero-padded, then a NUL."""
    return format(value, "o").rjust(digits, "0") + "\0"


def _read_ignore_file(root: str, relative: str) -> str | None:
    """An ignore file's text, or None where there is none. Refused where it is not a file of UTF-8 text."""
    try:
        with open(os.path.join(root, relative), "rb") as file:
            raw = file.read()
    except (FileNotFoundError, NotADirectoryError):
        return None
    except IsADirectoryError:
        raise ContextRefused(f"{relative} is a folder, not a file of patterns") from None
    text = _decoded(raw)
    if text is None:
        raise ContextRefused(f"{relative} is not UTF-8 text")
    return text


# --- .dockerignore, by Docker's rules ---------------------------------------------------------------------------------

#: Which of a .dockerignore's patterns matched a folder, one by one: what its entries are matched with (fsutil's MatchInfo).
MatchInfo = Sequence[bool]

#: Go's unicode.IsSpace, which strings.TrimSpace trims: not Python's strip(), which takes \x1c to \x1f, nor JavaScript's,
#: which takes U+FEFF and leaves U+0085.
_GO_SPACE = "".join(
    chr(code)
    for code in (0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x20, 0x85, 0xA0, 0x1680, *range(0x2000, 0x200B), 0x2028, 0x2029, 0x202F, 0x205F, 0x3000)
)


@dataclass(frozen=True)
class _Pattern:
    exclusion: bool
    text: str
    matches: Callable[[str], bool]


class Dockerignore:
    """A .dockerignore's patterns, read."""

    def __init__(self, patterns: list[_Pattern]) -> None:
        self._patterns = patterns
        self._only_plain_exceptions = all(not pattern.exclusion or not re.search(r"[*\[\]?^\\]", _without_trailing_glob(pattern.text)) for pattern in patterns)

    def match(self, relative: str, parent: MatchInfo | None) -> tuple[bool, MatchInfo]:
        """Whether a path (relative, by /) is left out, and what its patterns matched, for the paths in it if it is a folder."""
        known = parent is not None and len(parent) > 0
        matched = False
        info: list[bool] = []
        for at, pattern in enumerate(self._patterns):
            match = bool(parent[at]) if known and parent is not None else False
            if not match:
                if pattern.exclusion != matched:
                    info.append(False)
                    continue
                match = pattern.matches(relative) or (not known and any(pattern.matches(folder) for folder in _parent_folders(relative)))
            info.append(match)
            if match:
                matched = not pattern.exclusion
        return matched, info

    def walks_left_out(self, folder: str) -> bool:
        """Whether a folder that is left out is walked all the same, as fsutil walks it."""
        return not self._only_plain_exceptions or any(
            pattern.exclusion and f"{_without_trailing_glob(pattern.text)}/".startswith(f"{folder}/") for pattern in self._patterns
        )


def _without_trailing_glob(text: str) -> str:
    once = text[:-3] if text.endswith("/**") else text
    return once[:-2] if once.endswith("/*") else once


def parse_dockerignore(text: str, file: str = ".dockerignore") -> Dockerignore:
    """Reads a .dockerignore as Docker does (moby/patternmatcher's ignorefile.ReadAll, then New).

    Raises ContextRefused, naming the file and line, for a pattern Docker refuses or reads as Go's
    regexp does and .gitignore does not.
    """
    patterns: list[_Pattern] = []
    for index, raw_line in enumerate(text.removeprefix("\ufeff").split("\n")):
        line = raw_line[:-1] if raw_line.endswith("\r") else raw_line
        if line.startswith("#"):
            continue
        pattern = line.strip(_GO_SPACE)
        if pattern == "":
            continue
        exclusion = pattern.startswith("!")
        if exclusion:
            pattern = pattern[1:].strip(_GO_SPACE)
        if pattern != "":
            pattern = _clean_path(pattern)
            if len(pattern) > 1 and pattern.startswith("/"):
                pattern = pattern[1:]
        # patternmatcher.New takes what ReadAll answers, its ! and all, trims and cleans it once more, and only then takes the ! off.
        cleaned = (f"!{pattern}" if exclusion else pattern).strip(_GO_SPACE)
        if cleaned == "":
            continue
        cleaned = _clean_path(cleaned)
        is_exception = cleaned.startswith("!")
        if is_exception:
            if cleaned == "!":
                raise ContextRefused(f"{file} line {index + 1}: ! alone is not a pattern")
            cleaned = cleaned[1:]
        matches = _compile_pattern(cleaned)
        if isinstance(matches, str):
            raise ContextRefused(f"{file} line {index + 1}: {cleaned}: {matches}")
        patterns.append(_Pattern(is_exception, cleaned, matches))
    return Dockerignore(patterns)


def _parent_folders(relative: str) -> list[str]:
    """ "a/b/c" -> ["a", "a/b"], as Docker checks a path's folders against each pattern."""
    parts = relative.split("/")
    return ["/".join(parts[: index + 1]) for index in range(len(parts) - 1)]


def _clean_path(text: str) -> str:
    """Go's filepath.Clean on a /-separated path."""
    rooted = text.startswith("/")
    parts: list[str] = []
    for part in text.split("/"):
        if part in ("", "."):
            continue
        if part == ".." and parts and parts[-1] != "..":
            parts.pop()
        elif part != ".." or not rooted:
            parts.append(part)
    joined = "/".join(parts)
    return f"/{joined}" if rooted else joined or "."


def _compile_pattern(pattern: str) -> Callable[[str], bool] | str:
    """A cleaned pattern as Docker matches it (patternmatcher's compile and match), or the reason it is refused."""
    chars = list(pattern)
    regex = "^"
    kind = "exact"
    at = 1 if chars and chars[0] == "\ufeff" else 0
    step = 0
    while at < len(chars):
        char = chars[at]
        at += 1
        if char == "*" and at < len(chars) and chars[at] == "*":
            at += 1
            if at < len(chars) and chars[at] == "/":
                at += 1
            if at >= len(chars):
                if kind == "exact":
                    kind = "prefix"
                else:
                    regex += "[^\\n]*"
                    kind = "regexp"
            else:
                regex += "(?:[^\\n]*/)?"
                kind = "regexp"
            if step == 0:
                kind = "suffix"
        elif char == "*":
            regex += "[^/]*"
            kind = "regexp"
        elif char == "?":
            regex += "[^/]"
            kind = "regexp"
        elif char == "\\":
            if at >= len(chars):
                return "a \\ at the end escapes nothing"
            escaped = chars[at]
            at += 1
            if not _is_plain_escape(escaped):
                return f"Docker reads \\{escaped} as Go's regular expressions do, not as the character itself: write it without the \\"
            regex += re.escape(escaped)
            kind = "regexp"
        elif char == "[":
            parsed = _parse_class(chars, at)
            if isinstance(parsed, str):
                return parsed
            regex += parsed[0]
            at = parsed[1]
            kind = "regexp"
        elif char == "]":
            regex += re.escape(char)
            kind = "regexp"
        elif char == "^":
            regex += "^"
        else:
            regex += re.escape(char)
        step += 1
    if kind == "exact":
        return lambda relative: relative == pattern
    if kind == "prefix":
        prefix = pattern[:-2]
        return lambda relative: relative.startswith(prefix)
    if kind == "suffix":
        suffix = pattern[2:]
        return lambda relative: relative.endswith(suffix) or (suffix.startswith("/") and relative == suffix[1:])
    compiled = re.compile(regex + r"\Z")
    return lambda relative: compiled.match(relative) is not None


def _is_plain_escape(char: str) -> bool:
    return ord(char) < 0x80 and not char.isalnum()


def _parse_class(chars: list[str], start: int) -> tuple[str, int] | str:
    """A class at chars[start], after its [, by Go's filepath.Match, as a regular expression and where it ends; or the reason it is refused."""
    malformed = "a class that is not closed, is empty, or has a - or ] where a character is due"
    at = start
    regex = "["
    if at < len(chars) and chars[at] == "^":
        regex += "^"
        at += 1

    def char_at(index: int) -> str:
        return chars[index] if 0 <= index < len(chars) else ""

    def one() -> str | None:
        nonlocal at
        char = char_at(at)
        if char in ("", "-", "]"):
            return None
        if char == "\\":
            at += 1
            char = char_at(at)
            if char == "" or not _is_plain_escape(char):
                return None
        elif char in ("*", "?", "["):
            return None
        at += 1
        return char if at < len(chars) else None

    ranges = 0
    while True:
        if char_at(at) == "]" and ranges > 0:
            return f"{regex}]", at + 1
        low = one()
        if low is None:
            if char_at(at) in ("*", "?", "[") or char_at(at - 1) == "\\":
                return "Docker reads this class otherwise than a .gitignore does: write it with no *, ? or [ in it, and no \\ before a letter or digit"
            return malformed
        high = low
        if char_at(at) == "-":
            at += 1
            end = one()
            if end is None:
                return malformed
            high = end
        if ord(high) < ord(low):
            return "a range out of order, which Docker refuses"
        regex += re.escape(low) if low == high else f"{re.escape(low)}-{re.escape(high)}"
        ranges += 1


# --- Paths in a packed context ----------------------------------------------------------------------------------------


class ContextIndex:
    """A packed context by path ("" for the folder itself), and the names in each of its folders."""

    def __init__(self, context: PackedContext) -> None:
        self.context = context
        self.entries: dict[str, ContextEntry] = {"": ContextEntry("", "folder", context.root_mode, 0)}
        self.names: dict[str, list[str]] = {"": []}
        for entry in context.entries:
            self.entries[entry.path] = entry
            parent, _, name = entry.path.rpartition("/")
            self.names.setdefault(parent, []).append(name)

    def resolve(self, relative: str) -> str | Literal["missing"] | None:
        """Where a path in the packed context leads, every link on the way followed as the guest would follow it.

        The path of what is there (never a link), "missing" when nothing is, or None when a link
        leads to an absolute path, out of the folder, or round more than MAX_LINKS times. A / or a .
        after a file is "missing", as the kernel answers ENOTDIR.
        """
        parts = relative.split("/")
        current = ""
        links = 0
        while parts:
            part = parts.pop(0)
            if part in ("", "."):
                continue
            if part == "..":
                if current == "":
                    return None
                current = current.rpartition("/")[0]
                continue
            following = f"{current}/{part}" if current else part
            entry = self.entries.get(following)
            if entry is None:
                return "missing"
            if entry.type == "link":
                links += 1
                target = entry.target or ""
                if links > MAX_LINKS or target.startswith("/"):
                    return None
                parts = target.split("/") + parts
                continue
            if parts and entry.type != "folder":
                return "missing"
            current = following
        return current


def _link_stays_in(index: ContextIndex, link: ContextEntry) -> bool:
    """Whether a link stays in the folder: not absolute, not climbing out as written, and not leading out once followed."""
    target = link.target or ""
    if target.startswith("/"):
        return False
    parent = link.path.rpartition("/")[0]
    written = normalize_posix(f"{parent}/{target}" if parent else target)
    if written == ".." or written.startswith("../"):
        return False
    return index.resolve(link.path) is not None
