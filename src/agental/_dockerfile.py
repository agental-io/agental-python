"""A Dockerfile read as the API reads it, for two things alone.

To refuse before anything is uploaded what the API would refuse after, and to find each COPY's and
ADD's sources, normalised and with their variables expanded, which its copy hash is computed over. It
keeps nothing else of a step. It is ported from the API's src/dockerfile.ts by way of the TypeScript
SDK's sdk/typescript/src/dockerfile.ts, refusing with the same line and words; where it is beside the
API's repository, tests/test_images_parity.py holds the two to the same answers.

The API is written in JavaScript, whose regular expressions and trim() read "space" otherwise than
Python's: the patterns here spell out JavaScript's (_SPACE), and end with \\Z rather than $, which in
Python also matches before a last newline.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import NamedTuple, NoReturn

from .errors import ApiError

#: The largest Dockerfile taken, in bytes, and the most steps (FROM is not a step).
DOCKERFILE_BYTES = 1024 * 1024
DOCKERFILE_STEPS = 1000

#: What JavaScript's \s, and so its trim(), take for a space: not Python's str.isspace(), which takes \x1c to \x1f and
#: \x85 and leaves the byte order mark.
_SPACE_CHARS = "\t\n\x0b\x0c\r \xa0\u1680" + "".join(chr(code) for code in range(0x2000, 0x200B)) + "\u2028\u2029\u202f\u205f\u3000\ufeff"
_SPACE = "[" + re.escape(_SPACE_CHARS) + "]"
_NOT_SPACE = "[^" + re.escape(_SPACE_CHARS) + "]"

#: What our base sets that a Dockerfile may build on: PATH, as the guest agent gives every exec. ENV PATH=/opt/bin:$PATH
#: reads it, as the API's parser does.
_BASE_ENV: Mapping[str, str] = {
    "PATH": "/root/.local/bin:/root/.cargo/bin:/root/go/bin:/root/.bun/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
}

_TAKEN = frozenset({"RUN", "CMD", "ENTRYPOINT", "COPY", "ADD", "ENV", "ARG", "WORKDIR", "USER", "EXPOSE"})

_UNSUPPORTED: Mapping[str, str] = {
    "HEALTHCHECK": "a sandbox has no health checks; check from your own code, or remove the line",
    "ONBUILD": "an image is not used as the base of another build; remove the line",
    "STOPSIGNAL": "the command is stopped as a systemd service is, with SIGTERM; remove the line",
    "SHELL": "RUN always uses /bin/sh -c; call bash -c in the RUN, or use RUN's JSON form",
    "VOLUME": "a sandbox's whole disk is kept, so there are no volumes to declare; remove the line",
}

#: Taken and skipped, as they set only labels, which an image here does not have: the build's log names them.
_SKIPPED = frozenset({"LABEL", "MAINTAINER"})

_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*", re.ASCII)
_USER = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*(:[A-Za-z0-9_][A-Za-z0-9_.-]*)?", re.ASCII)
_ARCHIVE = re.compile(r"\.(tar|tar\.gz|tgz|tar\.bz2|tar\.xz|tar\.zst|zip)\Z", re.ASCII | re.IGNORECASE)

Refuse = Callable[[str], NoReturn]

#: The longest a word may grow as its variables are expanded, as the API holds it, in JavaScript's length (UTF-16 units).
_EXPANDED_MOST = 65_536


class _Word(NamedTuple):
    """A word as expanded, and as the Dockerfile writes it.

    A refusal quotes only the written one: the expanded one may hold an ARG's or an ENV's value, which
    no message carries.
    """

    value: str
    written: str


@dataclass
class DockerfileStep:
    """One step of a Dockerfile, as far as the SDK needs it."""

    #: Upper case, as Docker names it.
    instruction: str
    #: The line it starts on, from 1.
    line: int
    #: A COPY's or ADD's sources, as the build's guest takes them; None for any other step.
    sources: list[str] | None = None


def _unsupported(line: int | None, instruction: str | None, message: str) -> ApiError:
    """A refusal, as the API answers it: 422 dockerfile_unsupported, with the line and the instruction where there is one."""
    return ApiError(422, "dockerfile_unsupported", message if line is None else f"line {line}: {message}", line=line, instruction=instruction)


def _trim(text: str) -> str:
    return text.strip(_SPACE_CHARS)


def parse_dockerfile(dockerfile: str, args: Mapping[str, str] | None = None) -> list[DockerfileStep]:
    """Reads a Dockerfile's steps.

    args are the build's ARG values, used where an ARG of that name is declared, as docker build
    --build-arg is. Raises ApiError dockerfile_unsupported at the first thing the API would refuse, a
    WORKDIR or USER that names a variable among them.
    """
    given = dict(args or {})
    if len(dockerfile.encode("utf-8", "surrogatepass")) > DOCKERFILE_BYTES:
        raise _unsupported(None, None, f"the Dockerfile is over {DOCKERFILE_BYTES // (1024 * 1024)} MB; it is refused")
    instructions = _instructions_of(dockerfile)
    if not instructions:
        raise _unsupported(None, None, "the Dockerfile has no instructions; it starts with FROM agental")

    based = False
    steps: list[DockerfileStep] = []
    env: dict[str, str] = {}
    args_in_scope: dict[str, str | None] = {}
    # The first WORKDIR or USER that names a variable: refused once the whole file is read, as the API refuses it after
    # its parse, since its value would be kept with the build.
    kept_variable: tuple[int, str] | None = None

    def lookup(name: str) -> str | None:
        # ENV wins over an ARG of the same name, then what our base sets, as Docker expands against the base image's ENV.
        if name in env:
            return env[name]
        if args_in_scope.get(name) is not None:
            return args_in_scope[name]
        return _BASE_ENV.get(name)

    for line, text in instructions:
        found = re.fullmatch(f"({_NOT_SPACE}+){_SPACE}*(.*)", text, re.DOTALL)
        assert found is not None
        instruction = found.group(1).upper()
        rest = _trim(found.group(2))

        def refuse(why: str, line: int = line, instruction: str = instruction) -> NoReturn:
            raise _unsupported(line, instruction, why)

        if not based:
            if instruction == "ARG":
                refuse("an ARG before FROM is not supported; move it after FROM agental")
            if instruction != "FROM":
                refuse(f"the first instruction must be FROM agental, FROM agental:<line> or FROM agental:full, not {instruction}")
            _check_base(rest, refuse)
            based = True
            continue
        if instruction != "FROM" and instruction not in _TAKEN and instruction not in _UNSUPPORTED and instruction not in _SKIPPED:
            refuse(f"{instruction} is not a Dockerfile instruction agental knows")
        if instruction in _SKIPPED:
            continue
        if len(steps) == DOCKERFILE_STEPS:
            refuse(f"a Dockerfile has at most {DOCKERFILE_STEPS} steps after FROM; join RUN lines with && to have fewer")
        if instruction in ("RUN", "COPY", "ADD") and _has_heredoc(rest):
            refuse(f"a heredoc (<<) in {instruction} is not supported; put the text in a file in the build's folder and COPY it")
        if instruction in ("WORKDIR", "USER") and "$" in text:
            kept_variable = kept_variable or (line, instruction)

        def word(given_text: str, refuse: Refuse = refuse) -> str:
            expanded = _expand_words(given_text, lookup, False, refuse)
            return expanded[0].value if expanded else ""

        def words(given_text: str, refuse: Refuse = refuse) -> list[_Word]:
            return _expand_words(given_text, lookup, True, refuse)

        if instruction == "FROM":
            refuse("a second FROM is not supported; a Dockerfile builds one image from one FROM agental, with no stages")
        elif instruction == "RUN":
            if re.match(r"--[a-z]", rest):
                refuse("RUN's options (--mount, --network, --security) are not supported yet; remove them")
            _check_command(rest, instruction, refuse)
            steps.append(DockerfileStep(instruction, line))
        elif instruction in ("CMD", "ENTRYPOINT"):
            _check_command(rest, instruction, refuse)
            steps.append(DockerfileStep(instruction, line))
        elif instruction in ("COPY", "ADD"):
            steps.append(DockerfileStep(instruction, line, _copy_sources(rest, instruction, word, words, refuse)))
        elif instruction == "ENV":
            # Every value in one ENV was read with the variables as they were before it, as in Docker.
            for name, value in _env_of(rest, word, words, refuse):
                env[name] = value
            steps.append(DockerfileStep(instruction, line))
        elif instruction == "ARG":
            for name, maybe in _args_of(words(rest), given, refuse):
                args_in_scope[name] = maybe
            steps.append(DockerfileStep(instruction, line))
        elif instruction == "WORKDIR":
            if word(rest) == "":
                refuse("WORKDIR needs a directory")
            steps.append(DockerfileStep(instruction, line))
        elif instruction == "USER":
            if not _USER.fullmatch(_trim(word(rest))):
                refuse("USER needs one user, as name, uid, name:group or uid:gid")
            steps.append(DockerfileStep(instruction, line))
        elif instruction == "EXPOSE":
            _check_ports(words(rest), refuse)
            steps.append(DockerfileStep(instruction, line))
        else:
            refuse(f"{instruction} is not supported; {_UNSUPPORTED[instruction]}")
    if kept_variable is not None:
        line, instruction = kept_variable
        raise _unsupported(line, instruction, f"a {instruction} that names a variable is not built yet, as its value would be kept with the image; write it out")
    return steps


def _instructions_of(dockerfile: str) -> list[tuple[int, str]]:
    """The instructions with the line each starts on.

    Comments and blank lines dropped, a line ending in \\ joined to the next, and parser directives at
    the top read and checked first.
    """
    lines = re.split(r"\r?\n", dockerfile.removeprefix("\ufeff"))
    first = 0
    while first < len(lines):
        directive = re.fullmatch(f"{_SPACE}*#{_SPACE}*([A-Za-z]+){_SPACE}*={_SPACE}*([^\n\r\u2028\u2029]*?){_SPACE}*", lines[first])
        if directive is None:
            break
        if directive.group(1).lower() == "escape" and directive.group(2) != "\\":
            raise _unsupported(first + 1, None, "the escape directive is not supported; agental reads \\ as the escape character, so remove the line")
        first += 1

    instructions: list[tuple[int, str]] = []
    # The instruction being read, its line and its text so far, while it goes on over lines ending in \.
    current_line: int | None = None
    current_text = ""
    for index in range(first, len(lines)):
        raw = lines[index]
        if _trim(raw) == "" or raw.lstrip(_SPACE_CHARS).startswith("#"):
            continue
        piece = raw
        if current_line is None:
            current_line, current_text = index + 1, ""
            piece = raw.lstrip(_SPACE_CHARS)
        continued = re.search(r"\\[ \t]*\Z", piece)
        if continued is not None:
            current_text += piece[: continued.start()]
            continue
        current_text += piece
        instructions.append((current_line, current_text.rstrip(_SPACE_CHARS)))
        current_line = None
    if current_line is not None and _trim(current_text) != "":
        instructions.append((current_line, current_text.rstrip(_SPACE_CHARS)))
    return instructions


def _check_base(rest: str, refuse: Refuse) -> None:
    if re.match(r"--platform\b", rest, re.ASCII | re.IGNORECASE):
        refuse("FROM --platform is not supported; sandboxes are x86-64, so remove it")
    parts = re.split(f"{_SPACE}+", rest)
    if len(parts) > 1 and parts[1].upper() == "AS":
        refuse("FROM ... AS is not supported; a Dockerfile builds one image, with no stages, so remove AS and its name")
    image = parts[0] if len(parts) == 1 else ""
    if image in ("agental", "agental:full") or re.fullmatch(r"agental:[1-9][0-9]*", image):
        return
    refuse(f"FROM {'with no image' if rest == '' else rest} is not supported; an image starts FROM agental, FROM agental:<line> (a number) or FROM agental:full")


def _has_heredoc(rest: str) -> bool:
    return any(re.match(f"[0-9]*<<-?[^<{re.escape(_SPACE_CHARS)}]", part) for part in re.split(f"{_SPACE}+", rest))


def _check_command(rest: str, instruction: str, refuse: Refuse) -> None:
    """A command is JSON form when it is a JSON array of strings, otherwise shell form; either has to say something."""
    argv = _json_argv(rest)
    if argv is not None:
        if not argv and instruction == "RUN":
            refuse("RUN needs a command")
        return
    if rest == "":
        refuse(f"{instruction} needs a command")


def _json_argv(rest: str) -> list[str] | None:
    if not rest.startswith("["):
        return None
    try:
        parsed = json.loads(rest, parse_constant=_no_constant)
    except ValueError:
        return None
    return parsed if isinstance(parsed, list) and all(isinstance(part, str) for part in parsed) else None


def _no_constant(name: str) -> NoReturn:
    # JSON.parse refuses NaN and Infinity, which Python's json reads.
    raise ValueError(name)


def _copy_sources(rest: str, instruction: str, word: Callable[[str], str], words: Callable[[str], list[_Word]], refuse: Refuse) -> list[str]:
    """A COPY's or ADD's sources: paths in the context, normalised, never leaving it, as the build's guest takes them."""
    remaining = rest
    flag = re.match(f"--([A-Za-z-]+)(?:=({_NOT_SPACE}*))?{_SPACE}*", remaining)
    while flag is not None:
        name, value = flag.group(1), flag.group(2)
        remaining = remaining[flag.end() :]
        if name == "chown":
            if not _USER.fullmatch(word(value or "")):
                refuse(f"{instruction} --chown needs user[:group], as name, uid, name:group or uid:gid")
        elif name == "from":
            refuse(f"{instruction} --from is not supported; a Dockerfile has one stage, so copy from the build's folder")
        elif name == "chmod":
            refuse(f"{instruction} --chmod is not supported yet; set the mode with RUN chmod after it")
        else:
            refuse(f"{instruction} --{name} is not supported; remove it")
        flag = re.match(f"--([A-Za-z-]+)(?:=({_NOT_SPACE}*))?{_SPACE}*", remaining)

    argv = _json_argv(remaining)
    paths = words(remaining) if argv is None else [_Word(word(each), each) for each in argv]
    if len(paths) < 2:
        refuse(f"{instruction} needs a source in the build's folder and a destination")
    # A refusal names a source as written, never as expanded, which may hold an ARG's or an ENV's value.
    sources: list[str] = []
    for source, written in paths[:-1]:
        if re.match(r"[a-z][a-z0-9+.-]*://", source, re.ASCII | re.IGNORECASE) or source.startswith("git@"):
            refuse(f"{instruction} of a URL is not supported; download it with RUN curl or RUN git clone")
        if source.startswith("/"):
            refuse(f"{instruction} {written}: a source is a path in the build's folder, not an absolute path")
        normalised = normalize_posix(source)
        if normalised == ".." or normalised.startswith("../"):
            refuse(f"{instruction} {written}: a source cannot leave the build's folder")
        if instruction == "ADD" and _ARCHIVE.search(normalised):
            refuse(
                f"ADD of an archive ({written}) is not supported, since Docker would unpack it and agental does not; COPY it and unpack it with RUN tar or RUN unzip"
            )
        sources.append(normalised)

    destination = paths[-1].value
    into_directory = destination.endswith("/") or re.search(r"(^|/)\.\.?\Z", destination) is not None
    if len(sources) > 1 and not into_directory:
        refuse(f"{instruction} of more than one source needs a destination directory ending in /")
    return sources


def _env_of(rest: str, word: Callable[[str], str], words: Callable[[str], list[_Word]], refuse: Refuse) -> list[tuple[str, str]]:
    first_word = re.match(f"{_NOT_SPACE}*", rest)
    assert first_word is not None
    # Each variable with its name as written, which a refusal names (_name_as_written).
    variables: list[tuple[str, str, str]] = []
    if "=" not in first_word.group(0):
        value = _trim(rest[first_word.end() :])
        if first_word.group(0) == "" or value == "":
            refuse("ENV needs name=value, or a name and a value")
        variables = [(first_word.group(0), word(value), first_word.group(0))]
    else:
        for pair in words(rest):
            equals = pair.value.find("=")
            if equals < 0:
                refuse(f"ENV {pair.written} has no value; write {pair.written}=value")
            variables.append((pair.value[:equals], pair.value[equals + 1 :], _name_as_written(pair)))
    for name, _, written in variables:
        if not _NAME.fullmatch(name):
            refuse(f"ENV {written} is not a name a variable can have: letters, digits and _, not starting with a digit")
    return [(name, value) for name, value, _ in variables]


def _args_of(declarations: list[_Word], given: Mapping[str, str], refuse: Refuse) -> list[tuple[str, str | None]]:
    if not declarations:
        refuse("ARG needs a name")
    found: list[tuple[str, str | None]] = []
    for declaration in declarations:
        equals = declaration.value.find("=")
        name = declaration.value if equals < 0 else declaration.value[:equals]
        if not _NAME.fullmatch(name):
            refuse(f"ARG {_name_as_written(declaration)} is not a name a variable can have: letters, digits and _, not starting with a digit")
        fallback = None if equals < 0 else declaration.value[equals + 1 :]
        found.append((name, given[name] if name in given else fallback))
    return found


def _name_as_written(pair: _Word) -> str:
    """A name=value word's name as the Dockerfile writes it, for a refusal.

    Up to its first = as written, or the whole word when its = came from a variable. Never the expanded
    name, nor the value: either may be an ENV's or an ARG's.
    """
    equals = pair.written.find("=")
    return pair.written if equals < 0 else pair.written[:equals]


def _check_ports(given: list[_Word], refuse: Refuse) -> None:
    if not given:
        refuse("EXPOSE needs a port")
    for value, written in given:
        port = re.fullmatch(r"([0-9]+)(?:/(tcp|udp))?", value, re.ASCII | re.IGNORECASE)
        if port is None:
            refuse(f"EXPOSE {written} is not supported; list each port as a number, with /tcp or /udp")
        if not 1 <= int(port.group(1)) <= 65535:
            refuse(f"EXPOSE {written}: a port is from 1 to 65535")


def _expand_words(given: str, lookup: Callable[[str], str | None], split: bool, refuse: Refuse) -> list[_Word]:
    """Docker's word processing for COPY, ADD, ENV, WORKDIR, USER and EXPOSE.

    '...' is taken as it is; "..." and bare text have $VAR, ${VAR}, ${VAR:-default}, ${VAR-default},
    ${VAR:+alternative} and ${VAR+alternative} replaced, \\ escaping the next character. With split,
    unquoted whitespace separates words; without, the input is one word.
    """
    found: list[_Word] = []
    word = ""
    in_word = False
    # Where the word being read starts in given, so that its written text can be kept beside its value.
    start = 0
    at = 0
    name_at = re.compile(r"[A-Za-z_][A-Za-z0-9_]*", re.ASCII)

    def capped(grown: str) -> str:
        # A word is held to _EXPANDED_MOST as it grows, as the API holds it: a variable that doubles itself line after
        # line would otherwise build strings of a gigabyte in the caller's process before anything is sent. Counted in
        # UTF-16 units, as JavaScript's length counts, once it could be over. An ASCII word (isascii is O(1) in CPython)
        # is counted by its length, so a long word grown by many variables is not encoded again at each one.
        if len(grown) > _EXPANDED_MOST:
            refuse(f"a word expands to more than {_EXPANDED_MOST} characters; no step of a build takes one so long")
        if len(grown) > _EXPANDED_MOST // 2 and not grown.isascii() and len(grown.encode("utf-16-le", "surrogatepass")) // 2 > _EXPANDED_MOST:
            refuse(f"a word expands to more than {_EXPANDED_MOST} characters; no step of a build takes one so long")
        return grown

    def variable() -> str:
        nonlocal at
        at += 1
        if at >= len(given) or given[at] != "{":
            plain = name_at.match(given, at)
            if plain is None:
                return "$"
            at = plain.end()
            return lookup(plain.group(0)) or ""
        at += 1
        braced = name_at.match(given, at)
        if braced is None:
            refuse("a ${...} needs a variable's name")
        name = braced.group(0)
        at = braced.end()
        value = lookup(name)
        if at < len(given) and given[at] == "}":
            at += 1
            return value or ""
        modifier = re.compile(r":-|:\+|-|\+").match(given, at)
        if modifier is None:
            after = given[at] if at < len(given) else ""
            refuse(f"${{{name}{after}...}} is not supported; use ${{{name}}}, ${{{name}:-default}} or ${{{name}:+alternative}}")
        at = modifier.end()
        alternative = until_brace()
        kind = modifier.group(0)
        if kind == ":-":
            return alternative if value is None or value == "" else value
        if kind == "-":
            return alternative if value is None else value
        if kind == ":+":
            return "" if value is None or value == "" else alternative
        return "" if value is None else alternative

    def until_brace() -> str:
        nonlocal at
        text = ""
        while at < len(given) and given[at] != "}":
            if given[at] == "\\" and at + 1 < len(given):
                text += given[at + 1]
                at += 2
            elif given[at] == "$":
                text = capped(text + variable())
            else:
                text += given[at]
                at += 1
        if at >= len(given):
            refuse("a ${ is not closed with }")
        at += 1
        return text

    while at < len(given):
        char = given[at]
        if split and char in _SPACE_CHARS:
            if in_word:
                found.append(_Word(word, given[start:at]))
            word = ""
            in_word = False
            at += 1
            continue
        if not in_word:
            start = at
        in_word = True
        if char == "\\":
            word += given[at + 1] if at + 1 < len(given) else char
            at += 2
        elif char == "'":
            end = given.find("'", at + 1)
            if end < 0:
                refuse("a ' is not closed")
            word += given[at + 1 : end]
            at = end + 1
        elif char == '"':
            at += 1
            while at < len(given) and given[at] != '"':
                if given[at] == "\\" and at + 1 < len(given) and given[at + 1] in '"\\$':
                    word += given[at + 1]
                    at += 2
                elif given[at] == "$":
                    word = capped(word + variable())
                else:
                    word += given[at]
                    at += 1
            if at >= len(given):
                refuse('a " is not closed')
            at += 1
        elif char == "$":
            word = capped(word + variable())
        else:
            word += char
            at += 1
    if in_word:
        found.append(_Word(word, given[start:at]))
    return found


def normalize_posix(text: str) -> str:
    """Node's path.posix.normalize, which the API's parser normalises a source with.

    . parts dropped, a .. taking the part before it (kept at the start of a relative path), one /
    between parts, a trailing / kept, "" and "./" as "." and "./".
    """
    if text == "":
        return "."
    absolute = text.startswith("/")
    trailing = text.endswith("/")
    parts: list[str] = []
    for part in text.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if parts and parts[-1] != "..":
                parts.pop()
            elif not absolute:
                parts.append("..")
            continue
        parts.append(part)
    joined = "/".join(parts)
    if joined == "":
        return "/" if absolute else "./" if trailing else "."
    if trailing:
        joined += "/"
    return f"/{joined}" if absolute else joined
