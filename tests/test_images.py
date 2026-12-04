"""Images from the SDK (docs/images.md), against scripted answers.

The Dockerfile read as the API reads it, the folder packed as the agental command packs it (held to
tests/dockerignore_vectors.json, the same file as the repository's; tests/test_images_parity.py holds
the bytes to the command's where the repository is beside), the upload in parts with their ETags, and
a build followed to its end.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import math
import os
import stat
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from agental import Agental, AgentalError, ApiError, AsyncAgental
from agental._copy_hash import copy_hash
from agental._dockerfile import parse_dockerfile
from agental._image_context import ContextRefused, _is_junction, list_context, pack_context, parse_dockerignore, walk_context

DOCKERIGNORE_VECTORS = json.loads((Path(__file__).parent / "dockerignore_vectors.json").read_text(encoding="utf-8"))


def new_folder(tmp_path: Path) -> Path:
    folder = tmp_path / "context"
    folder.mkdir()
    os.chmod(folder, 0o755)
    return folder


def write(folder: Path, relative: str, content: str | bytes) -> None:
    (folder / relative).parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        (folder / relative).write_bytes(content)
    else:
        (folder / relative).write_text(content, encoding="utf-8")


def packed(context: Any) -> bytes:
    return b"".join(pack_context(context))


# --- The context, by the shared vectors -------------------------------------------------------------------------------


def test_a_folder_walked_under_each_dockerignore_packs_what_buildkit_sends_and_dockers_refusals_are_refused(tmp_path: Path) -> None:
    for at, case in enumerate(DOCKERIGNORE_VECTORS["cases"]):
        if case.get("refused"):
            with pytest.raises(ContextRefused):
                parse_dockerignore(case["dockerignore"])
            continue
        folder = tmp_path / f"case-{at}"
        folder.mkdir()
        for file in case["files"]:
            if file.endswith("/"):
                (folder / file).mkdir(parents=True, exist_ok=True)
            else:
                write(folder, file, "x")
        walked = {entry.path for entry in walk_context(str(folder), parse_dockerignore(case["dockerignore"]), [])}
        sent = {relative for relative, included in case["included"].items() if included}
        assert walked == sent, case["why"]


def test_a_context_leaves_out_dockerignores_matches_and_git_and_packs_to_the_same_bytes_every_time(tmp_path: Path) -> None:
    folder = new_folder(tmp_path)
    long_name = "long-name-" * 12 + ".txt"
    write(folder, "Dockerfile", "FROM agental:full\nCOPY app /app\n")
    write(folder, "app/main.py", "print('hi')\n")
    write(folder, "secret.env", "TOKEN=x\n")
    write(folder, ".dockerignore", "secret.env\n")
    write(folder, ".git/HEAD", "ref: refs/heads/main\n")
    write(folder, long_name, "a path over 100 bytes takes a PAX header\n")
    context = list_context(folder, "Dockerfile")
    assert [entry.path for entry in context.entries] == [".dockerignore", "Dockerfile", "app", "app/main.py", long_name]
    tar = packed(context)
    assert len(tar) % 512 == 0
    assert packed(list_context(folder, "Dockerfile")) == tar, "the same folder, the same tar"
    # The first header is the folder itself, as ./, owned by 0:0, at 2000-01-01, ustar.
    assert tar[0:2] == b"./"
    assert tar[136:147] == format(946_684_800, "o").rjust(11, "0").encode()
    assert tar[257:262] == b"ustar"
    assert f"path={long_name}\n".encode() in tar


def test_a_link_that_leads_out_of_the_folder_is_refused_as_the_build_would_read_something_else_there(tmp_path: Path) -> None:
    folder = new_folder(tmp_path)
    write(folder, "Dockerfile", "FROM agental:full\n")
    os.symlink("../outside", folder / "out")
    with pytest.raises(AgentalError, match="leads out of the folder"):
        list_context(folder, "Dockerfile")


# --- The Dockerfile, as the API reads it ------------------------------------------------------------------------------


def test_a_copys_and_adds_sources_are_normalised_and_their_variables_expanded() -> None:
    steps = parse_dockerfile(
        "\n".join(
            [
                "# syntax=docker/dockerfile:1",
                "FROM agental",
                "LABEL org.example=skipped",
                "ARG APP=web",
                "ARG MODE",
                "ENV CONF=conf",
                "COPY ./src/$APP/ /srv/",
                'COPY --chown=app:app ["${MODE:-dev}.txt", "$CONF/a.ini", "/etc/"]',
                "ADD a/../b \\",
                "    c/./d /x/",
                "RUN echo $PATH",
            ]
        ),
        {"MODE": "prod"},
    )
    assert [(step.instruction, step.line, step.sources) for step in steps if step.sources is not None] == [
        ("COPY", 7, ["src/web/"]),
        ("COPY", 8, ["prod.txt", "conf/a.ini"]),
        ("ADD", 9, ["b", "c/d"]),
    ]


@pytest.mark.parametrize(
    ("dockerfile", "line", "instruction"),
    [
        ("FROM python:3.12\n", 1, "FROM"),
        ("FROM agental:full\nRUN true\nVOLUME /data\n", 3, "VOLUME"),
        ("FROM agental:full\nCOPY --from=build /a /b\n", 2, "COPY"),
        ("FROM agental:full\nADD app.tar.gz /srv/\n", 2, "ADD"),
        ("FROM agental:full\nCOPY ../up /x\n", 2, "COPY"),
        ("FROM agental:full\nARG WHERE\nWORKDIR /x/${WHERE}\nRUN true\n", 3, "WORKDIR"),
    ],
)
def test_what_the_api_would_refuse_is_refused_as_dockerfile_unsupported_with_its_line(dockerfile: str, line: int, instruction: str) -> None:
    with pytest.raises(ApiError) as refused:
        parse_dockerfile(dockerfile)
    assert (refused.value.status, refused.value.code, refused.value.line, refused.value.instruction) == (422, "dockerfile_unsupported", line, instruction)


@pytest.mark.parametrize(
    ("body", "message"),
    [
        ("EXPOSE $SECRET", "line 3: EXPOSE $SECRET is not supported; list each port as a number, with /tcp or /udp"),
        ("COPY $SECRET/../../x /y", "line 3: COPY $SECRET/../../x: a source cannot leave the build's folder"),
        ('ENV "$SECRET"=x', 'line 3: ENV "$SECRET" is not a name a variable can have: letters, digits and _, not starting with a digit'),
    ],
)
def test_a_refusal_names_a_word_as_the_dockerfile_writes_it_never_with_an_args_value_in_it(body: str, message: str) -> None:
    with pytest.raises(ApiError) as refused:
        parse_dockerfile(f"FROM agental\nARG SECRET\n{body}\n", {"SECRET": "s3cret-marker"})
    assert refused.value.message == message


def test_a_variable_that_doubles_itself_is_refused_once_a_word_passes_65536_characters_as_the_api_refuses_it() -> None:
    with pytest.raises(ApiError) as refused:
        parse_dockerfile("FROM agental\nENV A=xxxxxxxx\n" + "ENV A=$A$A\n" * 14)
    # The word is A=$A$A: line 15's is "A=" and 65,536 characters.
    assert (refused.value.line, refused.value.instruction, refused.value.message) == (
        15,
        "ENV",
        "line 15: a word expands to more than 65536 characters; no step of a build takes one so long",
    )
    # A word of 65,536 characters is taken.
    parse_dockerfile("FROM agental\nENV A=xxxxxxxx\n" + "ENV A=$A$A\n" * 12 + "COPY $A$A /y/\n")


# --- The calls, against scripted answers ------------------------------------------------------------------------------

BUCKET = "https://bucket.test/upload/imc_1?X-Amz-Signature=secret-signature"
ARG_VALUE = "an-arg-value-never-said"


def answer(status: int, body: Any = None, **headers: str) -> httpx.Response:
    return httpx.Response(status, json=body, headers=headers) if body is not None else httpx.Response(status, headers=headers)


def refusal(status: int, code: str, **more: Any) -> httpx.Response:
    return answer(status, {"error": {"code": code, "message": f"{code} it is", **more}})


def build_info(**changes: Any) -> dict[str, Any]:
    return {
        "id": "imb_0123456789abcdef",
        "image": "my-app",
        "number": 1,
        "home": "hosted",
        "state": "building",
        "baseLine": "full",
        "baseVersion": "ubuntu-2404-2026.12.01",
        "dockerfileHash": "0" * 64,
        "contextHash": "0" * 64,
        "steps": [],
        "workdir": None,
        "user": None,
        "ports": [],
        "envNames": [],
        "storedBytes": None,
        "askedBy": "account",
        "createdAt": "2026-12-03T00:00:00.000Z",
        "endedAt": None,
        "failure": None,
        **changes,
    }


def log(output: str, start: int, state: str) -> dict[str, Any]:
    return {"output": output, "from": start, "next": start + len(output), "dropped": 0, "state": state}


USED_BY_NOTHING = {"templates": [], "sandboxes": [], "snapshots": [], "snapshotCopies": [], "archives": []}
IMAGE = {"name": "my-app", "createdAt": "", "current": {"hosted": None, "own": None}, "building": None, "storedBytes": 0}


class Stand:
    """The API and the bucket for one build, each request answered by route and kept to be looked at.

    The image is not there, a context is answered in parts of part_bytes, each part's PUT is answered
    with its ETag (or what fail_part says for that try), and the build's log comes in pieces, then ready.
    """

    def __init__(
        self,
        part_bytes: int = 4096,
        fail_part: Callable[[int, int], httpx.Response | Exception | None] | None = None,
        image: httpx.Response | None = None,
        started: httpx.Response | None = None,
    ) -> None:
        self.part_bytes = part_bytes
        self.fail_part = fail_part
        self.image = image
        self.started = started
        self.sent: list[httpx.Request] = []
        self.parts: dict[int, bytes] = {}
        self.tries: dict[int, int] = {}
        self.logs = [log("--> step 1 of 3: ARG, line 2\n", 0, "building"), log("built\n", 29, "building"), log("done\n", 35, "ready"), log("", 40, "ready")]
        self.declared = 0

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.sent.append(request)
        if request.url.host == "bucket.test":
            number = int(request.url.params["partNumber"])
            self.tries[number] = self.tries.get(number, 0) + 1
            failed = self.fail_part(number, self.tries[number]) if self.fail_part else None
            if isinstance(failed, Exception):
                raise failed
            if failed is not None:
                return failed
            self.parts[number] = request.content
            return answer(200, None, etag=f'"etag-{number}"')
        route = f"{request.method} {request.url.path}"
        if route == "GET /v1/images/my-app":
            return self.image or refusal(404, "image_not_found")
        if route == "POST /v1/images":
            return answer(201, IMAGE)
        if route == "POST /v1/images/my-app/contexts":
            self.declared = json.loads(request.content)["bytes"]
            count = math.ceil(self.declared / self.part_bytes)
            parts = [
                {"number": at + 1, "bytes": min(self.part_bytes, self.declared - at * self.part_bytes), "url": f"{BUCKET}&partNumber={at + 1}"} for at in range(count)
            ]
            context = {"id": "imc_1", "image": "my-app", "bytes": self.declared, "state": "uploading", "createdAt": "", "expiresAt": ""}
            return answer(201, {"context": context, "parts": parts})
        if route == "POST /v1/images/my-app/contexts/imc_1/complete":
            return answer(200, {"id": "imc_1", "image": "my-app", "bytes": self.declared, "state": "waiting", "createdAt": "", "expiresAt": ""})
        if route == "POST /v1/images/my-app/builds":
            return self.started or answer(202, build_info())
        if route == "DELETE /v1/images/my-app/contexts/imc_1":
            return answer(200, {"id": "imc_1", "image": "my-app", "bytes": self.declared, "state": "dropped", "createdAt": "", "expiresAt": ""})
        if route == "GET /v1/images/my-app/builds/1/log":
            return answer(200, self.logs.pop(0) if self.logs else log("", 40, "ready"))
        if route == "GET /v1/images/my-app/builds/1":
            return answer(200, {"number": 1, "builds": [build_info(state="ready", storedBytes=123, endedAt="2026-12-03T00:05:00.000Z")]})
        raise AssertionError(f"nothing stands for {route}")

    def client(self, http: httpx.Client | None = None) -> Agental:
        agental = Agental("key_test", base_url="https://api.test/", retry_delay=0, poll_interval=0, http_client=http or httpx.Client(transport=httpx.MockTransport(self)))
        # The bucket is reached through a transport of the upload's own, never the client: this stands in for it.
        agental._http.bucket_transport = httpx.MockTransport(self)
        return agental

    def api(self) -> list[str]:
        return [f"{one.method} {one.url.path}" for one in self.sent if one.url.host == "api.test"]

    def body(self, route: str) -> Any:
        return json.loads(next(one for one in self.sent if f"{one.method} {one.url.path}" == route).content)


def build_folder(tmp_path: Path) -> Path:
    folder = new_folder(tmp_path)
    write(folder, "Dockerfile", 'FROM agental:full\nARG TOKEN\nCOPY app /app\nRUN echo built\nCOPY ["conf", "/etc/app/"]\n')
    write(folder, "app/server.js", f"console.log({json.dumps('x' * 3000)})\n")
    write(folder, "conf/app.ini", "port=8080\n")
    write(folder, "secret.env", "TOKEN=kept-out\n")
    write(folder, ".dockerignore", "secret.env\n")
    return folder


def test_build_makes_the_image_uploads_the_packed_folder_in_its_parts_with_their_etags_and_starts_it_with_a_copy_hash_per_copy(tmp_path: Path) -> None:
    folder = build_folder(tmp_path)
    stand = Stand(part_bytes=4096)
    build = stand.client().images.build("my-app", folder, args={"TOKEN": ARG_VALUE})
    assert (build.number, build.state) == (1, "building")

    assert stand.api() == [
        "GET /v1/images/my-app",
        "POST /v1/images",
        "POST /v1/images/my-app/contexts",
        "POST /v1/images/my-app/contexts/imc_1/complete",
        "POST /v1/images/my-app/builds",
    ]
    # Each part went to its own address at its exact size, with nothing of the key.
    puts = [one for one in stand.sent if one.url.host == "bucket.test"]
    assert len(puts) >= 3, "a context of more than one part"
    for put in puts:
        assert put.method == "PUT"
        assert "authorization" not in put.headers
    uploaded = b"".join(stand.parts[number] for number in sorted(stand.parts))
    context = list_context(folder, "Dockerfile")
    assert uploaded == packed(context)
    assert stand.body("POST /v1/images/my-app/contexts") == {"bytes": len(uploaded)}
    assert stand.body("POST /v1/images/my-app/contexts/imc_1/complete") == {"etags": [f'"etag-{at + 1}"' for at in range(len(puts))]}

    started = stand.body("POST /v1/images/my-app/builds")
    assert started["contextId"] == "imc_1"
    assert started["contextHash"] == hashlib.sha256(uploaded).hexdigest()
    assert started["dockerfile"] == (folder / "Dockerfile").read_text(encoding="utf-8")
    assert "dockerfilePath" not in started
    assert started["args"] == {"TOKEN": ARG_VALUE}
    assert started["copyHashes"] == [copy_hash(context, ["app"]), copy_hash(context, ["conf"])]
    assert all(isinstance(each, str) and len(each) == 64 for each in started["copyHashes"])


def test_another_dockerfile_is_sent_with_its_path_in_the_folder(tmp_path: Path) -> None:
    folder = build_folder(tmp_path)
    write(folder, "docker/web.Dockerfile", "FROM agental:full\nRUN echo built\n")
    stand = Stand()
    stand.client().images.build("my-app", folder, dockerfile=folder / "docker" / "web.Dockerfile")
    started = stand.body("POST /v1/images/my-app/builds")
    assert started["dockerfilePath"] == "docker/web.Dockerfile"
    assert started["copyHashes"] == []
    assert "args" not in started


def test_a_dockerfile_that_starts_with_a_byte_order_mark_is_sent_with_it_as_the_file_in_the_context_holds_it(tmp_path: Path) -> None:
    folder = build_folder(tmp_path)
    write(folder, "Dockerfile", b"\xef\xbb\xbfFROM agental:full\nRUN echo built\n")
    stand = Stand()
    stand.client().images.build("my-app", folder)
    started = stand.body("POST /v1/images/my-app/builds")
    assert started["dockerfile"] == "\ufeffFROM agental:full\nRUN echo built\n"
    assert started["dockerfile"].encode() == (folder / "Dockerfile").read_bytes()


def test_a_part_the_bucket_fails_with_a_5xx_or_a_lost_connection_is_sent_again_and_one_it_refuses_fails_without_its_address(tmp_path: Path) -> None:
    folder = build_folder(tmp_path)
    flaky = Stand(fail_part=lambda number, tries: answer(503) if number == 2 and tries == 1 else httpx.ConnectError("reset", request=None) if number == 3 and tries < 3 else None)
    flaky.client().images.build("my-app", folder)
    assert (flaky.tries[2], flaky.tries[3]) == (2, 3)

    refused = Stand(fail_part=lambda number, tries: answer(403) if number == 1 else None)
    with pytest.raises(AgentalError) as failed:
        refused.client().images.build("my-app", folder, args={"TOKEN": ARG_VALUE})
    assert type(failed.value) is AgentalError
    assert "refused part 1 of" in str(failed.value) and "with HTTP 403" in str(failed.value)
    for secret in ("secret-signature", "bucket.test", ARG_VALUE):
        assert secret not in str(failed.value)
    assert not any(one.url.path.endswith("/builds") for one in refused.sent), "no build was started"


def test_a_part_that_cannot_be_sent_three_times_fails_naming_the_kind_of_failure_alone(tmp_path: Path) -> None:
    folder = build_folder(tmp_path)
    lost = Stand(fail_part=lambda number, tries: httpx.ConnectError(f"could not reach {BUCKET}", request=None) if number == 1 else None)
    with pytest.raises(AgentalError) as failed:
        lost.client().images.build("my-app", folder)
    assert str(failed.value).startswith("Part 1 of ") and "(ConnectError)" in str(failed.value)
    assert "secret-signature" not in str(failed.value)
    assert failed.value.__cause__ is None and failed.value.__context__ is None, "nothing that holds the request or its address"
    assert lost.tries[1] == 3


def test_parts_go_to_the_bucket_with_nothing_of_the_callers_client_and_no_part_address_is_logged(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    folder = build_folder(tmp_path)
    stand = Stand()
    hooked: list[str] = []
    caller = httpx.Client(
        transport=httpx.MockTransport(stand),
        headers={"X-Caller": "the caller's own"},
        auth=("someone", "their-password"),
        event_hooks={"request": [lambda request: hooked.append(str(request.url))]},
    )
    stand.client(caller).images.build("my-app", folder)
    puts = [one for one in stand.sent if one.url.host == "bucket.test"]
    assert len(puts) >= 3
    for put in puts:
        assert "x-caller" not in put.headers and "authorization" not in put.headers
    assert not any("bucket.test" in url for url in hooked), "the caller's event hooks never see a part"
    assert "httpx" in {record.name for record in caplog.records}, "httpx's log was captured"
    assert "secret-signature" not in caplog.text and "bucket.test" not in caplog.text


def test_a_windows_junction_is_taken_for_a_link_to_an_absolute_path_and_refused_and_nothing_else_is() -> None:
    junction = SimpleNamespace(st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT | stat.FILE_ATTRIBUTE_DIRECTORY, st_reparse_tag=0xA0000003)
    other_reparse_point = SimpleNamespace(st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT, st_reparse_tag=0x9000001A)
    assert _is_junction(junction)  # type: ignore[arg-type]
    assert not _is_junction(other_reparse_point)  # type: ignore[arg-type]
    assert not _is_junction(os.lstat("."))


def test_a_build_refused_after_its_context_was_uploaded_drops_the_context_and_the_refusal_is_what_is_raised(tmp_path: Path) -> None:
    stand = Stand(started=refusal(402, "billing_required"))
    with pytest.raises(ApiError) as refused:
        stand.client().images.build("my-app", build_folder(tmp_path))
    assert refused.value.code == "billing_required"
    assert stand.api()[-2:] == ["POST /v1/images/my-app/builds", "DELETE /v1/images/my-app/contexts/imc_1"]


def test_a_part_the_bucket_refuses_drops_the_context_and_a_build_that_starts_drops_nothing(tmp_path: Path) -> None:
    refused = Stand(fail_part=lambda number, tries: answer(403, None) if number == 1 else None)
    with pytest.raises(AgentalError):
        refused.client().images.build("my-app", build_folder(tmp_path))
    assert "POST /v1/images/my-app/builds" not in refused.api()
    assert refused.api()[-1] == "DELETE /v1/images/my-app/contexts/imc_1"

    again = tmp_path / "again"
    again.mkdir()
    started = Stand()
    started.client().images.build("my-app", build_folder(again))
    assert not any(one.method == "DELETE" for one in started.sent)


def test_a_build_under_way_or_a_dockerfile_the_api_would_refuse_is_refused_before_anything_is_uploaded(tmp_path: Path) -> None:
    folder = build_folder(tmp_path)
    busy = Stand(image=answer(200, {**IMAGE, "building": 3, "builds": [], "usedBy": USED_BY_NOTHING}))
    with pytest.raises(ApiError) as under_way:
        busy.client().images.build("my-app", folder)
    assert under_way.value.code == "build_under_way" and "Build 3 of my-app" in under_way.value.message
    assert busy.api() == ["GET /v1/images/my-app"]

    write(folder, "Dockerfile", "FROM agental:full\nHEALTHCHECK CMD true\n")
    refused = Stand()
    with pytest.raises(ApiError) as unsupported:
        refused.client().images.build("my-app", folder)
    assert (unsupported.value.code, unsupported.value.line) == ("dockerfile_unsupported", 2)
    assert refused.sent == []


def test_a_folder_with_no_dockerfile_or_an_arg_with_a_name_docker_refuses_is_refused_before_anything_is_sent(tmp_path: Path) -> None:
    stand = Stand()
    with pytest.raises(AgentalError, match="There is no Dockerfile at"):
        stand.client().images.build("my-app", new_folder(tmp_path))
    with pytest.raises(AgentalError, match="An ARG's name"):
        stand.client().images.build("my-app", tmp_path, args={"1BAD": "x"})
    with pytest.raises(AgentalError, match="The ARG TOKEN's value is a str, not a int") as not_text:
        stand.client().images.build("my-app", tmp_path, args={"TOKEN": 123456789})  # type: ignore[dict-item]
    assert "123456789" not in str(not_text.value)
    assert stand.sent == []


def test_follow_hands_out_the_log_until_the_build_ends_reads_once_more_after_it_ends_and_then_reads_the_build(tmp_path: Path) -> None:
    folder = build_folder(tmp_path)
    stand = Stand(part_bytes=1 << 20)
    build = stand.client().images.build("my-app", folder)
    assert list(build.follow()) == ["--> step 1 of 3: ARG, line 2\n", "built\n", "done\n"]
    assert build.state == "ready"
    assert build.info.stored_bytes == 123
    reads = [dict(one.url.params) for one in stand.sent if one.url.path.endswith("/log")]
    assert reads == [{"home": "hosted", "from": str(start)} for start in (0, 29, 35, 40)]


def test_the_client_that_awaits_builds_and_follows_the_same(tmp_path: Path) -> None:
    folder = build_folder(tmp_path)
    stand = Stand()

    async def run() -> tuple[list[str], str]:
        transport = httpx.MockTransport(stand)
        async with httpx.AsyncClient(transport=transport) as http:
            agental = AsyncAgental("key_test", base_url="https://api.test/", retry_delay=0, poll_interval=0, http_client=http)
            agental._http.bucket_transport = transport
            build = await agental.images.build("my-app", folder)
            pieces = [text async for text in build.follow()]
            return pieces, build.state

    pieces, state = asyncio.run(run())
    assert pieces == ["--> step 1 of 3: ARG, line 2\n", "built\n", "done\n"]
    assert state == "ready"
    assert b"".join(stand.parts[number] for number in sorted(stand.parts)) == packed(list_context(folder, "Dockerfile"))


def scripted(answers: Callable[[httpx.Request], httpx.Response]) -> tuple[Agental, list[httpx.Request]]:
    sent: list[httpx.Request] = []

    def handle(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return answers(request)

    return Agental("key_test", base_url="https://api.test/", retry_delay=0, poll_interval=0, http_client=httpx.Client(transport=httpx.MockTransport(handle))), sent


def test_wait_answers_the_build_as_it_ended_a_failed_one_too_and_hands_out_its_log_where_asked() -> None:
    reads = 0

    def answers(request: httpx.Request) -> httpx.Response:
        nonlocal reads
        reads += 1
        state = "building" if reads < 3 else "failed"
        failure = {"code": "step_failed", "message": "A step failed.", "line": 4} if state == "failed" else None
        return answer(200, {"number": 2, "builds": [build_info(number=2, state=state, failure=failure)]})

    agental, _ = scripted(answers)
    build = agental.images.get_build("my-app", 2)
    assert build.wait().state == "failed"
    assert build.info.failure is not None and (build.info.failure.code, build.info.failure.line) == ("step_failed", 4)
    assert reads == 3

    pieces = [log("one\n", 0, "building"), log("two\n", 4, "failed"), log("", 8, "failed")]
    agental, _ = scripted(
        lambda request: answer(200, pieces.pop(0))
        if request.url.path.endswith("/log")
        else answer(200, {"number": 2, "builds": [build_info(number=2, state="failed")]})
    )
    printed: list[str] = []
    assert agental.images.get_build("my-app", 2).wait(on_output=printed.append).state == "failed"
    assert printed == ["one\n", "two\n"]


def test_cancel_and_delete_send_the_builds_home_and_answer_it_as_it_is_after_and_a_refusal_says_what_holds_it() -> None:
    def answers(request: httpx.Request) -> httpx.Response:
        route = f"{request.method} {request.url.path}"
        home = request.url.params.get("home")
        if route == "GET /v1/images/my-app/builds/4":
            return answer(200, {"number": 4, "builds": [build_info(number=4, home="own"), build_info(number=4)]})
        if route == "POST /v1/images/my-app/builds/4/cancel" and home == "hosted":
            return answer(200, build_info(number=4, state="failed", failure={"code": "cancelled", "message": "The build was cancelled.", "line": None}))
        if route == "DELETE /v1/images/my-app/builds/4" and home == "hosted":
            used_by = {**USED_BY_NOTHING, "templates": [{"id": "tpl_1", "name": "web"}], "archives": [{"sandboxId": "sbx_1"}]}
            return refusal(409, "image_in_use", usedBy=used_by)
        raise AssertionError(f"nothing stands for {route}")

    agental, sent = scripted(answers)
    build = agental.images.get_build("my-app", 4)
    assert build.info.home == "hosted"
    build.cancel()
    assert build.state == "failed"
    assert build.info.failure is not None and build.info.failure.code == "cancelled"
    with pytest.raises(ApiError) as in_use:
        build.delete()
    assert in_use.value.code == "image_in_use"
    assert in_use.value.used_by is not None
    assert in_use.value.used_by.templates[0].name == "web" and in_use.value.used_by.archives[0].sandbox_id == "sbx_1"
    assert len(sent) == 3

    hosted_only, _ = scripted(lambda request: answer(200, {"number": 4, "builds": [build_info(number=4)]}))
    with pytest.raises(ApiError, match="no own build 4") as missing:
        hosted_only.images.get_build("my-app", 4, home="own")
    assert missing.value.code == "not_found"
    with pytest.raises(AgentalError, match="whole number from 1"):
        agental.images.get_build("my-app", 0)


def test_images_are_listed_read_made_and_deleted_by_name_and_every_build_of_one_is_listed() -> None:
    image = {**IMAGE, "name": "my app", "current": {"hosted": {"number": 2, "baseLine": "full", "baseVersion": "v", "workdir": "/app", "user": None, "ports": [80], "envNames": ["A"], "storedBytes": 9, "endedAt": ""}, "own": None}}

    def answers(request: httpx.Request) -> httpx.Response:
        route = f"{request.method} {request.url.raw_path.decode()}"
        if route == "GET /v1/images":
            return answer(200, {"images": [image]})
        if route == "GET /v1/images/my%20app":
            return answer(200, {**image, "builds": [{"number": 2, "home": "hosted", "state": "ready", "createdAt": "", "endedAt": ""}], "usedBy": USED_BY_NOTHING})
        if route == "POST /v1/images":
            return answer(201, image)
        if route == "DELETE /v1/images/my%20app":
            return answer(204)
        if route == "GET /v1/images/my%20app/builds":
            return answer(200, {"builds": [build_info(number=2, state="ready"), build_info(number=1, state="failed")]})
        raise AssertionError(f"nothing stands for {route}")

    agental, sent = scripted(answers)
    listed = agental.images.list()
    assert listed[0].name == "my app" and listed[0].current.hosted is not None and listed[0].current.hosted.ports == [80]
    detail = agental.images.get("my app")
    assert detail.builds[0].state == "ready" and detail.used_by.templates == []
    agental.images.create("my app")
    assert agental.images.delete("my app") is None
    assert [build.number for build in agental.images.builds("my app")] == [2, 1]
    assert json.loads(sent[2].content) == {"name": "my app"}
    assert [one.method for one in sent] == ["GET", "GET", "POST", "DELETE", "GET"]


def test_a_sandbox_and_a_templates_start_name_an_image_as_the_api_takes_it() -> None:
    sandbox = {"id": "sbx_0123456789abcdef", "name": "agent-1", "status": "running"}
    start = {"size": "small", "snapshotId": None, "image": "my-app@3", "ttlSeconds": None, "region": None, "spot": None}
    template = {
        "id": "tpl_1",
        "name": "web",
        "default": False,
        "start": start,
        "variables": [],
        "hidden": [],
        "files": [],
        "network": {"outbound": "open", "allow": []},
        "revision": 1,
        "sandboxes": 0,
        "createdAt": "",
        "updatedAt": "",
    }

    def answers(request: httpx.Request) -> httpx.Response:
        route = f"{request.method} {request.url.path}"
        if route == "POST /v1/sandboxes":
            return answer(201, sandbox)
        if route == "GET /v1/templates/tpl_1":
            return answer(200, template)
        if route == "PUT /v1/templates/tpl_1/start":
            return answer(200, start)
        raise AssertionError(f"nothing stands for {route}")

    agental, sent = scripted(answers)
    agental.sandboxes.create(image="my-app")
    agental.sandboxes.create(image=None)
    agental.sandboxes.create()
    assert agental.templates.get("tpl_1").set_start("small", image="my-app@3").image == "my-app@3"
    assert json.loads(sent[0].content)["image"] == "my-app"
    assert json.loads(sent[1].content)["image"] is None
    assert "image" not in json.loads(sent[2].content)
    assert json.loads(sent[4].content) == {"size": "small", "image": "my-app@3"}
