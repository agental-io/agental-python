"""The SDK's packer, copy hash and Dockerfile reader against the agental command's own, where the API's repository is beside.

images.build() ports the command's src/image-context.ts, src/copy-hash.ts and src/dockerfile.ts,
since a published package cannot import the repository's code. These run the command's with tsx over
the same folder and the same Dockerfiles, and hold the port to them: the same list, the same tar
bytes, the same hashes, and the same refusals with the same line and words, so that a build the SDK
starts is checked by the guest as the command's is. Elsewhere, as in the SDK's public repository,
they are passed over: test_images.py and test_copy_hash.py hold the port to the shared vectors there.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest

from agental import ApiError
from agental._copy_hash import copy_hash
from agental._dockerfile import parse_dockerfile
from agental._image_context import list_context, pack_context

from test_copy_hash import VECTORS, make_folder

REPOSITORY = Path(__file__).resolve().parent.parent.parent.parent
TSX = REPOSITORY / "node_modules" / ".bin" / "tsx"

pytestmark = pytest.mark.skipif(not (REPOSITORY / "src" / "image-context.ts").exists() or not TSX.exists(), reason="the API's repository is not beside the SDK here")

#: Runs the command's code over what the test hands it, and answers what each gives.
COMMAND = """
import { readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const [repository, input, output, tarPath] = process.argv.slice(2);
const from = (file) => import(pathToFileURL(`${repository}/src/${file}`).href);
const { listContext, packContext } = await from("image-context.ts");
const { copyHash } = await from("copy-hash.ts");
const { DockerfileUnsupported, parseDockerfile, refuseKeptVariables } = await from("dockerfile.ts");

const asked = JSON.parse(readFileSync(input, "utf8"));
const context = await listContext(asked.folder, "Dockerfile");
const chunks = [];
const tar = await packContext(context, (chunk) => { chunks.push(Buffer.from(chunk)); });
writeFileSync(tarPath, Buffer.concat(chunks));
const hashes = [];
for (const sources of asked.sources) hashes.push(await copyHash(context, sources));
const dockerfiles = asked.dockerfiles.map((dockerfile) => {
  try {
    const parsed = parseDockerfile(dockerfile, asked.args);
    refuseKeptVariables(parsed);
    return { sources: parsed.steps.flatMap((step) => (step.instruction === "COPY" || step.instruction === "ADD" ? [step.sources] : [])) };
  } catch (error) {
    if (!(error instanceof DockerfileUnsupported)) throw error;
    return { refused: { line: error.line, instruction: error.instruction, message: error.message } };
  }
});
writeFileSync(output, JSON.stringify({ context, tar, hashes, dockerfiles }));
"""

SOURCES = [["."], ["app"], ["app/"], ["*.txt"], ["app/*.py", "tool"], ["shared"], ["notes.txt"], ["?/b.txt"], ["missing.txt"], ["app/.*"], ["deep"], ["café.txt"]]

DOCKERFILES = [
    "FROM agental\nCOPY . /app\n",
    "FROM agental:full\nCOPY app/ /srv/\nCOPY ./a.txt ./b.txt /x/\n",
    '# syntax=docker/dockerfile:1\nFROM agental:3\nARG APP=web\nARG MODE\nENV CONF=conf\nCOPY ./src/$APP/ /srv/\nCOPY --chown=app:app ["${MODE:-dev}.txt", "$CONF/a.ini", "/etc/"]\n',
    "FROM agental\nENV DIR=lib PATH=/opt/bin:$PATH\nCOPY ${DIR}/ 'quoted name' \"$DIR\"/x /opt/\n",
    "FROM agental\nADD a/../b \\\n    c/./d /x/\nRUN echo hi \\\n  # a comment inside\n  && true\n",
    "FROM agental\nCOPY ${UNSET:+alt}x ${UNSET-dflt} /y/\n",
    'FROM agental\nLABEL a=b\nMAINTAINER me\nCOPY *.txt ?/b.txt /z/\nEXPOSE 80 53/udp\nCMD ["node", "server.js"]\n',
    "\ufeffFROM agental\nWORKDIR /app\nUSER app:app\nCOPY . .\n",
    "FROM agental\r\ncopy a /b\r\n\t# an indented comment\r\nEXPOSE 80/TCP\r\n",
    "FROM agental\nCOPY a\u00a0b c\u2003d /x/\nENV A=1 B=x\nCOPY $B/y ${A:-z} /w/\n",
    'FROM agental\nCOPY ["a", "b"] /c/\nRUN ["sh", "-c", "true"]\nENTRYPOINT [NaN]\n',
    # Refused, each as the API refuses it.
    "",
    "# only a comment\n",
    "FROM python:3.12\n",
    "ARG X\nFROM agental\n",
    "FROM agental AS build\n",
    "FROM --platform=linux/amd64 agental\n",
    "FROM agental\nFROM agental\n",
    "FROM agental\nVOLUME /data\n",
    "FROM agental\nHEALTHCHECK CMD true\n",
    "FROM agental\nFOO bar\n",
    "FROM agental\nRUN --mount=type=cache,target=/x true\n",
    "FROM agental\nRUN\n",
    "FROM agental\nRUN []\n",
    "FROM agental\nCOPY <<EOF /x\nhi\nEOF\n",
    "FROM agental\nCOPY --from=build /a /b\n",
    "FROM agental\nCOPY --chmod=755 a /b\n",
    "FROM agental\nCOPY --chown=a:b:c a /b\n",
    "FROM agental\nCOPY a b c\n",
    "FROM agental\nCOPY https://example.com/x /y\n",
    "FROM agental\nCOPY /etc/passwd /y\n",
    "FROM agental\nCOPY ../up /y\n",
    "FROM agental\nADD app.tar.gz /y/\n",
    "FROM agental\nCOPY onlyone\n",
    "FROM agental\nENV\n",
    "FROM agental\nENV 1BAD=x\n",
    "FROM agental\nENV NOVALUE\n",
    "FROM agental\nARG\n",
    "FROM agental\nEXPOSE http\n",
    "FROM agental\nEXPOSE 70000\n",
    "FROM agental\nUSER a b\n",
    'FROM agental\nWORKDIR ""\n',
    "FROM agental\nCOPY ${X?err} /y\n",
    "FROM agental\nCOPY ${X /y\n",
    "FROM agental\nCOPY ${} /y\n",
    "FROM agental\nCOPY 'open /y\n",
    'FROM agental\nCOPY "open /y\n',
    "FROM agental\nARG WHERE\nWORKDIR /x/${WHERE}\nRUN true\n",
    "FROM agental\nUSER $WHO\nVOLUME /x\n",
    "# escape=`\nFROM agental\n",
    "FROM agental\n" + "RUN true\n" * 1001,
    # Refused naming the word as written, never with the value SECRET is given (#2374).
    "FROM agental\nARG SECRET\nEXPOSE $SECRET\n",
    "FROM agental\nARG SECRET\nCOPY /$SECRET /y\n",
    "FROM agental\nARG SECRET\nCOPY $SECRET/../../x /y\n",
    'FROM agental\nARG SECRET\nCOPY ["../${SECRET}", "/y"]\n',
    "FROM agental\nARG SECRET\nADD $SECRET.tar.gz /y/\n",
    "FROM agental\nARG SECRET\nENV A=b ${SECRET}\n",
    'FROM agental\nARG SECRET\nENV "$SECRET"=x\n',
    "FROM agental\nENV SECRET=s3cret-marker\nARG ${SECRET}=x\n",
    # A variable that doubles itself, refused once a word passes 65,536 characters (#2394).
    "FROM agental\nENV A=xxxxxxxx\n" + "ENV A=$A$A\n" * 14,
    "FROM agental\nENV A=xxxxxxxx\n" + 'ENV A="${A}${A:-}"\n' * 13 + 'COPY "${B:-$A$A}" /y\n',
    # Over the cap in JavaScript's length, which counts a character outside the BMP twice, and not in code points.
    "FROM agental\nENV A=\U0001f600\U0001f600\U0001f600\U0001f600\n" + "ENV A=$A$A\n" * 14,
]

ARGS = {"MODE": "prod", "WHERE": "here", "SECRET": "s3cret-marker"}


def command_answers(tmp_path: Path, folder: Path) -> dict[str, Any]:
    script = tmp_path / "command.mts"
    script.write_text(COMMAND)
    asked = tmp_path / "asked.json"
    asked.write_text(json.dumps({"folder": str(folder), "sources": SOURCES, "dockerfiles": DOCKERFILES, "args": ARGS}))
    answered = tmp_path / "answered.json"
    subprocess.run([str(TSX), str(script), str(REPOSITORY), str(asked), str(answered), str(tmp_path / "command.tar")], check=True, cwd=REPOSITORY, timeout=120)
    found: dict[str, Any] = json.loads(answered.read_text())
    return found


def test_the_dockerignore_vectors_are_the_same_file_here_and_in_the_repository() -> None:
    here = (Path(__file__).parent / "dockerignore_vectors.json").read_text(encoding="utf-8")
    assert here == (REPOSITORY / "test" / "dockerignore-vectors.json").read_text(encoding="utf-8")


def test_the_sdk_packs_a_folder_to_the_commands_bytes_hashes_its_sources_to_the_commands_and_reads_dockerfiles_as_the_api(tmp_path: Path) -> None:
    folder = make_folder(tmp_path / "context", [entry for entry in VECTORS["entries"] if entry["path"] not in ("out", "abs")])
    (folder / ".dockerignore").write_text("app/*.py\n!app/main.py\n*.log\n")
    (folder / "build.log").write_text("left out\n")
    (folder / ".git").mkdir()
    (folder / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    (folder / ("a-long-name-" * 10 + ".txt")).write_text("over 100 bytes of path\n")
    deep = folder / "deep" / ("nested-folder-" * 5) / ("and-a-file-" * 4)
    deep.parent.mkdir(parents=True)
    deep.write_bytes(bytes(range(256)) * 3)
    # A link whose target is over 100 bytes, and stays in the folder: a linkpath PAX record.
    os.symlink("./" * 50 + "notes.txt", folder / "deep" / "far-link")

    command = command_answers(tmp_path, folder)

    context = list_context(folder, "Dockerfile")
    assert command["context"]["dockerfile"] == context.dockerfile
    assert command["context"]["rootMode"] == context.root_mode
    listed = [{key: value for key, value in vars(entry).items() if value is not None} for entry in context.entries]
    assert listed == command["context"]["entries"]

    tar = b"".join(pack_context(context))
    assert tar == (tmp_path / "command.tar").read_bytes(), "the same tar, byte for byte"
    assert len(tar) == command["tar"]["bytes"]

    assert [copy_hash(context, sources) for sources in SOURCES] == command["hashes"]

    for dockerfile, expected in zip(DOCKERFILES, command["dockerfiles"]):
        found: dict[str, Any]
        try:
            found = {"sources": [step.sources for step in parse_dockerfile(dockerfile, ARGS) if step.sources is not None]}
        except ApiError as error:
            assert error.code == "dockerfile_unsupported", dockerfile
            found = {"refused": {"line": error.line, "instruction": error.instruction, "message": error.message}}
        assert found == expected, repr(dockerfile[:200])
