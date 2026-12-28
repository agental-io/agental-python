"""The client against answers that are scripted: what it sends, and what it does about what comes back."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
import pytest

from agental import (
    AccountSecrets,
    Subscriptions,
    Tailnet,
    Tailscale,
    BURST_REFUSALS,
    Agental,
    AgentalConnectionError,
    AgentalError,
    AgentalTimeoutError,
    ApiError,
    Egress,
    AsyncAgental,
    Bucket,
    ExecEvent,
    HiddenVariable,
    JobEvent,
    JobInput,
    JobRunTrigger,
    PlainVariable,
    ProxyError,
    SendEmailAttachment,
    TemplateBucket,
    TemplateBucketInput,
    verify_webhook,
)
from agental import GuildWait, Spot
from agental import __version__ as agental_version
from agental import models
from agental.models import json_of

ID = "sbx_0123456789abcdef"
# A made-up secret, never a real one, to look for where it must not be.
SHOWN_ONCE_SECRET = "ag_synthetic_secret_that_must_not_print"


def sandbox(**changes: Any) -> dict[str, Any]:
    return {
        "id": ID,
        "name": "agent-1",
        "region": "main",
        "size": "small",
        "status": "running",
        "hostId": None,
        "vmIsolation": True,
        "resources": {"vcpu": 1, "memoryMb": 2048, "diskGb": 10},
        "error": None,
        "createdAt": "2026-10-13T00:00:00.000Z",
        "updatedAt": "2026-10-13T00:00:00.000Z",
        "stoppedAt": None,
        "ttlSeconds": None,
        "autoStopAt": None,
        "subdomain": None,
        "shared": False,
        "templateId": "tpl_0000000000000001",
        "organizationId": "org_local",
        "createdBy": None,
        "archived": False,
        "archivedAt": None,
        "migratedAt": None,
        "network": {"outbound": "open", "allow": []},
        # The API may say more than this SDK knows of.
        "somethingNew": True,
        **changes,
    }


def answer(status: int, body: Any = None, **headers: str) -> httpx.Response:
    return httpx.Response(status, json=body, headers=headers) if body is not None else httpx.Response(status, headers=headers)


def refusal(status: int, code: str) -> httpx.Response:
    return answer(status, {"error": {"code": code, "message": f"{code} it is"}})


class Script:
    """Answers requests in turn with what it was given, and keeps them to be looked at."""

    def __init__(self, *answers: httpx.Response | Exception) -> None:
        self.answers = list(answers)
        self.sent: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.sent.append(request)
        if not self.answers:
            raise AssertionError(f"nothing was scripted for request {len(self.sent)}")
        next_answer = self.answers.pop(0)
        if isinstance(next_answer, Exception):
            raise next_answer
        return next_answer

    def body(self, index: int) -> Any:
        return json.loads(self.sent[index].content)


def scripted(*answers: httpx.Response | Exception) -> tuple[Agental, Script]:
    script = Script(*answers)
    client = Agental("key_test", base_url="https://api.test/", retry_delay=0, poll_interval=0, http_client=httpx.Client(transport=httpx.MockTransport(script)))
    return client, script


def test_software_updates_are_off_before_the_server_reports_them() -> None:
    agental, _ = scripted(answer(200, {}), answer(200, {"softwareUpdates": True}))
    assert agental.policy().software_updates is False
    assert agental.policy().software_updates is True


def test_software_updates_read_the_policy_and_preserve_the_active_version_of_a_paused_sandbox() -> None:
    policy = {
        "enabled": True, "canManage": False, "current": None, "target": "base-2026.12.22", "status": "current",
        "policy": {"mode": "scheduled", "window": {"day": "monday", "hour": 3, "hours": 2, "timeZone": "Europe/Sofia"}},
        "pending": None, "reason": None, "scheduledAt": None, "retiredAt": None, "changes": [], "fixed": None,
        "canRestart": False, "canQueue": False,
    }
    paused = {
        **policy, "current": "base-2026.12.19", "status": "paused", "pending": "base-2026.12.22",
        "changes": [{"package": "demo", "from": "1.0", "to": None}], "fixed": 1,
    }
    agental, script = scripted(answer(200, policy), answer(200, sandbox()), answer(200, paused))
    default = agental.images.updates()
    assert default.current is None and default.policy.mode == "scheduled"
    assert default.policy.window and default.policy.window.time_zone == "Europe/Sofia"
    status = agental.sandboxes.get("lab").software_updates()
    assert status.current != status.pending and status.pending == default.target
    assert status.changes[0].from_ == "1.0" and status.changes[0].to is None
    assert [(r.method, r.url.path) for r in script.sent] == [
        ("GET", "/v1/software-updates"), ("GET", "/v1/sandboxes/lab"), ("GET", f"/v1/sandboxes/{ID}/software-updates"),
    ]


def test_image_security_is_off_before_the_server_reports_it() -> None:
    agental, _ = scripted(answer(200, {}), answer(200, {"imageSecurity": True}))
    assert agental.policy().image_security is False
    assert agental.policy().image_security is True


def test_image_security_distinguishes_the_default_from_the_image_a_sandbox_uses() -> None:
    current = {
        "enabled": True, "canManage": False, "image": "base-2026.12.20", "currentImage": "base-2026.12.20",
        "status": "unavailable", "report": None, "blockedReason": "scan_required",
        "policy": {"mode": "review", "blockAt": "critical", "reviewedImage": "base-2026.12.19"},
    }
    older = {
        **current, "image": "base-2026.12.19", "status": "stale",
        "report": {
            "schemaVersion": 1, "image": "base-2026.12.19", "softwareSha256": "1" * 64, "manifestSha256": "2" * 64, "sbomSha256": "3" * 64,
            "scannedAt": "2026-12-19T13:00:00Z", "dbUpdatedAt": "2026-12-19T12:00:00Z", "packages": 12,
            "findings": [{"id": "GHSA-test", "package": "demo", "version": "1.0", "fixedIn": "1.1", "severity": "high"}],
        },
    }
    agental, script = scripted(answer(200, current), answer(200, sandbox()), answer(200, older))
    default = agental.images.security()
    assert default.report is None and default.blocked_reason == "scan_required"
    assert default.policy.reviewed_image == older["image"]
    status = agental.sandboxes.get("lab").image_security()
    assert status.image != status.current_image and status.status == "stale"
    assert status.report and status.report.sbom_sha256 == "3" * 64
    assert status.report.findings[0].fixed_in == "1.1"
    assert [(r.method, r.url.path) for r in script.sent] == [
        ("GET", "/v1/image-security"), ("GET", "/v1/sandboxes/lab"), ("GET", f"/v1/sandboxes/{ID}/image-security"),
    ]


def test_a_stop_sends_no_body_and_refuses_keep_memory_before_sending_anything() -> None:
    agental, script = scripted(
        answer(200, sandbox()),
        answer(200, sandbox(status="stopped", memoryKept=False)),
    )
    box = agental.sandboxes.get(ID)
    box.stop()
    assert (script.sent[1].method, script.sent[1].url.path, script.sent[1].content) == ("POST", f"/v1/sandboxes/{ID}/stop", b"")
    assert box.info.memory_kept is False
    with pytest.raises(TypeError):
        box.stop(keep_memory=True)  # type: ignore[call-arg]
    assert len(script.sent) == 2


def test_pause_and_resume_call_their_own_routes_and_a_pause_answered_202_is_read_until_paused() -> None:
    operation = {"id": "op_2", "type": "stop", "status": "pending", "sandboxId": ID, "error": None, "createdAt": "2026-12-03T00:00:00.000Z", "updatedAt": "2026-12-03T00:00:00.000Z"}
    agental, script = scripted(
        answer(200, sandbox()),
        answer(202, sandbox(), **{"operation-id": "op_2"}),
        answer(200, {"operation": operation, "sandbox": sandbox()}),
        answer(200, sandbox(status="paused", memoryKept=True)),
        answer(200, sandbox(memoryKept=False)),
        answer(409, {"error": {"code": "not_paused", "message": "Sandbox is stopped with its disk only, not paused."}}),
    )
    box = agental.sandboxes.get(ID)
    box.pause()
    assert (script.sent[1].method, script.sent[1].url.path, script.sent[1].content) == ("POST", f"/v1/sandboxes/{ID}/pause", b"")
    assert (box.info.status, box.info.memory_kept) == ("paused", True)
    box.resume(max_burst_fee_micros=5000)
    assert (script.sent[4].method, script.sent[4].url.path) == ("POST", f"/v1/sandboxes/{ID}/resume")
    assert script.sent[4].headers.get("agental-max-burst-fee") == "5000"
    assert box.info.status == "running"
    with pytest.raises(ApiError) as refused:
        box.resume()
    assert (refused.value.status, refused.value.code) == (409, "not_paused")


def test_a_pause_refused_as_of_a_disk_only_sandbox_whose_memory_could_not_be_kept_answers_the_sandbox() -> None:
    refused = {"error": {"code": "invalid_state", "message": "Sandbox is stopped with its disk only."}}
    agental, _ = scripted(
        answer(200, sandbox()),
        answer(409, refused),
        answer(200, sandbox(status="stopped", memoryKept=False, memoryLost="Its memory could not be kept.")),
        answer(409, refused),
        answer(200, sandbox(status="stopped", memoryKept=False, memoryLost=None)),
    )
    box = agental.sandboxes.get(ID)
    box.pause()
    assert box.info.memory_lost == "Its memory could not be kept."
    with pytest.raises(ApiError) as error:
        box.pause()
    assert error.value.code == "invalid_state"


def test_a_start_sends_without_memory_when_it_is_asked_for() -> None:
    agental, script = scripted(
        answer(200, sandbox(status="stopped", memoryKept=True)),
        answer(200, sandbox(memoryKept=False, memoryLost="Its memory was let go when it was started without it.")),
    )
    box = agental.sandboxes.get(ID)
    box.start(without_memory=True)
    assert (script.sent[1].method, script.sent[1].url.path) == ("POST", f"/v1/sandboxes/{ID}/start")
    assert script.body(1) == {"withoutMemory": True}
    assert box.info.memory_lost is not None and "let go" in box.info.memory_lost


def test_a_resize_sends_the_size_and_restart_only_when_asked_and_the_sandbox_says_the_size_that_waits() -> None:
    agental, script = scripted(
        answer(200, sandbox()),
        answer(200, sandbox(pendingSize="medium")),
        answer(200, sandbox(size="medium", pendingSize=None)),
        refusal(409, "size_smaller"),
    )
    box = agental.sandboxes.get(ID)
    assert box.pending_size is None
    box.resize("medium")
    assert (script.sent[1].method, script.sent[1].url.path, script.body(1)) == ("POST", f"/v1/sandboxes/{ID}/resize", {"size": "medium"})
    assert (box.size, box.pending_size) == ("small", "medium")
    box.resize("medium", restart=True)
    assert script.body(2) == {"size": "medium", "restart": True}
    assert (box.size, box.pending_size) == ("medium", None)
    with pytest.raises(ApiError) as refused:
        box.resize("tiny")
    assert (refused.value.status, refused.value.code) == (409, "size_smaller")
    assert box.size == "medium"


def test_a_resize_that_restarts_is_sent_once_with_its_burst_cap_and_raises_when_not_running_again() -> None:
    agental, script = scripted(
        answer(200, sandbox()),
        refusal(500, "host_error"),
        answer(200, sandbox(size="medium"), **{"agental-burst-fee": "1200"}),
        answer(200, sandbox(size="large", status="stopped", error="the box had no room")),
    )
    box = agental.sandboxes.get(ID)
    with pytest.raises(ApiError, match="host_error"):
        box.resize("medium", restart=True)
    assert len(script.sent) == 2
    box.resize("medium", restart=True, max_burst_fee_micros=5000)
    assert script.sent[2].headers["agental-max-burst-fee"] == "5000"
    assert (box.size, box.burst_fee_micros) == ("medium", 1200)
    with pytest.raises(AgentalError, match="is stopped, not running again. the box had no room"):
        box.resize("large", restart=True)
    assert box.status == "stopped"


def test_a_stop_answered_202_while_a_pause_still_writes_the_memory_reads_the_sandbox_until_it_has_stopped() -> None:
    op = {"id": "op_1", "type": "stop", "status": "pending", "sandboxId": ID, "error": None, "createdAt": "2026-10-13T00:00:00.000Z", "updatedAt": "2026-10-13T00:00:00.000Z"}
    agental, script = scripted(
        answer(200, sandbox()),
        answer(202, sandbox(), **{"operation-id": "op_1"}),
        answer(200, {"operation": op, "sandbox": sandbox()}),
        answer(200, sandbox(status="stopped", memoryKept=True)),
    )
    box = agental.sandboxes.get(ID)
    box.stop()
    assert (box.status, box.info.memory_kept) == ("stopped", True)
    assert [(one.method, one.url.path) for one in script.sent] == [
        ("GET", f"/v1/sandboxes/{ID}"),
        ("POST", f"/v1/sandboxes/{ID}/stop"),
        ("GET", "/v1/operations/op_1"),
        ("GET", f"/v1/sandboxes/{ID}"),
    ]


def test_a_sandbox_and_a_template_are_taken_by_their_name_as_by_their_id_and_the_api_reads_either() -> None:
    # 3076, 3111: what follows a get goes to the id the API answered with.
    agental, script = scripted(answer(200, sandbox(name="v1")), answer(200, template(name="rl-image")), answer(201, sandbox()))
    assert agental.sandboxes.get("v1").id == ID
    assert agental.templates.get("rl-image").name == "rl-image"
    agental.sandboxes.create(template="rl-image")
    assert [(one.method, one.url.path) for one in script.sent] == [("GET", "/v1/sandboxes/v1"), ("GET", "/v1/templates/rl-image"), ("POST", "/v1/sandboxes")]
    assert script.body(2)["templateId"] == "rl-image"


def test_a_create_sends_a_key_and_a_name_of_its_own() -> None:
    agental, script = scripted(answer(201, sandbox()), answer(201, sandbox()))
    made = agental.sandboxes.create(size="medium")
    assert (made.id, made.status, made.info.resources.memory_mb) == (ID, "running", 2048)
    first = script.sent[0]
    assert (first.method, first.url.path) == ("POST", "/v1/sandboxes")
    assert first.headers["authorization"] == "Bearer key_test"
    assert first.headers["idempotency-key"].startswith("sdk-")
    assert script.body(0)["name"].startswith("sbx-")
    assert script.body(0)["size"] == "medium"

    agental.sandboxes.create("mine", idempotency_key="task-0001")
    assert script.sent[1].headers["idempotency-key"] == "task-0001"
    assert script.body(1) == {"name": "mine"}


def test_every_request_says_it_is_sent_by_this_sdk_and_which_version() -> None:
    agental, script = scripted(answer(200, {"regions": []}), answer(200, {"regions": []}))
    agental.regions()
    agental.regions()
    assert [each.headers["user-agent"] for each in script.sent] == [f"agental-python/{agental_version}"] * 2

    waiting = Script(answer(200, {"regions": []}))

    async def main() -> None:
        client = httpx.AsyncClient(transport=httpx.MockTransport(waiting))
        async with AsyncAgental("key_test", base_url="https://api.test", http_client=client) as agental:
            await agental.regions()

    asyncio.run(main())
    assert waiting.sent[0].headers["user-agent"] == f"agental-python/{agental_version}"


def detail(own: list[str]) -> dict[str, Any]:
    """What a sandbox on an allowlist template that lets out to 203.0.113.7 is held to, with these addresses of its own."""
    return {
        "outbound": "allowlist",
        "allow": ["203.0.113.7", *own],
        "template": {"templateId": "tpl_0000000000000002", "name": "coding-agent", "outbound": "allowlist", "allow": ["203.0.113.7"]},
        "own": {"allow": own},
    }


def test_a_sandbox_is_made_with_addresses_of_its_own_and_what_it_may_reach_is_read_and_its_own_replaced_by_calls_of_their_own() -> None:
    agental, script = scripted(
        answer(201, sandbox(templateId="tpl_0000000000000002", network={"outbound": "allowlist", "allow": ["203.0.113.7", "192.0.2.99"]})),
        answer(200, detail(["192.0.2.99"])),
        refusal(409, "sandbox_moving"),
        answer(200, detail(["198.51.100.0/24"])),
        answer(200, detail([])),
        refusal(501, "network_policy_unavailable"),
    )
    # Only its own addresses are sent with a create: the rule is its template's.
    made = agental.sandboxes.create("held", template="tpl_0000000000000002", allow=["192.0.2.99"])
    assert script.body(0) == {"name": "held", "templateId": "tpl_0000000000000002", "network": {"allow": ["192.0.2.99"]}}
    assert (made.info.network.outbound, made.info.network.allow) == ("allowlist", ["203.0.113.7", "192.0.2.99"])

    # What it is held to, and what that comes from.
    read = made.network()
    assert (read.outbound, read.allow, read.own.allow) == ("allowlist", ["203.0.113.7", "192.0.2.99"], ["192.0.2.99"])
    assert (read.template.template_id, read.template.name, read.template.outbound, read.template.allow) == ("tpl_0000000000000002", "coding-agent", "allowlist", ["203.0.113.7"])
    assert (script.sent[1].method, script.sent[1].url.path, script.sent[1].content) == ("GET", f"/v1/sandboxes/{ID}/network", b"")

    # Its own addresses are sent, in place of the ones it had. A sandbox that is being moved to another server cannot be
    # told them, and they are sent again once it has been: sending them twice does what sending them once does.
    assert made.set_network(allow=["198.51.100.0/24"]).own.allow == ["198.51.100.0/24"]
    assert (script.sent[2].method, script.sent[2].url.path, script.body(2)) == ("PUT", f"/v1/sandboxes/{ID}/network", {"allow": ["198.51.100.0/24"]})
    assert (script.sent[3].method, script.body(3)) == ("PUT", {"allow": ["198.51.100.0/24"]})
    # What the sandbox says of itself follows, without another read: the rule it is held to, not what it comes from.
    assert (made.info.network.outbound, made.info.network.allow) == ("allowlist", ["203.0.113.7", "198.51.100.0/24"])

    # An empty list takes them all away, and the template's rule is left.
    assert made.set_network(allow=[]).allow == ["203.0.113.7"]
    assert script.body(4) == {"allow": []}

    # A rule is the template's: a sandbox takes addresses only.
    with pytest.raises(TypeError):
        made.set_network("blocked")  # type: ignore[call-arg, arg-type]
    # Where sandboxes are not held to rules the API says so, and what the sandbox says is left as it was.
    with pytest.raises(ApiError) as refused:
        made.set_network(allow=["192.0.2.99"])
    assert (refused.value.status, refused.value.code) == (501, "network_policy_unavailable")
    assert made.info.network.allow == ["203.0.113.7"]
    assert len(script.sent) == 6


def test_a_create_is_sent_again_with_the_same_key_until_the_sandbox_runs() -> None:
    agental, script = scripted(
        answer(202, {"sandbox": sandbox(status="creating"), "operation": {}}),
        httpx.Response(504, text="<html>gateway timeout</html>"),
        httpx.ConnectError("connection refused"),
        refusal(503, "uncertain_operation"),
        answer(200, sandbox()),
    )
    assert agental.sandboxes.create("agent-1").status == "running"
    assert len(script.sent) == 5
    assert len({request.headers["idempotency-key"] for request in script.sent}) == 1
    assert len({request.content for request in script.sent}) == 1


def test_a_create_waiting_for_room_is_sent_again_until_it_runs_and_wait_for_room_false_is_sent_as_asked() -> None:
    waiting = {"region": "eu", "askedAt": "2026-12-13T12:00:00.000Z", "until": "2026-12-13T12:02:30.000Z"}
    agental, script = scripted(
        answer(202, {"sandbox": sandbox(status="creating"), "operation": {}, "waiting": waiting}),
        answer(202, {"sandbox": sandbox(status="creating"), "operation": {}, "waiting": waiting}),
        answer(201, sandbox()),
    )
    assert agental.sandboxes.create("agent-1", region="eu").status == "running"
    assert len(script.sent) == 3
    assert len({request.headers["idempotency-key"] for request in script.sent}) == 1
    assert "waitForRoom" not in json.loads(script.sent[0].content)

    agental, script = scripted(refusal(409, "capacity_exceeded"))
    with pytest.raises(ApiError) as raised:
        agental.sandboxes.create("agent-2", wait_for_room=False)
    assert raised.value.code == "capacity_exceeded"
    assert json.loads(script.sent[0].content)["waitForRoom"] is False
    assert len(script.sent) == 1


def test_a_create_that_fails_for_good_is_raised_with_the_apis_code() -> None:
    agental, script = scripted(refusal(409, "name_taken"))
    with pytest.raises(ApiError) as raised:
        agental.sandboxes.create("agent-1")
    assert (raised.value.status, raised.value.code, str(raised.value)) == (409, "name_taken", "name_taken it is")
    assert len(script.sent) == 1


def test_a_command_is_a_list_as_given_or_a_line_of_shell_and_is_never_sent_twice() -> None:
    agental, script = scripted(
        answer(200, sandbox()),
        answer(200, {"exitCode": 0, "stdout": "a\n", "stderr": "", "truncated": False}),
        answer(200, {"exitCode": 3, "stdout": "", "stderr": "no\n", "truncated": False}),
        refusal(503, "sandbox_moved"),
        httpx.Response(502, text="bad gateway"),
        httpx.ReadTimeout("timed out"),
    )
    box = agental.sandboxes.get(ID)
    assert box.exec(["echo", "a b"]).stdout == "a\n"
    assert script.body(1) == {"command": ["echo", "a b"]}
    # One that fails is an answer, not an error.
    assert box.exec("cd app && npm test", timeout=5).exit_code == 3
    assert script.body(2) == {"command": ["sh", "-c", "cd app && npm test"], "timeoutMs": 5000}

    with pytest.raises(ApiError, match="sandbox_moved"):
        box.exec("make")
    with pytest.raises(ProxyError):
        box.exec("make")
    with pytest.raises(AgentalConnectionError):
        box.exec("make")
    assert len(script.sent) == 6


def test_a_large_body_the_api_had_no_place_for_is_sent_again_a_conditional_write_too() -> None:
    agental, script = scripted(
        answer(200, sandbox()),
        refusal(429, "too_many_uploads"),
        refusal(503, "uploads_busy"),
        answer(200, {"path": "a.txt", "bytes": 2}),
        refusal(429, "too_many_uploads"),
        refusal(429, "too_many_uploads"),
        refusal(429, "too_many_uploads"),
        refusal(429, "too_many_uploads"),
    )
    box = agental.sandboxes.get(ID)
    assert box.files.write("a.txt", "hi", if_modified_at="2026-11-30T00:00:00Z").bytes == 2
    assert len(script.sent) == 4
    assert script.body(3) == script.body(1)
    # It is sent again as often as any other, and no more.
    with pytest.raises(ApiError, match="too_many_uploads"):
        box.files.write("a.txt", "hi")
    assert len(script.sent) == 8


def test_a_large_body_the_api_had_no_place_for_waits_the_seconds_it_asks_for(monkeypatch: pytest.MonkeyPatch) -> None:
    waits: list[float] = []
    monkeypatch.setattr("agental._sync.time.sleep", waits.append)
    agental, _ = scripted(
        answer(200, sandbox()),
        answer(429, {"error": {"code": "too_many_uploads", "message": "wait", "retryAfterSeconds": 5}}),
        answer(200, {"path": "a.txt", "bytes": 2}),
    )
    agental.sandboxes.get(ID).files.write("a.txt", "hi")
    assert waits == [5.0]


def test_a_request_the_api_turned_away_as_it_restarted_is_sent_again_a_command_too() -> None:
    agental, script = scripted(
        answer(200, sandbox()),
        refusal(503, "restarting"),
        answer(200, {"exitCode": 0, "stdout": "built\n", "stderr": "", "truncated": False}),
        refusal(503, "restarting"),
        refusal(503, "restarting"),
        refusal(503, "restarting"),
        refusal(503, "restarting"),
    )
    box = agental.sandboxes.get(ID)
    assert box.exec("make").stdout == "built\n"
    assert len(script.sent) == 3
    assert script.body(2) == script.body(1)
    # It is sent again as often as any other, and no more.
    with pytest.raises(ApiError, match="restarting"):
        box.exec("make")
    assert len(script.sent) == 7


def test_a_read_is_sent_again_and_a_file_write_waits_a_move_out() -> None:
    agental, script = scripted(
        refusal(503, "sandbox_moved"),
        httpx.Response(502, text="bad gateway"),
        httpx.ConnectError("connection refused"),
        answer(200, sandbox()),
        refusal(409, "sandbox_moving"),
        refusal(409, "sandbox_moving"),
        answer(200, {"path": "a.txt", "bytes": 2}),
        answer(200, {"path": "a.txt", "encoding": "text", "text": "hi"}),
        answer(200, {"path": "a.bin", "bytes": 3}),
        answer(200, {"path": "a.bin", "encoding": "base64", "base64": "AP8Q"}),
    )
    box = agental.sandboxes.get(ID)
    assert len(script.sent) == 4

    assert box.files.write("a.txt", "hi").bytes == 2
    assert len(script.sent) == 7
    assert script.body(6) == {"path": "a.txt", "text": "hi"}
    assert box.files.read("a.txt") == "hi"
    assert str(script.sent[7].url) == f"https://api.test/v1/sandboxes/{ID}/files?path=a.txt"

    box.files.write("a.bin", bytes([0, 255, 16]))
    assert script.body(8) == {"path": "a.bin", "base64": "AP8Q"}
    assert box.files.read_bytes("a.bin") == bytes([0, 255, 16])
    assert script.sent[9].url.params["encoding"] == "base64"


def test_a_folder_is_listed_made_and_a_file_moved_deleted_and_written_on_the_time_it_was_read_with() -> None:
    at = "2026-11-15T10:04:05.123456789Z"
    agental, script = scripted(
        answer(200, sandbox()),
        answer(200, {"path": "/etc/hostname", "encoding": "text", "bytes": 4, "modifiedAt": at, "text": "box\n"}),
        refusal(409, "file_changed"),
        answer(200, {"path": "/var/log", "truncated": False, "entries": [{"name": "syslog", "kind": "file", "bytes": 9, "modifiedAt": at}, {"name": "last", "kind": "link", "bytes": 0, "modifiedAt": at, "target": "/x", "leadsTo": "file"}]}),
        answer(200, {"path": "out/today"}),
        answer(200, {"from": "a.txt", "to": "out/a.txt"}),
        answer(204),
    )
    box = agental.sandboxes.get(ID)

    file = box.files.get("/etc/hostname")
    assert (file.bytes, file.modified_at, file.text) == (4, at, "box\n")
    # A write on a time is not sent again: its own change would refuse it.
    with pytest.raises(ApiError, match="file_changed"):
        box.files.write("/etc/hostname", "new\n", if_modified_at=at)
    assert script.body(2) == {"path": "/etc/hostname", "text": "new\n", "ifModifiedAt": at}
    assert len(script.sent) == 3

    folder = box.files.list("/var/log")
    assert str(script.sent[3].url) == f"https://api.test/v1/sandboxes/{ID}/folders?path=%2Fvar%2Flog"
    assert [entry.name for entry in folder.entries] == ["syslog", "last"]
    assert (folder.entries[1].target, folder.entries[1].leads_to, folder.truncated) == ("/x", "file", False)

    assert box.files.make_folder("out/today") == "out/today"
    assert (script.sent[4].method, script.body(4)) == ("POST", {"path": "out/today"})
    moved = box.files.move("a.txt", "out/a.txt")
    assert (moved.from_, moved.to) == ("a.txt", "out/a.txt")
    assert (str(script.sent[5].url), script.body(5)) == (f"https://api.test/v1/sandboxes/{ID}/files/move", {"from": "a.txt", "to": "out/a.txt"})
    box.files.delete("out", recursive=True)
    assert script.sent[6].method == "DELETE"
    assert dict(script.sent[6].url.params) == {"path": "out", "recursive": "true"}


def test_what_is_the_callers_doing_is_not_sent_again() -> None:
    agental, script = scripted(httpx.Response(404, text="<html>not found</html>"), refusal(404, "not_found"), refusal(500, "host_error"), refusal(500, "host_error"))
    with pytest.raises(ProxyError, match="base_url"):
        agental.sandboxes.list()
    with pytest.raises(ApiError, match="not_found"):
        agental.sandboxes.get("sbx_gone")
    assert len(script.sent) == 2
    # A failing host is tried once more, and no more than that.
    with pytest.raises(ApiError, match="host_error"):
        agental.sizes()
    assert len(script.sent) == 4


def test_a_delete_says_which_sandbox_it_means() -> None:
    agental, script = scripted(answer(200, sandbox()), answer(204))
    agental.sandboxes.get(ID).delete()
    assert script.sent[1].method == "DELETE"
    assert script.sent[1].headers["x-agental-confirm-delete"] == ID
    assert "pauseJobs" not in str(script.sent[1].url)


def test_a_delete_of_a_sandbox_that_jobs_run_in_pauses_them_only_when_asked() -> None:
    agental, script = scripted(answer(200, sandbox()), refusal(409, "in_use_by_jobs"), answer(204))
    box = agental.sandboxes.get(ID)
    with pytest.raises(ApiError, match="in_use_by_jobs"):
        box.delete()
    box.delete(pause_jobs=True)
    assert script.sent[2].method == "DELETE"
    assert script.sent[2].url.params["pauseJobs"] == "true"
    assert script.sent[2].headers["x-agental-confirm-delete"] == ID


def test_a_start_waits_for_a_sandbox_that_is_brought_back_and_says_why_one_was_not() -> None:
    agental, script = scripted(
        answer(200, sandbox(status="stopped", archived=True)),
        answer(202, sandbox(status="restoring", archived=True)),
        answer(200, sandbox(status="restoring", archived=True)),
        answer(200, sandbox()),
        answer(202, sandbox(status="restoring")),
        answer(200, sandbox(status="stopped", error="the disk could not be read back")),
        answer(202, sandbox(status="restoring")),
    )
    box = agental.sandboxes.get(ID)
    assert box.start().status == "running"
    assert len(script.sent) == 4
    with pytest.raises(AgentalError, match="stopped, not running: the disk could not be read back"):
        box.start()
    assert box.start(wait=False).status == "restoring"


def test_an_archive_is_waited_for_and_one_that_fails_says_what_its_operation_says() -> None:
    agental, _ = scripted(
        answer(200, sandbox(status="stopped")),
        answer(202, sandbox(status="stopped"), **{"operation-id": "op_1"}),
        answer(200, {"operation": {"status": "pending", "error": None}, "sandbox": None}),
        answer(200, sandbox(status="stopped", archived=True)),
        answer(202, sandbox(status="stopped"), **{"operation-id": "op_2"}),
        answer(200, {"operation": {"status": "failed", "error": "the bucket did not answer"}, "sandbox": None}),
    )
    box = agental.sandboxes.get(ID)
    assert box.archive().info.archived is True
    with pytest.raises(AgentalError, match="was not archived: the bucket did not answer"):
        box.archive()


def stream(text: str) -> httpx.Response:
    return httpx.Response(200, content=text.encode(), headers={"content-type": "text/event-stream"})


def test_a_streamed_command_gives_its_output_then_what_it_exited_with() -> None:
    agental, script = scripted(
        answer(200, sandbox()),
        stream('event: stdout\ndata: {"data":"one\\n"}\n\nevent: stderr\r\ndata: {"data":"two"}\r\n\r\nevent: exit\ndata: {"exitCode":7}\n\n'),
        stream('event: stdout\ndata: {"data":"one"}\n\nevent: error\ndata: the sandbox was moved\n\n'),
        stream('event: stdout\ndata: {"data":"one"}\n\n'),
        refusal(409, "sandbox_not_running"),
    )
    box = agental.sandboxes.get(ID)
    assert list(box.exec_stream(["sh", "-c", "echo one; echo two >&2; exit 7"])) == [
        ExecEvent("stdout", "one\n"),
        ExecEvent("stderr", "two"),
        ExecEvent("exit", exit_code=7),
    ]
    assert script.sent[1].headers["accept"] == "text/event-stream"
    with pytest.raises(AgentalError, match="cut off: the sandbox was moved"):
        list(box.exec_stream("make"))
    with pytest.raises(AgentalConnectionError):
        list(box.exec_stream("make"))
    with pytest.raises(ApiError, match="sandbox_not_running"):
        list(box.exec_stream("make"))


def test_a_fork_a_snapshot_and_a_port_ask_for_what_the_api_needs_of_them() -> None:
    snap = {"id": "snap_1", "sandboxId": ID, "name": "before", "createdAt": "", "browsable": False, "size": "small", "sandboxDeleted": False}
    route = {"id": "rt_1", "sandboxId": ID, "port": 8080, "title": "port-8080", "public": True, "hidden": False, "proxyPath": "/p", "registered": True, "listening": False, "proxy": "available", "url": "https://abc.agental.site"}
    agental, script = scripted(
        answer(200, sandbox()),
        answer(201, sandbox(id="sbx_fork000000000000", name="second-try")),
        answer(201, snap),
        answer(200, {"sandbox": sandbox(updatedAt="later"), "snapshot": snap, "discarded": ["snap_2"]}),
        answer(201, route),
        answer(200, sandbox(ttlSeconds=None)),
    )
    box = agental.sandboxes.get(ID)
    fork = box.fork("second-try")
    assert fork.id == "sbx_fork000000000000"
    assert script.sent[1].url.path == f"/v1/sandboxes/{ID}/fork"
    assert script.sent[1].headers["idempotency-key"]
    assert script.body(1) == {"name": "second-try"}

    # memory is sent only when asked for.
    with_memory, memory_script = scripted(answer(200, sandbox()), answer(201, sandbox(id="sbx_fork000000000001", name="going-on")))
    assert with_memory.sandboxes.get(ID).fork("going-on", memory=True).id == "sbx_fork000000000001"
    assert memory_script.body(1) == {"name": "going-on", "memory": True}

    assert box.snapshot("before").id == "snap_1"
    restored = box.restore("snap_1")
    assert (restored.snapshot.name, restored.discarded) == ("before", ["snap_2"])
    assert box.info.updated_at == "later"

    assert box.expose(8080).url == "https://abc.agental.site"
    assert script.body(4) == {"port": 8080, "title": "port-8080", "public": True}

    # None is a value of its own here: the deployment's default.
    box.update(ttl_seconds=None)
    assert script.body(5) == {"ttlSeconds": None}


def test_a_snapshot_says_its_state_and_none_from_an_api_that_does_not_send_it() -> None:
    def snap(snapshot_id: str, **more: Any) -> dict[str, Any]:
        return {"id": snapshot_id, "sandboxId": ID, "name": snapshot_id, "createdAt": "", "browsable": False, "size": "small", "sandboxDeleted": False, **more}

    agental, script = scripted(
        answer(200, {"snapshots": [snap("snap_1", state="ready"), snap("snap_2", state="deleting"), snap("snap_3", state="rolling_back"), snap("snap_4")]}),
        answer(200, snap("snap_3", state="rolling_back")),
    )
    listed = agental.snapshots.list()
    assert [each.state for each in listed] == ["ready", "deleting", "rolling_back", None]
    assert agental.snapshots.get("snap_3").state == "rolling_back"
    assert script.sent[1].url.path == "/v1/snapshots/snap_3"


def test_a_snapshot_says_where_it_is_kept_and_since_when_its_copy_is_whole_and_none_from_an_api_that_does_not_send_them() -> None:
    def snap(snapshot_id: str, **more: Any) -> dict[str, Any]:
        return {"id": snapshot_id, "sandboxId": ID, "name": snapshot_id, "createdAt": "", "browsable": False, "size": "small", "sandboxDeleted": False, **more}

    agental, _ = scripted(
        answer(
            200,
            {
                "snapshots": [
                    snap("snap_1", kept="server_and_storage", copiedAt="2026-11-27T10:15:00.000Z"),
                    snap("snap_2", kept="server", copiedAt=None),
                    snap("snap_3", kept="storage", copiedAt="2026-11-26T09:00:00.000Z"),
                    snap("snap_4", kept="your_server", copiedAt=None),
                    snap("snap_5"),
                ]
            },
        ),
    )
    listed = agental.snapshots.list()
    assert [(each.kept, each.copied_at) for each in listed] == [
        ("server_and_storage", "2026-11-27T10:15:00.000Z"),
        ("server", None),
        ("storage", "2026-11-26T09:00:00.000Z"),
        ("your_server", None),
        (None, None),
    ]


def test_a_spot_sandbox_is_asked_for_on_a_create_its_chance_read_changed_and_made_normal_with_none() -> None:
    spot = {"onReclaim": "delete", "warnAt": 0.3, "reclaimChance": 0.12}
    agental, script = scripted(answer(201, sandbox(spot=spot)), answer(200, sandbox(spot={**spot, "onReclaim": "delete"})), answer(200, sandbox(spot=None)))
    box = agental.sandboxes.create("cheap", spot=Spot(on_reclaim="delete", warn_at=0.3))
    assert script.body(0) == {"name": "cheap", "spot": {"onReclaim": "delete", "warnAt": 0.3}}
    assert box.spot is not None and (box.spot.on_reclaim, box.spot.reclaim_chance) == ("delete", 0.12)
    box.update(spot=Spot(on_reclaim="delete"))
    assert (script.sent[1].method, script.body(1)) == ("PATCH", {"spot": {"onReclaim": "delete"}})
    assert box.spot is not None and box.spot.on_reclaim == "delete"
    box.update(spot=None)
    assert script.body(2) == {"spot": None}
    assert box.spot is None
    # Spot() takes both defaults: an empty object, which makes it spot.
    assert json_of(Spot()) == {}


def route(id: str, port: int, **changes: Any) -> dict[str, Any]:
    return {
        "id": id,
        "sandboxId": ID,
        "port": port,
        "title": f"port-{port}",
        "public": True,
        "hidden": False,
        "proxyPath": f"/v1/endpoints/{id}/proxy",
        "registered": True,
        "listening": True,
        "proxy": "available",
        "url": f"https://{id}.agental.site",
        **changes,
    }


def test_a_sandboxs_endpoints_are_its_public_routes_not_taken_away_added_from_a_port_and_removed_by_their_id() -> None:
    agental, script = scripted(
        answer(200, sandbox()),
        answer(200, {"routes": [route("rte_1", 3000), route("rte_2", 4000, public=False, url=None), route("rte_3", 5000, hidden=True, url=None)]}),
        answer(201, route("rte_4", 8080)),
        answer(201, route("rte_5", 9000, title="Preview")),
        answer(200, {"routes": [route("rte_1", 3000), route("rte_2", 4000, public=False, url=None)]}),
        answer(200, route("rte_1", 3000, hidden=True, url=None)),
        answer(200, {"routes": [route("rte_2", 4000, public=False, url=None)]}),
    )
    box = agental.sandboxes.get(ID)
    assert [endpoint.id for endpoint in box.endpoints()] == ["rte_1"]
    assert (script.sent[1].method, script.sent[1].url.path) == ("GET", f"/v1/sandboxes/{ID}/host")

    assert box.add_endpoint(8080).url == "https://rte_4.agental.site"
    assert script.sent[2].url.path == f"/v1/sandboxes/{ID}/host"
    assert script.body(2) == {"port": 8080, "title": "port-8080", "public": True}
    box.add_endpoint(9000, title="Preview")
    assert script.body(3) == {"port": 9000, "title": "Preview", "public": True}

    assert box.remove_endpoint("rte_1").hidden is True
    assert (script.sent[5].method, script.sent[5].url.path) == ("POST", "/v1/endpoints/rte_1/hide")

    # An id that is not one of its endpoints, as a port reached only through the API, is refused and nothing is hidden.
    with pytest.raises(ApiError) as refused:
        box.remove_endpoint("rte_2")
    assert refused.value.code == "not_found"
    assert len(script.sent) == 7


def test_the_site_methods_still_work_each_as_the_endpoint_method_it_was_renamed_to() -> None:
    one = route("rte_1", 3000)
    listed = {"routes": [one]}
    report = {
        "siteId": "rte_1",
        "enabled": True,
        "organizationEnabled": True,
        "range": "24h",
        "visits": 0,
        "pageViews": 0,
        "requests": 0,
        "errors": 0,
        "visitsChangePercent": None,
        "listsFrom": "2026-11-23",
        "series": [],
        "pages": [],
        "sources": [],
        "countries": [],
        "devices": [],
        "browsers": [],
    }
    agental, script = scripted(
        answer(200, sandbox()),
        answer(200, listed),
        answer(201, one),
        answer(200, listed),
        answer(200, one),
        answer(200, listed),
        answer(200, one),
        answer(200, listed),
        answer(200, report),
        answer(200, listed),
        answer(200, {**report, "enabled": False}),
        answer(200, {"enabled": True, "noticeRequired": False, "keptDays": 7}),
        answer(200, {"enabled": True, "noticeRequired": False, "keptDays": 7}),
    )
    box = agental.sandboxes.get(ID)
    assert [site.id for site in box.sites()] == ["rte_1"]
    box.add_site(3000)
    box.set_site_access("rte_1", "organization")
    box.remove_site("rte_1")
    assert box.site_analytics("rte_1", range="24h").site_id == "rte_1"
    assert box.set_site_analytics("rte_1", False).enabled is False
    assert agental.organization_site_analytics().kept_days == 7
    agental.set_organization_site_analytics(True, informed=True)
    assert [(sent.method, sent.url.path) for sent in script.sent[4:]] == [
        ("PUT", "/v1/endpoints/rte_1/access"),
        ("GET", f"/v1/sandboxes/{ID}/host"),
        ("POST", "/v1/endpoints/rte_1/hide"),
        ("GET", f"/v1/sandboxes/{ID}/host"),
        ("GET", "/v1/endpoints/rte_1/analytics"),
        ("GET", f"/v1/sandboxes/{ID}/host"),
        ("PUT", "/v1/endpoints/rte_1/analytics"),
        ("GET", "/v1/endpoint-analytics"),
        ("PUT", "/v1/endpoint-analytics"),
    ]
    assert models.SiteAnalytics is models.EndpointAnalytics


def test_an_endpoint_is_made_private_when_added_or_later_only_for_an_endpoint_of_this_sandbox_by_its_access() -> None:
    routes = {"routes": [route("rte_1", 3000), route("rte_2", 4000, public=False, url=None)]}
    agental, script = scripted(
        answer(200, sandbox()),
        answer(201, {**route("rte_3", 5173), "access": "organization"}),
        answer(200, routes),
        answer(200, {**route("rte_1", 3000), "access": "organization"}),
        answer(200, routes),
    )
    box = agental.sandboxes.get(ID)
    assert box.add_endpoint(5173, access="organization").access == "organization"
    assert script.body(1) == {"port": 5173, "title": "port-5173", "public": True, "access": "organization"}
    assert box.set_endpoint_access("rte_1", "organization").access == "organization"
    assert (script.sent[3].method, script.sent[3].url.path) == ("PUT", "/v1/endpoints/rte_1/access")
    assert script.body(3) == {"access": "organization"}
    count = len(script.sent) + 1
    with pytest.raises(ApiError) as refused:
        box.set_endpoint_access("rte_2", "anyone")
    assert refused.value.code == "not_found"
    assert len(script.sent) == count


def test_an_endpoints_analytics_are_read_and_switched_only_for_an_endpoint_of_this_sandbox_and_informed_is_sent_only_when_given() -> None:
    routes = {"routes": [route("rte_1", 3000), route("rte_2", 4000, public=False, url=None)]}
    count = {"name": "/", "count": 5}
    report = {
        "siteId": "rte_1",
        "enabled": True,
        "organizationEnabled": True,
        "range": "24h",
        "visits": 5,
        "pageViews": 10,
        "requests": 20,
        "errors": 1,
        "visitsChangePercent": None,
        "listsFrom": "2026-11-23",
        "series": [{"at": "2026-11-23T10:00:00.000Z", "visits": 5, "views": 10}],
        "pages": [count],
        "sources": [],
        "countries": [],
        "devices": [],
        "browsers": [],
    }
    setting = {"enabled": True, "noticeRequired": True, "keptDays": 7}
    traffic = {
        "from": "2026-11-23T10:01:00.000Z",
        "to": "2026-11-23T10:30:00.000Z",
        "partial": True,
        "requests": 21,
        "byStatus": {"200": 19, "503": 1, "101": 1},
        "webSocketConnections": 1,
        "averageResponseMs": 12.5,
        "series": [{"at": "2026-11-23T10:00:00.000Z", "requests": 21, "uncertain": True}],
    }
    agental, script = scripted(
        answer(200, sandbox()),
        answer(200, routes),
        answer(200, {**report, "traffic": traffic, "visitorsFrom": "2026-11-23T00:00:00.000Z"}),
        answer(200, routes),
        answer(200, {**report, "enabled": False}),
        answer(200, routes),
        answer(200, routes),
        answer(200, setting),
        answer(200, setting),
        answer(200, setting),
        answer(200, routes),
        answer(200, report),
    )
    box = agental.sandboxes.get(ID)
    read = box.endpoint_analytics("rte_1", range="24h")
    assert (read.visits, read.page_views, read.pages[0].name, read.series[0].views, read.visits_change_percent) == (5, 10, "/", 10, None)
    assert read.traffic is not None
    assert (read.requests, read.traffic.requests, read.traffic.series[0].requests) == (20, 21, 21)
    assert read.traffic.series[0].uncertain is True
    assert read.visitors_from == "2026-11-23T00:00:00.000Z"
    assert (read.traffic.from_, read.traffic.to, read.traffic.partial) == (traffic["from"], traffic["to"], True)
    assert (read.traffic.by_status["101"], read.traffic.web_socket_connections, read.traffic.average_response_ms) == (1, 1, 12.5)
    assert (script.sent[2].method, script.sent[2].url.path, script.sent[2].url.params["range"]) == ("GET", "/v1/endpoints/rte_1/analytics", "24h")
    disabled = box.set_endpoint_analytics("rte_1", False)
    assert disabled.enabled is False and disabled.traffic is None
    assert (script.sent[4].method, script.sent[4].url.path) == ("PUT", "/v1/endpoints/rte_1/analytics")
    assert script.body(4) == {"enabled": False}

    for refused_call in (lambda: box.endpoint_analytics("rte_2"), lambda: box.set_endpoint_analytics("rte_2", True)):
        with pytest.raises(ApiError) as refused:
            refused_call()
        assert refused.value.code == "not_found"
    assert len(script.sent) == 7

    assert agental.organization_endpoint_analytics().kept_days == 7
    assert (script.sent[7].method, script.sent[7].url.path) == ("GET", "/v1/endpoint-analytics")
    agental.set_organization_endpoint_analytics(True)
    assert script.body(8) == {"enabled": True}
    agental.set_organization_endpoint_analytics(True, informed=True)
    assert script.body(9) == {"enabled": True, "informed": True}
    legacy = box.endpoint_analytics("rte_1", range="24h")
    assert legacy.enabled and legacy.traffic is None and legacy.requests == 20
    assert legacy.visitors_from is None


def stop_of(**changes: Any) -> dict[str, Any]:
    return {"sandboxId": ID, "status": "running", "autoStopAt": "2026-10-13T02:00:00.000Z", "secondsLeft": 7200, "ttlSeconds": 7200, "setBy": "ttl", **changes}


def test_a_temporary_child_has_a_fixed_deletion_time_even_while_stopped() -> None:
    expiry = "2026-10-13T02:00:00.000Z"
    agental, _ = scripted(
        answer(200, sandbox(status="stopped", capabilityExpiresAt=expiry)),
        answer(200, stop_of(status="stopped", autoStopAt=None, secondsLeft=None, setBy=None, capabilityExpiresAt=expiry)),
        answer(200, sandbox()), answer(200, stop_of()),
    )
    child = agental.sandboxes.get(ID)
    assert child.info.capability_expires_at == expiry
    held = child.auto_stop()
    assert held.auto_stop_at is None and held.capability_expires_at == expiry
    assert child.info.capability_expires_at == expiry
    other = agental.sandboxes.get(ID)
    assert other.info.capability_expires_at is None and other.auto_stop().capability_expires_at is None


def test_a_sandbox_is_made_with_a_time_limit_and_the_stop_of_its_run_is_read_and_moved_to_a_time_or_by_seconds_from_now() -> None:
    agental, script = scripted(
        answer(201, sandbox(ttlSeconds=7200, autoStopAt="2026-10-13T02:00:00.000Z")),
        answer(201, sandbox(id="sbx_default000000000")),
        answer(201, sandbox(id="sbx_template00000000")),
        answer(200, stop_of()),
        answer(200, stop_of(autoStopAt="2026-10-13T01:00:00.000Z", secondsLeft=3600, setBy="account")),
        httpx.ConnectError("connection refused"),
        answer(200, stop_of(autoStopAt="2026-10-13T05:00:00.000Z", secondsLeft=18_000, setBy="account")),
        refusal(400, "auto_stop_too_soon"),
        refusal(400, "auto_stop_too_far"),
        refusal(409, "invalid_state"),
    )

    # Its time limit as given, None for the deployment's whatever its template says, and left out its template's.
    box = agental.sandboxes.create("timed", ttl_seconds=7200)
    assert script.body(0) == {"name": "timed", "ttlSeconds": 7200}
    assert box.info.ttl_seconds == 7200
    agental.sandboxes.create("default-time", ttl_seconds=None)
    assert script.body(1) == {"name": "default-time", "ttlSeconds": None}
    agental.sandboxes.create("template-time")
    assert script.body(2) == {"name": "template-time"}

    stop = box.auto_stop()
    assert (stop.auto_stop_at, stop.seconds_left, stop.ttl_seconds, stop.set_by) == ("2026-10-13T02:00:00.000Z", 7200, 7200, "ttl")
    assert (script.sent[3].method, script.sent[3].url.path, script.sent[3].content) == ("GET", f"/v1/sandboxes/{ID}/auto-stop", b"")

    # Seconds from now, and what the sandbox says of its stop follows without another read.
    moved = box.set_auto_stop(in_seconds=3600)
    assert (moved.set_by, moved.seconds_left) == ("account", 3600)
    assert (script.sent[4].method, script.sent[4].url.path, script.body(4)) == ("PUT", f"/v1/sandboxes/{ID}/auto-stop", {"inSeconds": 3600})
    assert box.info.auto_stop_at == "2026-10-13T01:00:00.000Z"

    # A time, a datetime here. A move whose answer is lost is sent again: it moves the stop to the same place.
    box.set_auto_stop(at=datetime(2026, 10, 13, 5, 0, tzinfo=timezone.utc))
    assert script.body(5) == script.body(6) == {"at": "2026-10-13T05:00:00+00:00"}
    assert box.info.auto_stop_at == "2026-10-13T05:00:00.000Z"

    # Too soon, too far, or a sandbox that is not running: each as the API said it, none sent again, and the stop as it was.
    with pytest.raises(ApiError) as soon:
        box.set_auto_stop(at="2026-10-13T00:00:30Z")
    assert (soon.value.status, soon.value.code, script.body(7)) == (400, "auto_stop_too_soon", {"at": "2026-10-13T00:00:30Z"})
    with pytest.raises(ApiError, match="auto_stop_too_far"):
        box.set_auto_stop(in_seconds=9_999_999)
    with pytest.raises(ApiError) as stopped:
        box.set_auto_stop(in_seconds=3600)
    assert (stopped.value.status, stopped.value.code) == (409, "invalid_state")
    assert box.info.auto_stop_at == "2026-10-13T05:00:00.000Z"
    assert len(script.sent) == 10

    # A time or seconds from now, one of them: anything else is refused before it is sent.
    with pytest.raises(ValueError):
        box.set_auto_stop()
    with pytest.raises(ValueError):
        box.set_auto_stop(at="2026-10-13T05:00:00Z", in_seconds=3600)
    assert len(script.sent) == 10


def test_a_sandboxs_time_limit_is_taken_away_and_what_it_says_of_its_stop_follows() -> None:
    agental, script = scripted(
        answer(201, sandbox(ttlSeconds=7200)),
        answer(200, stop_of(autoStopAt=None, secondsLeft=None, ttlSeconds=None, setBy=None)),
    )
    box = agental.sandboxes.create("timed", ttl_seconds=7200)
    cleared = box.clear_auto_stop()
    assert (cleared.auto_stop_at, cleared.ttl_seconds, cleared.set_by) == (None, None, None)
    assert (script.sent[1].method, script.sent[1].url.path, script.sent[1].content) == ("DELETE", f"/v1/sandboxes/{ID}/auto-stop", b"")
    assert (box.info.auto_stop_at, box.info.ttl_seconds) == (None, None)


def test_the_client_that_awaits_makes_a_sandbox_with_a_time_limit_and_reads_and_moves_its_stop_the_same() -> None:
    script = Script(
        answer(201, sandbox(ttlSeconds=600)),
        answer(200, stop_of(ttlSeconds=600)),
        answer(200, stop_of(autoStopAt="2026-10-13T00:30:00.000Z", secondsLeft=1800, ttlSeconds=600, setBy="account")),
    )

    async def main() -> None:
        client = httpx.AsyncClient(transport=httpx.MockTransport(script))
        async with AsyncAgental("key_test", base_url="https://api.test", retry_delay=0, poll_interval=0, http_client=client) as agental:
            box = await agental.sandboxes.create("timed", ttl_seconds=600)
            assert (await box.auto_stop()).set_by == "ttl"
            assert (await box.set_auto_stop(in_seconds=1800)).seconds_left == 1800
            assert box.info.auto_stop_at == "2026-10-13T00:30:00.000Z"

    asyncio.run(main())
    assert [(each.method, each.url.path) for each in script.sent] == [("POST", "/v1/sandboxes"), ("GET", f"/v1/sandboxes/{ID}/auto-stop"), ("PUT", f"/v1/sandboxes/{ID}/auto-stop")]
    assert (script.body(0)["ttlSeconds"], script.body(2)) == (600, {"inSeconds": 1800})


MAIL = f"/v1/sandboxes/{ID}/email"
MAIL_DOMAIN = "sbx-0123456789abcdef.k7m2x9qd.agental.email"


def message(**changes: Any) -> dict[str, Any]:
    return {
        "id": "eml_9c41d0a7b2e65f38",
        "sandboxId": ID,
        "direction": "received",
        "from": "dana@example.org",
        "to": f"support@{MAIL_DOMAIN}",
        "subject": "Re: invoice 1042",
        "sizeBytes": 512,
        "attachments": [{"filename": "invoice.pdf", "contentType": "application/pdf", "sizeBytes": 16}],
        "checks": {"spf": "pass", "dkim": "pass", "dmarc": "pass"},
        "spamScore": 1.2,
        "sentByProgram": False,
        "createdAt": "2026-10-14T00:00:00.000Z",
        "state": None,
        "stateDetail": None,
        **changes,
    }


def test_a_sandboxs_mail_is_read_turned_on_and_turned_off_by_calls_of_their_own() -> None:
    off = {"enabled": False, "enabledAt": None, "domain": MAIL_DOMAIN}
    on = {"enabled": True, "enabledAt": "2026-10-14T00:00:00.000Z", "domain": MAIL_DOMAIN}
    agental, script = scripted(answer(200, sandbox()), answer(200, off), httpx.Response(502, text="bad gateway"), answer(200, on), answer(200, off), refusal(501, "mail_not_configured"))
    box = agental.sandboxes.get(ID)

    state = box.email.state()
    assert (state.enabled, state.enabled_at, state.domain) == (False, None, MAIL_DOMAIN)
    assert (script.sent[1].method, script.sent[1].url.path, script.sent[1].content) == ("GET", MAIL, b"")

    # Turning it on twice does what turning it on once does, so it is asked again when a proxy answers in the API's place.
    turned_on = box.email.enable()
    assert (turned_on.enabled, turned_on.enabled_at, turned_on.domain) == (True, "2026-10-14T00:00:00.000Z", MAIL_DOMAIN)
    assert (script.sent[2].method, script.sent[2].url.path, script.sent[2].content) == ("PUT", MAIL, b"")
    assert (script.sent[3].method, script.sent[3].url.path) == ("PUT", MAIL)

    assert box.email.disable().enabled is False
    assert (script.sent[4].method, script.sent[4].url.path, script.sent[4].content) == ("DELETE", MAIL, b"")

    # Where no mail is offered the API says so, in its own code.
    with pytest.raises(ApiError) as refused:
        box.email.enable()
    assert (refused.value.status, refused.value.code) == (501, "mail_not_configured")
    assert len(script.sent) == 6


def test_messages_are_listed_a_page_at_a_time_walked_page_by_page_read_fetched_as_transmitted_and_deleted() -> None:
    first = message()
    second = message(id="eml_0000000000000002", subject="older")
    third = message(id="eml_0000000000000003", subject="oldest")
    full = {**first, "messageIdHeader": "<abc123@example.org>", "headers": [{"name": "subject", "value": "Re: invoice 1042"}], "text": "The invoice is attached.", "html": None}
    # Bytes that are no text at all come back as they are.
    transmitted = b"From: \xff\x00\r\n"
    agental, script = scripted(
        answer(200, sandbox()),
        answer(200, {"messages": [first], "nextCursor": "c1"}),
        answer(200, {"messages": [second], "nextCursor": None}),
        answer(200, {"messages": [first, second], "nextCursor": "c2"}),
        answer(200, {"messages": [third], "nextCursor": None}),
        answer(200, full),
        httpx.Response(200, content=transmitted, headers={"content-type": "message/rfc822"}),
        answer(204),
        refusal(404, "not_found"),
    )
    box = agental.sandboxes.get(ID)

    page = box.email.list()
    assert ([each.id for each in page.messages], page.next_cursor) == (["eml_9c41d0a7b2e65f38"], "c1")
    listed = page.messages[0]
    # from is a word of Python's, so what the API calls from is from_ here.
    assert (listed.from_, listed.to, listed.direction, listed.spam_score, listed.sent_by_program, listed.state) == ("dana@example.org", f"support@{MAIL_DOMAIN}", "received", 1.2, False, None)
    assert (listed.attachments[0].filename, listed.attachments[0].content_type, listed.attachments[0].size_bytes) == ("invoice.pdf", "application/pdf", 16)
    assert (listed.checks.spf, listed.checks.dkim, listed.checks.dmarc) == ("pass", "pass", "pass")
    assert (script.sent[1].method, str(script.sent[1].url)) == ("GET", f"https://api.test{MAIL}/messages")
    assert [each.subject for each in box.email.list(cursor="c1", limit=1).messages] == ["older"]
    assert str(script.sent[2].url) == f"https://api.test{MAIL}/messages?cursor=c1&limit=1"

    # Every page is asked for in turn, each with the cursor the one before it gave, until one gives none.
    assert [each.id for each in box.email.all(limit=2)] == ["eml_9c41d0a7b2e65f38", "eml_0000000000000002", "eml_0000000000000003"]
    assert str(script.sent[3].url) == f"https://api.test{MAIL}/messages?limit=2"
    assert str(script.sent[4].url) == f"https://api.test{MAIL}/messages?cursor=c2&limit=2"

    read = box.email.get("eml_9c41d0a7b2e65f38")
    assert (read.from_, read.subject, read.message_id_header, read.text, read.html) == ("dana@example.org", "Re: invoice 1042", "<abc123@example.org>", "The invoice is attached.", None)
    assert (read.headers[0].name, read.headers[0].value) == ("subject", "Re: invoice 1042")
    assert (script.sent[5].method, script.sent[5].url.path) == ("GET", f"{MAIL}/messages/eml_9c41d0a7b2e65f38")

    assert box.email.raw("eml_9c41d0a7b2e65f38") == transmitted
    assert (script.sent[6].method, script.sent[6].url.path, script.sent[6].headers["accept"]) == ("GET", f"{MAIL}/messages/eml_9c41d0a7b2e65f38/raw", "message/rfc822")

    box.email.delete("eml_9c41d0a7b2e65f38")
    assert (script.sent[7].method, script.sent[7].url.path) == ("DELETE", f"{MAIL}/messages/eml_9c41d0a7b2e65f38")
    # A delete is not asked twice: the second answer would be that there is no such message.
    with pytest.raises(ApiError, match="not_found"):
        box.email.delete("eml_9c41d0a7b2e65f38")
    assert len(script.sent) == 9


def test_a_message_is_sent_with_a_key_of_its_own_asked_again_when_the_answer_is_lost_and_a_refusal_is_not() -> None:
    taken = message(id="eml_00000000000000aa", direction="sent", to="ada@example.com", subject="The build passed", attachments=[], sentByProgram=True, state="handed_over", **{"from": f"reports@{MAIL_DOMAIN}"})
    agental, script = scripted(
        answer(200, sandbox()),
        httpx.ConnectError("connection refused"),
        answer(200, taken),
        answer(202, taken),
        refusal(403, "recipient_not_allowed"),
        refusal(409, "mail_off"),
        refusal(429, "mail_limit_reached"),
    )
    box = agental.sandboxes.get(ID)

    said = box.email.send(
        "The build passed",
        "All 812 tests passed.",
        from_="reports",
        from_name="Nightly report",
        reply_to="eml_9c41d0a7b2e65f38",
        attachments=[SendEmailAttachment("log.txt", "b2sK", content_type="text/plain"), SendEmailAttachment("raw.bin", "AP8Q")],
    )
    assert (said.id, said.direction, said.from_, said.to, said.state) == ("eml_00000000000000aa", "sent", f"reports@{MAIL_DOMAIN}", "ada@example.com", "handed_over")
    assert len(script.sent) == 3
    assert (script.sent[1].method, script.sent[1].url.path) == ("POST", f"{MAIL}/messages")
    # Nobody is named: the message is for the account's own address, which the API knows. What was not said is not sent.
    assert script.body(1) == {
        "subject": "The build passed",
        "text": "All 812 tests passed.",
        "from": "reports",
        "fromName": "Nightly report",
        "replyTo": "eml_9c41d0a7b2e65f38",
        "attachments": [{"filename": "log.txt", "contentBase64": "b2sK", "contentType": "text/plain"}, {"filename": "raw.bin", "contentBase64": "AP8Q"}],
    }
    assert script.sent[1].headers["idempotency-key"].startswith("sdk-")
    assert script.sent[2].headers["idempotency-key"] == script.sent[1].headers["idempotency-key"]
    assert script.sent[2].content == script.sent[1].content

    # The caller's own key goes as the header, and is no part of the message.
    box.email.send("Again", "", to="ada@example.com", idempotency_key="nightly-2026-10-14")
    assert script.sent[3].headers["idempotency-key"] == "nightly-2026-10-14"
    assert script.body(3) == {"subject": "Again", "text": "", "to": "ada@example.com"}

    for status, code in ((403, "recipient_not_allowed"), (409, "mail_off"), (429, "mail_limit_reached")):
        with pytest.raises(ApiError) as refused:
            box.email.send("Hello", "hi", to="stranger@example.org")
        assert (refused.value.status, refused.value.code) == (status, code)
    assert len(script.sent) == 7


def test_a_sandboxs_mail_is_reached_by_its_id_without_reading_the_sandbox_and_the_accounts_mail_is_read() -> None:
    account = {
        "handle": "k7m2x9qd",
        "domain": "k7m2x9qd.agental.email",
        "limits": {"receivedPerDay": 1000, "receivedBytesPerDay": 1_000_000_000, "keptBytes": 5_000_000_000, "sentPerHour": 30, "sentPerDay": 200, "sentBytesPerDay": 1_000_000_000},
        "today": {"received": 2, "receivedBytes": 1024, "sent": 1, "sentBytes": 300},
        "keptBytes": 1324,
    }
    agental, script = scripted(answer(200, {"messages": [message()], "nextCursor": None}), refusal(403, "key_action_forbidden"), answer(200, account))
    # A key with email.read and email.send on one sandbox may ask for nothing but that sandbox's mail, so the first
    # request made is for the mail itself.
    mail = agental.sandboxes.email(ID)
    assert len(script.sent) == 0
    assert mail.list().messages[0].subject == "Re: invoice 1042"
    assert (script.sent[0].method, script.sent[0].url.path) == ("GET", f"{MAIL}/messages")
    with pytest.raises(ApiError) as limited:
        agental.sandboxes.get(ID)
    assert (limited.value.status, limited.value.code) == (403, "key_action_forbidden")

    read = agental.email()
    assert (read.handle, read.domain, read.kept_bytes) == ("k7m2x9qd", "k7m2x9qd.agental.email", 1324)
    assert (read.limits.received_per_day, read.limits.kept_bytes, read.limits.sent_per_hour, read.limits.sent_per_day) == (1000, 5_000_000_000, 30, 200)
    assert (read.today.received, read.today.received_bytes, read.today.sent, read.today.sent_bytes) == (2, 1024, 1, 300)
    assert (script.sent[2].method, script.sent[2].url.path) == ("GET", "/v1/email")


def quote(size: str, fee: int = 0, **changes: Any) -> dict[str, Any]:
    return {"size": size, "count": 1, "feeMicros": fee, "freeInSeconds": 0, "overRunningCount": False, **changes}


def burst(**changes: Any) -> dict[str, Any]:
    return {
        "enforced": True,
        "plan": "plan100",
        "limitsFrom": "plan",
        "limitsPlan": "plan100",
        "runningUnits": 100,
        "freeBurstUnits": 100,
        "runningMb": 8192,
        "capMb": 409600,
        "freeMb": 409600,
        "meterMb": 8192,
        "freeNowMb": 401408,
        "overMb": 0,
        "windowMinutes": 15,
        "feeMicrosPerUnit": 13500,
        "mayStart": True,
        "unpaid": False,
        "spentMicros": 0,
        "budgetMicros": 50_000_000,
        "budgetMonth": {"start": "2026-11-07T14:20:00.000Z", "end": "2026-12-07T14:20:00.000Z"},
        "budgetSet": False,
        "defaultBudgetMicros": 50_000_000,
        "nextStart": [quote("tiny"), quote("small"), quote("medium")],
        "quote": None,
        **changes,
    }


def limits(**changes: Any) -> dict[str, Any]:
    return {
        "now": burst(),
        "from": "2026-11-13T00:00:00.000Z",
        "to": "2026-11-13T10:00:00.000Z",
        "step": "10m",
        "series": [{"at": "2026-11-13T00:00:00.000Z", "runningMb": 4096, "peakRunningMb": 8192, "meterMb": 2048, "starts": 2, "feesMicros": 0, "refused": 1, "turnedAway": 1}],
        "bursts": [
            {
                "startedAt": "2026-11-13T09:42:00.000Z",
                "endedAt": None,
                "peakMeterMb": 819200,
                "feesMicros": 500_000,
                "starts": 30,
                "bySize": {"large": 30},
                "bySource": [{"kind": "runs-on", "name": "acme/web", "starts": 30, "feesMicros": 500_000}],
                "refused": {"running_count": 2},
            }
        ],
        "refused": {"total": 1, "byReason": [{"reason": "running_count", "code": "running_limit_reached", "count": 1}]},
        "turnedAway": {"total": 1, "room": 0, "account": 1},
        "speed": {"count": 2, "p50Ms": 900, "p90Ms": 1200, "p99Ms": 1200, "maxMs": 1200},
        "atRunningCountMs": 0,
        "peakRunningMb": 8192,
        "peakAt": "2026-11-13T00:05:00.000Z",
        **changes,
    }


def test_last_month_is_read_priced_on_every_plan_with_no_amount_where_a_plan_would_have_refused_it() -> None:
    month = {
        "period": {"start": "2026-10-01T00:00:00.000Z", "end": "2026-11-01T00:00:00.000Z"},
        "yours": "plan100",
        "plans": [
            {"planId": "free", "outcome": "not_allowed", "why": "running_count", "burstFeesMicros": None, "billMicros": None},
            {"planId": "plan100", "outcome": "worked", "why": None, "burstFeesMicros": 640_000_000, "billMicros": 820_000_000},
        ],
    }
    agental, script = scripted(answer(200, month), answer(200, {"period": None, "yours": None, "plans": []}))
    read = agental.replay_last_month()
    assert read.period is not None
    assert (read.period.start, read.yours, read.plans[0].why, read.plans[1].bill_micros) == ("2026-10-01T00:00:00.000Z", "plan100", "running_count", 820_000_000)
    assert (script.sent[0].method, script.sent[0].url.path) == ("GET", "/v1/burst/replay")
    assert agental.replay_last_month().period is None


def test_the_limits_is_read_over_today_or_a_range_and_its_budget_is_set_and_cleared() -> None:
    agental, script = scripted(
        answer(200, limits()),
        answer(200, limits(step="hour")),
        answer(200, burst(budgetMicros=0, budgetSet=True)),
        httpx.ConnectError("lost"),
        answer(200, burst()),
    )
    read = agental.limits()
    assert (read.now.running_units, read.now.free_burst_units, read.now.next_start[2].size, read.from_, read.step) == (100, 100, "medium", "2026-11-13T00:00:00.000Z", "10m")
    assert (read.series[0].peak_running_mb, read.bursts[0].ended_at, read.bursts[0].by_source[0].name, read.bursts[0].refused) == (8192, None, "acme/web", {"running_count": 2})
    assert (read.series[0].turned_away, read.turned_away.account) == (1, 1)
    assert (read.refused.total, read.refused.by_reason[0].reason, read.speed.p50_ms, read.peak_at) == (1, "running_count", 900, "2026-11-13T00:05:00.000Z")
    assert (script.sent[0].method, script.sent[0].url.path, script.sent[0].url.query) == ("GET", "/v1/limits", b"")
    # The budget's month is the account's own billing month, which need not start on the 1st.
    assert read.now.budget_month is not None and read.now.budget_month.start == "2026-11-07T14:20:00.000Z"
    agental.limits(from_=datetime(2026, 11, 6, tzinfo=timezone.utc), to="2026-11-13T00:00:00Z", step="hour")
    assert script.sent[1].url.params["from"].startswith("2026-11-06T00:00:00")
    assert (script.sent[1].url.params["to"], script.sent[1].url.params["step"]) == ("2026-11-13T00:00:00Z", "hour")
    assert "range" not in script.sent[1].url.params

    assert agental.set_limits_budget(0).budget_micros == 0
    assert (script.sent[2].method, script.sent[2].url.path, script.body(2)) == ("PUT", "/v1/limits/budget", {"budgetMicros": 0})
    # Setting a budget twice sets it once, so a lost answer is sent again.
    assert agental.set_limits_budget(None).budget_set is False
    assert script.body(4) == {"budgetMicros": None}


def test_a_create_fork_and_start_send_the_most_they_may_pay_and_say_what_they_paid() -> None:
    agental, script = scripted(
        answer(201, sandbox(), **{"Agental-Burst-Fee": "32000"}),
        answer(201, sandbox(id="sbx_fork000000000000"), **{"Agental-Burst-Fee": "0"}),
        answer(200, sandbox(), **{"Agental-Burst-Fee": "8000"}),
        answer(200, sandbox()),
    )
    made = agental.sandboxes.create(max_burst_fee_micros=50_000)
    assert (script.sent[0].headers["agental-max-burst-fee"], made.burst_fee_micros) == ("50000", 32_000)
    fork = made.fork(max_burst_fee_micros=0)
    assert (script.sent[1].url.path, script.sent[1].headers["agental-max-burst-fee"], fork.burst_fee_micros) == (f"/v1/sandboxes/{ID}/fork", "0", 0)
    made.start(max_burst_fee_micros=10_000)
    assert (script.sent[2].headers["agental-max-burst-fee"], made.burst_fee_micros) == ("10000", 8000)
    # Left out, no cap is sent, and an answer without the header says nothing of a fee.
    made.start()
    assert ("agental-max-burst-fee" in script.sent[3].headers, made.burst_fee_micros) == (False, None)
    with pytest.raises(AgentalError, match="whole number"):
        agental.sandboxes.create(max_burst_fee_micros=-1)
    assert len(script.sent) == 4


def burst_refusal(code: str, fee: int, after: int | None) -> httpx.Response:
    headers = {} if after is None else {"Retry-After": str(after)}
    return answer(
        429,
        {"error": {"code": code, "message": f"{code} it is", "feeMicros": fee, "retryAfterSeconds": after, "refusedLastHour": 3, "limitsUrl": "https://console.agental.io/limits"}},
        **headers,
    )


def test_a_start_refused_for_its_burst_says_what_it_would_cost_and_when_it_would_cost_nothing() -> None:
    agental, script = scripted(burst_refusal("burst_fee_too_high", 64_000, 240), burst_refusal("running_limit_reached", 0, None), refusal(409, "name_taken"))
    with pytest.raises(ApiError) as fee:
        agental.sandboxes.create(max_burst_fee_micros=0)
    assert (fee.value.status, fee.value.code, fee.value.fee_micros, fee.value.retry_after_seconds) == (429, "burst_fee_too_high", 64_000, 240)
    assert fee.value.code in BURST_REFUSALS
    with pytest.raises(ApiError) as running:
        agental.sandboxes.create()
    assert (running.value.code, running.value.fee_micros, running.value.retry_after_seconds) == ("running_limit_reached", 0, None)
    assert (running.value.refused_last_hour, running.value.limits_url) == (3, "https://console.agental.io/limits")
    with pytest.raises(ApiError) as other:
        agental.sandboxes.create()
    assert (other.value.fee_micros, other.value.retry_after_seconds, other.value.refused_last_hour, other.value.limits_url) == (None, None, None, None)
    assert len(script.sent) == 3


def test_asked_to_a_start_refused_for_its_burst_waits_until_it_would_cost_nothing_and_is_tried_once_more(monkeypatch: pytest.MonkeyPatch) -> None:
    slept: list[float] = []
    monkeypatch.setattr("agental._sync.time.sleep", slept.append)
    agental, script = scripted(
        burst_refusal("burst_fee_too_high", 64_000, 30),
        answer(201, sandbox(), **{"Agental-Burst-Fee": "0"}),
        burst_refusal("burst_budget_reached", 64_000, 60),
        answer(201, sandbox(id="sbx_fork000000000000")),
        burst_refusal("burst_fee_too_high", 8000, 5),
        answer(200, sandbox()),
    )
    made = agental.sandboxes.create(max_burst_fee_micros=0, max_burst_wait=60, idempotency_key="task-0002")
    assert made.burst_fee_micros == 0
    # The second try is the same create, with the same key and cap.
    assert (script.sent[1].headers["idempotency-key"], script.sent[1].headers["agental-max-burst-fee"]) == ("task-0002", "0")
    made.fork(max_burst_wait=60)
    made.start(max_burst_wait=60)
    assert script.sent[5].url.path == f"/v1/sandboxes/{ID}/start"
    assert slept == [30, 60, 5]


def test_a_start_is_not_tried_again_for_its_burst_unless_asked_past_the_wait_allowed_more_than_once_or_for_the_running_count(monkeypatch: pytest.MonkeyPatch) -> None:
    slept: list[float] = []
    monkeypatch.setattr("agental._sync.time.sleep", slept.append)
    agental, script = scripted(
        burst_refusal("burst_fee_too_high", 64_000, 0),
        burst_refusal("burst_fee_too_high", 64_000, 240),
        burst_refusal("burst_fee_too_high", 64_000, None),
        burst_refusal("running_limit_reached", 0, 0),
        burst_refusal("burst_budget_reached", 64_000, 0),
        burst_refusal("burst_budget_reached", 64_000, 0),
    )
    for wait in (None, 60, 60, 60, 60):
        with pytest.raises(ApiError):
            agental.sandboxes.create(max_burst_wait=wait)
    assert (len(script.sent), slept) == (6, [0])


def test_the_client_that_awaits_waits_out_a_burst_and_reads_the_burst_the_same(monkeypatch: pytest.MonkeyPatch) -> None:
    slept: list[float] = []

    async def no_sleep(seconds: float) -> None:
        slept.append(seconds)

    monkeypatch.setattr("agental._async.asyncio.sleep", no_sleep)
    script = Script(answer(200, limits()), burst_refusal("burst_fee_too_high", 64_000, 12), answer(201, sandbox(), **{"Agental-Burst-Fee": "0"}), answer(200, burst(spentMicros=0)))

    async def main() -> None:
        client = httpx.AsyncClient(transport=httpx.MockTransport(script))
        async with AsyncAgental("key_test", base_url="https://api.test", retry_delay=0, poll_interval=0, http_client=client) as agental:
            assert (await agental.limits()).now.budget_micros == 50_000_000
            box = await agental.sandboxes.create(max_burst_fee_micros=0, max_burst_wait=30)
            assert box.burst_fee_micros == 0
            assert (await agental.set_limits_budget(None)).spent_micros == 0

    asyncio.run(main())
    assert slept == [12]
    assert [(each.method, each.url.path) for each in script.sent] == [("GET", "/v1/limits"), ("POST", "/v1/sandboxes"), ("POST", "/v1/sandboxes"), ("PUT", "/v1/limits/budget")]


def test_the_usage_and_the_policy_say_what_mail_there_was_and_whether_there_is_any() -> None:
    usage = {"since": "2026-10-01T00:00:00.000Z", "until": "2026-10-14T00:00:00.000Z", "seconds": 60, "listCostMicros": 270, "currency": "usd", "cost": None, "billing": "not_configured"}
    by_sandbox = {"sandboxId": ID, "name": "agent-1", "received": 3, "sent": 1, "costMicros": 2000}
    policy = {"signup": "open", "forks": True, "ssh": False, "email": {"receiving": True, "sending": False, "domain": "agental.email"}}
    agental, _ = scripted(
        answer(200, sandbox()),
        answer(200, {**usage, "sandboxId": ID, "durationMs": 60_000, "mail": {"received": 3, "sent": 1, "costMicros": 2000}}),
        answer(200, {**usage, "mail": {"received": 3, "sent": 1, "costMicros": 2000, "sandboxes": [by_sandbox]}, "sandboxes": [], "keys": [], "days": []}),
        answer(200, policy),
    )
    of_one = agental.sandboxes.get(ID).usage().mail
    assert (of_one.received, of_one.sent, of_one.cost_micros) == (3, 1, 2000)
    of_all = agental.usage().mail
    assert (of_all.received, of_all.sent, of_all.cost_micros) == (3, 1, 2000)
    assert (of_all.sandboxes[0].sandbox_id, of_all.sandboxes[0].name, of_all.sandboxes[0].cost_micros) == (ID, "agent-1", 2000)
    offered = agental.policy().email
    assert (offered.receiving, offered.sending, offered.domain) == (True, False, "agental.email")


def test_the_policy_says_whether_a_variable_can_be_kept_out_of_its_sandbox() -> None:
    agental, _ = scripted(answer(200, {"signup": "open", "networkPolicy": True, "hiddenVariables": True}), answer(200, {"signup": "open", "hiddenVariables": False}))
    assert agental.policy().hidden_variables is True
    assert agental.policy().hidden_variables is False


def test_usage_takes_several_keys_and_reads_each_day_apart_and_each_hour() -> None:
    usage = {"since": "2026-10-01T00:00:00.000Z", "until": "2026-10-14T00:00:00.000Z", "seconds": 3600, "listCostMicros": 18000, "currency": "usd", "cost": None, "billing": "not_configured"}
    day = {
        "day": "2026-10-09",
        "seconds": 3600,
        "listCostMicros": 18000,
        "stopped": {"seconds": 7200, "listCostMicros": 1620},
        "snapshots": {"chargedSeconds": 0, "listCostMicros": 0},
        "mail": {"received": 2, "sent": 0, "costMicros": 1000},
    }
    hour = {"hour": "2026-10-09T02:00:00.000Z", "sandboxes": 2, "seconds": 3600, "listCostMicros": 18000}
    agental, script = scripted(
        answer(200, {**usage, "mail": {"received": 2, "sent": 0, "costMicros": 1000, "sandboxes": []}, "sandboxes": [], "keys": [], "days": [day], "hours": [hour]}),
        answer(200, {**usage, "mail": {"received": 0, "sent": 0, "costMicros": 0, "sandboxes": []}, "sandboxes": [], "keys": [], "days": []}),
    )
    read = agental.usage(api_key_id=["key_1", "console"])
    assert script.sent[0].url.params["apiKeyId"] == "key_1,console"
    first = read.days[0]
    assert first.stopped is not None and first.mail is not None and first.snapshots is not None
    assert (first.stopped.list_cost_micros, first.mail.cost_micros, first.snapshots.charged_seconds) == (1620, 1000, 0)
    assert read.hours is not None
    assert (read.hours[0].hour, read.hours[0].sandboxes) == ("2026-10-09T02:00:00.000Z", 2)
    # An API from before hours answers without them.
    older = agental.usage(api_key_id="key_1")
    assert script.sent[1].url.params["apiKeyId"] == "key_1"
    assert older.hours is None


def test_the_client_that_awaits_reads_and_sends_mail_the_same() -> None:
    transmitted = b"From: \xff\x00\r\n"
    taken = message(id="eml_00000000000000aa", direction="sent", state="accepted")
    script = Script(
        answer(200, {"enabled": True, "enabledAt": "2026-10-14T00:00:00.000Z", "domain": MAIL_DOMAIN}),
        answer(200, {"messages": [message()], "nextCursor": "c1"}),
        answer(200, {"messages": [message(id="eml_0000000000000002")], "nextCursor": None}),
        httpx.Response(200, content=transmitted, headers={"content-type": "message/rfc822"}),
        httpx.ConnectError("connection refused"),
        answer(200, taken),
        answer(200, {"handle": None, "domain": None, "limits": {}, "today": {}, "keptBytes": 0}),
    )

    async def main() -> None:
        client = httpx.AsyncClient(transport=httpx.MockTransport(script))
        async with AsyncAgental("key_test", base_url="https://api.test", retry_delay=0, poll_interval=0, http_client=client) as agental:
            mail = agental.sandboxes.email(ID)
            assert (await mail.enable()).enabled is True
            assert [each.id async for each in mail.all()] == ["eml_9c41d0a7b2e65f38", "eml_0000000000000002"]
            assert await mail.raw("eml_9c41d0a7b2e65f38") == transmitted
            assert (await mail.send("The build passed", "All 812 tests passed.")).state == "accepted"
            assert (await agental.email()).handle is None

    asyncio.run(main())
    assert len(script.sent) == 7
    assert (script.sent[0].method, script.sent[0].url.path) == ("PUT", MAIL)
    assert script.sent[2].url.params["cursor"] == "c1"
    assert script.sent[4].headers["idempotency-key"] == script.sent[5].headers["idempotency-key"]
    assert script.body(5) == {"subject": "The build passed", "text": "All 812 tests passed."}


def reading(**changes: Any) -> dict[str, Any]:
    return {
        "at": "2026-10-14T16:00:00.000Z",
        "cpuUtilization": 0.25,
        "memoryUsedBytes": 536870912,
        "memoryTotalBytes": 2147483648,
        "diskUsedBytes": 1073741824,
        "diskTotalBytes": 10737418240,
        "networkReceivedBytesPerSecond": 1200,
        "networkSentBytesPerSecond": 300,
        "diskReadBytesPerSecond": 0,
        "diskWrittenBytesPerSecond": 4096,
        **changes,
    }


def test_a_sandboxs_readings_every_sandboxs_at_one_moment_and_how_many_were_running_are_asked_for_with_what_was_given() -> None:
    read = {"sandboxId": ID, "since": "2026-10-14T15:00:00.000Z", "until": "2026-10-14T16:00:00.000Z", "stepSeconds": 60, "keptDays": 15, "points": [reading(cpuUtilization=None)], "complete": False}
    moment = {
        "at": "2026-10-14T09:35:00.000Z",
        "sandboxes": [
            {"sandboxId": ID, "name": "agent-1", "size": "small", "reading": reading()},
            {"sandboxId": "sbx_stopped000000000", "name": "agent-2", "size": "medium", "reading": None},
        ],
        "complete": False,
    }
    counted = {"since": "2026-10-13T16:00:00.000Z", "until": "2026-10-14T16:00:00.000Z", "stepSeconds": 300, "points": [{"at": "2026-10-14T16:00:00.000Z", "running": 2}]}
    agental, script = scripted(
        answer(200, sandbox()),
        answer(200, read),
        answer(200, read),
        answer(200, moment),
        answer(200, moment),
        answer(200, counted),
        answer(200, counted),
        refusal(501, "metrics_unavailable"),
        refusal(501, "metrics_unavailable"),
        refusal(503, "metrics_unreadable"),
        refusal(400, "invalid_request"),
    )
    box = agental.sandboxes.get(ID)

    # With nothing given nothing is asked for, and the API reads the stretch it reads by itself.
    whole = box.metrics()
    assert (script.sent[1].method, str(script.sent[1].url)) == ("GET", f"https://api.test/v1/sandboxes/{ID}/metrics")
    assert (whole.sandbox_id, whole.since, whole.until, whole.step_seconds, whole.kept_days) == (ID, "2026-10-14T15:00:00.000Z", "2026-10-14T16:00:00.000Z", 60, 15)
    # A datetime is sent as the moment it is, and a string as it was given.
    some = box.metrics(since=datetime(2026, 10, 14, 15, tzinfo=timezone.utc), until="2026-10-14T16:00:00Z", step_seconds=60)
    assert str(script.sent[2].url) == f"https://api.test/v1/sandboxes/{ID}/metrics?since=2026-10-14T15%3A00%3A00%2B00%3A00&until=2026-10-14T16%3A00%3A00Z&stepSeconds=60"
    # A figure the server did not have is None, and a server that did not answer is said as the API said it.
    assert (some.points[0].at, some.points[0].cpu_utilization, some.points[0].memory_used_bytes) == ("2026-10-14T16:00:00.000Z", None, 536870912)
    assert some.points[0].disk_written_bytes_per_second == 4096
    assert some.complete is False

    now = agental.metrics()
    assert (script.sent[3].method, str(script.sent[3].url)) == ("GET", "https://api.test/v1/metrics")
    first, stopped = now.sandboxes
    assert (first.sandbox_id, first.name, first.size) == (ID, "agent-1", "small")
    assert first.reading is not None and first.reading.cpu_utilization == 0.25
    # A sandbox that was stopped then has no reading.
    assert (stopped.name, stopped.reading) == ("agent-2", None)
    assert now.complete is False
    agental.metrics(at=datetime(2026, 10, 14, 9, 35, tzinfo=timezone.utc))
    assert str(script.sent[4].url) == "https://api.test/v1/metrics?at=2026-10-14T09%3A35%3A00%2B00%3A00"

    ran = agental.running_over_time()
    assert (script.sent[5].method, str(script.sent[5].url)) == ("GET", "https://api.test/v1/metrics/running")
    assert (ran.step_seconds, ran.points[0].at, ran.points[0].running) == (300, "2026-10-14T16:00:00.000Z", 2)
    agental.running_over_time(since="2026-10-13T16:00:00Z", until=datetime(2026, 10, 14, 16, tzinfo=timezone.utc), step_seconds=300)
    assert str(script.sent[6].url) == "https://api.test/v1/metrics/running?since=2026-10-13T16%3A00%3A00Z&until=2026-10-14T16%3A00%3A00%2B00%3A00&stepSeconds=300"

    # Where sandboxes are not read the API says so. Servers that did not answer are not asked again by the SDK.
    with pytest.raises(ApiError) as unread:
        box.metrics()
    assert (unread.value.status, unread.value.code) == (501, "metrics_unavailable")
    with pytest.raises(ApiError) as unread:
        agental.metrics()
    assert (unread.value.status, unread.value.code) == (501, "metrics_unavailable")
    with pytest.raises(ApiError) as silent:
        box.metrics()
    assert (silent.value.status, silent.value.code) == (503, "metrics_unreadable")
    assert len(script.sent) == 10
    with pytest.raises(ApiError) as wrong:
        agental.running_over_time(since="2026-10-14T16:00:00Z", until="2026-10-14T15:00:00Z")
    assert wrong.value.status == 400


def collector(**changes: Any) -> dict[str, Any]:
    return {
        "endpoint": "https://otlp.example.com",
        "headers": ["x-key"],
        "lastExportAt": None,
        "lastError": None,
        "createdAt": "2026-10-14T09:00:00.000Z",
        "updatedAt": "2026-10-14T09:00:00.000Z",
        **changes,
    }


def test_a_collector_is_read_set_tried_and_removed_by_calls_of_their_own() -> None:
    failed = collector(lastExportAt="2026-10-14T09:01:00.000Z", lastError={"message": "The collector answered 403.", "status": 403, "at": "2026-10-14T09:02:00.000Z"})
    agental, script = scripted(
        answer(200, {"telemetry": None}),
        answer(200, {"telemetry": collector()}),
        httpx.ConnectError("connection refused"),
        answer(200, {"telemetry": collector(headers=[])}),
        answer(200, {"telemetry": failed}),
        answer(200, {"ok": False, "status": 401, "message": "The collector answered 401."}),
        httpx.ConnectError("connection refused"),
        answer(204),
        refusal(404, "not_found"),
        refusal(501, "telemetry_unavailable"),
    )

    # None is set at first.
    assert agental.get_telemetry() is None
    assert (script.sent[0].method, str(script.sent[0].url), script.sent[0].content) == ("GET", "https://api.test/v1/telemetry", b"")

    # The headers' values are sent, and only their names come back.
    made = agental.set_telemetry("https://otlp.example.com", headers={"x-key": "secret"})
    assert (made.endpoint, made.headers, made.last_export_at, made.last_error) == ("https://otlp.example.com", ["x-key"], None, None)
    assert (made.created_at, made.updated_at) == ("2026-10-14T09:00:00.000Z", "2026-10-14T09:00:00.000Z")
    assert (script.sent[1].method, script.sent[1].url.path, script.body(1)) == ("PUT", "/v1/telemetry", {"endpoint": "https://otlp.example.com", "headers": {"x-key": "secret"}})
    # Without headers none are sent. A set whose answer is lost is sent again: setting a collector twice does what
    # setting it once does.
    assert agental.set_telemetry("https://otlp.example.com").headers == []
    assert (script.sent[2].method, script.body(2), script.body(3)) == ("PUT", {"endpoint": "https://otlp.example.com"}, {"endpoint": "https://otlp.example.com"})

    # How the last export went is said as the API said it.
    read = agental.get_telemetry()
    assert read is not None and read.last_export_at == "2026-10-14T09:01:00.000Z"
    assert read.last_error is not None
    assert (read.last_error.message, read.last_error.status, read.last_error.at) == ("The collector answered 403.", 403, "2026-10-14T09:02:00.000Z")

    # A try sends nothing of the caller's, and a collector that refused it is an answer, not an error.
    tried = agental.test_telemetry()
    assert (tried.ok, tried.status, tried.message) == (False, 401, "The collector answered 401.")
    assert (script.sent[5].method, script.sent[5].url.path, script.sent[5].content) == ("POST", "/v1/telemetry/test", b"")
    # One whose answer is lost is not sent again, because each try sends the collector an export.
    with pytest.raises(AgentalConnectionError):
        agental.test_telemetry()
    assert len(script.sent) == 7

    agental.delete_telemetry()
    assert (script.sent[7].method, script.sent[7].url.path, script.sent[7].content) == ("DELETE", "/v1/telemetry", b"")
    # When none is set there is nothing to remove, and the API says so.
    with pytest.raises(ApiError) as missing:
        agental.delete_telemetry()
    assert (missing.value.status, missing.value.code) == (404, "not_found")
    # Where nothing is sent to a collector the API says that too.
    with pytest.raises(ApiError) as unavailable:
        agental.get_telemetry()
    assert (unavailable.value.status, unavailable.value.code) == (501, "telemetry_unavailable")
    assert len(script.sent) == 10


def test_billing_is_read_and_a_top_up_or_a_plan_is_bought_by_the_checkout_call_which_is_never_sent_twice() -> None:
    standing = {
        "provider": "stripe",
        "testMode": True,
        "enforced": True,
        "autoReload": {"dollars": 50},
        "canAutoReload": True,
        "status": "active",
        "plan": {"id": "plan500", "dollarsPerMonth": 500, "includedMicros": 500_000_000, "sandboxesAtOnce": 1000, "sizes": ["tiny", "small", "medium", "large"], "burst": {"tier": 2, "perQuarterMb": 65536, "perHourMb": 196608}},
        "period": {"start": "2026-10-01T00:00:00.000Z", "end": "2026-11-01T00:00:00.000Z"},
        "free": None,
        "includedMicros": 500_000_000,
        "usedMicros": 2_000_000_000,
        "discount": {"micros": 15_000_000, "percent": 1.5, "next": {"fromMicros": 5_000_000_000, "percent": 3}},
        "mailMicros": 0,
        "topUpMicros": 215_000_000,
        "sandboxesAtOnce": 1000,
        "cancelAtPeriodEnd": False,
        "canRun": True,
        "reason": None,
    }
    prices = {
        "currency": "usd",
        "interval": "hour",
        "label": "list price",
        "note": "These are list prices per hour.",
        "plans": [{"size": "small", "vcpu": 2, "memoryMb": 4096, "diskGb": 40, "listPriceMicrosPerHour": 18000, "currency": "usd", "label": "list price"}],
        "tiers": [
            {"id": "free", "dollarsPerMonth": 0, "includedMicros": 0, "runningUnits": 20, "freeBurstUnits": 20, "sizes": ["tiny", "small"]},
            {"id": "plan100", "dollarsPerMonth": 100, "includedMicros": 100_000_000, "sandboxesAtOnce": 100, "sizes": ["tiny", "small", "medium"], "burst": {"tier": 1, "perQuarterMb": 16384, "perHourMb": 49152}},
            # As plans v2 sends a plan: who it takes, whether it is sold, and how it is billed.
            {"id": "business", "dollarsPerMonth": 500, "includedMicros": 0, "runningUnits": 2000, "freeBurstUnits": 6000, "sizes": ["tiny", "small"], "people": None, "forSale": True, "billing": "postpaid", "usageFeePercent": 10, "minimumFeeMicros": 500_000_000},
        ],
        "storage": {"stoppedPercent": 0, "freeSnapshots": 10, "snapshotMicrosPerHour": 2329, "stoppedMicrosPerGbMonth": 50_000, "stoppedFreeDays": 14, "bucketMicrosPerGbMonth": 20_000},
        # One as an API older than the bonus sends it, and one with it.
        "topUps": [{"id": "topup50", "dollars": 50, "micros": 50_000_000}, {"id": "topup500", "dollars": 500, "micros": 537_000_000, "bonusMicros": 37_000_000, "bonusPercent": 7.4}],
        "topUpRange": {"minDollars": 15, "maxDollars": 100_000},
        "topUpBonus": {"fromDollars": 200, "fromPercent": 2, "toDollars": 10_000, "toPercent": 25},
        "volumeDiscount": [{"fromMicros": 0, "percent": 0}, {"fromMicros": 1_000_000_000, "percent": 1.5}],
        "free": {"planId": "free", "allowanceMicros": 5_000_000, "unpaidUnits": 2},
    }
    agental, script = scripted(
        answer(200, prices),
        answer(200, standing),
        answer(200, {"url": "https://pay.example/topup777", "changed": False}),
        httpx.ConnectError("connection refused"),
        answer(200, {"url": None, "changed": True}),
    )

    listed = agental.prices()
    # What an older API still sends, the volume discount and the plans' tiers, is left unread.
    assert listed.top_ups[0].dollars == 50 and not hasattr(listed, "volume_discount")
    assert (listed.top_ups[0].bonus_micros, listed.top_ups[1].micros, listed.top_ups[1].bonus_micros, listed.top_ups[1].bonus_percent) == (None, 537_000_000, 37_000_000, 7.4)
    assert listed.top_up_range is not None and (listed.top_up_range.min_dollars, listed.top_up_range.max_dollars) == (15, 100_000)
    assert listed.top_up_bonus is not None and (listed.top_up_bonus.from_dollars, listed.top_up_bonus.to_percent) == (200, 25)
    assert (listed.plans[0].list_price_micros_per_hour, listed.free.plan_id, listed.free.allowance_micros, listed.free.unpaid_units) == (18000, "free", 5_000_000, 2)
    assert (listed.tiers[0].id, listed.tiers[0].dollars_per_month, listed.tiers[0].sizes) == ("free", 0, ["tiny", "small"])
    assert not hasattr(listed.tiers[1], "burst") and not hasattr(listed.tiers[1], "sandboxes_at_once")
    assert (listed.tiers[1].billing, listed.tiers[1].for_sale, listed.tiers[1].usage_fee_percent) == (None, None, None)
    business = listed.tiers[2]
    assert (business.people, business.for_sale, business.billing, business.usage_fee_percent, business.minimum_fee_micros) == (None, True, "postpaid", 10, 500_000_000)
    assert listed.storage is not None and listed.storage.bucket_micros_per_gb_month == 20_000
    assert (script.sent[0].method, script.sent[0].url.path) == ("GET", "/v1/billing/plans")
    read = agental.billing()
    assert read.plan is not None and read.plan.included_micros == 500_000_000
    assert read.top_up_micros == 215_000_000 and not hasattr(read, "discount")
    assert read.auto_reload is not None and (read.auto_reload.dollars, read.can_auto_reload) == (50, True)
    assert read.free is None
    assert (script.sent[1].method, script.sent[1].url.path) == ("GET", "/v1/billing")

    bought = agental.checkout(top_up=777)
    assert (bought.url, bought.changed) == ("https://pay.example/topup777", False)
    assert (script.sent[2].method, script.sent[2].url.path, script.body(2)) == ("POST", "/v1/billing/checkout", {"topUp": 777})
    # A checkout whose answer is lost is not sent again: a plan change is made at once.
    with pytest.raises(AgentalConnectionError):
        agental.checkout(plan="pro")
    assert len(script.sent) == 4
    assert agental.checkout(plan="pro").changed is True
    assert script.body(4) == {"plan": "pro"}
    with pytest.raises(ValueError):
        agental.checkout(plan="plan100", top_up=50)
    with pytest.raises(ValueError):
        agental.checkout(top_up=50, card=True)
    with pytest.raises(ValueError):
        agental.checkout()
    assert len(script.sent) == 5


def test_billing_on_business_says_what_the_month_billed_after_it_comes_to_so_far() -> None:
    standing = {
        "provider": "stripe",
        "testMode": False,
        "enforced": True,
        "status": "active",
        "plan": {"id": "business", "dollarsPerMonth": 500, "includedMicros": 0, "runningUnits": 2000, "freeBurstUnits": 6000, "sizes": ["tiny", "small"], "people": None, "forSale": True, "billing": "postpaid", "usageFeePercent": 10, "minimumFeeMicros": 500_000_000},
        "period": {"start": "2026-11-01T00:00:00.000Z", "end": "2026-12-01T00:00:00.000Z"},
        "free": None,
        "includedMicros": 0,
        "usedMicros": 8_000_000_000,
        "mailMicros": 0,
        "topUpMicros": 0,
        "cancelAtPeriodEnd": False,
        "canRun": True,
        "reason": None,
        "postpaid": {"creditsMicros": 40_000_000, "invoicedMicros": 7_960_000_000, "usageFeeMicros": 300_000_000, "totalMicros": 8_260_000_000},
    }
    agental, _ = scripted(answer(200, standing), answer(200, {**standing, "postpaid": None}))
    read = agental.billing()
    assert read.plan is not None and (read.plan.billing, read.plan.usage_fee_percent) == ("postpaid", 10)
    assert read.postpaid is not None
    assert (read.postpaid.credits_micros, read.postpaid.invoiced_micros, read.postpaid.usage_fee_micros, read.postpaid.total_micros) == (40_000_000, 7_960_000_000, 300_000_000, 8_260_000_000)
    assert agental.billing().postpaid is None


def test_on_the_free_plan_billing_says_whether_a_card_is_saved_and_checkout_saves_one() -> None:
    standing = {
        "provider": "stripe",
        "testMode": True,
        "enforced": True,
        "needsPlan": True,
        "autoReload": None,
        "canAutoReload": False,
        "status": "none",
        "plan": {"id": "free", "dollarsPerMonth": 0, "includedMicros": 0, "runningUnits": 20, "freeBurstUnits": 20, "sizes": ["tiny", "small"]},
        "period": {"start": "2026-11-01T00:00:00.000Z", "end": "2026-12-01T00:00:00.000Z"},
        "free": {"cardSaved": False, "paid": False, "unpaidUnits": 2},
        "includedMicros": 0,
        "usedMicros": 0,
        "mailMicros": 0,
        "topUpMicros": 0,
        "cancelAtPeriodEnd": False,
        "canRun": False,
        "reason": "billing_required",
        "lapse": None,
    }
    agental, script = scripted(
        answer(200, standing),
        answer(200, {"url": "https://pay.example/card", "changed": False}),
        answer(409, {"error": {"code": "card_saved", "message": "This account has a card saved already. Change it in the billing portal."}}),
    )
    read = agental.billing()
    assert read.plan is not None and read.plan.id == "free"
    assert read.free is not None and (read.free.card_saved, read.free.paid, read.free.unpaid_units) == (False, False, 2)
    assert (read.needs_plan, read.can_run, read.reason) == (True, False, "billing_required")
    saved = agental.checkout(card=True)
    assert (saved.url, saved.changed) == ("https://pay.example/card", False)
    assert script.body(1) == {"card": True}
    with pytest.raises(ApiError) as refused:
        agental.checkout(card=True)
    assert (refused.value.status, refused.value.code) == (409, "card_saved")


def test_the_auto_reload_is_set_and_turned_off_by_one_call_which_sends_the_dollars_or_none() -> None:
    agental, script = scripted(answer(200, {"autoReload": {"dollars": 50}}), answer(200, {"autoReload": None}))
    on = agental.set_auto_reload(50)
    assert on.auto_reload is not None and on.auto_reload.dollars == 50
    assert (script.sent[0].method, script.sent[0].url.path, script.body(0)) == ("PUT", "/v1/billing/auto-reload", {"dollars": 50})
    assert agental.set_auto_reload(None).auto_reload is None
    assert script.body(1) == {"dollars": None}


def test_the_invoices_are_read_a_page_at_a_time_and_the_card_in_one_call() -> None:
    invoice = {
        "id": "in_2",
        "number": "AG-0002",
        "createdAt": "2026-11-09T10:00:00.000Z",
        "status": "paid",
        "description": "agental credits",
        "currency": "usd",
        "totalMicros": 100_000_000,
        "taxMicros": 0,
        "amountPaidMicros": 100_000_000,
        "pageUrl": None,
        "pdfUrl": None,
    }
    card = {"card": {"brand": "visa", "last4": "4242", "expMonth": 8, "expYear": 2028, "wallet": None}}
    agental, script = scripted(
        answer(200, {"invoices": [invoice], "next": "in_2"}),
        answer(200, {"invoices": [], "next": None}),
        answer(200, card),
        answer(200, {"card": None}),
        answer(200, {"invoices": [invoice], "next": "in_2"}),
        answer(200, {"invoices": [], "next": "in_1"}),
        answer(200, {"invoices": [{**invoice, "id": "in_0"}], "next": None}),
        answer(200, {"details": {"email": "billing@example.com", "name": "Example Ltd", "address": {"line1": "1 Vitosha Blvd", "line2": None, "city": "Sofia", "postalCode": "1000", "state": None, "country": "BG"}, "taxIds": [{"type": "eu_vat", "value": "BG123456789", "verification": "verified"}]}}),
        httpx.Response(200, content=b"%PDF-1.3", headers={"content-type": "application/pdf"}),
        answer(200, {"invoices": [{**invoice, "number": "1000000041", "pdfUrl": "/v1/billing/invoices/1000000041/pdf", "euros": {"baseMicros": 15_000_000, "taxMicros": 3_000_000, "totalMicros": 18_000_000, "ecbRate": {"usdPerEur": "1.0423", "date": "2026-12-10"}}, "creditNotes": [{"number": "1000000042", "createdAt": "2026-12-11T10:00:00.000Z", "reason": "refund", "totalMicros": -6_000_000, "taxMicros": -1_000_000, "euros": {"baseMicros": -5_000_000, "taxMicros": -1_000_000, "totalMicros": -6_000_000, "ecbRate": None}, "pdfUrl": "/v1/billing/invoices/1000000042/pdf"}]}], "next": None}),
    )
    page = agental.invoices(limit=1)
    assert ([one.id for one in page.invoices], page.next, page.invoices[0].total_micros) == (["in_2"], "in_2", 100_000_000)
    assert (script.sent[0].method, script.sent[0].url.path, dict(script.sent[0].url.params)) == ("GET", "/v1/billing/invoices", {"limit": "1"})
    assert agental.invoices(starting_after="in_2").next is None
    assert dict(script.sent[1].url.params) == {"startingAfter": "in_2"}
    paying = agental.card()
    assert paying.card is not None and (paying.card.brand, paying.card.last4, paying.card.exp_year) == ("visa", "4242", 2028)
    assert script.sent[2].url.path == "/v1/billing/card"
    assert agental.card().card is None
    # A page may come back empty, drafts being left out, and still have a next: every page is read to the last.
    assert [one.id for one in agental.all_invoices(limit=1)] == ["in_2", "in_0"]
    assert dict(script.sent[6].url.params) == {"limit": "1", "startingAfter": "in_1"}
    details = agental.billing_details().details
    assert details is not None and details.address is not None
    assert (details.name, details.address.postal_code, details.tax_ids[0].value) == ("Example Ltd", "1000", "BG123456789")
    # agental's invoice or credit note, by its number, as the bytes of its PDF.
    assert agental.invoice_pdf("1000000042") == b"%PDF-1.3"
    assert (script.sent[8].url.path, script.sent[8].headers["accept"]) == ("/v1/billing/invoices/1000000042/pdf", "application/pdf")
    # A paid one carries its euros and the credit notes against it; an older answer without them reads as none.
    issued = agental.invoices().invoices[0]
    assert issued.euros is not None and issued.euros.ecb_rate is not None and issued.euros.ecb_rate.usd_per_eur == "1.0423"
    assert [(note.number, note.reason, note.total_micros, note.euros.ecb_rate) for note in issued.credit_notes] == [("1000000042", "refund", -6_000_000, None)]
    assert page.invoices[0].credit_notes is None and page.invoices[0].euros is None
    assert script.sent[7].url.path == "/v1/billing/details"


def test_a_desktop_is_turned_on_with_the_screen_it_is_given_read_and_turned_off() -> None:
    on = {"enabled": True, "enabledAt": "2026-10-14T08:00:00.000Z", "running": True, "width": 1280, "height": 800, "display": ":0", "url": "https://3f9c2a17b8d04e6a51c0.agental.site/vnc.html?autoconnect=1&resize=scale&reconnect=1"}
    off = {"enabled": False, "enabledAt": None, "running": False, "width": None, "height": None, "display": None, "url": None}
    agental, script = scripted(answer(200, sandbox()), answer(200, on), answer(200, {**on, "width": 1920, "height": 1080}), answer(200, on), answer(200, off), refusal(409, "desktop_unavailable"))
    box = agental.sandboxes.get(ID)

    # With no size, no body is sent, and the API gives the screen the size it has or a new one's.
    assert box.desktop.on().url == on["url"]
    assert (script.sent[1].method, script.sent[1].url.path, script.sent[1].content) == ("PUT", f"/v1/sandboxes/{ID}/desktop", b"")
    assert box.desktop.on(width=1920, height=1080).width == 1920
    assert script.body(2) == {"width": 1920, "height": 1080}
    # Half a size is no size, and is refused before anything is sent.
    with pytest.raises(ValueError):
        box.desktop.on(width=1920)

    assert box.desktop.get().display == ":0"
    assert script.sent[3].method == "GET"
    assert box.desktop.off().enabled is False
    assert script.sent[4].method == "DELETE"

    # A machine that has no desktop is said as the API said it.
    with pytest.raises(ApiError) as refused:
        box.desktop.on()
    assert refused.value.code == "desktop_unavailable"
    assert len(script.sent) == 6


def test_a_browser_is_turned_on_with_or_without_a_window_read_and_turned_off() -> None:
    on = {"enabled": True, "enabledAt": "2026-10-14T08:00:00.000Z", "running": True, "headless": True, "cdpUrl": "wss://3f9c2a17b8d04e6a51c0.agental.site/devtools/browser", "localCdpUrl": "http://127.0.0.1:9222"}
    off = {"enabled": False, "enabledAt": None, "running": False, "headless": None, "cdpUrl": None, "localCdpUrl": None}
    agental, script = scripted(answer(200, sandbox()), answer(200, on), answer(200, {**on, "headless": False}), answer(200, on), answer(200, off), refusal(409, "desktop_not_running"))
    box = agental.sandboxes.get(ID)

    # With nothing said, no body is sent, and the API says whether Chrome has a window.
    assert box.browser.on().cdp_url == on["cdpUrl"]
    assert (script.sent[1].method, script.sent[1].url.path, script.sent[1].content) == ("PUT", f"/v1/sandboxes/{ID}/browser", b"")
    assert box.browser.on(headless=False).headless is False
    assert script.body(2) == {"headless": False}

    assert box.browser.get().local_cdp_url == "http://127.0.0.1:9222"
    assert script.sent[3].method == "GET"
    assert box.browser.off().enabled is False
    assert script.sent[4].method == "DELETE"

    # A browser that cannot be on the desktop is said as the API said it.
    with pytest.raises(ApiError) as refused:
        box.browser.on(headless=False)
    assert refused.value.code == "desktop_not_running"
    assert len(script.sent) == 6


def test_the_screen_is_pictured_as_bytes_and_the_pointer_and_keyboard_are_each_used_by_one_call_never_sent_twice() -> None:
    png = b"\x89PNG\r\n\x1a\n\x01\x02\x03"
    shot = {"mediaType": "image/png", "width": 1280, "height": 800, "base64": base64.b64encode(png).decode()}
    agental, script = scripted(answer(200, sandbox()), answer(200, shot), *[answer(204) for _ in range(7)], httpx.Response(502, text="<html>bad gateway</html>"))
    box = agental.sandboxes.get(ID)
    at = f"/v1/sandboxes/{ID}/desktop"

    assert box.desktop.screenshot() == png
    assert (script.sent[1].method, script.sent[1].url.path, script.sent[1].url.query) == ("GET", f"{at}/screenshot", b"encoding=base64")

    box.desktop.click(640, 400)
    box.desktop.click(640, 400, button="right", count=2)
    box.desktop.move(0, 799)
    box.desktop.drag((10, 20), (300, 400))
    box.desktop.scroll(640, 400, dy=-3)
    box.desktop.type("hello, world")
    box.desktop.key("ctrl+l")
    assert [(sent.method, sent.url.path[len(at) :], json.loads(sent.content)) for sent in script.sent[2:]] == [
        ("POST", "/click", {"x": 640, "y": 400, "button": "left", "count": 1}),
        ("POST", "/click", {"x": 640, "y": 400, "button": "right", "count": 2}),
        ("POST", "/move", {"x": 0, "y": 799}),
        ("POST", "/drag", {"from": {"x": 10, "y": 20}, "to": {"x": 300, "y": 400}, "button": "left"}),
        ("POST", "/scroll", {"x": 640, "y": 400, "dx": 0, "dy": -3}),
        ("POST", "/type", {"text": "hello, world"}),
        ("POST", "/key", {"keys": "ctrl+l"}),
    ]

    # A click a proxy cut off may have been made, so it is not made again.
    with pytest.raises(ProxyError):
        box.desktop.click(1, 1)
    assert len(script.sent) == 10


def test_the_desktops_tree_is_asked_for_as_the_options_say_and_read_into_its_models() -> None:
    tree = {
        "windows": [{"index": 0, "program": "Thunar", "title": "root - Thunar", "bounds": {"x": 0, "y": 27, "width": 650, "height": 514}, "active": True}],
        "elements": [
            {"index": 0, "window": 0, "role": "push button", "name": "Home", "bounds": {"x": 120, "y": 85, "width": 37, "height": 35}, "states": ["focused"]},
            {"index": 1, "window": 0, "role": "text", "name": "", "bounds": {"x": 157, "y": 85, "width": 448, "height": 35}, "value": "/root/"},
        ],
        "truncated": False,
    }
    agental, script = scripted(answer(200, sandbox()), answer(200, tree), answer(200, tree))
    box = agental.sandboxes.get(ID)
    at = f"/v1/sandboxes/{ID}/desktop/tree"
    read = box.desktop.tree()
    assert (script.sent[1].method, script.sent[1].url.path, script.sent[1].url.query) == ("GET", at, b"")
    assert read.windows[0].program == "Thunar" and read.windows[0].active is True
    assert read.elements[0].bounds.x == 120 and read.elements[0].states == ["focused"] and read.elements[0].value is None
    assert read.elements[1].value == "/root/" and read.elements[1].states is None
    assert read.truncated is False
    box.desktop.tree(window="Thunar", query="home", limit=50)
    assert dict(script.sent[2].url.params) == {"window": "Thunar", "query": "home", "limit": "50"}


def test_a_picture_is_asked_for_as_the_options_say_the_clipboard_is_read_and_written_and_links_are_made_listed_and_taken_away() -> None:
    jpeg = b"\xff\xd8\xff\xd9"
    shot = {"mediaType": "image/jpeg", "width": 320, "height": 200, "region": {"x": 100, "y": 50, "width": 640, "height": 400}, "base64": base64.b64encode(jpeg).decode()}
    link = {"id": "dln_4f1c2a9b0d3e7c55", "access": "view", "url": "https://8c41e07d2b9f6a1355de.routes.test/vnc.html?view_only=1", "createdAt": "2026-10-14T10:00:00.000Z", "expiresAt": "2026-10-14T10:10:00.000Z", "cutOnExpiry": True}
    agental, script = scripted(
        answer(200, sandbox()),
        answer(200, shot),
        answer(200, shot),
        answer(200, {"text": "copied — 世界"}),
        answer(204),
        answer(201, link),
        answer(200, {"links": [link]}),
        answer(204),
        httpx.Response(502, text="<html>bad gateway</html>"),
    )
    box = agental.sandboxes.get(ID)
    at = f"/v1/sandboxes/{ID}/desktop"

    assert box.desktop.screenshot(format="jpeg", quality=60, region=(100, 50, 640, 400), scale=0.5, cursor=False) == jpeg
    asked = script.sent[1].url
    assert asked.path == f"{at}/screenshot"
    assert dict(asked.params) == {"encoding": "base64", "format": "jpeg", "quality": "60", "scale": "0.5", "cursor": "false", "x": "100", "y": "50", "width": "640", "height": "400"}
    described = box.desktop.screenshot_base64(format="jpeg")
    assert (described.media_type, described.width, described.region.x, described.region.width) == ("image/jpeg", 320, 100, 640)

    assert box.desktop.clipboard() == "copied — 世界"
    assert (script.sent[3].method, script.sent[3].url.path) == ("GET", f"{at}/clipboard")
    box.desktop.set_clipboard("a long text")
    assert (script.sent[4].method, script.sent[4].url.path, json.loads(script.sent[4].content)) == ("PUT", f"{at}/clipboard", {"text": "a long text"})

    made = box.desktop.create_link("view")
    assert (made.id, made.access, made.cut_on_expiry) == (link["id"], "view", True)
    assert (script.sent[5].method, script.sent[5].url.path, json.loads(script.sent[5].content)) == ("POST", f"{at}/links", {"access": "view"})
    assert [each.id for each in box.desktop.links()] == [link["id"]]
    box.desktop.delete_link(link["id"])
    assert (script.sent[7].method, script.sent[7].url.path) == ("DELETE", f"{at}/links/{link['id']}")

    # A link a proxy cut off may have been made, so it is not made again.
    with pytest.raises(ProxyError):
        box.desktop.create_link("control", expires_in=3600, cut_on_expiry=False)
    assert json.loads(script.sent[8].content) == {"access": "control", "expiresIn": 3600, "cutOnExpiry": False}
    assert len(script.sent) == 9


@pytest.fixture
def external_controller(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Only these controller tests run outside the job VM's identity context."""
    monkeypatch.delenv("AGENTAL_SANDBOX_ID", raising=False)
    monkeypatch.delenv("AGENTAL_SANDBOX_TOKEN", raising=False)
    monkeypatch.delenv("AGENTAL_API_KEY", raising=False)
    monkeypatch.delenv("AGENTAL_API_URL", raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))


def test_external_ci_controller_requires_a_key_and_uses_the_job_key(monkeypatch: pytest.MonkeyPatch, external_controller: None) -> None:
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("AGENTAL_API_URL", "https://api.test")
    with pytest.raises(AgentalError, match="AGENTAL_API_KEY.*npx agental@latest"):
        Agental()
    monkeypatch.setenv("AGENTAL_API_KEY", "key_from_env")
    script = Script(answer(200, {"sandboxes": []}))
    with httpx.Client(transport=httpx.MockTransport(script)) as http, Agental(http_client=http) as agental:
        assert agental.sandboxes.list() == []
    assert script.sent[0].url.host == "api.test"
    assert script.sent[0].headers["authorization"] == "Bearer key_from_env"


def test_with_no_key_given_a_client_uses_the_agental_commands_sign_in_for_that_api_alone(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, external_controller: None
) -> None:
    (tmp_path / "agental").mkdir()
    (tmp_path / "agental" / "credentials.json").write_text(json.dumps({"apiUrl": "http://127.0.0.1:8742", "apiKey": "ag_signed_in_here"}))
    from agental import _core

    kept = _core.settings(None, None, 3, 1.0, 2.0)
    assert (kept.base_url, kept.api_key) == ("http://127.0.0.1:8742", "ag_signed_in_here")
    # A key given is the one used, at agental.io unless the API is named too.
    given = _core.settings("ag_given", None, 3, 1.0, 2.0)
    assert (given.base_url, given.api_key) == ("https://agental.io", "ag_given")
    # The kept key goes to its own API and no other.
    monkeypatch.setenv("AGENTAL_API_URL", "https://other.example")
    with pytest.raises(AgentalError, match="No API key"):
        Agental()


@pytest.mark.parametrize("sandbox_id,token", [(ID, ""), ("", f"ags_{ID}.1.synthetic"), (ID, f"ags_{ID}.1.synthetic")])
def test_ci_jobs_with_either_guest_marker_cannot_use_an_implicit_key_or_saved_sign_in(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, sandbox_id: str, token: str
) -> None:
    from agental import SandboxSelf

    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("AGENTAL_SANDBOX_ID", sandbox_id)
    monkeypatch.setenv("AGENTAL_SANDBOX_TOKEN", token)
    monkeypatch.setenv("AGENTAL_API_URL", "https://api.test")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    (tmp_path / "agental").mkdir()
    (tmp_path / "agental" / "credentials.json").write_text(json.dumps({"apiUrl": "https://api.test", "apiKey": "ag_saved"}))
    monkeypatch.setenv("AGENTAL_API_KEY", "ag_job")
    for client in (Agental, AsyncAgental):
        with pytest.raises(AgentalError, match="SandboxSelf"):
            client()
    monkeypatch.delenv("AGENTAL_API_KEY")
    for client in (Agental, AsyncAgental):
        with pytest.raises(AgentalError, match="SandboxSelf"):
            client()
    if not sandbox_id or not token:
        with pytest.raises(AgentalError, match="AGENTAL_SANDBOX_TOKEN"):
            SandboxSelf()


def test_guest_guild_uses_the_run_token_and_does_not_switch_identities_on_refusal(monkeypatch: pytest.MonkeyPatch) -> None:
    token = f"ags_{ID}.1.synthetic"
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("AGENTAL_SANDBOX_ID", ID)
    monkeypatch.setenv("AGENTAL_SANDBOX_TOKEN", token)
    monkeypatch.setenv("AGENTAL_API_URL", "https://api.test")
    monkeypatch.setenv("AGENTAL_API_KEY", "ag_job")
    monkeypatch.setenv("AGENTAL_GUILD_TOKEN", "agg_outside.synthetic")
    script = Script(answer(200, {"guilds": []}), refusal(401, "unauthorized"))
    with httpx.Client(transport=httpx.MockTransport(script)) as http, Agental(token, http_client=http) as agent:
        assert agent.guilds.mine() == []
        with pytest.raises(ApiError, match="unauthorized"):
            agent.guilds.mine()
    assert len(script.sent) == 2
    assert all(str(r.url) == "https://api.test/v1/guilds/mine" and r.headers["authorization"] == f"Bearer {token}" for r in script.sent)


def test_a_role_is_served_by_claude_haiku_in_one_call_and_its_runner_taken_away_in_another() -> None:
    runner = {"agent": "claude", "model": "haiku", "templateId": "tpl_1"}
    guild = {"id": "gld_1", "name": "shop", "brief": "", "roles": [{"name": "reviewer", "seats": 1, "onDelete": "keep", "claimMinutes": None, "postsPerMinute": None, "postsTo": None, "runner": runner}], "form": [], "templates": [], "paused": None, "createdAt": "t", "updatedAt": "t"}
    agental, script = scripted(answer(200, guild), answer(200, {**guild, "roles": [{**guild["roles"][0], "runner": None}]}))
    served = agental.guilds.set_runner("shop", "blog manager", agent="claude", model="haiku", template_name="guild-review").roles[0].runner
    assert served is not None and (served.agent, served.model, served.template_id) == ("claude", "haiku", "tpl_1")
    assert agental.guilds.delete_runner("shop", "reviewer").roles[0].runner is None
    assert [(one.method, one.url.raw_path.decode()) for one in script.sent] == [
        ("PUT", "/v1/guilds/shop/roles/blog%20manager/runner"),
        ("DELETE", "/v1/guilds/shop/roles/reviewer/runner"),
    ]
    assert json.loads(script.sent[0].content) == {"agent": "claude", "templateName": "guild-review", "model": "haiku"}


def test_a_roles_monthly_cap_is_sent_when_given_none_takes_it_away_and_it_is_read_with_what_was_spent() -> None:
    runner = {"agent": "claude", "model": "haiku", "templateId": "tpl_1", "monthlyCapMicros": 20_000_000, "spentThisMonthMicros": 1_500_000}
    guild = {"id": "gld_1", "name": "shop", "brief": "", "roles": [{"name": "reviewer", "seats": 1, "onDelete": "keep", "runner": runner}], "form": [], "templates": [], "createdAt": "t", "updatedAt": "t"}
    agental, script = scripted(answer(200, guild), answer(200, guild))
    served = agental.guilds.set_runner("shop", "reviewer", agent="claude", template_id="tpl_1", monthly_cap_micros=20_000_000).roles[0].runner
    assert served is not None and (served.monthly_cap_micros, served.spent_this_month_micros) == (20_000_000, 1_500_000)
    agental.guilds.set_runner("shop", "reviewer", agent="claude", template_id="tpl_1", monthly_cap_micros=None)
    assert [json.loads(one.content) for one in script.sent] == [
        {"agent": "claude", "templateId": "tpl_1", "monthlyCapMicros": 20_000_000},
        {"agent": "claude", "templateId": "tpl_1", "monthlyCapMicros": None},
    ]


def test_a_guild_is_made_attached_joined_listed_left_and_handed_over_by_calls_of_their_own() -> None:
    guild = {"id": "gld_1", "name": "marketing", "brief": "", "roles": [{"name": "reviewer", "seats": 2, "onDelete": "release"}], "form": [], "templates": [], "paused": None, "createdAt": "t", "updatedAt": "t"}
    member = {"id": "gmb_1", "name": "Atlas", "role": "reviewer", "answers": {}, "holder": "sandbox", "sandboxId": "sbx_1", "joinedAt": "t"}
    agental, script = scripted(
        answer(201, guild),
        answer(200, {"templateId": "tpl_1", "roles": ["reviewer"]}),
        answer(201, member),
        answer(200, {"members": [member]}),
        answer(200, {"guilds": [{"guild": guild, "rolesOpen": None, "held": [member]}]}),
        answer(200, {**member, "sandboxId": "sbx_2"}),
        httpx.Response(204),
    )
    made = agental.guilds.create("marketing", [{"name": "reviewer", "seats": 2}])
    assert made.roles[0].on_delete == "release"
    assert agental.guilds.attach("marketing", "tpl_1", ["reviewer"]).roles == ["reviewer"]
    assert agental.guilds.join("marketing", "Atlas", "reviewer").sandbox_id == "sbx_1"
    assert [one.name for one in agental.guilds.members("marketing")] == ["Atlas"]
    assert agental.guilds.mine()[0].held[0].name == "Atlas"
    assert agental.guilds.hand_over("marketing", "gmb_1", "sbx_2").sandbox_id == "sbx_2"
    agental.guilds.leave("marketing", "gmb_1")
    assert [(one.method, one.url.path) for one in script.sent] == [
        ("POST", "/v1/guilds"),
        ("PUT", "/v1/guilds/marketing/templates/tpl_1"),
        ("POST", "/v1/guilds/marketing/members"),
        ("GET", "/v1/guilds/marketing/members"),
        ("GET", "/v1/guilds/mine"),
        ("POST", "/v1/guilds/marketing/members/gmb_1/handover"),
        ("DELETE", "/v1/guilds/marketing/members/gmb_1"),
    ]
    assert script.body(0) == {"name": "marketing", "roles": [{"name": "reviewer", "seats": 2}]}
    assert script.body(2) == {"name": "Atlas", "role": "reviewer"}
    assert script.body(5) == {"sandboxId": "sbx_2"}


def test_a_guild_holder_shows_job_pause_separately_and_accepts_an_older_response() -> None:
    holder = {"state": "ready", "reason": None, "sandboxId": "sbx_1", "memberId": "gmb_1", "jobId": "job_1"}
    role = {"name": "reviewer", "seats": 2, "onDelete": "release", "holder": holder}
    guild = {"id": "gld_1", "name": "shop", "brief": "", "roles": [role], "form": [], "templates": [], "paused": None, "createdAt": "t", "updatedAt": "t"}
    paused = {**holder, "jobState": "paused", "jobPausedReason": "Its last 10 runs failed."}
    agental, _ = scripted(answer(200, guild), answer(200, {**guild, "roles": [{**role, "holder": paused}]}))
    older = agental.guilds.get("shop").roles[0].holder
    current = agental.guilds.get("shop").roles[0].holder
    assert older is not None and older.job_state is None
    assert current is not None and current.state == "ready"
    assert (current.job_state, current.job_paused_reason) == ("paused", "Its last 10 runs failed.")


def test_role_updates_distinguish_omission_from_clearing_and_identity_instructions_are_set_and_read() -> None:
    role = {"name": "reviewer", "seats": 2, "onDelete": "release"}
    guild = {"id": "gld_1", "name": "shop", "brief": "", "roles": [role], "form": [], "templates": [], "paused": None, "createdAt": "t", "updatedAt": "t"}
    role_instructions = "Check the tests."
    with_role_instructions = {**guild, "roles": [{**role, "instructions": role_instructions}]}
    member = {"id": "gmb_1", "name": "Atlas", "role": "reviewer", "answers": {}, "holder": "sandbox", "sandboxId": "sbx_1", "joinedAt": "t"}
    member_instructions = "Check the payment tests first."
    with_member_instructions = {**member, "instructions": member_instructions}
    agental, script = scripted(
        answer(201, with_role_instructions),
        answer(200, with_role_instructions),
        answer(200, guild),
        answer(200, with_member_instructions),
        answer(200, {"members": [with_member_instructions]}),
        answer(200, {"guilds": [{"guild": with_role_instructions, "rolesOpen": None, "held": [with_member_instructions]}]}),
        answer(200, member),
    )
    made = agental.guilds.create("shop", [{"name": "reviewer", "instructions": role_instructions}])
    assert made.roles[0].instructions == role_instructions
    updated = agental.guilds.update("shop", roles=[{"name": "reviewer", "seats": 2}])
    assert updated.roles[0].instructions == role_instructions
    cleared = agental.guilds.update("shop", roles=[{"name": "reviewer", "instructions": ""}])
    assert cleared.roles[0].instructions is None
    assert agental.guilds.set_member_instructions("shop", "gmb_1", member_instructions).instructions == member_instructions
    assert agental.guilds.members("shop")[0].instructions == member_instructions
    mine = agental.guilds.mine()[0]
    assert mine.guild.roles[0].instructions == role_instructions
    assert mine.held[0].instructions == member_instructions
    assert agental.guilds.set_member_instructions("shop", "gmb_1", "").instructions is None

    member_path = "/v1/guilds/shop/members/gmb_1/instructions"
    assert [(one.method, one.url.path) for one in script.sent] == [
        ("POST", "/v1/guilds"),
        ("PATCH", "/v1/guilds/shop"),
        ("PATCH", "/v1/guilds/shop"),
        ("PUT", member_path),
        ("GET", "/v1/guilds/shop/members"),
        ("GET", "/v1/guilds/mine"),
        ("PUT", member_path),
    ]
    assert script.body(0) == {"name": "shop", "roles": [{"name": "reviewer", "instructions": role_instructions}]}
    assert script.body(1) == {"roles": [{"name": "reviewer", "seats": 2}]}
    assert script.body(2) == {"roles": [{"name": "reviewer", "instructions": ""}]}
    assert script.body(3) == {"instructions": member_instructions}
    assert script.body(6) == {"instructions": ""}


def test_guarded_identity_instructions_send_the_prior_text_and_refuse_a_conflict() -> None:
    member = {"id": "gmb_1", "name": "Atlas", "role": "reviewer", "answers": {}, "holder": "sandbox", "sandboxId": "sbx_1", "joinedAt": "t"}
    instructions = "Check the payment tests."
    agental, script = scripted(
        answer(200, {**member, "instructions": instructions}),
        refusal(409, "guild_member_instructions_conflict"),
        httpx.Response(502, text="bad gateway"),
    )
    saved = agental.guilds.set_member_instructions("shop", "gmb_1", instructions, expected_instructions="")
    assert saved.instructions == instructions
    with pytest.raises(ApiError) as conflict:
        agental.guilds.set_member_instructions("shop", "gmb_1", "", expected_instructions="old instructions")
    assert conflict.value.code == "guild_member_instructions_conflict"
    with pytest.raises(ProxyError):
        agental.guilds.set_member_instructions("shop", "gmb_1", "", expected_instructions=instructions)

    assert [(one.method, one.url.path) for one in script.sent] == [
        ("PUT", "/v1/guilds/shop/members/gmb_1/instructions"),
    ] * 3
    assert [script.body(index) for index in range(3)] == [
        {"instructions": instructions, "expectedInstructions": ""},
        {"instructions": "", "expectedInstructions": "old instructions"},
        {"instructions": "", "expectedInstructions": instructions},
    ]


def test_a_guild_update_preview_supplies_the_revision_for_a_guarded_edit() -> None:
    base_revision = "a" * 64
    revision = "b" * 64
    plan = {
        "ok": True, "baseRevision": base_revision, "changes": ["brief"], "problems": [],
        "guild": {"brief": "Check the tests.", "roles": [], "form": []},
    }
    updated = {
        **plan["guild"], "id": "gld_1", "name": "shop", "templates": [], "paused": None,
        "createdAt": "t", "updatedAt": "t", "revision": revision,
    }
    agental, script = scripted(answer(200, plan), answer(200, updated), httpx.Response(502, text="bad gateway"))

    preview = agental.guilds.plan_update("shop", brief="Check the tests.")
    assert preview.ok and preview.changes == ["brief"]
    assert (preview.base_revision, preview.guild.brief) == (base_revision, "Check the tests.")
    assert agental.guilds.update("shop", brief="Check the tests.", expected_revision=preview.base_revision).revision == revision
    with pytest.raises(ProxyError):
        agental.guilds.update("shop", brief="Check the tests.", expected_revision=revision)
    assert [(one.method, one.url.path) for one in script.sent] == [
        ("POST", "/v1/guilds/shop/plan"),
        ("PATCH", "/v1/guilds/shop"),
        ("PATCH", "/v1/guilds/shop"),
    ]
    assert script.body(0) == {"brief": "Check the tests."}
    assert script.body(1) == {"brief": "Check the tests.", "expectedRevision": base_revision}


def test_a_guild_bucket_binding_is_read_set_and_cleared_by_calls_of_their_own() -> None:
    shared = {
        "binding": {"bucketId": "bkt_1", "prefix": "results", "region": "eu-central"},
        "templates": [{"templateId": "tpl_1", "access": "write", "reason": None}],
    }
    agental, script = scripted(answer(200, {"binding": None, "templates": None}), answer(200, shared), answer(204))
    empty = agental.guilds.bucket("shop")
    assert empty.binding is None and empty.templates is None
    configured = agental.guilds.set_bucket("shop", "bkt_1", prefix="results")
    binding = configured.binding
    assert binding is not None
    assert (binding.bucket_id, binding.prefix, binding.region) == ("bkt_1", "results", "eu-central")
    assert configured.templates is not None and configured.templates[0].access == "write"
    agental.guilds.clear_bucket("shop")
    assert [(one.method, one.url.path) for one in script.sent] == [
        ("GET", "/v1/guilds/shop/bucket"),
        ("PUT", "/v1/guilds/shop/bucket"),
        ("DELETE", "/v1/guilds/shop/bucket"),
    ]
    assert script.body(1) == {"bucketId": "bkt_1", "prefix": "results"}


def test_file_paths_are_sent_with_the_answer_and_paged_across_the_guild_or_for_one_request() -> None:
    file = {
        "id": "gfl_1", "requestId": "gms_1", "answerId": "gms_2", "memberId": "gmb_1",
        "bucketId": "bkt_1", "path": "résumé.pdf", "createdAt": "t",
    }
    message = {
        "id": "gms_2", "seq": 2, "channel": "general", "from": {"kind": "member", "memberId": "gmb_1", "name": "Atlas"},
        "to": None, "toRole": None, "text": "Done.", "createdAt": "t", "kind": "answer", "answers": "gms_1", "request": None,
    }
    agental, script = scripted(
        answer(201, message),
        answer(200, {"files": [file], "nextCursor": "gfl_1"}),
        answer(200, {"files": [], "nextCursor": None}),
        answer(200, {
            "files": [{**file, "sandboxPath": "results/résumé.pdf"}],
            "nextCursor": None,
            "sandboxBucket": "project-results",
        }),
    )
    posted = agental.guilds.post("shop", "Done.", as_="gmb_1", answers="gms_1", retry_key="reply-1", files=["résumé.pdf"])
    assert posted.id == "gms_2"
    assert script.body(0) == {"text": "Done.", "as": "gmb_1", "answers": "gms_1", "retryKey": "reply-1", "files": [{"path": "résumé.pdf"}]}
    page = agental.guilds.files("shop", limit=1)
    assert page.next_cursor == "gfl_1"
    assert (page.files[0].bucket_id, page.files[0].path) == ("bkt_1", "résumé.pdf")
    assert page.sandbox_bucket is None and page.files[0].sandbox_path is None
    last = agental.guilds.files("shop", cursor=page.next_cursor, limit=1)
    assert last.files == [] and last.next_cursor is None
    request_page = agental.guilds.request_files("shop", "gms_1")
    assert request_page.sandbox_bucket == "project-results"
    assert request_page.files[0].request_id == "gms_1"
    assert request_page.files[0].path == "résumé.pdf"
    assert request_page.files[0].sandbox_path == "results/résumé.pdf"
    assert [(one.method, one.url.path, dict(one.url.params)) for one in script.sent] == [
        ("POST", "/v1/guilds/shop/channels/general/messages", {}),
        ("GET", "/v1/guilds/shop/files", {"limit": "1"}),
        ("GET", "/v1/guilds/shop/files", {"cursor": "gfl_1", "limit": "1"}),
        ("GET", "/v1/guilds/shop/requests/gms_1/files", {}),
    ]


def test_a_guild_is_planned_with_one_call_that_makes_nothing_and_its_problems_come_back_as_data() -> None:
    plan = {
        "ok": False,
        "problems": [{"field": "templates[0]", "code": "template_not_found", "message": "No template."}],
        "guild": {
            "name": "shop", "brief": "", "form": [], "templates": [],
            "roles": [{"name": "pm", "seats": 1, "onDelete": "keep", "claimMinutes": None, "postsPerMinute": None, "postsTo": None}],
        },
    }
    agental, script = scripted(answer(200, plan))
    answered = agental.guilds.plan("shop", [{"name": "pm", "seats": 1}], templates=[{"templateName": "writers"}])
    assert answered.ok is False
    assert answered.problems[0].code == "template_not_found"
    assert answered.guild.roles[0].on_delete == "keep"
    assert [(one.method, one.url.path) for one in script.sent] == [("POST", "/v1/guilds/plan")]
    assert script.body(0) == {"name": "shop", "roles": [{"name": "pm", "seats": 1}], "templates": [{"templateName": "writers"}]}


def test_a_ready_made_guild_is_planned_and_made_from_its_pattern_by_one_call_each_and_the_trigger_secret_comes_back_once() -> None:
    plan = {"ok": True, "problems": [], "guild": {"name": "support-desk", "brief": "", "roles": [], "form": [], "templates": [], "triggers": [{"name": "helpdesk", "toRole": "triage"}]}}
    trigger = {
        "id": "gtr_1", "name": "helpdesk", "toRole": "triage", "channel": "general", "url": "https://agental.run/gtr_1", "signature": "bearer",
        "header": None, "ratePerMinute": 10, "signingSecretSet": False, "events": None, "createdAt": "t", "rotatedAt": None,
    }
    made = {
        "id": "gld_1", "name": "support-desk", "brief": "", "roles": [], "form": [], "templates": [], "paused": None, "mail": None,
        "createdAt": "t", "updatedAt": "t", "triggers": [{"trigger": trigger, "secret": "s3cret"}],
    }
    agental, script = scripted(answer(200, plan), answer(201, made))
    planned = agental.guilds.plan_from("support-desk", template_name="agents")
    assert planned.guild.triggers is not None and planned.guild.triggers[0].to_role == "triage"
    created = agental.guilds.create_from("support-desk", template_name="agents", monthly_cap_micros=None)
    assert created.triggers is not None and created.triggers[0].secret == "s3cret"
    assert [(one.method, one.url.path) for one in script.sent] == [("POST", "/v1/guilds/plan"), ("POST", "/v1/guilds")]
    assert script.body(0) == {"from": "support-desk", "templateName": "agents"}
    assert script.body(1) == {"from": "support-desk", "templateName": "agents", "monthlyCapMicros": None}


def test_a_guilds_messages_are_posted_read_confirmed_asked_taken_closed_noted_and_paused_by_calls_of_their_own() -> None:
    message = {
        "id": "gms_1", "seq": 1, "channel": "general", "from": {"kind": "member", "memberId": "gmb_1", "name": "Atlas"}, "to": None, "toRole": "reviewer",
        "text": "Review a1b2c3", "createdAt": "t", "kind": "request", "answers": None,
        "request": {"open": True, "claimedBy": None, "claimedUntil": None, "closedReason": None, "answerId": None},
    }
    guild = {"id": "gld_1", "name": "crew", "brief": "", "roles": [], "form": [], "templates": [], "paused": "person", "createdAt": "t", "updatedAt": "t"}
    agental, script = scripted(
        answer(200, {"channels": [{"id": "gch_1", "name": "general", "latest": 0}]}),
        answer(201, message),
        answer(200, {"messages": [message], "place": None}),
        answer(200, {"place": 1}),
        answer(200, {"owed": [message], "waiting": [], "open": []}),
        answer(200, message),
        answer(200, message),
        answer(200, {"text": "on it", "updatedAt": "t"}),
        answer(200, guild),
    )
    assert agental.guilds.channels("crew")[0].name == "general"
    posted = agental.guilds.post("crew", "Review a1b2c3", as_="gmb_1", to_role="reviewer", request=True, retry_key="r-1")
    assert (posted.from_.name, posted.kind, posted.request and posted.request.open) == ("Atlas", "request", True)
    assert agental.guilds.read("crew", as_="gmb_2", wait=30).messages[0].seq == 1
    assert agental.guilds.confirm("crew", "gmb_2", 1) == 1
    assert agental.guilds.requests("crew", as_="gmb_2").owed[0].id == "gms_1"
    agental.guilds.claim("crew", "gms_1", "gmb_2")
    agental.guilds.close("crew", "gms_1", as_="gmb_1")
    assert agental.guilds.set_notes("crew", "gmb_1", "on it").text == "on it"
    assert agental.guilds.pause("crew").paused == "person"
    assert [(one.method, one.url.path, one.url.query.decode()) for one in script.sent] == [
        ("GET", "/v1/guilds/crew/channels", ""),
        ("POST", "/v1/guilds/crew/channels/general/messages", ""),
        ("GET", "/v1/guilds/crew/channels/general/messages", "as=gmb_2&wait=30"),
        ("POST", "/v1/guilds/crew/channels/general/place", ""),
        ("GET", "/v1/guilds/crew/requests", "as=gmb_2"),
        ("POST", "/v1/guilds/crew/requests/gms_1/claim", ""),
        ("POST", "/v1/guilds/crew/requests/gms_1/close", ""),
        ("PUT", "/v1/guilds/crew/members/gmb_1/notes", ""),
        ("POST", "/v1/guilds/crew/pause", ""),
    ]
    assert script.body(1) == {"text": "Review a1b2c3", "as": "gmb_1", "toRole": "reviewer", "request": True, "retryKey": "r-1"}
    assert script.body(3) == {"as": "gmb_2", "upTo": 1}


def test_a_webhook_is_taken_for_agentals_only_with_the_signature_its_secret_gives_its_body() -> None:
    body = json.dumps({"event": "sandbox.stopped", "data": {"id": "sbx_1"}})
    signature = "sha256=" + hmac.new(b"whsec_1", body.encode(), hashlib.sha256).hexdigest()
    assert verify_webhook(body, signature, "whsec_1")
    assert verify_webhook(body.encode(), signature, "whsec_1")
    assert not verify_webhook(body + " ", signature, "whsec_1")
    assert not verify_webhook(body, signature, "whsec_2")
    assert not verify_webhook(body, signature.removeprefix("sha256="), "whsec_1")
    assert not verify_webhook(body, None, "whsec_1")


def test_the_client_that_awaits_does_the_same() -> None:
    script = Script(
        answer(202, {"sandbox": sandbox(status="creating"), "operation": {}}),
        answer(201, sandbox()),
        answer(200, {"exitCode": 0, "stdout": "a\n", "stderr": "", "truncated": False}),
        stream('event: stdout\ndata: {"data":"one"}\n\nevent: exit\ndata: {"exitCode":0}\n\n'),
        refusal(409, "sandbox_moving"),
        answer(200, {"path": "a.txt", "bytes": 2}),
        answer(204),
    )

    async def main() -> None:
        client = httpx.AsyncClient(transport=httpx.MockTransport(script))
        async with AsyncAgental("key_test", base_url="https://api.test", retry_delay=0, poll_interval=0, http_client=client) as agental:
            box = await agental.sandboxes.create("agent-1")
            assert box.status == "running"
            assert (await box.exec("echo a")).stdout == "a\n"
            assert [event async for event in box.exec_stream("echo one")] == [ExecEvent("stdout", "one"), ExecEvent("exit", exit_code=0)]
            assert (await box.files.write("a.txt", "hi")).bytes == 2
            await box.delete()

    asyncio.run(main())
    assert len(script.sent) == 7
    assert script.sent[0].headers["idempotency-key"] == script.sent[1].headers["idempotency-key"]


def template(**changes: Any) -> dict[str, Any]:
    return {
        "id": "tpl_0000000000000002",
        "name": "coding-agent",
        "default": False,
        "start": {"size": "small", "snapshotId": None},
        "variables": ["API_TOKEN"],
        "hidden": [],
        "files": [".npmrc"],
        "network": {"outbound": "open", "allow": []},
        "revision": 3,
        "sandboxes": 1,
        "createdAt": "2026-10-14T00:00:00.000Z",
        "updatedAt": "2026-10-14T00:00:00.000Z",
        **changes,
    }


def on_template(**changes: Any) -> dict[str, Any]:
    return {"sandboxId": ID, "templateId": "tpl_0000000000000002", "name": "coding-agent", "default": False, "upToDate": False, "takenAt": "", "variables": [], "hidden": [], "files": [], **changes}


def test_a_sandbox_is_made_from_a_template_and_put_on_another() -> None:
    listed = {"templates": [template(id="tpl_0000000000000001", name="default", default=True), template()]}
    agental, script = scripted(
        answer(200, listed),
        answer(201, sandbox(templateId="tpl_0000000000000002")),
        answer(200, on_template(withoutSecrets=True)),
        answer(200, on_template(templateId="tpl_0000000000000001", name="default", default=True, upToDate=True, variables=["TOKEN"])),
        answer(200, listed),
    )
    found = agental.templates.find("coding-agent")
    assert found is not None and (found.name, found.is_default, found.info.start.size) == ("coding-agent", False, "small")
    made = agental.sandboxes.create("on-it", template=found)
    assert script.body(1) == {"name": "on-it", "templateId": "tpl_0000000000000002"}
    assert made.info.template_id == "tpl_0000000000000002"
    on = made.template()
    assert (on.up_to_date, on.without_secrets) == (False, True)
    assert (script.sent[2].method, script.sent[2].url.path) == ("GET", f"/v1/sandboxes/{ID}/template")
    moved = made.set_template("tpl_0000000000000001")
    assert script.body(3) == {"templateId": "tpl_0000000000000001"}
    assert (moved.up_to_date, moved.variables, made.info.template_id) == (True, ["TOKEN"], "tpl_0000000000000001")
    assert agental.templates.default().id == "tpl_0000000000000001"


def test_secrets_are_read_one_at_a_time_and_a_file_is_named_by_its_path_in_the_query() -> None:
    agental, script = scripted(
        answer(201, template()),
        answer(200, {"names": ["API_TOKEN"]}),
        answer(200, {"name": "API_TOKEN", "value": "s3cret"}),
        answer(200, {"name": "API_TOKEN", "value": ""}),
        answer(204),
        answer(200, {"paths": [".config/gh/hosts.yml"]}),
        answer(200, {"path": ".config/gh/hosts.yml", "text": "token: x"}),
        answer(200, {"path": ".config/gh/hosts.yml", "text": "token: y"}),
        answer(204),
        answer(200, sandbox()),
        answer(200, {"name": "OWN", "value": "mine"}),
    )
    made = agental.templates.create("coding-agent")
    assert (script.sent[0].method, script.sent[0].url.path, script.body(0)) == ("POST", "/v1/templates", {"name": "coding-agent"})
    base = "/v1/templates/tpl_0000000000000002/secrets"
    assert made.secrets.variables() == ["API_TOKEN"]
    assert made.secrets.get("API_TOKEN") == "s3cret"
    assert script.sent[2].url.path == f"{base}/variables/API_TOKEN"
    made.secrets.set("API_TOKEN", "")
    assert (script.sent[3].method, script.body(3)) == ("PUT", {"value": ""})
    made.secrets.delete("API_TOKEN")
    assert (script.sent[4].method, script.sent[4].url.path) == ("DELETE", f"{base}/variables/API_TOKEN")
    assert made.secrets.files() == [".config/gh/hosts.yml"]
    assert made.secrets.read_file(".config/gh/hosts.yml") == "token: x"
    assert (script.sent[6].url.path, script.sent[6].url.params["path"]) == (f"{base}/files", ".config/gh/hosts.yml")
    assert made.secrets.write_file("./.config/gh/hosts.yml", "token: y") == ".config/gh/hosts.yml"
    made.secrets.delete_file(".config/gh/hosts.yml")
    assert (script.sent[8].method, script.sent[8].url.params["path"]) == ("DELETE", ".config/gh/hosts.yml")

    box = agental.sandboxes.get(ID)
    assert box.secrets.get("OWN") == "mine"
    assert script.sent[10].url.path == f"/v1/sandboxes/{ID}/secrets/variables/OWN"


def test_a_variable_is_kept_out_of_the_sandbox_by_setting_it_with_hosts_its_hosts_are_changed_alone_and_its_value_is_never_given_back() -> None:
    stand_in = "agental_hidden_7hq2xk9mw4rz3st8vn1bq5c0dle6fy2p"
    kept = {"name": "GITHUB_TOKEN", "hidden": True, "hosts": ["api.github.com", "github.com"], "standIn": stand_in}
    listed = {"names": ["API_TOKEN", "GITHUB_TOKEN"], "hidden": ["GITHUB_TOKEN"]}
    agental, script = scripted(
        answer(200, template(variables=["API_TOKEN", "GITHUB_TOKEN"], hidden=["GITHUB_TOKEN"])),
        httpx.ConnectError("connection refused"),
        answer(200, kept),
        answer(200, listed),
        answer(200, listed),
        answer(200, kept),
        answer(200, kept),
        answer(200, {"name": "API_TOKEN", "hidden": False, "value": "s3cret"}),
        answer(200, {**kept, "hosts": ["api.github.com"]}),
        refusal(409, "not_hidden"),
        refusal(400, "invalid_host"),
        refusal(501, "hidden_variables_unavailable"),
        answer(200, {"name": "GITHUB_TOKEN", "hidden": False, "value": "ghp_plain"}),
        answer(200, sandbox()),
        answer(200, {**kept, "name": "OWN"}),
    )
    made = agental.templates.get("tpl_0000000000000002")
    assert made.info.hidden == ["GITHUB_TOKEN"]
    base = "/v1/templates/tpl_0000000000000002/secrets"

    # The value goes with its hosts, and what comes back is its stand-in, never the value. One whose answer is lost is
    # sent again: the stand-in stays the same when the value is replaced.
    set_out = made.secrets.set("GITHUB_TOKEN", "ghp_example", hosts=["api.github.com", "github.com"])
    assert set_out == HiddenVariable("GITHUB_TOKEN", True, ["api.github.com", "github.com"], stand_in)
    assert (script.sent[1].method, script.sent[1].url.path, script.body(1)) == ("PUT", f"{base}/variables/GITHUB_TOKEN", {"value": "ghp_example", "hosts": ["api.github.com", "github.com"]})
    assert script.body(2) == script.body(1)

    assert made.secrets.variables() == ["API_TOKEN", "GITHUB_TOKEN"]
    assert made.secrets.hidden() == ["GITHUB_TOKEN"]

    # One variable is either of two kinds, and hidden says which.
    read = made.secrets.variable("GITHUB_TOKEN")
    assert isinstance(read, HiddenVariable) and read.hidden is True
    assert (read.hosts, read.stand_in, hasattr(read, "value")) == (["api.github.com", "github.com"], stand_in, False)
    # get() gives a value, and a variable kept out has none to give.
    with pytest.raises(AgentalError, match="GITHUB_TOKEN is kept out of the sandbox") as raised:
        made.secrets.get("GITHUB_TOKEN")
    assert not isinstance(raised.value, ApiError)
    assert made.secrets.variable("API_TOKEN") == PlainVariable("API_TOKEN", False, "s3cret")

    # Its hosts alone: the value is not sent again.
    assert made.secrets.set_hosts("GITHUB_TOKEN", ["api.github.com"]).hosts == ["api.github.com"]
    assert (script.sent[8].method, script.sent[8].url.path, script.body(8)) == ("PUT", f"{base}/variables/GITHUB_TOKEN/hosts", {"hosts": ["api.github.com"]})

    # A plain variable has no hosts to change, a host that cannot be one is refused, and so are hosts where variables
    # cannot be kept out: each as the API said it.
    with pytest.raises(ApiError) as plain:
        made.secrets.set_hosts("API_TOKEN", ["api.github.com"])
    assert (plain.value.status, plain.value.code) == (409, "not_hidden")
    with pytest.raises(ApiError) as wide:
        made.secrets.set("WIDE", "x", hosts=["*.com"])
    assert (wide.value.status, wide.value.code) == (400, "invalid_host")
    with pytest.raises(ApiError) as unoffered:
        made.secrets.set("GITHUB_TOKEN", "x", hosts=["api.github.com"])
    assert (unoffered.value.status, unoffered.value.code) == (501, "hidden_variables_unavailable")

    # Set without hosts it is plain from then on, and its commands read its value.
    assert made.secrets.set("GITHUB_TOKEN", "ghp_plain") == PlainVariable("GITHUB_TOKEN", False, "ghp_plain")
    assert script.body(12) == {"value": "ghp_plain"}

    # A sandbox's own the same way.
    box = agental.sandboxes.get(ID)
    assert box.secrets.set("OWN", "mine", hosts=["api.github.com"]).stand_in == stand_in
    assert (script.sent[14].url.path, script.body(14)) == (f"/v1/sandboxes/{ID}/secrets/variables/OWN", {"value": "mine", "hosts": ["api.github.com"]})
    assert len(script.sent) == 15


def test_the_client_that_awaits_keeps_a_variable_out_of_the_sandbox_the_same() -> None:
    kept = {"name": "GITHUB_TOKEN", "hidden": True, "hosts": ["api.github.com"], "standIn": "agental_hidden_7hq2xk9mw4rz3st8vn1bq5c0dle6fy2p"}
    script = Script(
        answer(200, template()),
        answer(200, kept),
        answer(200, {"names": ["GITHUB_TOKEN"], "hidden": ["GITHUB_TOKEN"]}),
        answer(200, kept),
        answer(200, {**kept, "hosts": ["github.com"]}),
    )

    async def main() -> None:
        async with AsyncAgental("key_test", base_url="https://api.test/", retry_delay=0, http_client=httpx.AsyncClient(transport=httpx.MockTransport(script))) as agental:
            made = await agental.templates.get("tpl_0000000000000002")
            assert (await made.secrets.set("GITHUB_TOKEN", "ghp_example", hosts=["api.github.com"])).stand_in == kept["standIn"]
            assert await made.secrets.hidden() == ["GITHUB_TOKEN"]
            with pytest.raises(AgentalError, match="kept out of the sandbox"):
                await made.secrets.get("GITHUB_TOKEN")
            assert (await made.secrets.set_hosts("GITHUB_TOKEN", ["github.com"])).hosts == ["github.com"]

    asyncio.run(main())
    assert [(each.method, each.url.path) for each in script.sent][-1] == ("PUT", "/v1/templates/tpl_0000000000000002/secrets/variables/GITHUB_TOKEN/hosts")


def test_a_variable_from_an_api_that_does_not_say_whether_it_is_kept_out_is_plain() -> None:
    agental, _ = scripted(answer(200, template()), answer(200, {"name": "API_TOKEN", "value": "s3cret"}), answer(200, {"names": ["API_TOKEN"]}))
    made = agental.templates.get("tpl_0000000000000002")
    assert made.secrets.variable("API_TOKEN") == PlainVariable("API_TOKEN", False, "s3cret")
    assert made.secrets.hidden() == []


def test_a_templates_start_sandboxes_and_apply_ask_for_what_the_api_needs() -> None:
    agental, script = scripted(
        answer(200, template()),
        answer(200, {"size": "large", "snapshotId": "snap_1", "ttlSeconds": None}),
        answer(200, {"sandboxes": [{"id": ID, "name": "agent-1", "status": "running", "upToDate": False, "takenAt": "", "allow": []}]}),
        answer(200, {"templateId": "tpl_0000000000000002", "revision": 4, "applied": [ID], "failed": []}),
        answer(200, {"templateId": "tpl_0000000000000002", "revision": 4, "applied": [], "failed": []}),
        refusal(409, "template_in_use"),
    )
    made = agental.templates.get("tpl_0000000000000002")
    start = made.set_start("large", snapshot_id="snap_1")
    assert (start.size, start.snapshot_id, made.info.start.size) == ("large", "snap_1", "large")
    assert (script.sent[1].method, script.body(1)) == ("PUT", {"size": "large", "snapshotId": "snap_1"})
    assert made.sandboxes()[0].up_to_date is False
    assert made.apply([ID]).applied == [ID]
    assert script.body(3) == {"sandboxIds": [ID]}
    made.apply()
    assert (script.sent[4].url.path, script.body(4)) == ("/v1/templates/tpl_0000000000000002/apply", {})
    with pytest.raises(ApiError) as refused:
        made.delete()
    assert refused.value.code == "template_in_use"


def test_a_templates_region_and_spot_are_sent_when_given_none_takes_them_away_and_left_out_they_are_not_sent() -> None:
    agental, script = scripted(
        answer(200, template()),
        answer(200, {"size": "small", "snapshotId": None, "ttlSeconds": None, "region": "us", "spot": {"onReclaim": "delete", "warnAt": 0.5}}),
        answer(200, {"size": "small", "snapshotId": None, "ttlSeconds": None, "region": None, "spot": None}),
        answer(200, {"size": "small", "snapshotId": None, "ttlSeconds": None, "region": None, "spot": None}),
    )
    made = agental.templates.get("tpl_0000000000000002")
    placed = made.set_start("small", region="us", spot=Spot(on_reclaim="delete"))
    assert (placed.region, placed.spot and placed.spot.on_reclaim) == ("us", "delete")
    assert script.body(1) == {"size": "small", "region": "us", "spot": {"onReclaim": "delete"}}
    made.set_start("small", region=None, spot=None)
    assert script.body(2) == {"size": "small", "region": None, "spot": None}
    made.set_start("small")
    assert script.body(3) == {"size": "small"}


def test_a_templates_start_is_sent_whole_with_ttl_seconds_when_it_is_given_and_without_when_it_is_left_out() -> None:
    start = "/v1/templates/tpl_0000000000000002/start"
    agental, script = scripted(
        answer(200, template()),
        answer(200, {"size": "medium", "snapshotId": None, "ttlSeconds": 7200}),
        answer(200, {"size": "medium", "snapshotId": "snap_1", "ttlSeconds": None}),
        refusal(400, "ttl_too_long"),
        answer(200, {"size": "small", "snapshotId": None, "ttlSeconds": None}),
    )
    made = agental.templates.get("tpl_0000000000000002")

    # Given, it is sent, and so is None: the deployment's default.
    timed = made.set_start("medium", ttl_seconds=7200)
    assert (timed.size, timed.snapshot_id, timed.ttl_seconds, made.info.start.ttl_seconds) == ("medium", None, 7200, 7200)
    assert (script.sent[1].method, script.sent[1].url.path, script.body(1)) == ("PUT", start, {"size": "medium", "ttlSeconds": 7200})
    made.set_start("medium", snapshot_id="snap_1", ttl_seconds=None)
    assert script.body(2) == {"size": "medium", "snapshotId": "snap_1", "ttlSeconds": None}

    # Over the deployment's ceiling: refused as the API said it, not sent again, and the start as it was.
    with pytest.raises(ApiError) as refused:
        made.set_start("medium", ttl_seconds=2_592_000)
    assert (refused.value.status, refused.value.code) == (400, "ttl_too_long")
    assert (made.info.start.snapshot_id, made.info.start.ttl_seconds) == ("snap_1", None)

    # Left out, it is not sent, and the API takes the deployment's default.
    assert made.set_start("small").ttl_seconds is None
    assert (script.sent[4].method, script.body(4)) == ("PUT", {"size": "small"})
    # Nothing is read first.
    assert [each.method for each in script.sent[1:]] == ["PUT", "PUT", "PUT", "PUT"]


def test_a_templates_outbound_rule_is_read_and_replaced_by_calls_of_its_own_and_an_apply_says_which_sandboxes_did_not_take_it() -> None:
    listed = {"outbound": "allowlist", "allow": ["203.0.113.7", "198.51.100.0/24"]}
    agental, script = scripted(
        answer(200, template()),
        answer(200, {"outbound": "open", "allow": []}),
        httpx.ConnectError("connection refused"),
        answer(200, listed),
        answer(200, {"outbound": "blocked", "allow": []}),
        refusal(409, "too_many_addresses"),
        refusal(501, "network_policy_unavailable"),
        answer(200, {"sandboxes": [{"id": ID, "name": "agent-1", "status": "running", "upToDate": False, "takenAt": "", "allow": ["192.0.2.99"]}]}),
        answer(200, {"templateId": "tpl_0000000000000002", "revision": 5, "applied": [], "failed": [{"sandboxId": ID, "error": "the ACL could not be written"}]}),
    )
    made = agental.templates.get("tpl_0000000000000002")
    assert (made.info.network.outbound, made.info.network.allow) == ("open", [])
    rule = made.network()
    assert (rule.outbound, rule.allow) == ("open", [])
    assert (script.sent[1].method, script.sent[1].url.path, script.sent[1].content) == ("GET", "/v1/templates/tpl_0000000000000002/network", b"")

    # The whole rule is sent. One whose answer is lost is sent again: sending the rule it has changes nothing.
    held = made.set_network("allowlist", allow=["203.0.113.7", "198.51.100.0/24"])
    assert (held.outbound, held.allow) == ("allowlist", ["203.0.113.7", "198.51.100.0/24"])
    assert (script.sent[2].method, script.sent[2].url.path, script.body(2)) == ("PUT", "/v1/templates/tpl_0000000000000002/network", listed)
    assert (script.sent[3].method, script.body(3)) == ("PUT", listed)
    # What the template says of itself follows, without another read.
    assert made.info.network.allow == ["203.0.113.7", "198.51.100.0/24"]
    assert made.set_network("blocked").outbound == "blocked"
    assert script.body(4) == {"outbound": "blocked"}

    # A rule that comes to too many addresses with a sandbox's own, and one asked for where sandboxes are not held to
    # rules, are said as the API said them, and the template says what it said before.
    with pytest.raises(ApiError) as crowded:
        made.set_network("allowlist", allow=["203.0.113.7"])
    assert (crowded.value.status, crowded.value.code) == (409, "too_many_addresses")
    with pytest.raises(ApiError) as unheld:
        made.set_network("allowlist", allow=["203.0.113.7"])
    assert (unheld.value.status, unheld.value.code) == (501, "network_policy_unavailable")
    assert made.info.network.outbound == "blocked"

    # Each sandbox on it with its own addresses, and an apply that names the ones whose server did not take the rule.
    assert made.sandboxes()[0].allow == ["192.0.2.99"]
    applied = made.apply()
    assert applied.applied == []
    assert [(each.sandbox_id, each.error) for each in applied.failed] == [(ID, "the ACL could not be written")]
    assert len(script.sent) == 9


def hook(**changes: Any) -> dict[str, Any]:
    return {
        "id": "wh_5b0e1d7c93a24f68",
        "url": "https://example.com/hooks/agental",
        "events": ["sandbox.stopped"],
        "description": "build bot",
        "createdAt": "2026-10-15T09:00:00.000Z",
        "updatedAt": "2026-10-15T09:00:00.000Z",
        "enabled": True,
        "disabledAt": None,
        "disabledReason": None,
        "enabledAt": None,
        "deliveries": [
            {"id": "dlv_1", "event": "sandbox.stopped", "status": "failed", "httpStatus": None, "error": "No answer.", "createdAt": "2026-10-15T09:01:00.000Z", "eventId": "evt_a", "attempt": 1},
        ],
        **changes,
    }


def test_buckets_are_listed_read_made_and_deleted_by_name_and_one_still_named_is_refused() -> None:
    def bucket(name: str, state: str = "ready") -> dict[str, Any]:
        return {"id": "bkt_0123456789abcdef", "name": name, "region": "eu", "state": state, "createdAt": "2026-12-15T00:00:00.000Z"}

    agental, script = scripted(
        answer(200, {"buckets": [bucket("datasets")]}),
        answer(200, bucket("datasets")),
        answer(201, bucket("results")),
        answer(201, bucket("models")),
        answer(200, bucket("results", "deleting")),
        refusal(409, "bucket_in_use"),
    )
    datasets = Bucket(id="bkt_0123456789abcdef", name="datasets", region="eu", state="ready", created_at="2026-12-15T00:00:00.000Z")
    assert agental.buckets.list() == [datasets]
    assert agental.buckets.get("data/sets") == datasets
    assert agental.buckets.create("results").name == "results"
    assert agental.buckets.create("models", region="eu").name == "models"
    # A delete gives the bucket as it now is: its files are still being removed.
    assert agental.buckets.delete("results").state == "deleting"
    with pytest.raises(ApiError) as in_use:
        agental.buckets.delete("datasets")
    assert (in_use.value.status, in_use.value.code) == (409, "bucket_in_use")
    assert [(one.method, one.url.raw_path) for one in script.sent] == [
        ("GET", b"/v1/buckets"),
        ("GET", b"/v1/buckets/data%2Fsets"),
        ("POST", b"/v1/buckets"),
        ("POST", b"/v1/buckets"),
        ("DELETE", b"/v1/buckets/results"),
        ("DELETE", b"/v1/buckets/datasets"),
    ]
    assert (script.body(2), script.body(3)) == ({"name": "results"}, {"name": "models", "region": "eu"})


def test_a_templates_buckets_are_read_and_replaced_whole_and_what_was_read_can_be_sent_back() -> None:
    datasets = {"bucket": "datasets", "bucketId": "bkt_0000000000000001", "readOnly": True, "prefix": None}
    results = {"bucket": "results", "bucketId": "bkt_0000000000000002", "readOnly": False, "prefix": "runs/{sandbox}"}
    agental, script = scripted(
        answer(200, template(buckets=[datasets])),
        answer(200, {"buckets": [datasets]}),
        httpx.ConnectError("connection refused"),
        answer(200, {"buckets": [datasets, results]}),
        refusal(404, "bucket_not_found"),
        answer(200, {"buckets": []}),
    )
    made = agental.templates.get("tpl_0000000000000002")
    read = made.buckets()
    assert read == [TemplateBucket("datasets", "bkt_0000000000000001", True, None)]
    assert made.info.buckets == read
    assert (script.sent[1].method, script.sent[1].url.path, script.sent[1].content) == ("GET", "/v1/templates/tpl_0000000000000002/buckets", b"")

    # The API refuses a field it does not take, so a bucket_id that was read is not sent. A lost answer is sent again.
    whole = {"buckets": [{"bucket": "datasets", "readOnly": True}, {"bucket": "results", "readOnly": False, "prefix": "runs/{sandbox}"}]}
    kept = made.set_buckets([*read, TemplateBucketInput("results", prefix="runs/{sandbox}")])
    assert kept == [*read, TemplateBucket("results", "bkt_0000000000000002", False, "runs/{sandbox}")]
    assert (script.sent[2].method, script.sent[2].url.path, script.body(2)) == ("PUT", "/v1/templates/tpl_0000000000000002/buckets", whole)
    assert script.body(3) == whole
    # What the template says of itself follows, and a refusal leaves it as it was.
    assert made.info.buckets == kept
    with pytest.raises(ApiError) as gone:
        made.set_buckets([TemplateBucketInput("gone")])
    assert (gone.value.status, gone.value.code) == (404, "bucket_not_found")
    assert made.info.buckets == kept

    assert made.set_buckets([]) == []
    assert script.body(5) == {"buckets": []}
    assert made.info.buckets == []


def test_webhooks_are_listed_added_read_changed_given_a_new_secret_and_deleted_by_calls_of_their_own() -> None:
    agental, script = scripted(
        answer(200, {"webhooks": [hook()]}),
        answer(201, hook(signingSecret="whsec_one", deliveries=[])),
        answer(200, hook()),
        answer(200, hook(events=["*"])),
        answer(200, hook(signingSecret="whsec_two")),
        answer(204),
    )

    listed = agental.list_webhooks()
    assert [each.id for each in listed] == ["wh_5b0e1d7c93a24f68"]
    # A try is read as it was made: nothing answered it, and it was the first try of its event.
    tried = listed[0].deliveries[0]
    assert (tried.http_status, tried.error, tried.event_id, tried.attempt) == (None, "No answer.", "evt_a", 1)
    assert listed[0].signing_secret is None
    assert (script.sent[0].method, script.sent[0].url.path) == ("GET", "/v1/webhooks")

    # The secret is in the answer to the create, the one time it is given.
    made = agental.create_webhook("https://example.com/hooks/agental", events=["sandbox.stopped"], description="build bot")
    assert made.signing_secret == "whsec_one"
    assert (script.sent[1].method, script.sent[1].url.path, script.body(1)) == (
        "POST",
        "/v1/webhooks",
        {"url": "https://example.com/hooks/agental", "events": ["sandbox.stopped"], "description": "build bot"},
    )

    assert agental.get_webhook("wh_5b0e1d7c93a24f68").description == "build bot"
    assert (script.sent[2].method, script.sent[2].url.path) == ("GET", "/v1/webhooks/wh_5b0e1d7c93a24f68")

    # Only what is changed is sent.
    assert agental.update_webhook("wh_5b0e1d7c93a24f68", events=["*"]).events == ["*"]
    assert (script.sent[3].method, script.sent[3].url.path, script.body(3)) == ("PATCH", "/v1/webhooks/wh_5b0e1d7c93a24f68", {"events": ["*"]})

    assert agental.rotate_webhook_secret("wh_5b0e1d7c93a24f68").signing_secret == "whsec_two"
    assert (script.sent[4].method, script.sent[4].url.path) == ("POST", "/v1/webhooks/wh_5b0e1d7c93a24f68/rotate")

    agental.delete_webhook("wh_5b0e1d7c93a24f68")
    assert (script.sent[5].method, script.sent[5].url.path) == ("DELETE", "/v1/webhooks/wh_5b0e1d7c93a24f68")
    assert len(script.sent) == 6


def test_a_webhook_is_turned_off_and_on_again_by_calls_of_their_own_and_says_when_and_why_it_is_off() -> None:
    agental, script = scripted(
        answer(200, hook(enabled=False, disabledAt="2026-11-22T08:00:00.000Z", disabledReason="Every try failed for 3 days.")),
        answer(200, hook(enabledAt="2026-11-23T08:00:00.000Z")),
    )

    off = agental.disable_webhook("wh_5b0e1d7c93a24f68")
    assert (off.enabled, off.disabled_at, off.disabled_reason) == (False, "2026-11-22T08:00:00.000Z", "Every try failed for 3 days.")
    assert (script.sent[0].method, script.sent[0].url.path, script.body(0)) == ("PATCH", "/v1/webhooks/wh_5b0e1d7c93a24f68", {"enabled": False})

    on = agental.enable_webhook("wh_5b0e1d7c93a24f68")
    assert (on.enabled, on.disabled_at, on.disabled_reason, on.enabled_at) == (True, None, None, "2026-11-23T08:00:00.000Z")
    assert script.body(1) == {"enabled": True}
    assert len(script.sent) == 2


SERVER_ID = "box_0123456789abcdef"


def server(**changes: Any) -> dict[str, Any]:
    return {
        "id": SERVER_ID,
        "label": "rack-2 server-01",
        "state": "held",
        "agent": {"state": "waiting", "version": None, "lastSeenAt": None, "joinTokenExpiresAt": "2026-12-02T09:00:00.000Z"},
        "publicAddress": None,
        "cores": None,
        "holds": {"creating": 0, "running": 0, "stopped": 0, "failed": 0, "withSnapshots": 0},
        "addedAt": "2026-12-01T09:00:00.000Z",
        **changes,
    }


def to_join(**changes: Any) -> dict[str, Any]:
    return {"server": server(**changes), "join": {"token": "join_secret", "expiresAt": "2026-12-02T09:00:00.000Z", "installCommand": "(echo AGENTAL_JOIN_TOKEN=join_secret; curl -fsSL https://agental.io/server) | sudo bash -s -- --own-server --disk /dev/DISK"}}


def test_an_organizations_own_servers_are_added_listed_read_drained_and_removed_by_calls_of_their_own() -> None:
    agental, script = scripted(
        answer(201, to_join()),
        answer(200, {"servers": [server(state="open", cores=32, agent={"state": "online", "version": "0.2.23", "lastSeenAt": "2026-12-01T10:00:00.000Z", "joinTokenExpiresAt": None})]}),
        answer(200, server()),
        answer(200, to_join()),
        answer(200, server(state="draining")),
        answer(200, {"removed": True, "uninstallCommand": "sudo agental-agent uninstall"}),
    )

    # The token and install line are in the answer to the add, the one time they are given.
    added = agental.servers.add("rack-2 server-01", code="123456")
    assert (added.server.id, added.server.state, added.server.agent.state, added.join.token) == (SERVER_ID, "held", "waiting", "join_secret")
    assert "/dev/DISK" in added.join.install_command
    assert (script.sent[0].method, script.sent[0].url.path, script.body(0)) == ("POST", "/v1/servers", {"label": "rack-2 server-01", "code": "123456"})

    listed = agental.servers.list()
    assert [(each.label, each.cores, each.agent.version, each.holds.with_snapshots) for each in listed] == [("rack-2 server-01", 32, "0.2.23", 0)]
    assert (script.sent[1].method, script.sent[1].url.path) == ("GET", "/v1/servers")

    assert agental.servers.get(SERVER_ID).public_address is None
    assert (script.sent[2].method, script.sent[2].url.path) == ("GET", f"/v1/servers/{SERVER_ID}")

    # Without a two-factor code, nothing is sent as a body.
    assert agental.servers.new_join_token(SERVER_ID).join.token == "join_secret"
    assert (script.sent[3].method, script.sent[3].url.path, script.sent[3].content) == ("POST", f"/v1/servers/{SERVER_ID}/join-token", b"")

    assert agental.servers.drain(SERVER_ID).state == "draining"
    assert (script.sent[4].method, script.sent[4].url.path) == ("POST", f"/v1/servers/{SERVER_ID}/drain")

    removed = agental.servers.remove(SERVER_ID, code="123456")
    assert (removed.removed, removed.uninstall_command) == (True, "sudo agental-agent uninstall")
    assert (script.sent[5].method, script.sent[5].url.path, script.body(5)) == ("DELETE", f"/v1/servers/{SERVER_ID}", {"code": "123456"})
    assert len(script.sent) == 6


def test_the_disk_for_sandboxes_is_sent_with_an_add_or_a_new_join_token_only_when_it_is_named() -> None:
    agental, script = scripted(answer(201, to_join()), answer(200, to_join()))
    agental.servers.add("rack-2 server-01", disk="/dev/nvme1n1")
    assert script.body(0) == {"label": "rack-2 server-01", "disk": "/dev/nvme1n1"}
    agental.servers.new_join_token(SERVER_ID, disk="/dev/nvme1n1")
    assert (script.sent[1].url.path, script.body(1)) == (f"/v1/servers/{SERVER_ID}/join-token", {"disk": "/dev/nvme1n1"})


def test_a_servers_join_steps_are_read_in_order_and_an_api_before_them_gives_none() -> None:
    steps = [{"step": "calledIn", "at": "2026-12-04T10:00:04.000Z"}, {"step": "diskPrepared", "at": None}]
    agental, _ = scripted(answer(200, server(joinSteps=steps)), answer(200, server()))
    read = agental.servers.get(SERVER_ID)
    assert read.join_steps is not None
    assert [(one.step, one.at) for one in read.join_steps] == [("calledIn", "2026-12-04T10:00:04.000Z"), ("diskPrepared", None)]
    assert agental.servers.get(SERVER_ID).join_steps is None


def test_an_install_that_stopped_before_its_server_joined_is_read_with_its_time() -> None:
    agental, _ = scripted(answer(200, server(installStoppedAt="2026-12-04T10:00:40.000Z")), answer(200, server()))
    assert agental.servers.get(SERVER_ID).install_stopped_at == "2026-12-04T10:00:40.000Z"
    assert agental.servers.get(SERVER_ID).install_stopped_at is None


def test_a_server_is_declared_gone_with_its_label_and_why_and_a_refusal_says_its_code() -> None:
    agental, script = scripted(
        answer(200, {"gone": True, "sandboxesWaiting": 3}),
        refusal(409, "box_not_lost"),
    )

    gone = agental.servers.declare_gone(SERVER_ID, label="rack-2 server-01", reason="The machine's motherboard failed.")
    assert (gone.gone, gone.sandboxes_waiting) == (True, 3)
    assert (script.sent[0].method, script.sent[0].url.path, script.body(0)) == (
        "POST",
        f"/v1/servers/{SERVER_ID}/declare-gone",
        {"label": "rack-2 server-01", "reason": "The machine's motherboard failed."},
    )

    # A server whose agent was heard from in the last 24 hours is not lost.
    with pytest.raises(ApiError) as refused:
        agental.servers.declare_gone(SERVER_ID, label="rack-2 server-01", reason="The machine's motherboard failed.")
    assert (refused.value.status, refused.value.code) == (409, "box_not_lost")
    assert len(script.sent) == 2


def test_a_server_says_its_own_bucket_and_a_key_said_lost_is_sent_by_its_id_and_refused_while_held() -> None:
    key_id = "0123456789abcdef0123456789abcdef"
    own_bucket = {"bucketId": "a" * 64, "keyIds": [key_id], "checkedAt": "2026-12-03T09:00:00.000Z", "ok": True, "differs": None}
    agental, script = scripted(
        answer(200, server(ownBucket=own_bucket, stays=[{"sandboxId": "sbx_1", "name": "kept", "why": "Its snapshots on this server keep it here: snp_1.", "snapshots": ["snp_1"]}])),
        answer(200, {"sandboxesLost": ["sbx_2"]}),
        refusal(409, "key_still_held"),
    )

    read = agental.servers.get(SERVER_ID)
    assert read.own_bucket is not None
    assert (read.own_bucket.key_ids, read.own_bucket.ok, read.own_bucket.differs) == ([key_id], True, None)
    assert read.stays is not None and read.stays[0].snapshots == ["snp_1"]

    lost = agental.servers.own_key_lost(key_id)
    assert lost.sandboxes_lost == ["sbx_2"]
    assert (script.sent[1].method, script.sent[1].url.path) == ("POST", f"/v1/own-bucket/keys/{key_id}/lost")

    with pytest.raises(ApiError) as refused:
        agental.servers.own_key_lost(key_id)
    assert (refused.value.status, refused.value.code) == (409, "key_still_held")


def test_a_servers_readings_send_only_the_window_asked_for_and_a_point_it_was_away_has_no_percents() -> None:
    readings = {
        "since": "2026-12-01T00:00:00.000Z",
        "until": "2026-12-01T00:10:00.000Z",
        "everyMinutes": 5,
        "readings": [
            {"from": "2026-12-01T00:00:00.000Z", "minutesRead": 5, "memoryUsedPercent": 41.5, "cpuBusyPercent": 12.0, "diskUsedPercent": 7.25},
            {"from": "2026-12-01T00:05:00.000Z", "minutesRead": 0, "memoryUsedPercent": None, "cpuBusyPercent": None, "diskUsedPercent": None},
        ],
    }
    agental, script = scripted(answer(200, readings), answer(200, readings), answer(200, readings))

    read = agental.servers.readings(SERVER_ID, since=datetime(2026, 12, 1, tzinfo=timezone.utc), until="2026-12-01T00:10:00.000Z", every_minutes=5)
    assert read.every_minutes == 5
    assert [(each.from_, each.minutes_read, each.memory_used_percent) for each in read.readings] == [("2026-12-01T00:00:00.000Z", 5, 41.5), ("2026-12-01T00:05:00.000Z", 0, None)]
    assert script.sent[0].url.path == f"/v1/servers/{SERVER_ID}/readings"
    # The API takes only UTC, written with a Z.
    assert dict(script.sent[0].url.params) == {"since": "2026-12-01T00:00:00Z", "until": "2026-12-01T00:10:00.000Z", "everyMinutes": "5"}

    # A datetime in another zone is sent in UTC, and one with none is taken as UTC.
    agental.servers.readings(SERVER_ID, since=datetime(2026, 12, 1, 2, tzinfo=timezone(timedelta(hours=2))), until=datetime(2026, 12, 1, 0, 10))
    assert dict(script.sent[1].url.params) == {"since": "2026-12-01T00:00:00Z", "until": "2026-12-01T00:10:00Z"}

    # Left out, the API chooses: the last 24 hours, at a point a minute.
    agental.servers.readings(SERVER_ID)
    assert dict(script.sent[2].url.params) == {}


def test_what_changes_a_server_is_sent_once_and_a_drain_is_sent_again_when_its_answer_is_lost() -> None:
    agental, script = scripted(
        httpx.ConnectError("lost"),
        httpx.ConnectError("lost"),
        httpx.ConnectError("lost"),
        httpx.ConnectError("lost"),
        httpx.ConnectError("lost"),
        answer(200, server(state="draining")),
    )

    # A second add would add a second server, and a second token would end the first one.
    with pytest.raises(AgentalConnectionError):
        agental.servers.add("rack-2 server-01")
    with pytest.raises(AgentalConnectionError):
        agental.servers.new_join_token(SERVER_ID)
    with pytest.raises(AgentalConnectionError):
        agental.servers.declare_gone(SERVER_ID, label="rack-2 server-01", reason="The machine's motherboard failed.")
    with pytest.raises(AgentalConnectionError):
        agental.servers.remove(SERVER_ID)
    assert len(script.sent) == 4

    # Draining a server twice does what draining it once does.
    assert agental.servers.drain(SERVER_ID).state == "draining"
    assert [request.url.path for request in script.sent[4:]] == [f"/v1/servers/{SERVER_ID}/drain"] * 2


def test_core_days_are_read_for_the_month_running_now_or_the_month_asked_for() -> None:
    month = {
        "month": "2026-11",
        "of": "subscription",
        "fromDay": "2026-11-10",
        "throughDay": "2026-12-09",
        "days": [
            {"day": "2026-11-10", "phase": "active", "cores": 48, "committedCores": 32, "extraCores": 16, "servers": [{"id": SERVER_ID, "label": "rack-2 server-01", "cores": 48}]},
        ],
        "coreDays": 48,
        "extraCoreDays": 16,
    }
    agental, script = scripted(answer(200, month), answer(200, {**month, "of": "calendar"}))

    now = agental.servers.core_days()
    assert (now.of, now.from_day, now.through_day, now.core_days, now.extra_core_days) == ("subscription", "2026-11-10", "2026-12-09", 48, 16)
    assert [(each.day, each.phase, each.committed_cores, each.extra_cores, each.servers[0].label) for each in now.days] == [("2026-11-10", "active", 32, 16, "rack-2 server-01")]
    assert (script.sent[0].method, script.sent[0].url.path, dict(script.sent[0].url.params)) == ("GET", "/v1/core-days", {})

    assert agental.servers.core_days("2026-11").of == "calendar"
    assert dict(script.sent[1].url.params) == {"month": "2026-11"}


def test_offload_is_read_and_set_and_over_percent_is_sent_only_when_it_is_given() -> None:
    agental, script = scripted(
        answer(200, {"enabled": False, "overPercent": 80}),
        answer(200, {"enabled": True, "overPercent": 80}),
        answer(200, {"enabled": True, "overPercent": 70}),
    )

    setting = agental.offload.get()
    assert (setting.enabled, setting.over_percent) == (False, 80)
    assert (script.sent[0].method, script.sent[0].url.path) == ("GET", "/v1/offload")

    assert agental.offload.set(True).enabled is True
    assert (script.sent[1].method, script.sent[1].url.path, script.body(1)) == ("PUT", "/v1/offload", {"enabled": True})

    assert agental.offload.set(True, over_percent=70).over_percent == 70
    assert script.body(2) == {"enabled": True, "overPercent": 70}
    assert len(script.sent) == 3


def test_offload_says_who_changed_it_and_lists_what_it_sent_since_a_time() -> None:
    one = {"sandboxId": "sbx_one", "name": "build-1", "size": "small", "region": "eu", "overPercent": 80, "sentAt": "2026-12-02T10:00:00.000Z"}
    agental, script = scripted(
        answer(200, {"enabled": True, "overPercent": 80, "changedAt": "2026-11-18T09:12:00.000Z", "changedBy": "usr_ian", "changedByKey": None}),
        answer(200, {"since": "2026-11-27T00:00:00.000Z", "count": 3, "sent": [one]}),
        answer(200, {"since": "2026-11-01T00:00:00.000Z", "count": 0, "sent": []}),
    )

    setting = agental.offload.get()
    assert (setting.changed_at, setting.changed_by, setting.changed_by_key) == ("2026-11-18T09:12:00.000Z", "usr_ian", None)

    sent = agental.offload.sent()
    assert (sent.count, sent.sent[0].sandbox_id, sent.sent[0].over_percent) == (3, "sbx_one", 80)
    assert (script.sent[1].method, script.sent[1].url.path, dict(script.sent[1].url.params)) == ("GET", "/v1/offload/sent", {})

    agental.offload.sent(since="2026-11-01T00:00:00Z", limit=10)
    assert dict(script.sent[2].url.params) == {"since": "2026-11-01T00:00:00Z", "limit": "10"}


def test_offload_load_is_asked_over_a_time_with_the_lines_as_one_list() -> None:
    body = {
        "since": "2026-11-27T00:00:00.000Z",
        "until": "2026-12-04T00:00:00.000Z",
        "everyMinutes": 15,
        "servers": 1,
        "points": [{"from": "2026-11-27T00:00:00.000Z", "loadPercent": 87.5, "minutesRead": 15}],
        "lines": [{"overPercent": 80, "crossings": 2, "minutesOver": 40}],
        "method": "How.",
    }
    agental, script = scripted(answer(200, body), answer(200, body))

    load = agental.offload.load()
    assert (load.points[0].from_, load.points[0].load_percent, load.lines[0].crossings) == ("2026-11-27T00:00:00.000Z", 87.5, 2)
    assert (script.sent[0].url.path, dict(script.sent[0].url.params)) == ("/v1/offload/load", {})

    agental.offload.load(every_minutes=60, lines=[70, 80])
    assert dict(script.sent[1].url.params) == {"everyMinutes": "60", "lines": "70,80"}


def test_the_update_window_is_read_set_and_taken_away_and_hours_is_sent_only_when_it_is_given() -> None:
    window = {"day": "sunday", "hour": 2, "timeZone": "Europe/Berlin", "hours": 4}
    agental, script = scripted(
        answer(200, {"window": None, "nextStart": None}),
        answer(200, {"window": window, "nextStart": "2026-12-06T01:00:00.000Z"}),
        answer(200, {"window": {**window, "hours": 2}, "nextStart": "2026-12-06T01:00:00.000Z"}),
        answer(200, {"window": None, "nextStart": None}),
    )

    assert agental.update_window.get().window is None
    assert (script.sent[0].method, script.sent[0].url.path) == ("GET", "/v1/update-window")

    set_ = agental.update_window.set("sunday", 2, "Europe/Berlin")
    assert set_.window is not None and (set_.window.time_zone, set_.window.hours, set_.next_start) == ("Europe/Berlin", 4, "2026-12-06T01:00:00.000Z")
    assert (script.sent[1].method, script.sent[1].url.path, script.body(1)) == ("PUT", "/v1/update-window", {"window": {"day": "sunday", "hour": 2, "timeZone": "Europe/Berlin"}})

    agental.update_window.set("sunday", 2, "Europe/Berlin", hours=2)
    assert script.body(2) == {"window": {"day": "sunday", "hour": 2, "timeZone": "Europe/Berlin", "hours": 2}}

    assert agental.update_window.remove().window is None
    assert script.body(3) == {"window": None}


def test_a_server_says_whether_its_agent_waits_for_the_update_window() -> None:
    agental, _ = scripted(answer(200, server(update={"runs": "0.2.60", "wanted": "0.2.61", "waitingFor": "2026-12-06T01:00:00.000Z", "urgent": False})), answer(200, server()))
    update = agental.servers.get(SERVER_ID).update
    assert update is not None and (update.runs, update.wanted, update.waiting_for, update.urgent) == ("0.2.60", "0.2.61", "2026-12-06T01:00:00.000Z", False)
    assert agental.servers.get(SERVER_ID).update is None


def test_the_async_client_reaches_servers_and_offload_as_the_waiting_one_does() -> None:
    async def main() -> None:
        script = Script(answer(200, {"servers": [server()]}), answer(200, {"enabled": True, "overPercent": 80}))
        client = httpx.AsyncClient(transport=httpx.MockTransport(script))
        async with AsyncAgental("key_test", base_url="https://api.test/", retry_delay=0, http_client=client) as agental:
            assert [each.id for each in await agental.servers.list()] == [SERVER_ID]
            assert (await agental.offload.get()).over_percent == 80
        assert [request.url.path for request in script.sent] == ["/v1/servers", "/v1/offload"]

    asyncio.run(main())


def api_key(**changes: Any) -> dict[str, Any]:
    return {
        "id": "key_38b536dc2eabdb52",
        "name": "ci-github",
        "prefix": "ag_1f2e3d4c5",
        "createdAt": "2026-10-16T09:00:00.000Z",
        "seesAll": False,
        "preset": "ci",
        "actions": ["sandbox.read", "sandbox.create", "exec"],
        "sandboxIds": [],
        "templateIds": ["tpl_coding_agent"],
        "expiresAt": None,
        "allowFrom": ["203.0.113.0/24"],
        "lastUsedAt": "2026-10-16T09:30:00.000Z",
        "lastUsedFrom": "203.0.113.7",
        **changes,
    }


def test_api_keys_are_listed_made_read_given_new_addresses_counted_and_deleted_by_calls_of_their_own() -> None:
    key_usage = {
        "apiKeyId": "key_38b536dc2eabdb52",
        "createdAt": "2026-10-16T09:00:00.000Z",
        "ageMs": 3_600_000,
        "since": "2026-10-16T00:00:00.000Z",
        "until": "2026-10-16T10:00:00.000Z",
        "sandboxes": 2,
        "seconds": 1800,
        "listCostMicros": 9000,
        "currency": "usd",
        "cost": None,
        "billing": "not_configured",
    }
    mail_only = api_key(preset=None, actions=["email.read", "email.send"], sandboxIds=[ID], templateIds=[], expiresAt="2026-11-15T00:00:00.000Z")
    agental, script = scripted(
        answer(200, {"apiKeys": [api_key()]}),
        answer(201, {**api_key(), "secret": "ag_1f2e3d4c5b6a"}),
        answer(201, {**mail_only, "secret": "ag_9e8d7c6b5a4f"}),
        answer(200, api_key()),
        answer(200, api_key(allowFrom=[])),
        answer(200, key_usage),
        answer(204),
    )

    listed = agental.api_keys.list()
    assert [(each.id, each.preset, each.template_ids, each.allow_from, each.last_used_from) for each in listed] == [
        ("key_38b536dc2eabdb52", "ci", ["tpl_coding_agent"], ["203.0.113.0/24"], "203.0.113.7")
    ]
    assert (script.sent[0].method, script.sent[0].url.path) == ("GET", "/v1/api-keys")

    # The secret is in the answer to the create, the one time it is given, and only what was given is sent.
    made = agental.api_keys.create("ci-github", preset="ci", template_ids=["tpl_coding_agent"], allow_from=["203.0.113.0/24"])
    assert (made.secret, made.id) == ("ag_1f2e3d4c5b6a", "key_38b536dc2eabdb52")
    assert (script.sent[1].method, script.sent[1].url.path, script.body(1)) == (
        "POST",
        "/v1/api-keys",
        {"name": "ci-github", "preset": "ci", "templateIds": ["tpl_coding_agent"], "allowFrom": ["203.0.113.0/24"]},
    )
    # A create is never sent again by itself: a second one would be a second key.
    assert "idempotency-key" not in script.sent[1].headers

    # The actions named in place of a preset, and a datetime for when it stops working.
    made = agental.api_keys.create("mail-agent", actions=["email.read", "email.send"], sandbox_ids=[ID], expires_at=datetime(2026, 11, 15, tzinfo=timezone.utc))
    assert (made.preset, made.actions, made.sandbox_ids, made.expires_at) == (None, ["email.read", "email.send"], [ID], "2026-11-15T00:00:00.000Z")
    assert script.body(2) == {"name": "mail-agent", "actions": ["email.read", "email.send"], "sandboxIds": [ID], "expiresAt": "2026-11-15T00:00:00+00:00"}

    assert agental.api_keys.get("key_38b536dc2eabdb52").name == "ci-github"
    assert (script.sent[3].method, script.sent[3].url.path) == ("GET", "/v1/api-keys/key_38b536dc2eabdb52")

    # An empty list is anywhere.
    assert agental.api_keys.set_allow_from("key_38b536dc2eabdb52", []).allow_from == []
    assert (script.sent[4].method, script.sent[4].url.path, script.body(4)) == ("PUT", "/v1/api-keys/key_38b536dc2eabdb52/allow-from", {"allowFrom": []})

    counted = agental.api_keys.usage("key_38b536dc2eabdb52", since="2026-10-16T00:00:00Z")
    assert (counted.api_key_id, counted.since, counted.sandboxes, counted.seconds, counted.list_cost_micros) == ("key_38b536dc2eabdb52", "2026-10-16T00:00:00.000Z", 2, 1800, 9000)
    assert (script.sent[5].method, script.sent[5].url.path, dict(script.sent[5].url.params)) == (
        "GET",
        "/v1/api-keys/key_38b536dc2eabdb52/usage",
        {"since": "2026-10-16T00:00:00Z"},
    )

    agental.api_keys.delete("key_38b536dc2eabdb52")
    assert (script.sent[6].method, script.sent[6].url.path) == ("DELETE", "/v1/api-keys/key_38b536dc2eabdb52")
    assert len(script.sent) == 7


def test_a_key_is_made_with_a_preset_or_actions_and_its_refusals_come_with_the_apis_codes() -> None:
    agental, script = scripted(refusal(401, "key_expired"), refusal(403, "key_address_forbidden"), refusal(403, "key_exceeds_caller"), refusal(400, "template_required"))

    # Both, or neither, is refused before anything is sent.
    with pytest.raises(ValueError):
        agental.api_keys.create("both", preset="ci", actions=["exec"])
    with pytest.raises(ValueError):
        agental.api_keys.create("neither")
    assert script.sent == []

    def refused(status: int, code: str, error: pytest.ExceptionInfo[ApiError]) -> bool:
        return (error.value.status, error.value.code) == (status, code)

    with pytest.raises(ApiError) as expired:
        agental.api_keys.list()
    assert refused(401, "key_expired", expired)
    with pytest.raises(ApiError) as elsewhere:
        agental.api_keys.get("key_38b536dc2eabdb52")
    assert refused(403, "key_address_forbidden", elsewhere)
    with pytest.raises(ApiError) as stronger:
        agental.api_keys.create("wider", preset="admin")
    assert refused(403, "key_exceeds_caller", stronger)
    # A key limited to several templates, none of them the default, has to name one to make a sandbox.
    with pytest.raises(ApiError) as unnamed:
        agental.sandboxes.create("where")
    assert refused(400, "template_required", unnamed)
    assert len(script.sent) == 4


def test_the_client_that_awaits_makes_and_lists_keys_the_same() -> None:
    script = Script(answer(201, {**api_key(), "secret": "ag_1f2e3d4c5b6a"}), answer(200, {"apiKeys": [api_key()]}))

    async def main() -> None:
        client = httpx.AsyncClient(transport=httpx.MockTransport(script))
        async with AsyncAgental("key_test", base_url="https://api.test", retry_delay=0, poll_interval=0, http_client=client) as agental:
            assert (await agental.api_keys.create("ci-github", preset="ci")).secret == "ag_1f2e3d4c5b6a"
            assert [each.name for each in await agental.api_keys.list()] == ["ci-github"]

    asyncio.run(main())
    assert script.body(0) == {"name": "ci-github", "preset": "ci"}
    assert len(script.sent) == 2


def test_a_create_sends_one_region_or_the_regions_to_try_and_a_full_regions_refusal_says_where_there_is_room() -> None:
    full = answer(409, {"error": {"code": "capacity_exceeded", "message": "No room in eu.", "regionsWithRoom": ["us"]}})
    listed = answer(200, {"regions": [{"name": "eu", "label": "Europe", "about": "Servers in the EEA or the UK.", "default": True, "sizesWithRoom": ["small"]}]})
    agental, script = scripted(answer(201, sandbox()), answer(201, sandbox()), full, listed)
    agental.sandboxes.create("one", region="us")
    assert script.body(0)["region"] == "us"
    agental.sandboxes.create("two", region=["eu", "us"])
    assert ("region" in script.body(1), script.body(1)["regions"]) == (False, ["eu", "us"])
    with pytest.raises(ApiError) as refused:
        agental.sandboxes.create("three", region="eu")
    assert (refused.value.code, refused.value.regions_with_room) == ("capacity_exceeded", ["us"])
    regions = agental.regions()
    assert (regions[0].name, regions[0].default, regions[0].sizes_with_room) == ("eu", True, ["small"])


def test_ssh_is_turned_on_read_and_off_and_its_keys_listed_added_and_removed() -> None:
    on = {"enabled": True, "enabledAt": "2026-10-26T08:00:00.000Z", "address": "203.0.113.7:22041", "host": "203.0.113.7", "port": 22041, "user": "root", "hostKey": "ssh-ed25519 AAAAC3Nza"}
    off = {"enabled": False, "enabledAt": None, "address": None, "host": None, "port": None, "user": None, "hostKey": None}
    key = {"id": "3q2-7wAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "fingerprint": "SHA256:3q2+7w", "type": "ssh-ed25519", "comment": "me@laptop"}
    agental, script = scripted(answer(200, sandbox()), answer(200, on), answer(200, on), answer(200, {"keys": [key]}), answer(201, key), answer(204), answer(200, off))
    box = agental.sandboxes.get(ID)
    at = f"/v1/sandboxes/{ID}/ssh"

    assert box.ssh.on().port == 22041
    assert (script.sent[1].method, script.sent[1].url.path) == ("PUT", at)
    assert box.ssh.get().host_key == "ssh-ed25519 AAAAC3Nza"
    assert script.sent[2].method == "GET"
    assert [one.comment for one in box.ssh.keys()] == ["me@laptop"]
    assert (script.sent[3].method, script.sent[3].url.path) == ("GET", f"{at}/keys")
    assert box.ssh.add_key("ssh-ed25519 AAAAC3Nza me@laptop").id == key["id"]
    assert (script.sent[4].method, script.body(4)) == ("POST", {"publicKey": "ssh-ed25519 AAAAC3Nza me@laptop"})
    box.ssh.remove_key(key["id"])
    assert (script.sent[5].method, script.sent[5].url.raw_path.decode()) == ("DELETE", f"{at}/keys/3q2-7wAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
    assert box.ssh.off().enabled is False
    assert script.sent[6].method == "DELETE"


def test_a_stuck_sandbox_is_recovered_by_one_call_with_the_burst_fee_it_may_pay_and_the_one_it_paid() -> None:
    agental, script = scripted(answer(200, sandbox(status="error")), answer(200, sandbox(status="running"), **{"agental-burst-fee": "1200"}))
    box = agental.sandboxes.get(ID)
    box.recover(max_burst_fee_micros=5000)
    assert (script.sent[1].method, script.sent[1].url.path, script.sent[1].headers.get("agental-max-burst-fee")) == ("POST", f"/v1/sandboxes/{ID}/recover", "5000")
    assert (box.status, box.burst_fee_micros) == ("running", 1200)


def test_who_the_key_belongs_to_and_the_accounts_port_addresses_listed_and_hidden() -> None:
    me = {"id": "usr_1", "name": "Ian", "email": "ian@example.com", "role": "owner", "activeOrganizationId": "org_1", "closed": None}
    route = {"id": "hr_1", "sandboxId": ID, "port": 3000, "title": "port-3000", "public": True, "hidden": False, "proxyPath": "/v1/endpoints/hr_1/proxy", "registered": True, "listening": True, "proxy": "https://x.agental.site", "url": "https://x.agental.site"}
    agental, script = scripted(answer(200, me), answer(200, {"routes": [route]}), answer(200, {**route, "hidden": True}))
    assert agental.me().email == "ian@example.com"
    assert script.sent[0].url.path == "/v1/me"
    assert [one.id for one in agental.host_routes()] == ["hr_1"]
    assert script.sent[1].url.path == "/v1/endpoints"
    assert agental.hide_host_route("hr_1").hidden is True
    assert (script.sent[2].method, script.sent[2].url.path) == ("POST", "/v1/endpoints/hr_1/hide")


def test_data_retention_is_read_and_set_to_a_period_or_until_the_sandbox_is_deleted() -> None:
    kept = {
        "keepDays": 30,
        "enabled": True,
        "choices": [1, 7, 30, 90],
        "defaultKeepDays": 30,
        "lastCleared": {"at": "2026-11-10T12:00:00.000Z", "commands": 3, "conversations": 1, "events": 9},
        "retained": [{"what": "Sandbox metrics", "kept": "15 days"}],
    }
    agental, script = scripted(answer(200, kept), answer(200, {**kept, "keepDays": 7}), answer(200, {**kept, "keepDays": None, "enabled": False}))

    read = agental.get_data_retention()
    assert (read.keep_days, read.choices, read.default_keep_days) == (30, [1, 7, 30, 90], 30)
    assert read.last_cleared is not None and read.last_cleared.events == 9
    assert read.retained[0].kept == "15 days"
    assert (script.sent[0].method, str(script.sent[0].url)) == ("GET", "https://api.test/v1/data-retention")

    assert agental.set_data_retention(7).keep_days == 7
    assert (script.sent[1].method, script.body(1)) == ("PATCH", {"keepDays": 7})
    assert agental.set_data_retention(None).enabled is False
    assert script.body(2) == {"keepDays": None}


def test_a_sandbox_is_made_found_changed_and_tagged_by_its_tags_and_metadata() -> None:
    labelled = sandbox(tags=["claude", "run-7f3a"], ownTags=["run-7f3a"], metadata={"repo": "acme/web", "team": "infra"}, ownMetadata={"repo": "acme/web"})
    agental, script = scripted(
        answer(201, labelled),
        answer(200, {"sandboxes": [labelled]}),
        answer(200, labelled),
        answer(200, {**labelled, "tags": ["claude", "run-7f3a", "pr-412"]}),
        answer(200, labelled),
    )
    made = agental.sandboxes.create("agent-1", tags=["run-7f3a"], metadata={"repo": "acme/web"})
    assert script.body(0) == {"name": "agent-1", "tags": ["run-7f3a"], "metadata": {"repo": "acme/web"}}
    assert (made.tags, made.metadata, made.info.own_tags) == (["claude", "run-7f3a"], {"repo": "acme/web", "team": "infra"}, ["run-7f3a"])

    assert len(agental.sandboxes.list(tag=["run-7f3a", "claude"], metadata={"repo": "acme/web"})) == 1
    params = script.sent[1].url.params
    assert (params.get_list("tag"), params.get("metadata[repo]")) == (["run-7f3a", "claude"], "acme/web")

    made.update(tags=["run-7f3a"], metadata={"repo": None})
    assert (script.sent[2].method, script.body(2)) == ("PATCH", {"tags": ["run-7f3a"], "metadata": {"repo": None}})
    made.add_tag("pr-412")
    assert (script.sent[3].method, script.sent[3].url.path, made.tags) == ("PUT", f"/v1/sandboxes/{ID}/tags/pr-412", ["claude", "run-7f3a", "pr-412"])
    made.remove_tag("pr-412")
    assert (script.sent[4].method, script.sent[4].url.path) == ("DELETE", f"/v1/sandboxes/{ID}/tags/pr-412")


def test_a_template_is_made_with_tags_and_metadata_changed_and_tagged() -> None:
    labelled = template(tags=["team-infra"], metadata={"team": "infra"})
    agental, script = scripted(*(answer(201 if i == 0 else 200, labelled) for i in range(5)))
    made = agental.templates.create("coding-agent", tags=["team-infra"], metadata={"team": "infra"})
    assert script.body(0) == {"name": "coding-agent", "tags": ["team-infra"], "metadata": {"team": "infra"}}
    assert (made.tags, made.metadata) == (["team-infra"], {"team": "infra"})
    made.update(metadata={"team": None})
    assert (script.sent[1].method, script.body(1)) == ("PATCH", {"metadata": {"team": None}})
    made.add_tag("claude")
    assert (script.sent[2].method, script.sent[2].url.path) == ("PUT", f"/v1/templates/{made.id}/tags/claude")
    made.remove_tag("claude")
    assert (script.sent[3].method, script.sent[3].url.path) == ("DELETE", f"/v1/templates/{made.id}/tags/claude")
    made.rename("other")
    assert script.body(4) == {"name": "other"}


@pytest.mark.parametrize("bad", ["..", ".", "a/b", "", "-x", "no spaces"])
def test_a_tag_that_is_not_one_is_refused_before_anything_is_sent_so_no_word_can_make_its_path_another(bad: str) -> None:
    agental, script = scripted(answer(201, sandbox()), answer(201, template()))
    made = agental.sandboxes.create("agent-1")
    tpl = agental.templates.create("coding-agent")
    for call in (made.remove_tag, made.add_tag, tpl.remove_tag, tpl.add_tag):
        with pytest.raises(AgentalError):
            call(bad)
    assert len(script.sent) == 2


def test_membership_only_does_not_claim_sign_in_rules_are_disabled() -> None:
    other = {"id": "org_other", "name": "Other", "personal": False, "role": "admin"}
    agental, _ = scripted(answer(200, {"organizations": [other]}))
    membership = agental.organizations.list()[0]
    assert membership.name == "Other"
    assert membership.members_allowed is None
    assert membership.require_two_factor is None
    assert membership.require_sso is None


def test_a_teams_members_and_invites_are_read_and_changed_through_organizations() -> None:
    own = {"id": "org_own", "name": "Ada", "personal": True, "role": "owner", "membersAllowed": False}
    acme = {"id": "org_acme", "name": "Acme", "personal": False, "role": "owner", "membersAllowed": True}
    cy = {"userId": "usr_cy", "name": "Cy", "email": "cy@example.com", "role": "member", "addedAt": "2026-10-31T10:00:00.000Z", "addedBy": "usr_ada"}
    invite = {
        "id": "inv_1",
        "email": "dee@example.com",
        "role": "admin",
        "status": "open",
        "invitedBy": "usr_ada",
        "createdAt": "2026-10-31T10:00:00.000Z",
        "expiresAt": "2026-11-07T10:00:00.000Z",
        "delivery": "sent",
    }
    agental, script = scripted(
        answer(200, {"organizations": [own, acme]}),
        answer(200, {"id": "usr_ada", "activeOrganizationId": "org_acme"}),
        answer(200, {"organizations": [own, acme]}),
        answer(201, {"organization": {**acme, "id": "org_beta", "name": "Beta", "createdAt": "2026-10-31T12:00:00.000Z"}, "created": True}),
        answer(200, {"members": [cy]}),
        answer(200, {"userId": "usr_cy", "role": "admin"}),
        answer(200, {"revokedKeys": 2}),
        answer(201, invite),
        answer(200, {"invites": [invite]}),
        answer(204),
    )
    assert [each.name for each in agental.organizations.list()] == ["Ada", "Acme"]
    assert agental.organizations.current().id == "org_acme"
    assert agental.organizations.create_team("Beta").id == "org_beta"
    assert script.body(3) == {"kind": "team", "name": "Beta"}
    assert agental.organizations.members("org_acme")[0].email == "cy@example.com"
    assert agental.organizations.set_role("org_acme", "usr_cy", "admin") == "admin"
    assert (script.sent[5].method, script.sent[5].url.path, script.body(5)) == ("PATCH", "/v1/organizations/org_acme/members/usr_cy", {"role": "admin"})
    assert agental.organizations.remove_member("org_acme", "usr_cy", revoke_keys=True) == 2
    assert (script.sent[6].method, str(script.sent[6].url)) == ("DELETE", "https://api.test/v1/organizations/org_acme/members/usr_cy?revokeKeys=true")
    assert agental.organizations.invite("dee@example.com", role="admin").id == "inv_1"
    assert script.body(7) == {"email": "dee@example.com", "role": "admin"}
    assert [each.id for each in agental.organizations.invites()] == ["inv_1"]
    agental.organizations.revoke_invite("inv_1")
    assert (script.sent[9].method, script.sent[9].url.path) == ("DELETE", "/v1/invites/inv_1")


def test_an_organizations_sign_in_rules_are_read_and_two_factor_is_required_of_everyone_in_it() -> None:
    agental, script = scripted(answer(200, {"requireTwoFactor": False}), answer(200, {"requireTwoFactor": True}))
    assert agental.organizations.sign_in_rules("org_acme").require_two_factor is False
    assert (script.sent[0].method, script.sent[0].url.path) == ("GET", "/v1/organizations/org_acme/sign-in-rules")
    assert agental.organizations.require_two_factor("org_acme").require_two_factor is True
    assert (script.sent[1].method, script.sent[1].url.path, script.body(1)) == ("PUT", "/v1/organizations/org_acme/sign-in-rules", {"requireTwoFactor": True})


def test_sign_in_rules_say_whether_single_sign_on_is_required_and_from_when() -> None:
    agental, _ = scripted(answer(200, {"requireTwoFactor": False, "startsAt": None, "requireSso": True, "ssoStartsAt": "2026-12-18T09:00:00.000Z"}))
    rules = agental.organizations.sign_in_rules("org_acme")
    assert (rules.require_sso, rules.sso_starts_at) == (True, "2026-12-18T09:00:00.000Z")


def test_two_factor_is_required_with_seven_days_notice_and_the_answer_says_the_day_it_starts() -> None:
    agental, script = scripted(answer(200, {"requireTwoFactor": True, "startsAt": "2026-12-16T09:00:00.000Z"}))
    rules = agental.organizations.require_two_factor("org_acme", notice=True)
    assert (rules.require_two_factor, rules.starts_at) == (True, "2026-12-16T09:00:00.000Z")
    assert script.body(0) == {"requireTwoFactor": True, "notice": True}


def test_notice_false_ends_a_notice_that_runs_and_is_sent_only_when_asked() -> None:
    agental, script = scripted(answer(200, {"requireTwoFactor": True, "startsAt": None}))
    assert agental.organizations.require_two_factor("org_acme", notice=False).starts_at is None
    assert script.body(0) == {"requireTwoFactor": True, "notice": False}


def test_a_teams_single_sign_on_is_read_with_the_record_a_waiting_domain_needs_and_no_key_can_change_it() -> None:
    sso = {
        "connection": {
            "id": "sso_1", "protocol": "oidc", "issuer": "https://acme.okta.com", "clientId": "0oa9x2",
            "discoveryUrl": "https://acme.okta.com/.well-known/openid-configuration", "createdAt": "2026-12-10T09:00:00.000Z", "updatedAt": "2026-12-10T09:00:00.000Z",
        },
        "domains": [{"domain": "acme.com", "status": "pending", "record": {"name": "_agental.acme.com", "value": "agental-verify=one"}, "provedAt": None}],
        "callbackUrl": "https://agental.io/api/auth/sso/callback",
        "plan": {"oidc": True, "saml": False, "scim": False, "requireSso": False},
    }
    agental, script = scripted(answer(200, sso))
    read = agental.organizations.sso("org_acme")
    assert (script.sent[0].method, script.sent[0].url.path) == ("GET", "/v1/organizations/org_acme/sso")
    assert read.connection is not None and read.connection.client_id == "0oa9x2"
    assert read.domains[0].record.name == "_agental.acme.com"
    assert (read.callback_url, read.plan.oidc, read.plan.require_sso) == ("https://agental.io/api/auth/sso/callback", True, False)
    # Setup is an owner's, signed in, in the console: the SDK offers no call a key would always be refused.
    assert [name for name in dir(agental.organizations) if "sso" in name] == ["sso"]


def test_a_teams_saml_connection_is_read_with_its_certificate_and_agentals_urls_for_the_providers_app() -> None:
    saml = {
        "entityId": "https://agental.io/v1/sso/sso_0123456789abcdef/saml-metadata",
        "acsUrl": "https://agental.io/api/auth/sso/saml2/sp/acs/sso_0123456789abcdef",
        "metadataUrl": "https://agental.io/v1/sso/sso_0123456789abcdef/saml-metadata",
    }
    sso = {
        "connection": {
            "id": "sso_0123456789abcdef", "protocol": "saml", "entryPoint": "https://acme.okta.com/app/acme/exk1/sso/saml", "idpEntityId": "http://www.okta.com/exk1",
            "idpCertificate": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
            "certificate": {"fingerprintSha256": "AB:CD", "subject": "CN=acme", "validFrom": "2026-01-01T00:00:00.000Z", "validTo": "2029-01-01T00:00:00.000Z"},
            "createdAt": "2026-12-11T09:00:00.000Z", "updatedAt": "2026-12-11T09:00:00.000Z",
        },
        "domains": [],
        "callbackUrl": "https://agental.io/api/auth/sso/callback",
        "saml": saml,
        "plan": {"oidc": True, "saml": True, "scim": True, "requireSso": True},
    }
    agental, _ = scripted(answer(200, sso))
    read = agental.organizations.sso("org_acme")
    assert read.connection is not None and read.connection.protocol == "saml"
    assert (read.connection.entry_point, read.connection.idp_entity_id, read.connection.issuer) == ("https://acme.okta.com/app/acme/exk1/sso/saml", "http://www.okta.com/exk1", None)
    assert read.connection.certificate is not None and read.connection.certificate.valid_to == "2029-01-01T00:00:00.000Z"
    assert read.saml is not None and read.saml.acs_url == saml["acsUrl"]


def test_a_teams_scim_tokens_are_read_with_the_base_url_and_never_a_secret() -> None:
    scim = {
        "baseUrl": "https://agental.io/scim/v2",
        "tokens": [{"id": "scimtok_1", "name": "Okta", "prefix": "scim_AbCd", "createdAt": "2026-12-11T09:00:00.000Z", "createdBy": "usr_1", "createdByName": "Ada", "lastUsedAt": None}],
    }
    agental, script = scripted(answer(200, scim))
    read = agental.organizations.scim_tokens("org_acme")
    assert (script.sent[0].method, script.sent[0].url.path) == ("GET", "/v1/organizations/org_acme/sso/scim-tokens")
    assert read.base_url == "https://agental.io/scim/v2"
    assert (read.tokens[0].name, read.tokens[0].prefix, read.tokens[0].last_used_at) == ("Okta", "scim_AbCd", None)
    # Making and revoking are an owner's, signed in, in the console: no call a key would always be refused.
    assert [name for name in dir(agental.organizations) if "scim" in name] == ["scim_tokens"]


def job_run(**changes: Any) -> dict[str, Any]:
    return {
        "id": "run_1", "jobId": "job_1", "jobName": "scrape", "sandboxId": ID, "dueAt": "2026-11-03T16:00:00.000Z", "startedAt": None, "finishedAt": None,
        "outcome": "running", "reason": None, "exitCode": None, "commandId": None, "startedSandbox": False, "stoppedSandbox": None, "deletedSandbox": False,
        "startedBy": "api", **changes,
    }


def job(**changes: Any) -> dict[str, Any]:
    return {
        "id": "job_1", "name": "scrape", "target": {"sandbox": ID, "sandboxName": "agent-1"}, "command": "python scrape.py", "every": "1h", "cron": None, "at": None,
        "timeZone": "UTC", "timeoutMs": 600000, "overlap": "skip", "ifStopped": "start", "after": "stop", "enabled": True, "pausedReason": None,
        "nextRunAt": "2026-11-03T17:00:00.000Z", "lastRun": job_run(), "madeBy": {"kind": "key", "name": "ci"},
        "createdAt": "2026-11-03T16:00:00.000Z", "updatedAt": "2026-11-03T16:00:00.000Z", **changes,
    }


def test_jobs_are_listed_made_read_changed_paused_resumed_run_their_runs_read_and_deleted() -> None:
    agental, script = scripted(
        answer(200, {"jobs": [job()]}),
        answer(201, job()),
        answer(200, job()),
        answer(200, job(enabled=False, nextRunAt=None)),
        answer(200, job(enabled=False, nextRunAt=None)),
        answer(200, job()),
        answer(202, job_run()),
        answer(200, {"runs": [job_run()]}),
        answer(200, job_run(outcome="succeeded", exitCode=0, stdout="ok\n", stderr="")),
        answer(204),
    )

    listed = agental.jobs.list(sandbox="agent-1")
    assert (listed[0].id, listed[0].target.sandbox_name, listed[0].made_by.kind, listed[0].last_run.outcome if listed[0].last_run else None) == ("job_1", "agent-1", "key", "running")
    assert (script.sent[0].method, script.sent[0].url.path, script.sent[0].url.query) == ("GET", "/v1/jobs", b"sandbox=agent-1")
    made = agental.jobs.create(sandbox="agent-1", command="python scrape.py", every="1h", name="scrape", if_stopped="start", after="stop_with_memory", timeout=1800)
    assert made.every == "1h"
    assert (script.sent[1].method, script.sent[1].url.path, script.body(1)) == (
        "POST", "/v1/jobs", {"target": {"sandbox": "agent-1"}, "command": "python scrape.py", "every": "1h", "name": "scrape", "timeoutMs": 1800000, "ifStopped": "start", "after": "stop_with_memory"},
    )
    assert agental.jobs.get("scrape").time_zone == "UTC"
    assert (script.sent[2].method, script.sent[2].url.path) == ("GET", "/v1/jobs/scrape")
    assert agental.jobs.update("job_1", enabled=False).next_run_at is None
    assert (script.sent[3].method, script.sent[3].url.path, script.body(3)) == ("PATCH", "/v1/jobs/job_1", {"enabled": False})
    assert agental.jobs.pause("scrape").enabled is False
    assert (script.sent[4].method, script.body(4)) == ("PATCH", {"enabled": False})
    assert agental.jobs.resume("scrape").enabled is True
    assert (script.sent[5].method, script.body(5)) == ("PATCH", {"enabled": True})
    started = agental.jobs.run("scrape")
    assert (started.outcome, started.started_by) == ("running", "api")
    assert (script.sent[6].method, script.sent[6].url.path) == ("POST", "/v1/jobs/scrape/run")
    assert [one.id for one in agental.jobs.runs("scrape", limit=5)] == ["run_1"]
    assert (script.sent[7].method, script.sent[7].url.path, script.sent[7].url.query) == ("GET", "/v1/jobs/scrape/runs", b"limit=5")
    output = agental.jobs.run_output("scrape", "run_1")
    assert (output.stdout, output.exit_code) == ("ok\n", 0)
    assert (script.sent[8].method, script.sent[8].url.path) == ("GET", "/v1/jobs/scrape/runs/run_1")
    agental.jobs.delete("scrape")
    assert (script.sent[9].method, script.sent[9].url.path) == ("DELETE", "/v1/jobs/scrape")


def test_a_jobs_triggers_are_listed_made_with_their_secret_changed_rotated_and_deleted_and_its_refused_calls_read() -> None:
    trigger = {
        "id": "trg_1",
        "jobId": "job_1",
        "url": "https://agental.run/trg_1",
        "signature": "hmac-sha256",
        "header": "x-signature",
        "respond": "accepted",
        "ratePerMinute": 60,
        "createdAt": "2026-11-16T10:00:00.000Z",
        "rotatedAt": None,
    }
    agental, script = scripted(
        answer(200, {"triggers": [trigger]}),
        answer(201, {"trigger": trigger, "secret": "jts_first"}),
        answer(201, {"trigger": {**trigger, "id": "trg_2", "signature": "bearer", "header": None}, "secret": "jts_plain"}),
        answer(200, {**trigger, "respond": "wait", "ratePerMinute": 10}),
        answer(200, {"trigger": {**trigger, "rotatedAt": "2026-11-16T11:00:00.000Z"}, "secret": "jts_second"}),
        answer(204),
        answer(200, {"calls": [{"id": "call_1", "triggerId": "trg_1", "at": "2026-11-16T10:05:00.000Z", "status": 401, "reason": "no x-signature header was sent", "from": "203.0.113.9"}]}),
    )

    listed = agental.jobs.triggers.list("report")
    assert (listed[0].url, listed[0].rate_per_minute, listed[0].rotated_at) == ("https://agental.run/trg_1", 60, None)
    assert (script.sent[0].method, script.sent[0].url.path) == ("GET", "/v1/jobs/report/triggers")
    made = agental.jobs.triggers.create("report", signature="hmac-sha256", header="X-Signature", rate_per_minute=60)
    assert (made.secret, made.trigger.header) == ("jts_first", "x-signature")
    assert (script.sent[1].method, script.sent[1].url.path, script.body(1)) == ("POST", "/v1/jobs/report/triggers", {"signature": "hmac-sha256", "header": "X-Signature", "ratePerMinute": 60})
    # Given nothing, it makes a bearer trigger with the API's defaults.
    assert agental.jobs.triggers.create("report").trigger.signature == "bearer"
    assert (script.sent[2].method, script.body(2)) == ("POST", {})
    changed = agental.jobs.triggers.update("report", "trg_1", respond="wait", rate_per_minute=10)
    assert (changed.respond, changed.rate_per_minute) == ("wait", 10)
    assert (script.sent[3].method, script.sent[3].url.path, script.body(3)) == ("PATCH", "/v1/jobs/report/triggers/trg_1", {"respond": "wait", "ratePerMinute": 10})
    rotated = agental.jobs.triggers.rotate("report", "trg_1")
    assert (rotated.secret, rotated.trigger.rotated_at) == ("jts_second", "2026-11-16T11:00:00.000Z")
    assert (script.sent[4].method, script.sent[4].url.path) == ("POST", "/v1/jobs/report/triggers/trg_1/rotate")
    agental.jobs.triggers.delete("report", "trg_1")
    assert (script.sent[5].method, script.sent[5].url.path) == ("DELETE", "/v1/jobs/report/triggers/trg_1")
    refused = agental.jobs.calls("report")
    assert (refused[0].status, refused[0].from_, refused[0].trigger_id) == (401, "203.0.113.9", "trg_1")
    assert (script.sent[6].method, script.sent[6].url.path) == ("GET", "/v1/jobs/report/calls")


def test_a_job_is_made_from_the_apis_json_with_named_fields_over_it_and_a_null_clears_its_clock() -> None:
    agental, script = scripted(answer(201, job(every=None, at="2026-11-04T09:00:00.000Z", after="delete")), answer(200, job(every=None, nextRunAt=None)))
    made = agental.jobs.create({"target": {"sandbox": ID}, "command": "./finish.sh", "at": "2026-11-04T09:00:00Z", "after": "delete"}, command="./last.sh")
    assert made.after == "delete"
    assert script.body(0) == {"target": {"sandbox": ID}, "command": "./last.sh", "at": "2026-11-04T09:00:00Z", "after": "delete"}
    agental.jobs.update("job_1", {"every": None})
    assert script.body(1) == {"every": None}


def test_a_run_waited_for_is_read_until_it_ends_and_answered_with_its_output() -> None:
    agental, script = scripted(
        answer(202, job_run(id="run_2")),
        answer(200, job_run(id="run_2", stdout="", stderr="")),
        answer(200, job_run(id="run_2", outcome="succeeded", exitCode=0, commandId="cmd_1", deletedSandbox=True, stdout="done\n", stderr="")),
    )
    ended = agental.jobs.run("scrape", wait=60)
    assert (ended.outcome, ended.stdout, ended.deleted_sandbox) == ("succeeded", "done\n", True)
    # The API held the call for 60 seconds and answered 202: the run still went, and is read until it ends.
    assert [(each.method, each.url.path, each.url.query) for each in script.sent] == [
        ("POST", "/v1/jobs/scrape/run", b"wait=60"), ("GET", "/v1/jobs/job_1/runs/run_2", b""), ("GET", "/v1/jobs/job_1/runs/run_2", b""),
    ]


def test_a_run_still_running_when_the_wait_is_over_raises_a_timeout() -> None:
    script = Script(answer(202, job_run()), answer(200, job_run(stdout=None, stderr=None)))
    agental = Agental("key_test", base_url="https://api.test/", poll_interval=5, http_client=httpx.Client(transport=httpx.MockTransport(script)))
    with pytest.raises(AgentalTimeoutError, match="run_1 was still running after 1 s"):
        agental.jobs.run("scrape", wait=1)
    assert len(script.sent) == 2


def test_a_job_is_made_with_inputs_and_a_run_is_given_values_over_them_and_with_wait_a_200_is_the_run_ended_with_its_output() -> None:
    inputs = {"REPORT_DAY": {"default": "yesterday", "secret": False}, "API_TOKEN": {"default": "••••", "secret": True}, "REGION": {"default": None, "secret": False}}
    ended = job_run(id="run_2", outcome="succeeded", exitCode=0, finishedAt="2026-11-03T16:00:05.000Z", inputs={"REPORT_DAY": "2026-11-15", "API_TOKEN": "••••", "REGION": "eu"}, stdout="ok\n", stderr="")
    agental, script = scripted(
        answer(201, job(every=None, nextRunAt=None, inputs=inputs)),
        answer(200, ended),
        answer(202, job_run(id="run_3", inputs={"REGION": "eu"})),
        answer(202, job_run(id="run_4")),
        answer(200, {**ended, "id": "run_4"}),
        answer(202, job_run(id="run_5")),
    )
    made = agental.jobs.create(sandbox="agent-1", command="./report.sh", name="report", inputs={"REPORT_DAY": "yesterday", "API_TOKEN": {"default": "s3cret", "secret": True}, "REGION": None})
    assert script.body(0) == {"target": {"sandbox": "agent-1"}, "command": "./report.sh", "name": "report", "inputs": {"REPORT_DAY": "yesterday", "API_TOKEN": {"default": "s3cret", "secret": True}, "REGION": None}}
    assert made.inputs["API_TOKEN"] == JobInput(default="••••", secret=True)
    assert made.inputs["REGION"].default is None

    run = agental.jobs.run("report", inputs={"REPORT_DAY": "2026-11-15", "REGION": "eu"}, wait=600)
    assert (run.stdout, run.inputs["API_TOKEN"]) == ("ok\n", "••••")
    # A wait longer than a call is held asks for 90 seconds; a 200 is the run ended, read no more.
    assert (script.sent[1].method, script.sent[1].url.path, script.sent[1].url.query, script.body(1)) == ("POST", "/v1/jobs/report/run", b"wait=90", {"inputs": {"REPORT_DAY": "2026-11-15", "REGION": "eu"}})

    started = agental.jobs.run("report", inputs={"REGION": "eu"})
    assert (started.outcome, started.inputs) == ("running", {"REGION": "eu"})
    assert (script.sent[2].url.query, script.body(2)) == (b"", {"inputs": {"REGION": "eu"}})

    again = agental.jobs.run_again("report", "run_2", wait=30)
    assert again.stdout == "ok\n"
    assert [(each.method, each.url.path, each.url.query) for each in script.sent[3:5]] == [("POST", "/v1/jobs/report/runs/run_2/again", b"wait=30"), ("GET", "/v1/jobs/job_1/runs/run_4", b"")]
    assert agental.jobs.run_again("report", "run_2").id == "run_5"
    assert (script.sent[5].url.path, script.sent[5].content) == ("/v1/jobs/report/runs/run_2/again", b"")


def test_a_job_is_put_by_its_name_made_changed_or_as_it_was_as_the_status_and_agental_changed_say() -> None:
    agental, script = scripted(
        answer(201, job(name="nightly")),
        answer(200, job(name="nightly"), **{"Agental-Changed": "true"}),
        answer(200, job(name="nightly"), **{"Agental-Changed": "false"}),
    )
    made = agental.jobs.put("nightly", sandbox="agent-1", command="npm test", cron="0 3 * * *", inputs={"TOKEN": {"secret": True}})
    assert (made.created, made.changed, made.job.name) == (True, True, "nightly")
    assert (script.sent[0].method, script.sent[0].url.path, script.body(0)) == ("PUT", "/v1/jobs/nightly", {"target": {"sandbox": "agent-1"}, "command": "npm test", "cron": "0 3 * * *", "inputs": {"TOKEN": {"secret": True}}})
    changed = agental.jobs.put("nightly", {"target": {"sandbox": "agent-1"}, "command": "npm test"})
    assert (changed.created, changed.changed) == (False, True)
    same = agental.jobs.put("nightly", {"target": {"sandbox": "agent-1"}, "command": "npm test"})
    assert (same.created, same.changed) == (False, False)


def test_a_job_on_fresh_sandboxes_is_made_from_a_template_listed_by_it_and_a_failed_runs_kept_sandbox_is_kept_for_good() -> None:
    fresh = job(
        name="tests", target={"sandbox": None, "sandboxName": None, "template": "tpl_0000000000000002", "templateName": "coding-agent", "size": "medium"},
        ifStopped=None, after=None, keepFailedFor="30m", lastRun=None,
    )
    failed = job_run(fresh=True, sandboxId="sbx_00000000000000f1", outcome="failed", exitCode=1, finishedAt="2026-11-03T16:00:05.000Z", keepUntil="2026-11-03T16:30:05.000Z", sandboxKept=False)
    agental, script = scripted(
        answer(201, fresh),
        answer(200, {"jobs": [fresh]}),
        answer(200, {"runs": [failed]}),
        answer(200, {**failed, "stdout": "...3 failed\n", "stderr": "", "stdoutCut": True, "stderrCut": False, "outputHidden": False}),
        answer(200, {**failed, "keepUntil": None, "sandboxKept": True}),
        refusal(409, "not_fresh"),
    )
    made = agental.jobs.create(template="coding-agent", size="medium", keep_failed_for="30m", command="npm test", every="1h", name="tests")
    assert (script.sent[0].method, script.sent[0].url.path, script.body(0)) == (
        "POST", "/v1/jobs", {"target": {"template": "coding-agent", "size": "medium"}, "keepFailedFor": "30m", "command": "npm test", "every": "1h", "name": "tests"},
    )
    assert (made.target.sandbox, made.target.template_name, made.target.size, made.keep_failed_for, made.if_stopped, made.after) == (None, "coding-agent", "medium", "30m", None, None)
    agental.jobs.list(template="coding-agent")
    assert (script.sent[1].method, script.sent[1].url.path, script.sent[1].url.query) == ("GET", "/v1/jobs", b"template=coding-agent")
    last = agental.jobs.runs("tests")[0]
    assert (last.fresh, last.keep_until, last.sandbox_kept) == (True, "2026-11-03T16:30:05.000Z", False)
    output = agental.jobs.run_output("tests", last.id)
    assert (output.stdout_cut, output.stderr_cut) == (True, False)
    kept = agental.jobs.keep_sandbox("tests", last.id)
    assert (script.sent[4].method, script.sent[4].url.path) == ("POST", "/v1/jobs/tests/runs/run_1/keep-sandbox")
    assert (kept.sandbox_kept, kept.keep_until) == (True, None)
    with pytest.raises(ApiError, match="not_fresh"):
        agental.jobs.keep_sandbox("scrape", "run_2")
    # Both a sandbox and a template, or a size without a template, is refused before anything is sent.
    with pytest.raises(ValueError, match="not both"):
        agental.jobs.create(sandbox="agent-1", template="coding-agent", command="true")
    with pytest.raises(ValueError, match="goes with template"):
        agental.jobs.update("tests", sandbox="agent-1", size="small")
    assert len(script.sent) == 6
    agental, script = scripted(answer(200, job(target={"sandbox": None, "sandboxName": None, "template": "tpl_0000000000000002", "templateName": "coding-agent", "size": None})))
    agental.jobs.update("nightly", template="coding-agent")
    assert (script.sent[0].method, script.body(0)) == ("PATCH", {"target": {"template": "coding-agent"}})


def test_a_jobs_retries_and_alerts_are_sent_as_given_and_its_runs_say_which_try_each_is_and_whether_it_failed_for_good() -> None:
    failing = job(retries=2, alerts="webhook", failingSince="2026-11-03T16:00:00.000Z")
    tries = [
        job_run(id="run_3", attempt=3, outcome="failed", exitCode=1, failedForGood=True),
        job_run(id="run_2", attempt=2, outcome="timed_out", failedForGood=False),
        job_run(id="run_1", attempt=1, outcome="failed", exitCode=1, failedForGood=False),
    ]
    agental, script = scripted(answer(201, failing), answer(200, failing), answer(200, {"runs": tries}))
    made = agental.jobs.create(sandbox="agent-1", command="python scrape.py", every="1h", retries=2, alerts="webhook")
    assert script.body(0) == {"target": {"sandbox": "agent-1"}, "command": "python scrape.py", "every": "1h", "retries": 2, "alerts": "webhook"}
    assert (made.retries, made.alerts, made.failing_since) == (2, "webhook", "2026-11-03T16:00:00.000Z")
    # retries=0 is sent, not left out as a value that was not given.
    agental.jobs.update("scrape", retries=0, alerts="both")
    assert (script.sent[1].method, script.sent[1].url.path, script.body(1)) == ("PATCH", "/v1/jobs/scrape", {"retries": 0, "alerts": "both"})
    runs = agental.jobs.runs("scrape")
    assert [(run.attempt, run.failed_for_good) for run in runs] == [(3, True), (2, False), (1, False)]


def test_a_jobs_monthly_spending_limit_is_sent_as_given_and_read_back_with_what_the_month_cost() -> None:
    limited = job(maxMonthlySpendMicros=25_000_000, spentThisMonthMicros=1_200_000)
    agental, script = scripted(answer(201, limited), answer(200, job()))
    made = agental.jobs.create(sandbox="agent-1", command="python scrape.py", every="1h", max_monthly_spend_micros=25_000_000)
    assert script.body(0) == {"target": {"sandbox": "agent-1"}, "command": "python scrape.py", "every": "1h", "maxMonthlySpendMicros": 25_000_000}
    assert (made.max_monthly_spend_micros, made.spent_this_month_micros) == (25_000_000, 1_200_000)
    # A null in body takes the limit away.
    cleared = agental.jobs.update("scrape", {"maxMonthlySpendMicros": None})
    assert script.body(1) == {"maxMonthlySpendMicros": None}
    assert cleared.max_monthly_spend_micros is None


def test_a_delete_of_a_template_that_jobs_make_their_fresh_sandboxes_from_pauses_them_only_when_asked() -> None:
    agental, script = scripted(answer(200, template()), refusal(409, "in_use_by_jobs"), answer(204))
    made = agental.templates.get("tpl_0000000000000002")
    with pytest.raises(ApiError, match="in_use_by_jobs"):
        made.delete()
    assert "pauseJobs" not in str(script.sent[1].url)
    made.delete(pause_jobs=True)
    assert (script.sent[2].method, script.sent[2].url.path, script.sent[2].url.params["pauseJobs"]) == ("DELETE", "/v1/templates/tpl_0000000000000002", "true")


def test_the_organizations_job_runs_are_read_with_their_filters_and_the_jobs_usage_by_window() -> None:
    usage = {
        "since": "2026-11-01T00:00:00.000Z", "until": "2026-11-16T00:00:00.000Z", "runningSeconds": 120, "listCostMicros": 400,
        "jobs": [{"jobId": "job_1", "name": "scrape", "sandboxId": ID, "sandboxName": "agent-1", "size": "small", "runs": 2, "startedSandbox": 1, "failed": 0, "skipped": 1, "missed": 0, "runningSeconds": 120, "listCostMicros": 400}],
    }
    agental, script = scripted(answer(200, {"runs": [job_run(outcome="failed", exitCode=1)]}), answer(200, usage))
    runs = agental.job_runs(limit=10, job="scrape", outcome="failed")
    assert [(one.id, one.exit_code) for one in runs] == [("run_1", 1)]
    assert (script.sent[0].url.path, dict(script.sent[0].url.params)) == ("/v1/job-runs", {"limit": "10", "job": "scrape", "outcome": "failed"})
    counted = agental.jobs.usage(since="2026-11-01T00:00:00Z")
    assert (counted.running_seconds, counted.jobs[0].skipped) == (120, 1)
    assert (script.sent[1].url.path, dict(script.sent[1].url.params)) == ("/v1/usage/jobs", {"since": "2026-11-01T00:00:00Z"})


def test_usage_by_day_reads_its_own_call_over_a_window() -> None:
    day = {"day": "2026-11-01", "seconds": 3600, "listCostMicros": 27000, "stopped": {"seconds": 0, "listCostMicros": 0}, "snapshots": {"chargedSeconds": 0, "listCostMicros": 0}, "mail": {"received": 0, "sent": 0, "costMicros": 0}}
    body = {"since": "2026-11-01T00:00:00.000Z", "until": "2026-11-02T00:00:00.000Z", "days": [day], "snapshots": {"kept": 2, "free": 10, "chargedSeconds": 0, "listCostMicros": 0}}
    agental, script = scripted(answer(200, body))
    usage = agental.usage_by_day(since="2026-11-01T00:00:00Z", until="2026-11-02T00:00:00Z")
    assert (usage.days[0].list_cost_micros, usage.snapshots.kept) == (27000, 2)
    assert (script.sent[0].url.path, dict(script.sent[0].url.params)) == ("/v1/usage/days", {"since": "2026-11-01T00:00:00Z", "until": "2026-11-02T00:00:00Z"})


def test_a_list_follows_every_page_and_a_page_is_read_alone_with_its_filter_sort_and_cursor() -> None:
    agental, script = scripted(
        answer(200, {"sandboxes": [sandbox(name="a")], "nextCursor": "c1"}),
        answer(200, {"sandboxes": [sandbox(name="b")], "nextCursor": None}),
        answer(200, {"sandboxes": [sandbox(name="b")], "nextCursor": "c2"}),
        # An API from before pages answers every sandbox and no nextCursor: the list ends there.
        answer(200, {"sandboxes": [sandbox(name="a"), sandbox(name="b")]}),
    )
    found = agental.sandboxes.list(status=["running", "stopped"], archived=False, not_metadata={"repo": "*"})
    assert [each.name for each in found] == ["a", "b"]
    first, second = script.sent[0].url.params, script.sent[1].url.params
    assert (first.get_list("status"), first.get("archived"), first.get("notMetadata[repo]"), first.get("limit"), first.get("cursor")) == (["running", "stopped"], "false", "*", "200", None)
    assert second.get("cursor") == "c1"

    page = agental.sandboxes.page(text="b", created_after=datetime(2026, 11, 6, tzinfo=timezone.utc), sort="-created", limit=1)
    assert ([each.name for each in page.sandboxes], page.next_cursor) == (["b"], "c2")
    params = script.sent[2].url.params
    assert (params.get("q"), params.get("createdAfter"), params.get("sort"), params.get("limit")) == ("b", "2026-11-06T00:00:00+00:00", "-created", "1")

    assert len(agental.sandboxes.list()) == 2


def test_a_summary_is_asked_with_the_lists_filter_and_the_facets_named() -> None:
    counted = {"since": "2026-11-07T00:00:00.000Z", "total": {"count": 2, "microsPerHour": 108000, "spentMicros": 1200}}
    agental, script = scripted(answer(200, counted))
    summary = agental.sandboxes.summary(status="running", metadata={"repo": "*"}, facets=["status", "metadata.repo"])
    assert summary["total"]["microsPerHour"] == 108000
    params = script.sent[0].url.params
    assert script.sent[0].url.path == "/v1/sandbox-summary"
    assert (params.get("status"), params.get("metadata[repo]"), params.get("facets")) == ("running", "*", "status,metadata.repo")


def test_a_job_is_previewed_by_a_filter_made_from_the_preview_once_and_waited_on() -> None:
    counts = {"pending": 0, "acting": 0, "accepted": 0, "done": 2, "skipped": 0, "failed": 0, "uncertain": 0}
    job = {"id": "sjb_1", "action": "stop", "options": {}, "state": "running", "total": 2, "counts": counts, "problems": []}
    agental, script = scripted(
        answer(201, {"id": "sjp_1", "action": "stop", "count": 2, "capabilityForkCount": 1}),
        answer(202, job),
        answer(200, {**job, "state": "done"}),
    )
    preview = agental.bulk_actions.preview("stop", filter={"status": "running", "tag": "ci"}, options={"keepMemory": True})
    assert script.body(0) == {"action": "stop", "options": {"keepMemory": True}, "select": {"filter": {"status": "running", "tag": "ci"}}}
    assert preview["capabilityForkCount"] == 1
    made = agental.bulk_actions.create(preview_id=preview["id"], idempotency_key="nightly-stop-1")
    assert script.sent[1].headers["Idempotency-Key"] == "nightly-stop-1"
    assert script.body(1) == {"previewId": "sjp_1"}
    assert agental.bulk_actions.wait(made["id"])["state"] == "done"
    with pytest.raises(ValueError, match="list"):
        agental.bulk_actions.preview("stop", filter={"colour": "red"})


def egress_account(**changes: Any) -> dict[str, Any]:
    return {
        "offered": True,
        "enabled": False,
        "missing": ["use_case"],
        "refused": None,
        "useCase": None,
        "microsPerGb": 3_000_000,
        "spentMicros": 0,
        "budgetMicros": 50_000_000,
        "budgetSet": False,
        "defaultBudgetMicros": 50_000_000,
        "blocked": None,
        **changes,
    }


def test_residential_egress_is_read_and_set_on_the_account_a_sandbox_and_a_template() -> None:
    told = "Our agents test our customers' sign-up flows from the countries they sell in."
    residential = {"via": "residential", "country": "de", "session": "sticky"}
    box = {"via": "box", "country": None, "session": None}
    agental, script = scripted(
        answer(200, egress_account()),
        answer(200, egress_account(enabled=True, missing=[], useCase={"text": told, "submittedAt": "2026-11-08T00:00:00.000Z"})),
        answer(200, egress_account(budgetMicros=0, budgetSet=True)),
        answer(200, egress_account(refused={"reason": "not what it said", "at": "2026-11-08T00:00:00.000Z"}, blocked="refused")),
        answer(201, sandbox()),
        answer(200, residential),
        answer(200, box),
        refusal(403, "egress_not_enabled"),
        answer(200, template()),
        answer(200, residential),
        answer(200, box),
    )
    assert agental.egress().missing == ["use_case"]
    assert (script.sent[0].method, script.sent[0].url.path) == ("GET", "/v1/egress")
    standing = agental.set_egress_use_case(told)
    assert standing.use_case is not None and standing.use_case.text == told
    assert (script.sent[1].method, script.sent[1].url.path, script.body(1)) == ("PUT", "/v1/egress/use-case", {"useCase": told})
    assert agental.set_egress_budget(0).budget_micros == 0
    assert (script.sent[2].method, script.sent[2].url.path, script.body(2)) == ("PUT", "/v1/egress/budget", {"budgetMicros": 0})
    refused = agental.set_egress_budget(None)
    assert script.body(3) == {"budgetMicros": None}
    assert refused.refused is not None and (refused.refused.reason, refused.blocked) == ("not what it said", "refused")

    # A create sends where it leaves from its first boot; what is None is not sent.
    made = agental.sandboxes.create("abroad", egress=Egress("residential", "de"))
    assert script.body(4) == {"name": "abroad", "egress": {"via": "residential", "country": "de"}}
    assert made.set_egress("residential", country="de", session="sticky") == Egress("residential", "de", "sticky")
    assert (script.sent[5].method, script.sent[5].url.path, script.body(5)) == ("PUT", f"/v1/sandboxes/{ID}/egress", residential)
    assert made.egress() == Egress("box")
    assert (script.sent[6].method, script.sent[6].url.path) == ("GET", f"/v1/sandboxes/{ID}/egress")
    with pytest.raises(ApiError) as not_enabled:
        made.set_egress("residential", country="de")
    assert (not_enabled.value.status, not_enabled.value.code) == (403, "egress_not_enabled")

    held = agental.templates.get("tpl_0000000000000002")
    assert held.set_egress("residential", country="de", session="sticky").via == "residential"
    assert (script.sent[9].method, script.sent[9].url.path, script.body(9)) == ("PUT", "/v1/templates/tpl_0000000000000002/egress", residential)
    assert held.egress() == Egress("box")
    assert (script.sent[10].method, script.sent[10].url.path) == ("GET", "/v1/templates/tpl_0000000000000002/egress")
    assert len(script.sent) == 11


CLAUDE = {
    "id": "ccn_7f3a91c2d04e5b18",
    "environmentId": "env_01UykHXsjAbCdEfGhIjKlMnO",
    "templateId": None,
    "keepDays": 7,
    "hasWebhookSecret": True,
    "webhookUrl": "https://agental.io/v1/claude/webhook/ccn_7f3a91c2d04e5b18",
    "createdAt": "2026-11-13T20:00:00.000Z",
    "updatedAt": "2026-11-13T20:00:00.000Z",
}


def test_claude_connections_are_connected_read_changed_and_disconnected() -> None:
    agental, script = scripted(
        answer(201, {"connection": CLAUDE}),
        answer(200, {"data": [CLAUDE]}),
        answer(200, {"connection": {**CLAUDE, "keepDays": 3, "hasWebhookSecret": False}}),
        httpx.Response(204),
    )
    made = agental.connect_claude("env_01UykHXsjAbCdEfGhIjKlMnO", "sk-ant-oat01-key", webhook_secret="whsec_s")
    assert (script.sent[0].method, script.sent[0].url.path) == ("POST", "/v1/claude/connections")
    assert script.body(0) == {"environmentId": "env_01UykHXsjAbCdEfGhIjKlMnO", "environmentKey": "sk-ant-oat01-key", "webhookSecret": "whsec_s"}
    assert (made.id, made.template_id, made.has_webhook_secret) == ("ccn_7f3a91c2d04e5b18", None, True)
    assert [one.environment_id for one in agental.list_claude_connections()] == ["env_01UykHXsjAbCdEfGhIjKlMnO"]
    changed = agental.update_claude_connection(made.id, keep_days=3, webhook_secret=None)
    # What is not given is not sent; None is sent, as forgetting the secret.
    assert script.body(2) == {"webhookSecret": None, "keepDays": 3}
    assert (changed.keep_days, changed.has_webhook_secret) == (3, False)
    agental.disconnect_claude(made.id)
    assert (script.sent[3].method, script.sent[3].url.path) == ("DELETE", "/v1/claude/connections/ccn_7f3a91c2d04e5b18")


def test_a_connections_sessions_are_listed() -> None:
    session = {"sessionId": "sesn_01", "sandboxId": "sbx_1", "sandboxStatus": "stopped", "state": "sleeping", "lastTurnAt": "2026-11-13T20:00:00.000Z", "lastActiveAt": "2026-11-13T20:05:00.000Z", "deletesAt": "2026-11-20T20:05:00.000Z", "error": None}
    agental, script = scripted(answer(200, {"data": [session]}))
    listed = agental.list_claude_sessions("ccn_7f3a91c2d04e5b18")
    assert (script.sent[0].method, script.sent[0].url.path) == ("GET", "/v1/claude/connections/ccn_7f3a91c2d04e5b18/sessions")
    assert (listed[0].session_id, listed[0].state, listed[0].deletes_at) == ("sesn_01", "sleeping", "2026-11-20T20:05:00.000Z")


def test_a_job_is_made_with_events_that_start_it_and_a_run_says_which_event_started_it() -> None:
    events = [{"on": "job.run_finished", "job": "job_build", "jobName": "build", "outcome": "succeeded"}, {"on": "email.received", "sandbox": "sbx_inbox", "sandboxName": "inbox"}]
    trigger = {"on": "email.received", "sandbox": "sbx_inbox", "sandboxName": "inbox", "email": "msg_1"}
    agental, script = scripted(answer(201, job(events=events)), answer(200, {"runs": [job_run(startedBy="event", trigger=trigger)]}), answer(200, job(events=[])))
    made = agental.jobs.create(sandbox="agent-1", command="./deploy.sh", events=[{"on": "job.run_finished", "job": "build", "outcome": "succeeded"}, {"on": "email.received", "sandbox": "inbox"}])
    assert script.body(0)["events"] == [{"on": "job.run_finished", "job": "build", "outcome": "succeeded"}, {"on": "email.received", "sandbox": "inbox"}]
    assert made.events == [JobEvent(on="job.run_finished", job="job_build", job_name="build", outcome="succeeded"), JobEvent(on="email.received", sandbox="sbx_inbox", sandbox_name="inbox")]
    (run,) = agental.jobs.runs("deploy")
    assert run.trigger == JobRunTrigger(on="email.received", sandbox="sbx_inbox", sandbox_name="inbox", email="msg_1")
    agental.jobs.update("deploy", events=[])
    assert script.body(2) == {"events": []}


def test_an_upload_or_download_link_is_asked_for_by_path_with_its_time_when_given() -> None:
    link = {"url": "https://api.example/v1/file-links/afl_x", "method": "PUT", "path": "/opt/agental/a.tgz", "expiresAt": "2026-11-18T12:15:00.000Z", "mostBytes": 10_000_000}
    agental, script = scripted(answer(200, sandbox()), answer(200, link), answer(200, {**link, "method": "GET"}))
    box = agental.sandboxes.get(ID)
    made = box.files.upload_link("a.tgz")
    assert (made.url, made.expires_at, made.most_bytes) == (link["url"], link["expiresAt"], 10_000_000)
    assert (script.sent[1].method, script.sent[1].url.path) == ("POST", f"/v1/sandboxes/{ID}/files/upload-link")
    assert script.body(1) == {"path": "a.tgz"}
    assert box.files.download_link("a.tgz", expires_in_seconds=120).method == "GET"
    assert script.sent[2].url.path == f"/v1/sandboxes/{ID}/files/download-link"
    assert script.body(2) == {"path": "a.tgz", "expiresInSeconds": 120}


# Keys signed by the root key of the shared test vectors, not agental's, which the client trusts by default.
SEALED_VECTORS = json.loads((Path(__file__).parent / "sealed_vectors.json").read_text())
KEPT_SECRET = {"name": "GITHUB_TOKEN", "hosts": ["api.github.com"], "sealedTo": ["sk_1"], "usedBy": {"templates": [], "sandboxes": []}, "refused": [{"sandboxId": ID, "why": "not_held"}], "createdAt": "", "updatedAt": ""}


def account_secrets_of(agental: Agental) -> AccountSecrets:
    return AccountSecrets(agental._http, [SEALED_VECTORS["root"]["publicKey"]])


def test_an_account_secret_is_sealed_here_for_the_organization_then_made_or_set_again_where_it_exists() -> None:
    key = SEALED_VECTORS["keys"]["key"]
    agental, script = scripted(
        answer(200, {"keys": [key, {**key, "kid": "sk_theirs", "owner": "organization"}]}),
        answer(200, {"activeOrganizationId": "org_1"}),
        answer(201, KEPT_SECRET),
        answer(200, {"keys": [key]}),
        answer(200, {"activeOrganizationId": "org_1"}),
        refusal(409, "secret_exists"),
        answer(200, KEPT_SECRET),
    )
    secrets = account_secrets_of(agental)
    kept = secrets.set("GITHUB_TOKEN", "ghp_0123456789", hosts=[" API.github.com", "api.github.com"])
    assert kept.refused[0].sandbox_id == ID
    assert [script.sent[0].url.path, script.sent[1].url.path] == ["/v1/secrets/key", "/v1/me"]
    assert (script.sent[2].method, script.sent[2].url.path) == ("POST", "/v1/secrets")
    body = script.body(2)
    assert (body["name"], body["hosts"], [each["kid"] for each in body["sealed"]]) == ("GITHUB_TOKEN", ["api.github.com"], [key["kid"]])
    assert b"ghp_0123456789" not in script.sent[2].content

    secrets.set("GITHUB_TOKEN", "ghp_9876543210", hosts=["api.github.com"])
    assert (script.sent[6].method, script.sent[6].url.path) == ("PUT", "/v1/secrets/GITHUB_TOKEN")
    assert script.body(6)["sealed"] == script.body(5)["sealed"]
    assert b"ghp_9876543210" not in script.sent[6].content


def test_an_account_secret_ignores_test_keys_by_default_seals_when_opted_in_and_rejects_test_only() -> None:
    import base64

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from agental._sync import _seal_for_account
    from agental.sealed import sealing_key_message

    key = SEALED_VECTORS["keys"]["key"]
    other_pub = SEALED_VECTORS["keys"]["orgKey"]
    seed = base64.urlsafe_b64decode(SEALED_VECTORS["root"]["seed"] + "=")
    root = Ed25519PrivateKey.from_private_bytes(seed)
    unsigned = {"kid": other_pub["kid"], "suite": other_pub["suite"], "owner": "test", "publicKey": other_pub["publicKey"], "seq": 1, "notAfter": "2029-12-19T00:00:00Z"}
    sig = base64.urlsafe_b64encode(root.sign(sealing_key_message(unsigned).encode())).rstrip(b"=").decode()
    test_key = {**unsigned, "signature": sig}

    # Default (no opt-in): ignores test_key and seals solely to key (SEC-SEAL-1, SEC-SEAL-3).
    a_default, s_default = scripted(answer(200, {"keys": [test_key, key]}), answer(200, {"activeOrganizationId": "org_1"}), answer(201, KEPT_SECRET))
    account_secrets_of(a_default).set("GITHUB_TOKEN", "ghp_0123456789", hosts=["api.github.com"])
    assert [e["kid"] for e in s_default.body(2)["sealed"]] == [key["kid"]]

    # Opted in: seals variable and tailscale-oauth to [key, test_key] in exact order.
    a_opt, s_opt = scripted(answer(200, {"keys": [test_key, key]}), answer(200, {"activeOrganizationId": "org_1"}), answer(201, KEPT_SECRET))
    AccountSecrets(a_opt._http, [SEALED_VECTORS["root"]["publicKey"]], allow_test_key=True).set("GITHUB_TOKEN", "ghp_0123456789", hosts=["api.github.com"])
    assert [e["kid"] for e in s_opt.body(2)["sealed"]] == [key["kid"], test_key["kid"]]

    a_ts, _ = scripted(answer(200, {"keys": [test_key, key]}), answer(200, {"activeOrganizationId": "org_1"}))
    ts_env = _seal_for_account(a_ts._http, [SEALED_VECTORS["root"]["publicKey"]], "TAILSCALE_OAUTH", "tskey-client-1", ["api.tailscale.com"], "tailscale-oauth", allow_test_key=True)
    assert [e["kid"] for e in ts_env] == [key["kid"], test_key["kid"]]

    a2, _ = scripted(answer(200, {"keys": [test_key, key]}), answer(200, {"activeOrganizationId": "org_1"}))
    app_env = _seal_for_account(a2._http, [SEALED_VECTORS["root"]["publicKey"]], "MY_APP", "secret-val", ["github.com"], "connection-app", allow_test_key=True)
    assert [e["kid"] for e in app_env] == [key["kid"]]

    a3, _ = scripted(answer(200, {"keys": [test_key, key]}), answer(200, {"activeOrganizationId": "org_1"}))
    code_env = _seal_for_account(a3._http, [SEALED_VECTORS["root"]["publicKey"]], "CLAUDE_CODE_OAUTH_TOKEN", "code#s", ["platform.claude.com"], "sign-in-code", allow_test_key=True)
    assert [e["kid"] for e in code_env] == [key["kid"]]

    # test-only response (zero agental keys) is rejected even when opted in.
    a_only, _ = scripted(answer(200, {"keys": [test_key]}))
    with pytest.raises(AgentalError, match="no key of agental's servers"):
        _seal_for_account(a_only._http, [SEALED_VECTORS["root"]["publicKey"]], "GITHUB_TOKEN", "ghp_0123456789", ["api.github.com"], "variable", allow_test_key=True)


def test_an_account_secret_is_not_sent_when_short_with_no_key_of_agentals_or_a_key_no_known_root_signed() -> None:
    key = SEALED_VECTORS["keys"]["key"]
    agental, script = scripted(
        answer(200, {"keys": [{**key, "owner": "organization"}]}),
        answer(200, {"keys": [key]}),
        answer(200, {"activeOrganizationId": "org_1"}),
    )
    secrets = account_secrets_of(agental)
    with pytest.raises(AgentalError, match="at least 8"):
        secrets.set("TOKEN", "short", hosts=["a.test"])
    with pytest.raises(AgentalError, match="no key of agental's servers"):
        secrets.set("TOKEN", "long enough", hosts=["a.test"])
    with pytest.raises(AgentalError, match="not signed"):
        agental.secrets.set("TOKEN", "long enough", hosts=["a.test"])
    assert all(request.method == "GET" for request in script.sent)


def test_an_account_secret_is_listed_read_narrowed_and_deleted_and_a_template_uses_one_by_name() -> None:
    agental, script = scripted(
        answer(200, {"secrets": [KEPT_SECRET]}),
        answer(200, KEPT_SECRET),
        answer(200, KEPT_SECRET),
        answer(200, {"usedBy": {"templates": ["tpl_0000000000000002"], "sandboxes": []}}),
        answer(200, template()),
        answer(200, {**KEPT_SECRET, "usedBy": {"templates": ["tpl_0000000000000002"], "sandboxes": []}}),
        answer(204),
    )
    assert [each.name for each in agental.secrets.list()] == ["GITHUB_TOKEN"]
    assert agental.secrets.get("GITHUB_TOKEN").used_by.templates == []
    agental.secrets.narrow_hosts("GITHUB_TOKEN", ["api.github.com"])
    assert (script.sent[2].method, script.sent[2].url.path, script.body(2)) == ("PUT", "/v1/secrets/GITHUB_TOKEN", {"hosts": ["api.github.com"]})
    assert agental.secrets.delete("GITHUB_TOKEN").templates == ["tpl_0000000000000002"]
    assert (script.sent[3].method, script.sent[3].url.path) == ("DELETE", "/v1/secrets/GITHUB_TOKEN")

    made = agental.templates.get("tpl_0000000000000002")
    assert made.secrets.use("GITHUB_TOKEN").used_by.templates == ["tpl_0000000000000002"]
    assert (script.sent[5].method, script.sent[5].url.path) == ("PUT", "/v1/templates/tpl_0000000000000002/secrets/GITHUB_TOKEN")
    made.secrets.unuse("GITHUB_TOKEN")
    assert (script.sent[6].method, script.sent[6].url.path) == ("DELETE", "/v1/templates/tpl_0000000000000002/secrets/GITHUB_TOKEN")


def tailscale_of(agental: Agental) -> Tailscale:
    return Tailscale(agental._http, [SEALED_VECTORS["root"]["publicKey"]])


def test_tailscale_seals_the_clients_secret_here_and_sandboxes_and_templates_join_and_leave_the_tailnet() -> None:
    key = SEALED_VECTORS["keys"]["key"]
    connected = {"connected": True, "clientId": "kTest1CNTRL", "sealedTo": [key["kid"]], "connectedAt": "2026-12-02T00:00:00Z", "updatedAt": "2026-12-02T00:00:00Z"}
    node = {"on": True, "name": "build", "tags": ["tag:ci"], "acceptRoutes": ["10.1.0.0/16"], "exitNode": None, "keepAddress": True, "updatedAt": "2026-12-02T00:00:00Z"}
    agental, script = scripted(
        answer(200, {"keys": [key, {**key, "kid": "sk_theirs", "owner": "organization"}]}),
        answer(200, {"activeOrganizationId": "org_1"}),
        answer(200, connected),
        answer(200, connected),
        answer(204),
        answer(201, sandbox()),
        answer(200, node),
        answer(200, node),
        answer(204),
        answer(200, template()),
        answer(200, {"on": True, "tags": ["tag:ci"], "acceptRoutes": [], "exitNode": None, "keepAddress": False, "updatedAt": None}),
        answer(204),
    )
    tailscale = tailscale_of(agental)
    assert tailscale.connect("kTest1CNTRL", "tskey-client-kTest1CNTRL-averysecretvalue").client_id == "kTest1CNTRL"
    assert (script.sent[2].method, script.sent[2].url.path) == ("PUT", "/v1/integrations/tailscale")
    body = script.body(2)
    assert (body["clientId"], [each["kid"] for each in body["clientSecret"]]) == ("kTest1CNTRL", [key["kid"]])
    assert all(b"averysecretvalue" not in sent.content for sent in script.sent)
    assert tailscale.get().connected
    tailscale.disconnect()
    assert (script.sent[4].method, script.sent[4].url.path) == ("DELETE", "/v1/integrations/tailscale")

    made = agental.sandboxes.create(name="build", tailnet=Tailnet(tags=["tag:ci"]))
    assert script.body(5)["tailnet"] == {"tags": ["tag:ci"]}
    assert made.join_tailnet(Tailnet(tags=["tag:ci"], accept_routes=["10.1.0.0/16"], keep_address=True)).keep_address
    assert (script.sent[6].method, script.sent[6].url.path, script.body(6)) == ("PUT", f"/v1/sandboxes/{ID}/tailnet", {"tags": ["tag:ci"], "acceptRoutes": ["10.1.0.0/16"], "keepAddress": True})
    assert made.tailnet().on
    made.leave_tailnet()
    assert (script.sent[8].method, script.sent[8].url.path) == ("DELETE", f"/v1/sandboxes/{ID}/tailnet")

    tpl = agental.templates.get("tpl_0000000000000002")
    assert tpl.set_tailnet(Tailnet(tags=["tag:ci"])).on
    assert (script.sent[10].method, script.sent[10].url.path, script.body(10)) == ("PUT", "/v1/templates/tpl_0000000000000002/tailnet", {"tags": ["tag:ci"]})
    tpl.remove_tailnet()
    assert (script.sent[11].method, script.sent[11].url.path) == ("DELETE", "/v1/templates/tpl_0000000000000002/tailnet")


def test_a_create_with_tailnet_none_joins_none_whatever_its_template_says() -> None:
    agental, script = scripted(answer(201, sandbox()))
    agental.sandboxes.create(name="build", tailnet=None)
    assert script.body(0)["tailnet"] is None


def test_tailscale_sends_nothing_for_another_clients_secret_or_a_key_no_known_root_signed() -> None:
    key = SEALED_VECTORS["keys"]["key"]
    agental, script = scripted(answer(200, {"keys": [key]}), answer(200, {"activeOrganizationId": "org_1"}))
    with pytest.raises(AgentalError, match="not Tailscale OAuth client"):
        tailscale_of(agental).connect("kTest1CNTRL", "tskey-client-kOther1CNTRL-averysecretvalue")
    with pytest.raises(AgentalError, match="not signed"):
        agental.tailscale.connect("kTest1CNTRL", "tskey-client-kTest1CNTRL-averysecretvalue")
    assert all(sent.method == "GET" for sent in script.sent)


SUBSCRIPTION = {"agent": "claude", "secret": "CLAUDE_CODE_OAUTH_TOKEN", "state": "signing_in", "signIn": {"userCode": None, "verificationUrl": None, "authorizeUrl": "https://claude.com/x", "expiresAt": ""}, "expiresAt": None, "renewAfter": None, "account": None, "why": None, "signedInAt": None, "revokeAt": ""}


def test_a_subscription_is_signed_in_and_claudes_pasted_code_is_sealed_here_for_sign_in_code_alone() -> None:
    key = SEALED_VECTORS["keys"]["key"]
    agental, script = scripted(
        answer(201, SUBSCRIPTION),
        answer(200, SUBSCRIPTION),
        answer(200, {"keys": [key]}),
        answer(200, {"activeOrganizationId": "org_1"}),
        answer(200, {**SUBSCRIPTION, "state": "signed_in", "signIn": None}),
    )
    subscriptions = Subscriptions(agental._http, [SEALED_VECTORS["root"]["publicKey"]])
    started = subscriptions.sign_in("claude")
    assert started.sign_in is not None and started.sign_in.authorize_url == "https://claude.com/x"
    assert (script.sent[0].method, script.sent[0].url.path) == ("POST", "/v1/subscriptions/claude/sign-in")
    with pytest.raises(AgentalError):
        subscriptions.paste_code("claude", "no-state-part")
    assert subscriptions.paste_code("claude", " pasted-code#state ").state == "signed_in"
    assert (script.sent[4].method, script.sent[4].url.path) == ("POST", "/v1/subscriptions/claude/code")
    assert script.body(4)["sealed"]["kid"] == key["kid"]
    assert b"pasted-code" not in script.sent[4].content


def test_the_organizations_ssh_keys_are_listed_let_in_moved_between_templates_and_removed_each_giving_the_sandboxes_it_could_not_reach() -> None:
    key = {"id": "key_0", "fingerprint": "SHA256:abc", "type": "ssh-ed25519", "comment": "ian@laptop", "templates": ["*"], "addedBy": "acct_1", "addedAt": "2026-12-04T10:00:00.000Z"}
    agental, script = scripted(
        answer(201, {"key": key, "added": True, "fromTemplates": [], "notReached": []}),
        answer(201, {"key": {**key, "templates": ["tpl_1", "tpl_2"]}, "added": True, "fromTemplates": ["tpl_2"], "notReached": []}),
        answer(200, {"keys": [key]}),
        answer(200, key),
        answer(200, {"key": {**key, "templates": ["tpl_1", "tpl_2"]}, "notReached": ["sbx_0123456789abcdef"]}),
        answer(200, {"notReached": []}),
    )
    line = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ian@laptop"
    assert agental.ssh_keys.add(line).key.templates == ["*"]
    assert (script.sent[0].method, script.sent[0].url.path, script.body(0)) == ("POST", "/v1/ssh-keys", {"publicKey": line})
    picked = agental.ssh_keys.add(line, templates=["tpl_1"])
    assert (picked.added, picked.from_templates) == (True, ["tpl_2"])
    assert script.body(1) == {"publicKey": line, "templates": ["tpl_1"]}
    listed = agental.ssh_keys.list()
    assert [(each.id, each.added_by) for each in listed] == [("key_0", "acct_1")]
    assert agental.ssh_keys.get("key_0").comment == "ian@laptop"
    assert script.sent[3].url.path == "/v1/ssh-keys/key_0"
    assert agental.ssh_keys.set_templates("key_0", ["tpl_1", "tpl_2"]).not_reached == ["sbx_0123456789abcdef"]
    assert (script.sent[4].method, script.body(4)) == ("PUT", {"templates": ["tpl_1", "tpl_2"]})
    assert agental.ssh_keys.remove("key_0") == []
    assert (script.sent[5].method, script.sent[5].url.path) == ("DELETE", "/v1/ssh-keys/key_0")


def test_an_organizations_own_size_is_made_listed_and_retired_by_its_name() -> None:
    made = {"name": "build-64", "vcpu": 16, "memoryMb": 65536, "diskGb": 200, "custom": True, "where": "agental", "units": 32, "priceMicrosPerHour": 324000, "retiredAt": None, "createdAt": "2026-12-04T00:00:00Z"}
    catalog = {"region": "eu", "regions": ["eu"], "used": 0, "vmIsolation": True, "sizes": [{"name": "small", "vcpu": 2, "memoryMb": 4096, "diskGb": 40}, made]}
    agental, script = scripted(answer(201, made), answer(200, catalog), answer(200, {**made, "retiredAt": "2026-12-05T00:00:00Z"}))

    size = agental.create_size("build-64", vcpus=16, memory_gb=64, disk_gb=200, where="agental")
    assert (script.sent[0].method, str(script.sent[0].url)) == ("POST", "https://api.test/v1/sizes")
    assert script.body(0) == {"name": "build-64", "vcpus": 16, "memoryGb": 64, "diskGb": 200, "where": "agental"}
    assert (size.custom, size.units, size.price_micros_per_hour) == (True, 32, 324000)

    small, own = agental.sizes().sizes
    assert (small.name, small.custom) == ("small", None)
    assert (own.name, own.where) == ("build-64", "agental")

    retired = agental.retire_size("build-64")
    assert (script.sent[2].method, str(script.sent[2].url)) == ("DELETE", "https://api.test/v1/sizes/build-64")
    assert retired.retired_at == "2026-12-05T00:00:00Z"


def test_a_size_made_is_not_sent_again_after_a_failing_host() -> None:
    # A second try after a lost answer would be refused as size_name_taken, so a made size is asked once.
    agental, script = scripted(refusal(500, "host_error"))
    with pytest.raises(ApiError, match="host_error"):
        agental.create_size("build-64", vcpus=16, memory_gb=64, disk_gb=200)
    assert len(script.sent) == 1


def test_a_guilds_addresses_are_made_listed_changed_rotated_and_deleted_and_a_request_waits_on_an_event_from_outside() -> None:
    trigger = {
        "id": "gtr_1",
        "name": "ci",
        "toRole": "builder",
        "channel": "general",
        "url": "https://agental.run/gtr_1",
        "signature": "github",
        "header": None,
        "ratePerMinute": 10,
        "signingSecretSet": False,
        "events": ["workflow_run.completed"],
        "createdAt": "2026-12-08T10:00:00.000Z",
        "rotatedAt": None,
    }
    message = {
        "id": "gms_1",
        "seq": 1,
        "channel": "general",
        "from": {"kind": "member", "memberId": "gmb_1", "name": "Atlas", "via": None},
        "to": None,
        "toRole": None,
        "text": "Wake me when CI on #12 ends.",
        "createdAt": "2026-12-08T10:00:00.000Z",
        "kind": "request",
        "answers": None,
        "request": {"open": True, "claimedBy": None, "claimedUntil": None, "closedReason": None, "answerId": None, "answerReceivedAt": None},
        "waitsFor": {"subject": "github:acme/shop#12", "event": "workflow_run.completed"},
    }
    agental, script = scripted(
        answer(201, {"trigger": trigger, "secret": "gts_first"}),
        answer(200, {"triggers": [trigger]}),
        answer(200, {**trigger, "events": None}),
        answer(200, {"trigger": trigger, "secret": "gts_second"}),
        answer(204),
        answer(200, {"calls": [{"id": "call_1", "triggerId": "gtr_1", "at": "2026-12-08T10:05:00.000Z", "status": 401, "reason": "no X-Hub-Signature-256 header was sent", "from": "203.0.113.9"}]}),
        answer(201, message),
    )

    made = agental.guilds.triggers.create("shop", "ci", to_role="builder", signature="github", events=["workflow_run.completed"])
    assert (made.secret, made.trigger.events) == ("gts_first", ["workflow_run.completed"])
    assert (script.sent[0].method, script.sent[0].url.path, script.body(0)) == ("POST", "/v1/guilds/shop/triggers", {"name": "ci", "toRole": "builder", "signature": "github", "events": ["workflow_run.completed"]})
    assert agental.guilds.triggers.list("shop")[0].url == "https://agental.run/gtr_1"
    assert agental.guilds.triggers.update("shop", "ci", every_event=True).events is None
    assert (script.sent[2].method, script.sent[2].url.path, script.body(2)) == ("PATCH", "/v1/guilds/shop/triggers/ci", {"events": None})
    assert agental.guilds.triggers.rotate("shop", "ci").secret == "gts_second"
    assert (script.sent[3].method, script.sent[3].url.path) == ("POST", "/v1/guilds/shop/triggers/ci/rotate")
    agental.guilds.triggers.delete("shop", "ci")
    assert (script.sent[4].method, script.sent[4].url.path) == ("DELETE", "/v1/guilds/shop/triggers/ci")
    refused = agental.guilds.calls("shop")
    assert (refused[0].status, refused[0].trigger_id, refused[0].from_) == (401, "gtr_1", "203.0.113.9")
    posted = agental.guilds.post("shop", "Wake me when CI on #12 ends.", as_="gmb_1", request=True, waits_for=GuildWait(subject="github:acme/shop#12", event="workflow_run.completed"))
    assert posted.waits_for == GuildWait(subject="github:acme/shop#12", event="workflow_run.completed")
    assert script.body(6) == {"text": "Wake me when CI on #12 ends.", "as": "gmb_1", "request": True, "waitsFor": {"subject": "github:acme/shop#12", "event": "workflow_run.completed"}}


def test_no_object_of_the_sdk_shows_the_api_key_in_repr_vars_or_a_pickle() -> None:
    """SEC-KEY-2."""
    key = "ag_secret_key_that_must_not_print"

    def script(request: httpx.Request) -> httpx.Response:
        return answer(200, template() if request.url.path.startswith("/v1/templates/") else sandbox())

    agental = Agental(key, base_url="https://api.test/", retry_delay=0, http_client=httpx.Client(transport=httpx.MockTransport(script)))
    box = agental.sandboxes.get(ID)
    tpl = agental.templates.get("tpl_0000000000000002")
    roots: dict[str, Any] = {"agental": agental, "sandbox": box, "template": tpl, "files": box.files, "commands": box.commands}

    # repr() and vars() of every object reachable from them by its attributes, as a logger or a debugger shows them.
    seen: set[int] = set()

    def walk(value: Any, where: str) -> None:
        if id(value) in seen or isinstance(value, (str, bytes, int, float, bool, type(None))):
            return
        seen.add(id(value))
        assert key not in repr(value), f"repr() of {where} shows the key"
        if isinstance(value, (list, tuple, set)):
            for index, item in enumerate(value):
                walk(item, f"{where}[{index}]")
        elif isinstance(value, dict):
            for name, item in value.items():
                walk(item, f"{where}[{name!r}]")
        elif hasattr(value, "__dict__") and type(value).__module__.startswith("agental"):
            assert key not in repr(vars(value)), f"vars() of {where} shows the key"
            walk(vars(value), f"vars({where})")

    for name, root in roots.items():
        walk(root, name)
    assert len(seen) > 20, "the walk reached the objects that hold the client"


@pytest.mark.parametrize(
    ("model", "answer_with_secret", "read"),
    [
        (models.CreatedApiKey, {"id": "key_1", "name": "ci", "secret": SHOWN_ONCE_SECRET}, lambda made: made.secret),
        (models.JobTriggerWithSecret, {"trigger": {"id": "trg_1"}, "secret": SHOWN_ONCE_SECRET}, lambda made: made.secret),
        (models.GuildTriggerWithSecret, {"trigger": {"id": "gtr_1"}, "secret": SHOWN_ONCE_SECRET}, lambda made: made.secret),
        (models.Webhook, {"id": "wh_1", "deliveries": [], "signingSecret": SHOWN_ONCE_SECRET}, lambda made: made.signing_secret),
        (models.ServerToJoin, {"server": {"id": "box_1"}, "join": {"token": SHOWN_ONCE_SECRET, "expiresAt": "t", "installCommand": f"(echo AGENTAL_JOIN_TOKEN={SHOWN_ONCE_SECRET}; curl -fsSL https://agental.io/server) | sudo bash"}}, lambda made: made.join.token),
        (models.CreatedGuild, {"id": "gld_1", "triggers": [{"trigger": {"id": "gtr_1"}, "secret": SHOWN_ONCE_SECRET}]}, lambda made: made.triggers[0].secret),
    ],
)
def test_a_secret_given_once_is_read_on_purpose_and_never_printed_logged_dumped_or_pickled(model: type, answer_with_secret: dict[str, Any], read: Any) -> None:
    """#3665, SEC-KEY-2: a new API key, trigger secret, webhook signing secret or server join token is read from its property, and nowhere else."""
    import copy
    import dataclasses
    import json
    import logging
    import pickle

    made = models.build(model, answer_with_secret)
    assert read(made) == SHOWN_ONCE_SECRET

    shown = {
        "repr": repr(made),
        "str": str(made),
        "f-string": f"{made}",
        "vars": repr(vars(made)),
        "asdict": repr(dataclasses.asdict(made)),
        "json of asdict": json.dumps(dataclasses.asdict(made), default=str),
        "logging": logging.Formatter("%(message)s").format(logging.makeLogRecord({"msg": "made %r", "args": (made,)})),
        "pickle": repr(pickle.dumps(made)),
    }
    for how, text in shown.items():
        assert SHOWN_ONCE_SECRET not in text, f"{how} shows the secret"

    # An unpickled answer or a deep copy has no secret, and says so rather than answering with something else.
    for again in (pickle.loads(pickle.dumps(made)), copy.deepcopy(made)):
        assert again == made
        if isinstance(again, models.Webhook):
            assert again.signing_secret is None
        else:
            with pytest.raises(AttributeError, match="leave the secret out"):
                read(again)


def test_the_api_key_is_never_pickled_not_even_with_the_settings_alone() -> None:
    import pickle

    key = "ag_secret_key_that_must_not_print"
    agental = Agental(key, base_url="https://api.test/")
    with pytest.raises(TypeError):
        pickle.dumps(agental)
    with pytest.raises(TypeError, match="not pickled"):
        pickle.dumps(agental._http.config)


def test_the_audit_log_is_read_a_page_at_a_time_every_entry_by_entries_and_exported_as_a_files_text() -> None:
    entry = {"id": "aud_1", "createdAt": "2026-12-10T09:00:00.000Z", "action": "key.created", "actor": {"kind": "user", "id": "usr_1", "label": "ada@example.com"}, "ip": "203.0.113.7", "userAgent": None, "target": {"kind": "api_key", "id": "key_1", "name": "ci"}, "details": {"preset": "ci"}}
    agental, script = scripted(
        answer(200, {"entries": [entry], "nextCursor": None}),
        answer(200, {"entries": [entry], "nextCursor": "aud_1"}),
        answer(200, {"entries": [{**entry, "id": "aud_0"}], "nextCursor": None}),
        httpx.Response(200, content=b"id,createdAt\n", headers={"content-type": "text/csv"}),
    )
    page = agental.audit_log.list(action="key.*", limit=10)
    assert [(each.actor.label, each.target.name if each.target else None, each.details) for each in page.entries] == [("ada@example.com", "ci", {"preset": "ci"})]
    assert dict(script.sent[0].url.params) == {"action": "key.*", "limit": "10"}
    assert [each.id for each in agental.audit_log.entries(since="2026-12-01T00:00:00Z")] == ["aud_1", "aud_0"]
    assert dict(script.sent[2].url.params) == {"since": "2026-12-01T00:00:00Z", "cursor": "aud_1", "limit": "500"}
    assert agental.audit_log.export("csv") == "id,createdAt\n"
    assert (script.sent[3].url.path, dict(script.sent[3].url.params)) == ("/v1/audit-log/export", {"format": "csv"})


def test_capability_presets_need_explicit_adoption_and_revocation_uses_the_current_revision() -> None:
    support = {"sandboxCapabilities": True}
    grants: models.CapabilityGrants = {
        "extendDeadline": {"maxExtraSeconds": 30}, "publishEndpoint": {"access": "organization"},
        "emailOwner": {"maxMessages": 2}, "stopSelf": True, "deleteSelf": {"requireRecoverySnapshot": True}, "snapshots": {"maxCount": 2, "maxStorageGb": 40},
        "forks": {"maxConcurrent": 2, "maxSpendMicros": 500000},
    }
    preset = {"size": "small", "capabilities": grants, "capabilityRevision": 7}
    policy = {"mode": "managed", "revision": 1, "capabilities": grants}
    agental, script = scripted(
        answer(200, template()), answer(200, support), answer(200, preset), answer(200, preset),
        answer(201, sandbox()), answer(200, support), answer(201, sandbox()), answer(200, support), answer(201, sandbox()),
        answer(200, policy), answer(200, policy), answer(200, {**policy, "revision": 2, "capabilities": {}}),
        answer(200, {"mode": "managed", "publishEndpoint": {"allowed": False, "access": None, "reason": "not_granted"}}), refusal(409, "stale_revision"),
    )
    t = agental.templates.get("tpl_0000000000000002")
    saved = t.set_start("small", capabilities=grants)
    assert (saved.capability_revision, saved.capabilities) == (7, grants)
    t.set_start("small")
    assert script.body(2) == {"size": "small", "capabilities": grants}
    assert script.body(3) == {"size": "small"}
    agental.sandboxes.create("old", template=t)
    agental.sandboxes.create("none", template=t, capabilities={})
    box = agental.sandboxes.create("preset", template=t, capabilities={"useTemplateRevision": 7})
    assert script.body(4) == {"name": "old", "templateId": t.id}
    assert script.body(6) == {"name": "none", "templateId": t.id, "capabilities": {}}
    assert script.body(8) == {"name": "preset", "templateId": t.id, "capabilities": {"useTemplateRevision": 7}}
    box.set_capability_policy(0, grants)
    assert box.revoke_capabilities(box.capability_policy().revision).capabilities == {}
    revoked = box.capabilities()
    assert revoked.mode == "managed"
    assert revoked.publish_endpoint.access is None and not revoked.publish_endpoint.allowed
    assert revoked.publish_endpoint.reason == "not_granted"
    with pytest.raises(ApiError):
        box.revoke_capabilities(1)
    assert script.body(9) == {"revision": 0, "capabilities": grants}
    assert script.body(11) == {"revision": 1, "capabilities": {}}
    assert script.sent[11].url.path == f"/v1/sandboxes/{ID}/capability-policy"
    assert script.sent[12].url.path == f"/v1/sandboxes/{ID}/capabilities"


def test_old_and_disabled_apis_receive_no_capability_writes_and_keys_cannot_issue_delegation() -> None:
    agental, script = scripted(answer(200, {}), answer(200, template()), answer(200, {"sandboxCapabilities": False}))
    with pytest.raises(AgentalError, match="unavailable"):
        agental.sandboxes.create(capabilities={})
    t = agental.templates.get("tpl_0000000000000002")
    with pytest.raises(AgentalError, match="unavailable"):
        t.set_start("small", capabilities={})
    with pytest.raises(AgentalError, match="signed-in"):
        agental.api_keys.create("nested", actions=["*", "sandbox.delegate"])
    assert [r.method for r in script.sent] == ["GET", "GET", "GET"]


def test_sandbox_self_only_uses_the_run_token_and_refuses_an_unrecognized_deadline_policy(monkeypatch: pytest.MonkeyPatch) -> None:
    from agental import AsyncSandboxSelf, SandboxSelf

    token = f"ags_{ID}.1.synthetic"
    monkeypatch.setenv("AGENTAL_SANDBOX_ID", ID)
    monkeypatch.setenv("AGENTAL_API_URL", "https://api.test/")
    monkeypatch.setenv("AGENTAL_API_KEY", "ag_account")
    with pytest.raises(AgentalError, match="SandboxSelf"):
        Agental()
    with Agental(api_key="ag_explicit_external_integration"):
        pass
    for invalid in ("", "ag_account", "ags_other.1.synthetic"):
        monkeypatch.setenv("AGENTAL_SANDBOX_TOKEN", invalid)
        with pytest.raises(AgentalError, match="AGENTAL_SANDBOX_TOKEN"):
            SandboxSelf()
    monkeypatch.setenv("AGENTAL_SANDBOX_TOKEN", token)
    expected = "2026-12-01T10:01:00Z"
    target = "2026-12-01T10:01:30Z"
    discovery = {
        "mode": "managed", "autoStopAt": expected, "onTimeout": "stop",
        "extendDeadline": {"allowed": True, "spentMs": 1000, "remainingMs": 30000},
        "publishEndpoint": {"access": "organization", "allowed": True, "reason": None},
    }
    script = Script(
        answer(200, discovery), answer(200, {"sandboxCapabilities": True}), answer(200, discovery),
        httpx.ConnectError("lost"), answer(200, {"autoStopAt": target}),
        answer(201, {"url": "https://preview.test", "port": 3000, "access": "organization"}),
        answer(200, {"sandboxCapabilities": True}), answer(200, {"mode": "unknown"}),
        answer(200, {}), refusal(403, "denied"), answer(200, {"autoStopAt": expected}),
    )
    with httpx.Client(auth=("user", "secret")) as signed_in, pytest.raises(AgentalError, match="without its own authentication"):
        SandboxSelf(http_client=signed_in)
    with httpx.Client(transport=httpx.MockTransport(script)) as client, SandboxSelf(http_client=client, retry_delay=0) as vm:
        assert token not in repr(vars(vm))
        here = vm.capabilities()
        assert here.extend_deadline.spent_ms == 1000
        assert (here.auto_stop_at, here.extend_deadline.remaining_ms, here.publish_endpoint.access) == (expected, 30000, "organization")
        assert vm.extend_deadline(expected_auto_stop_at=expected, at=target, idempotency_key="deadline-1").auto_stop_at == target
        with pytest.raises(TypeError, match="access"):
            vm.publish_endpoint(port=3000, access="anyone", idempotency_key="preview-1")
        assert vm.publish_endpoint(port=3000, idempotency_key="preview-1").access == "organization"
        with pytest.raises(AgentalError, match="managed policy"):
            vm.extend_deadline(expected_auto_stop_at=expected, in_seconds=90, idempotency_key="deadline-2")
        with pytest.raises(AgentalError, match="unavailable"):
            vm.extend_deadline(expected_auto_stop_at=expected, in_seconds=90, idempotency_key="deadline-3")
        with pytest.raises(ApiError):
            vm.publish_endpoint(port=3000, idempotency_key="preview-2")
        assert vm.auto_stop().auto_stop_at == expected
        assert script.sent[-1].url.path == f"/v1/sandboxes/{ID}/auto-stop"
    assert all(r.headers["authorization"] == f"Bearer {token}" for r in script.sent)
    assert [r.headers["idempotency-key"] for r in script.sent if r.method != "GET"] == ["deadline-1", "deadline-1", "preview-1", "preview-2"]
    for i in (3, 4):
        assert script.sent[i].url.path == f"/v1/sandboxes/{ID}/auto-stop"
        assert script.body(i) == {"expectedAutoStopAt": expected, "at": target}
    assert script.sent[5].url.path == f"/v1/sandboxes/{ID}/capabilities/publish-endpoint"
    assert script.body(5) == {"port": 3000}

    async def run() -> None:
        replies = Script(answer(200, discovery), answer(200, {"sandboxCapabilities": True}), answer(200, discovery), answer(200, {"autoStopAt": target}))
        async with httpx.AsyncClient(transport=httpx.MockTransport(replies)) as http, AsyncSandboxSelf(http_client=http) as vm:
            assert (await vm.capabilities()).on_timeout == "stop"
            result = await vm.extend_deadline(expected_auto_stop_at=expected, in_seconds=90, idempotency_key="deadline-4")
            assert result.auto_stop_at == target
        assert replies.body(3) == {"expectedAutoStopAt": expected, "inSeconds": 90}

    asyncio.run(run())


def test_managed_create_replays_the_same_key_and_omitted_name_when_enrollment_closes() -> None:
    """TECH-CREATE-1 applies after enrollment closes. Missing support must still block the request."""
    disabled = {"sandboxCapabilities": False}
    agental, script = scripted(
        answer(200, {"sandboxCapabilities": True}), answer(201, sandbox()),
        answer(200, disabled), answer(200, sandbox()), answer(200, disabled), refusal(503, "capabilities_disabled"),
        answer(200, disabled), answer(200, {}),
    )
    made = agental.sandboxes.create(capabilities={}, idempotency_key="create-01")
    assert agental.sandboxes.create(capabilities={}, idempotency_key="create-01").id == made.id
    with pytest.raises(ApiError) as denied:
        agental.sandboxes.create(capabilities={}, idempotency_key="create-02")
    assert denied.value.code == "capabilities_disabled"
    with pytest.raises(AgentalError, match="unavailable"):
        agental.sandboxes.create(capabilities={})
    with pytest.raises(AgentalError, match="unavailable"):
        agental.sandboxes.create(capabilities={}, idempotency_key="create-01")
    requests = [r for r in script.sent if r.method == "POST"]
    assert [r.headers["Idempotency-Key"] for r in requests] == ["create-01", "create-01", "create-02"]
    assert all(json.loads(r.content) == {"capabilities": {}} for r in requests)


def test_sandbox_actions_use_the_same_run_token_and_stable_fork_and_execution_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    from agental import AsyncSandboxSelf, SandboxSelf

    token = f"ags_{ID}.2.synthetic"
    monkeypatch.setenv("AGENTAL_SANDBOX_ID", ID)
    monkeypatch.setenv("AGENTAL_API_URL", "https://api.test/")
    monkeypatch.setenv("AGENTAL_SANDBOX_TOKEN", token)
    monkeypatch.setenv("AGENTAL_API_KEY", "ag_account")
    child = "sbx_child"
    key = "task-1+a&b"
    result = {"exitCode": None, "stdout": "partial", "stderr": "", "truncated": True}
    discovery = {
        "emailOwner": {"allowed": True, "reason": None, "maxMessages": 2, "usedMessages": 1},
        "stopSelf": {"granted": True, "allowed": True, "reason": None},
        "snapshots": {"allowed": True, "reason": None, "maxCount": 2, "usedCount": 1, "maxStorageGb": 40, "usedStorageGb": 10},
        "forks": {"allowed": True, "reason": None, "maxConcurrent": 2, "maxSpendMicros": 500000, "active": 0, "reservedMicros": 0},
    }
    script = Script(
        answer(200, discovery), answer(200, {"sent": True}), answer(200, {"snapshotId": "snap_one"}),
        httpx.ConnectError("lost"), answer(200, {"childId": child}), answer(200, {"children": [{"childId": child, "status": "running"}]}),
        answer(200, result), answer(200, result), refusal(403, "denied"), answer(200, {"deleted": True}), answer(200, {"stopped": True}),
    )
    with httpx.Client(transport=httpx.MockTransport(script)) as client, SandboxSelf(http_client=client, retry_delay=0) as vm:
        here = vm.capabilities()
        assert (here.email_owner.used_messages, here.snapshots.used_storage_gb, here.forks.max_spend_micros, here.stop_self.granted) == (1, 10, 500000, True)
        with pytest.raises(TypeError, match="to"):
            vm.email_owner(subject="Done", text="Ready", to="other@example.test", idempotency_key="notify-1")
        with pytest.raises(ValueError, match="child_id"):
            vm.fork_result(child_id="..", key=key)
        with pytest.raises(ValueError, match="idempotency_key"):
            vm.stop(idempotency_key="")
        with pytest.raises(ValueError, match="command"):
            vm.fork_exec(child_id=child, command="pwd", idempotency_key=key)
        assert len(script.sent) == 1
        assert vm.email_owner(subject="Done", text="Ready", idempotency_key="notify-1").sent
        assert vm.snapshot(name="checkpoint", idempotency_key="snapshot-1").snapshot_id == "snap_one"
        assert vm.fork(name="test", ttl_seconds=600, idempotency_key="create-1").child_id == child
        assert vm.forks().children[0].child_id == child
        command = ["printf", "%s", "--help"]
        ran = vm.fork_exec(child_id=child, command=command, timeout_ms=1000, idempotency_key=key)
        assert ran.exit_code is None and ran.truncated and ran.stdout == "partial"
        assert vm.fork_result(child_id=child, key=key) == ran
        with pytest.raises(ApiError):
            vm.fork_result(child_id="sbx_other", key=key)
        assert vm.fork_delete(child_id=child, idempotency_key="delete-1").deleted
        assert vm.stop(idempotency_key="stop-001").stopped
    base = f"/v1/sandboxes/{ID}/capabilities"
    assert all(r.headers["authorization"] == f"Bearer {token}" for r in script.sent)
    assert [(r.url.path, dict(r.url.params)) for r in script.sent if r.method == "GET"] == [
        (base, {}), (f"{base}/forks", {}), (f"{base}/forks/{child}/result", {"key": key}), (f"{base}/forks/sbx_other/result", {"key": key}),
    ]
    assert [(r.url.path, r.headers["idempotency-key"], json.loads(r.content)) for r in script.sent if r.method == "POST"] == [
        (f"{base}/email-owner", "notify-1", {"subject": "Done", "text": "Ready"}),
        (f"{base}/snapshots", "snapshot-1", {"name": "checkpoint"}),
        (f"{base}/forks", "create-1", {"name": "test", "ttlSeconds": 600}),
        (f"{base}/forks", "create-1", {"name": "test", "ttlSeconds": 600}),
        (f"{base}/forks/{child}/exec", key, {"command": command, "timeoutMs": 1000}),
        (f"{base}/forks/{child}/delete", "delete-1", {}), (f"{base}/stop", "stop-001", {}),
    ]

    async def run() -> None:
        replies = Script(answer(200, {"childId": child}), answer(200, result), answer(200, {"deleted": True}))
        async with httpx.AsyncClient(transport=httpx.MockTransport(replies)) as http, AsyncSandboxSelf(http_client=http) as vm:
            made = await vm.fork(name="test", ttl_seconds=600, idempotency_key="create-2")
            assert (await vm.fork_exec(child_id=made.child_id, command=command, idempotency_key=key)).truncated
            assert (await vm.fork_delete(child_id=made.child_id, idempotency_key="delete-2")).deleted
        assert replies.body(1) == {"command": command}

    asyncio.run(run())


def test_delete_self_requires_exact_confirmation_and_its_own_grant(monkeypatch: pytest.MonkeyPatch) -> None:
    from agental import AsyncSandboxSelf, DeleteSelfCapability, SandboxSelf

    token = f"ags_{ID}.2.synthetic"
    monkeypatch.setenv("AGENTAL_SANDBOX_ID", ID)
    monkeypatch.setenv("AGENTAL_API_URL", "https://api.test/")
    monkeypatch.setenv("AGENTAL_SANDBOX_TOKEN", token)
    monkeypatch.setenv("AGENTAL_API_KEY", "ag_account")
    stop = {"granted": True, "allowed": True, "reason": None}
    denied = {"granted": False, "allowed": False, "reason": "not_granted", "requireRecoverySnapshot": False}
    blocked = {"granted": True, "allowed": False, "reason": "in_use_by_jobs", "requireRecoverySnapshot": True}
    script = Script(
        answer(200, {"stopSelf": stop, "deleteSelf": denied}), refusal(403, "not_granted"),
        answer(200, {"deleteSelf": blocked}), refusal(409, "in_use_by_jobs"),
        httpx.ConnectError("lost"), answer(200, {"deleted": True}),
    )
    with httpx.Client(transport=httpx.MockTransport(script)) as client, SandboxSelf(http_client=client, retry_delay=0) as vm:
        with pytest.raises(TypeError, match="confirm_id"):
            vm.delete_self(idempotency_key="delete-001")
        with pytest.raises(TypeError, match="pause_jobs"):
            vm.delete_self(confirm_id=ID, idempotency_key="delete-001", pause_jobs=True)
        with pytest.raises(TypeError, match="require_recovery_snapshot"):
            vm.delete_self(confirm_id=ID, idempotency_key="delete-001", require_recovery_snapshot=False)
        for other in ("", "parent", "sbx_other", ID + " "):
            with pytest.raises(ValueError, match="exact ID"):
                vm.delete_self(confirm_id=other, idempotency_key="delete-001")
        with pytest.raises(ValueError, match="idempotency_key"):
            vm.delete_self(confirm_id=ID, idempotency_key="")
        assert not script.sent
        discovery = vm.capabilities()
        assert discovery.stop_self.allowed and discovery.delete_self == DeleteSelfCapability(False, False, "not_granted", False)
        with pytest.raises(ApiError) as refused:
            vm.delete_self(confirm_id=ID, idempotency_key="no-grant")
        assert refused.value.code == "not_granted"
        assert vm.capabilities().delete_self == DeleteSelfCapability(True, False, "in_use_by_jobs", True)
        with pytest.raises(ApiError) as refused:
            vm.delete_self(confirm_id=ID, idempotency_key="job-blocked")
        assert refused.value.code == "in_use_by_jobs"
        assert vm.delete_self(confirm_id=ID, idempotency_key="delete-001").deleted
    assert all(r.headers["authorization"] == f"Bearer {token}" for r in script.sent)
    writes = [r for r in script.sent if r.method != "GET"]
    assert [r.headers["idempotency-key"] for r in writes] == ["no-grant", "job-blocked", "delete-001", "delete-001"]
    for r in writes:
        assert r.method == "POST" and r.url.path == f"/v1/sandboxes/{ID}/capabilities/delete"
        assert json.loads(r.content) == {"confirmId": ID}

    async def run() -> None:
        replies = Script(answer(200, {"deleted": True}))
        async with httpx.AsyncClient(transport=httpx.MockTransport(replies)) as http, AsyncSandboxSelf(http_client=http) as vm:
            assert (await vm.delete_self(confirm_id=ID, idempotency_key="delete-002")).deleted
        assert replies.body(0) == {"confirmId": ID}

    asyncio.run(run())


def test_owner_creates_keep_the_exact_delete_safeguard_without_granting_general_snapshots() -> None:
    support = {"sandboxCapabilities": True}
    agental, script = scripted(answer(200, support), answer(201, sandbox()), answer(200, support), answer(201, sandbox()))
    guarded: models.CapabilityGrants = {"deleteSelf": {"requireRecoverySnapshot": True}}
    agental.sandboxes.create("guarded", capabilities=guarded)
    agental.sandboxes.create("plain", capabilities={"deleteSelf": True})
    assert script.body(1) == {"name": "guarded", "capabilities": guarded}
    assert script.body(3) == {"name": "plain", "capabilities": {"deleteSelf": True}}
