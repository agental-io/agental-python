"""Client contracts for Guild file transfers and external S3 credentials."""

from __future__ import annotations

import asyncio
import pickle
from urllib.parse import quote

import httpx
import pytest

from agental import AsyncAgental, ApiError, GuildDeliveryError, GuildDeliveryFile, GuildFileTransferError

from test_client import Script, answer, refusal, scripted

GATEWAY = "https://s3.agental.io"
PREFIX = "/v1/guilds/shop"
MEMBER = "agm_agent"
REQUEST = "gms_request"
TIMESTAMP = "2026-12-17T17:00:00Z"


def test_external_bucket_keys_keep_their_secrets_out_of_inspection_and_support_rotation() -> None:
    key = {
        "id": "bkid", "accessKeyId": "access-original", "name": "export", "access": "read",
        "bucketIds": ["bkt_1"], "createdAt": TIMESTAMP, "rotatedAt": None,
    }
    client, api = scripted(
        answer(201, {**key, "secretAccessKey": "creation-secret"}),
        answer(201, {**key, "id": "all-key", "bucketIds": None, "secretAccessKey": "all-secret"}),
        answer(200, {"keys": [key]}),
        answer(200, {**key, "accessKeyId": "access-rotated", "rotatedAt": TIMESTAMP, "secretAccessKey": "rotation-secret"}),
        answer(204),
    )
    created = client.buckets.create_key("export", access="read", bucket_ids=["bkt_1"])
    assert created.secret_access_key == "creation-secret"
    assert "creation-secret" not in repr(created)
    with pytest.raises(TypeError):
        pickle.dumps(created)
    with pytest.raises(TypeError):
        vars(created)
    assert client.buckets.create_key("all", access="write", bucket_ids=None).key.bucket_ids is None
    assert client.buckets.list_keys() == [created.key]
    rotated = client.buckets.rotate_key(created.key.id)
    assert rotated.key.access_key_id == "access-rotated"
    assert rotated.secret_access_key == "rotation-secret"
    client.buckets.revoke_key(created.key.id)
    assert [(request.method, request.url.path) for request in api.sent] == [
        ("POST", "/v1/bucket-keys"), ("POST", "/v1/bucket-keys"), ("GET", "/v1/bucket-keys"),
        ("POST", "/v1/bucket-keys/bkid/rotate"), ("DELETE", "/v1/bucket-keys/bkid"),
    ]
    assert api.body(0) == {"name": "export", "access": "read", "bucketIds": ["bkt_1"]}
    assert api.body(1) == {"name": "all", "access": "write", "bucketIds": None}
    assert api.answers == []


def test_join_returns_the_outside_token_without_showing_it_in_the_member_model() -> None:
    client, _ = scripted(answer(201, {"id": MEMBER, "memberToken": "agg_member.api-secret"}))
    joined = client.guilds.join("shop", "Atlas", "reviewer")
    assert joined.member_token == "agg_member.api-secret"
    assert "agg_member.api-secret" not in repr(joined)
    assert "agg_member.api-secret" not in repr(vars(joined))
    assert b"agg_member.api-secret" not in pickle.dumps(joined)


def test_local_delivery_resumes_pending_uploads_and_reuses_the_answer_in_its_original_channel() -> None:
    files = [
        GuildDeliveryFile("résumé.pdf", b"%PDF", "application/pdf"),
        GuildDeliveryFile("summary.csv", b"name,value\nexample,42\n", "text/csv"),
    ]
    refs = [{"path": file.path} for file in files]
    uploads = [
        {**ref, "token": f"file-token-{index}", "url": f"{GATEWAY}/reports/results/{quote(ref['path'], safe='')}", "expiresAt": TIMESTAMP}
        for index, ref in enumerate(refs)
    ]
    request = {"id": REQUEST, "channel": "results"}
    delivered = {"id": "gms_answer"}
    attempt = {"transferId": "gtr_1", "alreadyDelivered": False}
    client, api = scripted(
        answer(200, {**attempt, "completedPaths": [], "uploads": uploads}),
        answer(200, {"request": request, "answer": None}),
        answer(200, {**attempt, "completedPaths": [files[0].path], "uploads": uploads[1:]}),
        answer(200, {"request": request, "answer": None}),
        answer(200, delivered),
        answer(200, {"transferId": None, "alreadyDelivered": True, "completedPaths": [file.path for file in files], "uploads": []}),
        answer(200, {"request": request, "answer": delivered}),
    )
    gateway = Script(answer(200), httpx.Response(503, content=b"file-token-1"), answer(200))
    client._http.bucket_transport = httpx.MockTransport(gateway)

    def deliver() -> str:
        return client.guilds.deliver("shop", REQUEST, "Results.", as_=MEMBER, files=files, retry_key="answer-42").id

    with pytest.raises(GuildDeliveryError) as err:
        deliver()
    assert err.value.uploaded_paths == (files[0].path,)
    cause = err.value.__cause__
    assert isinstance(cause, GuildFileTransferError) and cause.status == 503
    assert "file-token-1" not in repr(err.value)
    assert deliver() == "gms_answer"
    assert deliver() == "gms_answer"
    base = f"{PREFIX}/requests/{REQUEST}"
    assert [(request.method, request.url.path) for request in api.sent] == [
        ("POST", f"{base}/file-uploads"), ("GET", base),
        ("POST", f"{base}/file-uploads"), ("GET", base), ("POST", f"{PREFIX}/channels/results/messages"),
        ("POST", f"{base}/file-uploads"), ("GET", base),
    ]
    assert api.body(0) == {"as": MEMBER, "retryKey": "answer-42", "files": refs}
    assert api.body(4) == {
        "as": MEMBER, "answers": REQUEST, "text": "Results.", "files": refs, "retryKey": "answer-42", "transferId": "gtr_1",
    }
    assert [(request.method, request.url.path, request.content, request.headers["Authorization"]) for request in gateway.sent] == [
        ("PUT", "/reports/results/résumé.pdf", files[0].data, "Bearer file-token-0"),
        ("PUT", "/reports/results/summary.csv", files[1].data, "Bearer file-token-1"),
        ("PUT", "/reports/results/summary.csv", files[1].data, "Bearer file-token-1"),
    ]
    assert api.answers == gateway.answers == []


def test_conflicting_guild_upload_gives_new_path_guidance_and_leaves_the_answer_open() -> None:
    client, api = scripted(
        answer(200, {
            "transferId": "attempt", "alreadyDelivered": False, "completedPaths": [],
            "uploads": [{"path": "report.csv", "url": f"{GATEWAY}/reports/results/report.csv", "token": "data-grant"}],
        }),
        answer(200, {"request": {"id": REQUEST, "channel": "results"}, "answer": None}),
    )
    gateway = Script(httpx.Response(412, content=b"data-grant"))
    client._http.bucket_transport = httpx.MockTransport(gateway)
    with pytest.raises(GuildDeliveryError, match="unused paths for all files and a new retry key") as err:
        client.guilds.deliver("shop", REQUEST, "Results.", as_=MEMBER, files=[GuildDeliveryFile("report.csv", b"a,b")],
                              retry_key="answer-42")
    assert err.value.uploaded_paths == ()
    cause = err.value.__cause__
    assert isinstance(cause, GuildFileTransferError) and cause.status == 412
    assert "data-grant" not in repr(err.value)
    assert [request.method for request in api.sent] == ["POST", "GET"]
    assert [request.method for request in gateway.sent] == ["PUT"]
    assert api.answers == gateway.answers == []


def test_joined_members_list_file_references_and_request_fresh_access_for_each_read() -> None:
    reference = {"id": "gfl_0000000000000001", "path": "summary.csv"}
    grant = {"url": f"{GATEWAY}/reports/results/summary.csv", "token": "download-token", "expiresAt": TIMESTAMP}
    access = {"access": "none", "binding": {"bucketId": "bkt_1", "prefix": "results"}, "bindingRevision": 7}
    client, api = scripted(
        answer(200, {"binding": {"bucketId": "bkt_1", "prefix": "results", "region": "eu"}, "templates": []}),
        answer(200, access), answer(200, {**access, "access": "read"}),
        answer(200, {"files": [reference], "nextCursor": "continue", "sandboxBucket": None}),
        answer(200, {"files": [], "nextCursor": None, "sandboxBucket": None}),
        answer(200, grant), answer(200, grant),
        answer(200, access), refusal(403, "guild_file_access_denied"),
    )
    gateway = Script(
        httpx.Response(206, content=b"value"),
        httpx.Response(307, headers={"Location": "https://elsewhere.test/"}),
    )
    client._http.bucket_transport = httpx.MockTransport(gateway)
    binding = client.guilds.set_bucket("shop", "bkt_1", prefix="results").binding
    assert binding is not None and binding.prefix == "results"
    view = client.guilds.member_file_access("shop", MEMBER)
    assert view.access == "none" and view.binding_revision == 7
    assert client.guilds.set_member_file_access("shop", MEMBER, "read", expected_binding_revision=7).access == "read"
    assert api.body(2) == {"access": "read", "expectedBindingRevision": 7}
    page = client.guilds.request_files("shop", REQUEST, as_=MEMBER)
    client.guilds.files("shop", as_=MEMBER, cursor=page.next_cursor)
    file_id = page.files[0].id
    assert client.guilds.fetch_file("shop", file_id, as_=MEMBER, range_="bytes=0-4") == b"value"
    assert gateway.sent[0].headers["Range"] == "bytes=0-4"
    assert gateway.sent[0].headers["Authorization"] == "Bearer download-token"
    assert dict(api.sent[4].url.params) == {"as": MEMBER, "cursor": "continue"}
    with pytest.raises(GuildFileTransferError) as redirect:
        client.guilds.head_file("shop", file_id)
    assert redirect.value.status == 307
    assert len(gateway.sent) == 2
    assert client.guilds.set_member_file_access("shop", MEMBER, "none").access == "none"
    with pytest.raises(ApiError, match="guild_file_access_denied"):
        client.guilds.fetch_file("shop", file_id, as_=MEMBER)
    assert api.answers == gateway.answers == []


def test_async_guild_file_grants_are_limited_to_the_configured_https_gateway() -> None:
    async def exercise() -> None:
        api = Script(
            answer(200, {"url": "https://elsewhere.test/private", "token": "download-token"}),
            answer(200, {"url": "https://gateway.test/private", "token": "download-token"}),
        )
        gateway = Script(httpx.Response(200, content=b"data"))
        async with httpx.AsyncClient(transport=httpx.MockTransport(api)) as http:
            client = AsyncAgental("agg_member.api-secret", http_client=http, bucket_gateway_origin="https://gateway.test")
            client._http.bucket_transport = httpx.MockTransport(gateway)
            with pytest.raises(GuildFileTransferError, match="Untrusted"):
                await client.guilds.fetch_file("shop", "gfr_1")
            assert gateway.sent == []
            assert await client.guilds.fetch_file("shop", "gfr_1") == b"data"
            assert gateway.sent[0].headers["Authorization"] == "Bearer download-token"

    asyncio.run(exercise())
