"""Client contracts for external S3 credentials."""

from __future__ import annotations

import pickle

import pytest

from test_client import answer, scripted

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
