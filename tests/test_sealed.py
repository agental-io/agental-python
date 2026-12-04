import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agental.sealed import (
    SEALED_SUITE,
    SealingError,
    seal,
    seal_with_ephemeral_for_tests,
    sealed_aad,
    sealing_key_message,
    verify_sealing_key,
)

# The same file as deploy/box/hidden-proxy/testdata/sealed-vectors.json, which the boxes' Go opens.
VECTORS = json.loads((Path(__file__).parent / "sealed_vectors.json").read_text(encoding="utf-8"))
ROOTS = [VECTORS["root"]["publicKey"]]
KEY = VECTORS["keys"]["key"]
SECRET = VECTORS["sealed"][0]["secret"]


def secret_args(secret: dict, **changes: object) -> dict:
    merged = {**secret, **changes}
    return {"value": merged["value"], "hosts": merged["hosts"], "org": merged["org"], "name": merged["name"]}


def test_sealing_with_the_vectors_one_time_keys_gives_the_vectors_envelopes_byte_for_byte() -> None:
    for case in VECTORS["sealed"]:
        s = case["secret"]
        envelope = seal_with_ephemeral_for_tests(
            VECTORS["keys"][case["sealingKey"]], s["value"], s["hosts"], s["org"], s["name"], s["purpose"], s["sealedAt"], case["ephemeral"]["privateKey"]
        )
        assert envelope == case["envelope"]


def test_a_sealing_key_is_trusted_only_when_the_root_key_signed_it_as_it_is() -> None:
    for key in VECTORS["keys"].values():
        verify_sealing_key(key, ROOTS)
    for case in VECTORS["refusedKeys"]:
        with pytest.raises(SealingError):
            verify_sealing_key(case["key"], ROOTS)


def test_with_no_root_key_given_nothing_can_be_sealed() -> None:
    with pytest.raises(SealingError, match="no root key"):
        seal(KEY, **secret_args(SECRET), roots=())


def test_seal_gives_a_fresh_envelope_each_time_with_only_its_key_and_suite_in_the_clear() -> None:
    one = seal(KEY, **secret_args(SECRET), roots=ROOTS)
    two = seal(KEY, **secret_args(SECRET), roots=ROOTS)
    assert one["kid"] == KEY["kid"] and one["suite"] == SEALED_SUITE
    assert one["enc"] != two["enc"]
    assert SECRET["value"] not in json.dumps(one)
    with pytest.raises(SealingError, match="not signed"):
        seal(VECTORS["refusedKeys"][0]["key"], **secret_args(SECRET), roots=ROOTS)


def test_an_organizations_own_key_seals_only_that_organizations_secrets() -> None:
    org_key = VECTORS["keys"]["orgKey"]
    seal(org_key, **secret_args(SECRET, org=org_key["owner"]), roots=ROOTS)
    with pytest.raises(SealingError, match="holds org_0123456789abcdef's secrets"):
        seal(org_key, **secret_args(SECRET, org="org_somebodyelse"), roots=ROOTS)


def test_a_secret_needs_a_host_an_organization_and_a_name_without_nul() -> None:
    with pytest.raises(SealingError, match="at least one host"):
        seal(KEY, **secret_args(SECRET, hosts=[]), roots=ROOTS)
    with pytest.raises(SealingError, match="organization and its name"):
        seal(KEY, **secret_args(SECRET, name=""), roots=ROOTS)
    with pytest.raises(SealingError, match="NUL"):
        seal(KEY, **secret_args(SECRET, name="A\x00B"), roots=ROOTS)


def test_the_root_key_signs_the_keys_id_suite_owner_and_public_half() -> None:
    import base64

    seed = base64.urlsafe_b64decode(VECTORS["root"]["seed"] + "=")
    signature = Ed25519PrivateKey.from_private_bytes(seed).sign(sealing_key_message(KEY).encode())
    assert base64.urlsafe_b64encode(signature).rstrip(b"=").decode() == KEY["signature"]
    assert sealed_aad("org_1", "TOKEN") == b"agental sealed secret aad v1\x00org_1\x00TOKEN"


def test_a_broken_value_a_host_string_or_a_key_that_is_not_base64url_is_refused_not_sealed() -> None:
    with pytest.raises(SealingError, match="lone surrogate"):
        seal(KEY, **secret_args(SECRET, value="abc\ud800def"), roots=ROOTS)
    with pytest.raises(SealingError, match="as a list"):
        seal(KEY, **secret_args(SECRET, hosts="api.github.com"), roots=ROOTS)
    with pytest.raises(SealingError, match="host cannot be empty"):
        seal(KEY, **secret_args(SECRET, hosts=["api.github.com", ""]), roots=ROOTS)
    with pytest.raises(SealingError):
        seal({**KEY, "publicKey": KEY["publicKey"] + "+"}, **secret_args(SECRET), roots=ROOTS)
    with pytest.raises(SealingError):
        seal({**KEY, "publicKey": "AQ!ID\nBA"}, **secret_args(SECRET), roots=ROOTS)


def test_a_value_is_sealed_as_a_variable_unless_told_otherwise_and_never_for_an_unknown_purpose() -> None:
    case = VECTORS["sealed"][0]
    s = case["secret"]
    assert s["purpose"] == "variable"
    # The default is "variable": the same bytes as the vector, which names it.
    import agental.sealed as sealed_module

    default = sealed_module._seal_with(
        VECTORS["keys"][case["sealingKey"]], s["value"], s["hosts"], s["org"], s["name"], "variable", s["sealedAt"],
        sealed_module.X25519PrivateKey.from_private_bytes(sealed_module._from_b64(case["ephemeral"]["privateKey"])),
    )
    assert default == case["envelope"]
    # An OAuth app a box signs a connection in through (docs/connections.md), as the TypeScript SDK seals one.
    seal_with_ephemeral_for_tests(
        VECTORS["keys"][case["sealingKey"]], s["value"], s["hosts"], s["org"], s["name"], "connection-app", s["sealedAt"], case["ephemeral"]["privateKey"]
    )
    with pytest.raises(SealingError):
        seal_with_ephemeral_for_tests(
            VECTORS["keys"][case["sealingKey"]], s["value"], s["hosts"], s["org"], s["name"], "shell", s["sealedAt"], case["ephemeral"]["privateKey"]
        )
