import asyncio
import base64
import hashlib
import json
from datetime import datetime, timezone
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

from agental import (
    Agental,
    AgentalError,
    ApiError,
    AsyncAgental,
    LISTED_SERVICE_SPECS,
    KeyTrustEntry,
    SealingError,
    SealingTrustOptions,
    admitting_key_id,
    admitting_key_message,
    box_attestation_message,
    canonical_transparency_record,
    certificate_message,
    connection_app_message,
    ed25519_spki,
    rekor_log_id,
    resolve_sealing_targets,
    sign_connection_app,
    sign_dual_seal_opt_in,
    verify_box_attestation,
    verify_connection_app_signature,
    verify_dual_seal_opt_in,
)
from agental._sync import connection_app_value
from agental.sealed import ROOT_PUBLIC_KEYS, sealing_key_id, sealing_key_message

NOW = datetime(2026, 12, 20, 0, 0, 0, tzinfo=timezone.utc)


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _make_ed25519() -> tuple[Ed25519PrivateKey, bytes, str, str]:
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    seed = priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    return priv, pub, _b64u(pub), _b64u(seed)


def _make_sealing_key(owner: str, signer: Ed25519PrivateKey, seq: int = 1, not_after: str = "2028-01-01T00:00:00Z") -> dict[str, Any]:
    pub = X25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    unsigned: dict[str, Any] = {
        "kid": sealing_key_id(pub),
        "suite": "x25519-hkdf-sha256-aes256gcm",
        "owner": owner,
        "publicKey": _b64u(pub),
    }
    if seq > 0:
        unsigned["seq"] = seq
        unsigned["notAfter"] = not_after
    sig = signer.sign(sealing_key_message(unsigned).encode("utf-8"))  # type: ignore[arg-type]
    return {**unsigned, "signature": _b64u(sig)}


def _make_rekor_proof(
    key: dict[str, Any],
    root_priv: Ed25519PrivateKey,
    root_pub: bytes,
    log_priv: Ed25519PrivateKey,
    log_pub: bytes,
    origin: str,
    policy: str,
) -> tuple[dict[str, Any], dict[str, str]]:
    owner_hash = hashlib.sha256(key["owner"].encode("utf-8")).hexdigest()
    record = {
        "v": 1,
        "ownerHash": owner_hash,
        "rootPublicKey": _b64u(root_pub),
        "policy": policy,
        "sealingKey": {
            "kid": key["kid"],
            "suite": key["suite"],
            "owner": key["owner"],
            "publicKey": key["publicKey"],
            "seq": key["seq"],
            "notAfter": key["notAfter"],
            "signature": key["signature"],
        },
    }
    record_bytes = canonical_transparency_record(record)  # type: ignore[arg-type]
    digest = hashlib.sha512(record_bytes).digest()
    body_obj = {
        "apiVersion": "0.0.2",
        "kind": "hashedrekord",
        "spec": {
            "hashedRekordV002": {
                "data": {"algorithm": "SHA2_512", "digest": _b64(digest)},
                "signature": {
                    "content": _b64(root_priv.sign(digest)),
                    "verifier": {
                        "keyDetails": "PKIX_ED25519_PH",
                        "publicKey": {"rawBytes": _b64(ed25519_spki(root_pub))},
                    },
                },
            }
        },
    }
    body_bytes = json.dumps(body_obj, separators=(",", ":")).encode("utf-8")
    leaf_hash = hashlib.sha256(b"\x00" + body_bytes).digest()
    body_text = f"{origin}\n1\n{_b64(leaf_hash)}\n"
    log_id = rekor_log_id(origin, log_pub)
    sig = log_priv.sign(body_text.encode("utf-8"))
    envelope = f"{body_text}\n\u2014 {origin} {_b64(log_id[:4] + sig)}\n"
    trusted_log = {"origin": origin, "publicKey": _b64u(log_pub), "validFrom": "2025-01-01T00:00:00Z"}
    proof = {
        "logId": {"keyId": _b64(log_id)},
        "record": record,
        "canonicalizedBody": _b64(body_bytes),
        "inclusionProof": {
            "logIndex": 0,
            "treeSize": 1,
            "rootHash": _b64(leaf_hash),
            "hashes": [],
            "checkpoint": {"envelope": envelope},
        },
    }
    return proof, trusted_log


def _make_attestation(
    started: dict[str, Any],
    kind: str,
    box: str,
    org: str,
    group: str,
    target: str,
    root_priv: Ed25519PrivateKey,
    *,
    admitted_at: str = "2026-12-10T00:00:00Z",
    issued_at: str = "2026-12-15T00:00:00Z",
    not_after: str = "2027-01-14T00:00:00Z",
    legacy_v1_admitting: bool = False,
) -> dict[str, Any]:
    adm_priv, adm_pub, adm_pub_b64u, _ = _make_ed25519()
    id_priv, _, id_pub_b64u, _ = _make_ed25519()
    seal_pub = X25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    admitting_unsigned: dict[str, Any] = {
        "kid": admitting_key_id(adm_pub),
        "publicKey": adm_pub_b64u,
    }
    if not legacy_v1_admitting:
        admitting_unsigned["owner"] = group
    admitting_key = {
        **admitting_unsigned,
        "signature": _b64u(root_priv.sign(admitting_key_message(admitting_unsigned).encode("utf-8"))),
    }
    cert_unsigned = {
        "box": box,
        "identity": {"sign": id_pub_b64u, "seal": _b64u(seal_pub)},
        "fleet": group,
        "admittedAt": admitted_at,
        "issuedAt": issued_at,
        "notAfter": not_after,
        "admittingKid": admitting_key["kid"],
    }
    certificate = {
        **cert_unsigned,
        "signature": _b64u(adm_priv.sign(certificate_message(cert_unsigned).encode("utf-8"))),
    }
    msg = box_attestation_message(started, kind, box, org, target)  # type: ignore[arg-type]
    return {
        "kind": kind,
        "box": box,
        "organization": org,
        "target": target,
        "signature": _b64u(id_priv.sign(msg.encode("utf-8"))),
        "certificate": certificate,
        "admittingKey": admitting_key,
    }


class _MemoryTofu:
    def __init__(self) -> None:
        self.entries: dict[tuple[str, str], KeyTrustEntry] = {}

    def get(self, api_url: str, org_id: str) -> KeyTrustEntry | None:
        return self.entries.get((api_url, org_id))

    def set(self, entry: KeyTrustEntry) -> None:
        self.entries[(entry.api_url, entry.org_id)] = entry


def test_verify_box_attestation_chain_and_refusals() -> None:
    root_priv, _, root_pub_b64u, _ = _make_ed25519()
    started = {
        "id": "sin_123",
        "userCode": "ABCD-1234",
        "verificationUrl": "https://auth.openai.com/codex/device",
        "authorizeUrl": None,
        "expiresAt": "2026-12-20T00:15:00.456Z",
    }
    att = _make_attestation(started, "sign-in", "box_0123456789abcdef", "org_acme", "org_acme", "codex", root_priv)
    verify_box_attestation(started, att, kind="sign-in", organization="org_acme", target="codex", roots=[root_pub_b64u], now=NOW)
    # RFC3339Nano (9 fractional digits) works on Python 3.10-3.14.
    verify_box_attestation({**started, "expiresAt": "2026-12-20T00:15:00.123456789Z"}, att, kind="sign-in", organization="org_acme", target="codex", roots=[root_pub_b64u], now=NOW)

    with pytest.raises(SealingError):
        verify_box_attestation({**started, "expiresAt": "2026-12-20T00:15:01.000Z"}, att, kind="sign-in", organization="org_acme", target="codex", roots=[root_pub_b64u], now=NOW)
    with pytest.raises(SealingError, match="declared lost"):
        verify_box_attestation(started, att, kind="sign-in", organization="org_acme", target="codex", roots=[root_pub_b64u], lost_marks={att["box"]: "2026-12-10T00:00:00Z"}, now=NOW)
    with pytest.raises(SealingError, match="agental's root key"):
        verify_box_attestation(started, att, kind="sign-in", organization="org_acme", target="codex", roots=ROOT_PUBLIC_KEYS, now=NOW)
    v1_att = _make_attestation(started, "sign-in", "box_0123456789abcdef", "org_acme", "org_acme", "codex", root_priv, legacy_v1_admitting=True)
    with pytest.raises(SealingError, match="must bind its owner"):
        verify_box_attestation(started, v1_att, kind="sign-in", organization="org_acme", target="codex", roots=[root_pub_b64u], now=NOW)


def test_dual_seal_and_connection_app_signing() -> None:
    org_priv, _, org_pub, org_seed = _make_ed25519()
    ag_priv, _, ag_pub, _ = _make_ed25519()
    ag_key = _make_sealing_key("agental", ag_priv, seq=1)
    opt = sign_dual_seal_opt_in(org_seed, organization="org_acme", agental_kid=ag_key["kid"], seq=2, not_after="2027-06-01T00:00:00Z")
    verify_dual_seal_opt_in(opt, ag_key, "org_acme", [org_pub], [ag_pub], now=NOW)  # type: ignore[arg-type]
    with pytest.raises(SealingError):
        verify_dual_seal_opt_in({**opt, "seq": 3}, ag_key, "org_acme", [org_pub], [ag_pub], now=NOW)  # type: ignore[arg-type]

    custom_service = {
        "authorizeUrl": "https://auth.example.com/authorize",
        "tokenUrl": "https://auth.example.com/token",
        "hosts": ["z.example.com", "a.example.com"],
        "clientAuth": "basic",
        "authorizeParams": {"prompt": "consent", "access_type": "offline"},
    }
    msg = connection_app_message("org_acme", "MY_APP", "custom", client_id="cid_123", client_secret="csecret_super_secret", service=custom_service)
    assert "\na.example.com,z.example.com\nbasic\naccess_type=offline&prompt=consent" in msg
    sig = sign_connection_app(org_seed, "org_acme", "MY_APP", client_id="cid_123", client_secret="csecret_super_secret", service=custom_service)
    verify_connection_app_signature("org_acme", "MY_APP", client_id="cid_123", client_secret="csecret_super_secret", service=custom_service, root_signature=sig, org_roots=[org_pub])

    assert "jira" in LISTED_SERVICE_SPECS
    packed, _ = connection_app_value(client_id="cid_jira", client_secret="secret_jira_1234", service="jira", root_signature=sig)
    assert json.loads(packed)["rootSignature"] == sig
    # Non-canonical trailing bits in base64url char 86 ('B' instead of 'A'/'Q'/'g'/'w') must be rejected.
    bad_trailing = sig[:85] + "B"
    with pytest.raises(AgentalError, match="root_signature"):
        connection_app_value(client_id="cid_jira", client_secret="secret_jira_1234", service="jira", root_signature=bad_trailing)


def test_resolve_sealing_targets_policy_rekor_rollback_and_pointer() -> None:
    org_priv, org_pub_raw, org_pub, org_seed = _make_ed25519()
    ag_priv, _, ag_pub, _ = _make_ed25519()
    log_priv, log_pub_raw, log_pub, _ = _make_ed25519()
    ag_key = _make_sealing_key("agental", ag_priv, seq=0)
    org_key1 = _make_sealing_key("org_acme", org_priv, seq=1)
    org_key2 = _make_sealing_key("org_acme", org_priv, seq=2)
    proof1, trusted_log = _make_rekor_proof(org_key1, org_priv, org_pub_raw, log_priv, log_pub_raw, "test.rekor.local", "own_only")
    proof2, _ = _make_rekor_proof(org_key2, org_priv, org_pub_raw, log_priv, log_pub_raw, "test.rekor.local", "own_only")
    tofu = _MemoryTofu()

    hosted = resolve_sealing_targets({"keys": [ag_key]}, "org_hosted", "variable", [ag_pub], SealingTrustOptions(now=NOW))
    assert hosted.mode == "hosted"
    assert [k["kid"] for k in hosted.targets] == [ag_key["kid"]]

    opts = SealingTrustOptions(api_url="https://api.test", tofu=tofu, trusted_logs=[trusted_log], now=NOW)  # type: ignore[arg-type]
    first = resolve_sealing_targets({"keys": [{**org_key1, "rekorProof": proof1}, ag_key], "policy": "own_only", "orgRootPublicKey": org_pub}, "org_acme", "variable", [ag_pub], opts)
    assert first.mode == "own_only"
    assert first.first_pin is True
    assert first.rekor_verified is True
    assert [k["kid"] for k in first.targets] == [org_key1["kid"]]

    # Proof stripping refused once TOFU recorded rekor_verified.
    with pytest.raises(SealingError, match="missing a Rekor v2 transparency proof"):
        resolve_sealing_targets({"keys": [org_key1], "policy": "own_only", "orgRootPublicKey": org_pub}, "org_acme", "variable", [ag_pub], opts)

    # Rotate to seq 2, then block rollback to seq 1 and downgrade to hosted.
    rotated = resolve_sealing_targets({"keys": [{**org_key2, "rekorProof": proof2}], "policy": "own_only", "orgRootPublicKey": org_pub}, "org_acme", "variable", [ag_pub], opts)
    assert rotated.first_pin is False
    assert tofu.get("https://api.test", "org_acme") is not None
    assert tofu.get("https://api.test", "org_acme").max_seq == 2  # type: ignore[union-attr]
    with pytest.raises(SealingError, match="rollback refused"):
        resolve_sealing_targets({"keys": [{**org_key1, "rekorProof": proof1}], "policy": "own_only", "orgRootPublicKey": org_pub}, "org_acme", "variable", [ag_pub], opts)
    with pytest.raises(SealingError, match="refusing downgrade"):
        resolve_sealing_targets({"keys": [ag_key], "policy": "hosted"}, "org_acme", "variable", [ag_pub], opts)
    # Once an owner removed or changed the root key: refused, saying what to do.
    with pytest.raises(SealingError, match="refusing downgrade to hosted mode.*agental secret trust reset"):
        resolve_sealing_targets({"keys": [ag_key]}, "org_acme", "variable", [ag_pub], opts)
    with pytest.raises(SealingError, match="root key mismatch.*agental secret trust reset"):
        resolve_sealing_targets({"keys": [], "policy": "own_only", "orgRootPublicKey": log_pub}, "org_acme", "variable", [ag_pub], opts)

    # Unresolved authoritative domain fails closed.
    with pytest.raises(SealingError, match="requires a resolved pointer"):
        resolve_sealing_targets(
            {"keys": [{**org_key2, "rekorProof": proof2}], "policy": "own_only", "orgRootPublicKey": org_pub, "authoritativeDomain": "example.com"},
            "org_acme",
            "variable",
            [ag_pub],
            SealingTrustOptions(api_url="https://api.test", tofu=tofu, trusted_logs=[trusted_log], now=NOW),  # type: ignore[arg-type]
        )

    # Dual mode seals variable to both keys, connection-app strictly to org key.
    opt_in = sign_dual_seal_opt_in(org_seed, organization="org_acme", agental_kid=ag_key["kid"], seq=1, not_after="2027-06-01T00:00:00Z")
    dual_var = resolve_sealing_targets({"keys": [{**org_key2, "rekorProof": proof2}, ag_key], "policy": "dual", "orgRootPublicKey": org_pub, "dualSealOptIn": opt_in}, "org_acme", "variable", [ag_pub], opts)
    assert dual_var.mode == "dual"
    assert [k["kid"] for k in dual_var.targets] == [org_key2["kid"], ag_key["kid"]]
    opt_in2 = sign_dual_seal_opt_in(org_seed, organization="org_acme", agental_kid=ag_key["kid"], seq=2, not_after="2027-06-01T00:00:00Z")
    resolve_sealing_targets({"keys": [{**org_key2, "rekorProof": proof2}, ag_key], "policy": "dual", "orgRootPublicKey": org_pub, "dualSealOptIn": opt_in2}, "org_acme", "variable", [ag_pub], opts)
    with pytest.raises(SealingError, match="replay refused"):
        resolve_sealing_targets({"keys": [{**org_key2, "rekorProof": proof2}, ag_key], "policy": "dual", "orgRootPublicKey": org_pub, "dualSealOptIn": opt_in}, "org_acme", "variable", [ag_pub], opts)
    dual_app = resolve_sealing_targets({"keys": [{**org_key2, "rekorProof": proof2}, ag_key], "policy": "dual", "orgRootPublicKey": org_pub, "dualSealOptIn": opt_in}, "org_acme", "connection-app", [ag_pub], opts)
    assert dual_app.mode == "own_only"
    assert [k["kid"] for k in dual_app.targets] == [org_key2["kid"]]


def test_sync_and_async_clients_policy_and_attestation() -> None:
    org_priv, _, org_pub, _ = _make_ed25519()
    org_key = _make_sealing_key("org_acme", org_priv, seq=1)
    sub_started = {
        "id": "sin_sub1",
        "userCode": "WXYZ-9999",
        "verificationUrl": "https://auth.openai.com/codex/device",
        "authorizeUrl": None,
        "expiresAt": "2026-12-20T00:15:00Z",
    }
    sub_att = _make_attestation(sub_started, "sign-in", "box_0123456789abcdef", "org_acme", "org_acme", "codex", org_priv)
    conn_started = {
        "id": "sin_con1",
        "authorizeUrl": "https://github.com/login/oauth/authorize?state=abc",
        "expiresAt": "2026-12-20T00:30:00Z",
    }
    conn_att = _make_attestation(conn_started, "connect", "box_0123456789abcdef", "org_acme", "org_acme", "github", org_priv)
    state = {"bad_sub": False, "downgrade": False}

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/v1/me":
            return httpx.Response(200, json={"activeOrganizationId": "org_acme"})
        if path == "/v1/secrets/key":
            if state["downgrade"]:
                return httpx.Response(200, json={"keys": [], "policy": "hosted"})
            return httpx.Response(200, json={"keys": [org_key], "policy": "own_only", "orgRootPublicKey": org_pub})
        if path == "/v1/secrets/policy" and request.method == "GET":
            return httpx.Response(200, json={
                "mode": "own_only", "rootPublicKey": org_pub, "sealingKey": org_key, "previousSealingKey": None,
                "rekorProof": None, "dualSeal": None, "secretAdminOnly": True, "disallowConsolePlaintext": False,
                "authoritativeDomain": None, "ownAppsAllowed": False, "updatedAt": "2026-12-20T00:00:00Z",
            })
        if path == "/v1/secrets/policy" and request.method == "PUT":
            return httpx.Response(200, json={
                "mode": "own_only", "rootPublicKey": org_pub, "sealingKey": org_key, "previousSealingKey": None,
                "rekorProof": None, "dualSeal": None, "secretAdminOnly": True, "disallowConsolePlaintext": True,
                "authoritativeDomain": None, "ownAppsAllowed": False, "updatedAt": "2026-12-20T00:00:00Z",
            })
        if path == "/v1/subscriptions/codex/sign-in":
            att = {**sub_att, "box": "box_tampered00000000"} if state["bad_sub"] else sub_att
            return httpx.Response(200, json={
                "agent": "codex", "secret": "CODEX_ACCESS_TOKEN", "state": "signing_in",
                "signIn": {**sub_started, "attestation": att}, "expiresAt": None, "renewAfter": None,
                "account": None, "why": None, "signedInAt": None, "revokeAt": "https://chatgpt.com/",
            })
        if path == "/v1/connections" and request.method == "POST":
            return httpx.Response(201, json={
                "id": "con_1", "name": "GITHUB_TOKEN", "user": None, "app": "GH_APP", "service": "github",
                "state": "signing_in",
                "signIn": {"id": conn_started["id"], "url": "https://agental.io/c/1", "authorizeUrl": conn_started["authorizeUrl"], "expiresAt": conn_started["expiresAt"], "attestation": conn_att},
                "scopes": [], "granted": [], "hosts": [], "expiresAt": None, "renewAfter": None,
                "why": None, "signedInAt": None, "createdAt": "2026-12-20T00:00:00Z",
            })
        return httpx.Response(404, json={})

    opts = SealingTrustOptions(org_root=org_pub, now=NOW)
    with Agental("ag_test", base_url="https://api.test", http_client=httpx.Client(transport=httpx.MockTransport(handler)), sealing=opts) as client:
        policy = client.secrets.policy()
        assert policy.mode == "own_only"
        assert policy.own_apps_allowed is False
        updated = client.secrets.update_policy({"disallowConsolePlaintext": True})
        assert updated.disallow_console_plaintext is True
        sub = client.subscriptions.sign_in("codex")
        assert sub.sign_in is not None and sub.sign_in.id == "sin_sub1"
        conn = client.connections.connect("GITHUB_TOKEN", service="github", app="GH_APP")
        assert conn.id == "con_1"
        state["bad_sub"] = True
        with pytest.raises(SealingError):
            client.subscriptions.sign_in("codex")
        state["bad_sub"] = False
        state["downgrade"] = True
        with pytest.raises(AgentalError, match="downgrade"):
            client.subscriptions.sign_in("codex")

    state["downgrade"] = False

    async def run_async() -> None:
        async with AsyncAgental("ag_test", base_url="https://api.test", http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)), sealing=opts) as aclient:
            apol = await aclient.secrets.policy()
            assert apol.mode == "own_only"
            asub = await aclient.subscriptions.sign_in("codex")
            assert asub.sign_in is not None and asub.sign_in.id == "sin_sub1"
            aconn = await aclient.connections.connect("GITHUB_TOKEN", service="github", app="GH_APP")
            assert aconn.id == "con_1"

    asyncio.run(run_async())


def test_narrow_key_auth_me_fallback() -> None:
    org_priv, _, org_pub, _ = _make_ed25519()
    org_key = _make_sealing_key("org_narrow", org_priv, seq=1)
    conn_started = {
        "id": "sin_narrow_py",
        "authorizeUrl": "https://github.com/login/oauth/authorize?state=npy",
        "expiresAt": "2026-12-20T00:30:00Z",
    }
    conn_att = _make_attestation(conn_started, "connect", "box_0123456789abcdef", "org_narrow", "org_narrow", "github", org_priv)
    state: dict[str, Any] = {"me_code": "key_action_forbidden", "seen": []}

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        state["seen"].append(f"{request.method} {path}")
        if path == "/v1/me":
            return httpx.Response(403, json={"error": {"code": state["me_code"], "message": state["me_code"]}})
        if path == "/v1/auth/me":
            return httpx.Response(200, json={"organizationId": "org_narrow"})
        if path == "/v1/secrets/key":
            return httpx.Response(200, json={"keys": [org_key], "policy": "own_only", "orgRootPublicKey": org_pub})
        if path == "/v1/connections" and request.method == "POST":
            return httpx.Response(201, json={
                "id": "con_npy", "name": "GITHUB_TOKEN", "user": None, "app": "GH_APP", "service": "github",
                "state": "signing_in",
                "signIn": {"id": conn_started["id"], "url": "https://agental.io/c/npy", "authorizeUrl": conn_started["authorizeUrl"], "expiresAt": conn_started["expiresAt"], "attestation": conn_att},
                "scopes": [], "granted": [], "hosts": [], "expiresAt": None, "renewAfter": None,
                "why": None, "signedInAt": None, "createdAt": "2026-12-20T00:00:00Z",
            })
        if path == "/v1/secrets" and request.method == "POST":
            return httpx.Response(201, json={
                "name": "API_TOKEN", "hosts": ["api.example.com"], "sealedTo": [org_key["kid"]],
                "usedBy": {"templates": [], "sandboxes": []}, "refused": [], "createdAt": "", "updatedAt": "",
            })
        return httpx.Response(404, json={})

    opts = SealingTrustOptions(org_root=org_pub, require_rekor_proof=False, now=NOW)
    with Agental("ag_test", base_url="https://api.test", http_client=httpx.Client(transport=httpx.MockTransport(handler)), sealing=opts) as client:
        conn = client.connections.connect("GITHUB_TOKEN", service="github", app="GH_APP")
        assert conn.id == "con_npy"
        assert state["seen"] == ["POST /v1/connections", "GET /v1/me", "GET /v1/auth/me", "GET /v1/secrets/key"]
        state["seen"].clear()
        client.secrets.set("API_TOKEN", "super-secret-value", hosts=["api.example.com"])
        assert state["seen"] == ["GET /v1/secrets/key", "GET /v1/me", "GET /v1/auth/me", "POST /v1/secrets"]
        state["seen"].clear()
        state["me_code"] = "key_address_forbidden"
        with pytest.raises(ApiError, match="key_address_forbidden"):
            client.connections.connect("GITHUB_TOKEN", service="github", app="GH_APP")
        assert state["seen"] == ["POST /v1/connections", "GET /v1/me"]
