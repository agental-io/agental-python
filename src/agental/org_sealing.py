"""Organization-owned sealing keys, box attestation, org-root-signed OAuth apps, dual-seal
opt-ins, authoritative pointer validation, and TOFU rollback protection (#2761, #4104;
SEC-SEAL-1, SEC-SEAL-3).

Pure stdlib + ``cryptography`` with zero extra dependencies. Every canonical signing message
matches ``deploy/box/hidden-proxy/`` (``org_auth.go``, ``keyring.go``, ``certificate.go``,
``connect.go``) byte-for-byte.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Literal, Protocol, TypedDict, cast
from urllib.parse import quote_plus

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .rekor import (
    REKOR_TRUSTED_LOGS,
    AuthoritativeKeyPointer,
    RekorTransparencyProof,
    RekorTrustedLog,
    verify_rekor_proof,
    verify_sealing_key_with_pointer,
)
from .sealed import ROOT_PUBLIC_KEYS, SealingError, SealingKey, verify_sealing_key

_BOX_ATTESTATION_LABEL = "agental box attestation v1"
_ADMITTING_KEY_LABEL = "agental admitting key v1"
_ADMITTING_KEY_LABEL_V2 = "agental admitting key v2"
_CERTIFICATE_LABEL = "agental box certificate v1"
_CONNECTION_APP_LABEL = "agental connection app v1"
_DUAL_SEAL_OPT_IN_LABEL = "agental dual seal opt-in v1"
_CERTIFICATE_LIFE = timedelta(days=30)
_CLOCK_SKEW = timedelta(seconds=60)

_GROUP_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}\Z")
_BOX_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}\Z")
_SEALING_KID_RE = re.compile(r"^sk_[0-9a-f]{24}\Z")
_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_RFC3339_UTC_SECONDS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")
_RFC3339_TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})\Z")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]*\Z")
_POS_INT_RE = re.compile(r"^[1-9][0-9]*\Z")


class ListedServiceSpec(TypedDict):
    """Canonical OAuth specification for a service listed in connect.go."""

    authorizeUrl: str
    tokenUrl: str
    hosts: tuple[str, ...]
    clientAuth: Literal["basic", "post"]
    authorizeParams: dict[str, str]


LISTED_SERVICE_SPECS: Mapping[str, ListedServiceSpec] = {
    "github": {
        "authorizeUrl": "https://github.com/login/oauth/authorize",
        "tokenUrl": "https://github.com/login/oauth/access_token",
        "hosts": ("api.github.com", "github.com"),
        "clientAuth": "post",
        "authorizeParams": {},
    },
    "linear": {
        "authorizeUrl": "https://linear.app/oauth/authorize",
        "tokenUrl": "https://api.linear.app/oauth/token",
        "hosts": ("api.linear.app",),
        "clientAuth": "post",
        "authorizeParams": {},
    },
    "gitlab": {
        "authorizeUrl": "https://gitlab.com/oauth/authorize",
        "tokenUrl": "https://gitlab.com/oauth/token",
        "hosts": ("gitlab.com",),
        "clientAuth": "post",
        "authorizeParams": {},
    },
    "jira": {
        "authorizeUrl": "https://auth.atlassian.com/authorize",
        "tokenUrl": "https://auth.atlassian.com/oauth/token",
        "hosts": ("api.atlassian.com",),
        "clientAuth": "post",
        "authorizeParams": {"audience": "api.atlassian.com", "prompt": "consent"},
    },
    "asana": {
        "authorizeUrl": "https://app.asana.com/-/oauth_authorize",
        "tokenUrl": "https://app.asana.com/-/oauth_token",
        "hosts": ("app.asana.com",),
        "clientAuth": "post",
        "authorizeParams": {},
    },
    "hubspot": {
        "authorizeUrl": "https://app.hubspot.com/oauth/authorize",
        "tokenUrl": "https://api.hubapi.com/oauth/v3/token",
        "hosts": ("api.hubapi.com",),
        "clientAuth": "post",
        "authorizeParams": {},
    },
    "dropbox": {
        "authorizeUrl": "https://www.dropbox.com/oauth2/authorize",
        "tokenUrl": "https://api.dropboxapi.com/oauth2/token",
        "hosts": ("api.dropboxapi.com", "content.dropboxapi.com", "notify.dropboxapi.com"),
        "clientAuth": "post",
        "authorizeParams": {"token_access_type": "offline"},
    },
    "airtable": {
        "authorizeUrl": "https://airtable.com/oauth2/v1/authorize",
        "tokenUrl": "https://airtable.com/oauth2/v1/token",
        "hosts": ("api.airtable.com",),
        "clientAuth": "basic",
        "authorizeParams": {},
    },
    "pagerduty": {
        "authorizeUrl": "https://identity.pagerduty.com/oauth/authorize",
        "tokenUrl": "https://identity.pagerduty.com/oauth/token",
        "hosts": ("api.pagerduty.com", "api.eu.pagerduty.com"),
        "clientAuth": "post",
        "authorizeParams": {},
    },
}


class DualSealOptIn(TypedDict):
    """Organization-root-signed opt-in allowing dual-sealing to agental's public key."""

    organization: str
    agentalKid: str
    seq: int
    notAfter: str
    signature: str


@dataclass
class KeyTrustEntry:
    """Local TOFU state persisted per (api_url, org_id)."""

    api_url: str
    org_id: str
    org_root: str
    max_seq: int
    last_kid: str
    rekor_verified: bool
    updated_at: str
    authoritative_domain: str | None = None
    dual_seal_max_seq: int | None = None


class KeyTrustStore(Protocol):
    """Storage adapter for local TOFU pins."""

    def get(self, api_url: str, org_id: str) -> KeyTrustEntry | None: ...
    def set(self, entry: KeyTrustEntry) -> None: ...


@dataclass
class SealingTrustOptions:
    """Options controlling org-root pinning, Rekor v2 checks, pointers, and TOFU."""

    api_url: str | None = None
    org_root: str | None = None
    min_seq: int | None = None
    authoritative_domain: str | None = None
    pointer: AuthoritativeKeyPointer | None = None
    require_rekor_proof: bool | None = None
    trusted_logs: Sequence[RekorTrustedLog] | None = None
    resolve_pointer: Callable[[str], AuthoritativeKeyPointer] | None = None
    tofu: KeyTrustStore | None = None
    now: datetime | None = None
    allow_test_key: bool | None = None


@dataclass
class ResolvedSealingTargets:
    """Verified sealing key selection returned by ``resolve_sealing_targets``."""

    mode: Literal["hosted", "own_only", "dual"]
    org_id: str
    org_root: str | None
    targets: list[dict[str, Any]]
    first_pin: bool
    rekor_verified: bool
    rekor_warning: bool
    authoritative_domain: str | None


def _env(name: str) -> str | None:
    value = os.environ.get(name)
    if value is None:
        return None
    stripped = value.strip()
    return stripped or None


def _to_b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _from_b64u(text: str) -> bytes:
    if not isinstance(text, str) or not _B64URL_RE.match(text) or len(text) % 4 == 1:
        raise SealingError("not base64url")
    raw = base64.urlsafe_b64decode(text + "=" * ((4 - len(text) % 4) % 4))
    if _to_b64u(raw) != text:
        raise SealingError("not base64url")
    return raw


def _is_org_group(group: str) -> bool:
    return bool(_GROUP_NAME_RE.match(group)) and group not in ("agental", "test")


def _roots_contain_agental_root(roots: Sequence[str]) -> bool:
    for root in roots:
        try:
            raw = _from_b64u(root)
        except SealingError:
            continue
        if len(raw) == 32 and _to_b64u(raw) in ROOT_PUBLIC_KEYS:
            return True
    return False


def _same_root(a: str, b: str) -> bool:
    try:
        ba = _from_b64u(a)
        bb = _from_b64u(b)
    except SealingError:
        return False
    return len(ba) == 32 and len(bb) == 32 and hmac.compare_digest(ba, bb)


def _has_bad_field(fields: Sequence[str]) -> bool:
    return any(not isinstance(field, str) or not field or "\n" in field or "\x00" in field for field in fields)


def _parse_strict_utc_seconds(raw: str, label: str) -> datetime:
    if not isinstance(raw, str) or not _RFC3339_UTC_SECONDS_RE.match(raw):
        raise SealingError(f"{label} {raw!r} is not RFC 3339 UTC to the second")
    try:
        dt = datetime.strptime(raw, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError as err:
        raise SealingError(f"{label} {raw} is not a valid calendar time") from err
    return dt


def _truncate_expires_to_utc_seconds(raw: str) -> str:
    if not isinstance(raw, str) or not _RFC3339_TIMESTAMP_RE.match(raw):
        raise SealingError(f"attestation: expiresAt {raw!r} is not a valid RFC 3339 timestamp")
    # Strip optional fractional seconds so Python 3.10-3.13 accept Go RFC3339Nano (1-9 digits).
    stripped = re.sub(r"\.\d{1,9}(?=(?:Z|[+-]\d{2}:\d{2})\Z)", "", raw)
    normalized = stripped[:-1] + "+00:00" if stripped.endswith("Z") else stripped
    try:
        dt = datetime.fromisoformat(normalized).astimezone(timezone.utc)
    except ValueError as err:
        raise SealingError(f"attestation: expiresAt {raw} is not a valid timestamp") from err
    return dt.replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def _verify_ed25519_any(message: str, sig_b64u: str, roots: Sequence[str]) -> bool:
    try:
        sig = _from_b64u(sig_b64u)
    except SealingError:
        return False
    if len(sig) != 64:
        return False
    msg_bytes = message.encode("utf-8")
    for root in roots:
        try:
            pub = _from_b64u(root)
            if len(pub) != 32:
                continue
            Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg_bytes)
            return True
        except (SealingError, InvalidSignature, ValueError):
            continue
    return False


def _go_query_encode(params: Mapping[str, str]) -> str:
    parts: list[str] = []
    for key in sorted(params.keys()):
        parts.append(f"{quote_plus(key, safe='-_.~')}={quote_plus(params[key], safe='-_.~')}")
    return "&".join(parts)


def admitting_key_id(public_key: bytes) -> str:
    """An admitting key's id: ``ak_`` + first 24 hex chars of SHA-256(public_key)."""
    return "ak_" + hashlib.sha256(public_key).hexdigest()[:24]


def admitting_key_message(key: Mapping[str, Any]) -> str:
    """Canonical text signed by a root key for an admitting key."""
    owner = key.get("owner") or ""
    if owner:
        return "\n".join([_ADMITTING_KEY_LABEL_V2, str(key["kid"]), str(owner), str(key["publicKey"])])
    return "\n".join([_ADMITTING_KEY_LABEL, str(key["kid"]), str(key["publicKey"])])


def certificate_message(cert: Mapping[str, Any]) -> str:
    """Canonical text signed by an admitting key for a box admission certificate."""
    identity = cert["identity"]
    return "\n".join(
        [
            _CERTIFICATE_LABEL,
            str(cert["box"]),
            str(identity["sign"]),
            str(identity["seal"]),
            str(cert["fleet"]),
            str(cert["admittedAt"]),
            str(cert["issuedAt"]),
            str(cert["notAfter"]),
            str(cert["admittingKid"]),
        ]
    )


def box_attestation_message(
    started: Mapping[str, Any],
    kind: Literal["sign-in", "connect"],
    box: str,
    org: str,
    target: str,
) -> str:
    """Canonical text signed by a box's identity Ed25519 key for SignInStarted / ConnectStarted."""
    return "\n".join(
        [
            _BOX_ATTESTATION_LABEL,
            kind,
            box,
            org,
            target,
            str(started["id"]),
            str(started.get("userCode") or ""),
            str(started.get("verificationUrl") or ""),
            str(started.get("authorizeUrl") or ""),
            _truncate_expires_to_utc_seconds(str(started["expiresAt"])),
        ]
    )


def verify_box_certificate_chain(
    cert: Mapping[str, Any],
    adm: Mapping[str, Any],
    *,
    box: str,
    group: str,
    roots: Sequence[str],
    sign_pub: str | None = None,
    lost_marks: Mapping[str, str] | None = None,
    now: datetime | None = None,
) -> str:
    """Verify ``roots -> admittingKey -> certificate`` and return the certified peer Ed25519 sign pubkey."""
    if not _GROUP_NAME_RE.match(group):
        raise SealingError(f"attestation: invalid group {group}")
    if not roots:
        raise SealingError("attestation: no root keys configured")
    if _is_org_group(group) and _roots_contain_agental_root(roots):
        raise SealingError(f"attestation: organization group {group} cannot trust agental's root key")
    if not _BOX_ID_RE.match(box):
        raise SealingError(f"attestation: invalid box id {box}")

    if not isinstance(adm, Mapping) or _has_bad_field([adm.get("kid"), adm.get("publicKey"), adm.get("signature")]):  # type: ignore[list-item]
        raise SealingError("attestation: admitting key has empty or invalid field")
    adm_owner_raw = adm.get("owner")
    if adm_owner_raw is None:
        adm_owner = ""
    elif isinstance(adm_owner_raw, str):
        adm_owner = adm_owner_raw
    else:
        raise SealingError(f"attestation: admitting key {adm['kid']} owner must be a string")
    if adm_owner == "":
        if group != "agental":
            raise SealingError(f"attestation: admitting key {adm['kid']} for group {group} must bind its owner")
    elif adm_owner != group or "\n" in adm_owner or "\x00" in adm_owner:
        raise SealingError(f"attestation: admitting key {adm['kid']} is for group {adm_owner}, not {group}")
    adm_pub = _from_b64u(str(adm["publicKey"]))
    if len(adm_pub) != 32 or adm["kid"] != admitting_key_id(adm_pub):
        raise SealingError(f"attestation: admitting key {adm['kid']} does not match its public key")
    if not _verify_ed25519_any(admitting_key_message(adm), str(adm["signature"]), roots):
        raise SealingError(f"attestation: admitting key {adm['kid']} is not signed by a trusted root key")

    if not isinstance(cert, Mapping) or not isinstance(cert.get("identity"), Mapping):
        raise SealingError("attestation: certificate has empty or invalid field")
    identity = cert["identity"]
    if _has_bad_field(
        [cert.get("box"), identity.get("sign"), identity.get("seal"), cert.get("fleet"), cert.get("admittingKid"), cert.get("signature")]  # type: ignore[list-item]
    ):
        raise SealingError("attestation: certificate has empty or invalid field")
    if cert["box"] != box:
        raise SealingError("attestation: certificate box does not match expected box")
    if cert["fleet"] != group:
        raise SealingError(f"attestation: certificate is for group {cert['fleet']}, not {group}")
    if cert["admittingKid"] != adm["kid"]:
        raise SealingError("attestation: certificate admittingKid does not match admittingKey")
    if len(_from_b64u(str(identity["sign"]))) != 32 or len(_from_b64u(str(identity["seal"]))) != 32:
        raise SealingError("attestation: certificate identity keys must be 32 bytes")
    if sign_pub is not None and identity["sign"] != sign_pub:
        raise SealingError("attestation: certificate identity signing key does not match TLS peer key")
    admitted_at = _parse_strict_utc_seconds(str(cert.get("admittedAt")), "certificate.admittedAt")
    issued_at = _parse_strict_utc_seconds(str(cert.get("issuedAt")), "certificate.issuedAt")
    not_after = _parse_strict_utc_seconds(str(cert.get("notAfter")), "certificate.notAfter")
    if issued_at < admitted_at:
        raise SealingError("attestation: certificate was issued before its box was admitted")
    if issued_at >= not_after or (not_after - issued_at) > _CERTIFICATE_LIFE:
        raise SealingError("attestation: certificate validity window exceeds 30 days")
    if not _verify_ed25519_any(certificate_message(cert), str(cert["signature"]), [str(adm["publicKey"])]):
        raise SealingError("attestation: certificate signature did not verify under admittingKey")
    current = now if now is not None else datetime.now(timezone.utc)
    if current < (issued_at - _CLOCK_SKEW) or current >= not_after:
        raise SealingError(f"attestation: certificate is not valid at {current.isoformat()}")
    if lost_marks and box in lost_marks:
        lost_at = _parse_strict_utc_seconds(lost_marks[box], "lostMark")
        if admitted_at <= lost_at:
            raise SealingError(f"attestation: box {box} was declared lost at {lost_marks[box]}")
    return str(identity["sign"])


def verify_box_attestation(
    started: Mapping[str, Any],
    att: Mapping[str, Any],
    *,
    kind: Literal["sign-in", "connect"],
    organization: str,
    roots: Sequence[str],
    group: str | None = None,
    target: str | None = None,
    lost_marks: Mapping[str, str] | None = None,
    now: datetime | None = None,
) -> None:
    """Verify a BoxAttestation chained strictly to ``roots`` (rejects agental roots for org groups)."""
    if not isinstance(att, Mapping):
        raise SealingError("attestation: missing attestation")
    att_kind = att.get("kind")
    if att_kind not in ("sign-in", "connect"):
        raise SealingError(f"attestation: invalid kind {att_kind!r}")
    if att_kind != kind:
        raise SealingError(f"attestation: expected kind {kind}, got {att_kind}")
    box = att.get("box")
    att_org = att.get("organization")
    att_target = att.get("target")
    signature = att.get("signature")
    started_id = started.get("id")
    if _has_bad_field([box, att_org, att_target, signature, started_id]):  # type: ignore[list-item]
        raise SealingError("attestation: empty field or newline")
    assert isinstance(box, str) and isinstance(att_org, str) and isinstance(att_target, str) and isinstance(signature, str)
    for opt in (started.get("userCode") or "", started.get("verificationUrl") or "", started.get("authorizeUrl") or ""):
        if not isinstance(opt, str) or "\n" in opt or "\x00" in opt:
            raise SealingError("attestation: started field contains newline")
    if att_org != organization:
        raise SealingError(f"attestation: organization {att_org} does not match expected {organization}")
    if target is not None and att_target != target:
        raise SealingError(f"attestation: target {att_target} does not match expected {target}")
    effective_group = group if group is not None else organization
    peer_sign_pub = verify_box_certificate_chain(
        att.get("certificate"),  # type: ignore[arg-type]
        att.get("admittingKey"),  # type: ignore[arg-type]
        box=box,
        group=effective_group,
        roots=roots,
        lost_marks=lost_marks,
        now=now,
    )
    msg = box_attestation_message(started, att_kind, box, att_org, att_target)
    if not _verify_ed25519_any(msg, signature, [peer_sign_pub]):
        raise SealingError("attestation: signature verification failed")


def dual_seal_opt_in_message(opt: Mapping[str, Any]) -> str:
    """Canonical text signed by an org's offline root key for dual-seal opt-in."""
    return "\n".join(
        [
            _DUAL_SEAL_OPT_IN_LABEL,
            str(opt["organization"]),
            str(opt["agentalKid"]),
            str(opt["seq"]),
            str(opt["notAfter"]),
        ]
    )


def sign_dual_seal_opt_in(
    root_seed_b64u: str,
    *,
    organization: str,
    agental_kid: str,
    seq: int,
    not_after: str,
) -> DualSealOptIn:
    """Sign a DualSealOptIn offline with an org's 32-byte Ed25519 root seed (base64url)."""
    if not _is_org_group(organization):
        raise SealingError(f"dual-seal opt-in requires an organization id, got {organization}")
    if not _SEALING_KID_RE.match(agental_kid):
        raise SealingError(f"dual-seal opt-in agentalKid {agental_kid} is invalid")
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 1:
        raise SealingError("dual-seal opt-in seq must be an integer >= 1")
    _parse_strict_utc_seconds(not_after, "dualSealOptIn.notAfter")
    seed = _from_b64u(root_seed_b64u)
    if len(seed) != 32:
        raise SealingError("organization root private key seed must be 32 raw bytes in base64url")
    unsigned: dict[str, Any] = {
        "organization": organization,
        "agentalKid": agental_kid,
        "seq": seq,
        "notAfter": not_after,
    }
    sig = Ed25519PrivateKey.from_private_bytes(seed).sign(dual_seal_opt_in_message(unsigned).encode("utf-8"))
    return {
        "organization": organization,
        "agentalKid": agental_kid,
        "seq": seq,
        "notAfter": not_after,
        "signature": _to_b64u(sig),
    }


def verify_dual_seal_opt_in(
    opt: Mapping[str, Any],
    agental_key: SealingKey,
    org_id: str,
    org_roots: Sequence[str],
    agental_roots: Sequence[str] = ROOT_PUBLIC_KEYS,
    *,
    now: datetime | None = None,
) -> None:
    """Verify both the org-root-signed DualSealOptIn and agental's public sealing key."""
    if not _is_org_group(org_id):
        raise SealingError("dual-seal opt-in applies only to organization groups")
    if not isinstance(opt, Mapping) or opt.get("organization") != org_id:
        raise SealingError(f"dual-seal opt-in is for {opt.get('organization') if isinstance(opt, Mapping) else None}, not {org_id}")
    if not org_roots or _roots_contain_agental_root(org_roots):
        raise SealingError("dual-seal opt-in requires a non-agental organization root key")
    seq = opt.get("seq")
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 1:
        raise SealingError("dual-seal opt-in seq must be an integer >= 1")
    agental_kid = opt.get("agentalKid")
    if not isinstance(agental_kid, str) or not _SEALING_KID_RE.match(agental_kid):
        raise SealingError("dual-seal opt-in agentalKid is invalid")
    exp = _parse_strict_utc_seconds(str(opt.get("notAfter")), "dualSealOptIn.notAfter")
    current = now if now is not None else datetime.now(timezone.utc)
    if exp <= current:
        raise SealingError(f"dual-seal opt-in expired at {opt.get('notAfter')}")
    if not _verify_ed25519_any(dual_seal_opt_in_message(opt), str(opt.get("signature") or ""), org_roots):
        raise SealingError("dual-seal opt-in signature did not verify under organization root key")
    if agental_key["owner"] != "agental":
        raise SealingError(f'dual-seal target key must belong to "agental", got "{agental_key["owner"]}"')
    if agental_key["kid"] != agental_kid:
        raise SealingError(f"dual-seal agentalKey.kid {agental_key['kid']} does not match opt-in agentalKid {agental_kid}")
    verify_sealing_key(agental_key, agental_roots, now=current)


def _resolve_service_spec(service: str | Mapping[str, Any]) -> tuple[str, Mapping[str, Any]]:
    if isinstance(service, str):
        spec = LISTED_SERVICE_SPECS.get(service)
        if spec is None:
            raise SealingError(f"unknown listed service {service}; pass full service addresses instead")
        return service, spec
    return "custom", service


def connection_app_message(
    org: str,
    app_name: str,
    service_label: str,
    *,
    client_id: str,
    client_secret: str,
    service: Mapping[str, Any],
) -> str:
    """Canonical text signed by an org's offline root key inside PurposeConnectionApp."""
    secret_hash = hashlib.sha256(client_secret.encode("utf-8")).hexdigest()
    hosts = sorted(dict.fromkeys(str(h).strip().lower() for h in service["hosts"]))
    auth_mode = "basic" if service.get("clientAuth") == "basic" else "post"
    params = cast(Mapping[str, str], service.get("authorizeParams") or {})
    return "\n".join(
        [
            _CONNECTION_APP_LABEL,
            org,
            app_name,
            service_label,
            client_id,
            secret_hash,
            str(service["authorizeUrl"]),
            str(service["tokenUrl"]),
            ",".join(hosts),
            auth_mode,
            _go_query_encode(params),
        ]
    )


def sign_connection_app(
    root_seed_b64u: str,
    org: str,
    app_name: str,
    *,
    client_id: str,
    client_secret: str,
    service: str | Mapping[str, Any],
) -> str:
    """Sign an organization's OAuth connection app offline using its Ed25519 root seed."""
    if not _is_org_group(org):
        raise SealingError(f"connection app signing requires an organization id, got {org}")
    label, spec = _resolve_service_spec(service)
    if _has_bad_field([org, app_name, label, client_id, str(spec["authorizeUrl"]), str(spec["tokenUrl"])]):
        raise SealingError("connection app has an empty or invalid field")
    hosts = list(spec.get("hosts") or ())
    if not hosts or any(not isinstance(h, str) or not h or "\n" in h or "\x00" in h or "," in h for h in hosts):
        raise SealingError("connection app hosts contains an empty or invalid host")
    seed = _from_b64u(root_seed_b64u)
    if len(seed) != 32:
        raise SealingError("organization root private key seed must be 32 raw bytes in base64url")
    msg = connection_app_message(org, app_name, label, client_id=client_id, client_secret=client_secret, service=spec)
    sig = Ed25519PrivateKey.from_private_bytes(seed).sign(msg.encode("utf-8"))
    return _to_b64u(sig)


def verify_connection_app_signature(
    org: str,
    app_name: str,
    *,
    client_id: str,
    client_secret: str,
    service: str | Mapping[str, Any],
    root_signature: str,
    org_roots: Sequence[str],
) -> None:
    """Verify an organization-root signature for a connection app."""
    label, spec = _resolve_service_spec(service)
    if _has_bad_field([org, app_name, label, client_id, str(spec["authorizeUrl"]), str(spec["tokenUrl"]), root_signature]):
        raise SealingError("connection app has an empty or invalid field")
    hosts = list(spec.get("hosts") or ())
    if not hosts or any(not isinstance(h, str) or not h or "\n" in h or "\x00" in h or "," in h for h in hosts):
        raise SealingError("connection app hosts contains an empty or invalid host")
    if not org_roots or (_is_org_group(org) and _roots_contain_agental_root(org_roots)):
        raise SealingError("connection app verification requires a non-agental organization root key")
    msg = connection_app_message(org, app_name, label, client_id=client_id, client_secret=client_secret, service=spec)
    if not _verify_ed25519_any(msg, root_signature, org_roots):
        raise SealingError("connection app root signature did not verify")


def validate_authoritative_domain(raw: str) -> str:
    """Strictly validate a DNS hostname for Enterprise authoritative key pointers."""
    domain = raw.strip().lower()
    if len(domain) < 3 or len(domain) > 253 or "." not in domain or domain.endswith("."):
        raise SealingError("authoritativeDomain must be a DNS hostname (e.g. example.com) with no scheme, port, or path")
    labels = domain.split(".")
    if any(not _DNS_LABEL_RE.match(label) for label in labels):
        raise SealingError("authoritativeDomain contains an invalid DNS label")
    if labels[-1].isdigit():
        raise SealingError("authoritativeDomain must be a hostname, not an IP address")
    return domain


def is_org_key_mode(
    response: Mapping[str, Any] | None,
    org_id: str,
    options: SealingTrustOptions | None = None,
) -> bool:
    """Whether org-key trust mode is active from options, env, TOFU, or API response."""
    opts = options or SealingTrustOptions()
    pinned_root = opts.org_root or _env("AGENTAL_ORG_ROOT")
    pinned_domain = opts.authoritative_domain or _env("AGENTAL_AUTHORITATIVE_DOMAIN")
    tofu_entry = opts.tofu.get(opts.api_url, org_id) if opts.tofu and opts.api_url else None
    policy = response.get("policy") if response else None
    org_root_pub = response.get("orgRootPublicKey") if response else None
    auth_domain = response.get("authoritativeDomain") if response else None
    return bool(
        pinned_root
        or pinned_domain
        or opts.pointer
        or (tofu_entry and (tofu_entry.org_root or tofu_entry.authoritative_domain))
        or policy in ("own_only", "dual")
        or org_root_pub
        or auth_domain
    )


def effective_org_root(org_id: str, options: SealingTrustOptions | None = None) -> str | None:
    """Resolve effective pinned org root from options, env, pointer, or TOFU."""
    opts = options or SealingTrustOptions()
    pinned_root = opts.org_root or _env("AGENTAL_ORG_ROOT")
    tofu_entry = opts.tofu.get(opts.api_url, org_id) if opts.tofu and opts.api_url else None
    candidate = pinned_root or (opts.pointer["root"] if opts.pointer else None) or (tofu_entry.org_root if tofu_entry else None)
    if candidate is not None and _roots_contain_agental_root([candidate]):
        raise SealingError(f"organization {org_id} root key cannot be one of agental's built-in root keys")
    return candidate


def _parse_min_seq(options: SealingTrustOptions) -> int:
    if options.min_seq is not None:
        if isinstance(options.min_seq, bool) or not isinstance(options.min_seq, int) or options.min_seq < 1:
            raise SealingError(f"minSeq must be an integer >= 1, got {options.min_seq!r}")
        return options.min_seq
    raw = _env("AGENTAL_MIN_SEQ")
    if raw is None:
        return 0
    if not _POS_INT_RE.match(raw):
        raise SealingError(f"AGENTAL_MIN_SEQ must be an integer >= 1, got {raw}")
    return int(raw)


# What to do when the root key trusted here is not the one the API names: only an owner's own change makes that right.
_ROOT_CHANGED_HELP = (
    "If an owner of the organization changed or removed its root key, clear what this computer trusts and try again: "
    "run agental secret trust reset, or use Reset browser key pin on the console's Secrets page, "
    "or correct AGENTAL_ORG_ROOT where it is set. If no owner did, stop and ask one."
)


def resolve_sealing_targets(
    response: Mapping[str, Any],
    org_id: str,
    purpose: str,
    agental_roots: Sequence[str] = ROOT_PUBLIC_KEYS,
    options: SealingTrustOptions | None = None,
    *,
    resolved_pointer: AuthoritativeKeyPointer | None = None,
) -> ResolvedSealingTargets:
    """Verify GET /v1/secrets/key output and select the envelopes to seal to."""
    opts = options or SealingTrustOptions()
    current = opts.now if opts.now is not None else datetime.now(timezone.utc)
    keys = list(response.get("keys") or [])
    pinned_root = opts.org_root or _env("AGENTAL_ORG_ROOT")
    pinned_min_seq = _parse_min_seq(opts)
    pinned_domain = opts.authoritative_domain or _env("AGENTAL_AUTHORITATIVE_DOMAIN")
    require_rekor = opts.require_rekor_proof if opts.require_rekor_proof is not None else (_env("AGENTAL_REQUIRE_REKOR") == "1")
    allow_test = opts.allow_test_key if opts.allow_test_key is not None else (_env("AGENTAL_ALLOW_TEST_KEY") == "1")
    tofu_entry = opts.tofu.get(opts.api_url, org_id) if opts.tofu and opts.api_url else None

    raw_domain = pinned_domain or (tofu_entry.authoritative_domain if tofu_entry else None) or response.get("authoritativeDomain")
    authoritative_domain = validate_authoritative_domain(str(raw_domain)) if raw_domain else None
    pointer = resolved_pointer if resolved_pointer is not None else opts.pointer
    if pointer is None and authoritative_domain is not None and opts.resolve_pointer is not None:
        pointer = opts.resolve_pointer(authoritative_domain)
    if pointer is None and authoritative_domain is not None:
        raise SealingError(f"authoritative domain {authoritative_domain} requires a resolved pointer")

    policy = response.get("policy")
    resp_root = response.get("orgRootPublicKey")
    org_mode = bool(
        pinned_root
        or pointer
        or (tofu_entry and tofu_entry.org_root)
        or policy in ("own_only", "dual")
        or resp_root
    )

    if not org_mode:
        agental_keys = [k for k in keys if k.get("owner") == "agental"]
        if not agental_keys:
            raise SealingError("The API publishes no key of agental's servers yet, so nothing can be sealed.")
        test_keys = [k for k in keys if k.get("owner") == "test"] if allow_test and purpose in ("variable", "tailscale-oauth") else []
        targets = [*agental_keys, *test_keys]
        rekor_verified = False
        for key in targets:
            verify_sealing_key(cast(SealingKey, key), agental_roots, now=current)
            if "rekorProof" in key and key["rekorProof"] is not None:
                verify_rekor_proof(
                    cast(SealingKey, key),
                    cast(RekorTransparencyProof, key["rekorProof"]),
                    roots=agental_roots,
                    trusted_logs=opts.trusted_logs if opts.trusted_logs is not None else REKOR_TRUSTED_LOGS,
                    now=current,
                )
                rekor_verified = True
        return ResolvedSealingTargets(
            mode="hosted",
            org_id=org_id,
            org_root=None,
            targets=targets,
            first_pin=False,
            rekor_verified=rekor_verified,
            rekor_warning=False,
            authoritative_domain=None,
        )

    # After an owner removes the root key, the API names neither a policy nor a root, and lists agental's keys alone.
    names_no_org_root = policy is None and not resp_root and not any(k.get("owner") == org_id for k in keys)
    if policy == "hosted" or names_no_org_root:
        raise SealingError(f"organization {org_id} is pinned to its own sealing root, refusing downgrade to hosted mode. {_ROOT_CHANGED_HELP}")
    root_sources = [
        value
        for value in (pinned_root, pointer["root"] if pointer else None, tofu_entry.org_root if tofu_entry else None, resp_root)
        if isinstance(value, str) and value != ""
    ]
    if not root_sources:
        raise SealingError(f"organization {org_id} has no registered orgRootPublicKey")
    org_root = root_sources[0]
    if _roots_contain_agental_root(root_sources):
        raise SealingError(f"organization {org_id} sealing root cannot be one of agental's built-in root keys")
    if any(not _same_root(source, org_root) for source in root_sources):
        raise SealingError(f"organization {org_id} root key mismatch between pinned trust state and API response. {_ROOT_CHANGED_HELP}")

    org_keys = [k for k in keys if k.get("owner") == org_id]
    if len(org_keys) != 1:
        raise SealingError(
            f"The API publishes no sealing key for organization {org_id} yet, so nothing can be sealed."
            if not org_keys
            else f"The API published multiple active sealing keys for organization {org_id}; refusing ambiguous selection."
        )
    org_key = org_keys[0]
    seq = org_key.get("seq")
    not_after = org_key.get("notAfter")
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 1 or not not_after:
        raise SealingError(f"organization sealing key {org_key.get('kid')} must be v2 with seq >= 1 and notAfter")
    verify_sealing_key(cast(SealingKey, org_key), [org_root], now=current)

    if pointer is not None:
        verify_sealing_key_with_pointer(cast(SealingKey, org_key), pointer, now=current)
    floor_seq = max(pinned_min_seq, pointer["minSeq"] if pointer else 0, tofu_entry.max_seq if tofu_entry else 0)
    if seq < floor_seq:
        raise SealingError(f"sealing key {org_key['kid']} seq {seq} is below required minimum seq {floor_seq} (rollback refused)")

    rekor_verified = False
    rekor_warning = False
    if "rekorProof" in org_key and org_key["rekorProof"] is not None:
        verify_rekor_proof(
            cast(SealingKey, org_key),
            cast(RekorTransparencyProof, org_key["rekorProof"]),
            roots=[org_root],
            trusted_logs=opts.trusted_logs if opts.trusted_logs is not None else REKOR_TRUSTED_LOGS,
            now=current,
        )
        rekor_verified = True
    elif require_rekor or (tofu_entry is not None and tofu_entry.rekor_verified):
        raise SealingError(f"organization sealing key {org_key['kid']} is missing a Rekor v2 transparency proof (refused)")
    else:
        rekor_warning = True

    mode: Literal["own_only", "dual"] = "own_only"
    dual_seal_max_seq: int | None = tofu_entry.dual_seal_max_seq if tofu_entry is not None else None
    targets = [org_key]
    can_dual_seal = purpose in ("variable", "tailscale-oauth")
    if policy == "dual" and can_dual_seal:
        if pointer is not None and pointer.get("policy") == "own_only":
            raise SealingError(f"authoritative pointer for {org_id} mandates own_only; refusing dual-seal")
        opt_in = response.get("dualSealOptIn")
        if not isinstance(opt_in, Mapping):
            raise SealingError(f"organization {org_id} claims dual mode without a signed dualSealOptIn")
        opt_seq = opt_in.get("seq")
        if dual_seal_max_seq is not None and isinstance(opt_seq, int) and not isinstance(opt_seq, bool) and opt_seq < dual_seal_max_seq:
            raise SealingError(f"dual-seal opt-in seq {opt_seq} is below previously seen seq {dual_seal_max_seq} (replay refused)")
        agental_kid = opt_in.get("agentalKid")
        agental_key = next((k for k in keys if k.get("owner") == "agental" and k.get("kid") == agental_kid), None)
        if agental_key is None:
            raise SealingError(f"organization {org_id} dual mode is missing agental sealing key {agental_kid}")
        verify_dual_seal_opt_in(opt_in, cast(SealingKey, agental_key), org_id, [org_root], agental_roots, now=current)
        if isinstance(opt_seq, int) and not isinstance(opt_seq, bool):
            dual_seal_max_seq = max(opt_seq, dual_seal_max_seq or 0)
        targets.append(agental_key)
        mode = "dual"

    first_pin = tofu_entry is None and opts.tofu is not None and opts.api_url is not None
    if opts.tofu is not None and opts.api_url is not None:
        opts.tofu.set(
            KeyTrustEntry(
                api_url=opts.api_url,
                org_id=org_id,
                org_root=org_root,
                max_seq=max(seq, tofu_entry.max_seq if tofu_entry else 0),
                last_kid=str(org_key["kid"]),
                rekor_verified=rekor_verified or bool(tofu_entry and tofu_entry.rekor_verified),
                authoritative_domain=authoritative_domain,
                dual_seal_max_seq=dual_seal_max_seq,
                updated_at=current.isoformat().replace("+00:00", "Z"),
            )
        )

    return ResolvedSealingTargets(
        mode=mode,
        org_id=org_id,
        org_root=org_root,
        targets=targets,
        first_pin=first_pin,
        rekor_verified=rekor_verified,
        rekor_warning=rekor_warning,
        authoritative_domain=authoritative_domain,
    )
