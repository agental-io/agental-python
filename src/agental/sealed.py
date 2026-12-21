"""Sealed secrets: a value sealed, on the computer it was typed on, to agental's boxes' key, so that
only a box can open it (SEC-SEAL-1, docs/sealed-secrets.md). Seal only: nothing here opens an
envelope, and nothing here sends one.

The suite is HPKE (RFC 9180) in base mode with DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and
AES-256-GCM, on ``cryptography``'s primitives. The boxes' proxy opens envelopes (deploy/box/hidden-proxy/sealed.go); the
shared test vectors (tests/sealed_vectors.json, the same in Go and TypeScript) hold the three to
one another.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
from datetime import datetime, timezone
from typing import Optional, Sequence, TypedDict

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .errors import AgentalError

SEALED_SUITE = "x25519-hkdf-sha256-aes256gcm"
"""The one suite envelopes are sealed with."""

SEALED_PURPOSES = ("variable", "tailscale-oauth", "sign-in-code", "connection-app")
"""The uses a value can be sealed for: a box uses it for that alone."""

ROOT_PUBLIC_KEYS: Sequence[str] = ("jNdFf3FKdbFQ5J-1e_NE7ZzuaNPRdci-mzlGj384Rmw",)
"""The public halves of the root key Ian keeps offline, base64url, as raw Ed25519 keys: made on
2026-12-01, as deploy/box/hidden-proxy/root-key.pub has it. A sealing key is trusted only when
one of them signed it."""

_KEM_ID = 0x0020
_KDF_ID = 0x0001
_AEAD_ID = 0x0002
_INFO = b"agental sealed secret v1"
_AAD_LABEL = "agental sealed secret aad v1"
_KEY_MESSAGE_LABEL = "agental sealing key v1"
_KEY_MESSAGE_LABEL_V2 = "agental sealing key v2"
_GROUP_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}\Z")
_RFC3339_UTC_SECONDS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")


class _SealingKeyRequired(TypedDict):
    kid: str
    suite: str
    owner: str  # "agental" for hosted boxes, "test" for region test servers, or an organization id
    publicKey: str
    signature: str


class SealingKey(_SealingKeyRequired, total=False):
    """A sealing key's public half as GET /v1/secrets/key publishes it."""

    seq: int
    notAfter: str


class SealedEnvelope(TypedDict):
    """A sealed value. Only ``kid`` and ``suite`` say anything in the clear."""

    v: int
    kid: str
    suite: str
    enc: str
    ct: str


class SealingError(AgentalError):
    """A key or a secret could not be sealed to; nothing was sealed."""


def seal(
    key: SealingKey,
    value: str,
    hosts: Sequence[str],
    org: str,
    name: str,
    *,
    purpose: str = "variable",
    sealed_at: Optional[str] = None,
    roots: Sequence[str] = ROOT_PUBLIC_KEYS,
) -> SealedEnvelope:
    """Seal a secret to a sealing key, after checking that the root key signed that key and that
    the key may hold this organization's secrets. Raises SealingError otherwise.

    purpose is what the value is for, sealed with it: "variable", a sandbox's variable put in on
    its hosts; "tailscale-oauth", an organization's Tailscale OAuth client secret a box mints
    node keys with; "sign-in-code", a code pasted to a subscription's sign-in; or
    "connection-app", an OAuth app a box signs a connection in through, its client id, secret and
    service as JSON, sealed for the service's token host (docs/connections.md). A box uses the
    value for that alone."""
    verify_sealing_key(key, roots)
    return _seal_with(key, value, hosts, org, name, purpose, sealed_at, X25519PrivateKey.generate())


def seal_with_ephemeral_for_tests(
    key: SealingKey, value: str, hosts: Sequence[str], org: str, name: str, purpose: str, sealed_at: str, ephemeral_private: str
) -> SealedEnvelope:
    """Seal with a given one-time key, for the shared test vectors alone: a one-time key used twice
    gives away both values. Checks no signature; seal() does."""
    return _seal_with(key, value, hosts, org, name, purpose, sealed_at, X25519PrivateKey.from_private_bytes(_from_b64(ephemeral_private)))


def verify_sealing_key(
    key: SealingKey,
    roots: Sequence[str] = ROOT_PUBLIC_KEYS,
    *,
    now: Optional[datetime] = None,
) -> None:
    """Raise SealingError unless one of the root keys signed this sealing key, and its id, suite,
    owner, and (for v2) seq/notAfter fit it."""
    kid = key["kid"]
    if key["suite"] != SEALED_SUITE:
        raise SealingError(f"sealing key {kid} is for suite {key['suite']}, not {SEALED_SUITE}")
    # The signed text joins the fields with newlines, so none may hold one.
    if any(not field or "\n" in field or "\x00" in field for field in (kid, key["owner"], key["publicKey"], key["signature"])):
        raise SealingError(f"sealing key {kid} has an empty field or one holding a newline")
    if not _GROUP_NAME.match(key["owner"]):
        raise SealingError(f"sealing key {kid} has invalid owner {key['owner']}")
    seq = key.get("seq")
    not_after = key.get("notAfter")
    if seq is not None and (isinstance(seq, bool) or not isinstance(seq, int) or seq < 0):
        raise SealingError(f"sealing key {kid} must have an integer seq >= 1")
    if not_after is not None and not isinstance(not_after, str):
        raise SealingError(f"sealing key {kid} notAfter must be a string")
    has_seq = seq is not None and seq != 0
    has_not_after = not_after is not None and not_after != ""
    if has_seq != has_not_after:
        raise SealingError(f"sealing key {kid} must include both seq and notAfter, or neither")
    if not has_seq and key["owner"] == "test":
        raise SealingError(f"sealing key {kid} for group test must include seq and notAfter")
    if has_seq:
        assert isinstance(seq, int) and isinstance(not_after, str)
        if seq < 1:
            raise SealingError(f"sealing key {kid} must have an integer seq >= 1")
        if not _RFC3339_UTC_SECONDS.match(not_after):
            raise SealingError(f"sealing key {kid} notAfter {not_after} is not RFC 3339 UTC to the second")
        try:
            exp = datetime.strptime(not_after, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        except ValueError as err:
            raise SealingError(f"sealing key {kid} notAfter {not_after} is not a valid calendar time") from err
        current = now if now is not None else datetime.now(timezone.utc)
        if exp <= current:
            raise SealingError(f"sealing key {kid} has expired at {not_after}")
    if key["owner"] not in ("agental", "test"):
        for root in roots:
            try:
                canonical = _to_b64(_from_b64(root))
            except SealingError:
                continue
            if canonical in ROOT_PUBLIC_KEYS:
                raise SealingError(f"organization sealing key {kid} for {key['owner']} cannot be signed by agental's root key")
    public_key = _from_b64(key["publicKey"])
    if len(public_key) != 32:
        raise SealingError(f"sealing key {kid} is not a 32-byte X25519 key")
    if kid != sealing_key_id(public_key):
        raise SealingError(f"sealing key {kid} does not have the id its public key gives")
    if not roots:
        raise SealingError("no root key is known yet, so no sealing key can be trusted")
    message = sealing_key_message(key).encode()
    signature = _from_b64(key["signature"])
    for root in roots:
        try:
            Ed25519PublicKey.from_public_bytes(_from_b64(root)).verify(signature, message)
            return
        except (InvalidSignature, ValueError):
            continue
    raise SealingError(f"sealing key {kid} is not signed by agental's root key")


def sealing_key_message(key: SealingKey) -> str:
    """The text the root key signs for a sealing key. v2 keys bind monotonic seq and bounded notAfter."""
    seq = key.get("seq")
    not_after = key.get("notAfter")
    if (isinstance(seq, int) and not isinstance(seq, bool) and seq > 0) or (isinstance(not_after, str) and not_after != ""):
        return "\n".join([_KEY_MESSAGE_LABEL_V2, key["kid"], key["suite"], key["owner"], key["publicKey"], str(seq or 0), not_after or ""])
    return "\n".join([_KEY_MESSAGE_LABEL, key["kid"], key["suite"], key["owner"], key["publicKey"]])


def sealing_key_id(public_key: bytes) -> str:
    """A sealing key's id: "sk_" and the first 24 hex digits of the SHA-256 of its raw public key."""
    return "sk_" + hashlib.sha256(public_key).hexdigest()[:24]


def sealed_aad(org: str, name: str) -> bytes:
    """The associated data an envelope is sealed with: the organization and the secret's name, so
    an envelope moved to another organization or another name does not open."""
    return f"{_AAD_LABEL}\x00{org}\x00{name}".encode()


def _seal_with(
    key: SealingKey,
    value: str,
    hosts: Sequence[str],
    org: str,
    name: str,
    purpose: str,
    sealed_at: Optional[str],
    ephemeral: X25519PrivateKey,
) -> SealedEnvelope:
    if key["owner"] not in ("agental", "test") and key["owner"] != org:
        raise SealingError(f"sealing key {key['kid']} holds {key['owner']}'s secrets, not {org}'s")
    if key["owner"] == "test" and purpose not in ("variable", "tailscale-oauth"):
        raise SealingError(f"sealing key {key['kid']} for group test holds only variable and tailscale-oauth secrets, not {purpose}")
    if not org or not name:
        raise SealingError("a secret needs its organization and its name")
    if purpose not in SEALED_PURPOSES:
        raise SealingError(f"a secret is sealed for one of {', '.join(SEALED_PURPOSES)}, not {purpose}")
    if "\x00" in org or "\x00" in name:
        raise SealingError("an organization or a name cannot hold a NUL")
    if isinstance(hosts, str) or not hosts:
        raise SealingError("a secret needs at least one host it may be sent to, as a list")
    if any(not isinstance(host, str) or not host for host in hosts):
        raise SealingError("a host cannot be empty")
    recipient = _from_b64(key["publicKey"])
    dh = ephemeral.exchange(X25519PublicKey.from_public_bytes(recipient))
    enc = ephemeral.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    shared_secret = _kem_shared_secret(dh, enc, recipient)
    aead_key, base_nonce = _key_schedule(shared_secret, _INFO)
    if sealed_at is None:
        sealed_at = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    # The same bytes as the TypeScript sealer's JSON.stringify, for the shared vectors.
    try:
        plaintext = json.dumps(
            {"value": value, "hosts": list(hosts), "org": org, "name": name, "purpose": purpose, "sealedAt": sealed_at},
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode()
    except UnicodeEncodeError as error:
        raise SealingError("the value holds a broken character (a lone surrogate)") from error
    ct = AESGCM(aead_key).encrypt(base_nonce, plaintext, sealed_aad(org, name))
    return {"v": 1, "kid": key["kid"], "suite": SEALED_SUITE, "enc": _to_b64(enc), "ct": _to_b64(ct)}


# RFC 9180 5.1 and 4.1: DHKEM(X25519, HKDF-SHA256) and the key schedule in base mode.


def _kem_shared_secret(dh: bytes, enc: bytes, recipient_public: bytes) -> bytes:
    kem_suite = b"KEM" + _KEM_ID.to_bytes(2, "big")
    eae_prk = _labeled_extract(kem_suite, b"", "eae_prk", dh)
    return _labeled_expand(kem_suite, eae_prk, "shared_secret", enc + recipient_public, 32)


def _key_schedule(shared_secret: bytes, info: bytes) -> tuple[bytes, bytes]:
    suite = b"HPKE" + _KEM_ID.to_bytes(2, "big") + _KDF_ID.to_bytes(2, "big") + _AEAD_ID.to_bytes(2, "big")
    psk_id_hash = _labeled_extract(suite, b"", "psk_id_hash", b"")
    info_hash = _labeled_extract(suite, b"", "info_hash", info)
    context = b"\x00" + psk_id_hash + info_hash
    secret = _labeled_extract(suite, shared_secret, "secret", b"")
    return (
        _labeled_expand(suite, secret, "key", context, 32),
        _labeled_expand(suite, secret, "base_nonce", context, 12),
    )


def _labeled_extract(suite: bytes, salt: bytes, label: str, ikm: bytes) -> bytes:
    return hmac.new(salt or bytes(32), b"HPKE-v1" + suite + label.encode() + ikm, hashlib.sha256).digest()


def _labeled_expand(suite: bytes, prk: bytes, label: str, info: bytes, length: int) -> bytes:
    labeled_info = length.to_bytes(2, "big") + b"HPKE-v1" + suite + label.encode() + info
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + labeled_info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def _to_b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _from_b64(text: str) -> bytes:
    if not re.fullmatch(r"[A-Za-z0-9_-]*", text):
        raise SealingError("not base64url")
    try:
        data = base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)
    except ValueError as error:
        raise SealingError("not base64url") from error
    if _to_b64(data) != text:
        raise SealingError("not base64url")
    return data
