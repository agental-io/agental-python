"""Offline Sigstore Rekor v2 (rekor-tiles) transparency verification, zero-PII record
canonicalization, and Enterprise authoritative DNS TXT / .well-known pointer parsing (#4104).
Uses Python stdlib + existing ``cryptography`` dependency with zero network calls.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
from datetime import datetime, timezone
from typing import Any, Mapping, Optional, Sequence, TypedDict

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .sealed import (
    ROOT_PUBLIC_KEYS,
    SEALED_SUITE,
    SealingError,
    SealingKey,
    sealing_key_id,
    verify_sealing_key,
)


class RekorTrustedLog(TypedDict):
    """One trusted Sigstore Rekor v2 (C2SP signed-note) log instance."""

    origin: str
    publicKey: str  # raw 32-byte Ed25519 public key, canonical unpadded base64url
    validFrom: str


REKOR_TRUSTED_LOGS: Sequence[RekorTrustedLog] = (
    {
        "origin": "log2025-1.rekor.sigstore.dev",
        "publicKey": "t8rlp1knGwjfbcXAYPYAkn0XiLz1x8O4t0YkEhie244",
        "validFrom": "2025-09-23T00:00:00Z",
    },
)
"""Embedded production Sigstore Rekor v2 trusted log roots."""


class KeyTransparencyRecord(TypedDict):
    """Zero-PII record committed to Rekor v2 for a sealing key."""

    v: int
    ownerHash: str
    rootPublicKey: str
    policy: str
    sealingKey: SealingKey


class RekorCheckpoint(TypedDict):
    envelope: str


class RekorLogId(TypedDict):
    keyId: str


class RekorInclusionProof(TypedDict):
    logIndex: int | str
    treeSize: int | str
    rootHash: str
    hashes: list[str]
    checkpoint: RekorCheckpoint


class _RekorTransparencyProofRequired(TypedDict):
    record: KeyTransparencyRecord
    canonicalizedBody: str
    inclusionProof: RekorInclusionProof


class RekorTransparencyProof(_RekorTransparencyProofRequired, total=False):
    logId: RekorLogId


class CheckpointSignature(TypedDict):
    name: str
    keyHint: bytes
    signature: bytes


class ParsedCheckpoint(TypedDict):
    origin: str
    treeSize: int
    rootHash: bytes
    extensions: list[str]
    signedBytes: bytes
    signatures: list[CheckpointSignature]


class VerifiedRekorProof(TypedDict):
    origin: str
    logIndex: int
    treeSize: int
    rootHash: bytes
    record: KeyTransparencyRecord


class _AuthoritativeKeyPointerRequired(TypedDict):
    v: int
    root: str
    minSeq: int


class AuthoritativeKeyPointer(_AuthoritativeKeyPointerRequired, total=False):
    kid: str
    policy: str


_REKOR_KEY_DETAILS_ED25519_PH = "PKIX_ED25519_PH"
_MAX_SAFE_INT = (1 << 53) - 1
_ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")

_OWNER_RE = re.compile(r"^(agental|test|org_[A-Za-z0-9_-]{1,64})\Z")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
_KID_RE = re.compile(r"^sk_[0-9a-f]{24}\Z")
_POS_INT_RE = re.compile(r"^[1-9][0-9]*\Z")
_NON_NEG_INT_RE = re.compile(r"^(0|[1-9][0-9]*)\Z")
_DNS_VER_RE = re.compile(r"^v[ \t]*=[ \t]*[0-9]")
_RFC3339_UTC_SECONDS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")

_RECORD_KEYS = frozenset(("v", "ownerHash", "rootPublicKey", "policy", "sealingKey"))
_SEALING_KEY_KEYS = frozenset(("kid", "suite", "owner", "publicKey", "seq", "notAfter", "signature"))
_POINTER_KEYS = frozenset(("v", "root", "minSeq", "kid", "policy"))


def _is_exact_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _has_control_or_space(text: str) -> bool:
    return any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in text)


def _has_control_char(text: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text)


def _decode_strict_std_b64(text: str) -> bytes:
    if not isinstance(text, str) or not text or not re.fullmatch(r"[A-Za-z0-9+/]*={0,2}", text) or len(text) % 4 != 0:
        raise SealingError("rekor: invalid standard base64")
    try:
        raw = base64.b64decode(text, validate=True)
    except ValueError as err:
        raise SealingError("rekor: invalid standard base64") from err
    if base64.b64encode(raw).decode("ascii") != text:
        raise SealingError("rekor: non-canonical standard base64")
    return raw


def _decode_strict_b64url(text: str) -> bytes:
    if not isinstance(text, str) or not text or not re.fullmatch(r"[A-Za-z0-9_-]*", text) or len(text) % 4 == 1:
        raise SealingError("rekor: invalid base64url")
    try:
        raw = base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)
    except ValueError as err:
        raise SealingError("rekor: invalid base64url") from err
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != text:
        raise SealingError("rekor: non-canonical base64url")
    return raw


def _is_agental_builtin_root(raw_pub: bytes) -> bool:
    for root in ROOT_PUBLIC_KEYS:
        try:
            if hmac.compare_digest(_decode_strict_b64url(root), raw_pub):
                return True
        except SealingError:
            continue
    return False


def _check_not_after(not_after: object) -> None:
    if not isinstance(not_after, str) or not _RFC3339_UTC_SECONDS.match(not_after):
        raise SealingError(f"rekor: notAfter {not_after!r} is not RFC 3339 UTC to the second")
    try:
        datetime.strptime(not_after, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError as err:
        raise SealingError(f"rekor: notAfter {not_after!r} is not a valid calendar time") from err


def _parse_non_neg_int(value: object, field: str) -> int:
    if _is_exact_int(value):
        assert isinstance(value, int)
        n = value
    elif isinstance(value, str) and _NON_NEG_INT_RE.match(value):
        n = int(value)
    else:
        raise SealingError(f"rekor: {field} must be a non-negative integer or decimal string")
    if n < 0 or n > _MAX_SAFE_INT:
        raise SealingError(f"rekor: {field} out of safe range")
    return n


def _parse_strict_json_object(raw: str) -> dict[str, Any]:
    def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise SealingError(f'rekor: duplicate JSON key "{k}"')
            out[k] = v
        return out

    def _no_const(value: str) -> Any:
        raise SealingError(f"rekor: disallowed JSON constant {value!r}")

    try:
        parsed = json.loads(raw, object_pairs_hook=_no_dups, parse_constant=_no_const)
    except SealingError:
        raise
    except (ValueError, TypeError) as err:
        raise SealingError("rekor: invalid JSON") from err
    if not isinstance(parsed, dict):
        raise SealingError("rekor: expected JSON object")
    return parsed


def rekor_log_id(origin: str, raw_pub: bytes) -> bytes:
    """Compute the 32-byte C2SP Ed25519 log ID: SHA-256(origin || 0x0A || 0x01 || raw_pub)."""
    if not origin or _has_control_or_space(origin):
        raise SealingError("rekor: invalid log origin")
    if len(raw_pub) != 32:
        raise SealingError("rekor: log public key must be 32 bytes")
    return hashlib.sha256(origin.encode("utf-8") + b"\x0a\x01" + raw_pub).digest()


def ed25519_spki(raw_pub: bytes) -> bytes:
    """Return the 44-byte ASN.1 DER SubjectPublicKeyInfo for a 32-byte Ed25519 public key."""
    if len(raw_pub) != 32:
        raise SealingError("rekor: Ed25519 public key must be 32 bytes")
    return _ED25519_SPKI_PREFIX + raw_pub


def validate_transparency_record(record: Mapping[str, Any]) -> None:
    """Validate a zero-PII KeyTransparencyRecord structurally."""
    if not isinstance(record, Mapping):
        raise SealingError("rekor: record must be an object")
    keys = set(record.keys())
    extra = keys - _RECORD_KEYS
    if extra:
        raise SealingError(f"rekor: disallowed field(s) in transparency record: {sorted(extra)}")
    missing = _RECORD_KEYS - keys
    if missing:
        raise SealingError(f"rekor: missing field(s) in transparency record: {sorted(missing)}")
    if not _is_exact_int(record["v"]) or record["v"] != 1:
        raise SealingError(f"rekor: unsupported record version {record['v']!r}")
    sk = record["sealingKey"]
    if not isinstance(sk, Mapping):
        raise SealingError("rekor: record.sealingKey must be an object")
    sk_keys = set(sk.keys())
    sk_extra = sk_keys - _SEALING_KEY_KEYS
    if sk_extra:
        raise SealingError(f"rekor: disallowed field(s) in transparency record sealingKey: {sorted(sk_extra)}")
    sk_missing = _SEALING_KEY_KEYS - sk_keys
    if sk_missing:
        raise SealingError(f"rekor: missing field(s) in transparency record sealingKey: {sorted(sk_missing)}")

    owner = sk["owner"]
    if not isinstance(owner, str) or not _OWNER_RE.match(owner):
        raise SealingError(f"rekor: record owner {owner!r} is not an opaque group id")
    owner_hash = record["ownerHash"]
    want_hash = hashlib.sha256(owner.encode("utf-8")).hexdigest()
    if not isinstance(owner_hash, str) or not _HEX64_RE.match(owner_hash) or not hmac.compare_digest(owner_hash, want_hash):
        raise SealingError("rekor: ownerHash does not match SHA-256(owner)")

    policy = record["policy"]
    if owner in ("agental", "test"):
        if policy != "hosted":
            raise SealingError(f'rekor: group {owner} must use policy "hosted", got {policy!r}')
    elif policy not in ("own_only", "dual"):
        raise SealingError(f'rekor: organization group must use policy "own_only" or "dual", got {policy!r}')

    root_b64 = record["rootPublicKey"]
    if not isinstance(root_b64, str):
        raise SealingError("rekor: rootPublicKey must be a string")
    root_bytes = _decode_strict_b64url(root_b64)
    if len(root_bytes) != 32:
        raise SealingError("rekor: rootPublicKey must be a 32-byte Ed25519 key")
    if owner.startswith("org_") and _is_agental_builtin_root(root_bytes):
        raise SealingError("rekor: organization record cannot use agental's built-in root key")

    kid = sk["kid"]
    if not isinstance(kid, str) or not _KID_RE.match(kid):
        raise SealingError(f"rekor: invalid sealing key id {kid!r}")
    if sk["suite"] != SEALED_SUITE:
        raise SealingError(f"rekor: unsupported sealing key suite {sk['suite']!r}")
    pub_b64 = sk["publicKey"]
    if not isinstance(pub_b64, str):
        raise SealingError("rekor: sealingKey.publicKey must be a string")
    pub_bytes = _decode_strict_b64url(pub_b64)
    if len(pub_bytes) != 32:
        raise SealingError("rekor: sealingKey.publicKey must be a 32-byte X25519 key")
    if kid != sealing_key_id(pub_bytes):
        raise SealingError("rekor: sealingKey.kid does not match publicKey")
    seq = sk["seq"]
    if not _is_exact_int(seq) or seq < 1 or seq > _MAX_SAFE_INT:
        raise SealingError(f"rekor: sealingKey.seq must be an integer >= 1, got {seq!r}")
    _check_not_after(sk["notAfter"])
    sig_b64 = sk["signature"]
    if not isinstance(sig_b64, str):
        raise SealingError("rekor: sealingKey.signature must be a string")
    if len(_decode_strict_b64url(sig_b64)) != 64:
        raise SealingError("rekor: sealingKey.signature must be a 64-byte Ed25519 signature")


def canonical_transparency_record(record: Mapping[str, Any]) -> bytes:
    """Validate record and return its canonical compact ASCII JSON bytes matching Go and TS."""
    validate_transparency_record(record)
    sk = record["sealingKey"]
    canonical = {
        "v": 1,
        "ownerHash": record["ownerHash"],
        "rootPublicKey": record["rootPublicKey"],
        "policy": record["policy"],
        "sealingKey": {
            "kid": sk["kid"],
            "suite": sk["suite"],
            "owner": sk["owner"],
            "publicKey": sk["publicKey"],
            "seq": sk["seq"],
            "notAfter": sk["notAfter"],
            "signature": sk["signature"],
        },
    }
    return json.dumps(canonical, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def parse_checkpoint(envelope: str) -> ParsedCheckpoint:
    """Parse a C2SP signed-note transparency log checkpoint strictly."""
    if not isinstance(envelope, str) or not envelope or "\r" in envelope or "\x00" in envelope or not envelope.endswith("\n"):
        raise SealingError("rekor: malformed checkpoint envelope")
    sep = envelope.find("\n\n")
    if sep < 0:
        raise SealingError("rekor: checkpoint missing blank separator line")
    body_without_nl = envelope[:sep]
    signed_bytes = (body_without_nl + "\n").encode("utf-8")
    sig_block = envelope[sep + 2 :]
    if not sig_block:
        raise SealingError("rekor: checkpoint has no signatures")
    body_lines = body_without_nl.split("\n")
    if len(body_lines) < 3:
        raise SealingError("rekor: checkpoint body must have at least 3 lines")
    origin = body_lines[0]
    if not origin or _has_control_or_space(origin):
        raise SealingError("rekor: invalid checkpoint origin")
    tree_size_str = body_lines[1]
    if not _POS_INT_RE.match(tree_size_str):
        raise SealingError("rekor: invalid checkpoint tree size")
    tree_size = int(tree_size_str)
    if tree_size < 1 or tree_size > _MAX_SAFE_INT:
        raise SealingError("rekor: checkpoint tree size out of range")
    root_hash = _decode_strict_std_b64(body_lines[2])
    if len(root_hash) != 32:
        raise SealingError("rekor: checkpoint root hash must be 32-byte standard base64")
    extensions = body_lines[3:]
    for ext in extensions:
        if not ext or _has_control_char(ext):
            raise SealingError("rekor: invalid checkpoint extension line")
    sig_prefix = "\u2014 "
    raw_sig_lines = sig_block[:-1].split("\n")
    if not raw_sig_lines:
        raise SealingError("rekor: checkpoint has no signature lines")
    signatures: list[CheckpointSignature] = []
    for line in raw_sig_lines:
        if not line.startswith(sig_prefix):
            raise SealingError("rekor: checkpoint signature line missing em-dash prefix")
        rest = line[len(sig_prefix) :]
        sp = rest.find(" ")
        if sp <= 0 or " " in rest[sp + 1 :]:
            raise SealingError("rekor: malformed checkpoint signature line")
        name = rest[:sp]
        if _has_control_or_space(name):
            raise SealingError("rekor: invalid checkpoint signature key name")
        raw_sig = _decode_strict_std_b64(rest[sp + 1 :])
        if len(raw_sig) < 5:
            raise SealingError("rekor: invalid checkpoint signature bytes")
        signatures.append({"name": name, "keyHint": raw_sig[:4], "signature": raw_sig[4:]})
    return {
        "origin": origin,
        "treeSize": tree_size,
        "rootHash": root_hash,
        "extensions": extensions,
        "signedBytes": signed_bytes,
        "signatures": signatures,
    }


def verify_checkpoint(
    envelope: str,
    trusted_logs: Sequence[RekorTrustedLog] = REKOR_TRUSTED_LOGS,
) -> tuple[ParsedCheckpoint, bytes]:
    """Parse and verify a checkpoint against trusted_logs, returning (checkpoint, log_id)."""
    cp = parse_checkpoint(envelope)
    if not trusted_logs:
        raise SealingError("rekor: no trusted logs configured")
    for tl in trusted_logs:
        if tl["origin"] != cp["origin"]:
            continue
        try:
            pub_bytes = _decode_strict_b64url(tl["publicKey"])
        except SealingError:
            continue
        if len(pub_bytes) != 32:
            continue
        log_id = rekor_log_id(tl["origin"], pub_bytes)
        hint = log_id[:4]
        pub = Ed25519PublicKey.from_public_bytes(pub_bytes)
        for sig in cp["signatures"]:
            if sig["name"] != tl["origin"]:
                continue
            if not hmac.compare_digest(sig["keyHint"], hint):
                continue
            if len(sig["signature"]) != 64:
                continue
            try:
                pub.verify(sig["signature"], cp["signedBytes"])
                return cp, log_id
            except InvalidSignature:
                continue
    raise SealingError(f'rekor: checkpoint from "{cp["origin"]}" has no valid trusted log signature')


def _rfc6962_leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def _rfc6962_node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def verify_inclusion_proof(
    leaf_hash: bytes,
    log_index: int | str,
    tree_size: int | str,
    expected_root: bytes,
    hashes: Sequence[str],
) -> None:
    """Verify an RFC 6962 SHA-256 Merkle inclusion proof."""
    idx = _parse_non_neg_int(log_index, "logIndex")
    size = _parse_non_neg_int(tree_size, "treeSize")
    if size < 1 or size > _MAX_SAFE_INT:
        raise SealingError(f"rekor: invalid tree size {size}")
    if idx < 0 or idx >= size:
        raise SealingError(f"rekor: logIndex {idx} out of range for treeSize {size}")
    if len(expected_root) != 32:
        raise SealingError("rekor: expected root hash must be 32 bytes")
    if len(leaf_hash) != 32:
        raise SealingError("rekor: leaf hash must be 32 bytes")
    inner = (idx ^ (size - 1)).bit_length()
    border = (idx >> inner).bit_count()
    if len(hashes) != inner + border:
        raise SealingError(f"rekor: inclusion proof has {len(hashes)} hashes, want {inner + border}")
    decoded: list[bytes] = []
    for h_b64 in hashes:
        raw = _decode_strict_std_b64(h_b64)
        if len(raw) != 32:
            raise SealingError("rekor: inclusion hash must be 32-byte standard base64")
        decoded.append(raw)
    h = leaf_hash
    for i in range(inner):
        if ((idx >> i) & 1) == 0:
            h = _rfc6962_node_hash(h, decoded[i])
        else:
            h = _rfc6962_node_hash(decoded[i], h)
    for i in range(inner, inner + border):
        h = _rfc6962_node_hash(decoded[i], h)
    if not hmac.compare_digest(h, expected_root):
        raise SealingError("rekor: inclusion proof root hash mismatch")


def _verify_hashed_rekord_body(
    body_bytes: bytes,
    record_bytes: bytes,
    record_root_bytes: bytes,
    allowed_log_signers: Optional[Sequence[str]],
) -> None:
    try:
        text = body_bytes.decode("utf-8")
    except UnicodeDecodeError as err:
        raise SealingError("rekor: canonicalizedBody is not valid UTF-8") from err
    obj = _parse_strict_json_object(text)
    if obj.get("apiVersion") != "0.0.2":
        raise SealingError('rekor: canonicalizedBody apiVersion must be "0.0.2"')
    if obj.get("kind") != "hashedrekord":
        raise SealingError('rekor: canonicalizedBody kind must be "hashedrekord"')
    spec = obj.get("spec")
    if not isinstance(spec, dict):
        raise SealingError("rekor: spec must be an object")
    hr = spec.get("hashedRekordV002")
    if not isinstance(hr, dict):
        raise SealingError("rekor: spec.hashedRekordV002 must be an object")
    data = hr.get("data")
    if not isinstance(data, dict):
        raise SealingError("rekor: data must be an object")
    algo = data.get("algorithm")
    digest_b64 = data.get("digest")
    if not isinstance(digest_b64, str):
        raise SealingError("rekor: data.digest must be a string")
    digest = _decode_strict_std_b64(digest_b64)
    if algo == "SHA2_512":
        want_digest = hashlib.sha512(record_bytes).digest()
    elif algo == "SHA2_256":
        want_digest = hashlib.sha256(record_bytes).digest()
    else:
        raise SealingError(f"rekor: unsupported hashedRekordV002 digest algorithm {algo!r}")
    if not hmac.compare_digest(digest, want_digest):
        raise SealingError("rekor: hashedRekordV002 digest does not match transparency record")

    sig_obj = hr.get("signature")
    if not isinstance(sig_obj, dict):
        raise SealingError("rekor: signature must be an object")
    sig_content_b64 = sig_obj.get("content")
    if not isinstance(sig_content_b64, str) or len(_decode_strict_std_b64(sig_content_b64)) == 0:
        raise SealingError("rekor: signature.content must be non-empty standard base64")
    # Note: Rekor v2 verifies signature.content on admission; offline clients verify inclusion + checkpoint + signer key.
    verifier = sig_obj.get("verifier")
    if not isinstance(verifier, dict):
        raise SealingError("rekor: signature.verifier must be an object")
    key_details = verifier.get("keyDetails")
    if not isinstance(key_details, str):
        raise SealingError("rekor: verifier.keyDetails must be a string")
    pub_obj = verifier.get("publicKey")
    if not isinstance(pub_obj, dict):
        raise SealingError("rekor: signature.verifier.publicKey must be an object")
    raw_bytes_b64 = pub_obj.get("rawBytes")
    if not isinstance(raw_bytes_b64, str):
        raise SealingError("rekor: verifier.publicKey.rawBytes must be a string")
    raw_bytes = _decode_strict_std_b64(raw_bytes_b64)
    if not raw_bytes:
        raise SealingError("rekor: verifier.publicKey.rawBytes must be non-empty")

    if not allowed_log_signers:
        if key_details != _REKOR_KEY_DETAILS_ED25519_PH or algo != "SHA2_512":
            raise SealingError("rekor: default log signer requires PKIX_ED25519_PH and SHA2_512")
        if not hmac.compare_digest(raw_bytes, ed25519_spki(record_root_bytes)):
            raise SealingError("rekor: verifier public key does not match record rootPublicKey")
        return
    for entry in allowed_log_signers:
        allowed = _decode_strict_std_b64(entry)
        if not allowed:
            raise SealingError("rekor: invalid allowedLogSigners entry")
        if hmac.compare_digest(allowed, raw_bytes):
            return
    raise SealingError("rekor: verifier public key is not in allowedLogSigners")


def verify_rekor_proof(
    key: SealingKey,
    proof: Mapping[str, Any],
    *,
    roots: Sequence[str] = ROOT_PUBLIC_KEYS,
    trusted_logs: Sequence[RekorTrustedLog] = REKOR_TRUSTED_LOGS,
    allowed_log_signers: Optional[Sequence[str]] = None,
    now: Optional[datetime] = None,
) -> VerifiedRekorProof:
    """Verify a cached Rekor v2 transparency proof offline against key."""
    if not roots:
        raise SealingError("rekor: no root keys provided")
    seq = key.get("seq")
    not_after = key.get("notAfter")
    if not _is_exact_int(seq) or not isinstance(seq, int) or seq < 1 or not isinstance(not_after, str) or not not_after:
        raise SealingError("rekor: transparency verification requires a v2 sealing key with seq and notAfter")
    verify_sealing_key(key, roots, now=now)
    record = proof.get("record")
    if not isinstance(record, Mapping):
        raise SealingError("rekor: proof.record must be an object")
    record_bytes = canonical_transparency_record(record)
    rsk = record["sealingKey"]
    if (
        rsk["kid"] != key["kid"]
        or rsk["suite"] != key["suite"]
        or rsk["owner"] != key["owner"]
        or rsk["publicKey"] != key["publicKey"]
        or rsk["seq"] != key["seq"]
        or rsk["notAfter"] != key["notAfter"]
        or rsk["signature"] != key["signature"]
    ):
        raise SealingError("rekor: proof record sealingKey does not match key")
    record_root_bytes = _decode_strict_b64url(record["rootPublicKey"])
    root_allowed = False
    for root in roots:
        try:
            if hmac.compare_digest(_decode_strict_b64url(root), record_root_bytes):
                root_allowed = True
                break
        except SealingError:
            continue
    if not root_allowed:
        raise SealingError("rekor: record rootPublicKey is not in trusted roots")
    verify_sealing_key(key, [record["rootPublicKey"]], now=now)

    body_b64 = proof.get("canonicalizedBody")
    if not isinstance(body_b64, str):
        raise SealingError("rekor: canonicalizedBody must be a string")
    body_bytes = _decode_strict_std_b64(body_b64)
    _verify_hashed_rekord_body(body_bytes, record_bytes, record_root_bytes, allowed_log_signers)

    ip = proof.get("inclusionProof")
    if not isinstance(ip, Mapping):
        raise SealingError("rekor: inclusionProof must be an object")
    cp_obj = ip.get("checkpoint")
    if not isinstance(cp_obj, Mapping) or not isinstance(cp_obj.get("envelope"), str):
        raise SealingError("rekor: inclusionProof.checkpoint.envelope must be a string")
    cp, log_id = verify_checkpoint(cp_obj["envelope"], trusted_logs)

    log_id_obj = proof.get("logId")
    if log_id_obj is not None:
        if not isinstance(log_id_obj, Mapping):
            raise SealingError("rekor: proof.logId must be an object")
        key_id_b64 = log_id_obj.get("keyId")
        if key_id_b64:
            if not isinstance(key_id_b64, str) or not hmac.compare_digest(_decode_strict_std_b64(key_id_b64), log_id):
                raise SealingError("rekor: proof logId does not match trusted checkpoint log")

    tree_size = _parse_non_neg_int(ip.get("treeSize"), "treeSize")
    log_index = _parse_non_neg_int(ip.get("logIndex"), "logIndex")
    if tree_size != cp["treeSize"]:
        raise SealingError("rekor: inclusion proof treeSize does not match checkpoint")
    root_hash_b64 = ip.get("rootHash")
    if not isinstance(root_hash_b64, str) or not hmac.compare_digest(_decode_strict_std_b64(root_hash_b64), cp["rootHash"]):
        raise SealingError("rekor: inclusion proof rootHash does not match checkpoint")
    hashes = ip.get("hashes")
    if not isinstance(hashes, list) or not all(isinstance(h, str) for h in hashes):
        raise SealingError("rekor: inclusionProof.hashes must be a list of strings")

    leaf = _rfc6962_leaf_hash(body_bytes)
    verify_inclusion_proof(leaf, log_index, cp["treeSize"], cp["rootHash"], hashes)
    return {
        "origin": cp["origin"],
        "logIndex": log_index,
        "treeSize": cp["treeSize"],
        "rootHash": cp["rootHash"],
        "record": {**dict(record), "sealingKey": dict(rsk)},  # type: ignore[typeddict-item]
    }


def _validate_pointer(p: AuthoritativeKeyPointer) -> None:
    if not _is_exact_int(p["v"]) or p["v"] != 1:
        raise SealingError(f"rekor: unsupported pointer version {p['v']!r}")
    root_bytes = _decode_strict_b64url(p["root"])
    if len(root_bytes) != 32:
        raise SealingError("rekor: pointer root must be a 32-byte Ed25519 key")
    if _is_agental_builtin_root(root_bytes):
        raise SealingError("rekor: authoritative org pointer cannot use agental's built-in root key")
    min_seq = p["minSeq"]
    if not _is_exact_int(min_seq) or min_seq < 1 or min_seq > _MAX_SAFE_INT:
        raise SealingError(f"rekor: pointer minSeq must be an integer >= 1, got {min_seq!r}")
    if "kid" in p and (not isinstance(p["kid"], str) or not _KID_RE.match(p["kid"])):
        raise SealingError(f"rekor: invalid pointer kid {p['kid']!r}")
    if "policy" in p and p["policy"] not in ("own_only", "dual"):
        raise SealingError(f"rekor: invalid pointer policy {p['policy']!r}")


def parse_dns_key_pointer(txt: str) -> AuthoritativeKeyPointer:
    """Parse an Enterprise _agental-key.<domain> DNS TXT record strictly."""
    if not isinstance(txt, str) or _has_control_char(txt):
        raise SealingError("rekor: DNS pointer contains control character")
    trimmed = txt.strip(" \t")
    if trimmed.endswith(";"):
        trimmed = trimmed[:-1]
    if not trimmed:
        raise SealingError("rekor: empty DNS pointer")
    seen: set[str] = set()
    has_v = False
    root: Optional[str] = None
    min_seq: Optional[int] = None
    kid: Optional[str] = None
    policy: Optional[str] = None
    for raw_seg in trimmed.split(";"):
        seg = raw_seg.strip(" \t")
        if not seg:
            raise SealingError("rekor: empty segment in DNS pointer")
        eq = seg.find("=")
        if eq <= 0:
            raise SealingError(f'rekor: malformed DNS pointer segment "{seg}"')
        k = seg[:eq].strip(" \t")
        val = seg[eq + 1 :].strip(" \t")
        if not k or not val or " " in val or "\t" in val:
            raise SealingError(f'rekor: invalid value for DNS pointer key "{k}"')
        if k in seen:
            raise SealingError(f'rekor: duplicate DNS pointer key "{k}"')
        seen.add(k)
        if k == "v":
            if val != "1":
                raise SealingError(f'rekor: unsupported DNS pointer version "{val}"')
            has_v = True
        elif k == "root":
            root = val
        elif k == "kid":
            kid = val
        elif k == "min_seq":
            if not _POS_INT_RE.match(val):
                raise SealingError(f'rekor: invalid DNS pointer min_seq "{val}"')
            n = int(val)
            if n < 1 or n > _MAX_SAFE_INT:
                raise SealingError(f'rekor: DNS pointer min_seq "{val}" out of range')
            min_seq = n
        elif k == "policy":
            policy = val
        else:
            raise SealingError(f'rekor: unknown DNS pointer key "{k}"')
    if not has_v or root is None or min_seq is None:
        raise SealingError("rekor: DNS pointer requires v=1, root, and min_seq")
    pointer: AuthoritativeKeyPointer = {"v": 1, "root": root, "minSeq": min_seq}
    if kid is not None:
        pointer["kid"] = kid
    if policy is not None:
        pointer["policy"] = policy
    _validate_pointer(pointer)
    return pointer


def select_dns_key_pointer(txt_records: Sequence[str]) -> Optional[AuthoritativeKeyPointer]:
    """Select the single versioned key pointer TXT record (^v=[0-9]), failing closed on conflicts."""
    matched = [r for r in txt_records if isinstance(r, str) and _DNS_VER_RE.match(r.strip(" \t"))]
    if not matched:
        return None
    if len(matched) > 1:
        raise SealingError(f"rekor: conflicting key pointer TXT records ({len(matched)} found)")
    return parse_dns_key_pointer(matched[0])


def parse_well_known_key_pointer(raw: str | bytes | Mapping[str, Any]) -> AuthoritativeKeyPointer:
    """Parse an Enterprise /.well-known/agental-key.json payload strictly."""
    if isinstance(raw, bytes):
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as err:
            raise SealingError("rekor: well-known pointer is not valid UTF-8") from err
        obj = _parse_strict_json_object(text)
    elif isinstance(raw, str):
        obj = _parse_strict_json_object(raw)
    elif isinstance(raw, Mapping):
        obj = dict(raw)
    else:
        raise SealingError("rekor: well-known pointer must be JSON or an object")
    extra = set(obj.keys()) - _POINTER_KEYS
    if extra:
        raise SealingError(f"rekor: unknown well-known pointer field(s): {sorted(extra)}")
    if not _is_exact_int(obj.get("v")) or obj.get("v") != 1:
        raise SealingError(f"rekor: well-known pointer v must be 1, got {obj.get('v')!r}")
    root = obj.get("root")
    if not isinstance(root, str):
        raise SealingError("rekor: well-known pointer root must be a string")
    min_seq = obj.get("minSeq")
    if not _is_exact_int(min_seq) or not isinstance(min_seq, int) or min_seq < 1 or min_seq > _MAX_SAFE_INT:
        raise SealingError(f"rekor: well-known pointer minSeq must be an integer >= 1, got {min_seq!r}")
    pointer: AuthoritativeKeyPointer = {"v": 1, "root": root, "minSeq": min_seq}
    if "kid" in obj:
        if not isinstance(obj["kid"], str):
            raise SealingError("rekor: well-known pointer kid must be a string")
        pointer["kid"] = obj["kid"]
    if "policy" in obj:
        if not isinstance(obj["policy"], str):
            raise SealingError("rekor: well-known pointer policy must be a string")
        pointer["policy"] = obj["policy"]
    _validate_pointer(pointer)
    return pointer


def verify_sealing_key_with_pointer(
    key: SealingKey,
    pointer: AuthoritativeKeyPointer,
    *,
    now: Optional[datetime] = None,
) -> None:
    """Verify key against an Enterprise org's authoritative latest-key pointer."""
    _validate_pointer(pointer)
    if key["owner"] in ("agental", "test"):
        raise SealingError(f'rekor: authoritative org pointer refuses "{key["owner"]}" key (downgrade blocked)')
    if not key["owner"].startswith("org_") or not _OWNER_RE.match(key["owner"]):
        raise SealingError(f'rekor: authoritative org pointer requires an org_* owner, got "{key["owner"]}"')
    seq = key.get("seq")
    not_after = key.get("notAfter")
    if not _is_exact_int(seq) or not isinstance(seq, int) or seq < 1 or not isinstance(not_after, str) or not not_after:
        raise SealingError("rekor: authoritative org pointer requires a v2 key with seq and notAfter")
    verify_sealing_key(key, [pointer["root"]], now=now)
    if seq < pointer["minSeq"]:
        raise SealingError(f"rekor: key seq {seq} is below authoritative minSeq {pointer['minSeq']}")
    if "kid" in pointer and key["kid"] != pointer["kid"]:
        raise SealingError(f'rekor: key kid "{key["kid"]}" does not match authoritative kid "{pointer["kid"]}"')
