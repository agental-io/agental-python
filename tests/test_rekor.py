import base64
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from agental.rekor import (
    REKOR_TRUSTED_LOGS,
    ed25519_spki,
    parse_dns_key_pointer,
    parse_well_known_key_pointer,
    rekor_log_id,
    select_dns_key_pointer,
    verify_rekor_proof,
    verify_sealing_key_with_pointer,
)
from agental.sealed import SealingError

VECTORS = json.loads((Path(__file__).parent / "sealed_vectors.json").read_text(encoding="utf-8"))
ROOTS = [VECTORS["root"]["publicKey"]]
NOW = datetime.strptime(VECTORS["v2Now"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def test_embedded_rekor_v2_production_log_id_and_spki() -> None:
    prod = REKOR_TRUSTED_LOGS[0]
    check = VECTORS["rekor"]["productionLogCheck"]
    assert prod["origin"] == check["origin"]
    assert prod["publicKey"] == check["publicKey"]
    raw_pub = base64.urlsafe_b64decode(prod["publicKey"] + "=" * (-len(prod["publicKey"]) % 4))
    assert base64.b64encode(rekor_log_id(prod["origin"], raw_pub)).decode("ascii") == check["expectedLogIdBase64"]
    spki = ed25519_spki(raw_pub)
    assert len(spki) == 44
    assert base64.b64encode(spki).decode("ascii") == "MCowBQYDK2VwAyEAt8rlp1knGwjfbcXAYPYAkn0XiLz1x8O4t0YkEhie244="


def test_shared_rekor_v2_proof_vectors() -> None:
    test_log = VECTORS["rekor"]["testLog"]
    for case in VECTORS["rekor"]["validProofs"]:
        got = verify_rekor_proof(
            case["key"],
            case["proof"],
            roots=ROOTS,
            trusted_logs=[test_log],
            allowed_log_signers=case.get("allowedLogSigners"),
            now=NOW,
        )
        assert got["origin"] == test_log["origin"], case["name"]
        assert got["logIndex"] == case["proof"]["inclusionProof"]["logIndex"], case["name"]
        assert got["treeSize"] == case["proof"]["inclusionProof"]["treeSize"], case["name"]
    for case in VECTORS["rekor"]["refusedProofs"]:
        with pytest.raises(SealingError):
            verify_rekor_proof(case["key"], case["proof"], roots=ROOTS, trusted_logs=[test_log], now=NOW)


def test_authoritative_pointers_and_rollback() -> None:
    for case in VECTORS["pointers"]["validDns"]:
        assert parse_dns_key_pointer(case["txt"]) == case["expected"], case["name"]
    for case in VECTORS["pointers"]["refusedDns"]:
        with pytest.raises(SealingError):
            parse_dns_key_pointer(case["txt"])
    for case in VECTORS["pointers"]["validWellKnown"]:
        assert parse_well_known_key_pointer(case["json"]) == case["expected"], case["name"]
        assert parse_well_known_key_pointer(json.dumps(case["json"])) == case["expected"], case["name"]
    for case in VECTORS["pointers"]["refusedWellKnown"]:
        with pytest.raises(SealingError):
            parse_well_known_key_pointer(case["json"])

    # Duplicate JSON key and bool values rejected strictly.
    with pytest.raises(SealingError, match="duplicate JSON key"):
        parse_well_known_key_pointer(f'{{"v":1,"v":1,"root":"{VECTORS["root"]["publicKey"]}","minSeq":1}}')
    with pytest.raises(SealingError, match="minSeq"):
        parse_well_known_key_pointer({"v": 1, "root": VECTORS["root"]["publicKey"], "minSeq": True})
    with pytest.raises(SealingError, match="v must be 1"):
        parse_well_known_key_pointer({"v": True, "root": VECTORS["root"]["publicKey"], "minSeq": 1})

    # select_dns_key_pointer ignores unrelated records and fails closed on conflicts or v=2.
    assert select_dns_key_pointer(["v=spf1 -all", "google-site-verification=abc"]) is None
    assert select_dns_key_pointer(["spf1 include:example.com", VECTORS["pointers"]["validDns"][0]["txt"]]) == VECTORS["pointers"]["validDns"][0]["expected"]
    with pytest.raises(SealingError, match="conflicting"):
        select_dns_key_pointer([VECTORS["pointers"]["validDns"][0]["txt"], VECTORS["pointers"]["validDns"][1]["txt"]])
    with pytest.raises(SealingError, match="unsupported DNS pointer version"):
        select_dns_key_pointer([f"v=2; root={VECTORS['root']['publicKey']}; min_seq=1"])

    # verify_sealing_key_with_pointer enforces rollback, kid pinning, expiry, and blocks downgrade.
    org_key = VECTORS["v2Keys"]["org"]
    full_ptr = VECTORS["pointers"]["validDns"][0]["expected"]
    verify_sealing_key_with_pointer(org_key, full_ptr, now=NOW)
    with pytest.raises(SealingError, match="below authoritative minSeq"):
        verify_sealing_key_with_pointer(org_key, {"v": 1, "root": VECTORS["root"]["publicKey"], "minSeq": org_key["seq"] + 1}, now=NOW)
    with pytest.raises(SealingError, match="does not match authoritative kid"):
        verify_sealing_key_with_pointer(org_key, {"v": 1, "root": VECTORS["root"]["publicKey"], "minSeq": 1, "kid": VECTORS["v2Keys"]["agental"]["kid"]}, now=NOW)
    with pytest.raises(SealingError, match="downgrade blocked"):
        verify_sealing_key_with_pointer(VECTORS["v2Keys"]["agental"], {"v": 1, "root": VECTORS["root"]["publicKey"], "minSeq": 1}, now=NOW)
    with pytest.raises(SealingError, match="downgrade blocked"):
        verify_sealing_key_with_pointer(VECTORS["v2Keys"]["test"], {"v": 1, "root": VECTORS["root"]["publicKey"], "minSeq": 1}, now=NOW)
    exp_now = datetime.strptime(org_key["notAfter"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    with pytest.raises(SealingError, match="expired"):
        verify_sealing_key_with_pointer(org_key, full_ptr, now=exp_now)
    # Whitespace around '=' in DNS version prefix conflicts instead of being ignored.
    with pytest.raises(SealingError, match="conflicting"):
        select_dns_key_pointer([VECTORS["pointers"]["validDns"][0]["txt"], f"v = 1; root={VECTORS['root']['publicKey']}; min_seq=1"])
    # NaN constant rejected in strict JSON parsing.
    with pytest.raises(SealingError, match="disallowed JSON constant"):
        parse_well_known_key_pointer(f'{{"v":1,"root":"{VECTORS["root"]["publicKey"]}","minSeq":1,"x":NaN}}')
    # Bare "org_" rejected.
    with pytest.raises(SealingError, match=r"org_\* owner"):
        verify_sealing_key_with_pointer({**org_key, "owner": "org_"}, {"v": 1, "root": VECTORS["root"]["publicKey"], "minSeq": 1}, now=NOW)
    # Non-object logId rejected.
    bad_log_id = {**VECTORS["rekor"]["validProofs"][0]["proof"], "logId": "not-an-object"}
    with pytest.raises(SealingError, match="logId must be an object"):
        verify_rekor_proof(VECTORS["rekor"]["validProofs"][0]["key"], bad_log_id, roots=ROOTS, trusted_logs=[VECTORS["rekor"]["testLog"]], now=NOW)
