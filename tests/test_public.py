"""Public contract tests for sigstore style bundle verification."""

from __future__ import annotations

import hashlib

import pytest

from sigpolicy import (
    advance_verify,
    check_freshness,
    expected_signature,
    identity_ok,
    leaf_hash,
    log_root,
    open_verify,
    valid_signatures,
    verify_bundle,
)

KEY_A = "a1" * 32
KEY_B = "b2" * 32
KEY_C = "c3" * 32
PAYLOAD = "d4" * 32
SUBJECT = "repo:acme/app:ref:refs/heads/main"
ISSUER = "https://token.actions.example"
PROOF = ("e5" * 32, "f6" * 32)


def sign(keyval, subject, payload=PAYLOAD):
    return hashlib.sha256((keyval + "|" + subject + "|" + payload).encode("utf-8")).hexdigest()


def make_bundle(subject=SUBJECT, issuer=ISSUER, created="2026-12-01", signers=("k1", "k2"),
                proof=PROOF):
    keys = {"k1": KEY_A, "k2": KEY_B, "k3": KEY_C}
    bundle = {
        "issuer": issuer,
        "subject": subject,
        "payload": PAYLOAD,
        "created": created,
        "signatures": [{"keyid": keyid, "sig": sign(keys.get(keyid, "99" * 32), subject)} for keyid in signers],
        "leaf": "",
        "proof": list(proof),
    }
    bundle["leaf"] = hashlib.sha256(("leaf|" + PAYLOAD).encode("utf-8")).hexdigest()
    return bundle


def root_for(bundle):
    start = bundle["leaf"]
    for sibling in sorted(bundle["proof"]):
        left, right = sorted((start, sibling))
        start = hashlib.sha256((left + "|" + right).encode("utf-8")).hexdigest()
    return start


def policy_for(bundle, threshold=2, max_age=30):
    return {
        "issuer": ISSUER,
        "subject": "repo:acme/*",
        "keys": {"k1": KEY_A, "k2": KEY_B, "k3": KEY_C},
        "threshold": threshold,
        "log_root": root_for(bundle),
        "max_age": max_age,
    }


def test_identity_matches_issuer_exactly_and_subject_by_glob() -> None:
    bundle = make_bundle()
    policy = policy_for(bundle)
    assert identity_ok(policy, bundle) is True
    with pytest.raises(ValueError):
        identity_ok(policy, make_bundle(issuer="https://token.actions.example/other"))
    assert identity_ok(dict(policy, subject="repo:acme/*main"), bundle) is True
    assert identity_ok(dict(policy, subject="repo:acme/*"), make_bundle(subject="repo:acme/app")) is True
    assert identity_ok(dict(policy, subject="repo:other/*"), bundle) is False
    assert identity_ok(dict(policy, subject="repo:Acme/*"), bundle) is False


def test_signatures_cover_subject_and_payload() -> None:
    bundle = make_bundle()
    assert expected_signature(bundle, KEY_A) == sign(KEY_A, SUBJECT)
    assert expected_signature(bundle, KEY_A) != sign(KEY_A, "repo:acme/other")
    policy = policy_for(bundle)
    assert valid_signatures(policy, bundle) == 2
    assert valid_signatures(policy, make_bundle(signers=("k1",))) == 1
    with pytest.raises(ValueError):
        valid_signatures(policy, make_bundle(signers=("k9",)))


def test_threshold_counts_distinct_valid_keys() -> None:
    bundle = make_bundle()
    policy = policy_for(bundle, threshold=2)
    assert verify_bundle(policy, bundle, "2026-12-05")["verdict"] == "accept"
    one = make_bundle(signers=("k1",))
    assert valid_signatures(policy, make_bundle(signers=("k1", "k1"))) == 1
    assert valid_signatures(policy, one) == 1
    strict = policy_for(bundle, threshold=3)
    assert verify_bundle(strict, bundle, "2026-12-05") == {
        "verdict": "none",
        "stage": "threshold",
        "reason": "below_threshold",
        "subject": SUBJECT,
        "signatures": 2,
        "included": False,
    }


def test_inclusion_root_is_order_free_and_freshness_closed() -> None:
    bundle = make_bundle()
    assert log_root(bundle) == root_for(bundle)
    swapped = make_bundle(proof=tuple(reversed(PROOF)))
    assert log_root(swapped) == log_root(bundle)
    policy = policy_for(bundle)
    assert check_freshness(policy, make_bundle(created="2026-11-02"), "2026-12-02") is True
    assert check_freshness(policy, make_bundle(created="2026-11-01"), "2026-12-02") is False
    with pytest.raises(ValueError):
        check_freshness(policy, make_bundle(created="2026-12-10"), "2026-12-05")


def test_verification_walks_every_stage() -> None:
    bundle = make_bundle()
    policy = policy_for(bundle)
    assert verify_bundle(policy, bundle, "2026-12-05") == {
        "verdict": "accept",
        "stage": "verdict",
        "reason": "",
        "subject": SUBJECT,
        "signatures": 2,
        "included": True,
    }
    session = open_verify(policy, bundle, "2026-12-05")
    with pytest.raises(ValueError):
        advance_verify(session, "signature")
    assert session["stage"] == "ingest"



