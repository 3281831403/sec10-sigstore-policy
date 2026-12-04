"""Sigstore style bundle verification: identity patterns, signature counts,
log inclusion proofs, freshness and the verification stage machine.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from datetime import date

VERSION = "1"
STAGES = ("ingest", "identity", "signature", "threshold", "inclusion", "verdict")
MAX_KEYS = 8
MAX_SIGNATURES = 8
MAX_PROOF = 12
MAX_THRESHOLD = 3
MAX_AGE = 365
ERROR = "invalid signature bundle"
_HEX = set("0123456789abcdef")
_EMPTY = {
    "verdict": "none",
    "stage": "ingest",
    "reason": "malformed",
    "subject": None,
    "signatures": 0,
    "included": False,
}


def _text(value):
    if not isinstance(value, str):
        raise ValueError(ERROR)
    return value


def _hex(value, size):
    if not isinstance(value, str) or len(value) != size:
        raise ValueError(ERROR)
    if set(value) - _HEX:
        raise ValueError(ERROR)
    return value


def _day(value):
    if not isinstance(value, str) or len(value) != 10:
        raise ValueError(ERROR)
    if value[4] != "-" or value[7] != "-" or not (value[:4] + value[5:7] + value[8:]).isdigit():
        raise ValueError(ERROR)
    try:
        date.fromisoformat(value)
    except ValueError:
        raise ValueError(ERROR) from None
    return value


def _glob(pattern, value):
    # A star may appear at any position and matches any-length string; the
    # match itself is case sensitive.
    expression = "".join(".*" if char == "*" else re.escape(char) for char in pattern)
    return re.fullmatch(expression, value) is not None


def _policy(policy):
    if not isinstance(policy, dict):
        raise ValueError(ERROR)
    issuer = policy.get("issuer")
    subject = policy.get("subject")
    keys = policy.get("keys")
    threshold = policy.get("threshold")
    root = policy.get("log_root")
    age = policy.get("max_age")
    if not isinstance(issuer, str) or not issuer or len(issuer) > 96:
        raise ValueError(ERROR)
    if not isinstance(subject, str) or not subject or len(subject) > 96:
        raise ValueError(ERROR)
    if not isinstance(keys, dict) or not 1 <= len(keys) <= MAX_KEYS:
        raise ValueError(ERROR)
    cooked = {}
    for keyid, keyval in keys.items():
        if not isinstance(keyid, str) or not 1 <= len(keyid) <= 16:
            raise ValueError(ERROR)
        cooked[keyid] = _hex(keyval, 64)
    if not isinstance(threshold, int) or isinstance(threshold, bool) or not 1 <= threshold <= MAX_THRESHOLD:
        raise ValueError(ERROR)
    if threshold > len(cooked):
        raise ValueError(ERROR)
    _hex(root, 64)
    if not isinstance(age, int) or isinstance(age, bool) or not 1 <= age <= MAX_AGE:
        raise ValueError(ERROR)
    return {"issuer": issuer, "subject": subject, "keys": cooked,
            "threshold": threshold, "log_root": root, "max_age": age}


def _bundle(bundle):
    if not isinstance(bundle, dict):
        raise ValueError(ERROR)
    subject = _text(bundle.get("subject"))
    issuer = _text(bundle.get("issuer"))
    payload = _hex(bundle.get("payload"), 64)
    created = _day(bundle.get("created"))
    signatures = bundle.get("signatures")
    if not isinstance(signatures, (list, tuple)) or not 1 <= len(signatures) <= MAX_SIGNATURES:
        raise ValueError(ERROR)
    cooked = []
    for item in signatures:
        if not isinstance(item, dict):
            raise ValueError(ERROR)
        keyid = _text(item.get("keyid"))
        if not 1 <= len(keyid) <= 16:
            raise ValueError(ERROR)
        cooked.append({"keyid": keyid, "sig": _hex(item.get("sig"), 64)})
    proof = bundle.get("proof")
    if not isinstance(proof, (list, tuple)) or not 1 <= len(proof) <= MAX_PROOF:
        raise ValueError(ERROR)
    siblings = tuple(_hex(item, 64) for item in proof)
    return {"issuer": issuer, "subject": subject, "payload": payload,
            "created": created, "signatures": tuple(cooked), "proof": siblings}


def identity_ok(policy, bundle):
    """Return True when issuer matches exactly and the subject fits the glob."""
    _policy(policy)
    _bundle(bundle)
    if bundle["issuer"] != policy["issuer"]:
        raise ValueError(ERROR)
    return _glob(policy["subject"], bundle["subject"])


def expected_signature(bundle, keyval):
    """Return the signature over the key value, subject and payload."""
    cooked = _bundle(bundle)
    _hex(keyval, 64)
    material = keyval + "|" + cooked["subject"] + "|" + cooked["payload"]
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def valid_signatures(policy, bundle):
    """Return the number of distinct key ids with a valid signature."""
    cooked_policy = _policy(policy)
    cooked_bundle = _bundle(bundle)
    seen = set()
    for item in cooked_bundle["signatures"]:
        keyval = cooked_policy["keys"].get(item["keyid"])
        if keyval is None:
            raise ValueError(ERROR)
        expected = expected_signature(cooked_bundle, keyval)
        if hmac.compare_digest(item["sig"], expected):
            seen.add(item["keyid"])
    return len(seen)


def leaf_hash(bundle):
    """Return the leaf hash committed for the payload."""
    cooked = _bundle(bundle)
    return hashlib.sha256(("leaf|" + cooked["payload"]).encode("utf-8")).hexdigest()


def log_root(bundle):
    """Fold the proof into a root with order independent pair hashing.

    The proof path is sorted lexicographically before folding so that any
    rearrangement of the siblings yields the same root.
    """
    cooked = _bundle(bundle)
    start = leaf_hash(cooked)
    for sibling in sorted(cooked["proof"]):
        left, right = sorted((start, sibling))
        start = hashlib.sha256((left + "|" + right).encode("utf-8")).hexdigest()
    return start


def check_freshness(policy, bundle, now):
    """Return True when the bundle is within its age limit."""
    cooked_policy = _policy(policy)
    cooked_bundle = _bundle(bundle)
    today = date.fromisoformat(_day(now))
    created = date.fromisoformat(cooked_bundle["created"])
    if created > today:
        raise ValueError(ERROR)
    return (today - created).days <= cooked_policy["max_age"]


def open_verify(policy, bundle, now):
    """Open a verification in the ingest stage."""
    return {
        "stage": "ingest",
        "policy": _policy(policy),
        "bundle": _bundle(bundle),
        "now": _day(now),
        "signatures": 0,
        "included": False,
        "result": None,
    }


def advance_verify(session, stage):
    """Advance a verification exactly one stage."""
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError(ERROR)
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError(ERROR)
    current = STAGES.index(session["stage"])
    target = STAGES.index(stage)
    # Only a single forward step is allowed: rollback, skipping stages and
    # replaying the current stage are all rejected.
    if target != current + 1:
        raise ValueError(ERROR)
    state = dict(session)
    state["stage"] = stage
    if stage == "identity":
        if not identity_ok(state["policy"], state["bundle"]):
            raise ValueError(ERROR)
    elif stage == "signature":
        state["signatures"] = valid_signatures(state["policy"], state["bundle"])
    elif stage == "threshold":
        if state["signatures"] < state["policy"]["threshold"]:
            raise ValueError(ERROR)
    elif stage == "inclusion":
        if log_root(state["bundle"]) != state["policy"]["log_root"]:
            raise ValueError(ERROR)
        state["included"] = True
        if not check_freshness(state["policy"], state["bundle"], state["now"]):
            raise ValueError(ERROR)
    else:
        state["result"] = {
            "verdict": "accept",
            "subject": state["bundle"]["subject"],
            "signatures": state["signatures"],
            "included": True,
        }
    return state


def verify_bundle(policy, bundle, now):
    """Walk every stage and return one atomic verification verdict."""
    result = dict(_EMPTY)
    try:
        session = open_verify(policy, bundle, now)
    except ValueError:
        return result
    result["subject"] = session["bundle"]["subject"]
    result["stage"] = "identity"
    result["reason"] = "identity_mismatch"
    try:
        session = advance_verify(session, "identity")
    except ValueError:
        return result
    result["stage"] = "signature"
    result["reason"] = "bad_signature"
    try:
        session = advance_verify(session, "signature")
    except ValueError:
        return result
    result["signatures"] = session["signatures"]
    result["stage"] = "threshold"
    result["reason"] = "below_threshold"
    try:
        session = advance_verify(session, "threshold")
    except ValueError:
        return result
    result["stage"] = "inclusion"
    result["reason"] = "not_included"
    try:
        session = advance_verify(session, "inclusion")
    except ValueError:
        return result
    result["included"] = True
    result["stage"] = "verdict"
    result["reason"] = ""
    result["verdict"] = "accept"
    return result


__all__ = [
    "VERSION",
    "STAGES",
    "MAX_KEYS",
    "MAX_THRESHOLD",
    "identity_ok",
    "expected_signature",
    "valid_signatures",
    "leaf_hash",
    "log_root",
    "check_freshness",
    "open_verify",
    "advance_verify",
    "verify_bundle",
]
