"""Hybrid flow callback checks.

A hybrid authorization response carries an authorization code and a front end
credential in one redirect.  Both artifacts are parsed here, their bindings are
compared against the values the client kept for the request, and the code is
redeemed through a small in memory store.

Credentials are plain mappings of claims.  The authorization code side is a
record kept by the store and carries the values that were minted for the
request (a nonce, the authorization it belongs to, an optional expiry).
"""

from __future__ import annotations

import time

__all__ = [
    "callback_batch",
    "check_aud_iss",
    "check_nonce_binding",
    "check_purpose",
    "check_same_authorization",
    "consume_code",
    "parse_callback",
    "validate_callback",
]

CALLBACK_FIELDS = ("code", "credential", "nonce", "state")

KNOWN_PURPOSES = frozenset(
    {"code", "id_token", "access_token", "refresh_token"}
)


def _pairs(params):
    """Normalise callback parameters into a list of name value pairs."""
    if params is None:
        return []
    if hasattr(params, "items"):
        return list(params.items())
    return [tuple(item) for item in params]


def _pair_value(pair):
    if isinstance(pair, (tuple, list)) and len(pair) == 2:
        return pair[1]
    return None


def _claim(container, name):
    if hasattr(container, "get"):
        return container.get(name)
    return None


def _clock():
    return int(time.time())


def parse_callback(params):
    """Return the callback fields keyed by name.

    ``params`` is either a mapping or the sequence of name value pairs that the
    query string decoder produces, so callers can pass either form.
    """
    parsed = {name: None for name in CALLBACK_FIELDS}
    for pair in _pairs(params):
        if not isinstance(pair, (tuple, list)) or len(pair) != 2:
            continue
        key, value = pair
        key = str(key)
        if key in parsed and parsed[key] is None:
            parsed[key] = value
    return parsed


def check_nonce_binding(a, b, expected):
    """Check that the two credentials bind to the nonce of this request."""
    code_nonce = _claim(a, "nonce")
    token_nonce = _claim(b, "nonce")
    if not code_nonce or not token_nonce or not expected:
        return False
    return code_nonce == token_nonce == expected


def check_same_authorization(code, token_claims):
    """Check that the code and the credential belong to one authorization."""
    code_auth = _claim(code, "auth_id")
    token_auth = _claim(token_claims, "auth_id")
    if not code_auth or not token_auth:
        return False
    return code_auth == token_auth


def check_purpose(credential, expected):
    """Check the declared purpose of a credential."""
    purpose = _claim(credential, "purpose")
    if not purpose or not expected:
        return False
    if expected not in KNOWN_PURPOSES:
        return False
    return purpose == expected


def consume_code(store, code, now):
    """Redeem an authorization code and return the claims minted with it."""
    record = store.get(code) if hasattr(store, "get") else None
    if not isinstance(record, dict):
        return {"ok": False, "reason": "unknown_code", "claims": {}}
    if record.get("used"):
        return {"ok": False, "reason": "already_used", "claims": {}}
    expires_at = record.get("expires_at")
    if expires_at is not None and now >= expires_at:
        return {"ok": False, "reason": "expired", "claims": {}}
    record["used"] = True
    claims = dict(record.get("claims") or {})
    return {"ok": True, "reason": None, "claims": claims}


def check_aud_iss(claims, client, issuer):
    """Check the audience and the issuer of a set of claims."""
    aud = _claim(claims, "aud")
    if isinstance(aud, (list, tuple, set, frozenset)):
        audiences = [str(item) for item in aud]
    elif aud is None:
        audiences = []
    else:
        audiences = [str(aud)]
    if not audiences or not client:
        return False
    if str(client) not in audiences:
        return False
    declared_issuer = _claim(claims, "iss")
    if not declared_issuer or not issuer:
        return False
    return str(declared_issuer) == str(issuer)


def validate_callback(params):
    """Return the problems found in a callback before it is processed."""
    issues = []
    seen = set()
    values = {}

    for pair in _pairs(params):
        if not isinstance(pair, (tuple, list)) or len(pair) != 2:
            continue
        name, value = pair
        key = str(name)
        if key in seen:
            issue = f"duplicate {key} parameter"
            if issue not in issues:
                issues.append(issue)
        seen.add(key)
        values.setdefault(key, value)

    for name in CALLBACK_FIELDS:
        if not values.get(name):
            issues.append(f"missing {name}")

    return issues


def callback_batch(callbacks, store):
    """Check several callbacks and report one outcome per callback."""
    results = []
    now = _clock()
    for index, params in enumerate(callbacks or ()):
        parsed = parse_callback(params)
        issues = validate_callback(params)
        entry = {
            "index": index,
            "ok": False,
            "reason": "invalid_callback" if issues else None,
            "claims": {},
            "issues": issues,
        }
        if not issues:
            outcome = consume_code(store, parsed.get("code"), now)
            entry["ok"] = outcome["ok"]
            entry["reason"] = outcome["reason"]
            entry["claims"] = outcome["claims"]
        results.append(entry)
    return {"results": results}
