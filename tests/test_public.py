from hybrid import (
    callback_batch,
    check_aud_iss,
    check_nonce_binding,
    consume_code,
    parse_callback,
)

ISSUER = "https://idp.example.test"

CODE_RECORD = {
    "nonce": "nonce-1",
    "auth_id": "auth-0001",
    "expires_at": 2000,
    "used": False,
    "claims": {"sub": "alice"},
}


def test_parse_callback_maps_params_by_name():
    params = [
        ("code", "code-1"),
        ("nonce", "nonce-1"),
        ("credential", "credential-1"),
        ("state", "state-1"),
    ]
    parsed = parse_callback(params)
    assert parsed["code"] == "code-1"
    assert parsed["credential"] == "credential-1"
    assert parsed["nonce"] == "nonce-1"
    assert parsed["state"] == "state-1"


def test_nonce_binding_rejects_mismatch():
    code = {"nonce": "nonce-1"}
    credential = {"nonce": "nonce-1"}
    assert check_nonce_binding(code, credential, "nonce-1") is True
    assert check_nonce_binding(code, {"nonce": "nonce-2"}, "nonce-1") is False


def test_code_is_single_use():
    store = {
        "code-1": {
            "nonce": "nonce-1",
            "expires_at": 2000,
            "used": False,
            "claims": {"sub": "alice"},
        }
    }
    first = consume_code(store, "code-1", 1000)
    second = consume_code(store, "code-1", 1001)
    assert first["ok"] is True
    assert first["claims"]["sub"] == "alice"
    assert second["ok"] is False


def test_audience_match_is_exact():
    claims = {"aud": "client-1", "iss": ISSUER}
    assert check_aud_iss(claims, "client-1", ISSUER) is True
    extended = {"aud": "client-1-admin", "iss": ISSUER}
    assert check_aud_iss(extended, "client-1", ISSUER) is False
    several = {"aud": ["other", "client-1"], "iss": ISSUER}
    assert check_aud_iss(several, "client-1", ISSUER) is True


def test_batch_callbacks_are_independent():
    store = {
        "code-a": {
            "nonce": "nonce-a",
            "expires_at": None,
            "used": False,
            "claims": {"sub": "alice"},
        },
        "code-b": {
            "nonce": "nonce-b",
            "expires_at": None,
            "used": False,
            "claims": {"sub": "bob"},
        },
    }
    callbacks = [
        [
            ("code", "code-a"),
            ("credential", "credential-a"),
            ("nonce", "nonce-a"),
            ("state", "state-a"),
        ],
        [
            ("code", "code-b"),
            ("credential", "credential-b"),
            ("nonce", "nonce-b"),
            ("state", "state-b"),
        ],
    ]
    report = callback_batch(callbacks, store)
    results = report["results"]
    assert results[0]["ok"] is True
    assert results[0]["claims"]["sub"] == "alice"
    assert results[1]["ok"] is True
    assert results[1]["claims"]["sub"] == "bob"