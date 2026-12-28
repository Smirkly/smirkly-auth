import json
import unicodedata

import pytest


@pytest.mark.parametrize(
    "password, reason",
    [
        ("StrongPass123!", "at least 15"),
        ("PasswordPassword", "too common"),
        ("12345678901234567890", "too common"),  # Django reference list
        ("policy_candidate123!", "based on username"),
        ("🚲" * 14, "at least 15"),
    ],
)
async def test_rejects_short_or_blocked_enrollment(service_client, password, reason):
    path = "/api/v0/auth/sign-up"
    registration = {"username": "policy_candidate", "email": "policy@example.org"}
    response = await service_client.post(path, json={**registration, "password": password})
    assert response.status == 400
    assert response.json()["code"] == "sign_up.validation_failed"
    assert reason in response.json()["message"]
    assert password not in json.dumps(response.json(), ensure_ascii=False)

    valid = await service_client.post(path, json={**registration, "password": "Maple harbor June!"})
    assert valid.status == 201


async def test_unicode_passphrases_across_registration_and_change(service_client, pgsql):
    username = "unicode_reader"
    password = "  un café près de la rivière  "
    decomposed = unicodedata.normalize("NFD", password)
    signup = await service_client.post(
        "/api/v0/auth/sign-up",
        json={"username": username, "email": "unicode-reader@example.com", "password": decomposed},
    )
    assert signup.status == 201
    pgsql["auth"].cursor().execute(
        "UPDATE users SET is_email_verified = TRUE WHERE username = %s", (username,),
    )

    async def sign_in(value):
        return await service_client.post(
            "/api/v0/auth/token", json={"type": "password", "username": username, "password": value}
        )

    assert (await sign_in(password.strip())).status == 400
    login = await sign_in(password)
    assert login.status == 200
    bearer = {"Authorization": f"Bearer {login.json()['tokens']['access_token']}"}

    async def change(value):
        return await service_client.post(
            "/api/v0/auth/password/change",
            headers=bearer,
            json={"current_password": decomposed, "new_password": value},
        )

    for invalid in ("StrongPass123!", "passwordpassword", "unicode_reader123", password):
        assert (await change(invalid)).status == 400
    long_password = "🌊" * 100 + " café"
    assert (await change(unicodedata.normalize("NFD", long_password))).status == 204
    assert (await sign_in(long_password)).status == 200


async def test_reset_applies_enrollment_rules_before_token_lookup(service_client):
    for password in ("StrongPass123!", "passwordpassword"):
        response = await service_client.post(
            "/api/v0/auth/password/reset/confirm",
            json={
                "email": "policy@example.org",
                "token": "test-token",
                "new_password": password,
            },
        )
        assert response.status == 400
        assert response.json()["code"] == "auth.password_reset.validation_failed"


@pytest.mark.parametrize("password, expected", [
    ("🌊" * 15, 201),
    ("Aa1-Example34\u0344", 201),  # NFC expands the final combining mark.
    ("🌊" * 256, 201),
    ("🌊" * 257, 400),
    ("e\u0301" * 14, 400),  # Too short after NFC.
    ("e\u0301" * 129, 400),  # Exceeds the input cap before NFC.
    ("long password with\x7f", 400),
])
async def test_unicode_length_boundaries(service_client, password, expected):
    response = await service_client.post(
        "/api/v0/auth/sign-up",
        json={"username": "boundary_user", "email": "boundary@example.org", "password": password},
    )
    assert response.status == expected
    if expected == 400:
        assert response.json()["code"] == "sign_up.validation_failed"


def test_enrollment_schemas_allow_passwords_that_expand_under_nfc(service_source_dir):
    import yaml
    from openapi_schema_validator import OAS30WriteValidator

    password = "Aa1-Example34\u0344"
    assert len(password) == 14
    assert len(unicodedata.normalize("NFC", password)) == 15
    spec = yaml.safe_load((service_source_dir / "openapi/auth-v0.yaml").read_text())
    for name, body in [
        ("SignUpRequest", {"username": "riverside", "email": "river@example.com",
                           "password": password}),
        ("ChangePasswordRequest", {"current_password": "Long winter night",
                                   "new_password": password}),
        ("PasswordResetConfirmRequest", {"email": "river@example.com", "token": "test-token",
                                         "new_password": password}),
    ]:
        validator = OAS30WriteValidator(spec).evolve(schema=spec["components"]["schemas"][name])
        assert validator.is_valid(body), name
