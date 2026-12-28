import asyncio
import uuid


def _assert_error(response, status, code):
    assert response.status == status
    body = response.json()
    assert body["code"] == code
    assert isinstance(body["message"], str)
    assert body["message"]


async def _sign_up_user(service_client, *, verified, pgsql):
    suffix = uuid.uuid4().hex[:12]
    username = f"auth_contract_{suffix}"
    email = f"auth-contract-{suffix}@example.com"
    password = "StrongerPass123!"

    response = await service_client.post(
        "/api/v0/auth/sign-up",
        json={
            "username": username,
            "email": email,
            "password": password,
        },
    )
    assert response.status == 201

    if verified:
        cursor = pgsql["auth"].cursor()
        cursor.execute(
            "UPDATE users SET is_email_verified = TRUE WHERE username = %s",
            (username,),
        )

    return {
        "username": username,
        "email": email,
        "password": password,
    }


async def test_sign_in_rejects_unverified_email_with_error_contract(
    service_client,
    pgsql,
):
    account = await _sign_up_user(service_client, verified=False, pgsql=pgsql)

    response = await service_client.post(
        "/api/v0/auth/token",
        json={
            "type": "password",
            "username": account["username"],
            "password": account["password"],
        },
    )

    _assert_error(response, 403, "auth.email_not_verified")


async def test_concurrent_sign_ups_cannot_bypass_rate_limit(
    service_client,
    pgsql,
):
    async def attempt(index):
        suffix = uuid.uuid4().hex[:12]
        return await service_client.post(
            "/api/v0/auth/sign-up",
            headers={"X-Forwarded-For": "198.51.100.40"},
            json={
                "username": f"signup_limit_{index}_{suffix}",
                "email": f"signup-limit-{index}-{suffix}@example.com",
                "password": "StrongerPass123!",
            },
        )

    responses = await asyncio.gather(*(attempt(index) for index in range(8)))
    statuses = [response.status for response in responses]

    assert statuses.count(201) == 2
    assert statuses.count(429) == 6
    for response in responses:
        if response.status == 429:
            _assert_error(response, 429, "auth.sign_up.too_many_attempts")

    cursor = pgsql["auth"].cursor()
    cursor.execute(
        """
        SELECT host(ip), COUNT(*)
        FROM sign_up_attempts
        GROUP BY host(ip)
        """
    )
    assert cursor.fetchall() == [("198.51.100.40", 2)]


async def test_sign_in_invalid_password_is_rate_limited(service_client, pgsql):
    account = await _sign_up_user(service_client, verified=True, pgsql=pgsql)

    for _ in range(2):
        response = await service_client.post(
            "/api/v0/auth/token",
            json={
                "type": "password",
                "username": account["username"],
                "password": "WrongPass123!",
            },
        )
        _assert_error(response, 400, "auth.invalid_credentials")

    limited_response = await service_client.post(
        "/api/v0/auth/token",
        json={
            "type": "password",
            "username": account["username"],
            "password": "WrongPass123!",
        },
    )

    _assert_error(limited_response, 429, "auth.sign_in.too_many_attempts")


async def test_concurrent_sign_in_failures_cannot_bypass_rate_limit(
    service_client,
    pgsql,
):
    account = await _sign_up_user(service_client, verified=True, pgsql=pgsql)

    async def attempt():
        return await service_client.post(
            "/api/v0/auth/token",
            json={
                "type": "password",
                "username": account["username"],
                "password": "WrongPass123!",
            },
        )

    responses = await asyncio.gather(*(attempt() for _ in range(8)))
    statuses = [response.status for response in responses]

    assert statuses.count(400) == 2
    assert statuses.count(429) == 6


async def test_verify_email_invalid_code_is_rate_limited(service_client):
    suffix = uuid.uuid4().hex[:12]
    email = f"verify-limit-{suffix}@example.com"

    sign_up_response = await service_client.post(
        "/api/v0/auth/sign-up",
        json={
            "username": f"verify_limit_{suffix}",
            "email": email,
            "password": "StrongerPass123!",
        },
    )
    assert sign_up_response.status == 201

    for _ in range(2):
        response = await service_client.post(
            "/api/v0/auth/email/verify",
            json={
                "email": email,
                "code": "000000",
            },
        )
        _assert_error(response, 400, "auth.verify_email.invalid_code")

    limited_response = await service_client.post(
        "/api/v0/auth/email/verify",
        json={
            "email": email,
            "code": "000000",
        },
    )

    _assert_error(limited_response, 429, "auth.verify_email.too_many_attempts")


async def test_resend_email_verification_is_rate_limited(service_client):
    suffix = uuid.uuid4().hex[:12]
    email = f"resend-limit-{suffix}@example.com"

    sign_up_response = await service_client.post(
        "/api/v0/auth/sign-up",
        json={
            "username": f"resend_limit_{suffix}",
            "email": email,
            "password": "StrongerPass123!",
        },
    )
    assert sign_up_response.status == 201

    for _ in range(2):
        response = await service_client.post(
            "/api/v0/auth/email/resend-code",
            json={"email": email},
        )
        assert response.status == 204

    limited_response = await service_client.post(
        "/api/v0/auth/email/resend-code",
        json={"email": email},
    )

    _assert_error(
        limited_response,
        429,
        "auth.resend_email_verification.too_many_attempts",
    )


async def test_wrong_json_shapes_and_field_types_use_stable_error_contract(service_client):
    cases = [
        (
            "/api/v0/auth/sign-up",
            {
                "username": 42,
                "email": "wrong-type@example.com",
                "password": "StrongerPass123!",
            },
            "sign_up.validation_failed",
        ),
        (
            "/api/v0/auth/token",
            {
                "type": "password",
                "username": "wrong_type_user",
                "password": 42,
            },
            "auth.token.validation_failed",
        ),
        (
            "/api/v0/auth/email/verify",
            {
                "email": 42,
                "code": "123456",
            },
            "auth.verify_email.validation_failed",
        ),
        (
            "/api/v0/auth/email/resend-code",
            {"email": ["wrong-type@example.com"]},
            "auth.resend_email_verification.validation_failed",
        ),
        (
            "/api/v0/auth/password/reset/request",
            {"email": False},
            "auth.password_reset.validation_failed",
        ),
        (
            "/api/v0/auth/password/reset/confirm",
            {
                "email": "wrong-type@example.com",
                "token": {"value": "not-a-string"},
                "new_password": "NewStrongPass123!",
            },
            "auth.password_reset.validation_failed",
        ),
    ]

    for path, payload, expected_code in cases:
        for body in (payload, ["wrong shape"]):
            response = await service_client.post(path, json=body)
            _assert_error(response, 400, expected_code)


async def test_invalid_request_bodies_keep_v0_errors(service_client):
    credentials = {"username": "missing_contact", "password": "StrongerPass123!"}
    for path, payload, code in [
        ("sign-up", credentials, "sign_up.validation_failed"),
        ("sign-up", [], "sign_up.validation_failed"),
        ("sign-up", {"email": "test@example.com"}, "sign_up.validation_failed"),
        (
            "sign-up",
            {**credentials, "email": "test@example.com", "phone": None},
            "sign_up.validation_failed",
        ),
        ("token", [], "auth.token.validation_failed"),
        ("token", {"username": "no_password"}, "auth.token.validation_failed"),
    ]:
        response = await service_client.post(f"/api/v0/auth/{path}", json=payload)
        _assert_error(response, 400, code)
        assert response.json()["message"] == (
            "invalid token request body" if path == "token" else "invalid request body"
        )


async def test_json_routes_reject_unsupported_media_before_parsing(service_client):
    routes = (
        "auth/sign-up",
        "auth/token",
        "auth/email/verify",
        "auth/email/resend-code",
        "auth/password/reset/request",
        "auth/password/reset/confirm",
        "auth/password/change",
    )
    for route in routes:
        for content_type, data in (
            ("text/plain", b"{}"),
            ("application/json-patch+json", b"{}"),
            ("application/x-www-form-urlencoded", b"invalid json"),
        ):
            response = await service_client.post(
                f"/api/v0/{route}", data=data, headers={"Content-Type": content_type},
            )
            _assert_error(response, 415, "auth.unsupported_media_type")
            assert "Set-Cookie" not in response.headers


async def test_json_media_type_accepts_parameters_and_keeps_parse_errors_generic(service_client):
    for content_type in (
        "application/json; charset=utf-8",
        'Application/JSON ; charset="UTF-8"',
    ):
        headers = {"Content-Type": content_type}
        malformed = await service_client.post(
            "/api/v0/auth/token", data=b'{"password": "unclosed', headers=headers,
        )
        _assert_error(malformed, 400, "auth.invalid_json")
        assert malformed.json()["message"] == "invalid JSON body"
        invalid = await service_client.post(
            "/api/v0/auth/token", data=b"{}", headers=headers,
        )
        _assert_error(invalid, 400, "auth.token.validation_failed")


async def test_jwks_keeps_public_cache_control(service_client):
    response = await service_client.get("/.well-known/jwks.json")
    assert response.status == 200
    assert response.headers["Cache-Control"] == "public, max-age=300"
    assert "Pragma" not in response.headers


async def test_additional_properties_and_non_utf8_are_rejected_before_delivery(service_client, pgsql):
    email = "extra@example.net"
    for path, body, code in [
        ("sign-up", {"username": "riverside", "password": "Long winter night"}, "sign_up"),
        ("email/verify", {"code": "123456"}, "auth.verify_email"),
        ("email/resend-code", {}, "auth.resend_email_verification"),
        ("password/reset/request", {}, "auth.password_reset"),
        ("password/reset/confirm", {"token": "invalid", "new_password": "Long winter night"},
         "auth.password_reset"),
    ]:
        url = f"/api/v0/auth/{path}"
        response = await service_client.post(url, json={**body, "email": email, "extra": True})
        _assert_error(response, 400, code + ".validation_failed")
        malformed = await service_client.post(
            url, data=b'{"email":"a\xff@example.net"}', headers={"Content-Type": "application/json"},
        )
        _assert_error(malformed, 400, "auth.invalid_json")
    cursor = pgsql["auth"].cursor()
    cursor.execute("SELECT count(*) FROM email_outbox")
    assert cursor.fetchone() == (0,)
