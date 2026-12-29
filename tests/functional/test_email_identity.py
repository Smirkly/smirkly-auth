import pytest

from test_password_reset import _latest_reset_token


EMAIL = "river@example.com"
VARIANT = "  River@EXAMPLE.Com\t"
PASSWORD = "Long winter night"


async def _register(client):
    response = await client.post(
        "/api/v0/auth/sign-up",
        json={"username": "riverside", "email": VARIANT, "password": PASSWORD},
    )
    assert response.status == 201
    assert response.json()["user"]["email"] == EMAIL


def _latest_code(pgsql):
    cursor = pgsql["auth"].cursor()
    cursor.execute(
        """
        SELECT payload->>'code' FROM email_outbox
        WHERE to_email = %s AND template = 'verification_code'
        ORDER BY created_at DESC LIMIT 1
        """,
        (EMAIL,),
    )
    row = cursor.fetchone()
    assert row is not None
    return row[0]


async def test_same_address_across_verification_login_and_recovery(service_client, pgsql):
    await _register(service_client)
    for email, expected in [(EMAIL, 204), (VARIANT, 204), (VARIANT, 429)]:
        response = await service_client.post(
            "/api/v0/auth/email/resend-code", json={"email": email},
        )
        assert response.status == expected

    verified = await service_client.post(
        "/api/v0/auth/email/verify", json={"email": VARIANT, "code": _latest_code(pgsql)},
    )
    assert verified.status == 204
    login = await service_client.post(
        "/api/v0/auth/token", json={"type": "password", "email": VARIANT, "password": PASSWORD},
    )
    assert login.status == 200
    requested = await service_client.post(
        "/api/v0/auth/password/reset/request", json={"email": VARIANT},
    )
    assert requested.status == 204
    confirmed = await service_client.post(
        "/api/v0/auth/password/reset/confirm",
        json={"email": VARIANT, "token": _latest_reset_token(pgsql, EMAIL),
              "new_password": "Orange light in June"},
    )
    assert confirmed.status == 204


@pytest.mark.parametrize("email", ["@", "a@b", "a@@b.net", "a b@c.net", "a\x00b@c.net",
                                   "x" * 243 + "@example.com"])
async def test_bad_address_rejected_before_attempt_or_delivery(service_client, pgsql, email):
    for path, body, error in [
        ("sign-up", {"username": "riverside", "password": PASSWORD}, "sign_up"),
        ("token", {"type": "password", "password": PASSWORD}, "auth.sign_in"),
        ("email/verify", {"code": "111111"}, "auth.verify_email"),
        ("email/resend-code", {}, "auth.resend_email_verification"),
        ("password/reset/request", {}, "auth.password_reset"),
        ("password/reset/confirm", {"token": "invalid", "new_password": PASSWORD},
         "auth.password_reset"),
    ]:
        response = await service_client.post(
            f"/api/v0/auth/{path}", json={**body, "email": email},
        )
        assert response.status == 400
        assert response.json()["code"] == error + ".validation_failed"
        assert "Set-Cookie" not in response.headers

    cursor = pgsql["auth"].cursor()
    cursor.execute("""
        SELECT (SELECT count(*) FROM email_verification_attempts),
               (SELECT count(*) FROM password_reset_attempts),
               (SELECT count(*) FROM email_outbox)
    """)
    assert cursor.fetchone() == (0, 0, 0)


async def test_resend_after_concurrent_confirmation_queues_no_code(
    service_client, pgsql, pgsql_local,
):
    from test_session_races import _race

    await _register(service_client)
    code = _latest_code(pgsql)
    verified, resent = await _race(
        pgsql_local, "riverside",
        lambda: service_client.post(
            "/api/v0/auth/email/verify", json={"email": EMAIL, "code": code},
        ),
        lambda: service_client.post("/api/v0/auth/email/resend-code", json={"email": EMAIL}),
        # Gate the challenge so verification already owns the account row.
        # Resend takes a foreign-key lock for its attempt before locking the
        # account. A gate on the account can block both writers directly.
        gate_sql="""SELECT id FROM email_verifications WHERE used_at IS NULL
                    AND user_id = (SELECT id FROM users WHERE username = %s)
                    FOR UPDATE""",
    )
    assert verified.status == resent.status == 204
    cursor = pgsql["auth"].cursor()
    cursor.execute("SELECT count(*) FROM email_outbox WHERE to_email = %s", (EMAIL,))
    assert cursor.fetchone() == (1,)
    cursor.execute("SELECT count(*) FROM email_verifications WHERE used_at IS NULL")
    assert cursor.fetchone() == (0,)


def test_signup_schema_matches_identifier_boundaries(service_source_dir):
    import yaml
    from openapi_schema_validator import OAS30WriteValidator

    spec = yaml.safe_load((service_source_dir / "openapi/auth-v0.yaml").read_text())
    validator = OAS30WriteValidator(spec).evolve(schema=spec["components"]["schemas"]["SignUpRequest"])
    registration = {"username": "riverside", "email": VARIANT, "password": PASSWORD,
                    "phone": "+1 (202) 555-0123"}
    assert validator.is_valid(registration)
    for field, value in [
        ("username", "_river"), ("username", "river_"), ("username", "x" * 33),
        ("phone", "12025550123"), ("phone", "+1234567"), ("phone", "+1234567890123456"),
        ("email", "a@@b.net"), ("email", "a@invalid"), ("email", "x" * 243 + "@example.com"),
    ]:
        assert not validator.is_valid({**registration, field: value}), field


async def _blocked_request(client, pgsql_local, path, body, lock, mutate):
    import asyncio
    from contextlib import closing

    import psycopg2
    from test_session_races import _wait_for_waiter

    with closing(psycopg2.connect(pgsql_local["auth"].get_uri(), connect_timeout=3)) as gate:
        cursor = gate.cursor()
        cursor.execute("SET LOCAL statement_timeout = '2s'")
        cursor.execute(lock, (EMAIL,))
        row_id = cursor.fetchone()[0]
        task = asyncio.create_task(client.post(f"/api/v0/auth/{path}", json=body))
        try:
            await asyncio.wait_for(_wait_for_waiter(cursor, gate.get_backend_pid(), task), 3)
            cursor.execute(mutate, (row_id,))
            gate.commit()
            return await asyncio.wait_for(task, 5)
        finally:
            if not task.done():
                task.cancel()
            await asyncio.gather(task, return_exceptions=True)


async def test_code_expiring_while_confirmation_waits_is_rejected(
    service_client, pgsql, pgsql_local,
):
    await _register(service_client)
    response = await _blocked_request(
        service_client, pgsql_local, "email/verify",
        {"email": EMAIL, "code": _latest_code(pgsql)},
        """SELECT id FROM email_verifications WHERE used_at IS NULL
           AND user_id = (SELECT id FROM users WHERE email = %s) FOR UPDATE""",
        "UPDATE email_verifications SET expires_at = clock_timestamp() WHERE id = %s",
    )
    assert response.status == 410
    assert response.json()["code"] == "auth.verify_email.code_expired"
    cursor = pgsql["auth"].cursor()
    cursor.execute("SELECT is_email_verified FROM users WHERE email = %s", (EMAIL,))
    assert cursor.fetchone() == (False,)


async def test_phone_login_requires_email_policy_and_keeps_phone_unverified(service_client, pgsql):
    phone = "+1 (202) 555-0123"
    account = await service_client.post(
        "/api/v0/auth/sign-up",
        json={"username": "riverside", "email": EMAIL, "password": PASSWORD, "phone": phone},
    )
    assert account.status == 201
    credentials = {"type": "password", "phone": phone, "password": PASSWORD}
    denied = await service_client.post("/api/v0/auth/token", json=credentials)
    assert denied.status == 403
    assert denied.json()["code"] == "auth.email_not_verified"
    verified = await service_client.post(
        "/api/v0/auth/email/verify", json={"email": EMAIL, "code": _latest_code(pgsql)},
    )
    assert verified.status == 204
    signed_in = await service_client.post("/api/v0/auth/token", json=credentials)
    assert signed_in.status == 200
    user = signed_in.json()["user"]
    assert user["phone"] == "+12025550123"
    assert user["is_phone_verified"] is False


async def test_sign_in_rechecks_email_status_before_creating_session(
    service_client, pgsql, pgsql_local,
):
    await _register(service_client)
    cursor = pgsql["auth"].cursor()
    cursor.execute("UPDATE users SET is_email_verified = true WHERE email = %s", (EMAIL,))
    response = await _blocked_request(
        service_client, pgsql_local, "token",
        {"type": "password", "password": PASSWORD, "email": EMAIL},
        "SELECT id FROM users WHERE email = %s FOR NO KEY UPDATE",
        "UPDATE users SET is_email_verified = false WHERE id = %s",
    )
    assert response.status == 403
    assert response.json()["code"] == "auth.email_not_verified"
    assert "Set-Cookie" not in response.headers
    cursor.execute("SELECT count(*) FROM sessions")
    assert cursor.fetchone() == (0,)
