# Start via `make test-debug` or `make test-release`


from contextlib import closing
import uuid

import psycopg2


async def test_sign_up_basic(service_client):
    payload = {
        "username": "dima_test",
        "email": "dima@example.com",
        "password": "StrongerPass123!",
    }

    response = await service_client.post(
        '/api/v0/auth/sign-up',
        json=payload,
    )

    assert response.status == 201

    body = response.json()
    assert body["user"]["username"] == "dima_test"
    assert body["user"]["email"] == "dima@example.com"
    assert body["user"]["is_email_verified"] is False
    assert body["user"]["is_phone_verified"] is False


async def test_sign_up_requires_email(service_client):
    response = await service_client.post(
        "/api/v0/auth/sign-up",
        json={
            "username": "phone_user",
            "phone": "+1 (202) 555-0123",
            "password": "StrongerPass123!",
        },
    )

    assert response.status == 400
    assert response.json()["code"] == "sign_up.validation_failed"


async def test_sign_up_code_is_hmac_hashed_and_verifies(service_client, pgsql):
    suffix = uuid.uuid4().hex[:12]
    email = f"verify-{suffix}@example.com"

    sign_up_response = await service_client.post(
        "/api/v0/auth/sign-up",
        json={
            "username": f"verify_{suffix}",
            "email": email,
            "password": "StrongerPass123!",
        },
    )
    assert sign_up_response.status == 201
    user_id = sign_up_response.json()["user"]["id"]

    cursor = pgsql["auth"].cursor()
    cursor.execute(
        """
        SELECT payload->>'code'
        FROM email_outbox
        WHERE to_email = %s AND template = 'verification_code'
        ORDER BY created_at DESC
        LIMIT 1
        """,
        (email,),
    )
    code_row = cursor.fetchone()
    assert code_row is not None
    code = code_row[0]

    cursor.execute(
        """
        SELECT code_hash
        FROM email_verifications
        WHERE user_id = %s::uuid AND used_at IS NULL
        """,
        (user_id,),
    )
    hash_row = cursor.fetchone()
    assert hash_row is not None
    assert hash_row[0].startswith("hmac-sha256:v1:")

    verify_response = await service_client.post(
        "/api/v0/auth/email/verify",
        json={"email": email, "code": code},
    )
    assert verify_response.status == 204

    repeated = await service_client.post(
        "/api/v0/auth/email/verify",
        json={"email": email, "code": code},
    )
    assert repeated.status == 204
    assert repeated.content == b""

    cursor.execute(
        "SELECT is_email_verified FROM users WHERE id = %s::uuid",
        (user_id,),
    )
    assert cursor.fetchone() == (True,)


async def test_sign_up_duplicate_email_conflict(service_client):
    payload = {
        "username": "duplicate_email_one",
        "email": "duplicate@example.com",
        "password": "StrongerPass123!",
    }

    first_response = await service_client.post(
        '/api/v0/auth/sign-up',
        json=payload,
    )
    assert first_response.status == 201

    second_response = await service_client.post(
        '/api/v0/auth/sign-up',
        json={
            "username": "duplicate_email_two",
            "email": "DUPLICATE@example.com",
            "password": "StrongerPass123!",
        },
    )

    assert second_response.status == 409
    assert second_response.json()["code"] == "sign_up.email_taken"


async def test_failed_outbox_insert_allows_retrying_the_same_registration(
    service_client, pgsql, pgsql_local,
):
    payload = {
        "username": "retry_signup",
        "email": "retry-signup@example.com",
        "password": "Maple harbor June!",
    }
    # Force the final enqueue to fail in the service's own transaction.
    with closing(psycopg2.connect(pgsql_local["auth"].get_uri())) as db:
        db.autocommit = True
        with db.cursor() as cursor:
            cursor.execute("SET statement_timeout = '2s'")
            cursor.execute(
                "ALTER TABLE email_outbox ADD CONSTRAINT reject_test_signup "
                "CHECK (to_email <> %s) NOT VALID", (payload["email"],),
            )
            try:
                failed = await service_client.post("/api/v0/auth/sign-up", json=payload)
                assert failed.status == 500
            finally:
                cursor.execute("ALTER TABLE email_outbox DROP CONSTRAINT reject_test_signup")

    retried = await service_client.post("/api/v0/auth/sign-up", json=payload)
    assert retried.status == 201
