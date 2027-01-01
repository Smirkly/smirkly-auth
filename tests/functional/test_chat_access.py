import base64
import json
import subprocess
import time

import pytest

from test_auth_context_sessions import (
    _reauthenticate,
    _refresh,
    _refresh_cookie_header,
    _two_sessions,
)
from test_password_reset import _latest_reset_token


ACCESS = "/internal/v1/chat/access"
SESSIONS = "/api/v0/users/me/sessions"


def _bearer(token):
    return {"Authorization": f"Bearer {token}"}


async def _check(monitor_client, token, status):
    response = await monitor_client.post(ACCESS, headers=_bearer(token))
    assert response.status == status
    assert response.content == b""
    assert response.headers["Cache-Control"] == "no-store"
    assert "Set-Cookie" not in response.headers


async def test_chat_follows_rotation_until_family_revocation(service_client, monitor_client, pgsql):
    account, other = await _two_sessions(service_client, pgsql)
    original = account["access_token"]
    independent = other.json()["tokens"]["access_token"]
    await _check(monitor_client, original, 204)

    tokens = [original]
    cookie = account["refresh_cookie"]
    for _ in range(2):
        rotated = await _refresh(service_client, cookie)
        assert rotated.status == 200
        tokens.append(rotated.json()["tokens"]["access_token"])
        cookie = _refresh_cookie_header(rotated)
    for token in tokens:
        await _check(monitor_client, token, 204)
    assert (await service_client.get("/api/v0/users/me", headers=_bearer(original))).status == 401

    revoked = await service_client.delete(
        f"{SESSIONS}/{account['session_id']}", headers=_bearer(independent),
    )
    assert revoked.status == 204
    for token in tokens:
        await _check(monitor_client, token, 401)
    await _check(monitor_client, independent, 204)


async def test_chat_checks_account_and_both_session_deadlines(service_client, monitor_client, pgsql):
    account, other = await _two_sessions(service_client, pgsql)
    active = other.json()["tokens"]["access_token"]
    cursor = pgsql["auth"].cursor()
    for column in ("expires_at", "absolute_expires_at"):
        cursor.execute(
            f"UPDATE sessions SET {column} = now() WHERE id = %s",
            (account["session_id"],),
        )
        await _check(monitor_client, account["access_token"], 401)
        await _check(monitor_client, active, 204)
        cursor.execute(
            f"UPDATE sessions SET {column} = now() + interval '1 day' WHERE id = %s",
            (account["session_id"],),
        )
    cursor.execute("UPDATE users SET deleted_at = now() WHERE username = %s", (account["username"],))
    await _check(monitor_client, active, 401)


async def test_chat_access_is_private_and_requires_only_a_bearer(
    service_client, monitor_client, pgsql,
):
    assert (await service_client.post(ACCESS)).status == 404
    assert (await monitor_client.get("/service/inspect-requests")).status == 404
    assert (await monitor_client.post(ACCESS)).status == 401
    await _check(monitor_client, "invalid", 401)

    account, _ = await _two_sessions(service_client, pgsql)
    headers = _bearer(account["access_token"])
    for path, data in [(ACCESS + "?extra=1", b""), (ACCESS, b"{}")]:
        response = await monitor_client.post(path, headers=headers, data=data)
        assert response.status == 400
        assert response.content == b""

    cursor = pgsql["auth"].cursor()
    cursor.execute(
        "UPDATE sessions SET last_used_at = now() - interval '1 hour' "
        "WHERE id = %s RETURNING last_used_at",
        (account["session_id"],),
    )
    before = cursor.fetchone()[0]
    await _check(monitor_client, account["access_token"], 204)
    cursor.execute("SELECT last_used_at FROM sessions WHERE id = %s", (account["session_id"],))
    assert cursor.fetchone()[0] == before


async def test_chat_checks_jwt_expiry_even_if_session_is_live(
    service_client, monitor_client, pgsql, service_source_dir,
):
    account, _ = await _two_sessions(service_client, pgsql)
    header, payload, _ = account["access_token"].split(".")
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    key = service_source_dir / "third_party/cpp-jwt/examples/rsa_256/jwtRS256.key"

    def encode(raw):
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    for expiry in (None, int(time.time())):
        if expiry is None:
            del claims["exp"]
        else:
            claims["exp"] = expiry
        data = header + "." + encode(json.dumps(claims).encode())
        signature = subprocess.check_output(
            ["openssl", "dgst", "-sha256", "-sign", str(key)], input=data.encode(), timeout=5,
        )
        token = data + "." + encode(signature)
        await _check(monitor_client, token, 401)
        assert (await service_client.get("/api/v0/users/me", headers=_bearer(token))).status == 401
    await _check(monitor_client, account["access_token"], 204)


@pytest.mark.parametrize("operation", ["logout", "reuse", "others", "all", "change", "reset"])
async def test_chat_revocation_scope_after_reauthentication(
    service_client, monitor_client, pgsql, operation,
):
    account, other = await _two_sessions(service_client, pgsql)
    original = account["access_token"]
    independent = other.json()["tokens"]["access_token"]
    renewed = await _reauthenticate(service_client, account, password=account["password"])
    assert renewed.status == 200
    current = renewed.json()["tokens"]["access_token"]
    for token in (original, current, independent):
        await _check(monitor_client, token, 204)

    if operation == "reuse":
        response = await _refresh(service_client, account["refresh_cookie"])
        assert response.status == 400
    elif operation == "logout":
        response = await service_client.post("/api/v0/auth/logout", headers=_bearer(current))
        assert response.status == 204
    elif operation in ("others", "all"):
        path = SESSIONS + "/others" if operation == "others" else SESSIONS
        response = await service_client.delete(path, headers=_bearer(independent))
        assert response.status == 204
    elif operation == "change":
        response = await service_client.post(
            "/api/v0/auth/password/change", headers=_bearer(current),
            json={"current_password": account["password"], "new_password": "NewStrongPass123!"},
        )
        assert response.status == 204
    else:
        email = account["email"]
        requested = await service_client.post(
            "/api/v0/auth/password/reset/request", json={"email": email},
        )
        assert requested.status == 204
        response = await service_client.post(
            "/api/v0/auth/password/reset/confirm",
            json={
                "email": email, "token": _latest_reset_token(pgsql, email),
                "new_password": "NewStrongPass123!",
            },
        )
        assert response.status == 204

    await _check(monitor_client, original, 401)
    await _check(monitor_client, current, 401)
    await _check(monitor_client, independent, 401 if operation in ("all", "change", "reset") else 204)


async def test_chat_reports_unavailable_then_recovers(service_client, monitor_client, pgsql):
    account, _ = await _two_sessions(service_client, pgsql)
    cursor = pgsql["auth"].cursor()
    cursor.execute("ALTER TABLE sessions RENAME COLUMN replaced_by_session_id TO unavailable")
    try:
        await _check(monitor_client, account["access_token"], 503)
        await _check(monitor_client, "invalid", 401)
    finally:
        cursor.execute("ALTER TABLE sessions RENAME COLUMN unavailable TO replaced_by_session_id")
    await _check(monitor_client, account["access_token"], 204)
