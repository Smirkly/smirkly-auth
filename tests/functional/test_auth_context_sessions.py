import asyncio
import base64
from datetime import datetime, timedelta, timezone
import hmac
from http.cookies import SimpleCookie
import json
import re
import uuid

import pytest


REFRESH_COOKIE_MAX_AGE_SECONDS = 2592000


def _assert_token_response(response):
    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["Pragma"] == "no-cache"
    assert "WWW-Authenticate" not in response.headers

    body = response.json()
    assert "refresh_token" not in body
    tokens = body["tokens"]
    assert set(tokens) == {"access_token", "token_type", "expires_in"}
    assert tokens["token_type"] == "Bearer"
    payload = tokens["access_token"].split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    assert tokens["expires_in"] == claims["exp"] - claims["iat"] == 731


def _assert_refresh_cookie(response, *, cleared=False):
    cookie = SimpleCookie(response.headers["Set-Cookie"])["refresh_token"]
    assert bool(cookie.value) == (not cleared)
    assert cookie["path"] == "/auth/v0/refresh"
    assert cookie["secure"] and cookie["httponly"]
    assert cookie["samesite"] == "Strict"
    assert cookie["max-age"] == str(0 if cleared else REFRESH_COOKIE_MAX_AGE_SECONDS)


async def _create_signed_in_user(service_client, pgsql):
    suffix = uuid.uuid4().hex[:12]
    username = f"session_user_{suffix}"
    email = f"session-{suffix}@example.com"
    password = "StrongerPass123!"

    sign_up_response = await service_client.post(
        "/auth/v0/sign-up",
        json={
            "username": username,
            "email": email,
            "password": password,
        },
    )
    assert sign_up_response.status == 201

    cursor = pgsql["auth"].cursor()
    cursor.execute(
        "UPDATE users SET is_email_verified = TRUE WHERE username = %s",
        (username,),
    )

    sign_in_response = await service_client.post(
        "/auth/v0/sign-in",
        json={
            "username": username,
            "password": password,
        },
    )
    assert sign_in_response.status == 200
    _assert_refresh_cookie(sign_in_response)
    _assert_token_response(sign_in_response)

    body = sign_in_response.json()
    return {
        "username": username,
        "password": password,
        "access_token": body["tokens"]["access_token"],
        "session_id": body["session_id"],
        "refresh_cookie": sign_in_response.headers["Set-Cookie"].split(";", 1)[0],
    }


async def test_protected_routes_reject_missing_and_invalid_tokens(service_client):
    change_password = {"current_password": "current", "new_password": "new"}
    routes = [
        (service_client.get, "/auth/v0/me", {}, False),
        (service_client.get, "/auth/v0/sessions", {}, False),
        (service_client.delete, f"/auth/v0/sessions/{uuid.uuid4()}", {}, False),
        (service_client.delete, "/auth/v0/sessions", {}, True),
        (service_client.post, "/auth/v0/logout", {}, True),
        (service_client.post, "/auth/v0/change-password", {"json": change_password}, False),
    ]
    for send, path, kwargs, clear_cookie in routes:
        for headers, code in [
            ({}, "auth.missing_access_token"),
            ({"Authorization": "Basic abc"}, "auth.missing_access_token"),
            ({"Authorization": "Bearer"}, "auth.missing_access_token"),
            ({"Authorization": "Bearer invalid"}, "auth.invalid_access_token"),
        ]:
            response = await send(path, headers=headers, **kwargs)
            assert response.status == 401
            assert response.json()["code"] == code
            challenge = response.headers["WWW-Authenticate"]
            if code == "auth.missing_access_token":
                assert challenge == "Bearer"
            else:
                assert challenge == 'Bearer error="invalid_token"'
            if clear_cookie:
                _assert_refresh_cookie(response, cleared=True)
            else:
                assert "Set-Cookie" not in response.headers


async def test_me_returns_current_user(service_client, pgsql):
    account = await _create_signed_in_user(service_client, pgsql)

    response = await service_client.get(
        "/auth/v0/me",
        headers={"Authorization": f"bEaReR   {account['access_token']}"},
    )

    assert response.status == 200
    body = response.json()
    assert body["user"]["username"] == account["username"]
    assert body["session_id"] == account["session_id"]


async def test_authenticated_request_updates_stale_session_last_used(
    service_client,
    pgsql,
):
    account = await _create_signed_in_user(service_client, pgsql)
    cursor = pgsql["auth"].cursor()
    stale_last_used = datetime.now(timezone.utc) - timedelta(minutes=10)

    cursor.execute(
        "UPDATE sessions SET last_used_at = %s WHERE id = %s::uuid",
        (stale_last_used, account["session_id"]),
    )
    cursor.execute(
        "SELECT last_used_at FROM sessions WHERE id = %s::uuid",
        (account["session_id"],),
    )
    before_request = cursor.fetchone()[0]

    response = await service_client.get(
        "/auth/v0/me",
        headers={"Authorization": f"Bearer {account['access_token']}"},
    )
    assert response.status == 200

    cursor.execute(
        "SELECT last_used_at FROM sessions WHERE id = %s::uuid",
        (account["session_id"],),
    )
    after_request = cursor.fetchone()[0]

    assert after_request > before_request


async def test_revoke_missing_session_returns_not_found(service_client, pgsql):
    account = await _create_signed_in_user(service_client, pgsql)
    headers = {"Authorization": f"Bearer {account['access_token']}"}

    for session_id in ("not-a-uuid", str(uuid.uuid4())):
        response = await service_client.delete(
            f"/auth/v0/sessions/{session_id}", headers=headers,
        )
        assert response.status == 404
        assert response.json()["code"] == "auth.session_not_found"

    assert (await service_client.get("/auth/v0/me", headers=headers)).status == 200


async def test_sessions_list_and_revoke_current_session(service_client, pgsql):
    account = await _create_signed_in_user(service_client, pgsql)
    headers = {"Authorization": f"Bearer {account['access_token']}"}

    sessions_response = await service_client.get(
        "/auth/v0/sessions",
        headers=headers,
    )
    assert sessions_response.status == 200

    sessions = sessions_response.json()["sessions"]
    current_session = next(
        session for session in sessions if session["id"] == account["session_id"]
    )
    assert current_session["current"] is True

    revoke_response = await service_client.delete(
        f"/auth/v0/sessions/{account['session_id']}",
        headers=headers,
    )
    assert revoke_response.status == 204

    me_after_revoke_response = await service_client.get(
        "/auth/v0/me",
        headers=headers,
    )
    assert me_after_revoke_response.status == 401


async def test_refresh_requires_refresh_cookie(service_client):
    response = await service_client.post("/auth/v0/refresh")
    assert response.status == 401
    assert response.json()["code"] == "auth.invalid_refresh_token"
    assert "WWW-Authenticate" not in response.headers
    assert "Set-Cookie" not in response.headers


async def test_refresh_checks_fetch_metadata_and_body_before_rotation(service_client, pgsql):
    account = await _create_signed_in_user(service_client, pgsql)
    path = "/auth/v0/refresh"
    headers = {"Cookie": account["refresh_cookie"]}

    for site in ("cross-site", "same-site", "none"):
        rejected = await service_client.post(
            path,
            headers={**headers, "Sec-Fetch-Site": site},
        )
        assert rejected.status == 403
        assert rejected.json()["code"] == "auth.cross_origin_request"
        assert "Set-Cookie" not in rejected.headers
        assert "Access-Control-Allow-Origin" not in rejected.headers

    unexpected_body = await service_client.post(
        path, headers=headers, json={"refresh_token": "ignored"},
    )
    assert unexpected_body.status == 400
    assert unexpected_body.json()["code"] == "auth.refresh.unexpected_body"
    assert "Set-Cookie" not in unexpected_body.headers

    # These requests must leave the original cookie usable.
    refreshed = await service_client.post(
        path,
        headers={**headers, "Sec-Fetch-Site": "same-origin"},
    )
    assert refreshed.status == 200
    _assert_token_response(refreshed)
    _assert_refresh_cookie(refreshed)


async def test_refresh_rotates_session_and_detects_reuse(service_client, pgsql):
    account = await _create_signed_in_user(service_client, pgsql)

    refresh_response = await service_client.post(
        "/auth/v0/refresh",
        headers={"Cookie": account["refresh_cookie"]},
    )
    assert refresh_response.status == 200

    refreshed = refresh_response.json()
    new_access_token = refreshed["tokens"]["access_token"]
    new_session_id = refreshed["session_id"]

    assert new_session_id != account["session_id"]
    _assert_refresh_cookie(refresh_response)
    _assert_token_response(refresh_response)

    old_access_response = await service_client.get(
        "/auth/v0/me",
        headers={"Authorization": f"Bearer {account['access_token']}"},
    )
    assert old_access_response.status == 401
    assert old_access_response.headers["WWW-Authenticate"] == 'Bearer error="invalid_token"'

    new_access_response = await service_client.get(
        "/auth/v0/me",
        headers={"Authorization": f"Bearer {new_access_token}"},
    )
    assert new_access_response.status == 200
    assert new_access_response.json()["session_id"] == new_session_id

    reuse_response = await service_client.post(
        "/auth/v0/refresh",
        headers={"Cookie": account["refresh_cookie"]},
    )
    assert reuse_response.status == 401
    assert reuse_response.json()["code"] == "auth.invalid_refresh_token"

    new_access_after_reuse_response = await service_client.get(
        "/auth/v0/me",
        headers={"Authorization": f"Bearer {new_access_token}"},
    )
    assert new_access_after_reuse_response.status == 401


async def test_logout_revokes_current_session_and_clears_refresh_cookie(service_client, pgsql):
    account = await _create_signed_in_user(service_client, pgsql)

    logout_response = await service_client.post(
        "/auth/v0/logout",
        headers={"Authorization": f"Bearer {account['access_token']}"},
    )
    assert logout_response.status == 204
    _assert_refresh_cookie(logout_response, cleared=True)

    me_after_logout_response = await service_client.get(
        "/auth/v0/me",
        headers={"Authorization": f"Bearer {account['access_token']}"},
    )
    assert me_after_logout_response.status == 401

    refresh_after_logout_response = await service_client.post(
        "/auth/v0/refresh",
        headers={"Cookie": account["refresh_cookie"]},
    )
    assert refresh_after_logout_response.status == 401


async def test_delete_sessions_revokes_all_user_sessions(service_client, pgsql):
    account = await _create_signed_in_user(service_client, pgsql)

    second_sign_in_response = await service_client.post(
        "/auth/v0/sign-in",
        json={
            "username": account["username"],
            "password": account["password"],
        },
    )
    assert second_sign_in_response.status == 200
    second_access_token = second_sign_in_response.json()["tokens"]["access_token"]

    revoke_all_response = await service_client.delete(
        "/auth/v0/sessions",
        headers={"Authorization": f"Bearer {account['access_token']}"},
    )
    assert revoke_all_response.status == 204
    _assert_refresh_cookie(revoke_all_response, cleared=True)

    first_me_response = await service_client.get(
        "/auth/v0/me",
        headers={"Authorization": f"Bearer {account['access_token']}"},
    )
    assert first_me_response.status == 401

    second_me_response = await service_client.get(
        "/auth/v0/me",
        headers={"Authorization": f"Bearer {second_access_token}"},
    )
    assert second_me_response.status == 401


async def test_change_password_checks_body_before_authenticating_a_present_token(
    service_client,
):
    path = "/auth/v0/change-password"
    missing = await service_client.post(path, json={})
    assert missing.status == 401
    assert missing.json()["code"] == "auth.missing_access_token"

    for payload in [
        ["wrong shape"],
        {"current_password": 42, "new_password": "new"},
        {"current_password": "current", "new_password": False},
    ]:
        response = await service_client.post(
            path,
            headers={"Authorization": "Bearer invalid"},
            json=payload,
        )
        assert response.status == 400
        assert response.json()["code"] == "auth.change_password.validation_failed"
        assert "Set-Cookie" not in response.headers


async def test_change_password_revokes_sessions_and_accepts_new_password(service_client, pgsql):
    account = await _create_signed_in_user(service_client, pgsql)
    new_password = "NewStrongPass123!"

    response = await service_client.post(
        "/auth/v0/change-password",
        headers={"Authorization": f"Bearer {account['access_token']}"},
        json={
            "current_password": account["password"],
            "new_password": new_password,
        },
    )
    assert response.status == 204
    _assert_refresh_cookie(response, cleared=True)

    me_after_change_response = await service_client.get(
        "/auth/v0/me",
        headers={"Authorization": f"Bearer {account['access_token']}"},
    )
    assert me_after_change_response.status == 401

    old_password_response = await service_client.post(
        "/auth/v0/sign-in",
        json={
            "username": account["username"],
            "password": account["password"],
        },
    )
    assert old_password_response.status == 401
    assert "WWW-Authenticate" not in old_password_response.headers

    new_password_response = await service_client.post(
        "/auth/v0/sign-in",
        json={
            "username": account["username"],
            "password": new_password,
        },
    )
    assert new_password_response.status == 200


def _refresh_hmac(service_secdist_path, token):
    auth = json.loads(service_secdist_path.read_text())["auth"]
    pepper = auth["refresh_token_pepper"].encode()
    return "hmac-sha256:v1:" + hmac.new(pepper, token.encode(), "sha256").hexdigest()


def _refresh(service_client, cookie):
    return service_client.post("/auth/v0/refresh", headers={"Cookie": cookie})


def _assert_family_revoked(pgsql, session_id):
    cursor = pgsql["auth"].cursor()
    cursor.execute(
        """
        SELECT COUNT(*), COUNT(revoked_at)
        FROM sessions
        WHERE token_family_id = (
            SELECT token_family_id FROM sessions WHERE id = %s::uuid
        )
        """,
        (session_id,),
    )
    total, revoked = cursor.fetchone()
    assert total == revoked and total > 0


async def test_refresh_issues_opaque_cookies_and_persists_only_hmac(
    service_client, pgsql, service_secdist_path,
):
    account = await _create_signed_in_user(service_client, pgsql)
    original = account["refresh_cookie"].split("=", 1)[1]
    assert re.fullmatch(r"[A-Za-z0-9_-]{43}", original)

    for value in (account["access_token"], original + "x"):
        response = await _refresh(service_client, f"refresh_token={value}")
        assert response.status == 401
        assert response.json()["code"] == "auth.invalid_refresh_token"

    wrong_kind = await service_client.get(
        "/auth/v0/me", headers={"Authorization": f"Bearer {original}"},
    )
    assert wrong_kind.status == 401

    response = await _refresh(service_client, account["refresh_cookie"])
    assert response.status == 200
    replacement = SimpleCookie(response.headers["Set-Cookie"])["refresh_token"].value
    assert re.fullmatch(r"[A-Za-z0-9_-]{43}", replacement)
    assert replacement != original
    assert replacement not in json.dumps(response.json())

    cursor = pgsql["auth"].cursor()
    for session_id, value in (
        (account["session_id"], original),
        (response.json()["session_id"], replacement),
    ):
        cursor.execute(
            "SELECT refresh_token_hash FROM sessions WHERE id = %s::uuid",
            (session_id,),
        )
        assert cursor.fetchone()[0] == _refresh_hmac(service_secdist_path, value)


async def test_refresh_upgrades_a_legacy_cookie_by_exact_hmac(
    service_client, pgsql, service_secdist_path,
):
    account = await _create_signed_in_user(service_client, pgsql)
    # Model the previous issuer's three-part cookie. The stored HMAC is the
    # credential lookup key regardless of the embedded claims or signing key.
    legacy = f"eyJhbGciOiJSUzI1NiJ9.eyJ0eXBlIjoicmVmcmVzaCJ9.{uuid.uuid4().hex}"
    cursor = pgsql["auth"].cursor()
    cursor.execute(
        "UPDATE sessions SET refresh_token_hash = %s WHERE id = %s::uuid",
        (_refresh_hmac(service_secdist_path, legacy), account["session_id"]),
    )

    cookie = f"refresh_token={legacy}"
    assert (await _refresh(service_client, cookie + "x")).status == 401
    rotated = await _refresh(service_client, cookie)
    assert rotated.status == 200
    replacement = SimpleCookie(rotated.headers["Set-Cookie"])["refresh_token"].value
    assert re.fullmatch(r"[A-Za-z0-9_-]{43}", replacement)
    assert (await _refresh(service_client, cookie)).status == 401
    _assert_family_revoked(pgsql, account["session_id"])


async def test_concurrent_refresh_allows_one_rotation_then_revokes_family(
    service_client, pgsql,
):
    account = await _create_signed_in_user(service_client, pgsql)
    responses = await asyncio.gather(
        _refresh(service_client, account["refresh_cookie"]),
        _refresh(service_client, account["refresh_cookie"]),
    )
    assert sorted(response.status for response in responses) == [200, 401]
    _assert_family_revoked(pgsql, account["session_id"])


async def test_replay_revokes_family_even_during_descendant_rotation(
    service_client, pgsql,
):
    account = await _create_signed_in_user(service_client, pgsql)
    first = await _refresh(service_client, account["refresh_cookie"])
    assert first.status == 200
    current_cookie = first.headers["Set-Cookie"].split(";", 1)[0]

    replay, rotate = await asyncio.gather(
        _refresh(service_client, account["refresh_cookie"]),
        _refresh(service_client, current_cookie),
    )
    assert replay.status == 401
    assert rotate.status in (200, 401)
    _assert_family_revoked(pgsql, account["session_id"])


@pytest.mark.parametrize("all_sessions", [False, True])
async def test_session_revocation_covers_concurrent_refresh(
    service_client, pgsql, all_sessions,
):
    account = await _create_signed_in_user(service_client, pgsql)
    other = await service_client.post(
        "/auth/v0/sign-in",
        json={"username": account["username"], "password": account["password"]},
    )
    assert other.status == 200
    headers = {"Authorization": f"Bearer {other.json()['tokens']['access_token']}"}
    path = "/auth/v0/sessions"
    if not all_sessions:
        path += f"/{account['session_id']}"

    revoke, rotate = await asyncio.gather(
        service_client.delete(path, headers=headers),
        _refresh(service_client, account["refresh_cookie"]),
    )
    assert revoke.status == 204
    assert rotate.status in (200, 401)
    _assert_family_revoked(pgsql, account["session_id"])
    me = await service_client.get("/auth/v0/me", headers=headers)
    assert me.status == (401 if all_sessions else 200)
