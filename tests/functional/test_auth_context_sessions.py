import asyncio
import base64
from datetime import datetime, timedelta, timezone
import hmac
from http.cookies import SimpleCookie
import json
import re
import uuid

import pytest


AUTH_WINDOW_SECONDS = 30 * 24 * 60 * 60
ACCESS_TTL_SECONDS = 731  # auth_jwt_key_paths in conftest.py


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
    assert body["absolute_expires_at"] - body["authenticated_at"] == AUTH_WINDOW_SECONDS
    remaining = body["absolute_expires_at"] - claims["iat"]
    assert tokens["expires_in"] == claims["exp"] - claims["iat"]
    assert 0 < tokens["expires_in"] <= min(ACCESS_TTL_SECONDS, remaining)
    if remaining > ACCESS_TTL_SECONDS:
        assert tokens["expires_in"] == ACCESS_TTL_SECONDS
    else:
        assert remaining - tokens["expires_in"] <= 1

    _assert_refresh_cookie(response, remaining=remaining)


def _refresh_cookie_header(response):
    cookie = SimpleCookie(response.headers["Set-Cookie"])["refresh_token"]
    assert cookie.value
    return f"{cookie.key}={cookie.coded_value}"


def _assert_refresh_cookie(response, *, remaining=0):
    cookie = SimpleCookie(response.headers["Set-Cookie"])["refresh_token"]
    assert bool(cookie.value) == (remaining > 0)
    assert cookie["path"] == "/api/v0/auth/token"
    assert cookie["secure"] and cookie["httponly"]
    assert cookie["samesite"] == "Strict"
    if remaining:
        # JWT times are whole seconds. A cookie may round down its remaining TTL.
        assert max(1, remaining - 1) <= int(cookie["max-age"]) <= remaining
    else:
        assert cookie["max-age"] == "0"


async def _create_signed_in_user(service_client, pgsql):
    suffix = uuid.uuid4().hex[:12]
    username = f"session_user_{suffix}"
    email = f"session-{suffix}@example.com"
    password = "StrongerPass123!"

    sign_up_response = await service_client.post(
        "/api/v0/auth/sign-up",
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
        "/api/v0/auth/token",
        json={
            "type": "password",
            "username": username,
            "password": password,
        },
    )
    assert sign_in_response.status == 200
    _assert_token_response(sign_in_response)

    body = sign_in_response.json()
    return {
        "email": email,
        "username": username,
        "password": password,
        "access_token": body["tokens"]["access_token"],
        "session_id": body["session_id"],
        "refresh_cookie": _refresh_cookie_header(sign_in_response),
    }


async def _two_sessions(service_client, pgsql):
    account = await _create_signed_in_user(service_client, pgsql)
    other = await _sign_in_again(service_client, account)
    assert other.status == 200
    return account, other


async def test_protected_routes_reject_missing_and_invalid_tokens(service_client):
    change_password = {"current_password": "current", "new_password": "Maple harbor June!"}
    routes = [
        (service_client.get, "/api/v0/users/me", {}, False),
        (service_client.get, "/api/v0/users/me/sessions", {}, False),
        (service_client.delete, f"/api/v0/users/me/sessions/{uuid.uuid4()}", {}, False),
        (service_client.delete, "/api/v0/users/me/sessions", {}, False),
        (service_client.post, "/api/v0/auth/logout", {}, False),
        (service_client.post, "/api/v0/auth/token", {"json": {"type": "reauthentication", "password": "valid"}}, False),
        (service_client.post, "/api/v0/auth/password/change", {"json": change_password}, False),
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
                _assert_refresh_cookie(response)
            else:
                assert "Set-Cookie" not in response.headers


async def test_me_returns_current_user(service_client, pgsql):
    account = await _create_signed_in_user(service_client, pgsql)

    response = await service_client.get(
        "/api/v0/users/me",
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
        "/api/v0/users/me",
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
            f"/api/v0/users/me/sessions/{session_id}", headers=headers,
        )
        assert response.status == 404
        assert response.json()["code"] == "auth.session_not_found"

    assert (await service_client.get("/api/v0/users/me", headers=headers)).status == 200


async def test_sessions_list_and_revoke_current_session(service_client, pgsql):
    account = await _create_signed_in_user(service_client, pgsql)
    headers = {"Authorization": f"Bearer {account['access_token']}"}

    sessions_response = await service_client.get(
        "/api/v0/users/me/sessions",
        headers=headers,
    )
    assert sessions_response.status == 200

    sessions = sessions_response.json()["sessions"]
    current_session = next(
        session for session in sessions if session["id"] == account["session_id"]
    )
    assert current_session["current"] is True

    revoke_response = await service_client.delete(
        f"/api/v0/users/me/sessions/{account['session_id']}",
        headers=headers,
    )
    assert revoke_response.status == 204

    me_after_revoke_response = await service_client.get(
        "/api/v0/users/me",
        headers=headers,
    )
    assert me_after_revoke_response.status == 401


async def test_refresh_requires_refresh_cookie(service_client):
    response = await service_client.post("/api/v0/auth/token", json={"type": "refresh_token"})
    assert response.status == 400
    assert response.json()["code"] == "auth.invalid_refresh_token"
    assert "WWW-Authenticate" not in response.headers
    assert "Set-Cookie" not in response.headers


async def test_refresh_checks_fetch_metadata_and_body_before_rotation(service_client, pgsql):
    account = await _create_signed_in_user(service_client, pgsql)
    path = "/api/v0/auth/token"
    headers = {"Cookie": account["refresh_cookie"]}

    for site in ("cross-site", "same-site", "none"):
        rejected = await service_client.post(
            path,
            json={"type": "refresh_token"},
            headers={**headers, "Sec-Fetch-Site": site},
        )
        assert rejected.status == 403
        assert rejected.json()["code"] == "auth.cross_origin_request"
        assert "Set-Cookie" not in rejected.headers
        assert "Access-Control-Allow-Origin" not in rejected.headers

    unexpected_body = await service_client.post(
        path, headers=headers, json={"type": "refresh_token", "refresh_token": "ignored"},
    )
    assert unexpected_body.status == 400
    assert unexpected_body.json()["code"] == "auth.token.validation_failed"
    assert "Set-Cookie" not in unexpected_body.headers

    # These requests must leave the original cookie usable.
    refreshed = await service_client.post(
        path,
        json={"type": "refresh_token"},
        headers={**headers, "Sec-Fetch-Site": "same-origin"},
    )
    assert refreshed.status == 200
    _assert_token_response(refreshed)


async def test_refresh_rotates_session_and_detects_reuse(service_client, pgsql):
    account = await _create_signed_in_user(service_client, pgsql)

    refresh_response = await service_client.post(
        "/api/v0/auth/token", json={"type": "refresh_token"},
        headers={"Cookie": account["refresh_cookie"]},
    )
    assert refresh_response.status == 200

    refreshed = refresh_response.json()
    new_access_token = refreshed["tokens"]["access_token"]
    new_session_id = refreshed["session_id"]

    assert new_session_id != account["session_id"]
    _assert_token_response(refresh_response)

    old_access_response = await service_client.get(
        "/api/v0/users/me",
        headers={"Authorization": f"Bearer {account['access_token']}"},
    )
    assert old_access_response.status == 401
    assert old_access_response.headers["WWW-Authenticate"] == 'Bearer error="invalid_token"'

    new_access_response = await service_client.get(
        "/api/v0/users/me",
        headers={"Authorization": f"Bearer {new_access_token}"},
    )
    assert new_access_response.status == 200
    assert new_access_response.json()["session_id"] == new_session_id

    reuse_response = await service_client.post(
        "/api/v0/auth/token", json={"type": "refresh_token"},
        headers={"Cookie": account["refresh_cookie"]},
    )
    assert reuse_response.status == 400
    assert reuse_response.json()["code"] == "auth.invalid_refresh_token"

    new_access_after_reuse_response = await service_client.get(
        "/api/v0/users/me",
        headers={"Authorization": f"Bearer {new_access_token}"},
    )
    assert new_access_after_reuse_response.status == 401


async def test_logout_revokes_current_session_and_clears_refresh_cookie(service_client, pgsql):
    account = await _create_signed_in_user(service_client, pgsql)

    logout_response = await service_client.post(
        "/api/v0/auth/logout",
        headers={"Authorization": f"Bearer {account['access_token']}"},
    )
    assert logout_response.status == 204
    _assert_refresh_cookie(logout_response)

    me_after_logout_response = await service_client.get(
        "/api/v0/users/me",
        headers={"Authorization": f"Bearer {account['access_token']}"},
    )
    assert me_after_logout_response.status == 401

    refresh_after_logout_response = await service_client.post(
        "/api/v0/auth/token", json={"type": "refresh_token"},
        headers={"Cookie": account["refresh_cookie"]},
    )
    assert refresh_after_logout_response.status == 400


async def test_delete_sessions_revokes_all_user_sessions(service_client, pgsql):
    account = await _create_signed_in_user(service_client, pgsql)

    second_sign_in_response = await _sign_in_again(service_client, account)
    assert second_sign_in_response.status == 200
    second_access_token = second_sign_in_response.json()["tokens"]["access_token"]

    revoke_all_response = await service_client.delete(
        "/api/v0/users/me/sessions",
        headers={"Authorization": f"Bearer {account['access_token']}"},
    )
    assert revoke_all_response.status == 204
    _assert_refresh_cookie(revoke_all_response)

    first_me_response = await service_client.get(
        "/api/v0/users/me",
        headers={"Authorization": f"Bearer {account['access_token']}"},
    )
    assert first_me_response.status == 401

    second_me_response = await service_client.get(
        "/api/v0/users/me",
        headers={"Authorization": f"Bearer {second_access_token}"},
    )
    assert second_me_response.status == 401


async def test_change_password_checks_body_before_authenticating_a_present_token(
    service_client,
):
    path = "/api/v0/auth/password/change"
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


async def test_invalid_password_change_never_touches_session(service_client, pgsql):
    account = await _create_signed_in_user(service_client, pgsql)
    cursor = pgsql["auth"].cursor()
    cursor.execute(
        """UPDATE sessions SET last_used_at = NOW() - INTERVAL '10 minutes'
           WHERE id = %s RETURNING last_used_at""", (account["session_id"],),
    )
    before = cursor.fetchone()
    assert before is not None
    data = {"current_password": account["password"], "new_password": "NewStrongPass123!"}
    for invalid in [
        {"current_password": ""}, {"current_password": "🌊" * 257},
        {"new_password": ""}, {"new_password": "🌊" * 257},
        {"new_password": "Too short"}, {"new_password": "passwordpassword"},
    ]:
        missing = await service_client.post(
            "/api/v0/auth/password/change", json={**data, **invalid},
        )
        assert missing.status == 401
        assert missing.headers["WWW-Authenticate"] == "Bearer"
        assert "Set-Cookie" not in missing.headers
        for token in (account["access_token"], "invalid"):
            response = await service_client.post(
                "/api/v0/auth/password/change", json={**data, **invalid},
                headers={"Authorization": f"Bearer {token}"},
            )
            assert response.status == 400
            assert response.json()["code"] == "auth.change_password.validation_failed"
            assert "Set-Cookie" not in response.headers
    cursor.execute("SELECT last_used_at FROM sessions WHERE id = %s", (account["session_id"],))
    assert cursor.fetchone() == before
    assert (await _refresh(service_client, account["refresh_cookie"])).status == 200


async def test_change_password_revokes_sessions_and_accepts_new_password(service_client, pgsql):
    account = await _create_signed_in_user(service_client, pgsql)
    new_password = "NewStrongPass123!"

    response = await service_client.post(
        "/api/v0/auth/password/change",
        headers={"Authorization": f"Bearer {account['access_token']}"},
        json={
            "current_password": account["password"],
            "new_password": new_password,
        },
    )
    assert response.status == 204
    _assert_refresh_cookie(response)

    me_after_change_response = await service_client.get(
        "/api/v0/users/me",
        headers={"Authorization": f"Bearer {account['access_token']}"},
    )
    assert me_after_change_response.status == 401

    old_password_response = await service_client.post(
        "/api/v0/auth/token",
        json={
            "type": "password",
            "username": account["username"],
            "password": account["password"],
        },
    )
    assert old_password_response.status == 400
    assert "WWW-Authenticate" not in old_password_response.headers

    new_password_response = await service_client.post(
        "/api/v0/auth/token",
        json={
            "type": "password",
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
    return service_client.post("/api/v0/auth/token", json={"type": "refresh_token"}, headers={"Cookie": cookie})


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
        assert response.status == 400
        assert response.json()["code"] == "auth.invalid_refresh_token"

    wrong_kind = await service_client.get(
        "/api/v0/users/me", headers={"Authorization": f"Bearer {original}"},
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
    assert (await _refresh(service_client, cookie + "x")).status == 400
    rotated = await _refresh(service_client, cookie)
    assert rotated.status == 200
    replacement = SimpleCookie(rotated.headers["Set-Cookie"])["refresh_token"].value
    assert re.fullmatch(r"[A-Za-z0-9_-]{43}", replacement)
    assert (await _refresh(service_client, cookie)).status == 400
    _assert_family_revoked(pgsql, account["session_id"])


async def test_concurrent_refresh_allows_one_rotation_then_revokes_family(
    service_client, pgsql,
):
    account = await _create_signed_in_user(service_client, pgsql)
    responses = await asyncio.gather(
        _refresh(service_client, account["refresh_cookie"]),
        _refresh(service_client, account["refresh_cookie"]),
    )
    assert sorted(response.status for response in responses) == [200, 400]
    _assert_family_revoked(pgsql, account["session_id"])


async def test_replay_revokes_family_even_during_descendant_rotation(
    service_client, pgsql,
):
    account = await _create_signed_in_user(service_client, pgsql)
    first = await _refresh(service_client, account["refresh_cookie"])
    assert first.status == 200
    current_cookie = _refresh_cookie_header(first)

    replay, rotate = await asyncio.gather(
        _refresh(service_client, account["refresh_cookie"]),
        _refresh(service_client, current_cookie),
    )
    assert replay.status == 400
    assert rotate.status in (200, 400)
    _assert_family_revoked(pgsql, account["session_id"])


@pytest.mark.parametrize("mode", ["one", "all", "others"])
async def test_session_revocation_covers_concurrent_refresh(
    service_client, pgsql, mode,
):
    account, other = await _two_sessions(service_client, pgsql)
    headers = {"Authorization": f"Bearer {other.json()['tokens']['access_token']}"}
    path = "/api/v0/users/me/sessions"
    if mode == "one":
        path += f"/{account['session_id']}"
    if mode == "others":
        path += "/others"

    revoke, rotate = await asyncio.gather(
        service_client.delete(path, headers=headers),
        _refresh(service_client, account["refresh_cookie"]),
    )
    assert revoke.status == 204
    assert rotate.status in (200, 400)
    _assert_family_revoked(pgsql, account["session_id"])
    me = await service_client.get("/api/v0/users/me", headers=headers)
    assert me.status == (401 if mode == "all" else 200)


def _set_auth_window(pgsql, session_id, *, seconds_left):
    # Simulate a recently rotated session. Keep its refresh expiry in the
    # future so the absolute deadline must be enforced independently.
    now = datetime.now(timezone.utc).replace(microsecond=0)
    deadline = now + timedelta(seconds=seconds_left)
    cursor = pgsql["auth"].cursor()
    cursor.execute(
        """
        UPDATE sessions SET authenticated_at = %s, absolute_expires_at = %s
        WHERE id = %s::uuid
        """,
        (deadline - timedelta(seconds=AUTH_WINDOW_SECONDS), deadline, session_id),
    )
    assert cursor.rowcount == 1
    return int(deadline.timestamp())


def _reauthenticate(service_client, account, **fields):
    return service_client.post(
        "/api/v0/auth/token",
        headers={"Authorization": f"Bearer {account['access_token']}"},
        json={"type": "reauthentication", **fields},
    )


def _sign_in_again(service_client, account):
    return service_client.post(
        "/api/v0/auth/token",
        json={"type": "password", "username": account["username"], "password": account["password"]},
    )


async def test_refresh_preserves_absolute_deadline_and_caps_both_tokens(service_client, pgsql):
    account = await _create_signed_in_user(service_client, pgsql)
    deadline = _set_auth_window(pgsql, account["session_id"], seconds_left=120)
    cookie = account["refresh_cookie"]
    for _ in range(2):
        response = await _refresh(service_client, cookie)
        assert response.status == 200
        _assert_token_response(response)
        body = response.json()
        assert body["absolute_expires_at"] == deadline
        assert body["authenticated_at"] == deadline - AUTH_WINDOW_SECONDS
        cookie = _refresh_cookie_header(response)
        cursor = pgsql["auth"].cursor()
        cursor.execute(
            "SELECT expires_at, absolute_expires_at FROM sessions WHERE id = %s::uuid",
            (body["session_id"],),
        )
        expires_at, absolute_expires_at = cursor.fetchone()
        assert expires_at <= absolute_expires_at
        assert absolute_expires_at.timestamp() == deadline


async def test_expired_window_requires_sign_in_and_hides_session(service_client, pgsql):
    account = await _create_signed_in_user(service_client, pgsql)
    _set_auth_window(pgsql, account["session_id"], seconds_left=-1)
    headers = {"Authorization": f"Bearer {account['access_token']}"}
    assert (await service_client.get("/api/v0/users/me", headers=headers)).status == 401
    expired = await _reauthenticate(service_client, account, password=account["password"])
    assert expired.status == 401
    assert expired.json()["code"] == "auth.invalid_access_token"
    assert "Set-Cookie" not in expired.headers
    rejected = await _refresh(service_client, account["refresh_cookie"])
    assert rejected.status == 400
    assert rejected.json()["code"] == "auth.invalid_refresh_token"
    assert "Set-Cookie" not in rejected.headers

    login = await _sign_in_again(service_client, account)
    assert login.status == 200
    _assert_token_response(login)
    sessions = await service_client.get(
        "/api/v0/users/me/sessions",
        headers={"Authorization": f"Bearer {login.json()['tokens']['access_token']}"},
    )
    assert sessions.status == 200
    assert [s["id"] for s in sessions.json()["sessions"]] == [login.json()["session_id"]]


async def test_invalid_reauthentication_never_touches_session(service_client, pgsql):
    account = await _create_signed_in_user(service_client, pgsql)
    cursor = pgsql["auth"].cursor()
    cursor.execute(
        "UPDATE sessions SET last_used_at = NOW() - INTERVAL '10 minutes' WHERE id = %s",
        (account["session_id"],),
    )

    def session_state():
        cursor.execute(
            "SELECT last_used_at, expires_at, absolute_expires_at, token_family_id "
            "FROM sessions WHERE id = %s",
            (account["session_id"],),
        )
        return cursor.fetchone()

    before = session_state()
    for headers in ({}, {"Authorization": "Bearer invalid"},
                    {"Authorization": f"Bearer {account['access_token']}"}):
        for fields, code in (
            ({}, "auth.token.validation_failed"),
            ({"password": 42}, "auth.token.validation_failed"),
            ({"password": account["password"], "username": "other"}, "auth.token.validation_failed"),
            ({"password": ""}, "auth.sign_in.validation_failed"),
            ({"password": "🌊" * 257}, "auth.sign_in.validation_failed"),
            ({"password": "invalid\ninput"}, "auth.sign_in.validation_failed"),
        ):
            response = await service_client.post(
                "/api/v0/auth/token", json={"type": "reauthentication", **fields}, headers=headers,
            )
            assert response.status == 400
            assert response.json()["code"] == code
            assert "WWW-Authenticate" not in response.headers
            assert "Set-Cookie" not in response.headers

    assert session_state() == before
    cursor.execute("SELECT COUNT(*) FROM sign_in_attempts")
    assert cursor.fetchone() == (0,)
    assert (await _refresh(service_client, account["refresh_cookie"])).status == 200


async def test_reauthentication_shares_sign_in_limits_and_keeps_old_deadline(
    service_client, pgsql,
):
    account = await _create_signed_in_user(service_client, pgsql)
    deadline = _set_auth_window(pgsql, account["session_id"], seconds_left=120)
    for _ in range(2):
        failed = await _reauthenticate(service_client, account, password="wrong")
        assert failed.status == 400
        assert failed.json()["code"] == "auth.invalid_credentials"
        assert "WWW-Authenticate" not in failed.headers
        assert "Set-Cookie" not in failed.headers

    limited = await _reauthenticate(service_client, account, password=account["password"])
    assert limited.status == 429
    assert limited.json()["code"] == "auth.sign_in.too_many_attempts"
    assert "Set-Cookie" not in limited.headers
    assert (await _sign_in_again(service_client, account)).status == 429

    rotated = await _refresh(service_client, account["refresh_cookie"])
    assert rotated.status == 200
    assert rotated.json()["absolute_expires_at"] == deadline


async def test_reauthentication_rotates_only_the_current_device(service_client, pgsql):
    account, second = await _two_sessions(service_client, pgsql)
    other = second.json()
    _set_auth_window(pgsql, account["session_id"], seconds_left=120)
    other_deadline = _set_auth_window(pgsql, other["session_id"], seconds_left=300)

    before = int(datetime.now(timezone.utc).timestamp())
    renewed = await _reauthenticate(service_client, account, password=account["password"])
    assert renewed.status == 200
    _assert_token_response(renewed)
    body = renewed.json()
    after = int(datetime.now(timezone.utc).timestamp())
    assert before <= body["authenticated_at"] <= after
    assert body["session_id"] != account["session_id"]
    cookie = _refresh_cookie_header(renewed)
    assert cookie != account["refresh_cookie"]
    cursor = pgsql["auth"].cursor()
    cursor.execute(
        """
        SELECT parent.revoked_at IS NOT NULL, parent.device_id = child.device_id,
               parent.token_family_id = child.token_family_id
        FROM sessions parent JOIN sessions child ON child.id = parent.replaced_by_session_id
        WHERE parent.id = %s::uuid AND child.id = %s::uuid
        """,
        (account["session_id"], body["session_id"]),
    )
    assert cursor.fetchone() == (True, True, True)
    stale = await _reauthenticate(service_client, account, password=account["password"])
    assert stale.status == 401
    rotated = await _refresh(service_client, cookie)
    assert rotated.status == 200
    assert rotated.json()["absolute_expires_at"] == body["absolute_expires_at"]

    # Reuse of the original refresh cookie still revokes this family alone.
    assert (await _refresh(service_client, account["refresh_cookie"])).status == 400
    _assert_family_revoked(pgsql, account["session_id"])
    other_cookie = _refresh_cookie_header(second)
    other_rotation = await _refresh(service_client, other_cookie)
    assert other_rotation.status == 200
    assert other_rotation.json()["absolute_expires_at"] == other_deadline


async def test_concurrent_reauthentication_can_replace_a_session_only_once(service_client, pgsql):
    account = await _create_signed_in_user(service_client, pgsql)
    responses = await asyncio.gather(
        _reauthenticate(service_client, account, password=account["password"]),
        _reauthenticate(service_client, account, password=account["password"]),
    )
    assert sorted(response.status for response in responses) == [200, 401]
    winner = next(response for response in responses if response.status == 200)
    me = await service_client.get(
        "/api/v0/users/me",
        headers={"Authorization": f"Bearer {winner.json()['tokens']['access_token']}"},
    )
    assert me.status == 200


async def test_reauthentication_does_not_use_refresh_cookie_as_authorization(
    service_client, pgsql,
):
    account = await _create_signed_in_user(service_client, pgsql)
    response = await service_client.post(
        "/api/v0/auth/token",
        json={"type": "reauthentication", "password": account["password"]},
        headers={"Cookie": account["refresh_cookie"]},
    )
    assert response.status == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"
    assert "Set-Cookie" not in response.headers
    assert (await _refresh(service_client, account["refresh_cookie"])).status == 200


async def test_legacy_account_can_sign_in_by_phone(service_client, pgsql):
    account = await _create_signed_in_user(service_client, pgsql)
    phone = "+12025550129"
    pgsql["auth"].cursor().execute(
        "UPDATE users SET email = NULL, phone = %s WHERE username = %s",
        (phone, account["username"]),
    )
    for identifier in ({"phone": phone}, {"username": account["username"]}):
        response = await service_client.post(
            "/api/v0/auth/token",
            json={"type": "password", "password": account["password"], **identifier},
        )
        assert response.status == 200


async def test_cannot_revoke_another_users_session(service_client, pgsql):
    caller = await _create_signed_in_user(service_client, pgsql)
    target = await _create_signed_in_user(service_client, pgsql)
    response = await service_client.delete(
        f"/api/v0/users/me/sessions/{target['session_id']}",
        headers={"Authorization": f"Bearer {caller['access_token']}"},
    )
    assert response.status == 403
    assert "Set-Cookie" not in response.headers
    assert (await _refresh(service_client, target["refresh_cookie"])).status == 200


async def test_revoke_current_family_by_ancestor_clears_cookie(service_client, pgsql):
    current = await _create_signed_in_user(service_client, pgsql)
    rotation = await _refresh(service_client, current["refresh_cookie"])
    assert rotation.status == 200
    token = rotation.json()["tokens"]["access_token"]
    response = await service_client.delete(
        f"/api/v0/users/me/sessions/{current['session_id']}",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status == 204
    _assert_refresh_cookie(response)


async def test_cutover_revokes_existing_sessions_and_retains_records(
    service_client, pgsql, service_source_dir,
):
    account = await _create_signed_in_user(service_client, pgsql)
    cursor = pgsql["auth"].cursor()
    migration = service_source_dir / "migrations/0015_revoke_sessions_for_auth_api_v0.up.sql"
    cursor.execute(migration.read_text())
    cursor.execute("SELECT revoked_at FROM sessions WHERE id = %s", (account["session_id"],))
    assert cursor.fetchone()[0] is not None
    response = await service_client.get(
        "/api/v0/users/me", headers={"Authorization": f"Bearer {account['access_token']}"},
    )
    assert response.status == 401
    assert (await _refresh(service_client, account["refresh_cookie"])).status == 400
    assert (await _sign_in_again(service_client, account)).status == 200


async def test_long_family_lists_only_public_current_session_and_detects_replay(
    service_client, pgsql,
):
    owner = await _create_signed_in_user(service_client, pgsql)
    original = cookie = owner["refresh_cookie"]
    for _ in range(12):
        rotated = await _refresh(service_client, cookie)
        assert rotated.status == 200
        cookie = _refresh_cookie_header(rotated)
    token = rotated.json()["tokens"]["access_token"]
    response = await service_client.get(
        "/api/v0/users/me/sessions", headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status == 200
    current, = response.json()["sessions"]
    assert current["current"]
    assert current["id"] == rotated.json()["session_id"]
    assert set(current) == {"id", "device_id", "ip", "user_agent", "created_at",
                            "last_used_at", "expires_at", "current"}
    assert (await _refresh(service_client, original)).status == 400
    assert (await _refresh(service_client, cookie)).status == 400
