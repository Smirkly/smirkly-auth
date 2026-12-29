import asyncio
from contextlib import closing

import psycopg2
import pytest

from test_auth_context_sessions import (
    _create_signed_in_user, _refresh, _refresh_cookie_header, _sign_in_again, _two_sessions,
)
from test_password_reset import _latest_reset_token


async def _wait_for_waiter(cursor, blocker, task):
    while True:
        cursor.execute(
            "SELECT pid FROM pg_locks WHERE NOT granted AND %s = ANY(pg_blocking_pids(pid))",
            (blocker,),
        )
        waiter = cursor.fetchone()
        if waiter:
            return waiter[0]
        if task.done():
            pytest.fail(f"Request finished before reaching the owner lock: HTTP {task.result().status}")
        await asyncio.sleep(0.01)


async def _race(
    pgsql_local, username, first, second, *,
    gate_sql="SELECT id FROM users WHERE username = %s FOR NO KEY UPDATE",
):
    # Queue the first writer behind our gate and the second behind the first.
    tasks = []
    try:
        with closing(psycopg2.connect(pgsql_local["auth"].get_uri(), connect_timeout=3)) as gate:
            with gate.cursor() as cursor:
                cursor.execute("SET LOCAL statement_timeout = '2s'")
                cursor.execute(gate_sql, (username,))
                assert cursor.fetchone()
                blocker = gate.get_backend_pid()
                for request in (first, second):
                    task = asyncio.create_task(request())
                    tasks.append(task)
                    blocker = await asyncio.wait_for(_wait_for_waiter(cursor, blocker, task), 3)
        return await asyncio.wait_for(asyncio.gather(*tasks), 5)
    finally:
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


@pytest.mark.parametrize("rotate_first", [True, False])
async def test_revoke_others_racing_current_rotation(service_client, pgsql, pgsql_local, rotate_first):
    account, other = await _two_sessions(service_client, pgsql)
    other_cookie = _refresh_cookie_header(other)

    def rotate():
        return _refresh(service_client, account["refresh_cookie"])

    def revoke():
        return service_client.delete(
            "/api/v0/users/me/sessions/others",
            headers={"Authorization": f"Bearer {account['access_token']}"},
        )

    if rotate_first:
        rotation, revoked = await _race(pgsql_local, account["username"], rotate, revoke)
    else:
        revoked, rotation = await _race(pgsql_local, account["username"], revoke, rotate)
    assert rotation.status == 200
    assert revoked.status == (401 if rotate_first else 204)
    assert "Set-Cookie" not in revoked.headers
    if rotate_first:
        assert revoked.headers["WWW-Authenticate"] == 'Bearer error="invalid_token"'
    replacement = _refresh_cookie_header(rotation)
    assert (await _refresh(service_client, replacement)).status == 200
    assert (await _refresh(service_client, other_cookie)).status == (200 if rotate_first else 400)


async def _request_reset(service_client, pgsql, email, new_password):
    requested = await service_client.post(
        "/api/v0/auth/password/reset/request", json={"email": email},
    )
    assert requested.status == 204
    return {"email": email, "token": _latest_reset_token(pgsql, email), "new_password": new_password}


@pytest.mark.parametrize("operation", ["change", "reset"])
@pytest.mark.parametrize("login_first", [False, True])
async def test_password_update_racing_sign_in(
    service_client, pgsql, pgsql_local, operation, login_first,
):
    account = await _create_signed_in_user(service_client, pgsql)
    new_password = "Maple harbor June!"
    if operation == "change":
        path = "/api/v0/auth/password/change"
        headers = {"Authorization": f"Bearer {account['access_token']}"}
        body = {"current_password": account["password"], "new_password": new_password}
    else:
        path = "/api/v0/auth/password/reset/confirm"
        headers = {}
        body = await _request_reset(service_client, pgsql, account["email"], new_password)

    def update():
        return service_client.post(path, headers=headers, json=body)

    def login():
        return _sign_in_again(service_client, account)

    if login_first:
        signed_in, updated = await _race(pgsql_local, account["username"], login, update)
    else:
        updated, signed_in = await _race(pgsql_local, account["username"], update, login)
    assert updated.status == 204
    if login_first:
        assert signed_in.status == 200
        cookie = _refresh_cookie_header(signed_in)
        rejected = await _refresh(service_client, cookie)
        assert rejected.status == 400
        assert rejected.json()["code"] == "auth.invalid_refresh_token"
    else:
        assert signed_in.status == 400
        assert signed_in.json()["code"] == "auth.invalid_credentials"
        assert "Set-Cookie" not in signed_in.headers

    fresh = await _sign_in_again(service_client, {**account, "password": new_password})
    assert fresh.status == 200
    listed = await service_client.get(
        "/api/v0/users/me/sessions",
        headers={"Authorization": f"Bearer {fresh.json()['tokens']['access_token']}"},
    )
    assert [s["id"] for s in listed.json()["sessions"]] == [fresh.json()["session_id"]]


def _change_password(service_client, account, new_password):
    return service_client.post(
        "/api/v0/auth/password/change",
        headers={"Authorization": f"Bearer {account['access_token']}"},
        json={"current_password": account["password"], "new_password": new_password},
    )


async def test_two_devices_cannot_both_change_the_same_password(service_client, pgsql, pgsql_local):
    account, other = await _two_sessions(service_client, pgsql)
    second = {**account, "access_token": other.json()["tokens"]["access_token"]}
    winner = "Maple harbor June!"
    loser = "Bright autumn moon!"
    changed, rejected = await _race(
        pgsql_local, account["username"],
        lambda: _change_password(service_client, account, winner),
        lambda: _change_password(service_client, second, loser),
    )
    assert changed.status == 204
    assert rejected.status == 401
    assert rejected.headers["WWW-Authenticate"] == 'Bearer error="invalid_token"'
    assert "Set-Cookie" not in rejected.headers
    assert (await _sign_in_again(service_client, {**account, "password": winner})).status == 200
    assert (await _sign_in_again(service_client, {**account, "password": loser})).status == 400
    assert (await _refresh(service_client, account["refresh_cookie"])).status == 400
    assert (await _refresh(service_client, _refresh_cookie_header(other))).status == 400


async def test_rotation_invalidates_a_pending_password_change(service_client, pgsql, pgsql_local):
    account = await _create_signed_in_user(service_client, pgsql)
    rotation, rejected = await _race(
        pgsql_local, account["username"],
        lambda: _refresh(service_client, account["refresh_cookie"]),
        lambda: _change_password(service_client, account, "Maple harbor June!"),
    )
    assert rotation.status == 200
    assert rejected.status == 401
    assert rejected.headers["WWW-Authenticate"] == 'Bearer error="invalid_token"'
    assert (await _refresh(service_client, _refresh_cookie_header(rotation))).status == 200
    assert (await _sign_in_again(service_client, account)).status == 200


@pytest.mark.parametrize("reset_first", [False, True])
async def test_change_racing_reset(service_client, pgsql, pgsql_local, reset_first):
    account = await _create_signed_in_user(service_client, pgsql)
    reset_body = await _request_reset(service_client, pgsql, account["email"], "Bright autumn moon!")
    change_password = "Maple harbor June!"

    def change():
        return _change_password(service_client, account, change_password)

    def reset():
        return service_client.post("/api/v0/auth/password/reset/confirm", json=reset_body)

    if reset_first:
        reset_response, change_response = await _race(pgsql_local, account["username"], reset, change)
        assert reset_response.status == 204
        assert change_response.status == 401
        assert change_response.headers["WWW-Authenticate"] == 'Bearer error="invalid_token"'
        winner, loser = reset_body["new_password"], change_password
    else:
        change_response, reset_response = await _race(pgsql_local, account["username"], change, reset)
        assert change_response.status == 204
        assert reset_response.status == 400
        assert reset_response.json()["code"] == "auth.password_reset.invalid_token"
        winner, loser = change_password, reset_body["new_password"]

    replay = await reset()
    assert replay.status == 410
    assert replay.json()["code"] == "auth.password_reset.expired"
    assert (await _sign_in_again(service_client, {**account, "password": winner})).status == 200
    assert (await _sign_in_again(service_client, {**account, "password": loser})).status == 400
    assert (await _refresh(service_client, account["refresh_cookie"])).status == 400


@pytest.mark.parametrize("operation", ["change", "reset"])
async def test_failed_revocation_preserves_password_session_and_reset(
    service_client, pgsql, pgsql_local, operation,
):
    account = await _create_signed_in_user(service_client, pgsql)
    reset_body = await _request_reset(service_client, pgsql, account["email"], "Bright autumn moon!")
    confirm_path = "/api/v0/auth/password/reset/confirm"

    # Fail the last write for this session, after updating the password and token.
    with closing(psycopg2.connect(pgsql_local["auth"].get_uri(), connect_timeout=3)) as db:
        db.autocommit = True
        with db.cursor() as cursor:
            cursor.execute("SET statement_timeout = '2s'")
            cursor.execute(
                """
                CREATE FUNCTION reject_test_revocation() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN
                    RAISE EXCEPTION 'test revocation failure';
                END;
                $$;
                CREATE TRIGGER reject_test_revocation BEFORE UPDATE OF revoked_at ON sessions
                FOR EACH ROW WHEN (OLD.id = %s::uuid AND NEW.revoked_at IS NOT NULL)
                EXECUTE FUNCTION reject_test_revocation();
                """,
                (account["session_id"],),
            )
            try:
                if operation == "change":
                    failed = await _change_password(service_client, account, "Maple harbor June!")
                else:
                    failed = await service_client.post(confirm_path, json=reset_body)
                assert failed.status == 500
            finally:
                cursor.execute("DROP FUNCTION reject_test_revocation() CASCADE")

    assert (await _sign_in_again(service_client, account)).status == 200
    assert (await _refresh(service_client, account["refresh_cookie"])).status == 200
    retried = await service_client.post(confirm_path, json=reset_body)
    assert retried.status == 204


@pytest.mark.parametrize("rotate_first", [False, True])
async def test_revoke_all_racing_another_device_rotation(service_client, pgsql, pgsql_local, rotate_first):
    account, other = await _two_sessions(service_client, pgsql)

    def rotate():
        return _refresh(service_client, _refresh_cookie_header(other))

    def revoke():
        return service_client.delete(
            "/api/v0/users/me/sessions",
            headers={"Authorization": f"Bearer {account['access_token']}"},
        )

    if rotate_first:
        rotation, revoked = await _race(pgsql_local, account["username"], rotate, revoke)
        assert rotation.status == 200
        rejected = await _refresh(service_client, _refresh_cookie_header(rotation))
    else:
        revoked, rejected = await _race(pgsql_local, account["username"], revoke, rotate)
    assert revoked.status == 204
    assert rejected.status == 400
    assert rejected.json()["code"] == "auth.invalid_refresh_token"
    assert (await _refresh(service_client, account["refresh_cookie"])).status == 400


async def test_profile_expiring_during_activity_update_is_rejected(
    service_client, pgsql, pgsql_local,
):
    owner, other = await _two_sessions(service_client, pgsql)
    cursor = pgsql["auth"].cursor()
    cursor.execute(
        "UPDATE sessions SET last_used_at = now() - interval '1 hour' WHERE id = %s",
        (owner["session_id"],),
    )
    with closing(psycopg2.connect(pgsql_local["auth"].get_uri(), connect_timeout=3)) as gate:
        with gate.cursor() as blocker:
            blocker.execute("SET LOCAL statement_timeout = '2s'")
            blocker.execute(
                "UPDATE sessions SET expires_at = now() WHERE id = %s", (owner["session_id"],),
            )
            request = asyncio.create_task(service_client.get(
                "/api/v0/users/me", headers={"Authorization": f"Bearer {owner['access_token']}"},
            ))
            try:
                await asyncio.wait_for(_wait_for_waiter(blocker, gate.get_backend_pid(), request), 3)
                gate.commit()
            finally:
                gate.rollback()
                response = await asyncio.wait_for(request, 5)
    assert response.status == 401
    sessions = await service_client.get(
        "/api/v0/users/me/sessions",
        headers={"Authorization": f"Bearer {other.json()['tokens']['access_token']}"},
    )
    assert [s["id"] for s in sessions.json()["sessions"]] == [other.json()["session_id"]]
