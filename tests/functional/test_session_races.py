import asyncio
from contextlib import closing

import psycopg2
import pytest

from test_auth_context_sessions import _create_signed_in_user, _refresh, _sign_in_again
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
        await asyncio.sleep(0)


async def _race(pgsql_local, username, first, second):
    # Reads can proceed. Queue both writers before releasing the account row.
    # The first waiter owns the tuple lock while waiting for our transaction.
    tasks = []
    try:
        with closing(psycopg2.connect(pgsql_local["auth"].get_uri(), connect_timeout=3)) as gate:
            with gate.cursor() as cursor:
                cursor.execute("SET LOCAL statement_timeout = '2s'")
                cursor.execute(
                    "SELECT id FROM users WHERE username = %s FOR NO KEY UPDATE", (username,),
                )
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
    account = await _create_signed_in_user(service_client, pgsql)
    other = await _sign_in_again(service_client, account)
    assert other.status == 200
    other_cookie = other.headers["Set-Cookie"].split(";", 1)[0]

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
    replacement = rotation.headers["Set-Cookie"].split(";", 1)[0]
    assert (await _refresh(service_client, replacement)).status == 200
    assert (await _refresh(service_client, other_cookie)).status == (200 if rotate_first else 400)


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
        email = account["email"]
        requested = await service_client.post(
            "/api/v0/auth/password/reset/request", json={"email": email},
        )
        assert requested.status == 204
        body = {
            "email": email, "token": _latest_reset_token(pgsql, email), "new_password": new_password,
        }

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
        cookie = signed_in.headers["Set-Cookie"].split(";", 1)[0]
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
