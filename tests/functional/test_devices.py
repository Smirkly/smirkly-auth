import re

from test_auth_context_sessions import (
    _create_signed_in_user,
    _refresh,
    _refresh_cookie_header,
)


TOKEN = "/api/v0/auth/token"
DEVICES = "/api/v0/users/me/devices"
CLIENT = {
    "client_type": "desktop",
    "name": "Ноутбук",
    "os_version": "macOS 15",
    "app_version": "1.2",
}


def _auth(account):
    return {"Authorization": f"Bearer {account['access_token']}"}


async def _login(service_client, account, **device):
    return await service_client.post(TOKEN, json={
        "type": "password",
        "username": account["username"],
        "password": account["password"],
        "device": {**CLIENT, **device},
    })


async def test_binding_recognizes_only_the_issuing_account(service_client, pgsql):
    owner = await _create_signed_in_user(service_client, pgsql)
    other = await _create_signed_in_user(service_client, pgsql)
    first = await _login(service_client, owner)
    assert first.status == 200
    binding = first.json()["device_binding"]
    assert bool(re.fullmatch(r"[a-zA-Z0-9_-]{43}", binding))
    repeat = await _login(service_client, owner, binding=binding)
    assert repeat.status == 200
    assert "device_binding" not in repeat.json()
    foreign = await _login(service_client, other, binding=binding)
    assert foreign.status == 200
    assert bool(foreign.json()["device_binding"] != binding)
    cursor = pgsql["auth"].cursor()
    cursor.execute("""
        SELECT s.device_id, s.token_family_id, d.binding_hash = %s
        FROM sessions s JOIN devices d ON d.id = s.device_id
        WHERE s.id IN (%s, %s)
    """, (binding, first.json()["session_id"], repeat.json()["session_id"]))
    rows = cursor.fetchall()
    assert len(rows) == 2
    assert rows[0][0] == rows[1][0]
    assert rows[0][1] != rows[1][1]
    assert all(row[2] is False for row in rows)


async def test_device_input_is_strict(service_client, pgsql):
    account = await _create_signed_in_user(service_client, pgsql)
    for invalid in (
        {"name": " "}, {"name": "🚲" * 81}, {"name": "x\u0000y"},
        {"app_version": ""}, {"os_version": None}, {"client_type": "console"},
        {"fingerprint": "guess"}, {"binding": None}, {"binding": "a" * 42},
        {"binding": "!" * 43},
    ):
        response = await _login(service_client, account, **invalid)
        assert response.status == 400
        assert response.json()["code"] == "auth.token.validation_failed"
    assert (await _login(service_client, account, name="🚲" * 80)).status == 200
