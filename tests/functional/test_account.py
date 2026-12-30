import asyncio
import uuid

from test_auth_context_sessions import _create_signed_in_user, _two_sessions
from test_devices import EVENTS, TOKEN, _auth, _bearer
from test_mfa import _proof

ME = "/api/v0/users/me"
ACCOUNT = ME + "/account"


async def _change(client, owner, action, target=None):
    fields = {} if target is None else {"target": target}
    proof = await _proof(client, owner, action, **fields)
    return await client.post(ACCOUNT, headers=_auth(owner), json={
        "action": action, "proof": proof, **fields,
    })


async def _login(client, owner, **identifier):
    return await client.post(TOKEN, json={
        "type": "password", "password": owner["password"], **identifier,
    })


async def _events(client, headers):
    result = await client.get(EVENTS, headers=headers)
    assert result.status == 200
    return [event["type"] for event in result.json()["events"]]


async def test_username_belongs_to_one_owner_without_changing_user_id(service_client, pgsql):
    owner, second = await _two_sessions(service_client, pgsql)
    foreign = await _create_signed_in_user(service_client, pgsql)
    subject = second.json()["user"]["id"]
    name = "alias_" + uuid.uuid4().hex[:12]
    proof = await _proof(service_client, owner, "username_change", target=name)
    payload = {"action": "username_change", "target": name.upper(), "proof": proof}
    for headers in (_auth(foreign), _bearer(second)):
        assert (await service_client.post(ACCOUNT, headers=headers, json=payload)).status == 403
    result = await service_client.post(ACCOUNT, headers=_auth(owner), json=payload)
    assert result.status == 204
    assert "Set-Cookie" not in result.headers
    current = await service_client.get(ME, headers=_bearer(second))
    assert current.json()["user"]["id"] == subject
    assert current.json()["user"]["username"] == name
    assert (await _login(service_client, owner, username=owner["username"])).status == 400
    assert (await _login(service_client, owner, username=name)).json()["user"]["id"] == subject
    assert (await _change(service_client, foreign, "username_change", name)).status == 409
    assert (await _events(service_client, _auth(owner))).count("username_changed") == 1
    assert "username_changed" not in await _events(service_client, _auth(foreign))


async def test_phone_replacement_never_proves_ownership(service_client, pgsql):
    owner = await _create_signed_in_user(service_client, pgsql)
    foreign = await _create_signed_in_user(service_client, pgsql)
    first, second = "+12125550101", "+12125550102"
    result = await _change(service_client, owner, "phone_change", first)
    assert result.status == 204
    login = await _login(service_client, owner, phone="+1 (212) 555-0101")
    assert login.status == 200 and login.json()["user"]["is_phone_verified"] is False
    assert (await _change(service_client, foreign, "phone_change", first)).status == 409
    assert (await _change(service_client, owner, "phone_change", second)).status == 204
    assert (await _login(service_client, owner, phone=first)).status == 400
    assert (await _change(service_client, owner, "phone_remove", first)).status == 409
    assert (await _login(service_client, owner, phone=second)).status == 200
    assert (await _change(service_client, owner, "phone_remove", second)).status == 204
    assert (await _login(service_client, owner, phone=second)).status == 400
    current = (await service_client.get(ME, headers=_bearer(login))).json()["user"]
    assert "phone" not in current and current["is_phone_verified"] is False
    events = await _events(service_client, _auth(owner))
    assert events.count("phone_changed") == 2 and events.count("phone_removed") == 1
