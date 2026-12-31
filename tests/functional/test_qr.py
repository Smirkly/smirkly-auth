import asyncio

from test_auth_context_sessions import _assert_token_response, _create_signed_in_user
from test_devices import CLIENT, _auth, _bearer, _list
from test_mfa import _proof

QR = "/api/v0/auth/qr"


async def _start(client):
    response = await client.post(QR, json={"action": "create", "device": CLIENT})
    assert response.status == 200
    assert response.headers["Cache-Control"] == "no-store"
    assert "Set-Cookie" not in response.headers
    body = response.json()
    assert set(body) == {"id", "link", "secret", "match", "state", "expires_in"}
    assert body["state"] == "waiting"
    assert body["expires_in"] == 120
    assert len(body["match"]) == 8
    assert len(body["secret"]) == 43
    prefix = "smirkly://login#" + body["id"] + "."
    assert bool(body["link"].startswith(prefix))
    assert len(body["link"]) == len(prefix) + 43
    assert bool(body["secret"] not in body["link"])
    return body


async def _desktop(client, qr, action, **extra):
    return await client.post(QR, json={
        "action": action, "id": qr["id"], "secret": qr["secret"], **extra,
    })


async def test_qr_link_cannot_poll_for_result(service_client, pgsql):
    qr = await _start(service_client)
    response = await _desktop(service_client, qr, "status")
    assert response.status == 200
    assert response.json() == {"state": "waiting"}
    attempt = await _desktop(service_client, qr, "status", secret=qr["link"].split(".")[-1])
    assert attempt.status == 403
    assert "Set-Cookie" not in attempt.headers


async def _phone(client, account, qr, action, **extra):
    if action == "scan":
        extra["scan"] = qr["link"].split(".")[-1]
    return await client.post(QR, headers=_auth(account), json={
        "action": action, "id": qr["id"], **extra,
    })


async def test_scan_is_single_use_and_rejection_is_bound_to_the_scanner(service_client, pgsql):
    owner = await _create_signed_in_user(service_client, pgsql)
    other = await _create_signed_in_user(service_client, pgsql)
    qr = await _start(service_client)
    scan = await _phone(service_client, owner, qr, "scan")
    assert scan.status == 200
    assert "Set-Cookie" not in scan.headers
    assert scan.json() == {"state": "scanned", "username": owner["username"],
                           "match": qr["match"], "device": CLIENT}
    assert (await _phone(service_client, owner, qr, "scan")).status == 403
    assert (await _phone(service_client, other, qr, "reject")).status == 403
    assert (await _desktop(service_client, qr, "status")).json() == {"state": "scanned"}
    assert (await _phone(service_client, owner, qr, "reject")).json() == {"state": "rejected"}
    assert (await _desktop(service_client, qr, "status")).json() == {"state": "rejected"}
    assert len(await _list(service_client, _auth(owner))) == 1


async def _approve(client, account, qr):
    proof = await _proof(client, account, "qr_approve", target=qr["id"])
    response = await _phone(client, account, qr, "approve", match=qr["match"], proof=proof)
    assert response.status == 200
    assert response.json() == {"state": "approved"}
    assert "Set-Cookie" not in response.headers


async def test_one_new_family_only_after_match_and_specific_confirmation(service_client, pgsql):
    owner = await _create_signed_in_user(service_client, pgsql)
    qr = await _start(service_client)
    assert (await _phone(service_client, owner, qr, "scan")).status == 200
    assert (await _desktop(service_client, qr, "collect")).json() == {"state": "scanned"}
    wrong = await _proof(service_client, owner, "qr_approve", target="different")
    denied = await _phone(service_client, owner, qr, "approve", match=qr["match"], proof=wrong)
    assert denied.status == 403
    proof = await _proof(service_client, owner, "qr_approve", target=qr["id"])
    mismatch = "00000000" if qr["match"] != "00000000" else "11111111"
    denied = await _phone(service_client, owner, qr, "approve", match=mismatch, proof=proof)
    assert denied.status == 403
    assert (await _desktop(service_client, qr, "status")).json() == {"state": "scanned"}
    await _approve(service_client, owner, qr)
    assert len(await _list(service_client, _auth(owner))) == 1
    denied = await _desktop(service_client, qr, "collect", secret=qr["link"].split(".")[-1])
    assert denied.status == 403
    results = await asyncio.gather(*(_desktop(service_client, qr, "collect") for _ in range(2)))
    assert all(r.status == 200 for r in results)
    success, = [r for r in results if "Set-Cookie" in r.headers]
    _assert_token_response(success)
    assert success.json()["user"]["username"] == owner["username"]
    assert bool(success.json()["device_binding"])
    replay, = [r for r in results if r is not success]
    assert replay.json() == {"state": "collected"}
    assert (await _desktop(service_client, qr, "collect")).json() == {"state": "collected"}
    assert (await _phone(service_client, owner, qr, "status")).json() == {"state": "collected"}
    devices = await _list(service_client, _bearer(success))
    assert len({s["family_id"] for d in devices for s in d["sessions"]}) == 2
    assert len(await _list(service_client, _auth(owner))) == 2
