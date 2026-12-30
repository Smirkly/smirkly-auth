from test_devices import CLIENT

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
