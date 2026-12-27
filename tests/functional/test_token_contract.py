import pytest

TOKEN = "/api/v0/auth/token"


@pytest.mark.parametrize("body", [
    {}, {"type": None}, {"type": 1}, {"type": []}, {"type": {}},
    {"type": ""}, {"type": "PASSWORD"}, {"type": " refresh_token"},
    {"type": "refresh_token", "password": "unwanted"},
    {"type": "refresh_token", "refresh_token": "unwanted"},
    {"type": "reauthentication"},
    {"type": "reauthentication", "password": "password", "username": "alice"},
    {"type": "password", "username": "alice"},
    {"type": "password", "username": "alice", "email": None, "password": "password"},
    {"type": "password", "username": None, "password": "password"},
])
async def test_invalid_token_payload_precedes_authorization(service_client, body):
    response = await service_client.post(TOKEN, json=body)
    assert response.status == 400
    assert "Set-Cookie" not in response.headers
    assert "WWW-Authenticate" not in response.headers


async def test_token_media_type_and_empty_body(service_client):
    assert (await service_client.post(TOKEN)).status == 415
    assert (await service_client.post(
        TOKEN, data="", headers={"Content-Type": "application/json"},
    )).status == 400


@pytest.mark.parametrize("method,path", [
    ("POST", "sign-up"), ("POST", "sign-in"), ("POST", "refresh"),
    ("POST", "reauthenticate"), ("POST", "logout"), ("POST", "verify-email"),
    ("POST", "verify-email/resend"), ("POST", "change-password"),
    ("POST", "password-reset/request"), ("POST", "password-reset/confirm"),
    ("GET", "me"), ("GET", "sessions"), ("DELETE", "sessions"),
    ("DELETE", "sessions/00000000-0000-4000-8000-000000000001"),
    ("GET", ".well-known/jwks.json"),
])
async def test_legacy_routes_are_gone(service_client, method, path):
    send = getattr(service_client, method.lower())
    response = await send(f"/auth/v0/{path}", allow_redirects=False)
    assert response.status == 404
    assert "Location" not in response.headers


async def test_rejects_non_utf8_json(service_client):
    response = await service_client.post(
        TOKEN, data=b'{"type":"passw\xffrd"}', headers={"Content-Type": "application/json"},
    )
    assert response.status == 400
    assert response.json()["code"] == "auth.invalid_json"
