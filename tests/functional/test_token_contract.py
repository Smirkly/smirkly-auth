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


async def test_live_token_responses_match_openapi(service_client, pgsql, service_source_dir):
    import yaml

    from test_auth_context_sessions import (
        _create_signed_in_user, _reauthenticate, _refresh, _sign_in_again,
    )

    contract = yaml.safe_load((service_source_dir / "openapi/auth-v0.yaml").read_text())
    operation = contract["paths"][TOKEN]["post"]

    def resolve(schema):
        if "$ref" not in schema:
            return schema
        value = contract
        for key in schema["$ref"].removeprefix("#/").split("/"):
            value = value[key]
        return value

    account = await _create_signed_in_user(service_client, pgsql)
    sign_in = await _sign_in_again(service_client, account)
    reauth = await _reauthenticate(service_client, account, password=account["password"])
    cookie = reauth.headers["Set-Cookie"].split(";", 1)[0]
    rotated = await _refresh(service_client, cookie)
    invalid = await _refresh(service_client, "refresh_token=invalid")
    for result, expected in (
        (sign_in, 200), (reauth, 200), (rotated, 200), (invalid, 400),
    ):
        assert result.status == expected
        declared = resolve(operation["responses"][str(result.status)])
        for name, header in declared.get("headers", {}).items():
            if resolve(header).get("required"):
                assert name in result.headers
        schema = declared["content"]["application/json"]["schema"]
        payload = result.json()
        variants = [resolve(variant) for variant in schema.get("oneOf", [schema])]
        matching = [variant for variant in variants
                    if set(variant.get("required", ())) <= payload.keys()
                    and (variant.get("additionalProperties") is not False
                         or payload.keys() <= variant["properties"].keys())]
        assert len(matching) == 1
        if result.status == 200:
            access = resolve(matching[0]["properties"]["tokens"])
            assert payload["tokens"].keys() == access["properties"].keys()
            assert payload["tokens"]["token_type"] in access["properties"]["token_type"]["enum"]
