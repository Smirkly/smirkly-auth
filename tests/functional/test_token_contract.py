import pytest

from test_auth_context_sessions import (
    _create_signed_in_user, _reauthenticate, _refresh, _refresh_cookie_header, _two_sessions,
)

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


@pytest.fixture(scope="session")
def token_contract(service_source_dir):
    import yaml
    from openapi_schema_validator import OAS30ReadValidator, oas30_format_checker

    spec = yaml.safe_load((service_source_dir / "openapi/auth-v0.yaml").read_text())
    root = OAS30ReadValidator(spec, format_checker=oas30_format_checker)
    responses = spec["paths"][TOKEN]["post"]["responses"]

    def resolve(item):
        if "$ref" in item:
            section, name = item["$ref"].removeprefix("#/components/").split("/")
            return spec["components"][section][name]
        return item

    def validate(response, expected, *, scenario=None):
        assert response.status == expected
        declared = resolve(responses[str(expected)])
        for name, header in declared.get("headers", {}).items():
            definition = resolve(header)
            if definition.get("required"):
                assert name in response.headers
            if name in response.headers:
                if not root.evolve(schema=definition["schema"]).is_valid(response.headers[name]):
                    pytest.fail(f"Invalid {name} header for HTTP {expected}")
        media_type = response.headers["Content-Type"].split(";")[0]
        schema = declared["content"][media_type]["schema"]
        validator = root.evolve(schema=schema)
        payload = response.json()
        error = next(validator.iter_errors(payload), None)
        if error is not None:
            # ValidationError messages include the response, which may contain a token.
            pytest.fail(f"HTTP {expected} violates {error.validator} at {error.json_path}")
        if expected == 200:
            assert scenario in {"password", "refresh_token", "reauthentication"}
            assert ("user" in payload) == (scenario == "password")
        return validator

    return validate


async def test_live_token_responses_match_openapi(service_client, pgsql, token_contract):
    account, sign_in = await _two_sessions(service_client, pgsql)
    validator = token_contract(sign_in, 200, scenario="password")
    reauth = await _reauthenticate(service_client, account, password=account["password"])
    token_contract(reauth, 200, scenario="reauthentication")
    cookie = _refresh_cookie_header(reauth)
    rotated = await _refresh(service_client, cookie)
    token_contract(rotated, 200, scenario="refresh_token")

    payload = sign_in.json()
    user = dict(payload["user"])
    del user["username"]
    for change in (
        {"session_id": "invalid"},
        {"authenticated_at": 1.5},
        {"tokens": {**payload["tokens"], "expires_in": "900"}},
        {"tokens": {**payload["tokens"], "expires_in": 0}},
        {"user": user},
        {"user": {**user, "username": "alice", "extra": True}},
    ):
        assert not validator.is_valid({**payload, **change})


async def test_live_token_errors_match_openapi(service_client, pgsql, token_contract):
    account = await _create_signed_in_user(service_client, pgsql)
    token_contract(await _refresh(service_client, "refresh_token=invalid"), 400)
    token_contract(await service_client.post(
        TOKEN, json={"type": "reauthentication", "password": "valid"},
    ), 401)
    token_contract(await service_client.post(
        TOKEN, json={"type": "refresh_token"}, headers={"Sec-Fetch-Site": "cross-site"},
    ), 403)
    token_contract(await service_client.post(TOKEN), 415)
    for expected in (400, 400, 429):
        token_contract(await service_client.post(
            TOKEN, json={"type": "password", "username": account["username"], "password": "wrong"},
        ), expected)
