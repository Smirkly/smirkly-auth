from test_auth_context_sessions import _two_sessions
from test_devices import _auth

OPTIONS = "/api/v0/auth/passkeys/options"
FINISH = "/api/v0/auth/passkeys/finish"
KEYS = "/api/v0/users/me/passkeys"


async def _options(client, purpose, headers=None, **extra):
    result = await client.post(OPTIONS, headers=headers or {}, json={"purpose": purpose, **extra})
    assert result.status == 200
    assert "Set-Cookie" not in result.headers
    assert result.headers["Cache-Control"] == "no-store"
    return result.json()


async def test_passkeys_options_are_scoped_and_require_user_verification(service_client, pgsql):
    owner, _ = await _two_sessions(service_client, pgsql)
    registration = {"purpose": "register", "name": "Laptop"}
    assert (await service_client.post(OPTIONS, json=registration)).status == 401
    assert (await service_client.post(OPTIONS, json={"purpose": "register"})).status == 400
    creation = await _options(service_client, headers=_auth(owner), **registration)
    assert creation["rp"]["id"] == "localhost"
    assert creation["authenticatorSelection"] == {"residentKey": "required", "userVerification": "required"}
    assert creation["pubKeyCredParams"] == [{"type": "public-key", "alg": -7}]
    assert creation["excludeCredentials"] == []
    login = await _options(service_client, "sign_in")
    assert login["rpId"] == "localhost"
    assert login["userVerification"] == "required"
    assert len(login["challenge"]) == 43
    assert login["challenge"] != creation["challenge"]
    assert "user" not in login and "allowCredentials" not in login
