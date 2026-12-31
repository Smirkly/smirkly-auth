import asyncio
import base64
import hashlib
import json
import secrets
import subprocess

import pytest

from test_mfa import _proof
from test_auth_context_sessions import _two_sessions, _assert_token_response
from test_devices import _auth, _bearer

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


def _encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _client(options, kind, origin):
    return json.dumps({"challenge": options["challenge"], "type": "webauthn." + kind,
                       "origin": origin, "crossOrigin": False}).encode()


class Credential:
    """ES256 test credential. OpenSSL generates keys and signs the WebAuthn transcript."""
    def __init__(self, path):
        self.id = secrets.token_bytes(32)
        self.path = path
        subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt",
                        "ec_paramgen_curve:prime256v1", "-out", path], check=True)

    def creation(self, options, proof, *, flags=0x45, origin="https://localhost:18443", rp="localhost"):
        public = subprocess.check_output(["openssl", "pkey", "-in", self.path, "-pubout", "-outform", "DER"])
        self.handle = options["user"]["id"]
        # Canonical COSE EC2 key, alg ES256, curve P-256, 32-byte x and y.
        cose = bytes.fromhex("a5010203262001215820") + public[-64:-32] + bytes.fromhex("225820") + public[-32:]
        data = hashlib.sha256(rp.encode()).digest() + bytes([flags]) + bytes(20) + b"\x00\x20" + self.id + cose
        return {"purpose": "register", "proof": proof, "challenge": options["challenge"],
                "id": _encode(self.id), "clientDataJSON": _encode(_client(options, "create", origin)),
                "authenticatorData": _encode(data)}

    def assertion(self, options, *, purpose="sign_in", flags=5, origin="https://localhost:18443",
                  rp="localhost", count=1):
        client = _client(options, "get", origin)
        data = hashlib.sha256(rp.encode()).digest() + bytes([flags]) + count.to_bytes(4, "big")
        signature = subprocess.check_output(
            ["openssl", "dgst", "-sha256", "-sign", self.path],
            input=data + hashlib.sha256(client).digest(),
        )
        return {"purpose": purpose, "challenge": options["challenge"], "id": _encode(self.id),
                "clientDataJSON": _encode(client), "userHandle": self.handle,
                "authenticatorData": _encode(data), "signature": _encode(signature)}


async def _registration(client, owner, key, name, **extra):
    options = await _options(client, "register", _auth(owner), name=name)
    proof = await _proof(client, owner, "passkey_add", target=name)
    return key.creation(options, proof, **extra)


async def _list(client, owner):
    response = await client.get(KEYS, headers=_auth(owner))
    assert response.status == 200
    return response.json()["passkeys"]


async def test_passkeys_registration_binds_name_session_rp_origin_and_uv(service_client, pgsql, tmp_path):
    owner, other = await _two_sessions(service_client, pgsql)
    key = Credential(tmp_path / "key")
    for changes in ({"flags": 0x41}, {"rp": "other.test"}, {"origin": "https://localhost:18444"}):
        request = await _registration(service_client, owner, key, "Laptop", **changes)
        assert (await service_client.post(FINISH, headers=_auth(owner), json=request)).status == 403
    assert await _list(service_client, owner) == []
    request = await _registration(service_client, owner, key, "Laptop")
    assert (await service_client.post(FINISH, headers=_bearer(other), json=request)).status == 403
    wrong = await _proof(service_client, owner, "passkey_add", target="Phone")
    assert (await service_client.post(FINISH, headers=_auth(owner), json={**request, "proof": wrong})).status == 403
    async def finish():
        return await service_client.post(FINISH, headers=_auth(owner), json=request)
    results = await asyncio.gather(finish(), finish())
    assert sorted(result.status for result in results) == [204, 403]
    assert all("Set-Cookie" not in result.headers for result in results)
    assert await _list(service_client, owner) == [
        {"id": _encode(key.id), "name": "Laptop", "last_used_at": None,
         "backup_eligible": False, "backed_up": False},
    ]
    options = await _options(service_client, "register", _auth(owner), name="Phone")
    assert options["excludeCredentials"] == [{"id": _encode(key.id), "type": "public-key"}]


async def _register(client, owner, key, name):
    request = await _registration(client, owner, key, name)
    assert (await client.post(FINISH, headers=_auth(owner), json=request)).status == 204


async def test_passkeys_login_cancellation_expiry_and_concurrent_replay(service_client, pgsql, tmp_path):
    owner, _ = await _two_sessions(service_client, pgsql)
    key = Credential(tmp_path / "key")
    await _register(service_client, owner, key, "Phone")

    async def denied(request):
        result = await service_client.post(FINISH, json=request)
        assert result.status == 403
        assert "Set-Cookie" not in result.headers

    for changes in ({"flags": 1}, {"flags": 4}, {"rp": "other.test"}, {"origin": "https://other.test"}):
        await denied(key.assertion(await _options(service_client, "sign_in"), **changes))
    expired = key.assertion(await _options(service_client, "sign_in"))
    pgsql["auth"].cursor().execute("UPDATE passkey_challenges SET expires_at = now()")
    await denied(expired)
    cancelled = key.assertion(await _options(service_client, "sign_in"))
    result = await service_client.post("/api/v0/auth/passkeys/cancel", json={
        "purpose": "sign_in", "challenge": cancelled["challenge"],
    })
    assert result.status == 204
    await denied(cancelled)
    request = key.assertion(await _options(service_client, "sign_in"))
    await denied({**request, "userHandle": _encode(b"unrelated user")})
    await denied({**request, "signature": _encode(b"bad signature")})
    assert (await _list(service_client, owner))[0]["last_used_at"] is None
    results = await asyncio.gather(*(service_client.post(FINISH, json=request) for _ in range(2)))
    assert sorted(result.status for result in results) == [200, 403]
    success = next(result for result in results if result.status == 200)
    _assert_token_response(success)
    assert success.json()["user"]["username"] == owner["username"]
    assert isinstance((await _list(service_client, owner))[0]["last_used_at"], int)
    await denied(key.assertion(await _options(service_client, "sign_in"), count=1))


async def test_passkeys_confirm_removal_only_with_surviving_method(service_client, pgsql, tmp_path):
    owner, other = await _two_sessions(service_client, pgsql)
    another, _ = await _two_sessions(service_client, pgsql)
    first, second = Credential(tmp_path / "key1"), Credential(tmp_path / "key2")
    await _register(service_client, owner, first, "Phone")
    await _register(service_client, owner, second, "Laptop")
    assert len(await _list(service_client, owner)) == 2
    assert await _list(service_client, another) == []

    async def confirm(subject, key, target, count=1):
        options = await _options(service_client, "confirm", _auth(subject),
                                 action="passkey_remove", target=_encode(target.id))
        return key.assertion(options, purpose="confirm", count=count)

    async def finish(request, headers):
        return await service_client.post(FINISH, headers=headers, json=request)

    async def remove(key, proof):
        return await service_client.post(KEYS + "/remove", headers=_auth(owner),
                                         json={"id": _encode(key.id), "proof": proof})

    foreign = await confirm(another, first, second)
    assert (await finish(foreign, _auth(another))).status == 403
    request = await confirm(owner, first, second)
    assert (await finish(request, _bearer(other))).status == 403
    assert (await finish({**request, "purpose": "sign_in"}, {})).status == 403
    result = await finish(request, _auth(owner))
    assert result.status == 200
    assert "Set-Cookie" not in result.headers
    assert set(result.json()) == {"proof", "expires_in"}
    proof = result.json()["proof"]
    assert (await finish(request, _auth(owner))).status == 403
    assert (await remove(first, proof)).status == 403
    assert (await remove(second, proof)).status == 204
    assert (await remove(second, proof)).status == 403
    removed = second.assertion(await _options(service_client, "sign_in"))
    assert (await finish(removed, {})).status == 403
    self_removal = await confirm(owner, first, first, count=2)
    assert (await finish(self_removal, _auth(owner))).status == 403
    fallback = await _proof(service_client, owner, "passkey_remove", target=_encode(first.id))
    assert (await remove(first, fallback)).status == 204
    assert await _list(service_client, owner) == []
    from test_mfa import _login
    assert (await _login(service_client, owner)).status == 200


@pytest.mark.parametrize("suspend,restore,expected", [
    ("account_deactivate", "reactivate", 204),
    ("account_delete", "cancel_deletion", 200),
])
async def test_passkeys_account_suspension_invalidates_pending_assertions(
    service_client, pgsql, tmp_path, suspend, restore, expected,
):
    from test_account import ACCOUNT, _restore

    owner, _ = await _two_sessions(service_client, pgsql)
    key = Credential(tmp_path / "key")
    await _register(service_client, owner, key, "Phone")

    async def assertion(count):
        return key.assertion(await _options(service_client, "sign_in"), count=count)

    async def denied(request):
        result = await service_client.post(FINISH, json=request)
        assert result.status == 403
        assert "Set-Cookie" not in result.headers

    before = await assertion(2)
    denied_proof = await service_client.post(OPTIONS, headers=_auth(owner),
                                             json={"purpose": "confirm", "action": suspend})
    assert denied_proof.status == 400
    stopped = await service_client.post(ACCOUNT, headers=_auth(owner), json={
        "action": suspend, "proof": await _proof(service_client, owner, suspend),
    })
    assert stopped.status == expected
    during = await assertion(3)
    await denied(during)
    assert (await _restore(service_client, owner, restore)).status == 204
    await denied(before)
    await denied(during)
    fresh = await service_client.post(FINISH, json=await assertion(4))
    _assert_token_response(fresh)
    assert fresh.json()["user"]["username"] == owner["username"]


async def test_passkeys_verified_uv_remains_available_with_totp_and_matches_contract(
    service_client, pgsql, tmp_path, service_source_dir,
):
    import time
    import yaml
    from openapi_schema_validator import OAS30ReadValidator, oas30_format_checker
    from test_mfa import CONFIRM, ENROLL, _login, _totp

    spec = yaml.safe_load((service_source_dir / "openapi/auth-v0.yaml").read_text())
    root = OAS30ReadValidator(spec, format_checker=oas30_format_checker)

    def validate(path, value):
        method = "get" if path == KEYS else "post"
        response = spec["paths"][path][method]["responses"]["200"]
        schema = response["content"]["application/json"]["schema"]
        valid = root.evolve(schema=schema).is_valid(value)
        assert valid, f"Unexpected response schema for {path}"

    owner, _ = await _two_sessions(service_client, pgsql)
    key = Credential(tmp_path / "key")
    options = await _options(service_client, "register", _auth(owner), name="Tablet")
    validate(OPTIONS, options)
    proof = await _proof(service_client, owner, "passkey_add", target="Tablet")
    registration = key.creation(options, proof, flags=0x4D)
    assert (await service_client.post(FINISH, headers=_auth(owner), json=registration)).status == 204
    start = await service_client.post(ENROLL, headers=_auth(owner), json={
        "proof": await _proof(service_client, owner, "totp_enroll"),
    })
    assert start.status == 200
    enrollment = start.json()
    activated = await service_client.post(CONFIRM, headers=_auth(owner), json={
        "enrollment": enrollment["enrollment"],
        "totp": _totp(enrollment["secret"], int(time.time()) // 30),
    })
    assert activated.status == 200
    assert (await _login(service_client, owner)).status == 403
    options = await _options(service_client, "sign_in")
    validate(OPTIONS, options)
    signed = key.assertion(options, flags=0x1D, count=0)
    result = await service_client.post(FINISH, json=signed)
    assert result.status == 200
    validate(FINISH, result.json())
    keys = await _list(service_client, owner)
    validate(KEYS, {"passkeys": keys})
    assert keys[0]["backup_eligible"] and keys[0]["backed_up"]
    options = await _options(service_client, "confirm", _bearer(result), action="recovery_codes")
    signed = key.assertion(options, purpose="confirm", flags=0x1D, count=0)
    confirmed = await service_client.post(FINISH, headers=_bearer(result), json=signed)
    assert confirmed.status == 200
    validate(FINISH, confirmed.json())
    from test_mfa import CODES, RECOVER
    body = {"proof": confirmed.json()["proof"]}
    replacement = await service_client.post(CODES, headers=_bearer(result), json=body)
    assert replacement.status == 200 and len(set(replacement.json()["codes"])) == 8
    assert (await service_client.post(CODES, headers=_bearer(result), json=body)).status == 403
    recovered = await service_client.post(RECOVER, json={
        "username": owner["username"], "password": owner["password"],
        "code": replacement.json()["codes"][0],
    })
    assert recovered.status == 200 and "enrollment" in recovered.json()
    assert (await _login(service_client, owner)).status == 403


async def test_passkeys_pending_budget_releases_on_cancellation(service_client, pgsql):
    # Concurrent requests can reach localhost over different loopback families.
    # Both trusted proxies must report the same client for a one-slot race.
    async def begin(address="198.51.100.76"):
        return await service_client.post(
            OPTIONS, headers={"X-Forwarded-For": address}, json={"purpose": "sign_in"},
        )

    for _ in range(63):
        pending = await begin()
        assert pending.status == 200
    last = await asyncio.gather(begin(), begin())
    assert sorted(result.status for result in last) == [200, 429]
    assert (await begin("198.51.100.77")).status == 200
    assert (await begin()).status == 429
    challenge = next(r.json()["challenge"] for r in last if r.status == 200)
    cancelled = await service_client.post("/api/v0/auth/passkeys/cancel", json={
        "purpose": "sign_in", "challenge": challenge,
    })
    assert cancelled.status == 204
    assert (await begin()).status == 200
    assert (await begin()).status == 429


async def test_passkeys_share_password_device_bindings_only_on_login(service_client, pgsql, tmp_path):
    from test_devices import CLIENT, _list as devices, _login as password

    owner, _ = await _two_sessions(service_client, pgsql)
    key = Credential(tmp_path / "key")
    await _register(service_client, owner, key, "Phone")
    options = await _options(service_client, "confirm", _auth(owner), action="totp_enroll")
    confirm = key.assertion(options, purpose="confirm")
    assert (await service_client.post(FINISH, json={**confirm, "device": CLIENT})).status == 400
    login = key.assertion(await _options(service_client, "sign_in"))
    for bad in (None, {}, {**CLIENT, "binding": "bad"}):
        assert (await service_client.post(FINISH, json={**login, "device": bad})).status == 400
    first = await service_client.post(FINISH, json={**login, "device": CLIENT})
    assert first.status == 200
    binding = first.json()["device_binding"]
    second = await password(service_client, owner, binding=binding)
    assert second.status == 200 and "device_binding" not in second.json()
    again = key.assertion(await _options(service_client, "sign_in"), count=2)
    third = await service_client.post(FINISH, json={**again, "device": {**CLIENT, "binding": binding}})
    assert third.status == 200 and "device_binding" not in third.json()
    current, = [d for d in await devices(service_client, _bearer(third)) if d["current"]]
    assert current["name"] == CLIENT["name"]
    assert {s["id"] for s in current["sessions"]} == {
        result.json()["session_id"] for result in (first, second, third)
    }
