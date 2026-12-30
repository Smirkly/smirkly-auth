import asyncio
import base64
import hashlib
import json
import secrets
import subprocess

from test_mfa import _proof
from test_auth_context_sessions import _two_sessions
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
