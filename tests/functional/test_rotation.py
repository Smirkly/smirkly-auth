"""A second Auth process shares only the isolated PostgreSQL test database."""

from contextlib import contextmanager
import http.client
import json
from pathlib import Path
import secrets
import subprocess
import tempfile
import time

import pytest
import yaml

from test_email_identity import EMAIL, _latest_code, _register
from test_password_reset import _latest_reset_token
from test_auth_context_sessions import _create_signed_in_user, _refresh_cookie_header


@pytest.fixture
def replica(service_binary, service_config_path_temp, choose_free_port, tmp_path):
    @contextmanager
    def run(document, private_key):
        config = yaml.safe_load(service_config_path_temp.read_text())
        components = config["components_manager"]["components"]
        port, monitor = choose_free_port(), choose_free_port()
        for listener, number in (("listener", port), ("listener-monitor", monitor)):
            components["server"][listener].update(port=number, address="127.0.0.1")
        components["logging"]["loggers"]["default"] = {
            "file_path": "@stderr", "level": "warning",
        }
        directory = Path(tempfile.mkdtemp(dir=tmp_path))
        pem, secdist = directory / "key.pem", directory / "secdist.json"
        pem.touch(mode=0o600)
        pem.write_bytes(private_key)
        secdist.touch(mode=0o600)
        secdist.write_text(json.dumps(document))
        components["auth-security"]["jwt"]["private-key-path"] = str(pem)
        components["default-secdist-provider"]["config"] = str(secdist)
        path = directory / "replica.yaml"
        path.write_text(yaml.safe_dump(config))
        process = subprocess.Popen(
            [service_binary.resolve(), "--config", path],
            cwd=directory, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )

        def call(route, *, cookie=None, token=None, ready=False, body=None):
            conn = http.client.HTTPConnection("127.0.0.1", monitor if ready else port, timeout=3)
            try:
                if body:
                    conn.request("POST", route, json.dumps(body), {"Content-Type": "application/json"})
                elif cookie:
                    conn.request("POST", route, '{"type":"refresh_token"}',
                                 {"Cookie": cookie, "Content-Type": "application/json"})
                else:
                    conn.request("GET", route, headers={"Authorization": f"Bearer {token}"} if token else {})
                response = conn.getresponse()
                data = response.read()
                return response, json.loads(data) if data else None
            finally:
                conn.close()

        try:
            deadline = time.monotonic() + 30
            while process.poll() is None and time.monotonic() < deadline:
                try:
                    # The monitor listener can serve readiness before userver
                    # starts accepting connections on the public listener.
                    if (call("/health/ready", ready=True)[0].status == 200
                            and call("/.well-known/jwks.json")[0].status == 200):
                        break
                except (OSError, http.client.HTTPException):
                    pass
                time.sleep(0.05)
            else:
                pytest.fail("Rotation replica never became ready", pytrace=False)
            yield call
        finally:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
            pem.unlink()
            secdist.unlink()

    return run


async def test_rotation_and_retirement(
    service_client, pgsql, replica, service_secdist_path, service_source_dir,
):
    path = "/api/v0/auth/token"
    me = "/api/v0/users/me"
    owner = await _create_signed_in_user(service_client, pgsql)
    jwks = "/.well-known/jwks.json"
    old, = (await service_client.get(jwks)).json()["keys"]
    private = subprocess.check_output(["openssl", "genrsa", "2048"], stderr=subprocess.DEVNULL)
    public = subprocess.check_output(["openssl", "rsa", "-pubout"], input=private,
                                     stderr=subprocess.DEVNULL).decode()
    old_public = service_source_dir / "third_party/cpp-jwt/examples/rsa_256/jwtRS256.key.pub"
    document = json.loads(service_secdist_path.read_text())
    auth = document["auth"]
    auth["rotation"] = {
        "jwt": {"kid": "next", "public_key": public,
                "verify": [{"kid": old["kid"], "public_key": old_public.read_text()}]},
        "previous_refresh_token_pepper": auth["refresh_token_pepper"],
    }
    auth["refresh_token_pepper"] = secrets.token_urlsafe(32)
    peer = await _create_signed_in_user(service_client, pgsql)
    with replica(document, private) as call:
        keys = call(jwks)[1]["keys"]
        assert {k["kid"] for k in keys} == {"next", old["kid"]}
        assert all(set(k) == {"kid", "use", "alg", "kty", "n", "e"} for k in keys)
        authorized, _ = call(me, token=owner["access_token"])
        assert authorized.status == 200
        response, rotated = call(path, cookie=owner["refresh_cookie"])
        assert response.status == 200
        authorized, _ = call(me, token=rotated["tokens"]["access_token"])
        assert authorized.status == 200
        replay = call(path, cookie=owner["refresh_cookie"])[0]
        assert replay.status == 400
        denied, _ = call(path, cookie=_refresh_cookie_header(response))
        assert denied.status == 400
        # Keep both versions up through the handoff so the very same live
        # session can distinguish key retirement from session revocation.
        auth["rotation"] = {"jwt": {"kid": "next", "public_key": public, "verify": []}}
        with replica(document, private) as retired:
            assert [key["kid"] for key in retired(jwks)[1]["keys"]] == ["next"]
            assert call(me, token=peer["access_token"])[0].status == 200
            assert retired(me, token=peer["access_token"])[0].status == 401
            assert retired(path, cookie=peer["refresh_cookie"])[0].status == 400
            response, rotated = call(path, cookie=peer["refresh_cookie"])
            assert response.status == 200
            authorized, body = retired(me, token=rotated["tokens"]["access_token"])
            if authorized.status != 200:
                pytest.fail(f"JWT handoff failed: {authorized.status} {body.get('code')}", pytrace=False)
            refreshed, _ = retired(path, cookie=_refresh_cookie_header(response))
            assert refreshed.status == 200


async def test_verification_and_reset_use_independent_overlap(
    service_client, pgsql, replica, service_secdist_path, service_source_dir,
):
    await _register(service_client)
    owner = await _create_signed_in_user(service_client, pgsql)
    reset = "/api/v0/auth/password/reset/"
    requested = await service_client.post(reset + "request", json={"email": owner["email"]})
    assert requested.status == 204
    code = _latest_code(pgsql)
    token = _latest_reset_token(pgsql, owner["email"])
    private = service_source_dir / "third_party/cpp-jwt/examples/rsa_256/jwtRS256.key"
    document = json.loads(service_secdist_path.read_text())
    auth = document["auth"]
    auth["rotation"] = {
        "reset_token_pepper": secrets.token_urlsafe(32),
        "previous_reset_token_pepper": auth["refresh_token_pepper"],
        "previous_verification_code_pepper": auth["verification_code_pepper"],
    }
    auth["verification_code_pepper"] = secrets.token_urlsafe(32)
    auth["refresh_token_pepper"] = secrets.token_urlsafe(32)
    with replica(document, private.read_bytes()) as call:
        verified, _ = call("/api/v0/auth/email/verify", body={"email": EMAIL, "code": code})
        assert verified.status == 204
        confirmed, _ = call(reset + "confirm", body={
            "email": owner["email"], "token": token, "new_password": "Orange light in June",
        })
        assert confirmed.status == 204


async def test_pending_budget_serializes_old_and_new_writers(
    pgsql, replica, service_secdist_path, service_source_dir,
):
    from concurrent.futures import ThreadPoolExecutor
    from test_devices import CLIENT

    private = (service_source_dir / "third_party/cpp-jwt/examples/rsa_256/jwtRS256.key").read_bytes()
    document = json.loads(service_secdist_path.read_text())
    auth = document["auth"]
    with replica(document, private) as old:
        auth["rotation"] = {
            "previous_binding_pepper": auth["refresh_token_pepper"],
            "binding_pepper": secrets.token_urlsafe(),
            "previous_refresh_token_pepper": auth["refresh_token_pepper"],
        }
        auth["refresh_token_pepper"] = secrets.token_urlsafe()
        with replica(document, private) as new, ThreadPoolExecutor(2) as pool:
            for path, body in (("/api/v0/auth/qr", {"action": "create", "device": CLIENT}),
                               ("/api/v0/auth/passkeys/options", {"purpose": "sign_in"})):
                for _ in range(63):
                    assert old(path, body=body)[0].status == 200
                jobs = [pool.submit(call, path, body=body) for call in (old, new)]
                assert sorted(job.result()[0].status for job in jobs) == [200, 429]
                for call in (old, new):
                    assert call(path, body=body)[0].status == 429
