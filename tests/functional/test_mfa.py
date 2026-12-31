import asyncio

from test_auth_context_sessions import _two_sessions
from test_devices import _auth, _bearer

PROOFS = "/api/v0/users/me/action-proofs"
CODES = "/api/v0/users/me/recovery-codes"


async def _proof(client, owner, action, **extra):
    response = await client.post(PROOFS, headers=_auth(owner), json={
        "action": action, "password": owner["password"], **extra,
    })
    assert response.status == 200
    assert "Set-Cookie" not in response.headers
    assert response.headers["Cache-Control"] == "no-store"
    assert response.json()["expires_in"] == 300
    return response.json()["proof"]


async def test_enrollment_consumes_only_one_matching_proof(service_client, pgsql):
    owner, other = await _two_sessions(service_client, pgsql)

    async def enroll(proof, headers):
        return await service_client.post(ENROLL, json={"proof": proof}, headers=headers)

    for action, fields in [("recovery_codes", {}), ("totp_enroll", {"target": "other"})]:
        wrong = await _proof(service_client, owner, action, **fields)
        assert (await enroll(wrong, _auth(owner))).status == 403
    proof = await _proof(service_client, owner, "totp_enroll")
    assert (await enroll(proof, _bearer(other))).status == 403
    results = await asyncio.gather(*(enroll(proof, _auth(owner)) for _ in range(2)))
    assert sorted(result.status for result in results) == [200, 403]
    success = next(result for result in results if result.status == 200)
    assert success.headers["Cache-Control"] == "no-store"
    assert set(success.json()) == {"enrollment", "secret", "expires_in"}
    assert (await enroll(proof, _auth(owner))).status == 403


ENROLL = "/api/v0/users/me/totp/enroll"
CONFIRM = "/api/v0/users/me/totp/confirm"
RECOVER = "/api/v0/auth/totp/recover"
TOKEN = "/api/v0/auth/token"


def _totp(secret, step):
    import base64
    import hmac
    digest = hmac.digest(base64.b32decode(secret), step.to_bytes(8, "big"), "sha1")
    offset = digest[-1] & 15
    value = int.from_bytes(digest[offset:offset + 4], "big") & 0x7fffffff
    return f"{value % 1000000:06}"


async def _login(client, owner, **extra):
    return await client.post(TOKEN, json={
        "type": "password", "username": owner["username"],
        "password": owner["password"], **extra,
    })


async def test_totp_requires_first_code_and_recovery_only_allows_rebinding(service_client, pgsql):
    import time
    owner, other = await _two_sessions(service_client, pgsql)
    proof = await _proof(service_client, owner, "totp_enroll")
    start = await service_client.post(ENROLL, headers=_auth(owner), json={"proof": proof})
    assert start.status == 200
    secret = start.json()["secret"]
    assert (await _login(service_client, owner)).status == 200
    step = int(time.time()) // 30
    first = _totp(secret, step)
    confirm = {"enrollment": start.json()["enrollment"], "totp": first}
    assert (await service_client.post(CONFIRM, headers=_bearer(other), json=confirm)).status == 403
    result = await service_client.post(CONFIRM, headers=_auth(owner), json=confirm)
    assert result.status == 200
    codes = result.json()["codes"]
    assert len(set(codes)) == 8
    for extra in ({}, {"totp": first}):
        denied = await _login(service_client, owner, **extra)
        assert denied.status == 403
        assert "Set-Cookie" not in denied.headers
        assert "tokens" not in denied.json()
    challenge = await service_client.post(PROOFS, headers=_auth(owner), json={
        "action": "totp_disable", "password": owner["password"],
    })
    assert challenge.status == 403
    assert challenge.json()["code"] == "auth.mfa_required"
    valid = _totp(secret, step + 1)
    attempts = await asyncio.gather(*(_login(service_client, owner, totp=valid) for _ in range(2)))
    assert sorted(result.status for result in attempts) == [200, 403]

    async def recover():
        return await service_client.post(RECOVER, json={
            "username": owner["username"], "password": owner["password"], "code": codes[0],
        })

    attempts = await asyncio.gather(recover(), recover())
    assert sorted(result.status for result in attempts) == [200, 403]
    recovery = next(response for response in attempts if response.status == 200)
    assert "Set-Cookie" not in recovery.headers
    assert set(recovery.json()) == {"enrollment", "secret", "expires_in"}
    assert (await _login(service_client, owner)).status == 403
    new_secret = recovery.json()["secret"]
    new_step = int(time.time()) // 30
    finish = {
        "enrollment": recovery.json()["enrollment"],
        "totp": _totp(new_secret, new_step),
    }
    reset = await service_client.post(RECOVER + "/confirm", json=finish)
    assert reset.status == 200
    assert "tokens" not in reset.json()
    assert "Set-Cookie" not in reset.headers
    assert (await service_client.post(RECOVER + "/confirm", json=finish)).status == 403
    assert (await recover()).status == 403
    assert (await service_client.get("/api/v0/users/me", headers=_auth(owner))).status == 401
    assert (await _login(service_client, owner, totp=_totp(new_secret, new_step + 1))).status == 200


async def test_device_trust_is_separate_from_binding_and_limited_to_sign_in(service_client, pgsql):
    import time
    from test_devices import CLIENT, DEVICES, _list
    owner, _ = await _two_sessions(service_client, pgsql)
    login = await _login(service_client, owner, device=CLIENT)
    binding = login.json()["device_binding"]
    owner["access_token"] = login.json()["tokens"]["access_token"]
    current, = [d for d in await _list(service_client, _auth(owner)) if d["current"]]
    proof = await _proof(service_client, owner, "totp_enroll")
    start = await service_client.post(ENROLL, headers=_auth(owner), json={"proof": proof})
    secret = start.json()["secret"]
    step = int(time.time()) // 30
    confirm = await service_client.post(CONFIRM, headers=_auth(owner), json={
        "enrollment": start.json()["enrollment"], "totp": _totp(secret, step),
    })
    assert confirm.status == 200
    path = f"{DEVICES}/{current['id']}/trust"
    target = current["id"]
    proof = await _proof(service_client, owner, "device_trust", target=target,
                         totp=_totp(secret, step + 1))
    grant = await service_client.post(path, headers=_auth(owner), json={"proof": proof})
    assert grant.status == 200
    assert grant.json()["expires_in"] == 30 * 86400
    token = grant.json()["trust_token"]
    device = {**CLIENT, "binding": binding}
    assert (await _login(service_client, owner, device=device)).status == 403
    wrong = {**CLIENT, "binding": "a" * 43}
    assert (await _login(service_client, owner, device=wrong, trust_token=token)).status == 403
    allowed = await _login(service_client, owner, device=device, trust_token=token)
    assert allowed.status == 200
    trusted, = [d for d in await _list(service_client, _bearer(allowed)) if d["trusted"]]
    assert trusted["id"] == target
    assert trusted["trusted_until"].endswith("Z")
    extra = await service_client.post(PROOFS, headers=_bearer(allowed), json={
        "action": "recovery_codes", "password": owner["password"],
    })
    assert extra.status == 403
    assert (await service_client.delete(path, headers=_auth(owner))).status == 204
    assert (await _login(service_client, owner, device=device, trust_token=token)).status == 403
    assert (await service_client.get(DEVICES, headers=_bearer(allowed))).status == 200


async def test_proof_expiry_owner_rotation_and_form_precedence(service_client, pgsql):
    from test_auth_context_sessions import _create_signed_in_user, _refresh
    owner = await _create_signed_in_user(service_client, pgsql)
    another = await _create_signed_in_user(service_client, pgsql)
    assert (await service_client.post(PROOFS, data="{}")).status == 415
    for extra in ({"target": None}, {"totp": "12345"}, {"extra": "value"}):
        response = await service_client.post(PROOFS, json={
            "action": "totp_enroll", "password": owner["password"], **extra,
        })
        assert response.status == 400
    proof = await _proof(service_client, owner, "totp_enroll")
    body = {"proof": proof}
    assert (await service_client.post(ENROLL, headers=_auth(another), json=body)).status == 403
    cursor = pgsql["auth"].cursor()
    cursor.execute("UPDATE action_proofs SET expires_at = now() WHERE session_id = %s",
                   (owner["session_id"],))
    assert cursor.rowcount == 1
    assert (await service_client.post(ENROLL, headers=_auth(owner), json=body)).status == 403
    current = {"proof": await _proof(service_client, owner, "totp_enroll")}
    rotated = await _refresh(service_client, owner["refresh_cookie"])
    assert rotated.status == 200
    assert (await service_client.post(ENROLL, headers=_auth(owner), json=current)).status == 401
    assert (await service_client.post(ENROLL, headers=_bearer(rotated), json=current)).status == 403


async def test_totp_throttling_and_disable_require_a_live_additional_factor(service_client, pgsql):
    import time
    from test_auth_context_sessions import _create_signed_in_user
    owner = await _create_signed_in_user(service_client, pgsql)
    headers = _auth(owner)
    proof = await _proof(service_client, owner, "totp_enroll")
    start = await service_client.post(ENROLL, headers=headers, json={"proof": proof})
    stale = await _proof(service_client, owner, "totp_disable")
    seed = start.json()["secret"]
    step = int(time.time()) // 30
    first = _totp(seed, step)
    data = {"enrollment": start.json()["enrollment"], "totp": first}
    result = await service_client.post(CONFIRM, headers=headers, json=data)
    assert result.status == 200
    disable = "/api/v0/users/me/totp/disable"
    assert (await service_client.post(disable, headers=headers, json={"proof": stale})).status == 403
    denied = await service_client.post(TOKEN, headers=headers, json={
        "type": "reauthentication", "password": owner["password"],
    })
    assert denied.status == 403
    assert "Set-Cookie" not in denied.headers
    for _ in range(5):
        assert (await _login(service_client, owner, totp=first)).status == 403
    next_code = _totp(seed, step + 1)
    assert (await _login(service_client, owner, totp=next_code)).status == 429
    cursor = pgsql["auth"].cursor()
    cursor.execute("""
        UPDATE factor_failures SET reset_at = now()
         WHERE user_id = (SELECT id FROM users WHERE username = %s)
    """, (owner["username"],))
    fresh = await _proof(service_client, owner, "totp_disable", totp=next_code)
    assert (await service_client.post(disable, headers=headers, json={"proof": fresh})).status == 204
    assert (await _login(service_client, owner)).status == 200


async def test_password_reset_does_not_remove_mfa_or_finish_pending_recovery(service_client, pgsql):
    import time
    from test_auth_context_sessions import _create_signed_in_user
    from test_password_reset import _latest_reset_token
    owner = await _create_signed_in_user(service_client, pgsql)
    proof = await _proof(service_client, owner, "totp_enroll")
    start = await service_client.post(ENROLL, headers=_auth(owner), json={"proof": proof})
    step = int(time.time()) // 30
    result = await service_client.post(CONFIRM, headers=_auth(owner), json={
        "enrollment": start.json()["enrollment"], "totp": _totp(start.json()["secret"], step),
    })
    assert result.status == 200
    claim = await service_client.post(RECOVER, json={
        "username": owner["username"], "password": owner["password"], "code": result.json()["codes"][0],
    })
    assert claim.status == 200
    email = owner["email"]
    reset = "/api/v0/auth/password/reset/"
    assert (await service_client.post(reset + "request", json={"email": email})).status == 204
    owner["password"] = "NewStrongPass123!"
    changed = await service_client.post(reset + "confirm", json={
        "email": email, "token": _latest_reset_token(pgsql, email), "new_password": owner["password"],
    })
    assert changed.status == 204
    invalidated = await service_client.post(RECOVER + "/confirm", json={
        "enrollment": claim.json()["enrollment"], "totp": _totp(claim.json()["secret"], step),
    })
    assert invalidated.status == 403
    assert (await _login(service_client, owner)).status == 403
    valid = await _login(service_client, owner, totp=_totp(start.json()["secret"], step + 1))
    assert valid.status == 200


async def test_reissue_invalidates_a_reserved_code_and_unclaimed_siblings(service_client, pgsql):
    import time
    from test_auth_context_sessions import _create_signed_in_user

    owner = await _create_signed_in_user(service_client, pgsql)
    headers = _auth(owner)
    proof = await _proof(service_client, owner, "totp_enroll")
    start = await service_client.post(ENROLL, headers=headers, json={"proof": proof})
    original = start.json()
    step = int(time.time()) // 30
    response = await service_client.post(CONFIRM, headers=headers, json={
        "enrollment": original["enrollment"], "totp": _totp(original["secret"], step),
    })
    previous = response.json()["codes"]
    cursor = pgsql["auth"].cursor()
    cursor.execute("""
        SELECT f.sealed_seed, c.verifier FROM users u
          JOIN totp_factors f ON u.id = f.user_id JOIN recovery_codes c ON c.user_id = u.id
         WHERE u.username = %s
    """, (owner["username"],))
    stored = cursor.fetchall()
    assert len(stored) == 8
    assert all(original["secret"] not in sealed and verifier not in previous
               for sealed, verifier in stored)

    async def recover(code):
        return await service_client.post(RECOVER, json={
            "username": owner["username"], "password": owner["password"], "code": code,
        })

    pending = await recover(previous[0])
    assert pending.status == 200
    replace = await _proof(service_client, owner, "recovery_codes",
                           totp=_totp(original["secret"], step + 1))
    replacement = await service_client.post(CODES, headers=headers, json={"proof": replace})
    assert replacement.status == 200
    old = await service_client.post(RECOVER + "/confirm", json={
        "enrollment": pending.json()["enrollment"],
        "totp": _totp(pending.json()["secret"], step),
    })
    assert old.status == 403
    assert (await recover(previous[1])).status == 403
    latest = await recover(replacement.json()["codes"][0])
    assert latest.status == 200
    cursor.execute("""
        UPDATE totp_enrollments SET expires_at = now()
         WHERE user_id = (SELECT id FROM users WHERE username = %s)
    """, (owner["username"],))
    expired = await service_client.post(RECOVER + "/confirm", json={
        "enrollment": latest.json()["enrollment"], "totp": _totp(latest.json()["secret"], step),
    })
    assert expired.status == 403
    assert (await recover(replacement.json()["codes"][0])).status == 200


async def test_recovery_codes_require_an_active_authenticator(service_client, pgsql):
    owner, _ = await _two_sessions(service_client, pgsql)
    proof = await _proof(service_client, owner, "recovery_codes")
    denied = await service_client.post(CODES, headers=_auth(owner), json={"proof": proof})
    assert denied.status == 403 and "codes" not in denied.json()
