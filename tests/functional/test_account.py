import asyncio
import uuid

import pytest

from test_auth_context_sessions import _create_signed_in_user, _two_sessions
from test_devices import EVENTS, TOKEN, _auth, _bearer
from test_mfa import _proof

ME = "/api/v0/users/me"
ACCOUNT = ME + "/account"


async def _change(client, owner, action, target=None):
    fields = {} if target is None else {"target": target}
    proof = await _proof(client, owner, action, **fields)
    return await client.post(ACCOUNT, headers=_auth(owner), json={
        "action": action, "proof": proof, **fields,
    })


async def _login(client, owner, **identifier):
    return await client.post(TOKEN, json={
        "type": "password", "password": owner["password"], **identifier,
    })


async def _events(client, headers):
    result = await client.get(EVENTS, headers=headers)
    assert result.status == 200
    return [event["type"] for event in result.json()["events"]]


async def test_username_belongs_to_one_owner_without_changing_user_id(service_client, pgsql):
    owner, second = await _two_sessions(service_client, pgsql)
    foreign = await _create_signed_in_user(service_client, pgsql)
    subject = second.json()["user"]["id"]
    name = "alias_" + uuid.uuid4().hex[:12]
    proof = await _proof(service_client, owner, "username_change", target=name)
    payload = {"action": "username_change", "target": name.upper(), "proof": proof}
    for headers in (_auth(foreign), _bearer(second)):
        assert (await service_client.post(ACCOUNT, headers=headers, json=payload)).status == 403
    result = await service_client.post(ACCOUNT, headers=_auth(owner), json=payload)
    assert result.status == 204
    assert "Set-Cookie" not in result.headers
    current = await service_client.get(ME, headers=_bearer(second))
    assert current.json()["user"]["id"] == subject
    assert current.json()["user"]["username"] == name
    assert (await _login(service_client, owner, username=owner["username"])).status == 400
    assert (await _login(service_client, owner, username=name)).json()["user"]["id"] == subject
    assert (await _change(service_client, foreign, "username_change", name)).status == 409
    assert (await _events(service_client, _auth(owner))).count("username_changed") == 1
    assert "username_changed" not in await _events(service_client, _auth(foreign))


async def test_phone_replacement_never_proves_ownership(service_client, pgsql):
    owner = await _create_signed_in_user(service_client, pgsql)
    foreign = await _create_signed_in_user(service_client, pgsql)
    first, second = "+12125550101", "+12125550102"
    result = await _change(service_client, owner, "phone_change", first)
    assert result.status == 204
    login = await _login(service_client, owner, phone="+1 (212) 555-0101")
    assert login.status == 200 and login.json()["user"]["is_phone_verified"] is False
    assert (await _change(service_client, foreign, "phone_change", first)).status == 409
    assert (await _change(service_client, owner, "phone_change", second)).status == 204
    assert (await _login(service_client, owner, phone=first)).status == 400
    assert (await _change(service_client, owner, "phone_remove", first)).status == 409
    assert (await _login(service_client, owner, phone=second)).status == 200
    assert (await _change(service_client, owner, "phone_remove", second)).status == 204
    assert (await _login(service_client, owner, phone=second)).status == 400
    current = (await service_client.get(ME, headers=_bearer(login))).json()["user"]
    assert "phone" not in current and current["is_phone_verified"] is False
    events = await _events(service_client, _auth(owner))
    assert events.count("phone_changed") == 2 and events.count("phone_removed") == 1


def _address():
    return "new-" + uuid.uuid4().hex[:12] + "@example.com"


async def _start_email(client, pgsql, owner, email):
    response = await _change(client, owner, "email_change", email)
    assert response.status == 200 and "Set-Cookie" not in response.headers
    request_id = response.json()["request_id"]
    cursor = pgsql["auth"].cursor()
    cursor.execute("""
        SELECT payload->>'code' FROM email_outbox
        WHERE template = 'verification_code' AND correlation_id = %s AND to_email = %s
    """, (request_id, email))
    return {"action": "email_confirm", "request_id": request_id, "code": cursor.fetchone()[0]}


async def test_email_cutover_preserves_subject_and_cancels_old_reset(service_client, pgsql):
    from test_session_races import _request_reset

    owner, second = await _two_sessions(service_client, pgsql)
    target = _address()
    pending = await _start_email(service_client, pgsql, owner, target)
    assert (await _login(service_client, owner, email=target)).status == 400
    assert (await _login(service_client, owner, email=owner["email"])).status == 200
    reset = await _request_reset(service_client, pgsql, owner["email"], "Bright autumn moon!")
    wrong_session = await service_client.post(ACCOUNT, headers=_bearer(second), json=pending)
    assert wrong_session.status == 410
    confirmed = await asyncio.gather(*(
        service_client.post(ACCOUNT, headers=_auth(owner), json=pending) for _ in range(2)
    ))
    assert sorted(result.status for result in confirmed) == [204, 410]
    assert (await _login(service_client, owner, email=owner["email"])).status == 400
    assert (await _login(service_client, owner, email=target.upper())).status == 200
    current = (await service_client.get(ME, headers=_bearer(second))).json()["user"]
    assert current["email"] == target and current["is_email_verified"] is True
    assert current["id"] == second.json()["user"]["id"]
    for email in (owner["email"], target):
        result = await service_client.post("/api/v0/auth/password/reset/confirm",
                                           json={**reset, "email": email})
        assert result.status in (400, 410)
    assert (await _events(service_client, _auth(owner))).count("email_changed") == 1


async def test_only_latest_unexpired_uncancelled_email_can_be_bound(service_client, pgsql):
    owner, second = await _two_sessions(service_client, pgsql)
    another = {**owner, "access_token": second.json()["tokens"]["access_token"]}
    earlier = await _start_email(service_client, pgsql, owner, _address())
    later = await _start_email(service_client, pgsql, owner, _address())
    assert (await _change(service_client, another, "email_cancel", earlier["request_id"])).status == 410
    assert (await _change(service_client, another, "email_cancel", later["request_id"])).status == 204
    denied = await _change(service_client, owner, "email_change", _address())
    assert denied.status == 429
    for stale in (earlier, later):
        assert (await service_client.post(ACCOUNT, headers=_auth(owner), json=stale)).status == 410
    assert (await _login(service_client, owner, email=owner["email"])).status == 200
    assert (await _events(service_client, _auth(owner))).count("email_change_cancelled") == 1


async def test_expired_request_and_wrong_codes_leave_contact_unchanged(service_client, pgsql):
    owner = await _create_signed_in_user(service_client, pgsql)
    expired = await _start_email(service_client, pgsql, owner, _address())
    pgsql["auth"].cursor().execute("UPDATE email_changes SET expires_at = now() WHERE id = %s",
                                   (expired["request_id"],))
    assert (await service_client.post(ACCOUNT, headers=_auth(owner), json=expired)).status == 410
    active = await _start_email(service_client, pgsql, owner, _address())
    wrong = {**active, "code": "111111" if active["code"] == "000000" else "000000"}
    for _ in range(2):
        assert (await service_client.post(ACCOUNT, headers=_auth(owner), json=wrong)).status == 400
    assert (await service_client.post(ACCOUNT, headers=_auth(owner), json=active)).status == 429
    assert (await _login(service_client, owner, email=owner["email"])).status == 200


async def test_competing_legacy_accounts_cannot_bind_the_same_address(service_client, pgsql):
    owners = [await _create_signed_in_user(service_client, pgsql) for _ in range(2)]
    target = _address()
    pending = []
    for owner in owners:
        pgsql["auth"].cursor().execute(
            "UPDATE users SET email = NULL, is_email_verified = FALSE WHERE username = %s",
            (owner["username"],),
        )
        pending.append(await _start_email(service_client, pgsql, owner, target))
    results = await asyncio.gather(*(
        service_client.post(ACCOUNT, headers=_auth(owner), json=payload)
        for owner, payload in zip(owners, pending)
    ))
    assert sorted(result.status for result in results) == [204, 409]
    for owner, result in zip(owners, results):
        current = (await service_client.get(ME, headers=_auth(owner))).json()["user"]
        assert current.get("email") == (target if result.status == 204 else None)
        assert current["is_email_verified"] == (result.status == 204)


RESTORE = "/api/v0/auth/account/restore"


async def _restore(client, owner, action, **fields):
    return await client.post(RESTORE, json={
        "action": action, "username": owner["username"], "password": owner["password"], **fields,
    })


@pytest.mark.parametrize("suspend,restore,other,event", [
    ("account_deactivate", "reactivate", "cancel_deletion", "account_reactivated"),
    ("account_delete", "cancel_deletion", "reactivate", "deletion_cancelled"),
])
async def test_suspension_requires_explicit_return_and_fresh_login(
    service_client, monitor_client, pgsql, suspend, restore, other, event,
):
    from test_auth_context_sessions import _assert_refresh_cookie, _refresh, _refresh_cookie_header
    from test_chat_access import _check
    from test_session_races import _request_reset

    owner, second = await _two_sessions(service_client, pgsql)
    foreign = await _create_signed_in_user(service_client, pgsql)
    reset = await _request_reset(service_client, pgsql, owner["email"], "Bright autumn moon!")
    stop = await _change(service_client, owner, suspend)
    assert stop.status == (200 if suspend == "account_delete" else 204)
    _assert_refresh_cookie(stop)
    for token in (owner["access_token"], second.json()["tokens"]["access_token"]):
        await _check(monitor_client, token, 401)
        assert (await service_client.get(ME, headers=_auth({"access_token": token}))).status == 401
    await _check(monitor_client, foreign["access_token"], 204)
    assert (await _refresh(service_client, owner["refresh_cookie"])).status == 400
    assert (await _login(service_client, owner, email=owner["email"])).status == 400
    reset_path = "/api/v0/auth/password/reset/"
    request = await service_client.post(reset_path + "request", json={"email": owner["email"]})
    assert request.status == 204
    cursor = pgsql["auth"].cursor()
    cursor.execute("""
        SELECT count(*) FROM email_outbox
        WHERE template = 'password_reset' AND to_email = %s
    """, (owner["email"],))
    assert cursor.fetchone()[0] == 1  # Only the original pre-suspension reset.
    assert (await service_client.post(reset_path + "confirm", json=reset)).status == 400
    assert (await _change(service_client, foreign, "username_change", owner["username"])).status == 409
    assert (await _change(service_client, foreign, "email_change", owner["email"])).status == 409
    assert (await _restore(service_client, owner, other)).status == 400
    returns = await asyncio.gather(*(_restore(service_client, owner, restore) for _ in range(2)))
    assert sorted(result.status for result in returns) == [204, 400]
    assert all("Set-Cookie" not in result.headers for result in returns)
    assert (await _refresh(service_client, _refresh_cookie_header(second))).status == 400
    await _check(monitor_client, owner["access_token"], 401)
    assert (await service_client.post("/api/v0/auth/password/reset/confirm", json=reset)).status == 410
    fresh = await _login(service_client, owner, email=owner["email"])
    assert fresh.status == 200 and fresh.json()["user"]["id"] == second.json()["user"]["id"]
    assert (await _events(service_client, _bearer(fresh))).count(event) == 1


async def test_deletion_deadline_retains_owner_and_prevents_reuse(service_client, pgsql):
    owner = await _create_signed_in_user(service_client, pgsql)
    stop = await _change(service_client, owner, "account_delete")
    assert stop.status == 200
    cursor = pgsql["auth"].cursor()
    cursor.execute("""
        SELECT extract(epoch FROM cancel_before)::bigint, cancel_before - clock_timestamp()
        FROM users WHERE username = %s AND deleted_at IS NULL
    """, (owner["username"],))
    deadline, remaining = cursor.fetchone()
    assert stop.json()["cancel_before"] == deadline
    assert 30 * 86400 - 10 < remaining.total_seconds() <= 30 * 86400
    cursor.execute("UPDATE users SET cancel_before = now() WHERE username = %s", (owner["username"],))
    assert (await _restore(service_client, owner, "cancel_deletion")).status == 400
    assert (await _restore(service_client, owner, "reactivate")).status == 400
    assert (await _login(service_client, owner, email=owner["email"])).status == 400
    result = await service_client.post("/api/v0/auth/sign-up", json={
        "username": owner["username"], "email": _address(), "password": owner["password"],
    })
    assert result.status == 409


async def test_suspended_password_login_and_wrong_return_are_rejected(service_client, pgsql):
    owner = await _create_signed_in_user(service_client, pgsql)
    assert (await _change(service_client, owner, "account_deactivate")).status == 204
    assert (await _login(service_client, owner, username=owner["username"])).status == 400
    assert (await _restore(service_client, owner, "reactivate", password="wrong")).status == 400
    assert (await _restore(service_client, owner, "reactivate")).status == 429
    assert (await _login(service_client, owner, email=owner["email"])).status == 400


async def test_account_request_shape_precedes_credentials(service_client):
    proof = "x" * 43
    for path, body in (
        (ACCOUNT, {"action": "username_change", "target": "!", "proof": proof}),
        (ACCOUNT, {"action": "email_change", "target": "invalid", "proof": proof}),
        (ACCOUNT, {"action": "email_cancel", "target": "not-a-uuid", "proof": proof}),
        (ACCOUNT, {"action": "email_confirm", "request_id": str(uuid.uuid4()), "code": "x"}),
        (ACCOUNT, {"action": "phone_change", "target": "123", "proof": proof}),
        (ACCOUNT, {"action": "account_delete", "proof": proof, "user_id": str(uuid.uuid4())}),
        (RESTORE, {"action": "reactivate", "username": "alice", "password": "x", "totp": "1234"}),
    ):
        result = await service_client.post(path, headers={"Authorization": "Bearer invalid"}, json=body)
        assert result.status == 400
        assert "Set-Cookie" not in result.headers
    for path in (ACCOUNT, RESTORE):
        assert (await service_client.post(path, data="{}")).status == 415
    missing = await service_client.post(ACCOUNT, json={"action": "account_delete", "proof": proof})
    assert missing.status == 401 and missing.headers["WWW-Authenticate"] == "Bearer"


@pytest.mark.parametrize("action,status", [
    ("username_change", 204), ("account_deactivate", 204), ("account_delete", 200),
])
async def test_password_sign_in_rechecks_identifier_and_status_after_waiting(
    service_client, pgsql, pgsql_local, action, status,
):
    from test_session_races import _race

    owner = await _create_signed_in_user(service_client, pgsql)
    fields = {"target": "new_" + uuid.uuid4().hex[:12]} if action == "username_change" else {}
    proof = await _proof(service_client, owner, action, **fields)
    changed, stale = await _race(
        pgsql_local, owner["username"],
        lambda: service_client.post(ACCOUNT, headers=_auth(owner),
                                    json={"action": action, "proof": proof, **fields}),
        lambda: _login(service_client, owner, username=owner["username"]),
    )
    assert changed.status == status
    assert stale.status == 400 and stale.json()["code"] == "auth.invalid_credentials"
    assert "Set-Cookie" not in stale.headers


async def test_return_requires_enrolled_factor_and_prevents_recovery_during_suspension(
    service_client, pgsql, tmp_path,
):
    import time
    from test_devices import CLIENT, DEVICES, _list
    from test_mfa import CONFIRM, ENROLL, RECOVER, _totp
    from test_passkeys import Credential, FINISH, _options, _register

    owner = await _create_signed_in_user(service_client, pgsql)
    bound = await _login(service_client, owner, username=owner["username"], device=CLIENT)
    assert bound.status == 200
    owner["access_token"] = bound.json()["tokens"]["access_token"]
    current, = [d for d in await _list(service_client, _auth(owner)) if d["current"]]
    credential = Credential(tmp_path / "key")
    await _register(service_client, owner, credential, "Laptop")
    proof = await _proof(service_client, owner, "totp_enroll")
    start = await service_client.post(ENROLL, headers=_auth(owner), json={"proof": proof})
    assert start.status == 200
    key = start.json()["secret"]
    step = int(time.time()) // 30
    first = await service_client.post(CONFIRM, headers=_auth(owner), json={
        "enrollment": start.json()["enrollment"], "totp": _totp(key, step),
    })
    assert first.status == 200
    options = await _options(service_client, "confirm", _auth(owner),
                             action="device_trust", target=current["id"])
    grant = await service_client.post(FINISH, headers=_auth(owner),
                                      json=credential.assertion(options, purpose="confirm"))
    assert grant.status == 200
    trusted = await service_client.post(f"{DEVICES}/{current['id']}/trust", headers=_auth(owner),
                                        json={"proof": grant.json()["proof"]})
    assert trusted.status == 200
    device = {**CLIENT, "binding": bound.json()["device_binding"]}

    async def trusted_login():
        return await _login(service_client, owner, email=owner["email"], device=device,
                            trust_token=trusted.json()["trust_token"])

    assert (await trusted_login()).status == 200
    proof = await _proof(service_client, owner, "account_deactivate", totp=_totp(key, step + 1))
    stop = await service_client.post(ACCOUNT, headers=_auth(owner), json={
        "action": "account_deactivate", "proof": proof,
    })
    assert stop.status == 204
    assert (await trusted_login()).status == 400
    recovery = await service_client.post(RECOVER, json={
        "username": owner["username"], "password": owner["password"], "code": first.json()["codes"][0],
    })
    assert recovery.status == 400 and "enrollment" not in recovery.json()
    assert (await _restore(service_client, owner, "reactivate")).status == 403
    replayed = await _restore(service_client, owner, "reactivate", totp=_totp(key, step + 1))
    assert replayed.status == 403 and replayed.json()["code"] == "auth.mfa_rejected"
    # Simulate the passage of a step in the isolated fixture without sleeping.
    pgsql["auth"].cursor().execute("""
        UPDATE totp_factors SET last_step = %s
        WHERE user_id = (SELECT id FROM users WHERE username = %s)
    """, (step - 2, owner["username"]))
    restored = await _restore(service_client, owner, "reactivate", totp=_totp(key, int(time.time()) // 30))
    assert restored.status == 204 and "Set-Cookie" not in restored.headers
    assert (await _login(service_client, owner, email=owner["email"])).status == 403
    assert (await trusted_login()).status == 403


async def test_username_restoration_preserves_sign_in_verification_requirement(service_client, pgsql):
    owner = await _create_signed_in_user(service_client, pgsql)
    assert (await _change(service_client, owner, "account_deactivate")).status == 204
    # The sign-in policy now requires verification of this user's address.
    pgsql["auth"].cursor().execute("UPDATE users SET is_email_verified = FALSE WHERE username = %s",
                                   (owner["username"],))
    assert (await _restore(service_client, owner, "reactivate", password="wrong")).status == 400
    result = await _restore(service_client, owner, "reactivate")
    assert result.status == 204 and "Set-Cookie" not in result.headers
    login = await _login(service_client, owner, username=owner["username"])
    assert login.status == 403 and login.json()["code"] == "auth.email_not_verified"
