import asyncio

import pytest

from test_auth_context_sessions import _assert_token_response, _create_signed_in_user
from test_devices import CLIENT, _auth, _bearer, _list
from test_mfa import _proof
from test_session_races import _race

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


async def _phone(client, account, qr, action, **extra):
    if action == "scan":
        extra["scan"] = qr["link"].split(".")[-1]
    return await client.post(QR, headers=_auth(account), json={
        "action": action, "id": qr["id"], **extra,
    })


async def test_scan_is_single_use_and_rejection_is_bound_to_the_scanner(service_client, pgsql):
    owner = await _create_signed_in_user(service_client, pgsql)
    other = await _create_signed_in_user(service_client, pgsql)
    qr = await _start(service_client)
    scan = await _phone(service_client, owner, qr, "scan")
    assert scan.status == 200
    assert "Set-Cookie" not in scan.headers
    assert scan.json() == {"state": "scanned", "username": owner["username"],
                           "match": qr["match"], "device": CLIENT}
    assert (await _phone(service_client, owner, qr, "scan")).status == 403
    assert (await _phone(service_client, other, qr, "reject")).status == 403
    assert (await _desktop(service_client, qr, "status")).json() == {"state": "scanned"}
    assert (await _phone(service_client, owner, qr, "reject")).json() == {"state": "rejected"}
    assert (await _desktop(service_client, qr, "status")).json() == {"state": "rejected"}
    assert len(await _list(service_client, _auth(owner))) == 1


async def _approve(client, account, qr):
    proof = await _proof(client, account, "qr_approve", target=qr["id"])
    response = await _phone(client, account, qr, "approve", match=qr["match"], proof=proof)
    assert response.status == 200
    assert response.json() == {"state": "approved"}
    assert "Set-Cookie" not in response.headers


async def test_one_new_family_only_after_match_and_specific_confirmation(service_client, pgsql):
    owner = await _create_signed_in_user(service_client, pgsql)
    qr = await _start(service_client)
    assert (await _phone(service_client, owner, qr, "scan")).status == 200
    assert (await _desktop(service_client, qr, "collect")).json() == {"state": "scanned"}
    wrong = await _proof(service_client, owner, "qr_approve", target="different")
    denied = await _phone(service_client, owner, qr, "approve", match=qr["match"], proof=wrong)
    assert denied.status == 403
    proof = await _proof(service_client, owner, "qr_approve", target=qr["id"])
    mismatch = "00000000" if qr["match"] != "00000000" else "11111111"
    denied = await _phone(service_client, owner, qr, "approve", match=mismatch, proof=proof)
    assert denied.status == 403
    assert (await _desktop(service_client, qr, "status")).json() == {"state": "scanned"}
    await _approve(service_client, owner, qr)
    assert len(await _list(service_client, _auth(owner))) == 1
    denied = await _desktop(service_client, qr, "collect", secret=qr["link"].split(".")[-1])
    assert denied.status == 403
    results = await asyncio.gather(*(_desktop(service_client, qr, "collect") for _ in range(2)))
    assert all(r.status == 200 for r in results)
    success, = [r for r in results if "Set-Cookie" in r.headers]
    _assert_token_response(success)
    assert success.json()["user"]["username"] == owner["username"]
    assert bool(success.json()["device_binding"])
    replay, = [r for r in results if r is not success]
    assert replay.json() == {"state": "collected"}
    assert (await _desktop(service_client, qr, "collect")).json() == {"state": "collected"}
    assert (await _phone(service_client, owner, qr, "status")).json() == {"state": "collected"}
    devices = await _list(service_client, _bearer(success))
    assert len({s["family_id"] for d in devices for s in d["sessions"]}) == 2
    assert len(await _list(service_client, _auth(owner))) == 2


@pytest.mark.parametrize("collect_first", [False, True])
async def test_cancel_racing_collection(service_client, pgsql, pgsql_local, collect_first):
    owner = await _create_signed_in_user(service_client, pgsql)
    qr = await _start(service_client)
    assert (await _phone(service_client, owner, qr, "scan")).status == 200
    await _approve(service_client, owner, qr)

    def collect():
        return _desktop(service_client, qr, "collect")

    def cancel():
        return _desktop(service_client, qr, "cancel")

    first, second = (collect, cancel) if collect_first else (cancel, collect)
    results = await _race(pgsql_local, qr["id"], first, second,
                          gate_sql="SELECT id FROM qr_sign_ins WHERE id = %s FOR UPDATE")
    assert all(r.status == 200 for r in results)
    final = "collected" if collect_first else "cancelled"
    assert sum("Set-Cookie" in r.headers for r in results) == int(collect_first)
    assert results[1].json() == {"state": final}
    assert (await _phone(service_client, owner, qr, "status")).json() == {"state": final}
    assert len(await _list(service_client, _auth(owner))) == 1 + int(collect_first)


@pytest.mark.parametrize("reason", ["expiry", "logout", "rotation"])
async def test_stale_approval_does_not_issue_credentials(service_client, pgsql, reason):
    from test_auth_context_sessions import _refresh

    owner = await _create_signed_in_user(service_client, pgsql)
    qr = await _start(service_client)
    assert (await _phone(service_client, owner, qr, "scan")).status == 200
    await _approve(service_client, owner, qr)
    cursor = pgsql["auth"].cursor()
    if reason == "expiry":
        cursor.execute("UPDATE qr_sign_ins SET expires_at = now() WHERE id = %s", (qr["id"],))
    elif reason == "rotation":
        assert (await _refresh(service_client, owner["refresh_cookie"])).status == 200
    else:
        logged_out = await service_client.delete(
            "/api/v0/users/me/sessions/" + owner["session_id"], headers=_auth(owner),
        )
        assert logged_out.status == 204
    for _ in range(2):
        denied = await _desktop(service_client, qr, "collect")
        assert denied.status == 200
        assert "Set-Cookie" not in denied.headers
        assert denied.json() == {"state": "expired" if reason == "expiry" else "cancelled"}
    cursor.execute("""
        SELECT count(DISTINCT token_family_id) FROM sessions JOIN users ON user_id = users.id
        WHERE username = %s
    """, (owner["username"],))
    assert cursor.fetchone() == (1,)


async def test_qr_validation_precedes_authorization(service_client):
    assert (await service_client.post(QR)).status == 415
    qr = await _start(service_client)
    for invalid in (
        {"action": "create", "device": {**CLIENT, "binding": "a" * 43}},
        {"action": "scan", "id": qr["id"], "scan": None},
        {"action": "approve", "id": qr["id"], "proof": "a" * 43},
        {"action": "reject", "id": "invalid"},
        {"action": "status", "id": qr["id"], "secret": None},
        {"action": "cancel", "id": qr["id"], "secret": "a" * 43, "other": 1},
    ):
        result = await service_client.post(QR, json=invalid)
        assert result.status == 400
        assert "Set-Cookie" not in result.headers
    absent = await service_client.post(QR, json={"action": "reject", "id": qr["id"]})
    assert absent.status == 401
    assert absent.headers["WWW-Authenticate"] == "Bearer"


async def test_live_qr_contract(service_client, service_source_dir, pgsql):
    import yaml
    from openapi_schema_validator import OAS30ReadValidator, oas30_format_checker

    spec = yaml.safe_load((service_source_dir / "openapi/auth-v0.yaml").read_text())
    root = OAS30ReadValidator(spec, format_checker=oas30_format_checker)
    operation = spec["paths"][QR]["post"]
    schema = operation["responses"]["200"]["content"]["application/json"]["schema"]
    response = root.evolve(schema=schema)
    owner = await _create_signed_in_user(service_client, pgsql)
    qr = await _start(service_client)
    payloads = [qr, (await _phone(service_client, owner, qr, "scan")).json()]
    await _approve(service_client, owner, qr)
    for action in ("status", "collect", "collect"):
        payloads.append((await _desktop(service_client, qr, action)).json())
    for i, body in enumerate(payloads):
        if not response.is_valid(body):
            pytest.fail(f"QR response #{i} violates the OpenAPI contract")


@pytest.mark.parametrize("suspend,restore,expected", [
    ("account_deactivate", "reactivate", 204),
    ("account_delete", "cancel_deletion", 200),
])
async def test_reactivation_never_revives_pending_qr_consent(
    service_client, pgsql, suspend, restore, expected,
):
    from test_account import _change, _restore

    owner = await _create_signed_in_user(service_client, pgsql)
    pending = []
    for _ in range(2):
        qr = await _start(service_client)
        assert (await _phone(service_client, owner, qr, "scan")).status == 200
        await _approve(service_client, owner, qr)
        pending.append(qr)
    assert (await _change(service_client, owner, suspend)).status == expected
    for i, qr in enumerate(pending):
        if i:
            assert (await _restore(service_client, owner, restore)).status == 204
        result = await _desktop(service_client, qr, "collect")
        assert result.status == 200
        assert "Set-Cookie" not in result.headers
        assert result.json() == {"state": "cancelled"}


async def test_qr_lost_approval_transition_rolls_back_proof(service_client, pgsql):
    owner = await _create_signed_in_user(service_client, pgsql)
    qr = await _start(service_client)
    assert (await _phone(service_client, owner, qr, "scan")).status == 200
    proof = await _proof(service_client, owner, "qr_approve", target=qr["id"])

    async def approve():
        return await _phone(service_client, owner, qr, "approve", match=qr["match"], proof=proof)

    # Model expiry between lock and UPDATE without relying on wall-clock timing.
    cursor = pgsql["auth"].cursor()
    cursor.execute("""
        CREATE FUNCTION skip_approval() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RETURN NULL; END $$;
        CREATE TRIGGER skip_approval BEFORE UPDATE ON qr_sign_ins FOR EACH ROW
        WHEN (NEW.state = 'approved') EXECUTE FUNCTION skip_approval();
    """)
    try:
        assert (await approve()).json() == {"state": "expired"}
    finally:
        cursor.execute("DROP TRIGGER skip_approval ON qr_sign_ins; DROP FUNCTION skip_approval()")
    assert (await approve()).json() == {"state": "approved"}
