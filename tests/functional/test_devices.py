import re
from contextlib import closing

import psycopg2
import pytest

from test_auth_context_sessions import (
    _create_signed_in_user,
    _refresh,
    _refresh_cookie_header,
)


TOKEN = "/api/v0/auth/token"
DEVICES = "/api/v0/users/me/devices"
CLIENT = {
    "client_type": "desktop",
    "name": "Ноутбук",
    "os_version": "macOS 15",
    "app_version": "1.2",
}


def _auth(account):
    return {"Authorization": f"Bearer {account['access_token']}"}


async def _login(service_client, account, **device):
    return await service_client.post(TOKEN, json={
        "type": "password",
        "username": account["username"],
        "password": account["password"],
        "device": {**CLIENT, **device},
    })


async def test_binding_recognizes_only_the_issuing_account(service_client, pgsql):
    owner = await _create_signed_in_user(service_client, pgsql)
    other = await _create_signed_in_user(service_client, pgsql)
    first = await _login(service_client, owner)
    assert first.status == 200
    binding = first.json()["device_binding"]
    assert bool(re.fullmatch(r"[a-zA-Z0-9_-]{43}", binding))
    repeat = await _login(service_client, owner, binding=binding)
    assert repeat.status == 200
    if "device_binding" in repeat.json():
        pytest.fail("known installation received another binding")
    foreign = await _login(service_client, other, binding=binding)
    assert foreign.status == 200
    assert bool(foreign.json()["device_binding"] != binding)
    cursor = pgsql["auth"].cursor()
    cursor.execute("""
        SELECT s.device_id, s.token_family_id, d.binding_hash = %s
        FROM sessions s JOIN devices d ON d.id = s.device_id
        WHERE s.id IN (%s, %s)
    """, (binding, first.json()["session_id"], repeat.json()["session_id"]))
    rows = cursor.fetchall()
    assert len(rows) == 2
    assert rows[0][0] == rows[1][0]
    assert rows[0][1] != rows[1][1]
    assert all(row[2] is False for row in rows)


async def test_device_input_is_strict(service_client, pgsql):
    account = await _create_signed_in_user(service_client, pgsql)
    for invalid in (
        {"name": " "}, {"name": "🚲" * 81}, {"name": "x\u0000y"},
        {"app_version": ""}, {"os_version": None}, {"client_type": "console"},
        {"fingerprint": "guess"}, {"binding": None}, {"binding": "a" * 42},
        {"binding": "!" * 43},
    ):
        response = await _login(service_client, account, **invalid)
        assert response.status == 400
        assert response.json()["code"] == "auth.token.validation_failed"
    assert (await _login(service_client, account, name="🚲" * 80)).status == 200


def _bearer(response):
    return _auth(response.json()["tokens"])


async def _list(client, headers):
    result = await client.get(DEVICES, headers=headers)
    assert result.status == 200
    return result.json()["devices"]


async def test_device_list_keeps_families_across_rotation(service_client, pgsql):
    owner = await _create_signed_in_user(service_client, pgsql)
    first = await _login(service_client, owner)
    second = await _login(service_client, owner, binding=first.json()["device_binding"],
                          app_version="2.0")
    devices = await _list(service_client, _bearer(first))
    assert len(devices) == 2
    current, = [d for d in devices if d["current"]]
    legacy, = [d for d in devices if not d["current"]]
    assert legacy["client_type"] == "unknown"
    assert not legacy["bound"]
    assert current["name"] == "Ноутбук"
    assert current["bound"] and not current["trusted"]
    assert current["client_type"] == "desktop"
    assert current["app_version"] == "2.0"
    assert current["os_version"] == "macOS 15"
    assert current["last_seen_at"].endswith("Z")
    assert set(current["actions"]) == {"rename", "forget_binding", "revoke"}
    sessions = {s["id"]: s for s in current["sessions"]}
    assert len(sessions) == 2
    assert sessions[first.json()["session_id"]]["current"]
    assert not sessions[second.json()["session_id"]]["current"]
    rotated = await _refresh(service_client, _refresh_cookie_header(first))
    after = await _list(service_client, _bearer(rotated))
    assert len(after) == 2
    same, = [d for d in after if d["current"]]
    assert same["id"] == current["id"]
    live, = [s for s in same["sessions"] if s["current"]]
    assert live["id"] == rotated.json()["session_id"]
    assert live["family_id"] == sessions[first.json()["session_id"]]["family_id"]


async def test_device_mutations_are_scoped_and_repeatable(service_client, pgsql):
    owner = await _create_signed_in_user(service_client, pgsql)
    other = await _create_signed_in_user(service_client, pgsql)
    first = await _login(service_client, owner)
    binding = first.json()["device_binding"]
    current, = [d for d in await _list(service_client, _bearer(first)) if d["current"]]
    path = f"{DEVICES}/{current['id']}"
    assert (await service_client.patch(path, json={"name": " "})).status == 400
    assert (await service_client.patch(path, data="bad")).status == 415
    label = {"name": "Мой компьютер"}
    assert (await service_client.patch(path, json=label, headers=_auth(other))).status == 404
    assert (await service_client.delete(path, headers=_auth(other))).status == 404
    assert (await service_client.delete(path + "/binding", headers=_auth(other))).status == 404
    assert (await service_client.patch(path, json=label, headers=_auth(owner))).status == 204
    repeat = await _login(service_client, owner, binding=binding)
    devices = await _list(service_client, _bearer(repeat))
    assert next(d for d in devices if d["current"])["name"] == label["name"]
    for _ in range(2):
        deleted = await service_client.delete(path + "/binding", headers=_auth(owner))
        assert deleted.status == 204
    rotated = await _refresh(service_client, _refresh_cookie_header(first))
    assert rotated.status == 200
    fresh = await _login(service_client, owner, binding=binding)
    assert bool(fresh.json()["device_binding"] != binding)
    for _ in range(2):
        revoked = await service_client.delete(path, headers=_auth(owner))
        assert revoked.status == 204
        assert "Set-Cookie" not in revoked.headers
    for old in (repeat, rotated):
        assert (await service_client.get(DEVICES, headers=_bearer(old))).status == 401
        assert (await _refresh(service_client, _refresh_cookie_header(old))).status == 400
    assert (await _refresh(service_client, _refresh_cookie_header(fresh))).status == 200
    assert (await _refresh(service_client, other["refresh_cookie"])).status == 200


EVENTS = "/api/v0/users/me/security-events"


async def test_history_is_private_exclusive_and_bounded(service_client, pgsql):
    owner = await _create_signed_in_user(service_client, pgsql)
    other = await _create_signed_in_user(service_client, pgsql)
    login = await _login(service_client, owner)
    known = await _login(service_client, owner, binding=login.json()["device_binding"])
    assert (await _refresh(service_client, _refresh_cookie_header(known))).status == 200
    failed = await _login(service_client, {**owner, "password": "wrong"})
    assert failed.status == 400
    for args in ("limit=0", "limit=101", "limit=1&limit=2", "before=-2", "before=99999999999999999999"):
        assert (await service_client.get(f"{EVENTS}?{args}")).status == 400
    assert (await service_client.get(EVENTS)).status == 401
    first = await service_client.get(EVENTS + "?limit=2", headers=_auth(owner))
    assert first.status == 200
    denied, accepted = first.json()["events"]
    assert denied["outcome"] == "rejected" and denied["device_id"] is None
    assert accepted["outcome"] == "success" and accepted["type"] == "sign_in"
    assert first.json()["next_before"] == accepted["id"]
    assert set(denied) == {"id", "type", "occurred_at", "device_id", "outcome"}
    next_page = await service_client.get(
        f"{EVENTS}?before={accepted['id']}&limit=2", headers=_auth(owner),
    )
    assert next_page.json()["next_before"] is None
    new, legacy = next_page.json()["events"]
    assert new["type"] == "new_device" and new["device_id"] == accepted["device_id"]
    assert new["device_id"] != legacy["device_id"]
    foreign = await service_client.get(EVENTS, headers=_auth(other))
    assert len(foreign.json()["events"]) == 1
    cursor = pgsql["auth"].cursor()
    cursor.execute("UPDATE security_events SET occurred_at = now() - interval '91 days' WHERE id = %s",
                   (denied["id"],))
    recent = await service_client.get(EVENTS, headers=_auth(owner))
    assert len(recent.json()["events"]) == 3


async def test_alerts_are_atomic_and_do_not_repeat(service_client, pgsql, pgsql_local):
    owner = await _create_signed_in_user(service_client, pgsql)
    with closing(psycopg2.connect(pgsql_local["auth"].get_uri(), connect_timeout=3)) as db:
        db.autocommit = True
        with db.cursor() as cursor:
            cursor.execute("SET statement_timeout = '2s'")
            cursor.execute("""
                ALTER TABLE email_outbox ADD CONSTRAINT test_alert_rejected
                CHECK (template <> 'security_alert') NOT VALID
            """)
            try:
                assert (await _login(service_client, owner)).status == 500
            finally:
                cursor.execute("ALTER TABLE email_outbox DROP CONSTRAINT test_alert_rejected")
    cursor = pgsql["auth"].cursor()
    assert len(await _list(service_client, _auth(owner))) == 1
    assert len((await service_client.get(EVENTS, headers=_auth(owner))).json()["events"]) == 1
    first = await _login(service_client, owner)
    again = await _login(service_client, owner, binding=first.json()["device_binding"])
    assert again.status == 200
    current, = [d for d in await _list(service_client, _bearer(again)) if d["current"]]
    for _ in range(2):
        deleted = await service_client.delete(
            f"{DEVICES}/{current['id']}/binding", headers=_auth(owner),
        )
        assert deleted.status == 204
    changed = await service_client.post(
        "/api/v0/auth/password/change", headers=_auth(owner),
        json={"current_password": owner["password"], "new_password": "Changing my password today!"},
    )
    assert changed.status == 204
    cursor.execute("""
        SELECT payload->>'event_type', count(*) FROM email_outbox
        WHERE template = 'security_alert' AND to_email = %s
        GROUP BY 1
    """, (owner["email"],))
    assert dict(cursor.fetchall()) == {"new_device": 2, "binding_removed": 1, "password_changed": 1}


async def test_current_device_revocation_clears_cookie_and_chat_access(
    service_client, monitor_client, pgsql, service_source_dir,
):
    import yaml
    from openapi_schema_validator import OAS30ReadValidator, oas30_format_checker
    from test_auth_context_sessions import _assert_refresh_cookie, _reauthenticate

    spec = yaml.safe_load((service_source_dir / "openapi/auth-v0.yaml").read_text())
    root = OAS30ReadValidator(spec, format_checker=oas30_format_checker)
    owner = await _create_signed_in_user(service_client, pgsql)
    login = await _login(service_client, owner)
    sign_in = root.evolve(schema=spec["components"]["schemas"]["SignInResponse"])
    if not sign_in.is_valid(login.json()):
        pytest.fail("sign-in response violates OpenAPI")
    reauth = await _reauthenticate(service_client, login.json()["tokens"], password=owner["password"])
    assert reauth.status == 200
    for path in (DEVICES, EVENTS):
        response = await service_client.get(path, headers=_bearer(reauth))
        schema = spec["paths"][path]["get"]["responses"]["200"]["content"]["application/json"]["schema"]
        if not root.evolve(schema=schema).is_valid(response.json()):
            pytest.fail(f"{path} response violates OpenAPI")
    current, = [d for d in await _list(service_client, _bearer(reauth)) if d["current"]]
    revoked = await service_client.delete(f"{DEVICES}/{current['id']}", headers=_bearer(reauth))
    assert revoked.status == 204
    _assert_refresh_cookie(revoked)
    assert (await _refresh(service_client, _refresh_cookie_header(reauth))).status == 400
    for headers, status in ((_bearer(login), 401), (_bearer(reauth), 401), (_auth(owner), 204)):
        result = await monitor_client.post("/internal/v1/chat/access", headers=headers)
        assert result.status == status
    new = await _login(service_client, owner, binding=login.json()["device_binding"])
    if "device_binding" not in new.json():
        pytest.fail("a revoked installation needs a new binding")


@pytest.fixture(scope="session")
def device_contract(service_source_dir):
    import yaml
    from openapi_schema_validator import OAS30WriteValidator

    spec = yaml.safe_load((service_source_dir / "openapi/auth-v0.yaml").read_text())
    return spec, OAS30WriteValidator(spec)


async def test_device_label_matches_login_and_rename_contract(
    service_client, pgsql, device_contract,
):
    spec, root = device_contract
    login_schema = root.evolve(schema=spec["components"]["schemas"]["Installation"])
    patch = spec["paths"][DEVICES + "/{device_id}"]["patch"]
    rename_schema = root.evolve(schema=patch["requestBody"]["content"]["application/json"]["schema"])
    owner = await _create_signed_in_user(service_client, pgsql)
    device, = await _list(service_client, _auth(owner))
    for label, valid in (
        ("👩‍💻" + "x" * 77, True),
        ("👩‍💻" + "x" * 78, False),
        ("x\u0085", False),
        ("x\n", False),
        ("\u00a0", False),
    ):
        assert login_schema.is_valid({**CLIENT, "name": label}) is valid
        assert rename_schema.is_valid({"name": label}) is valid
        login = await _login(service_client, owner, name=label)
        assert login.status == (200 if valid else 400)
        renamed = await service_client.patch(
            f"{DEVICES}/{device['id']}", headers=_auth(owner), json={"name": label},
        )
        assert renamed.status == (204 if valid else 400)
        if valid:
            for headers in (_auth(owner), _bearer(login)):
                current, = [d for d in await _list(service_client, headers) if d["current"]]
                assert current["name"] == label


async def test_history_cursor_matches_positive_int64_contract(
    service_client, pgsql, device_contract,
):
    spec, root = device_contract
    parameters = spec["paths"][EVENTS]["get"]["parameters"]
    schema = root.evolve(schema=next(p["schema"] for p in parameters if p["name"] == "before"))
    owner = await _create_signed_in_user(service_client, pgsql)
    for cursor, valid in (
        ("1", True), ("01", False), ("0", False), ("-1", False),
        ("9223372036854775807", True), ("9223372036854775808", False),
        ("9999999999999999999", False), ("10000000000000000000", False),
    ):
        assert schema.is_valid(cursor) is valid
        result = await service_client.get(f"{EVENTS}?before={cursor}", headers=_auth(owner))
        assert result.status == (200 if valid else 400)


async def test_mixed_history_identifies_login_and_action_failures(
    service_client, pgsql, service_source_dir, tmp_path,
):
    import time
    import yaml
    from openapi_schema_validator import OAS30ReadValidator
    from test_account import _change
    from test_mfa import CONFIRM, ENROLL, PROOFS, _login as login, _proof, _totp
    from test_passkeys import Credential, _register

    owner = await _create_signed_in_user(service_client, pgsql)
    headers = _auth(owner)
    await _register(service_client, owner, Credential(tmp_path / "key"), "Phone")
    assert (await _change(service_client, owner, "phone_change", "+12125550108")).status == 204
    start = await service_client.post(ENROLL, headers=headers, json={
        "proof": await _proof(service_client, owner, "totp_enroll"),
    })
    used = _totp(start.json()["secret"], int(time.time()) // 30)
    active = await service_client.post(CONFIRM, headers=headers, json={
        "enrollment": start.json()["enrollment"], "totp": used,
    })
    assert active.status == 200
    assert (await login(service_client, owner, password="wrong")).status == 400
    assert (await login(service_client, owner, totp=used)).status == 403
    # The second wrong password exhausts the shared test budget.
    for extra, status in [({"totp": used}, 403), ({"password": "wrong"}, 400)]:
        denied = await service_client.post(PROOFS, headers=headers, json={
            "action": "totp_disable", "password": owner["password"], **extra,
        })
        assert denied.status == status
    result = await service_client.get(EVENTS, headers=headers)
    events = result.json()["events"]
    assert [e["type"] for e in events if e["outcome"] == "rejected"] == [
        "action_confirmation", "action_confirmation", "sign_in", "sign_in",
    ]
    assert {"passkey_added", "phone_changed", "totp_enabled"} <= {e["type"] for e in events}
    spec = yaml.safe_load((service_source_dir / "openapi/auth-v0.yaml").read_text())
    schema = spec["paths"][EVENTS]["get"]["responses"]["200"]["content"]["application/json"]["schema"]
    assert OAS30ReadValidator(spec).evolve(schema=schema).is_valid(result.json())
