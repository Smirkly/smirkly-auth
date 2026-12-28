import json

from test_auth_context_sessions import _create_signed_in_user, _refresh, _sign_in_again


SESSIONS = "/api/v0/users/me/sessions"
OTHERS = SESSIONS + "/others"


async def test_revoke_others_rejects_body_before_authorization(service_client, pgsql):
    account = await _create_signed_in_user(service_client, pgsql)
    other = await _sign_in_again(service_client, account)
    assert other.status == 200
    bearer = {"Authorization": f"Bearer {account['access_token']}"}

    for headers in (bearer, {}):
        for body in ({}, None, {"session_id": other.json()["session_id"]}):
            response = await service_client.delete(
                OTHERS, data=json.dumps(body), headers={**headers, "Content-Type": "application/json"},
            )
            assert response.status == 400
            assert "Set-Cookie" not in response.headers
            assert "WWW-Authenticate" not in response.headers

    response = await service_client.delete(
        OTHERS, data="{}", headers={**bearer, "Content-Type": "text/plain"},
    )
    assert response.status == 415
    assert "Set-Cookie" not in response.headers
    listed = await service_client.get(SESSIONS, headers=bearer)
    assert {item["id"] for item in listed.json()["sessions"]} == {
        account["session_id"], other.json()["session_id"],
    }


async def test_revoke_others_requires_current_bearer_and_is_idempotent(service_client, pgsql):
    account = await _create_signed_in_user(service_client, pgsql)
    other = await _sign_in_again(service_client, account)
    assert other.status == 200
    bearer = {"Authorization": f"Bearer {account['access_token']}"}
    for headers, challenge in (
        ({}, "Bearer"),
        ({"Authorization": "Bearer invalid"}, 'Bearer error="invalid_token"'),
    ):
        response = await service_client.delete(OTHERS, headers=headers)
        assert response.status == 401
        assert response.headers["WWW-Authenticate"] == challenge
        assert "Set-Cookie" not in response.headers

    listed = await service_client.get(SESSIONS, headers=bearer)
    sessions = listed.json()["sessions"]
    assert {item["id"] for item in sessions} == {account["session_id"], other.json()["session_id"]}
    current = next(item for item in sessions if item["current"])
    for _ in range(2):
        response = await service_client.delete(OTHERS, headers=bearer)
        assert response.status == 204
        assert response.content == b""
        assert "Set-Cookie" not in response.headers
        listed = await service_client.get(SESSIONS, headers=bearer)
        assert listed.json()["sessions"] == [current]
    assert (await _refresh(service_client, account["refresh_cookie"])).status == 200
