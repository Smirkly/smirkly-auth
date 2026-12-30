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


async def test_recovery_code_reissue_consumes_only_one_matching_proof(service_client, pgsql):
    owner, other = await _two_sessions(service_client, pgsql)

    async def reissue(proof, headers):
        return await service_client.post(CODES, json={"proof": proof}, headers=headers)

    for action, fields in [("totp_enroll", {}), ("recovery_codes", {"target": "other"})]:
        wrong = await _proof(service_client, owner, action, **fields)
        assert (await reissue(wrong, _auth(owner))).status == 403
    proof = await _proof(service_client, owner, "recovery_codes")
    assert (await reissue(proof, _bearer(other))).status == 403
    results = await asyncio.gather(*(reissue(proof, _auth(owner)) for _ in range(2)))
    assert sorted(result.status for result in results) == [200, 403]
    success = next(result for result in results if result.status == 200)
    assert success.headers["Cache-Control"] == "no-store"
    assert len(set(success.json()["codes"])) == 8
    assert (await reissue(proof, _auth(owner))).status == 403
