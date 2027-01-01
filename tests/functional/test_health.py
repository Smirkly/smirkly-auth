from contextlib import closing

import psycopg2
import pytest


EXPECTED_VERSION = 23


async def test_liveness_on_monitor_listener(monitor_client):
    response = await monitor_client.get("/health/live")

    assert response.status == 200
    assert response.json() == {"status": "ok"}


async def test_readiness_checks_dependencies_on_monitor_listener(monitor_client):
    response = await monitor_client.get("/health/ready")

    assert response.status == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["checks"]["postgres"]["ok"] is True
    assert body["checks"]["migrations"]["ok"] is True
    assert body["checks"]["migrations"]["details"]["expected_version"] == EXPECTED_VERSION
    assert body["checks"]["migrations"]["details"]["schema_ready"] is True
    assert body["checks"]["dynamic_config"]["ok"] is True


async def test_health_is_not_exposed_on_public_listener(service_client):
    live_response = await service_client.get("/health/live")
    ready_response = await service_client.get("/health/ready")

    assert live_response.status == 404
    assert ready_response.status == 404


@pytest.mark.parametrize("tracked", [False, True])
@pytest.mark.parametrize("table, column", [
    ("users", "account_state"), ("users", "cancel_before"), ("users", "suspension_id"),
    ("email_changes", "session_id"),
    ("sign_in_attempts", "purpose"),
    ("qr_sign_ins", "next_bucket"), ("passkey_challenges", "next_bucket"),
    ("qr_sign_ins", "expires_at"),
    ("passkeys", "public_key"), ("passkey_challenges", None),
    ("totp_factors", "last_step"), ("totp_enrollments", None), ("factor_failures", None),
    ("action_proofs", "expires_at"), ("recovery_codes", None),
    ("sign_up_attempts", None),
    ("devices", "binding_hash"),
    ("security_events", None),
    ("deliverable_security_alerts", None),
    ("email_outbox", "security_event_id"),
    ("email_outbox", "lease_id"),
    ("sessions", "authenticated_at"),
    ("sessions", "absolute_expires_at"),
    ("email_verification_attempts", "purpose"),
    ("password_reset_attempts", "purpose"),
])
async def test_missing_schema_object_blocks_readiness(
    monitor_client, pgsql_local, tracked, table, column,
):
    # The testsuite applies SQL directly. Exercise both this mode and a clean
    # migration marker that would otherwise hide schema drift.
    with closing(psycopg2.connect(pgsql_local["auth"].get_uri())) as db:
        db.autocommit = True
        with db.cursor() as cursor:
            cursor.execute("SET statement_timeout = '2s'")
            if tracked:
                cursor.execute(
                    "CREATE TABLE schema_migrations(version bigint, dirty boolean); "
                    "INSERT INTO schema_migrations VALUES (%s, false)", (EXPECTED_VERSION,),
                )
            try:
                if column:
                    cursor.execute(f"ALTER TABLE {table} RENAME COLUMN {column} TO unavailable")
                else:
                    cursor.execute(f"ALTER TABLE {table} RENAME TO unavailable")
                try:
                    response = await monitor_client.get("/health/ready")
                    assert response.status == 503
                    assert response.json()["checks"]["migrations"]["details"]["schema_ready"] is False
                finally:
                    if column:
                        cursor.execute(f"ALTER TABLE {table} RENAME COLUMN unavailable TO {column}")
                    else:
                        cursor.execute(f"ALTER TABLE unavailable RENAME TO {table}")
            finally:
                if tracked:
                    cursor.execute("DROP TABLE schema_migrations")
    assert (await monitor_client.get("/health/ready")).status == 200


async def test_readiness_requires_a_clean_current_migration(monitor_client, pgsql_local):
    with closing(psycopg2.connect(pgsql_local["auth"].get_uri())) as db:
        db.autocommit = True
        with db.cursor() as cursor:
            cursor.execute("CREATE TABLE schema_migrations(version bigint, dirty boolean)")
            try:
                assert (await monitor_client.get("/health/ready")).status == 503
                for version, dirty, expected in (
                    (EXPECTED_VERSION - 1, False, 503),
                    (EXPECTED_VERSION, True, 503),
                    (EXPECTED_VERSION, False, 200),
                ):
                    cursor.execute("DELETE FROM schema_migrations")
                    cursor.execute("INSERT INTO schema_migrations VALUES (%s, %s)", (version, dirty))
                    response = await monitor_client.get("/health/ready")
                    assert response.status == expected
                    details = response.json()["checks"]["migrations"]["details"]
                    assert details["version"] == version
                    assert details["dirty"] is dirty
            finally:
                cursor.execute("DROP TABLE schema_migrations")
