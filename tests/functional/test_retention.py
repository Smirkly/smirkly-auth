from contextlib import closing
from pathlib import Path

import psycopg2
import pytest

from test_auth_context_sessions import _create_signed_in_user, _refresh, _refresh_cookie_header


_REPORT = Path(__file__).resolve().parents[2] / "scripts" / "retention.sql"
_WINDOWS = """
    SET LOCAL auth.sign_up_seconds = '3600';
    SET LOCAL auth.sign_in_seconds = '7200';
    SET LOCAL auth.verification_seconds = '10800';
    SET LOCAL auth.reset_seconds = '14400';
"""


@pytest.fixture
def cursor(pgsql, pgsql_local):
    # Keep one transaction timestamp for exact boundaries and roll back all seeds.
    with closing(psycopg2.connect(pgsql_local["auth"].get_uri(), connect_timeout=3)) as db:
        with db.cursor() as cursor:
            cursor.execute(_WINDOWS)
            yield cursor


def _counts(cursor):
    cursor.execute(_REPORT.read_text())
    return dict(zip((column.name for column in cursor.description), cursor.fetchone()))


def test_attempts_keep_effective_window_plus_a_day(cursor):
    cursor.execute("""
        INSERT INTO sign_up_attempts(ip, attempted_at)
        SELECT '127.0.0.1', now() - age FROM unnest(ARRAY[
            interval '15 minutes', '24 hours', '25 hours', '26 hours', '29 hours'
        ]) AS age;
        INSERT INTO sign_in_attempts(login_identifier, attempted_at)
        SELECT 'example', attempted_at FROM sign_up_attempts;
        INSERT INTO email_verification_attempts(email, attempted_at)
        VALUES ('example@example.com', now() - interval '26 hours 30 minutes'),
               ('example@example.com', now() - interval '27 hours 30 minutes');
        INSERT INTO password_reset_attempts(email, attempted_at)
        VALUES ('example@example.com', now() - interval '27 hours 30 minutes'),
               ('example@example.com', now() - interval '28 hours 30 minutes');
    """)
    counts = _counts(cursor)
    assert counts["sign_up_attempts"] == 2
    assert counts["sign_in_attempts"] == 1
    assert counts["email_verification_attempts"] == 1
    assert counts["password_reset_attempts"] == 1


def test_final_codes_and_mail_keep_seven_days(cursor):
    cursor.execute("""
        INSERT INTO users(username, password_hash) VALUES ('old', 'fixture'), ('live', 'fixture');
        INSERT INTO email_verifications(user_id, code_hash, expires_at)
        SELECT id, 'fixture', CASE username WHEN 'old' THEN now() - interval '8 days'
                                           ELSE now() + interval '1 hour' END FROM users;
        INSERT INTO password_resets(user_id, token_hash, expires_at, used_at)
        SELECT id, 'fixture', now() - interval '10 days',
               CASE username WHEN 'old' THEN now() - interval '9 days'
                             ELSE now() - interval '7 days' END FROM users;
        INSERT INTO email_outbox(to_email, template, payload, correlation_id, status, updated_at)
        SELECT 'example@example.com', 'verification_code', '{}', 'fixture', state, now() - age
        FROM (VALUES ('sent', interval '8 days'), ('dead', interval '8 days'),
                     ('pending', interval '12 days'), ('sent', interval '7 days')) AS job(state, age);
    """)
    counts = _counts(cursor)
    assert counts["email_verifications"] == 1
    assert counts["password_resets"] == 1
    assert counts["email_outbox"] == 2
    assert _counts(cursor) == counts


def test_whole_families_and_unlinked_inactive_devices(cursor):
    cursor.execute("""
        INSERT INTO users(username, password_hash) VALUES ('owner', 'fixture');
        INSERT INTO devices(user_id, device_type, device_name, created_at, last_seen_at)
        SELECT id, 'web', name, now() - interval '100 days', seen
        FROM users CROSS JOIN (VALUES ('idle', NULL), ('linked', NULL),
                                      ('recent', now() - interval '90 days')) AS d(name, seen);
        INSERT INTO sessions(user_id, device_id, token_family_id, refresh_token_hash, created_at,
                             authenticated_at, expires_at, absolute_expires_at, revoked_at)
        SELECT user_id, id, family::uuid, label, now() - interval '80 days',
               now() - interval '80 days', now() - interval '40 days',
               now() - deadline, now() - revoked
        FROM devices CROSS JOIN (VALUES
            ('00000000-0000-0000-0000-000000000001', 'finished', interval '31 days', NULL),
            ('00000000-0000-0000-0000-000000000001', 'rotated', '31 days', interval '50 days'),
            ('00000000-0000-0000-0000-000000000002', 'ancestor', '31 days', '50 days'),
            ('00000000-0000-0000-0000-000000000002', 'boundary', '30 days', NULL),
            ('00000000-0000-0000-0000-000000000003', 'revoked', '31 days', '2 days')
        ) AS s(family, label, deadline, revoked)
        WHERE device_name = 'linked';
        UPDATE sessions SET replaced_by_session_id = (
            SELECT id FROM sessions WHERE refresh_token_hash = 'boundary'
        ) WHERE refresh_token_hash = 'ancestor';
    """)
    counts = _counts(cursor)
    assert counts["session_families"] == 1
    assert counts["sessions"] == 2
    assert counts["devices"] == 1


async def test_read_only_report_preserves_refresh_and_reuse_detection(service_client, pgsql, cursor):
    account = await _create_signed_in_user(service_client, pgsql)
    original = account["refresh_cookie"]
    rotated = await _refresh(service_client, original)
    assert rotated.status == 200
    cursor.execute("SET TRANSACTION READ ONLY")
    counts = _counts(cursor)
    assert counts["sessions"] == 0
    assert counts["session_families"] == 0
    assert _counts(cursor) == counts

    current = await _refresh(service_client, _refresh_cookie_header(rotated))
    assert current.status == 200
    assert (await _refresh(service_client, original)).status == 400
    assert (await _refresh(service_client, _refresh_cookie_header(current))).status == 400
