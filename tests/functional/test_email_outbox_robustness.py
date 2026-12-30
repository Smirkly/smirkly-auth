"""Exercise the actual periodic worker against the testsuite database."""

from contextlib import contextmanager
import subprocess
import time
import uuid

import pytest
import yaml


@pytest.fixture
def worker(service_binary, service_config_path_temp, choose_free_port, tmp_path):
    # The shared HTTP service leaves outbox processing disabled so other
    # tests can read their codes. Start a private consumer only after setup.
    @contextmanager
    def run(port):
        config = yaml.safe_load(service_config_path_temp.read_text())
        components = config["components_manager"]["components"]
        for listener in ("listener", "listener-monitor"):
            components["server"][listener].update(
                port=choose_free_port(), address="127.0.0.1",
            )
        components["logging"]["loggers"]["default"] = {
            "file_path": "@stderr", "level": "warning",
        }
        components["email-outbox-worker"].update(
            enabled=True,
            poll_interval_ms=50,
            smtp={
                "host": "127.0.0.1", "port": port, "tls_mode": "none",
                "username": "worker", "from_email": "auth@example.com",
                "timeout_ms": 5000,
            },
        )
        path = tmp_path / "worker.yaml"
        path.write_text(yaml.safe_dump(config))
        process = subprocess.Popen(
            [service_binary.resolve(), "--config", path],
            cwd=tmp_path, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            yield
        finally:
            exited = process.poll() is not None
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
            assert not exited, "Outbox service exited unexpectedly"

    return run


def _wait_for(cursor, query, expected):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        cursor.execute(query)
        observed = cursor.fetchall()
        if observed == expected:
            return
        time.sleep(0.025)
    assert observed == expected


async def _sign_up(service_client, language="en", *, password="StrongerPass123!"):
    suffix = uuid.uuid4().hex[:12]
    email = f"mail-{suffix}@example.com"
    response = await service_client.post(
        "/api/v0/auth/sign-up",
        headers={"Accept-Language": language},
        json={
            "username": f"mail_{suffix}", "email": email,
            "password": password,
        },
    )
    assert response.status == 201
    return email


async def test_exhausted_lease_is_scrubbed_without_another_attempt(
    service_client, pgsql, worker, choose_free_port,
):
    await _sign_up(service_client)
    cursor = pgsql["auth"].cursor()
    cursor.execute("""
        UPDATE email_outbox
        SET status = 'processing', attempts = 3, lease_id = gen_random_uuid(),
            locked_until = now() - interval '1 second'
    """)
    with worker(choose_free_port()):
        _wait_for(cursor, """
            SELECT status, attempts, last_error, payload = '{}'::jsonb,
                   lease_id IS NULL AND locked_until IS NULL
            FROM email_outbox
        """, [("dead", 3, "attempts_exhausted", True, True)])


@pytest.fixture
def smtp():
    """A loopback SMTP peer with scripted DATA responses and no logging."""
    from queue import Queue
    from socketserver import StreamRequestHandler, TCPServer
    from threading import Event, Thread

    class Handler(StreamRequestHandler):
        def handle(self):
            self.connection.settimeout(8)
            self.wfile.write(b"220 localhost\r\n")
            while line := self.rfile.readline():
                command = line.split()[0].upper()
                if command == b"QUIT":
                    self.wfile.write(b"221 bye\r\n")
                    return
                if command == b"DATA":
                    self.wfile.write(b"354 go\r\n")
                    data = bytearray()
                    while part := self.rfile.readline():
                        if part == b".\r\n":
                            break
                        data.extend(part)
                    self.server.messages.put(bytes(data))
                    if not self.server.release.wait(timeout=6):
                        return
                    if self.server.reply is None:
                        return  # Received DATA, but disconnected before acknowledging it.
                    self.wfile.write(self.server.reply)
                else:
                    self.wfile.write(b"250 OK\r\n")

    with TCPServer(("127.0.0.1", 0), Handler) as server:
        server.port = server.server_address[1]
        server.messages = Queue()
        server.release = Event()
        server.release.set()
        server.reply = b"250 accepted\r\n"
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
        thread.start()
        try:
            yield server
        finally:
            server.release.set()
            server.shutdown()
            thread.join(timeout=10)


async def test_reclaimed_job_does_not_reserve_or_send_another_code_while_slow(
    service_client, pgsql, worker, smtp,
):
    await _sign_up(service_client)
    await _sign_up(service_client)
    cursor = pgsql["auth"].cursor()
    cursor.execute("""
        UPDATE email_outbox
        SET status = 'processing', attempts = 1, lease_id = gen_random_uuid(),
            locked_until = now() - interval '1 second'
        WHERE id = (SELECT id FROM email_outbox ORDER BY created_at LIMIT 1)
    """)
    smtp.release.clear()
    with worker(smtp.port):
        smtp.messages.get(timeout=10)
        cursor.execute("SELECT status, attempts FROM email_outbox ORDER BY created_at")
        assert cursor.fetchall() == [("processing", 2), ("pending", 0)]
        cursor.execute("UPDATE email_verifications SET expires_at = now()")
        smtp.release.set()
        _wait_for(cursor, """
            SELECT status, attempts, payload = '{}'::jsonb
            FROM email_outbox ORDER BY created_at
        """, [("sent", 2, True), ("dead", 0, True)])
        assert smtp.messages.empty()


async def test_superseded_codes_are_scrubbed_even_during_retry_backoff(
    service_client, pgsql, worker, smtp,
):
    email = await _sign_up(service_client)
    cursor = pgsql["auth"].cursor()
    cursor.execute("UPDATE email_outbox SET next_attempt_at = now() + interval '1 hour'")
    for path in ("email/resend-code", "password/reset/request", "password/reset/request"):
        response = await service_client.post(
            f"/api/v0/auth/{path}", json={"email": email},
        )
        assert response.status == 204
    with worker(smtp.port):
        _wait_for(cursor, """
            SELECT status, payload = '{}'::jsonb
            FROM email_outbox ORDER BY created_at
        """, [("dead", True), ("sent", True), ("dead", True), ("sent", True)])
        assert smtp.messages.qsize() == 2


async def test_old_smtp_result_cannot_overwrite_a_new_lease(
    service_client, pgsql, worker, smtp,
):
    email = await _sign_up(service_client)
    await _sign_up(service_client)
    cursor = pgsql["auth"].cursor()
    smtp.release.clear()
    with worker(smtp.port):
        smtp.messages.get(timeout=10)
        cursor.execute("""
            UPDATE email_outbox SET lease_id = gen_random_uuid(), attempts = 2
            WHERE to_email = %s AND status = 'processing'
        """, (email,))
        assert cursor.rowcount == 1
        smtp.release.set()
        _wait_for(cursor, """
            SELECT status, attempts FROM email_outbox ORDER BY created_at
        """, [("processing", 2), ("sent", 1)])


async def test_failure_to_save_smtp_success_leaves_the_lease_for_recovery(
    service_client, pgsql, worker, smtp,
):
    await _sign_up(service_client)
    stale = await _sign_up(service_client)
    cursor = pgsql["auth"].cursor()
    cursor.execute("""
        UPDATE email_verifications SET expires_at = now()
        WHERE user_id = (SELECT id FROM users WHERE email = %s)
    """, (stale,))
    cursor.execute("""
        ALTER TABLE email_outbox
        ADD CONSTRAINT test_fail_receipt CHECK (status <> 'sent') NOT VALID
    """)
    try:
        with worker(smtp.port):
            _wait_for(cursor, """
                SELECT status, attempts, last_error IS NULL
                FROM email_outbox ORDER BY created_at
            """, [("processing", 1, True), ("dead", 0, False)])
            assert smtp.messages.qsize() == 1
    finally:
        cursor.execute("ALTER TABLE email_outbox DROP CONSTRAINT test_fail_receipt")

    # The first SMTP transfer succeeded but the worker could not acknowledge
    # it. Expire the lease and restart. Both copies refer to the same code.
    cursor.execute("""
        UPDATE email_outbox SET locked_until = now()
        WHERE status = 'processing'
    """)
    with worker(smtp.port):
        _wait_for(cursor, """
            SELECT status, attempts, payload = '{}'::jsonb
            FROM email_outbox ORDER BY created_at
        """, [("sent", 2, True), ("dead", 0, True)])
        original = smtp.messages.get(timeout=1).partition(b"\r\n\r\n")[2]
        duplicate = smtp.messages.get(timeout=1).partition(b"\r\n\r\n")[2]
        if not original or original != duplicate:
            pytest.fail("Retry changed the message body", pytrace=False)


@pytest.mark.parametrize("reply, permanent", [
    pytest.param(None, False, id="lost-data-acknowledgement"),
    (b"451 temporary\r\n", False),
    (b"550 permanent\r\n", True),
])
async def test_smtp_reply_controls_retry_and_cleanup(
    service_client, pgsql, worker, smtp, reply, permanent,
):
    await _sign_up(service_client)
    cursor = pgsql["auth"].cursor()
    smtp.reply = reply
    with worker(smtp.port):
        _wait_for(cursor, """
            SELECT status, attempts, last_error, payload = '{}'::jsonb
            FROM email_outbox
        """, [
            ("dead", 1, "delivery_permanent", True) if permanent else
            ("pending", 1, "delivery_temporary", False)
        ])
        if not permanent:
            smtp.reply = b"250 accepted\r\n"
            cursor.execute("UPDATE email_outbox SET next_attempt_at = now()")
            _wait_for(cursor, """
                SELECT status, attempts, payload = '{}'::jsonb FROM email_outbox
            """, [("sent", 2, True)])
            if reply is None:
                original = smtp.messages.get(timeout=1).partition(b"\r\n\r\n")[2]
                retry = smtp.messages.get(timeout=1).partition(b"\r\n\r\n")[2]
                if not original or original != retry:
                    pytest.fail("Retry after acknowledgement loss changed the code", pytrace=False)


async def test_smtp_uses_supported_language_and_english_fallback(
    service_client, pgsql, worker, smtp,
):
    from email import policy
    from email.parser import BytesParser

    email = await _sign_up(service_client, "en;q=0.4, ru-RU")
    response = await service_client.post(
        "/api/v0/auth/password/reset/request",
        headers={"Accept-Language": "fr"}, json={"email": email},
    )
    assert response.status == 204
    with worker(smtp.port):
        _wait_for(pgsql["auth"].cursor(), """
            SELECT status FROM email_outbox ORDER BY created_at
        """, [("sent",), ("sent",)])
        for expected in ("Код подтверждения", "password reset"):
            message = BytesParser(policy=policy.default).parsebytes(
                smtp.messages.get(timeout=1),
            )
            assert message["To"] == email
            assert expected in message["Subject"]
            body = message.get_content()
            if expected not in body or "UTC" not in body:
                pytest.fail("Missing localized text or expiry", pytrace=False)


@pytest.mark.parametrize("invalidate, expected", [
    ("UPDATE email_verifications SET used_at = now()", ("dead", "challenge_inactive", True)),
    ("UPDATE email_outbox SET lease_id = gen_random_uuid() WHERE id = NEW.id",
     ("processing", None, False)),
])
async def test_worker_rechecks_challenge_and_lease_after_claim(
    service_client, pgsql, worker, smtp, invalidate, expected,
):
    await _sign_up(service_client)
    cursor = pgsql["auth"].cursor()
    # AFTER runs after UPDATE RETURNING captures the worker's snapshot. A
    # second job acts as a barrier so the no-send assertion cannot race SMTP.
    cursor.execute(f"""
        CREATE FUNCTION test_invalidate_claim() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            {invalidate};
            RETURN NULL;
        END $$;
        CREATE TRIGGER test_invalidate_claim AFTER UPDATE ON email_outbox
        FOR EACH ROW WHEN (OLD.status = 'pending' AND NEW.status = 'processing'
                           AND NEW.template = 'verification_code')
        EXECUTE FUNCTION test_invalidate_claim();
    """)
    try:
        cursor.execute("SELECT to_email FROM email_outbox")
        requested = await service_client.post(
            "/api/v0/auth/password/reset/request", json={"email": cursor.fetchone()[0]},
        )
        assert requested.status == 204
        with worker(smtp.port):
            _wait_for(cursor, """
                SELECT status, last_error, payload = '{}'::jsonb
                FROM email_outbox ORDER BY created_at
            """, [expected, ("sent", "", True)])
            assert smtp.messages.qsize() == 1
    finally:
        cursor.execute("DROP TRIGGER test_invalidate_claim ON email_outbox")
        cursor.execute("DROP FUNCTION test_invalidate_claim()")


async def test_only_latest_delivered_code_verifies_account(service_client, pgsql, worker, smtp):
    from email import policy
    from email.parser import BytesParser
    import re

    recipient = await _sign_up(service_client)
    cursor = pgsql["auth"].cursor()

    def delivered_code():
        message = BytesParser(policy=policy.default).parsebytes(smtp.messages.get(timeout=10))
        assert message["To"] == recipient
        match = re.search(r"verification code: ([0-9]{6})\b", message.get_content())
        if not match:
            pytest.fail("Expected a verification code in delivered mail", pytrace=False)
        return match.group(1)

    with worker(smtp.port):
        original = delivered_code()
        # A six-digit random value can repeat. Compare distinct codes only.
        for _ in range(2):
            resent = await service_client.post(
                "/api/v0/auth/email/resend-code", json={"email": recipient},
            )
            assert resent.status == 204
            latest = delivered_code()
            if latest != original:
                break
        _wait_for(cursor, """
            SELECT count(*) FROM email_outbox
            WHERE status <> 'sent' OR payload <> '{}'::jsonb
        """, [(0,)])

    for code, expected in ((original, 400), (latest, 204)):
        result = await service_client.post(
            "/api/v0/auth/email/verify", json={"email": recipient, "code": code},
        )
        assert result.status == expected
        if expected == 400:
            assert result.json()["code"] == "auth.verify_email.invalid_code"


async def test_reset_for_unverified_address_does_not_verify_it(service_client, pgsql, worker, smtp):
    from email import policy
    from email.parser import BytesParser

    recipient = await _sign_up(service_client)
    response = await service_client.post(
        "/api/v0/auth/password/reset/request", json={"email": recipient},
    )
    assert response.status == 204
    with worker(smtp.port):
        _wait_for(pgsql["auth"].cursor(), """
            SELECT status FROM email_outbox ORDER BY created_at
        """, [("sent",), ("sent",)])
        mail = [BytesParser(policy=policy.default).parsebytes(smtp.messages.get(timeout=1))
                for _ in range(2)]
        reset, = [message for message in mail if "password reset" in message["Subject"]]
        assert reset["To"] == recipient
        token = reset.get_content().splitlines()[0].removeprefix("Your password reset token: ")

    password = "Maple harbor June!"
    changed = await service_client.post(
        "/api/v0/auth/password/reset/confirm",
        json={"email": recipient, "token": token, "new_password": password},
    )
    assert changed.status == 204
    denied = await service_client.post(
        "/api/v0/auth/token", json={"type": "password", "email": recipient, "password": password},
    )
    assert denied.status == 403
    assert denied.json()["code"] == "auth.email_not_verified"


async def test_device_alert_survives_worker_claim_without_exposing_credentials(
    service_client, pgsql, worker, smtp,
):
    from email import policy
    from email.parser import BytesParser
    from test_auth_context_sessions import _create_signed_in_user, _refresh

    user = await _create_signed_in_user(service_client, pgsql)
    assert (await _refresh(service_client, user["refresh_cookie"])).status == 200
    with worker(smtp.port):
        _wait_for(pgsql["auth"].cursor(), """
            SELECT status, payload = '{}'::jsonb FROM email_outbox
            WHERE template = 'security_alert'
        """, [("sent", True)])
        message = BytesParser(policy=policy.default).parsebytes(smtp.messages.get(timeout=1))
        assert message["To"] == user["email"]
        assert message["Subject"] == "Smirkly security alert"
        body = message.get_content()
        for term in ("New device", "UTC", "Settings > Devices"):
            assert term in body
        for secret in (user["password"], user["access_token"], user["session_id"]):
            if secret in body:
                pytest.fail("Security alert leaked account data", pytrace=False)
        assert smtp.messages.empty()


@pytest.mark.parametrize("after_claim", [False, True])
async def test_alert_requires_verified_recipient_at_claim_and_delivery(
    service_client, pgsql, worker, smtp, after_claim,
):
    # Consume the sign-up challenge. Simply flipping is_email_verified back
    # to false would otherwise make the pending verification code sendable.
    password = "A quiet summer evening"
    recipient = await _sign_up(service_client, password=password)
    cursor = pgsql["auth"].cursor()
    cursor.execute("""
        SELECT payload->>'code' FROM email_outbox
        WHERE template = 'verification_code' AND to_email = %s
    """, (recipient,))
    verified = await service_client.post(
        "/api/v0/auth/email/verify", json={"email": recipient, "code": cursor.fetchone()[0]},
    )
    assert verified.status == 204
    login = await service_client.post(
        "/api/v0/auth/token", json={"type": "password", "email": recipient, "password": password},
    )
    assert login.status == 200
    if after_claim:
        cursor.execute("""
            CREATE FUNCTION test_unverify_recipient() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                UPDATE users SET is_email_verified = false WHERE email = NEW.to_email;
                RETURN NULL;
            END $$;
            CREATE TRIGGER test_unverify_recipient AFTER UPDATE ON email_outbox
            FOR EACH ROW WHEN (OLD.status = 'pending' AND NEW.status = 'processing'
                               AND NEW.template = 'security_alert')
            EXECUTE FUNCTION test_unverify_recipient();
        """)
    else:
        cursor.execute("UPDATE users SET is_email_verified = false WHERE email = %s",
                       (recipient,))
    try:
        with worker(smtp.port):
            _wait_for(cursor, """
                SELECT template, status, attempts, last_error, payload = '{}'::jsonb
                FROM email_outbox ORDER BY template
            """, [
                ("security_alert", "dead", int(after_claim), "challenge_inactive", True),
                ("verification_code", "dead", 0, "challenge_inactive", True),
            ])
            assert smtp.messages.empty()
    finally:
        if after_claim:
            cursor.execute("DROP TRIGGER test_unverify_recipient ON email_outbox")
            cursor.execute("DROP FUNCTION test_unverify_recipient()")
