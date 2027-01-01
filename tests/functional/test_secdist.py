import asyncio
import json
import subprocess

import pytest
import yaml


def test_postgres_uses_native_secdist_alias(service_config):
    postgres = service_config["components_manager"]["components"]["postgres-auth"]
    # A dbconnection entry would let the default pytest plugin bypass secdist.
    assert "dbconnection" not in postgres
    assert postgres["dbalias"] == "smirkly_auth"


@pytest.fixture
def check_startup_failure(
    service_binary, service_config_path_temp, choose_free_port, tmp_path,
):
    # Leave the running testsuite service and its log capture untouched.
    config = yaml.safe_load(service_config_path_temp.read_text())
    components = config["components_manager"]["components"]
    for listener in ("listener", "listener-monitor"):
        components["server"][listener]["port"] = choose_free_port()
        components["server"][listener]["address"] = "127.0.0.1"
    components["logging"]["loggers"]["default"] = {
        "file_path": "@stderr",
        "level": "debug",
    }
    secdist = tmp_path / "secdist.json"
    components["default-secdist-provider"]["config"] = str(secdist)
    config_path = tmp_path / "config.yaml"
    config_path.write_text(yaml.safe_dump(config))

    def check(contents, expected, sensitive=()):
        try:
            if contents is not None:
                secdist.touch(mode=0o600)
                secdist.write_text(contents)
            result = subprocess.run(
                [service_binary.resolve(), "--config", config_path],
                cwd=tmp_path,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                # Instrumented builds can spend over 10 s shutting down
                # all components after rejecting an invalid configuration.
                timeout=30,
                check=False,
            )
        except subprocess.TimeoutExpired:
            pytest.fail("Service did not reject invalid startup configuration in time", pytrace=False)
        finally:
            secdist.unlink(missing_ok=True)

        # Do not let pytest's assertion rewriting echo captured secrets.
        if any(value.encode() in result.stdout for value in sensitive):
            pytest.fail("Startup logs exposed a secdist value", pytrace=False)
        if result.returncode != 1 or expected.encode() not in result.stdout:
            pytest.fail(f"Expected startup failure mentioning {expected!r}", pytrace=False)

    return check


def test_requires_secdist_file(check_startup_failure):
    check_startup_failure(None, "Cannot load secdist config")


def test_requires_valid_json_secdist(check_startup_failure, service_secdist_path):
    document = json.loads(service_secdist_path.read_text())
    truncated = json.dumps(document)[:-1]
    check_startup_failure(truncated, "Cannot load secdist config", document["auth"].values())


def test_requires_auth_section(check_startup_failure, service_secdist_path):
    document = json.loads(service_secdist_path.read_text())
    del document["auth"]
    check_startup_failure(json.dumps(document), "secdist auth must be an object")


@pytest.mark.parametrize(
    "field, value",
    [
        ("refresh_token_pepper", None),
        ("verification_code_pepper", 42),
        ("refresh_token_pepper", ""),
        ("verification_code_pepper", ""),
        ("totp_key", "too-short"),
        ("totp_key", "z" * 64),
        ("smtp_password", ""),
        ("smtp_password", "<no value>"),
    ],
)
def test_requires_nonempty_auth_secrets(
    check_startup_failure, service_secdist_path, field, value,
):
    document = json.loads(service_secdist_path.read_text())
    auth = document["auth"]
    sensitive = tuple(auth.values())
    if value is None:
        del auth[field]
    else:
        auth[field] = value

    check_startup_failure(json.dumps(document), f"secdist auth.{field}", sensitive)


def test_requires_auth_database_alias(check_startup_failure, service_secdist_path):
    document = json.loads(service_secdist_path.read_text())
    document["postgresql_settings"]["databases"].clear()
    check_startup_failure(
        json.dumps(document), "dbalias smirkly_auth not found", document["auth"].values(),
    )


def test_rejects_duplicate_kid(check_startup_failure, service_secdist_path, service_source_dir):
    document = json.loads(service_secdist_path.read_text())
    public = (service_source_dir / "third_party/cpp-jwt/examples/rsa_256/jwtRS256.key.pub").read_text()
    key = {"kid": "same", "public_key": public}
    document["auth"]["rotation"] = {"jwt": {**key, "verify": [key]}}
    check_startup_failure(json.dumps(document), "duplicate JWT key id")


def test_rejects_mismatched_signing_key(check_startup_failure, service_secdist_path):
    document = json.loads(service_secdist_path.read_text())
    key = subprocess.check_output(["openssl", "genrsa", "2048"], stderr=subprocess.DEVNULL)
    public = subprocess.check_output(["openssl", "rsa", "-pubout"], input=key,
                                     stderr=subprocess.DEVNULL).decode()
    document["auth"]["rotation"] = {
        "jwt": {"kid": "wrong", "public_key": public, "verify": []},
    }
    check_startup_failure(json.dumps(document), "JWT signing key mismatch", [public])


def test_rejects_duplicate_previous_pepper(check_startup_failure, service_secdist_path):
    document = json.loads(service_secdist_path.read_text())
    previous = document["auth"]["refresh_token_pepper"]
    document["auth"]["rotation"] = {"previous_refresh_token_pepper": previous}
    check_startup_failure(json.dumps(document), "duplicate secdist pepper version", [previous])


async def test_unavailable_dynamic_config_without_snapshot_fails_closed(
    service_binary, service_config_path_temp, choose_free_port, tmp_path, mockserver, mockserver_info,
):
    # The testsuite HTTP client only allows requests to the mock server.
    # Require an actual failed fetch, not a local rejection by its URL policy.
    requested = asyncio.Event()

    @mockserver.handler("/cold-start/configs/values")
    def unavailable(_request):
        requested.set()
        return mockserver.make_response(status=503)

    config = yaml.safe_load(service_config_path_temp.read_text())
    components = config["components_manager"]["components"]
    for listener in ("listener", "listener-monitor"):
        components["server"][listener].update(port=choose_free_port(), address="127.0.0.1")
    components["logging"]["loggers"]["default"] = {"file_path": "@stderr", "level": "warning"}
    components["dynamic-config"].update({
        "updates-enabled": True,
        "fs-cache-path": str(tmp_path / "empty-cache.json"),
    })
    components["dynamic-config-client"].update({
        "load-enabled": True,
        "config-url": mockserver_info.url("cold-start"),
        "http-retries": 1,
    })
    components["dynamic-config-client-updater"]["load-enabled"] = True
    config_path = tmp_path / "config.yaml"
    config_path.write_text(yaml.safe_dump(config))
    process = await asyncio.create_subprocess_exec(
        service_binary.resolve(), "--config", config_path,
        cwd=tmp_path, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        # Keep the mockserver event loop running throughout startup and shutdown.
        status = await asyncio.wait_for(process.wait(), timeout=30)
    except asyncio.TimeoutError:
        pytest.fail(f"Auth did not exit after config outage (fetch attempted: {requested.is_set()})")
    finally:
        if process.returncode is None:
            process.kill()
            await process.wait()
    assert requested.is_set(), "Auth never contacted the dynamic config source"
    assert status == 1
