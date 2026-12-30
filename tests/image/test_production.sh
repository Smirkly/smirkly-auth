#!/usr/bin/env bash
# Run from the repository root with a local production image as the argument.
set -euo pipefail

image=${1:?expected a production image tag}
work=$(mktemp -d)
name="auth-check-$(openssl rand -hex 8)"
cleanup() {
    docker rm -fv "$name" "$name-db" >/dev/null 2>&1 || true
    docker network rm "$name" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT

# Check context filtering with synthetic files only, independently of image layers.
mkdir -p "$work/context/configs/"{secrets,dynamic_config}
cp .dockerignore "$work/context/"
touch "$work/context/configs/"{config_vars.yaml,config_vars.local.yaml,config_vars.docker.yaml,config_vars.prod.yaml}
touch "$work/context/configs/"{secrets/key.pem,dynamic_config.json,dynamic_config/test.local.json,dynamic_config/test.prod.json}
touch "$work/context/configs/static_config.prod.yaml"
docker build --output "type=local,dest=$work/export" -f - "$work/context" <<'DOCKER'
FROM scratch
COPY configs /configs
DOCKER
test "$(find "$work/export/configs" -type f)" = "$work/export/configs/static_config.prod.yaml"

docker run --rm --entrypoint /bin/sh "$image" -ec '
    test "$(id -u)" = 10001
    test -w /var/cache/smirkly-auth
    test -f /app/configs/static_config.prod.yaml
    test ! -e /app/configs/config_vars.yaml
    test ! -e /app/configs/secrets
    test ! -e /src
'

docker network create "$name" >/dev/null
docker run -d --name "$name-db" --network "$name" --network-alias smirkly-postgres \
    -e POSTGRES_USER=smirkly_auth -e POSTGRES_PASSWORD=smirkly_auth \
    postgres:16 >/dev/null
for i in {1..60}; do
    if docker exec "$name-db" pg_isready -qh 127.0.0.1 -U smirkly_auth; then break; fi
    sleep 1
done

migrate() {
    docker run --rm --network "$name" -v "$PWD/migrations:/migrations:ro" \
        migrate/migrate:v4.19.1 -path=/migrations \
        -database='postgres://smirkly_auth:smirkly_auth@smirkly-postgres:5432/smirkly_auth?sslmode=disable' "$@"
}

# Create a disposable v0 database. Never replay the cutover on an existing account.
migrate goto 15
docker exec -i "$name-db" psql -X -v ON_ERROR_STOP=1 -U smirkly_auth <<'SQL'
INSERT INTO users (username, phone, password_hash)
VALUES ('legacy_user', '+12025550129',
        '$argon2id$v=19$m=19456,t=2,p=1$c21pcmtseS10ZXN0LTAwMQ$KJ0vEeSr1gekayHlXD8qLsqZYWl5JWKvZceUeB+EvzU');
INSERT INTO devices (user_id, device_type, device_name, created_at, last_seen_at)
SELECT id, 'web', device, '2024-01-01 UTC', last_seen
FROM users CROSS JOIN (VALUES
    ('rotated', NULL::timestamptz),
    ('unused', '2024-01-15 UTC'::timestamptz),
    ('newer', '2024-03-01 UTC'::timestamptz)
) AS old(device, last_seen);
INSERT INTO sessions (user_id, device_id, refresh_token_hash, token_family_id,
                      created_at, last_used_at, authenticated_at, expires_at, absolute_expires_at)
SELECT d.user_id, d.id, gen_random_uuid()::text, gen_random_uuid(), created,
       used, created, created + interval '1 day', created + interval '30 days'
FROM devices d JOIN (VALUES
    ('rotated', '2024-01-11 UTC'::timestamptz, '2024-02-01 UTC'::timestamptz),
    ('rotated', '2024-01-30 UTC', NULL),
    ('unused', '2024-02-02 UTC', NULL),
    ('newer', '2024-02-10 UTC', NULL)
) AS activity(device, created, used) ON d.device_name = activity.device;
SQL
migrate up
docker exec -i "$name-db" psql -X -v ON_ERROR_STOP=1 -U smirkly_auth <<'SQL'
DO $$
BEGIN
    IF (SELECT count(*) FROM devices
        WHERE (device_name, last_seen_at) IN (
            ('rotated', '2024-02-01 UTC'::timestamptz),
            ('unused', '2024-02-02 UTC'::timestamptz),
            ('newer', '2024-03-01 UTC'::timestamptz)
        )) <> 3 THEN
        RAISE EXCEPTION 'upgrade lost device activity';
    END IF;
END;
$$;
SQL

# Exercise the image's own entrypoint, default config and non-root user.
mkdir -p "$work/runtime/secrets"
sed 's/^dynamic-config-updates-enabled: true$/dynamic-config-updates-enabled: false/' \
    configs/config_vars.prod.example.yaml > "$work/runtime/config_vars.yaml"
cp configs/secdist.example.json "$work/runtime/secrets/secdist.json"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
    -out "$work/runtime/secrets/auth_jwt_private.pem" 2>/dev/null
openssl pkey -in "$work/runtime/secrets/auth_jwt_private.pem" -pubout \
    -out "$work/runtime/secrets/auth_jwt_public.pem"
docker create --name "$name" --network "$name" "$image" >/dev/null
python3 - "$work/runtime" <<'PY' | docker cp -a - "$name:/app/configs"
from pathlib import Path
import sys
import tarfile


def owner(item):
    item.uid = item.gid = 10001
    item.uname = item.gname = "smirkly-auth"
    item.mode = 0o700 if item.isdir() else 0o600
    return item


with tarfile.open(fileobj=sys.stdout.buffer, mode="w|") as archive:
    for file in Path(sys.argv[1]).iterdir():
        archive.add(file, arcname=file.name, filter=owner)
PY

request() {
    docker run --rm --network "container:$name" curlimages/curl:8.12.1 \
        --silent --show-error --max-time 3 --output /dev/null --write-out '%{http_code}' "$@"
}
for action in start restart; do
    docker "$action" "$name" >/dev/null
    for i in {1..30}; do
        if [[ $(request http://127.0.0.1:8081/health/ready) == 200 ]]; then break; fi
        sleep 1
    done
    test "$(request http://127.0.0.1:8081/health/ready)" = 200
    test "$(request http://127.0.0.1:8080/health/ready)" = 404
    for identifier in '"username":"legacy_user"' '"phone":"+12025550129"'; do
        test "$(request http://127.0.0.1:8080/api/v0/auth/token \
            --json "{\"type\":\"password\",\"password\":\"Old-test-123\",$identifier}")" = 200
    done
done
