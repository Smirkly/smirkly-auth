# Developing auth in CLion

## CLion with OpenBao

Use a local checkout of `smirkly-auth` with its submodules and a sibling
[`smirkly-platform`](https://github.com/Smirkly/smirkly-platform) checkout
that includes [the secdist contract](https://github.com/Smirkly/smirkly-platform/pull/3).
This mode uses Docker Desktop, Docker Compose with `!override` support,
Bash and OpenSSL on the host.

1. Stop any previous auth process on port `8080`. For the standalone stack,
   run `docker compose --profile dev stop` from the auth checkout.
2. Open [openbao/devcontainer.json](openbao/devcontainer.json) in CLion.
   Choose **Create Dev Container and Mount Sources** and select CLion as
   the backend. The sibling checkout must be available on the host.
3. Allow the host initialization script to run. It calls the platform's
   idempotent local setup and builds the native workspace image. If the
   client skips the initialization hook, run
   `bash .devcontainer/openbao/initialize.sh` from the auth checkout.
4. Wait for CMake to load the `debug` preset. Select **Auth (Dev Container)**
   and click **Run** or **Debug**. CLion builds the target before starting it.
   Use the same buttons after edits. Stop the binary in CLion to keep its
   dependencies running.

The first native build downloads and compiles userver. The IDE workspace
stays alive independently of the auth process. Port `8080` responds after
the executable starts. Check `curl -i http://localhost:8080/ping` on the host
and open [Mailpit](http://127.0.0.1:18025) to see verification messages.
The `SMIRKLY_AUTH_PORT` and `AUTH_IDE_MAILPIT_PORT` variables override these
published ports.

This Compose project runs PostgreSQL, migrations, Mailpit and the platform's
local OpenBao stack. It uses its own database volume and the platform's
ignored seed files. The workspace waits for the Agent to render
`/run/secrets/smirkly-auth/secdist.json` and `jwt_private_key.pem`. It reads
the rendered volume and matching public key through read-only mounts.
The standalone `configs/secrets` directory is hidden inside this workspace.
The workspace has no AppRole mount or connection to the OpenBao network.

To pick up new seed values, close the Dev Container, run the following
command from the auth checkout and reopen it. The database volume survives.
The PostgreSQL role password must still match its seed.

```bash
docker compose -f docker-compose.devcontainer-openbao.yml down
```

## Standalone Dev Container

This mode uses a local secdist file and JWT pair. Follow the
[standalone setup](../README.md#standalone-development) first.

It uses the self-contained `docker-compose.devcontainer.yml` to start:

- `smirkly-postgres`
- `smirkly-migrate-devcontainer`
- `smirkly-auth-workspace`

From the CLion welcome screen, select **Remote Development**, then
**Create Dev Container**, and choose `.devcontainer/devcontainer.json`.
The IDE backend, compiler, debugger, and tests run as the non-root
`developer` user inside the workspace container.

Inside the container:

```bash
cmake --preset debug
cmake --build build-debug --parallel
ctest --test-dir build-debug --output-on-failure
./build-debug/smirkly-auth --config ./configs/static_config.yaml
```

The development image follows the host architecture, so Apple Silicon uses a
native `linux/arm64` container. The first configure downloads the exact
`userver v3.0` sources into the persistent CPM cache and builds the framework;
later builds reuse the source and compiler caches.

The production Compose file is intentionally not part of the devcontainer
configuration. Its pinned userver image is `linux/amd64` only and is not needed
by CLion, which builds and runs the service directly in the workspace.

Use the `debug` CMake preset in CLion. Configure the `smirkly-auth` run target
with `--config ./configs/static_config.yaml` and `/workspace` as the working
directory. The workspace container stays alive with `sleep infinity`; run the
service from CLion so that the separate `smirkly-auth-dev` container does not
compete for port 8080.

Do not keep the same checkout open in a local CLion window and a Remote
Development window at the same time. Both IDE backends write project-local
state to `.idea/workspace.xml`, so host-only CMake paths and profiles can leak
into the Linux workspace.

If CLion creates `/workspace/cmake-build-debug`, open
**Settings | Build, Execution, Deployment | CMake**, remove the legacy `Debug`
profile, and enable the repository preset named `debug`. The expected
executable is `/workspace/build-debug/smirkly-auth`; the preset also enables
the testsuite and `tests-control` component required by
`configs/static_config.yaml`.

For the CLion Database tool, connect from the remote backend with:

- host: `smirkly-postgres`
- port: `5432`
- database, user, and local-development password: `smirkly_auth`
- introspected schema: `smirkly_auth.public`

`localhost` is incorrect inside the workspace because PostgreSQL runs in a
separate Compose service.
