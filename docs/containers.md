# Local container runtime and persistence

The image contains Python 3.12, runtime dependencies, and `app/`, including web
assets and versioned synthetic fixtures. The build context allowlist excludes
local environments, databases, generated reports, secrets, and repository history.
Application dependencies are version-pinned; the base image tag can receive
upstream maintenance updates when rebuilt.

```mermaid
flowchart LR
    Browser["Host browser at 127.0.0.1:8000"] --> Port["Loopback-only published port"]
    Port --> App["Non-root API and dashboard container"]
    Image["Read-only application image"] --> App
    App --> Data[("Named volume at /data: inventory and saved scans")]
    App --> Temp["Ephemeral /tmp"]
    Recreate["Remove and recreate container"] --> App
    Data -->|"Retain original evidence"| App
    Seed["Explicit demo command"] --> Demo[("Separate /data/demo dataset and reports")]
```

The application runs as UID/GID `10001` with a read-only root filesystem, all
Linux capabilities dropped, and no privilege escalation. `/data` is writable;
the image provides its initial ownership for the named volume. A host bind mount
would need compatible permissions and is not configured by default. `/tmp` is
ephemeral. The container health check uses `/ready`, which confirms HTTP and
required inventory-table reads. It neither tests write access nor security posture.

## Start and retain data

With Docker Engine/Desktop running and Docker Compose supporting `up --wait`:

```bash
docker compose up --build --detach --wait
docker compose logs --tail=50 app
docker compose down
docker compose up --detach --wait
```

The dashboard is available at <http://127.0.0.1:8000/>. Only the host loopback
interface is published, even though the server listens on all interfaces inside
its container. Set `AI_SPM_PORT=8010` to choose another host port. Keep the database
path under the mounted `/data` directory if changing `AI_SPM_DB_PATH`.

The Compose project owns a named `inventory_data` volume. Normal `down`, `stop`,
restart, rebuild, and container recreation retain it. Keep the same project name
and directory to reuse the same volume. `docker compose down --volumes` deletes
that project's stored inventory, scans, and generated demo files; use it only
when intentionally discarding those local records.

## Generate and browse the demo in the volume

Create a new demo directory inside the volume:

```bash
docker compose run --rm --no-deps app \
  python -m app.demo --output-dir /data/demo
```

To browse that separate database on macOS/Linux:

```bash
AI_SPM_DB_PATH=/data/demo/inventory.sqlite3 \
  docker compose up --detach --wait
```

On PowerShell, set `$env:AI_SPM_DB_PATH = '/data/demo/inventory.sqlite3'` before
the `up` command. Continue using the same setting while browsing the demo. Unset
the variable and run `up` again to return to `/data/inventory.sqlite3`. Existing
demo directories are refused; the regular database is not overwritten.

## Container regression check

```bash
python tests/container_smoke.py
```

This explicit check builds a uniquely tagged image, uses an ephemeral loopback
port, and starts a separate Compose project. It verifies the non-root user,
dashboard/static delivery, creation of an asset and four findings, demo generation
and overwrite refusal, and identical saved evidence after removing and recreating
containers. It also verifies that the generated demo database can be served.
Cleanup removes that test project's containers, network, volume, and image only.
GitHub Actions runs the same check on Linux with read-only repository access.

Containers do not add application authentication or make this local development
service suitable for public deployment. No model/provider requests are made.
