# Single-instance Compose runbook

Read [cloud design and approval gates](../../docs/cloud-demo.md) before deploying.
The approved infrastructure is an Ubuntu x86-64 instance with Docker Engine
and Compose v2.24.4 or newer. Keep the Git checkouts adjacent on the cloud host
and check out the approved product and private testbed commits.

```text
/srv/ai-spm/AI-SPM-Lab
/srv/ai-spm/AI-SPM-Testbed
```

Generate a bcrypt hash using Caddy's interactive `hash-password` command.
Store the file outside both checkouts with restrictive permissions. Each line
contains the demo username and hash separated by a space. Communicate the
password only through the approved channel. Copy `.env.example` to `.env`,
set `AI_SPM_DOMAIN` to the approved DNS name or stable public IPv4 address,
and set `AI_SPM_CADDY_AUTH_FILE` to the absolute hash-file path.

On the approved EC2 instance, from this directory:

```bash
./start.sh --build   # first deployment or after a source change
docker compose ps
```

Run `./start.sh` without arguments for later restarts; it reuses the existing
images. Both scripts refuse to run on macOS. The workstation lifecycle and
smoke-test commands in `aws.sh` use only AWS CLI, SSH and HTTPS; they never
invoke local Docker or require Docker Desktop.

The root URL shows a public read-only overview of the demonstration.
Use `https://<approved-host>/workspace` to sign in to the full workspace,
or `https://<approved-host>/assessment` to start the cloud ART benchmark.
Caddy requests a short-lived certificate over port 443. Verify the public
certificate, a 200 response for the root URL, and a 401 response for
unauthenticated workspace access before sharing the URL.
The dashboard reports worker availability and job status.
The completed assessment is saved into the persistent product data volume.

The checked-in debug and smoke overrides are optional validation aids for the
EC2 instance only. They bind TLS to loopback port 8443, use a test CA, and
still require an external credential hash. Do not run them on the workstation;
use `./aws.sh verify` for deployment smoke tests. The public deployment uses
only the base Compose file.

```bash
docker compose -f compose.yaml -f compose.debug.yaml -f compose.smoke.yaml up --build -d --wait
docker compose -f compose.yaml -f compose.debug.yaml -f compose.smoke.yaml ps
```

To stop services while retaining assessments, use `docker compose stop`.
To resume, use `./start.sh`. Retain the named volumes throughout tests,
restarts and upgrades. To back up the running database before teardown,
run the existing supported SQLite backup into the mounted data volume:

```bash
docker compose exec -T app python -m app.backup --output /data/demo-backup.sqlite3
docker compose cp app:/data/demo-backup.sqlite3 ./demo-backup.sqlite3
```

Use a new backup filename for repeated exports. Store exported evidence and
database snapshots outside the repositories. After owner approval and an
export, remove the Compose project and its intended volumes during teardown.
See the cloud design for the AWS instance, disk and address lifecycle.

## AWS lifecycle

`aws.sh` runs from a workstation with AWS CLI v2 credentials for the approved
account. It records the created resource IDs in `.state/env` (not committed)
and the demo password in `.state/demo-password.txt` (mode 600).

```bash
cd deploy/cloud
./aws.sh launch      # key pair, security group, Elastic IP and instance; chargeable from here
./aws.sh deploy      # waits for cloud-init, sets the password, starts the stack, closes instance metadata
./aws.sh verify      # checks 401 without credentials, one ART job and the saved assessment
./aws.sh status
./aws.sh admin-ip ADDRESS   # move the SSH restriction if your source address changes
```

**Pause:** `./aws.sh stop` stops compute and keeps the disk and address.
`./aws.sh start` resumes; the containers restart on their own and the address
does not change. A stopped instance still incurs disk and address charges.

**Back up:** copy a consistent SQLite snapshot off the instance.

```bash
./aws.sh status   # confirms the instance and containers
cd /srv/ai-spm/AI-SPM-Lab/deploy/cloud   # on the instance, over SSH
docker compose exec -T app python -m app.backup --output /data/demo-backup.sqlite3
docker compose cp app:/data/demo-backup.sqlite3 /srv/ai-spm/backups/
```

**Shut down:** back up first, then run `./aws.sh teardown --confirm` from the
workstation. It terminates the instance (the root volume is deleted with it),
releases the address and deletes the security group. Without `--confirm` it
only prints the instruction. The key pair and local key file are kept.

## Phase 2 evidence

See [Phase 2 cloud operation](../../docs/phase2-cloud.md) for the isolated
AgentDojo and supply-chain execution environments, bounded inference settings,
authenticated evidence import and the tested rollback checkpoint. These tools
run only on demand on the EC2 host and do not start additional public services.

## Optional Nebius check

The server-side `nebius_readiness.py` tool ships disabled. It checks a
benign boolean JSON response from a configured model, with the key read
from a protected secret file. After network allowlisting, credential and
model approval, an operator can run it privately with a hard process
deadline, for example `timeout 15s python3 nebius_readiness.py` on Ubuntu.
The check emits only an outcome and uses one request. The ART worker stays
offline and has no access to the inference credential. A browser-triggered
Nebius assessment and supply-chain evaluation remain pending.
