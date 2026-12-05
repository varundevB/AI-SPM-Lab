#!/usr/bin/env bash
set -euo pipefail

if [ "$(uname -s)" != "Linux" ]; then
  echo "Compose validation runs on EC2; no local Docker readiness check is required." >&2
  exit 1
fi

cd "$(dirname "$0")"

docker compose --file compose.yaml config --format json | python3 -c '
import ipaddress, json, re, sys
from pathlib import Path

caddy = json.load(sys.stdin)["services"]["caddy"]
hostname = caddy["environment"]["AI_SPM_DOMAIN"]
try:
    address = ipaddress.ip_address(hostname)
except ValueError:
    acceptable = hostname not in {"example.com", "localhost"} and re.fullmatch(
        r"[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*\.[a-zA-Z][a-zA-Z0-9-]*", hostname
    )
else:
    acceptable = address.version == 4 and address.is_global
if not acceptable:
    sys.exit("Set AI_SPM_DOMAIN to the approved HTTPS hostname or public IPv4 address.")
path = next(volume["source"] for volume in caddy["volumes"] if volume["target"] == "/etc/caddy/auth/users.caddy")
if not Path(path).is_file():
    sys.exit("Create the Caddy auth hash file outside the repositories.")
records = Path(path).read_text().splitlines()
if not records or any(not re.fullmatch(r"[A-Za-z0-9_.-]+[ \t]+\$2[aby]\$\d\d\$[./A-Za-z0-9]{53}", line) for line in records):
    sys.exit("The auth include must contain username and bcrypt hash pairs.")
'
echo "Cloud Compose configuration and authentication file validated."
