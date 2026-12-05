#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
./validate.sh
docker compose --file compose.yaml up --build --detach --wait
echo "Demo stack started. Caddy serves the authenticated site on HTTPS port 443."
