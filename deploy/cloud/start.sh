#!/usr/bin/env bash
set -euo pipefail

if [ "$(uname -s)" != "Linux" ]; then
  echo "Run this script on the EC2 instance. From this workstation use ./aws.sh deploy or ./aws.sh verify." >&2
  exit 1
fi

cd "$(dirname "$0")"
if [ "${1:-}" = "--build" ]; then
  build=(--build)
elif [ $# -eq 0 ]; then
  build=(--no-build)
else
  echo "Usage: ./start.sh [--build]" >&2
  exit 2
fi
./validate.sh
docker compose --file compose.yaml up "${build[@]}" --detach --wait
echo "Demo stack started. Caddy serves the authenticated site on HTTPS port 443."
