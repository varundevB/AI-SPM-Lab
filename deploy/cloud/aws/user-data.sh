#!/bin/bash
# Cloud-init script for the single-instance demo host. Placeholders are filled
# by aws.sh at launch time. No instance IAM role is attached to the instance.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

PRODUCT_COMMIT='@PRODUCT_COMMIT@'
TESTBED_COMMIT='@TESTBED_COMMIT@'

apt-get update
apt-get install -y --no-install-recommends docker.io docker-compose-v2 git ca-certificates
systemctl enable --now docker
usermod -aG docker ubuntu

install -d -m 0755 -o ubuntu -g ubuntu /srv/ai-spm /srv/ai-spm/secrets

clone() {
  local url="$1" path="$2" commit="$3"
  if [ ! -d "$path/.git" ]; then
    sudo -u ubuntu git clone "$url" "$path"
  fi
  sudo -u ubuntu git -C "$path" checkout --detach "$commit"
  echo "$path at $(sudo -u ubuntu git -C "$path" rev-parse HEAD)"
}

clone https://github.com/varundevB/AI-SPM-Lab.git /srv/ai-spm/AI-SPM-Lab "$PRODUCT_COMMIT"
clone https://github.com/varundevB/AI-SPM-Testbed.git /srv/ai-spm/AI-SPM-Testbed "$TESTBED_COMMIT"

docker pull caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0
docker compose version
echo "ai-spm user-data complete"
