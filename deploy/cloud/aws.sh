#!/usr/bin/env bash
# AWS lifecycle for the single-instance AI-SPM demo. Run from a workstation with
# AWS CLI v2 credentials for the approved account. Chargeable operations are
# launch (instance, disk, address) and the running time that follows.
#
#   ./aws.sh launch                 create key, group, address and instance (chargeable)
#   ./aws.sh deploy                 wait for cloud-init, set the password and start the stack
#   ./aws.sh verify                 end-to-end check through public HTTPS
#   ./aws.sh status
#   ./aws.sh admin-ip [IP]          restrict SSH to an administrator source address
#   ./aws.sh stop | start           pause and resume compute, keeping disk and address
#   ./aws.sh teardown               terminate instance, release address and delete group
#   ./aws.sh budget EMAIL [USD]     monthly cost budget with actual and forecast alerts (free)
#
# Settings live in .state/env after launch. AI_SPM_DOMAIN, AI_SPM_INSTANCE_TYPE
# and ADMIN_IP can be exported before launch to override the defaults.
set -euo pipefail
cd "$(dirname "$0")"
export AWS_PAGER=""
export AWS_REGION="${AWS_REGION:-eu-north-1}"
export AWS_DEFAULT_REGION="$AWS_REGION"

NAME=ai-spm-demo
STATE_DIR=.state
STATE="$STATE_DIR/env"
PASSWORD_FILE="$STATE_DIR/demo-password.txt"
SSH_KEY="$HOME/.ssh/$NAME"
CADDY_IMAGE=caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0
remote() { ssh -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 -o BatchMode=yes -i "$SSH_KEY" "ubuntu@$PUBLIC_IP" "$@"; }

need_state() { [ -f "$STATE" ] || { echo "No $STATE. Run ./aws.sh launch first." >&2; exit 1; }; . "$STATE"; }
published() { git -C "$1" ls-remote origin | grep -q "^$(git -C "$1" rev-parse HEAD)"; }
wait_ssh() {
  for _ in $(seq 1 60); do
    if remote true 2>/dev/null; then return 0; fi
    sleep 10
  done
  echo "SSH to $PUBLIC_IP is not ready." >&2; exit 1
}

case "${1:-}" in
  launch)
    umask 077
    mkdir -p "$STATE_DIR"
    [ -e "$STATE" ] && { echo "$STATE exists; use status, deploy or teardown." >&2; exit 1; }
    [ -f "$SSH_KEY" ] || ssh-keygen -q -t ed25519 -N "" -C "$NAME" -f "$SSH_KEY"
    aws ec2 describe-key-pairs --key-names "$NAME" >/dev/null 2>&1 \
      || aws ec2 import-key-pair --key-name "$NAME" \
           --public-key-material "fileb://$SSH_KEY.pub" --query KeyName --output text >/dev/null

    PRODUCT_COMMIT=$(git -C ../.. rev-parse HEAD)
    TESTBED_COMMIT=$(git -C ../../../AI-SPM-Testbed rev-parse HEAD)
    for repo in ../.. ../../../AI-SPM-Testbed; do
      published "$repo" || { echo "$(cd "$repo" && pwd) HEAD is not published to origin. Push first." >&2; exit 1; }
    done
    sed -e "s|@PRODUCT_COMMIT@|$PRODUCT_COMMIT|" -e "s|@TESTBED_COMMIT@|$TESTBED_COMMIT|" \
      aws/user-data.sh > "$STATE_DIR/user-data.sh"

    VPC_ID=$(aws ec2 describe-vpcs --filters Name=isDefault,Values=true --query Vpcs[0].VpcId --output text)
    SUBNET_ID=$(aws ec2 describe-subnets --filters Name=vpc-id,Values="$VPC_ID" Name=map-public-ip-on-launch,Values=true \
      --query 'sort_by(Subnets,&AvailabilityZone)[0].SubnetId' --output text)
    AMI=$(aws ssm get-parameter --name /aws/service/canonical/ubuntu/server/noble/stable/current/amd64/hvm/ebs-gp3/ami-id \
      --query Parameter.Value --output text)
    ROOT_DEVICE=$(aws ec2 describe-images --image-ids "$AMI" --query 'Images[0].RootDeviceName' --output text)
    ADMIN_IP="${ADMIN_IP:-$(curl -fsS --max-time 10 https://checkip.amazonaws.com | tr -d '[:space:]')}"

    SG_ID=$(aws ec2 create-security-group --group-name "$NAME" --description "AI-SPM demo: HTTPS public, SSH administrator only" \
      --vpc-id "$VPC_ID" --query GroupId --output text)
    aws ec2 authorize-security-group-ingress --group-id "$SG_ID" \
      --ip-permissions IpProtocol=tcp,FromPort=443,ToPort=443,IpRanges='[{CidrIp=0.0.0.0/0}]' \
        IpProtocol=tcp,FromPort=443,ToPort=443,Ipv6Ranges='[{CidrIpv6=::/0}]' \
        "IpProtocol=tcp,FromPort=22,ToPort=22,IpRanges=[{CidrIp=${ADMIN_IP}/32}]" >/dev/null
    ALLOCATION_ID=$(aws ec2 allocate-address --domain vpc --tag-specifications "ResourceType=elastic-ip,Tags=[{Key=Name,Value=$NAME}]" \
      --query AllocationId --output text)

    TAGS="[{\"ResourceType\":\"instance\",\"Tags\":[{\"Key\":\"Name\",\"Value\":\"$NAME\"}]},{\"ResourceType\":\"volume\",\"Tags\":[{\"Key\":\"Name\",\"Value\":\"$NAME\"}]},{\"ResourceType\":\"network-interface\",\"Tags\":[{\"Key\":\"Name\",\"Value\":\"$NAME\"}]}]"
    INSTANCE_ID=$(aws ec2 run-instances --image-id "$AMI" --instance-type "${AI_SPM_INSTANCE_TYPE:-m7i-flex.large}" \
      --key-name "$NAME" --security-group-ids "$SG_ID" --subnet-id "$SUBNET_ID" --count 1 \
      --block-device-mappings "[{\"DeviceName\":\"$ROOT_DEVICE\",\"Ebs\":{\"VolumeSize\":50,\"VolumeType\":\"gp3\",\"Encrypted\":true,\"DeleteOnTermination\":true}}]" \
      --metadata-options HttpTokens=required,HttpEndpoint=enabled,HttpPutResponseHopLimit=1 \
      --instance-initiated-shutdown-behavior stop \
      --user-data "fileb://$STATE_DIR/user-data.sh" \
      --tag-specifications "$TAGS" --query Instances[0].InstanceId --output text)
    aws ec2 wait instance-running --instance-ids "$INSTANCE_ID"
    aws ec2 associate-address --instance-id "$INSTANCE_ID" --allocation-id "$ALLOCATION_ID" --allow-reassociation >/dev/null

    cat > "$STATE" <<EOF
NAME=$NAME
INSTANCE_ID=$INSTANCE_ID
SG_ID=$SG_ID
ALLOCATION_ID=$ALLOCATION_ID
ADMIN_IP=$ADMIN_IP
PRODUCT_COMMIT=$PRODUCT_COMMIT
TESTBED_COMMIT=$TESTBED_COMMIT
EOF
    PUBLIC_IP=$(aws ec2 describe-addresses --allocation-ids "$ALLOCATION_ID" --query 'Addresses[0].PublicIp' --output text)
    echo "PUBLIC_IP=$PUBLIC_IP" >> "$STATE"
    echo "AI_SPM_DOMAIN=${AI_SPM_DOMAIN:-$PUBLIC_IP}" >> "$STATE"
    echo "Instance $INSTANCE_ID is running at $PUBLIC_IP. Next: ./aws.sh deploy"
    ;;
  deploy)
    need_state
    if [[ ! "$AI_SPM_DOMAIN" =~ ^[a-zA-Z0-9][a-zA-Z0-9.-]*$ ]]; then
      echo "Set AI_SPM_DOMAIN to the approved HTTPS hostname or public IPv4 address." >&2
      exit 1
    fi
    wait_ssh
    remote 'cloud-init status --wait >/dev/null 2>&1; cloud-init status; tail -n 4 /var/log/cloud-init-output.log'
    if [ ! -f "$PASSWORD_FILE" ]; then
      umask 077; openssl rand -base64 30 | tr -d '\n' > "$PASSWORD_FILE"
    fi
    # Hash from stdin and publish only the bcrypt record on the instance.
    remote "set -e
      cd /srv/ai-spm
      sudo chown root:root secrets && sudo chmod 755 secrets
      hash=\$(docker run --rm -i $CADDY_IMAGE caddy hash-password)
      printf 'demo %s\n' \"\$hash\" | sudo tee secrets/users.caddy >/dev/null
      sudo chmod 444 secrets/users.caddy
      cd AI-SPM-Lab/deploy/cloud
      if [ ! -e .env ]; then
        umask 077
        {
          printf 'AI_SPM_DOMAIN=%s\n' '$AI_SPM_DOMAIN'
          printf '%s\n' 'AI_SPM_CADDY_AUTH_FILE=/srv/ai-spm/secrets/users.caddy' 'AI_SPM_NEBIUS_API_KEY_FILE=/srv/ai-spm/secrets/unified-nebius.key'
        } > .env
      fi
      ./start.sh --build" < "$PASSWORD_FILE"
    # Admin access is verified, so close the metadata endpoint before the demo.
    aws ec2 modify-instance-metadata-options --instance-id "$INSTANCE_ID" --http-endpoint disabled >/dev/null
    echo "Stack started. Site: https://$AI_SPM_DOMAIN  User: demo  Password: $PASSWORD_FILE (local copy, mode 600)"
    ;;
  verify)
    need_state
    BASE="https://$AI_SPM_DOMAIN"
    code() { curl -sS -o /dev/null -w '%{http_code}' --max-time 20 "$@"; }
    [ "$(code "$BASE/")" = 200 ] || { echo "FAIL: public overview is unavailable"; exit 1; }
    [ "$(code "$BASE/demo")" = 200 ] || { echo "FAIL: demo dashboard is unavailable"; exit 1; }
    [ "$(code "$BASE/workspace")" = 401 ] || { echo "FAIL: workspace authentication"; exit 1; }
    [ "$(code "$BASE/health")" = 401 ] || { echo "FAIL: unauthenticated request was not denied"; exit 1; }
    AUTH="demo:$(cat "$PASSWORD_FILE")"
    [ "$(code -u "$AUTH" "$BASE/health")" = 200 ] || { echo "FAIL: authenticated health"; exit 1; }
    [ "$(code -u "$AUTH" "$BASE/assessment")" = 200 ] || { echo "FAIL: assessment page"; exit 1; }
    JOB=$(curl -fsS -u "$AUTH" -X POST "$BASE/ai-security/cloud/art/jobs" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
    for _ in $(seq 1 60); do
      BODY=$(curl -fsS -u "$AUTH" "$BASE/ai-security/cloud/art/jobs/$JOB")
      STATE_NAME=$(printf '%s' "$BODY" | python3 -c 'import json,sys; print(json.load(sys.stdin)["status"])')
      [ "$STATE_NAME" = complete ] || [ "$STATE_NAME" = error ] && break
      sleep 3
    done
    ASSESSMENT=$(printf '%s' "$BODY" | python3 -c 'import json,sys; print(json.load(sys.stdin)["assessment_id"])')
    [ "$STATE_NAME" = complete ] || { echo "FAIL: job $JOB ended $STATE_NAME"; exit 1; }
    [ "$(code -u "$AUTH" "$BASE/ai-security/assessments/$ASSESSMENT")" = 200 ] || { echo "FAIL: saved assessment"; exit 1; }
    if curl -s --max-time 5 "http://$PUBLIC_IP:8000/health" >/dev/null 2>&1; then echo "FAIL: product port is public"; exit 1; fi
    echo "PASS: 401 without credentials, ART job $JOB complete, assessment $ASSESSMENT saved, product port not public."
    ;;
  status)
    need_state
    aws ec2 describe-instances --instance-ids "$INSTANCE_ID" \
      --query 'Reservations[0].Instances[0].{state:InstanceState.Name,type:InstanceType,ip:PublicIpAddress,metadata:MetadataOptions.HttpEndpoint}' --output table
    remote 'cd /srv/ai-spm/AI-SPM-Lab/deploy/cloud && docker compose ps --format "table {{.Service}}\t{{.Status}}"' 2>/dev/null || echo "(SSH status unavailable)"
    ;;
  admin-ip)
    need_state
    NEW_IP="${2:?Usage: ./aws.sh admin-ip ADDRESS}"
    OLD_CIDR=$(aws ec2 describe-security-groups --group-ids "$SG_ID" \
      --query "SecurityGroups[0].IpPermissions[?FromPort==\`22\`].IpRanges[0].CidrIp" --output text)
    aws ec2 revoke-security-group-ingress --group-id "$SG_ID" --protocol tcp --port 22 --cidr "$OLD_CIDR"
    aws ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol tcp --port 22 --cidr "$NEW_IP/32"
    sed -i.bak "s/^ADMIN_IP=.*/ADMIN_IP=$NEW_IP/" "$STATE" && rm -f "$STATE.bak"
    echo "SSH is now restricted to $NEW_IP/32."
    ;;
  stop) need_state; aws ec2 stop-instances --instance-ids "$INSTANCE_ID" --query 'StoppingInstances[0].CurrentState.Name' --output text ;;
  start)
    need_state; aws ec2 start-instances --instance-ids "$INSTANCE_ID" --query 'StartingInstances[0].CurrentState.Name' --output text
    aws ec2 wait instance-status-ok --instance-ids "$INSTANCE_ID"
    echo "Instance is up; containers restart automatically at https://$AI_SPM_DOMAIN"
    ;;
  teardown)
    need_state
    [ "${2:-}" = "--confirm" ] || { echo "Back up first (see README), then run: ./aws.sh teardown --confirm"; exit 1; }
    aws ec2 terminate-instances --instance-ids "$INSTANCE_ID" >/dev/null
    aws ec2 wait instance-terminated --instance-ids "$INSTANCE_ID"
    aws ec2 release-address --allocation-id "$ALLOCATION_ID"
    aws ec2 delete-security-group --group-id "$SG_ID"
    rm -f "$STATE"
    echo "Terminated $INSTANCE_ID, released the address and deleted the security group. Key pair $NAME and $SSH_KEY were kept."
    ;;
  budget)
    EMAIL="${2:?Usage: ./aws.sh budget EMAIL [USD]}"; AMOUNT="${3:-25}"; ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
    START=$(date -u +%Y-%m-01); END=$(date -u -v+1y +%Y-%m-01 2>/dev/null || date -u -d '+1 year' +%Y-%m-01)
    for kind in ACTUAL FORECAST; do
      threshold=100; [ "$kind" = ACTUAL ] && threshold=80
      aws budgets create-budget --account-id "$ACCOUNT" --budget "{
        \"BudgetName\": \"$NAME-$kind\", \"BudgetLimit\": {\"Amount\": \"$AMOUNT\", \"Unit\": \"USD\"},
        \"BudgetType\": \"COST\", \"TimeUnit\": \"MONTHLY\", \"TimePeriod\": {\"Start\": \"$START\", \"End\": \"$END\"},
        \"CostTypes\": {\"IncludeCredit\": false, \"IncludeRefund\": false, \"IncludeSupport\": false}}" \
        --notifications-with-subscribers "[{
          \"Notification\": {\"NotificationType\": \"$kind\", \"ComparisonOperator\": \"GREATER_THAN\", \"Threshold\": $threshold, \"ThresholdType\": \"PERCENTAGE_OF_BUDGET\"},
          \"Subscribers\": [{\"SubscriptionType\": \"EMAIL\", \"Address\": \"$EMAIL\"}]}]" >/dev/null
    done
    echo "Created monthly budgets of USD $AMOUNT with alerts to $EMAIL."
    ;;
  *) sed -n '2,15p' "$(dirname "$0")/aws.sh" | sed 's/^# \{0,1\}//'; exit 1 ;;
esac
