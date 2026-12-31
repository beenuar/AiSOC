#!/usr/bin/env bash
# First-boot installer for AiSOC on a single cloud machine.
#
# Run once by cloud-init (AWS, Azure, Google Cloud and Oracle Cloud templates
# in infra/cloud/). Every cloud uses this same script, so a fix lands on all
# four at once. It reads its settings from /etc/aisoc/install.env, which the
# template writes, and never takes a secret from there: the administrator
# password is generated here, on the machine.
#
#   AISOC_CLOUD          aws | azure | gcp | oci
#   AISOC_VERSION        release tag to install, e.g. v25.3.0
#   AISOC_SIZE           small (core profile) | medium (full profile)
#   AISOC_ACCESS         private | public: which address goes first in links
#   AISOC_HOSTNAME       optional name people use (internal DNS or a domain)
#   AISOC_PUBLIC_ADDRESS optional public IP the template reserved (OCI)
#   AISOC_ADMIN_EMAIL    the first administrator's sign-in address
#   AISOC_SECRET_REF     optional cloud secret to store the password in:
#                        aws: SSM parameter name; azure: Key Vault secret URL
#                        (https://<vault>.vault.azure.net/secrets/<name>);
#                        gcp: projects/<p>/secrets/<name>
#
# Progress goes to /var/log/aisoc-install.log. On success the console address
# is written to /etc/aisoc/console-url and the password to
# /root/aisoc-initial-admin.txt (readable by root only) and, when
# AISOC_SECRET_REF is set, to that secret.
set -euo pipefail
umask 077

LOG=/var/log/aisoc-install.log
exec > >(tee -a "$LOG") 2>&1
echo "[aisoc] first-boot install started $(date -u +%FT%TZ)"

# Google Cloud runs a startup script on every boot; install once.
if [ -f /etc/aisoc/installed ]; then
  echo "[aisoc] already installed; nothing to do"
  exit 0
fi

# shellcheck disable=SC1091
. /etc/aisoc/install.env

: "${AISOC_CLOUD:?}" "${AISOC_VERSION:?}" "${AISOC_ADMIN_EMAIL:?}"
AISOC_SIZE="${AISOC_SIZE:-small}"
AISOC_ACCESS="${AISOC_ACCESS:-private}"
AISOC_HOSTNAME="${AISOC_HOSTNAME:-}"
AISOC_PUBLIC_ADDRESS="${AISOC_PUBLIC_ADDRESS:-}"
AISOC_SECRET_REF="${AISOC_SECRET_REF:-}"
INSTALL_DIR=/opt/aisoc
REPO=https://github.com/beenuar/AiSOC.git

meta() { curl -fsS --max-time 5 "$@"; }

private_ip() {
  case "$AISOC_CLOUD" in
    aws)
      local t
      t=$(curl -fsS --max-time 5 -X PUT http://169.254.169.254/latest/api/token -H 'X-aws-ec2-metadata-token-ttl-seconds: 300')
      meta -H "X-aws-ec2-metadata-token: $t" http://169.254.169.254/latest/meta-data/local-ipv4 ;;
    azure)
      meta -H 'Metadata: true' 'http://169.254.169.254/metadata/instance/network/interface/0/ipv4/ipAddress/0/privateIpAddress?api-version=2021-02-01&format=text' ;;
    gcp)
      meta -H 'Metadata-Flavor: Google' http://169.254.169.254/computeMetadata/v1/instance/network-interfaces/0/ip ;;
    oci)
      meta -H 'Authorization: Bearer Oracle' http://169.254.169.254/opc/v2/vnics/ | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["privateIp"])' ;;
    *) echo "unknown AISOC_CLOUD=$AISOC_CLOUD" >&2; return 1 ;;
  esac
}

public_ip() {
  if [ -n "$AISOC_PUBLIC_ADDRESS" ]; then echo "$AISOC_PUBLIC_ADDRESS"; return; fi
  case "$AISOC_CLOUD" in
    aws)
      local t
      t=$(curl -fsS --max-time 5 -X PUT http://169.254.169.254/latest/api/token -H 'X-aws-ec2-metadata-token-ttl-seconds: 300')
      meta -H "X-aws-ec2-metadata-token: $t" http://169.254.169.254/latest/meta-data/public-ipv4 || true ;;
    azure)
      meta -H 'Metadata: true' 'http://169.254.169.254/metadata/instance/network/interface/0/ipv4/ipAddress/0/publicIpAddress?api-version=2021-02-01&format=text' || true ;;
    gcp)
      meta -H 'Metadata-Flavor: Google' http://169.254.169.254/computeMetadata/v1/instance/network-interfaces/0/access-configs/0/external-ip || true ;;
    *) true ;;
  esac
}

# ── Addresses ────────────────────────────────────────────────────────────────
PRIVATE_IP=$(private_ip)
PUBLIC_IP=""
if [ "$AISOC_ACCESS" = "public" ]; then
  # A reserved address (an AWS Elastic IP, say) is attached after the
  # instance starts, so wait for it rather than issue a certificate without it.
  for _ in $(seq 1 60); do
    PUBLIC_IP=$(public_ip)
    [ -n "$PUBLIC_IP" ] && break
    sleep 5
  done
  [ -n "$PUBLIC_IP" ] || echo "[aisoc] no public IP appeared; the console is reachable on the private address only"
fi
urls=()
[ -n "$AISOC_HOSTNAME" ] && urls+=("https://${AISOC_HOSTNAME}")
[ -n "$PUBLIC_IP" ] && urls+=("https://${PUBLIC_IP}")
urls+=("https://${PRIVATE_IP}")
PUBLIC_URL=$(IFS=,; echo "${urls[*]}")
echo "[aisoc] install address: $PUBLIC_URL"

# ── Docker ───────────────────────────────────────────────────────────────────
export DEBIAN_FRONTEND=noninteractive
if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
  apt-get update -q
  apt-get install -yq docker.io docker-compose-v2 git make python3 openssl curl
  systemctl enable --now docker
fi

# ── AiSOC, at the release the template names ─────────────────────────────────
if [ ! -d "$INSTALL_DIR/.git" ]; then
  git clone --depth 1 --branch "$AISOC_VERSION" "$REPO" "$INSTALL_DIR"
fi
cd "$INSTALL_DIR"
make env
set_env() {
  if grep -q "^$1=" .env; then sed -i "s|^$1=.*|$1=$2|" .env; else printf '%s=%s\n' "$1" "$2" >> .env; fi
}
set_env AISOC_PUBLIC_URL "$PUBLIC_URL"
set_env AISOC_VERSION "$AISOC_VERSION"
# Recorded in .env so every later `docker compose` and `make` command here
# (make upgrade, make doctor) runs the same files and profile as this one.
set_env COMPOSE_FILE "docker-compose.yml:infra/compose/docker-compose.https.yml"
if [ "$AISOC_SIZE" = "medium" ]; then
  set_env COMPOSE_PROFILES full
  set_env AISOC_LAKE_WRITER_ENABLED true
  set_env AISOC_GRAPH_ENABLED true
fi

COMPOSE=(docker compose)
"${COMPOSE[@]}" up -d

echo "[aisoc] waiting for the console"
for _ in $(seq 1 180); do
  code=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 5 "https://${PRIVATE_IP}/login" || true)
  [ "$code" = "200" ] && break
  sleep 10
done
[ "${code:-}" = "200" ] || { echo "[aisoc] the console did not come up; see 'docker compose ps' in $INSTALL_DIR"; exit 1; }

# ── First administrator ──────────────────────────────────────────────────────
PASSWORD=$(openssl rand -base64 24 | tr -d '/+=' | cut -c1-24)
printf '%s\n' "$PASSWORD" | "${COMPOSE[@]}" run --rm -T api \
  python -m app.scripts.bootstrap_admin --email "$AISOC_ADMIN_EMAIL" --password-stdin >/dev/null

CONSOLE="${urls[0]}"
mkdir -p /etc/aisoc
printf '%s\n' "$CONSOLE" > /etc/aisoc/console-url
chmod 644 /etc/aisoc/console-url
printf 'Console: %s\nEmail: %s\nPassword: %s\n' "$CONSOLE" "$AISOC_ADMIN_EMAIL" "$PASSWORD" > /root/aisoc-initial-admin.txt
chmod 600 /root/aisoc-initial-admin.txt

store_secret() {
  case "$AISOC_CLOUD" in
    aws)
      command -v aws >/dev/null 2>&1 || snap install aws-cli --classic
      local region
      region=$(curl -fsS -X PUT http://169.254.169.254/latest/api/token -H 'X-aws-ec2-metadata-token-ttl-seconds: 60' \
        | xargs -I{} curl -fsS -H 'X-aws-ec2-metadata-token: {}' http://169.254.169.254/latest/meta-data/placement/region)
      aws ssm put-parameter --region "$region" --name "$AISOC_SECRET_REF" --type SecureString \
        --value "$PASSWORD" --overwrite >/dev/null ;;
    azure)
      local token
      token=$(meta -H 'Metadata: true' 'http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https%3A%2F%2Fvault.azure.net' \
        | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')
      curl -fsS -X PUT "${AISOC_SECRET_REF}?api-version=7.4" -H "Authorization: Bearer $token" \
        -H 'Content-Type: application/json' -d "{\"value\": \"$PASSWORD\"}" >/dev/null ;;
    gcp)
      local token data
      token=$(meta -H 'Metadata-Flavor: Google' http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token \
        | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')
      data=$(printf '%s' "$PASSWORD" | base64 -w0)
      curl -fsS -X POST "https://secretmanager.googleapis.com/v1/${AISOC_SECRET_REF}:addVersion" \
        -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
        -d "{\"payload\": {\"data\": \"$data\"}}" >/dev/null ;;
    *) return 0 ;;
  esac
}
if [ -n "$AISOC_SECRET_REF" ]; then
  if store_secret; then
    echo "[aisoc] administrator password stored in $AISOC_SECRET_REF"
  else
    echo "[aisoc] could not store the password in $AISOC_SECRET_REF; it is in /root/aisoc-initial-admin.txt"
  fi
fi

date -u +%FT%TZ > /etc/aisoc/installed
echo "[aisoc] installed. Console: $CONSOLE (sign in as $AISOC_ADMIN_EMAIL)"
echo "[aisoc] trust this install's certificate authority: $CONSOLE/aisoc-root-ca.crt"
