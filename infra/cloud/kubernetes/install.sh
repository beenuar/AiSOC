#!/usr/bin/env bash
# Install AiSOC into a Kubernetes cluster the cloud template created.
#
# Run from a clone of this repository at the release you want, with kubectl
# pointed at the cluster, helm 3 and python3 on PATH. Azure, Google and OCI
# Cloud Shells have all three. Each cloud's Terraform under
# infra/cloud/<cloud>/kubernetes prints the exact command for its cluster;
# see apps/docs/docs/deployment/cloud-kubernetes.md.
#
# What it does, in order, and what re-running it does:
#
#   1. ingress-nginx, behind the cloud's load balancer: internal by default,
#      public with --access public, and only reachable from --allowed-cidr.
#   2. The install's address: the --hostname given, or the load balancer's
#      own address when there is none. That becomes AISOC_PUBLIC_URL.
#   3. cert-manager, and a certificate for that address. With no hostname,
#      or a private one, it comes from the install's own authority (download
#      the root from the secret named in the output). With --tls letsencrypt
#      it comes from Let's Encrypt, which needs a public hostname.
#   4. Redis in the cluster, unless AISOC_REDIS_URL names a managed one.
#   5. The `aisoc-secrets` Secret (scripts/k8s_secrets.py). A re-run keeps
#      every generated value and only follows the database and Redis inputs.
#   6. The chart, with migrations on, the chart's own Kafka, and the address.
#   7. The first administrator, once. The password is stored in the Secret
#      `aisoc-initial-admin` and printed nowhere.
#
# Credentials come from the environment, never from the command line:
# AISOC_DB_OWNER_PASSWORD for the managed PostgreSQL owner role, and,
# optionally, AISOC_REDIS_URL for a managed Redis. Without it the installer
# runs Redis in the cluster (one pod, password-protected, on a volume), which
# is what the cloud templates expect: Redis holds caches and short-lived
# queues here, not records.
set -euo pipefail

usage() {
	cat <<'EOF'
Usage: AISOC_DB_OWNER_PASSWORD=... [AISOC_REDIS_URL=...] \
  infra/cloud/kubernetes/install.sh --cloud aws|azure|gcp|oci --db-host HOST [options]

  --cloud NAME           which cloud's load balancer to ask for (required)
  --db-host HOST         the managed PostgreSQL host (required)
  --db-port PORT         default 5432
  --db-name NAME         default aisoc
  --owner-user NAME      the database owner role, default aisoc
  --access private|public  default private
  --allowed-cidr CIDR    who may reach the console, default 10.0.0.0/8
  --hostname NAME        a DNS name for the console (optional)
  --tls internal|letsencrypt   default internal
  --admin-email EMAIL    default admin@aisoc.local
  --ha                   3 replicas of the console and API instead of 2
  --namespace NAME       default aisoc

  --render-to DIR --lb-address ADDR
                         write the generated values and manifests to DIR and
                         stop before touching a cluster (used by CI)
EOF
}

CLOUD="" DB_HOST="" DB_PORT=5432 DB_NAME=aisoc OWNER_USER=aisoc ACCESS=private
ALLOWED_CIDR=10.0.0.0/8 HOSTNAME_ARG="" TLS=internal ADMIN_EMAIL=admin@aisoc.local
HA=0 NS=aisoc RENDER_TO="" LB_ADDRESS=""
while [ "$#" -gt 0 ]; do
	case "$1" in
	--cloud) CLOUD=$2; shift 2 ;;
	--db-host) DB_HOST=$2; shift 2 ;;
	--db-port) DB_PORT=$2; shift 2 ;;
	--db-name) DB_NAME=$2; shift 2 ;;
	--owner-user) OWNER_USER=$2; shift 2 ;;
	--access) ACCESS=$2; shift 2 ;;
	--allowed-cidr) ALLOWED_CIDR=$2; shift 2 ;;
	--hostname) HOSTNAME_ARG=$2; shift 2 ;;
	--tls) TLS=$2; shift 2 ;;
	--admin-email) ADMIN_EMAIL=$2; shift 2 ;;
	--ha) HA=1; shift ;;
	--namespace) NS=$2; shift 2 ;;
	--render-to) RENDER_TO=$2; shift 2 ;;
	--lb-address) LB_ADDRESS=$2; shift 2 ;;
	-h | --help) usage; exit 0 ;;
	*) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
	esac
done

fail() { echo "install: $*" >&2; exit 1; }
[ -n "$CLOUD" ] || fail "--cloud is required"
[ -n "$DB_HOST" ] || fail "--db-host is required"
[ -n "${AISOC_DB_OWNER_PASSWORD:-}" ] || fail "set AISOC_DB_OWNER_PASSWORD in the environment"
case "$ACCESS" in private | public) ;; *) fail "--access is private or public" ;; esac
case "$TLS" in internal | letsencrypt) ;; *) fail "--tls is internal or letsencrypt" ;; esac
if [ "$TLS" = letsencrypt ] && { [ -z "$HOSTNAME_ARG" ] || [ "$ACCESS" != public ]; }; then
	fail "--tls letsencrypt needs --hostname and --access public: Let's Encrypt must reach the install"
fi
if [ -n "$RENDER_TO" ]; then
	[ -n "$LB_ADDRESS" ] || fail "--render-to needs --lb-address"
	mkdir -p "$RENDER_TO"
else
	for tool in kubectl helm python3; do
		command -v "$tool" >/dev/null || fail "$tool is not on PATH"
	done
fi
# Cluster-changing commands go through this, so --render-to runs every
# decision the installer makes and changes nothing.
run() { if [ -z "$RENDER_TO" ]; then "$@"; fi; }

ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
CHART="$ROOT/infra/helm/aisoc"
VERSION="v$(tr -d '[:space:]' <"$ROOT/VERSION")"
if [ -n "$RENDER_TO" ]; then
	WORK=$RENDER_TO
else
	WORK=$(mktemp -d)
	trap 'rm -rf "$WORK"' EXIT
fi

# ── 1. ingress-nginx behind the cloud's load balancer ──────────────────────
lb_annotations() {
	# Indented for the values file below. Internal unless --access public.
	case "$CLOUD" in
	aws)
		echo '      service.beta.kubernetes.io/aws-load-balancer-type: "nlb"'
		[ "$ACCESS" = private ] && echo '      service.beta.kubernetes.io/aws-load-balancer-internal: "true"'
		;;
	azure)
		echo '      service.beta.kubernetes.io/azure-load-balancer-health-probe-request-path: "/healthz"'
		[ "$ACCESS" = private ] && echo '      service.beta.kubernetes.io/azure-load-balancer-internal: "true"'
		;;
	gcp)
		[ "$ACCESS" = private ] && echo '      networking.gke.io/load-balancer-type: "Internal"'
		;;
	oci)
		echo '      service.beta.kubernetes.io/oci-load-balancer-shape: "flexible"'
		echo '      service.beta.kubernetes.io/oci-load-balancer-shape-flex-min: "10"'
		echo '      service.beta.kubernetes.io/oci-load-balancer-shape-flex-max: "100"'
		[ "$ACCESS" = private ] && echo '      service.beta.kubernetes.io/oci-load-balancer-internal: "true"'
		;;
	*) fail "--cloud is aws, azure, gcp or oci" ;;
	esac
	return 0
}

run kubectl get namespace "$NS" >/dev/null 2>&1 || run kubectl create namespace "$NS"

{
	echo "controller:"
	echo "  service:"
	echo "    loadBalancerSourceRanges: [\"$ALLOWED_CIDR\"]"
	echo "    annotations:"
	lb_annotations
	echo "  extraArgs:"
	# The console's certificate answers for every request, including one
	# addressed by IP, where no Ingress host can match.
	echo "    default-ssl-certificate: \"$NS/aisoc-tls\""
} >"$WORK/ingress-nginx.yaml"

run helm repo add ingress-nginx https://kubernetes.github.io/ingress-nginx >/dev/null
run helm repo add jetstack https://charts.jetstack.io >/dev/null
run helm repo add bitnami https://charts.bitnami.com/bitnami >/dev/null
run helm repo update >/dev/null
run helm upgrade --install ingress-nginx ingress-nginx/ingress-nginx \
	--namespace ingress-nginx --create-namespace -f "$WORK/ingress-nginx.yaml" --wait

# ── 2. the install's address ───────────────────────────────────────────────
echo "install: waiting for the load balancer's address"
LB=$LB_ADDRESS
for _ in $(seq 1 90); do
	[ -n "$LB" ] && break
	LB=$(kubectl -n ingress-nginx get svc ingress-nginx-controller \
		-o jsonpath='{.status.loadBalancer.ingress[0].ip}{.status.loadBalancer.ingress[0].hostname}')
	[ -n "$LB" ] && break
	sleep 10
done
[ -n "$LB" ] || fail "the load balancer never reported an address; see kubectl -n ingress-nginx describe svc ingress-nginx-controller"

if [ -n "$HOSTNAME_ARG" ]; then
	PUBLIC_URL="https://$HOSTNAME_ARG,https://$LB"
	SAN_HOST=$HOSTNAME_ARG
else
	PUBLIC_URL="https://$LB"
	SAN_HOST=""
fi
case "$LB" in
*[a-zA-Z]*) SAN_DNS=$LB SAN_IP="" ;;
*) SAN_DNS="" SAN_IP=$LB ;;
esac

# ── 3. cert-manager and the console's certificate ──────────────────────────
run helm upgrade --install cert-manager jetstack/cert-manager \
	--namespace cert-manager --create-namespace --set crds.enabled=true --wait

{
	if [ "$TLS" = internal ]; then
		cat <<EOF
apiVersion: cert-manager.io/v1
kind: Issuer
metadata: {name: aisoc-selfsigned, namespace: $NS}
spec: {selfSigned: {}}
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata: {name: aisoc-internal-ca, namespace: $NS}
spec:
  isCA: true
  commonName: AiSOC internal CA
  secretName: aisoc-internal-ca
  duration: 87600h
  privateKey: {algorithm: ECDSA, size: 256}
  issuerRef: {name: aisoc-selfsigned, kind: Issuer}
---
apiVersion: cert-manager.io/v1
kind: Issuer
metadata: {name: aisoc-ca, namespace: $NS}
spec: {ca: {secretName: aisoc-internal-ca}}
EOF
		ISSUER="{name: aisoc-ca, kind: Issuer}"
	else
		cat <<EOF
apiVersion: cert-manager.io/v1
kind: Issuer
metadata: {name: aisoc-letsencrypt, namespace: $NS}
spec:
  acme:
    server: https://acme-v02.api.letsencrypt.org/directory
    email: $ADMIN_EMAIL
    privateKeySecretRef: {name: aisoc-letsencrypt-account}
    solvers:
      - http01: {ingress: {ingressClassName: nginx}}
EOF
		ISSUER="{name: aisoc-letsencrypt, kind: Issuer}"
	fi
	echo "---"
	echo "apiVersion: cert-manager.io/v1"
	echo "kind: Certificate"
	echo "metadata: {name: aisoc-tls, namespace: $NS}"
	echo "spec:"
	echo "  secretName: aisoc-tls"
	echo "  issuerRef: $ISSUER"
	if [ "$TLS" = internal ]; then
		# Exactly the names and address the install is reached at.
		if [ -n "$SAN_HOST$SAN_DNS" ]; then
			echo "  dnsNames:"
			[ -n "$SAN_HOST" ] && echo "    - \"$SAN_HOST\""
			[ -n "$SAN_DNS" ] && echo "    - \"$SAN_DNS\""
		fi
		if [ -n "$SAN_IP" ]; then
			echo "  ipAddresses:"
			echo "    - \"$SAN_IP\""
		fi
	else
		echo "  dnsNames:"
		echo "    - \"$HOSTNAME_ARG\""
	fi
	true
} >"$WORK/certificates.yaml"
run kubectl apply -f "$WORK/certificates.yaml"

# ── 4. Redis, unless a managed one was given ───────────────────────────────
if [ -z "${AISOC_REDIS_URL:-}" ]; then
	REDIS_PASSWORD=""
	if [ -z "$RENDER_TO" ]; then
		REDIS_PASSWORD=$(kubectl -n "$NS" get secret aisoc-redis -o jsonpath='{.data.password}' 2>/dev/null | base64 -d || true)
	fi
	if [ -z "$REDIS_PASSWORD" ]; then
		REDIS_PASSWORD=$(python3 -c 'import secrets; print(secrets.token_hex(24))')
		run kubectl -n "$NS" create secret generic aisoc-redis --from-literal=password="$REDIS_PASSWORD" >/dev/null
	fi
	cat >"$WORK/redis.yaml" <<EOF
apiVersion: v1
kind: Service
metadata: {name: aisoc-redis, namespace: $NS, labels: {app.kubernetes.io/name: aisoc-redis}}
spec:
  selector: {app.kubernetes.io/name: aisoc-redis}
  ports: [{port: 6379, targetPort: 6379}]
---
apiVersion: apps/v1
kind: StatefulSet
metadata: {name: aisoc-redis, namespace: $NS}
spec:
  serviceName: aisoc-redis
  replicas: 1
  selector: {matchLabels: {app.kubernetes.io/name: aisoc-redis}}
  template:
    metadata: {labels: {app.kubernetes.io/name: aisoc-redis}}
    spec:
      securityContext: {runAsNonRoot: true, runAsUser: 999, fsGroup: 999}
      containers:
        - name: redis
          image: redis:7.4-alpine
          args: ["sh", "-c", "exec redis-server --requirepass \"\$REDIS_PASSWORD\" --appendonly yes --dir /data"]
          env:
            - name: REDIS_PASSWORD
              valueFrom: {secretKeyRef: {name: aisoc-redis, key: password}}
          ports: [{containerPort: 6379}]
          readinessProbe:
            exec: {command: ["sh", "-c", "redis-cli -a \"\$REDIS_PASSWORD\" --no-auth-warning ping | grep -q PONG"]}
          resources:
            requests: {cpu: 100m, memory: 256Mi}
            limits: {memory: 2Gi}
          securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}, readOnlyRootFilesystem: true}
          volumeMounts: [{name: data, mountPath: /data}]
  volumeClaimTemplates:
    - metadata: {name: data}
      spec:
        accessModes: [ReadWriteOnce]
        resources: {requests: {storage: 10Gi}}
EOF
	run kubectl apply -f "$WORK/redis.yaml" >/dev/null
	AISOC_REDIS_URL="redis://:$REDIS_PASSWORD@aisoc-redis.$NS.svc.cluster.local:6379/0"
	export AISOC_REDIS_URL
	unset REDIS_PASSWORD
fi

# ── 5. aisoc-secrets ───────────────────────────────────────────────────────
if [ -z "$RENDER_TO" ]; then
kubectl -n "$NS" get secret aisoc-secrets -o json >"$WORK/existing.json" 2>/dev/null || : >"$WORK/existing.json"
python3 "$ROOT/scripts/k8s_secrets.py" --namespace "$NS" --db-host "$DB_HOST" --db-port "$DB_PORT" \
	--db-name "$DB_NAME" --owner-user "$OWNER_USER" --existing "$WORK/existing.json" >"$WORK/secret.json"
kubectl apply -f "$WORK/secret.json" >/dev/null
echo "install: aisoc-secrets is in place"
fi

# ── 6. the chart ───────────────────────────────────────────────────────────
if [ "$HA" = 1 ]; then REPLICAS=3; else REPLICAS=2; fi
HOST_RULE=${HOSTNAME_ARG:-}
cat >"$WORK/aisoc.yaml" <<EOF
global:
  publicUrl: "$PUBLIC_URL"
runMigrations: true
kafka:
  deploy:
    enabled: true
ingress:
  enabled: true
  className: nginx
  # Helm merges these over the chart's defaults, so a default this install
  # must not have is removed with null: the chart's ClusterIssuer does not
  # exist here (the certificate above is the install's own), and CORS is the
  # API's to answer, from AISOC_PUBLIC_URL, not the proxy's.
  annotations:
    cert-manager.io/cluster-issuer: null
    nginx.ingress.kubernetes.io/enable-cors: null
    nginx.ingress.kubernetes.io/proxy-read-timeout: "3600"
    nginx.ingress.kubernetes.io/proxy-send-timeout: "3600"
    nginx.ingress.kubernetes.io/proxy-body-size: "64m"
  hosts:
    - host: "$HOST_RULE"
      paths:
        - {path: /api, pathType: Prefix, service: api, port: 80}
        - {path: /ws, pathType: Prefix, service: realtime, port: 80}
        - {path: /, pathType: Prefix, service: web, port: 80}
  tls:
    - secretName: aisoc-tls
      hosts: [${HOST_RULE:+"$HOST_RULE"}]
services:
  api: {replicaCount: $REPLICAS}
  web: {replicaCount: $REPLICAS}
EOF
if [ -n "$RENDER_TO" ]; then
	echo "install: rendered to $RENDER_TO; no cluster was touched"
	exit 0
fi
helm dependency build "$CHART" >/dev/null
helm upgrade --install aisoc "$CHART" --namespace "$NS" -f "$WORK/aisoc.yaml" --wait --timeout 20m

# ── 7. the first administrator, once ───────────────────────────────────────
if ! kubectl -n "$NS" get secret aisoc-initial-admin >/dev/null 2>&1; then
	PASSWORD=$(python3 -c 'import secrets; print(secrets.token_urlsafe(18))')
	printf '%s\n' "$PASSWORD" | kubectl -n "$NS" exec -i deploy/aisoc-api -- \
		python -m app.scripts.bootstrap_admin --email "$ADMIN_EMAIL" --password-stdin >/dev/null
	kubectl -n "$NS" create secret generic aisoc-initial-admin \
		--from-literal=email="$ADMIN_EMAIL" --from-literal=password="$PASSWORD" >/dev/null
	unset PASSWORD
fi

cat <<EOF

AiSOC $VERSION is installed.

  Console:          ${PUBLIC_URL%%,*}
  Admin email:      $ADMIN_EMAIL
  Admin password:   kubectl -n $NS get secret aisoc-initial-admin -o jsonpath='{.data.password}' | base64 -d
EOF
if [ "$TLS" = internal ]; then
	cat <<EOF
  Root certificate: kubectl -n $NS get secret aisoc-internal-ca -o jsonpath='{.data.ca\.crt}' | base64 -d > aisoc-root-ca.crt
                    (trust it once in your browser or OS, then the warning goes away)
EOF
fi
