---
id: cloud-kubernetes
title: Large installs on Kubernetes in your own cloud
sidebar_label: Your own cloud (Kubernetes)
---

# Large installs on Kubernetes in your own cloud

The [single-machine templates](cloud.md) suit most teams. When one machine is
not enough, each of the four clouds has a Terraform module that creates a
managed Kubernetes cluster and a managed PostgreSQL in your account, and one
installer puts AiSOC on it. Everything runs on your bill and your network.

| Cloud | Module | Cluster | Database |
|---|---|---|---|
| AWS | `infra/cloud/aws/kubernetes` | EKS, managed node group, EBS CSI driver | RDS for PostgreSQL 16, TLS forced |
| Azure | `infra/cloud/azure/kubernetes` | AKS on your VNet | PostgreSQL flexible server 16 in a delegated subnet |
| Google Cloud | `infra/cloud/gcp/kubernetes` | Private, VPC-native GKE with Cloud NAT | Cloud SQL for PostgreSQL 16 on a private IP, TLS only |
| Oracle Cloud | `infra/cloud/oci/kubernetes` | OKE with one node pool | OCI Database with PostgreSQL 16 |

Redis, Kafka, the ingress controller and the certificate run inside the
cluster; the installer puts them there. The database is managed because it
holds the records you keep; Redis holds caches and short-lived queues.

## What it asks

| Variable | Meaning |
|---|---|
| `high_availability` | `false` (default): 3 nodes, 2 replicas of the console and API, one database. `true`: 6 nodes, 3 replicas, and a standby database in another zone. |
| `access` | `private` (default): an internal load balancer, reachable from your network or VPN. `public`: an internet-facing one. |
| `allowed_cidr` | Only this range can reach the console. |
| `api_access_cidrs` | Who may reach the Kubernetes API, to run the installer. Default: anywhere (authentication still applies), because Cloud Shell's address is not fixed. Narrow it once installed. |
| `hostname` | Optional DNS name for the console. Without one, the console is at the load balancer's address. |
| `admin_email` | The first administrator. |

Each module also needs where to install: `project_id` (Google Cloud),
`subscription_id` (Azure), `compartment_ocid` (OCI); AWS uses the account
your credentials belong to. Check the cost with your cloud's calculator
first: a cluster, a NAT gateway and a managed database cost more than one VM.

## Installing

From any machine with Terraform, kubectl, Helm 3, Python 3 and your cloud's
CLI signed in. Azure Cloud Shell, Google Cloud Shell and OCI Cloud Shell
come with all of them; on AWS CloudShell, install Terraform and Helm first.

```bash
git clone https://github.com/beenuar/AiSOC.git
cd AiSOC && git checkout "$(git describe --tags --abbrev=0)"   # the latest release
cd infra/cloud/gcp/kubernetes      # or aws, azure, oci
terraform init
terraform apply -var project_id=my-project   # plus any variables above
eval "$(terraform output -raw install_command)"
```

`install_command` points kubectl at the new cluster and runs
`infra/cloud/kubernetes/install.sh` with this install's database and choices.
The database password goes from Terraform state to the installer through the
environment, never on a command line. The installer:

1. Installs ingress-nginx behind the cloud's load balancer, internal unless
   access is public, limited to `allowed_cidr`.
2. Takes the install's address: the hostname if you gave one, and the load
   balancer's address. This becomes `AISOC_PUBLIC_URL`
   ([Install address](public-url.md)).
3. Installs cert-manager and issues a certificate for exactly that address
   from the install's own authority. With a public hostname you can ask for a
   Let's Encrypt certificate instead (`--tls letsencrypt`).
4. Runs Redis in the cluster, password-protected, on a volume.
5. Writes the `aisoc-secrets` Secret: every key `make env` generates for
   Compose, and connection strings for the two database roles, `aisoc`
   (owns the schema, applies migrations) and `aisoc_app` (what the services
   use, subject to row-level security).
6. Installs the chart with migrations on and the chart's own Kafka.
7. Creates the first administrator, once.

It prints the console address and the commands that read the administrator's
password and the root certificate. Trust the root certificate once in your
browser or operating system and the warning goes away.

## Running it

- **Re-running the installer is safe.** It keeps every generated secret,
  the Redis password and the administrator. It follows a changed database
  password, and upgrades the chart.
- **Upgrading:** check out the new release tag and run `install_command`
  again. Migrations run before the new version serves traffic. Back up the
  database first ([Backup and restore](../operations/backup-and-restore.md)).
- **Deleting:** the database is protected from `terraform destroy`. Take a
  final backup, then remove that protection (`deletion_protection` on AWS
  and Google Cloud, `prevent_destroy` on Azure and OCI) on purpose.

## What has and has not been checked

Each module is formatted and validated by Terraform in CI, and the
installer's output for every cloud and choice is rendered through the chart
and checked against the Kubernetes schema. They have not yet been applied in
a real account by this project. If you are the first, please report what
happened, good or bad, in a GitHub issue.

For an AWS install that also wants MSK and ElastiCache, the operator-grade
Terraform in `infra/terraform/` provisions those; the same installer works
against it with `--db-host` and `AISOC_REDIS_URL` set.
