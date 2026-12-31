# AiSOC on your own cloud

Single-machine installs for AWS, Azure, Google Cloud and Oracle Cloud. Each
creates one VM in your account, on your bill, running AiSOC behind HTTPS on
the VM's own address. Nothing is sent to the AiSOC project, and nothing runs
outside your account.

| Cloud | How you start it | Template |
|---|---|---|
| AWS | CloudFormation, Create stack, Upload `aisoc-aws.yaml` from the release | `aws/aisoc-single.yaml` |
| Azure | Custom deployment with the portal wizard | `azure/azuredeploy.json` and `azure/createUiDefinition.json` |
| Google Cloud | Cloud Shell, following `gcp/tutorial.md` | `gcp/*.tf` |
| Oracle Cloud | Resource Manager, Create stack from `aisoc-oci-stack.zip` on the release | `oci/*.tf` and `oci/schema.yaml` |

Every template asks the same questions:

- **Size.** Small runs the core profile on 4 vCPU and 16 GB (AWS `m7i.xlarge`,
  Azure `Standard_D4s_v5`, Google `e2-standard-4`, OCI `VM.Standard.E5.Flex`
  with 2 OCPUs). Medium runs the full profile, with the event lake and entity
  graph, on 8 vCPU and 32 GB. Each has a 150 GB disk. The cost is your
  cloud's price for that machine and disk in your region; each template links
  to its price calculator.
- **Access.** Private (the default) reaches the console on the VM's private
  IP, from your network or VPN. Public also gives it a public IP (on OCI, a
  host name is required for public access). Either way only the network range
  you enter can connect, on 443 and 80.
- **Host name** (optional): an internal DNS name or domain pointing at the
  VM. Without one the console is reached by IP, and passkeys are unavailable
  (password and authenticator-app sign-in work).
- **Administrator email**: the first administrator's sign-in.

## What gets created

| | AWS | Azure | Google Cloud | Oracle Cloud |
|---|---|---|---|---|
| VM | EC2, Ubuntu 24.04, IMDSv2 only, encrypted gp3 | VM, Ubuntu 24.04, Trusted Launch | Compute Engine, Ubuntu 24.04, Shielded VM | Compute, Ubuntu 24.04 |
| Network | your VPC and subnet | a new VNet, or yours | your VPC (default `default`) | a new VCN, or your subnet |
| Firewall | security group: 443, 80 from your range | NSG: 443, 80 from your range | firewall: 443, 80 from your range; 22 from IAP only | NSG: 443, 80 from your range |
| Password store | SSM Parameter Store (SecureString) | Key Vault (RBAC) | Secret Manager | a root-only file on the VM |
| Shell access | Session Manager (no SSH port) | your SSH key | IAP tunnel | your SSH key |
| Public IP | Elastic IP, only for public access | static IP, only for public access | static IP, only for public access | ephemeral, only for public access |

## What happens on first boot

`bootstrap/aisoc-cloud-init.sh`, the same script on every cloud:

1. Reads the VM's private IP (and public IP, for public access) from the
   cloud's metadata service, and sets `AISOC_PUBLIC_URL` to the host name and
   those addresses.
2. Installs Docker from Ubuntu's packages and clones the release the
   template names.
3. Starts AiSOC with the HTTPS front door
   (`infra/compose/docker-compose.https.yml`), whose internal certificate
   authority issues a certificate for exactly those addresses.
4. Generates the administrator password on the VM, creates the administrator,
   and stores the password in the cloud's secret store (and in
   `/root/aisoc-initial-admin.txt`, readable by root only).

It takes about 15 minutes; progress is in `/var/log/aisoc-install.log`. The
template's outputs give the console URL, where to read the password, and the
certificate authority to trust (`https://<address>/aisoc-root-ca.crt`).

## Upgrading and removing

Upgrade from the VM: `cd /opt/aisoc && make upgrade`. Remove everything by
deleting the stack, the resource group, `terraform destroy`, or the OCI stack's
Destroy job. On AWS, also delete the `/aisoc/<stack>/admin-password`
parameter, which the VM created.

## Larger installs: Kubernetes

`aws/kubernetes`, `azure/kubernetes`, `gcp/kubernetes` and `oci/kubernetes`
are Terraform modules for a managed Kubernetes cluster and a managed
PostgreSQL in your account. `kubernetes/install.sh` then puts ingress-nginx,
cert-manager, Redis, the `aisoc-secrets` Secret (from `scripts/k8s_secrets.py`)
and the Helm chart on it; each module's `install_command` output runs it.
Guide: apps/docs/docs/deployment/cloud-kubernetes.md.
