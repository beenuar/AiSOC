---
id: cloud
title: Install on AWS, Azure, Google Cloud or Oracle Cloud
sidebar_label: Your own cloud
---

# AiSOC on your own cloud

Each of the four major clouds has a template that creates one VM in your
account and installs AiSOC on it. It runs on your bill and your network:
nothing is sent to the AiSOC project. The console is HTTPS on the VM's own
address, reachable only from the network range you allow, and a domain name
is optional.

The templates live in
[`infra/cloud/`](https://github.com/beenuar/AiSOC/tree/main/infra/cloud), and
each release attaches the AWS template (`aisoc-aws.yaml`) and the OCI stack
(`aisoc-oci-stack.zip`).

When one machine is not enough, the same four clouds have a
[Kubernetes install](cloud-kubernetes.md) with a managed database.

## The questions every template asks

| Question | Choices |
|---|---|
| Size | **Small**: core profile, 4 vCPU and 16 GB. **Medium**: full profile with the event lake and entity graph, 8 vCPU and 32 GB. Both have a 150 GB disk. |
| Who can reach the console | **Private** (default): the VM's private IP, from your network or VPN. **Public**: also a public IP. |
| Allowed network range | Only this CIDR can connect, on 443 and 80. |
| Host name (optional) | An internal DNS name or domain pointing at the VM. Without one, passkeys are unavailable. |
| Administrator email | The first administrator's sign-in. |

The machine types are AWS `m7i.xlarge` / `m7i.2xlarge`, Azure
`Standard_D4s_v5` / `Standard_D8s_v5`, Google `e2-standard-4` /
`e2-standard-8`, and OCI `VM.Standard.E5.Flex` with 2 or 4 OCPUs. Check the
price in your region with your cloud's calculator before you start.

## AWS

1. Download `aisoc-aws.yaml` from the latest release.
2. In the CloudFormation console, choose **Create stack**, **With new
   resources**, **Upload a template file**, and pick it.
3. Answer the questions. The subnet needs outbound internet access (a NAT
   gateway for a private subnet) to pull the images.

The password is in Systems Manager Parameter Store at
`/aisoc/<stack name>/admin-password`. Shell access is through Session Manager;
the template opens no SSH port.

## Azure

1. In the portal, open **Deploy a custom template**, choose **Build your own
   template in the editor**, and load `infra/cloud/azure/azuredeploy.json`.
   Or deploy it with its wizard: `createUiDefinition.json` in the same
   directory gives the portal the same questions as the table above.
2. Choose a new or existing virtual network, the access mode and range, and
   an SSH key for the VM.

The password is in the Key Vault the deployment creates, as
`aisoc-admin-password`.

## Google Cloud

In Cloud Shell, clone the repository and follow the walkthrough:

```sh
git clone --depth 1 https://github.com/beenuar/AiSOC && cd AiSOC/infra/cloud/gcp
cloudshell launch-tutorial tutorial.md
```

It writes `terraform.tfvars` with your answers and runs `terraform apply`.
The password is in Secret Manager; a private VM needs Cloud NAT to pull
images.

## Oracle Cloud

1. Download `aisoc-oci-stack.zip` from the latest release.
2. In **Resource Manager**, choose **Create stack**, **My configuration**,
   **.Zip file**, and upload it. The wizard asks the questions above.
3. Run **Apply**.

Public access on OCI needs a host name, because OCI does not tell an instance
its public IP. The password is in `/root/aisoc-initial-admin.txt` on the
instance.

## After it finishes

The install takes about 15 minutes; progress is in
`/var/log/aisoc-install.log` on the VM. Then:

1. Open the console URL from the template's outputs.
2. Trust the install's certificate authority, downloaded from
   `https://<address>/aisoc-root-ca.crt`, to remove the browser warning (or
   bring your own certificate; see [Install address](public-url.md)).
3. Sign in with your email and the password from the secret store.

## Running it

Everything below runs on the VM, in `/opt/aisoc`, where the install recorded
its compose files and profile in `.env` so each command uses the same stack:

- **Upgrade:** `make upgrade` backs up, applies migrations and restarts on the
  release `AISOC_VERSION` names in `.env`.
- **Health:** `make doctor`.
- **Backups:** `scripts/backup.sh` writes an encrypted backup of every store
  to an S3-compatible bucket (Amazon S3, or Google Cloud Storage through its
  S3-compatible endpoint); `scripts/restore.sh` reads it back. See
  [Backup and restore](../operations/backup-and-restore.md) for the settings.
- **A support bundle for an issue:** `python3 scripts/support_bundle.py`
  collects versions, health and recent errors with every value redacted unless
  it is known to be safe.

Remove everything by deleting the stack, resource group, Terraform state
(`terraform destroy`) or OCI stack. What each template creates is listed in
[`infra/cloud/README.md`](https://github.com/beenuar/AiSOC/blob/main/infra/cloud/README.md).
