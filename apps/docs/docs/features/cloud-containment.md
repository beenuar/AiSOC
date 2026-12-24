---
id: cloud-containment
title: Cloud containment on AWS, Azure and GCP
sidebar_label: Cloud containment
---

# Cloud containment on AWS, Azure and GCP

The same response outcomes are available on all three clouds. This page,
the console's **Cloud Containment** page, `GET /api/v1/live-actions/cloud-matrix`
and the MCP tool `aisoc_cloud_containment_matrix` all show the same matrix. The
API and console mark each cell available only when the running actions
service has its executor registered.

<!-- cloud-matrix:start -->
| Outcome | AWS | Azure | GCP |
|---|---|---|---|
| Disable a long-lived key | `deactivate_access_key` (aws) | `revoke_token` (azure_entra) | `revoke_token` (gcp) |
| Isolate a workload from the network | `quarantine_instance` (aws) | `quarantine_instance` (azure) | `quarantine_instance` (gcp) |
| Release an isolated workload | `release_instance` (aws) | `release_instance` (azure) | `release_instance` (gcp) |
| End active sessions | `revoke_role_sessions` (aws) | `revoke_session` (azure_entra) | `revoke_session` (google_workspace) |
| Disable an identity | `disable_user` (aws) | `disable_service_identity` (azure_entra) | `disable_service_identity` (gcp) |
| Preserve disks as evidence | `snapshot_disks` (aws) | `snapshot_disks` (azure) | `snapshot_disks` (gcp) |
<!-- cloud-matrix:end -->

## What each workload verb needs

- **AWS** `quarantine_instance` takes `quarantine_security_group_id`;
  `snapshot_disks` needs `ec2:DescribeInstances` and `ec2:CreateSnapshot`.
- **Azure** verbs use the same app registration as Entra, with an RBAC role on
  the subscription (Network Contributor and Disk Snapshot Contributor, or
  Contributor). `quarantine_instance` takes `quarantine_nsg_id`: create a network
  security group whose highest-priority rules deny all inbound and all outbound
  traffic. The verb reads it first and refuses if it would let traffic through.
- **GCP** verbs use the service-account key from any GCP connector, with
  Compute permissions. `quarantine_instance` adds the tag in
  `quarantine_network_tag` (default `aisoc-quarantine`). Create enabled DENY
  firewall rules for that tag in both directions first: the verb refuses if
  either is missing, because a tag no rule targets isolates nothing.

Quarantine returns what it replaced (security groups, NSGs per interface, or
network tags). Release takes those values back, which is why the result of a
quarantine is kept with the action.

## What is not symmetrical

- Entra application secrets cannot be disabled, only deleted, so the Azure
  "disable a long-lived key" verb is not reversible. AWS and GCP keys are
  disabled and can be restored.
- A GCP service account has no session to end. Google user sessions are ended
  through Workspace or Cloud Identity; for a service account, disable it.

Every verb here needs a person to approve it (removing an Entra secret needs a
named human, because it cannot be undone) and can be previewed as a dry run.
