# AiSOC on one Compute Engine VM in your own project (Small or Medium).
# HTTPS on 443 with a certificate for the VM's own address, reachable only
# from the range you allow. infra/cloud/README.md explains every resource.
#
# Started from Cloud Shell by the "Open in Google Cloud Shell" button, which
# opens tutorial.md beside this directory.

terraform {
  required_version = ">= 1.5"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 5.40"
    }
  }
}

provider "google" {
  project = var.project_id
  region  = var.region
  zone    = var.zone
}

locals {
  machine_type = { small = "e2-standard-4", medium = "e2-standard-8" }
  name         = "aisoc-${var.name}"
  secret_ref   = "projects/${var.project_id}/secrets/${local.name}-admin-password"
}

resource "google_project_service" "apis" {
  for_each           = toset(["compute.googleapis.com", "secretmanager.googleapis.com"])
  service            = each.value
  disable_on_destroy = false
}

resource "google_service_account" "vm" {
  account_id   = "${local.name}-vm"
  display_name = "AiSOC VM"
  depends_on   = [google_project_service.apis]
}

resource "google_secret_manager_secret" "admin_password" {
  secret_id = "${local.name}-admin-password"
  replication {
    auto {}
  }
  depends_on = [google_project_service.apis]
}

# The VM may add a version (write the generated password) and nothing else.
resource "google_secret_manager_secret_iam_member" "vm_adds_version" {
  secret_id = google_secret_manager_secret.admin_password.id
  role      = "roles/secretmanager.secretVersionAdder"
  member    = "serviceAccount:${google_service_account.vm.email}"
}

resource "google_compute_firewall" "console" {
  name          = "${local.name}-console"
  network       = var.network
  direction     = "INGRESS"
  source_ranges = [var.allowed_cidr]
  target_tags   = [local.name]
  allow {
    protocol = "tcp"
    ports    = ["443", "80"]
  }
  depends_on = [google_project_service.apis]
}

# Shell access through Identity-Aware Proxy, so no SSH port faces anyone else.
resource "google_compute_firewall" "iap_ssh" {
  name          = "${local.name}-iap-ssh"
  network       = var.network
  direction     = "INGRESS"
  source_ranges = ["35.235.240.0/20"]
  target_tags   = [local.name]
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
  depends_on = [google_project_service.apis]
}

resource "google_compute_address" "public" {
  count      = var.access == "public" ? 1 : 0
  name       = "${local.name}-ip"
  depends_on = [google_project_service.apis]
}

resource "google_compute_instance" "aisoc" {
  name         = local.name
  machine_type = local.machine_type[var.size]
  tags         = [local.name]

  boot_disk {
    initialize_params {
      image = "ubuntu-os-cloud/ubuntu-2404-lts-amd64"
      size  = 150
      type  = "pd-balanced"
    }
  }

  network_interface {
    network    = var.network
    subnetwork = var.subnetwork == "" ? null : var.subnetwork
    dynamic "access_config" {
      for_each = var.access == "public" ? [1] : []
      content {
        nat_ip = google_compute_address.public[0].address
      }
    }
  }

  service_account {
    email  = google_service_account.vm.email
    scopes = ["cloud-platform"]
  }

  shielded_instance_config {
    enable_secure_boot          = true
    enable_vtpm                 = true
    enable_integrity_monitoring = true
  }

  metadata = {
    block-project-ssh-keys = "true"

    startup-script = <<-SCRIPT
      #!/bin/bash
      set -euo pipefail
      mkdir -p /etc/aisoc
      cat > /etc/aisoc/install.env <<'ENV'
      AISOC_CLOUD=gcp
      AISOC_VERSION=${var.aisoc_version}
      AISOC_SIZE=${var.size}
      AISOC_ACCESS=${var.access}
      AISOC_HOSTNAME=${var.hostname}
      AISOC_ADMIN_EMAIL=${var.admin_email}
      AISOC_SECRET_REF=${local.secret_ref}
      ENV
      sed -i 's/^ *//' /etc/aisoc/install.env
      curl -fsSL "https://raw.githubusercontent.com/beenuar/AiSOC/${var.aisoc_version}/infra/cloud/bootstrap/aisoc-cloud-init.sh" -o /usr/local/sbin/aisoc-cloud-init.sh
      chmod 700 /usr/local/sbin/aisoc-cloud-init.sh
      /usr/local/sbin/aisoc-cloud-init.sh
    SCRIPT
  }

  depends_on = [google_secret_manager_secret_iam_member.vm_adds_version, google_compute_firewall.console]
}
