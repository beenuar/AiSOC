# AiSOC on one OCI Compute instance in your own tenancy (Small or Medium).
# HTTPS on 443 with a certificate for the instance's own address, reachable
# only from the range you allow. Runs as a Resource Manager stack: the
# "Deploy to Oracle Cloud" button opens schema.yaml as a wizard.
# infra/cloud/README.md explains every resource.

terraform {
  required_version = ">= 1.5"
  required_providers {
    oci = {
      source  = "oracle/oci"
      version = ">= 6.0.0"
    }
  }
}

provider "oci" {
  region = var.region
}

locals {
  shape          = "VM.Standard.E5.Flex"
  ocpus          = { small = 2, medium = 4 }
  memory         = { small = 16, medium = 32 }
  name           = "aisoc-${var.name}"
  create_network = var.subnet_id == ""
}

data "oci_identity_availability_domains" "ads" {
  compartment_id = var.tenancy_ocid
}

data "oci_core_images" "ubuntu" {
  compartment_id           = var.compartment_ocid
  operating_system         = "Canonical Ubuntu"
  operating_system_version = "24.04"
  shape                    = local.shape
  sort_by                  = "TIMECREATED"
  sort_order               = "DESC"
}

resource "oci_core_vcn" "aisoc" {
  count          = local.create_network ? 1 : 0
  compartment_id = var.compartment_ocid
  cidr_blocks    = ["10.50.0.0/16"]
  display_name   = "${local.name}-vcn"
}

resource "oci_core_internet_gateway" "aisoc" {
  count          = local.create_network && var.access == "public" ? 1 : 0
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.aisoc[0].id
  display_name   = "${local.name}-igw"
}

# A private instance still pulls images, so it leaves through NAT.
resource "oci_core_nat_gateway" "aisoc" {
  count          = local.create_network && var.access == "private" ? 1 : 0
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.aisoc[0].id
  display_name   = "${local.name}-nat"
}

resource "oci_core_route_table" "aisoc" {
  count          = local.create_network ? 1 : 0
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.aisoc[0].id
  display_name   = "${local.name}-routes"
  route_rules {
    destination       = "0.0.0.0/0"
    network_entity_id = var.access == "public" ? oci_core_internet_gateway.aisoc[0].id : oci_core_nat_gateway.aisoc[0].id
  }
}

resource "oci_core_subnet" "aisoc" {
  count                      = local.create_network ? 1 : 0
  compartment_id             = var.compartment_ocid
  vcn_id                     = oci_core_vcn.aisoc[0].id
  cidr_block                 = "10.50.1.0/24"
  display_name               = "${local.name}-subnet"
  route_table_id             = oci_core_route_table.aisoc[0].id
  prohibit_public_ip_on_vnic = var.access == "private"
}

locals {
  subnet_id = local.create_network ? oci_core_subnet.aisoc[0].id : var.subnet_id
}

data "oci_core_subnet" "chosen" {
  subnet_id = local.subnet_id
}

resource "oci_core_network_security_group" "console" {
  compartment_id = var.compartment_ocid
  vcn_id         = data.oci_core_subnet.chosen.vcn_id
  display_name   = "${local.name}-console"
}

resource "oci_core_network_security_group_security_rule" "https" {
  for_each                  = toset(["443", "80"])
  network_security_group_id = oci_core_network_security_group.console.id
  direction                 = "INGRESS"
  protocol                  = "6"
  source                    = var.allowed_cidr
  source_type               = "CIDR_BLOCK"
  tcp_options {
    destination_port_range {
      min = tonumber(each.value)
      max = tonumber(each.value)
    }
  }
}

resource "oci_core_instance" "aisoc" {
  compartment_id      = var.compartment_ocid
  availability_domain = data.oci_identity_availability_domains.ads.availability_domains[0].name
  display_name        = local.name
  shape               = local.shape

  shape_config {
    ocpus         = local.ocpus[var.size]
    memory_in_gbs = local.memory[var.size]
  }

  source_details {
    source_type             = "image"
    source_id               = data.oci_core_images.ubuntu.images[0].id
    boot_volume_size_in_gbs = 150
  }

  create_vnic_details {
    subnet_id        = local.subnet_id
    assign_public_ip = var.access == "public"
    nsg_ids          = [oci_core_network_security_group.console.id]
  }

  instance_options {
    are_legacy_imds_endpoints_disabled = true
  }

  lifecycle {
    precondition {
      condition     = var.access == "private" || var.hostname != ""
      error_message = "Public access needs a host name: OCI does not tell an instance its public IP, so the certificate is issued for the name."
    }
  }

  metadata = {
    ssh_authorized_keys = var.ssh_public_key

    user_data = base64encode(<<-SCRIPT
      #!/bin/bash
      set -euo pipefail
      mkdir -p /etc/aisoc
      cat > /etc/aisoc/install.env <<'ENV'
      AISOC_CLOUD=oci
      AISOC_VERSION=${var.aisoc_version}
      AISOC_SIZE=${var.size}
      AISOC_ACCESS=${var.access}
      AISOC_HOSTNAME=${var.hostname}
      AISOC_ADMIN_EMAIL=${var.admin_email}
      ENV
      curl -fsSL "https://raw.githubusercontent.com/beenuar/AiSOC/${var.aisoc_version}/infra/cloud/bootstrap/aisoc-cloud-init.sh" -o /usr/local/sbin/aisoc-cloud-init.sh
      chmod 700 /usr/local/sbin/aisoc-cloud-init.sh
      /usr/local/sbin/aisoc-cloud-init.sh
    SCRIPT
    )
  }
}
