# AiSOC on OKE in your own tenancy (the Large tier): a VCN with a public
# subnet for the Kubernetes API, private subnets for the nodes and the
# database, a load balancer subnet that is private unless access is public,
# an OKE cluster with one node pool, and OCI Database with PostgreSQL. Redis,
# Kafka, the ingress and the certificate are put in the cluster by
# infra/cloud/kubernetes/install.sh, whose exact command for this cluster is
# the `install_command` output.

terraform {
  required_version = ">= 1.5"
  required_providers {
    oci = {
      source  = "oracle/oci"
      version = ">= 6.0.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }
}

provider "oci" {
  region = var.region
}

data "oci_identity_availability_domains" "ads" {
  compartment_id = var.compartment_ocid
}

data "oci_containerengine_cluster_option" "all" {
  cluster_option_id = "all"
}

data "oci_containerengine_node_pool_option" "all" {
  node_pool_option_id = "all"
  compartment_id      = var.compartment_ocid
}

# node_image is the newest Oracle Linux OKE image built for the cluster's
# Kubernetes version, on x86 and without GPU drivers.
locals {
  tier        = var.high_availability ? "ha" : "standard"
  name        = "aisoc-${var.name}"
  vcn_cidr    = "10.40.0.0/16"
  nodes       = { standard = 3, ha = 6 }
  ocpus       = { standard = 4, ha = 8 }
  db_ocpus    = { standard = 4, ha = 8 }
  k8s_version = element(data.oci_containerengine_cluster_option.all.kubernetes_versions, length(data.oci_containerengine_cluster_option.all.kubernetes_versions) - 1)
  node_image  = [for s in data.oci_containerengine_node_pool_option.all.sources : s.image_id if length(regexall("^Oracle-Linux-8\\.[0-9]+-20.*-OKE-${trimprefix(local.k8s_version, "v")}-", s.source_name)) > 0 && length(regexall("aarch64|GPU", s.source_name)) == 0][0]
  ads         = data.oci_identity_availability_domains.ads.availability_domains[*].name
}

# ── network ─────────────────────────────────────────────────────────────────

resource "oci_core_vcn" "aisoc" {
  compartment_id = var.compartment_ocid
  display_name   = local.name
  cidr_blocks    = [local.vcn_cidr]
  dns_label      = "aisoc"
}

resource "oci_core_internet_gateway" "aisoc" {
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.aisoc.id
  display_name   = local.name
}

resource "oci_core_nat_gateway" "aisoc" {
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.aisoc.id
  display_name   = local.name
}

resource "oci_core_route_table" "public" {
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.aisoc.id
  display_name   = "${local.name}-public"
  route_rules {
    destination       = "0.0.0.0/0"
    network_entity_id = oci_core_internet_gateway.aisoc.id
  }
}

resource "oci_core_route_table" "private" {
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.aisoc.id
  display_name   = "${local.name}-private"
  route_rules {
    destination       = "0.0.0.0/0"
    network_entity_id = oci_core_nat_gateway.aisoc.id
  }
}

# Everything inside the VCN may talk; from outside, only the Kubernetes API
# (from api_access_cidrs) and the console (from allowed_cidr) are open.
resource "oci_core_security_list" "aisoc" {
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.aisoc.id
  display_name   = local.name

  egress_security_rules {
    destination = "0.0.0.0/0"
    protocol    = "all"
  }
  ingress_security_rules {
    source   = local.vcn_cidr
    protocol = "all"
  }
  dynamic "ingress_security_rules" {
    for_each = var.api_access_cidrs
    content {
      source   = ingress_security_rules.value
      protocol = "6"
      tcp_options {
        min = 6443
        max = 6443
      }
    }
  }
  dynamic "ingress_security_rules" {
    for_each = [443, 80]
    content {
      source   = var.allowed_cidr
      protocol = "6"
      tcp_options {
        min = ingress_security_rules.value
        max = ingress_security_rules.value
      }
    }
  }
}

resource "oci_core_subnet" "api" {
  compartment_id    = var.compartment_ocid
  vcn_id            = oci_core_vcn.aisoc.id
  display_name      = "${local.name}-api"
  cidr_block        = "10.40.0.0/28"
  dns_label         = "api"
  route_table_id    = oci_core_route_table.public.id
  security_list_ids = [oci_core_security_list.aisoc.id]
}

resource "oci_core_subnet" "lb" {
  compartment_id             = var.compartment_ocid
  vcn_id                     = oci_core_vcn.aisoc.id
  display_name               = "${local.name}-lb"
  cidr_block                 = "10.40.1.0/24"
  dns_label                  = "lb"
  prohibit_public_ip_on_vnic = var.access == "private"
  route_table_id             = var.access == "private" ? oci_core_route_table.private.id : oci_core_route_table.public.id
  security_list_ids          = [oci_core_security_list.aisoc.id]
}

resource "oci_core_subnet" "nodes" {
  compartment_id             = var.compartment_ocid
  vcn_id                     = oci_core_vcn.aisoc.id
  display_name               = "${local.name}-nodes"
  cidr_block                 = "10.40.16.0/20"
  dns_label                  = "nodes"
  prohibit_public_ip_on_vnic = true
  route_table_id             = oci_core_route_table.private.id
  security_list_ids          = [oci_core_security_list.aisoc.id]
}

resource "oci_core_subnet" "db" {
  compartment_id             = var.compartment_ocid
  vcn_id                     = oci_core_vcn.aisoc.id
  display_name               = "${local.name}-db"
  cidr_block                 = "10.40.32.0/24"
  dns_label                  = "db"
  prohibit_public_ip_on_vnic = true
  route_table_id             = oci_core_route_table.private.id
  security_list_ids          = [oci_core_security_list.aisoc.id]
}

# ── cluster ─────────────────────────────────────────────────────────────────

resource "oci_containerengine_cluster" "aisoc" {
  compartment_id     = var.compartment_ocid
  name               = local.name
  vcn_id             = oci_core_vcn.aisoc.id
  kubernetes_version = local.k8s_version

  endpoint_config {
    is_public_ip_enabled = true
    subnet_id            = oci_core_subnet.api.id
  }

  cluster_pod_network_options {
    cni_type = "FLANNEL_OVERLAY"
  }

  options {
    service_lb_subnet_ids = [oci_core_subnet.lb.id]
    kubernetes_network_config {
      pods_cidr     = "10.244.0.0/16"
      services_cidr = "10.96.0.0/16"
    }
  }
}

resource "oci_containerengine_node_pool" "main" {
  compartment_id     = var.compartment_ocid
  cluster_id         = oci_containerengine_cluster.aisoc.id
  name               = "main"
  kubernetes_version = local.k8s_version
  node_shape         = "VM.Standard.E5.Flex"

  node_shape_config {
    ocpus         = local.ocpus[local.tier]
    memory_in_gbs = local.ocpus[local.tier] * 16
  }

  node_source_details {
    source_type             = "IMAGE"
    image_id                = local.node_image
    boot_volume_size_in_gbs = 100
  }

  node_config_details {
    size = local.nodes[local.tier]
    dynamic "placement_configs" {
      for_each = local.ads
      content {
        availability_domain = placement_configs.value
        subnet_id           = oci_core_subnet.nodes.id
      }
    }
  }
}

# ── database ────────────────────────────────────────────────────────────────

# OCI requires a special character in the password and refuses some.
resource "random_password" "db_owner" {
  length           = 32
  special          = true
  min_special      = 1
  override_special = "#_-"
}

resource "oci_psql_db_system" "aisoc" {
  compartment_id              = var.compartment_ocid
  display_name                = local.name
  db_version                  = "16"
  shape                       = "PostgreSQL.VM.Standard.E5.Flex"
  instance_ocpu_count         = local.db_ocpus[local.tier]
  instance_memory_size_in_gbs = local.db_ocpus[local.tier] * 16
  instance_count              = var.high_availability ? 2 : 1

  network_details {
    subnet_id = oci_core_subnet.db.id
  }

  storage_details {
    is_regionally_durable = true
    system_type           = "OCI_OPTIMIZED_STORAGE"
  }

  credentials {
    username = "aisoc"
    password_details {
      password_type = "PLAIN_TEXT"
      password      = random_password.db_owner.result
    }
  }

  lifecycle {
    prevent_destroy = true
  }
}
