# AiSOC on AKS in your own subscription (the Large tier): a VNet, an AKS
# cluster on it, and Azure Database for PostgreSQL flexible server injected
# into a delegated subnet, reachable only from the VNet, with TLS required
# (the server's default). Redis, Kafka, the ingress and the certificate are
# put in the cluster by infra/cloud/kubernetes/install.sh, whose exact
# command for this cluster is the `install_command` output.

terraform {
  required_version = ">= 1.5"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }
}

provider "azurerm" {
  features {}
  subscription_id = var.subscription_id
}

# AKS rejects an authorised API range of "everywhere"; no list means the same.
locals {
  tier       = var.high_availability ? "ha" : "standard"
  name       = "aisoc-${var.name}"
  nodes      = { standard = 3, ha = 6 }
  node_size  = { standard = "Standard_D8s_v5", ha = "Standard_D8s_v5" }
  db_sku     = { standard = "GP_Standard_D4ds_v5", ha = "GP_Standard_D8ds_v5" }
  api_ranges = [for c in var.api_access_cidrs : c if c != "0.0.0.0/0"]
}

resource "azurerm_resource_group" "aisoc" {
  name     = local.name
  location = var.location
}

resource "azurerm_virtual_network" "aisoc" {
  name                = local.name
  location            = azurerm_resource_group.aisoc.location
  resource_group_name = azurerm_resource_group.aisoc.name
  address_space       = ["10.40.0.0/16"]
}

resource "azurerm_subnet" "nodes" {
  name                 = "nodes"
  resource_group_name  = azurerm_resource_group.aisoc.name
  virtual_network_name = azurerm_virtual_network.aisoc.name
  address_prefixes     = ["10.40.0.0/20"]
}

resource "azurerm_subnet" "db" {
  name                 = "db"
  resource_group_name  = azurerm_resource_group.aisoc.name
  virtual_network_name = azurerm_virtual_network.aisoc.name
  address_prefixes     = ["10.40.16.0/24"]
  delegation {
    name = "postgres"
    service_delegation {
      name    = "Microsoft.DBforPostgreSQL/flexibleServers"
      actions = ["Microsoft.Network/virtualNetworks/subnets/join/action"]
    }
  }
}

resource "azurerm_kubernetes_cluster" "aisoc" {
  name                = local.name
  location            = azurerm_resource_group.aisoc.location
  resource_group_name = azurerm_resource_group.aisoc.name
  dns_prefix          = local.name

  default_node_pool {
    name            = "main"
    vm_size         = local.node_size[local.tier]
    node_count      = local.nodes[local.tier]
    vnet_subnet_id  = azurerm_subnet.nodes.id
    os_disk_size_gb = 128
    upgrade_settings {
      max_surge = "33%"
    }
  }

  identity {
    type = "SystemAssigned"
  }

  network_profile {
    network_plugin = "azure"
    service_cidr   = "10.41.0.0/16"
    dns_service_ip = "10.41.0.10"
  }

  dynamic "api_server_access_profile" {
    for_each = length(local.api_ranges) > 0 ? [1] : []
    content {
      authorized_ip_ranges = local.api_ranges
    }
  }
}

# An internal load balancer is created in the node subnet by the cluster's
# own identity, which needs to be allowed to join it.
resource "azurerm_role_assignment" "cluster_network" {
  scope                = azurerm_subnet.nodes.id
  role_definition_name = "Network Contributor"
  principal_id         = azurerm_kubernetes_cluster.aisoc.identity[0].principal_id
}

resource "azurerm_private_dns_zone" "db" {
  name                = "${local.name}.postgres.database.azure.com"
  resource_group_name = azurerm_resource_group.aisoc.name
}

resource "azurerm_private_dns_zone_virtual_network_link" "db" {
  name                  = local.name
  resource_group_name   = azurerm_resource_group.aisoc.name
  private_dns_zone_name = azurerm_private_dns_zone.db.name
  virtual_network_id    = azurerm_virtual_network.aisoc.id
}

resource "random_password" "db_owner" {
  length  = 32
  special = false
}

resource "azurerm_postgresql_flexible_server" "aisoc" {
  name                          = local.name
  location                      = azurerm_resource_group.aisoc.location
  resource_group_name           = azurerm_resource_group.aisoc.name
  version                       = "16"
  sku_name                      = local.db_sku[local.tier]
  storage_mb                    = 131072
  delegated_subnet_id           = azurerm_subnet.db.id
  private_dns_zone_id           = azurerm_private_dns_zone.db.id
  public_network_access_enabled = false
  administrator_login           = "aisoc"
  administrator_password        = random_password.db_owner.result
  backup_retention_days         = 14
  zone                          = "1"

  dynamic "high_availability" {
    for_each = var.high_availability ? [1] : []
    content {
      mode = "ZoneRedundant"
    }
  }

  depends_on = [azurerm_private_dns_zone_virtual_network_link.db]

  lifecycle {
    prevent_destroy = true
  }
}

# The migrations create these two; flexible server only allows extensions
# that are listed here.
resource "azurerm_postgresql_flexible_server_configuration" "extensions" {
  name      = "azure.extensions"
  server_id = azurerm_postgresql_flexible_server.aisoc.id
  value     = "PGCRYPTO,UUID-OSSP"
}

resource "azurerm_postgresql_flexible_server_database" "aisoc" {
  name      = "aisoc"
  server_id = azurerm_postgresql_flexible_server.aisoc.id
}
