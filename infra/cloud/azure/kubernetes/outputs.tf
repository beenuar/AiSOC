output "kubeconfig_command" {
  description = "Points kubectl at the cluster."
  value       = "az aks get-credentials --resource-group ${azurerm_resource_group.aisoc.name} --name ${azurerm_kubernetes_cluster.aisoc.name} --overwrite-existing"
}

output "db_host" {
  value = azurerm_postgresql_flexible_server.aisoc.fqdn
}

output "db_owner_password" {
  value     = random_password.db_owner.result
  sensitive = true
}

output "install_command" {
  description = "Run from this directory, in Cloud Shell, after apply. Reads the password from Terraform state, never from the command line."
  value = join(" ", compact([
    "$(terraform output -raw kubeconfig_command) &&",
    "AISOC_DB_OWNER_PASSWORD=\"$(terraform output -raw db_owner_password)\"",
    "../../kubernetes/install.sh --cloud azure --db-host \"$(terraform output -raw db_host)\"",
    "--access ${var.access} --allowed-cidr ${var.allowed_cidr}",
    "--admin-email ${var.admin_email}",
    var.high_availability ? "--ha" : "",
    var.hostname == "" ? "" : "--hostname ${var.hostname}",
  ]))
}
