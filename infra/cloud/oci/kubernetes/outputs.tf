output "kubeconfig_command" {
  description = "Points kubectl at the cluster."
  value       = "oci ce cluster create-kubeconfig --cluster-id ${oci_containerengine_cluster.aisoc.id} --region ${var.region} --token-version 2.0.0 --kube-endpoint PUBLIC_ENDPOINT"
}

output "db_host" {
  value = oci_psql_db_system.aisoc.network_details[0].primary_db_endpoint_private_ip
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
    "../../kubernetes/install.sh --cloud oci --db-host \"$(terraform output -raw db_host)\"",
    "--access ${var.access} --allowed-cidr ${var.allowed_cidr}",
    "--admin-email ${var.admin_email}",
    var.high_availability ? "--ha" : "",
    var.hostname == "" ? "" : "--hostname ${var.hostname}",
  ]))
}
