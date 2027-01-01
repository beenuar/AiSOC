output "kubeconfig_command" {
  description = "Points kubectl at the cluster."
  value       = "aws eks update-kubeconfig --name ${aws_eks_cluster.aisoc.name} --region ${var.region}"
}

output "db_host" {
  value = aws_db_instance.aisoc.address
}

output "db_owner_password" {
  value     = random_password.db_owner.result
  sensitive = true
}

output "install_command" {
  description = "Run from this directory, in CloudShell, after apply. Reads the password from Terraform state, never from the command line."
  value = join(" ", compact([
    "$(terraform output -raw kubeconfig_command) &&",
    "AISOC_DB_OWNER_PASSWORD=\"$(terraform output -raw db_owner_password)\"",
    "../../kubernetes/install.sh --cloud aws --db-host \"$(terraform output -raw db_host)\"",
    "--access ${var.access} --allowed-cidr ${var.allowed_cidr}",
    "--admin-email ${var.admin_email}",
    var.high_availability ? "--ha" : "",
    var.hostname == "" ? "" : "--hostname ${var.hostname}",
  ]))
}
