output "console_url" {
  description = "Open this once the install finishes (about 15 minutes; /var/log/aisoc-install.log on the instance)."
  value       = var.hostname != "" ? "https://${var.hostname}" : "https://${oci_core_instance.aisoc.private_ip}"
}

output "root_certificate" {
  description = "Trust this certificate authority in your browser to remove the warning."
  value       = var.hostname != "" ? "https://${var.hostname}/aisoc-root-ca.crt" : "https://${oci_core_instance.aisoc.private_ip}/aisoc-root-ca.crt"
}

output "admin_password" {
  description = "Read the first administrator's password on the instance (root only)."
  value       = "sudo cat /root/aisoc-initial-admin.txt"
}

output "public_ip" {
  value = oci_core_instance.aisoc.public_ip
}
