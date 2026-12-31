output "console_url" {
  description = "Open this once the install finishes (about 15 minutes; /var/log/aisoc-install.log on the VM)."
  value       = var.access == "public" ? "https://${google_compute_address.public[0].address}" : "https://${google_compute_instance.aisoc.network_interface[0].network_ip}"
}

output "root_certificate" {
  description = "Trust this certificate authority in your browser to remove the warning."
  value       = var.access == "public" ? "https://${google_compute_address.public[0].address}/aisoc-root-ca.crt" : "https://${google_compute_instance.aisoc.network_interface[0].network_ip}/aisoc-root-ca.crt"
}

output "admin_password_secret" {
  description = "The first administrator's password: gcloud secrets versions access latest --secret <name>."
  value       = google_secret_manager_secret.admin_password.secret_id
}

output "shell_access" {
  value = "gcloud compute ssh ${google_compute_instance.aisoc.name} --zone ${var.zone} --tunnel-through-iap"
}
