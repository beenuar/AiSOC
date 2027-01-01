variable "subscription_id" {
  description = "The Azure subscription to install into."
  type        = string
}

variable "name" {
  description = "A short name for this install; resources are called aisoc-<name>."
  type        = string
  default     = "soc"
}

variable "location" {
  description = "Azure region for the cluster and the database."
  type        = string
  default     = "uksouth"
}

variable "high_availability" {
  description = "false: 3 nodes, 2 replicas of the console and API, one database. true: 6 nodes, 3 replicas, and a standby database in another zone."
  type        = bool
  default     = false
}

variable "access" {
  description = "private (reachable inside your network) or public (also from the internet, limited to allowed_cidr)."
  type        = string
  default     = "private"
  validation {
    condition     = contains(["private", "public"], var.access)
    error_message = "access is private or public."
  }
}

variable "allowed_cidr" {
  description = "Who may open the console."
  type        = string
  default     = "10.0.0.0/8"
}

variable "api_access_cidrs" {
  description = "Who may reach the Kubernetes API, to run the installer and kubectl. Cloud Shell needs it open; authentication still applies."
  type        = list(string)
  default     = ["0.0.0.0/0"]
}

variable "hostname" {
  description = "Optional DNS name for the console. Without one it is reached at the load balancer's address."
  type        = string
  default     = ""
}

variable "admin_email" {
  description = "Email of the first administrator."
  type        = string
  default     = "admin@aisoc.local"
}
