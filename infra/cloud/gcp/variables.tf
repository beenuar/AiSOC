variable "project_id" {
  type        = string
  description = "The Google Cloud project to install into."
}

variable "region" {
  type    = string
  default = "us-central1"
}

variable "zone" {
  type    = string
  default = "us-central1-a"
}

variable "name" {
  type        = string
  default     = "main"
  description = "Distinguishes this install's resources from another's in the same project."
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{0,15}$", var.name))
    error_message = "Lowercase letters, digits and dashes, starting with a letter, up to 16 characters."
  }
}

variable "size" {
  type        = string
  default     = "small"
  description = "small: core profile on e2-standard-4 (4 vCPU, 16 GB). medium: full profile on e2-standard-8 (8 vCPU, 32 GB)."
  validation {
    condition     = contains(["small", "medium"], var.size)
    error_message = "size is small or medium."
  }
}

variable "aisoc_version" {
  type        = string
  default     = "v25.3.0"
  description = "The AiSOC release tag to install."
}

variable "access" {
  type        = string
  default     = "private"
  description = "private: the VM's internal IP only. public: also a static external IP. Either way only allowed_cidr can connect."
  validation {
    condition     = contains(["private", "public"], var.access)
    error_message = "access is private or public."
  }
}

variable "allowed_cidr" {
  type        = string
  default     = "10.0.0.0/8"
  description = "Only this range can reach ports 443 and 80."
}

variable "hostname" {
  type        = string
  default     = ""
  description = "Optional host name people will use (internal DNS or a domain). Without one, passkeys are unavailable."
}

variable "admin_email" {
  type        = string
  description = "Sign-in address of the first AiSOC administrator."
}

variable "network" {
  type        = string
  default     = "default"
  description = "VPC network. It needs a route to the internet (Cloud NAT for a private VM) to pull images."
}

variable "subnetwork" {
  type        = string
  default     = ""
  description = "Subnetwork, for a custom-mode network."
}
