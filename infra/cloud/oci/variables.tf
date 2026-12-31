variable "tenancy_ocid" {
  type = string
}

variable "compartment_ocid" {
  type        = string
  description = "The compartment to install into."
}

variable "region" {
  type = string
}

variable "name" {
  type        = string
  default     = "main"
  description = "Distinguishes this install's resources from another's in the same compartment."
}

variable "size" {
  type        = string
  default     = "small"
  description = "small: core profile, VM.Standard.E5.Flex with 2 OCPUs (4 vCPU) and 16 GB. medium: full profile, 4 OCPUs (8 vCPU) and 32 GB."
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
  description = "private: the instance's private IP only. public: also a public IP, which needs a host name below."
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
  description = "Host name people will use (internal DNS or a domain). Required for public access: OCI does not tell an instance its public IP, so the certificate is issued for the name. Without one, passkeys are unavailable."
}

variable "admin_email" {
  type        = string
  description = "Sign-in address of the first AiSOC administrator."
}

variable "ssh_public_key" {
  type        = string
  description = "SSH public key for the instance's ubuntu account."
}

variable "subnet_id" {
  type        = string
  default     = ""
  description = "An existing subnet, or empty to create a VCN and subnet. An existing private subnet needs a NAT gateway to pull images."
}
