variable "region" {
  type    = string
  default = "ap-south-1"
}

variable "moto_endpoint" {
  description = "Moto server URL. Must be on this machine."
  type        = string
  # 127.0.0.1, not "localhost": on Windows "localhost" tries IPv6 first and
  # Moto listens on IPv4 only, which made every request wait ~2 s.
  default = "http://127.0.0.1:5000"

  validation {
    condition     = can(regex("^http://(localhost|127\\.0\\.0\\.1):[0-9]+$", var.moto_endpoint))
    error_message = "The emulator endpoint must be on localhost, never a remote host."
  }
}

variable "name_prefix" {
  type    = string
  default = "aegis-lab"
}

variable "allowed_cidr" {
  description = "Stand-in for our own IP. 203.0.113.0/24 is reserved for documentation (RFC 5737), so no real IP is committed."
  type        = string
  default     = "203.0.113.10/32"
}

variable "ami_id" {
  description = "Amazon Linux 2 image that Moto knows about."
  type        = string
  default     = "ami-04681a1dbd79675a5"
}

variable "state_passphrase" {
  description = "Encrypts state and plan files. Set only via $env:TF_VAR_state_passphrase in your own window; at least 16 characters; keep it in a password manager."
  type        = string
  sensitive   = true
  nullable    = false

  validation {
    condition     = length(var.state_passphrase) >= 16
    error_message = "The state passphrase must be at least 16 characters."
  }
}

variable "fixes" {
  description = "Fix switches (decision R7-4). Set only by fixes.auto.tfvars.json, which `aegis fix-draft` writes and `aegis fix-reset` removes; reviewed with tofu plan before apply."
  type        = set(string)
  default     = []

  validation {
    condition = alltrue([for f in var.fixes : contains([
      "fix-createnewpolicyversion",
      "fix-attachuserpolicy",
      "fix-putuserpolicy",
      "fix-createaccesskey",
      "fix-sts-assumerole",
      "fix-updateassumerolepolicy",
      "fix-lambda-passrole-invoke",
      "fix-lambda-editexistingfunction",
      "fix-ssm-sendcommand",
      "fix-leaked-user-secret-read",
      "fix-public-object",
      "fix-open-security-group",
    ], f)])
    error_message = "Unknown fix ID (see policy/data/fixes.json)."
  }
}
