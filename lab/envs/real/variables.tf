variable "region" {
  type    = string
  default = "ap-south-1"
}

variable "account_id" {
  description = "The registered real account. Set per session: $env:TF_VAR_account_id (never committed)."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "account_id must be a 12-digit AWS account ID."
  }
}

variable "allowed_cidr" {
  description = "Our own public IP as a /32. Set per session: $env:TF_VAR_allowed_cidr (never committed)."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^([0-9]{1,3}[.]){3}[0-9]{1,3}/32$", var.allowed_cidr))
    error_message = "allowed_cidr must be a single IPv4 address as /32."
  }

  validation {
    # Shared (CGNAT 100.64.0.0/10), private (RFC 1918) or loopback ranges would
    # make the IP lock meaningless (decision R15).
    condition = !anytrue([
      for r in ["100.64.0.0/10", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"] :
      cidrhost(r, 0) == cidrhost("${cidrhost(var.allowed_cidr, 0)}/${split("/", r)[1]}", 0)
    ])
    error_message = "allowed_cidr is in a shared, private or loopback range; the lab must not trust it."
  }
}

variable "plant_real_key" {
  description = "Plant the leaked user's key in the bucket script. Only after the milestone 5 key gate passes."
  type        = bool
  default     = false
}

variable "name_prefix" {
  type    = string
  default = "aegis-lab"
}

variable "instance_type" {
  description = "Free-tier eligible (verified 2026-12-01: t3.micro is on AWS's list)."
  type        = string
  default     = "t3.micro"
}

variable "lambda_runtime" {
  description = "Verified 2026-12-01 against AWS's supported runtimes (python3.13: deprecation 2029-06-30)."
  type        = string
  default     = "python3.13"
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
