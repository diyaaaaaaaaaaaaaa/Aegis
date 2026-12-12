variable "name_prefix" {
  description = "Prefix for every lab resource name."
  type        = string
}

variable "ssm_parameter_arn" {
  description = "The only parameter the leaked user may read."
  type        = string
}

variable "allowed_cidr" {
  description = "The only source IP range the key works from (our own IP)."
  type        = string
}

variable "fixes" {
  description = "Fix switches turned on (decision R7-4); default none. Written by `aegis fix-draft` into fixes.auto.tfvars.json, reviewed with tofu plan, applied by the project lead."
  type        = set(string)
  default     = []
}
