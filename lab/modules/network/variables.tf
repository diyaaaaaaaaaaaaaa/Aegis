variable "name_prefix" {
  description = "Prefix for every lab resource name."
  type        = string
}

variable "allowed_cidr" {
  description = "The only source IP range allowed in (our own IP)."
  type        = string
}

variable "vpc_cidr" {
  type    = string
  default = "10.20.0.0/16"
}

variable "subnet_cidr" {
  type    = string
  default = "10.20.1.0/24"
}

variable "fixes" {
  description = "Fix switches turned on (decision R7-4); default none. Written by `aegis fix-draft` into fixes.auto.tfvars.json, reviewed with tofu plan, applied by the project lead."
  type        = set(string)
  default     = []
}
