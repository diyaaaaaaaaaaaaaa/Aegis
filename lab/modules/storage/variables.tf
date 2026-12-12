variable "name_prefix" {
  description = "Prefix for every lab resource name."
  type        = string
}

variable "allowed_cidr" {
  description = "The only source IP range allowed to read the bucket (our own IP)."
  type        = string
}

variable "fake_secret" {
  description = "Fake secret value planted in the bucket object."
  type        = string
  sensitive   = true
}

variable "plant_real_key" {
  description = "Write the leaked user's key into the script. On real AWS: only after the milestone 5 key gate passes."
  type        = bool
}

variable "leaked_access_key_id" {
  description = "Access key ID of the low-power leaked user (planted in the script)."
  type        = string
  sensitive   = true
}

variable "leaked_secret_access_key" {
  description = "Secret half of the leaked user's key (planted in the script)."
  type        = string
  sensitive   = true
}

variable "fixes" {
  description = "Fix switches turned on (decision R7-4); default none. Written by `aegis fix-draft` into fixes.auto.tfvars.json, reviewed with tofu plan, applied by the project lead."
  type        = set(string)
  default     = []
}
