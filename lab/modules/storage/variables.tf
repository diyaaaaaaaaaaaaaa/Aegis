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
