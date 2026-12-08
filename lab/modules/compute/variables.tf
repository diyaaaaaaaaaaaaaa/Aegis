variable "name_prefix" {
  description = "Prefix for every lab resource name."
  type        = string
}

variable "subnet_id" {
  type = string
}

variable "security_group_id" {
  type = string
}

variable "ami_id" {
  description = "Machine image for the EC2 instance."
  type        = string
}

variable "instance_type" {
  description = "EC2 instance size. Free plan eligibility must be verified before real use."
  type        = string
  default     = "t3.micro"
}

variable "require_imdsv2" {
  description = "Require IMDSv2 tokens for the instance metadata service."
  type        = bool
  default     = true
}

variable "associate_public_ip" {
  description = "Give the instance a public IP (reachable only from allowed_cidr via the security group)."
  type        = bool
  default     = true
}

variable "lambda_runtime" {
  description = "Lambda runtime. Must be verified against AWS's supported runtimes before real use."
  type        = string
  default     = "python3.13"
}

variable "fake_secret_user_data" {
  type      = string
  sensitive = true
}

variable "fake_secret_lambda_env" {
  type      = string
  sensitive = true
}
