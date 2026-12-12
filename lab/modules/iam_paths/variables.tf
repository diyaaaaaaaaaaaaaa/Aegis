variable "name_prefix" {
  description = "Prefix for every lab resource name."
  type        = string
}

variable "lambda_function_arn" {
  description = "Existing privileged Lambda function (target of lambda-editexistingfunction)."
  type        = string
}

variable "ec2_instance_id" {
  description = "ID of the EC2 instance with a privileged role (target of ssm-sendcommand)."
  type        = string
}

variable "create_proof_keys" {
  description = "Create one access key per starting user, for executed proofs. True ONLY in the replica env (decision R6-3); never in the lab."
  type        = bool
  default     = false
}

variable "fixes" {
  description = "Fix switches turned on (decision R7-4); default none. Written by `aegis fix-draft` into fixes.auto.tfvars.json, reviewed with tofu plan, applied by the project lead."
  type        = set(string)
  default     = []
}
