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
