# Fake secrets for the Aegis lab.
# Values are generated at deploy time and never stored in the repo.
# They are not credentials for anything: they exist only to be "found".

terraform {
  required_providers {
    aws    = { source = "hashicorp/aws" }
    random = { source = "hashicorp/random" }
  }
}

locals {
  # One fake secret per planted location.
  locations = ["lambda_env", "ec2_user_data", "ssm_parameter", "s3_object"]
}

resource "random_password" "fake" {
  for_each = toset(local.locations)

  length  = 32
  special = false
}

# Location: SSM parameter stored as plain text (String, not SecureString).
resource "aws_ssm_parameter" "fake_db_password" {
  name        = "/${var.name_prefix}/app/db_password"
  description = "Aegis lab: FAKE secret stored as plain text"
  type        = "String"
  value       = random_password.fake["ssm_parameter"].result

  tags = { "aegis:secret" = "ssm_parameter", "aegis:importance" = "high", "aegis:logical-id" = "secrets/db_password_parameter" }
}
