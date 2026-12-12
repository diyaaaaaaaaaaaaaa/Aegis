# Replica target (decision R6-1): every AWS call goes to the second Moto
# server on this laptop (127.0.0.1:5001, account 111122223333).
# The credentials are Moto's dummy values; they work nowhere else.

locals {
  moto = var.moto_endpoint
}

provider "aws" {
  region     = var.region
  access_key = "test"
  secret_key = "test"

  skip_credentials_validation = true
  skip_metadata_api_check     = true
  skip_requesting_account_id  = true
  s3_use_path_style           = true

  # Every service the lab uses must be listed here, so no call can
  # reach real AWS.
  endpoints {
    cloudtrail = local.moto
    ec2        = local.moto
    iam        = local.moto
    lambda     = local.moto
    s3         = local.moto
    ssm        = local.moto
    sts        = local.moto
  }

  default_tags {
    tags = {
      "aegis:lab" = "true"
      "aegis:env" = "emulator-replica"
    }
  }
}
