# Real target (AWS account 1, Free plan). No endpoint overrides: calls go to AWS.
# Credentials come only from the environment of the operator's own window
# (tools/aws-session.ps1, aegis-deployer role, 1-hour MFA session).
#
# allowed_account_ids makes OpenTofu refuse to run against any account other
# than the one typed for this session (TF_VAR_account_id), so wrong
# credentials can never change another account.

provider "aws" {
  region              = var.region
  allowed_account_ids = [var.account_id]

  default_tags {
    tags = {
      "aegis:lab" = "true"
      "aegis:env" = "real"
    }
  }
}
