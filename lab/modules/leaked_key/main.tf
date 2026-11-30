# The one REAL credential in the lab: an access key for a LOW-POWER user,
# planted (by the storage module) in a script in the IP-restricted bucket.
#
# Defence in depth:
# - the user can do exactly one thing: read the db_password parameter;
# - and only from allowed_cidr (our own IP), via an aws:SourceIp condition;
# - the key is destroyed with the lab (tofu destroy deletes user and key);
# - its secret half lives only in the (encrypted) state and the planted file;
#   no output prints it. Aegis records fingerprints only.
# Before planting it in real AWS, the milestone 5 gate must pass.

terraform {
  required_providers {
    aws = { source = "hashicorp/aws" }
  }
}

resource "aws_iam_user" "leaked" {
  name = "${var.name_prefix}-leaked-user"
  tags = { "aegis:role" = "leaked", "aegis:logical-id" = "leaked_key/user" }
}

resource "aws_iam_user_policy" "leaked" {
  name = "${var.name_prefix}-leaked-user-policy"
  user = aws_iam_user.leaked.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "ssm:GetParameter"
      Resource  = var.ssm_parameter_arn
      Condition = { IpAddress = { "aws:SourceIp" = var.allowed_cidr } }
    }]
  })
}

resource "aws_iam_access_key" "leaked" {
  user = aws_iam_user.leaked.name
}
