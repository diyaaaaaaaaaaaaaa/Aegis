# Misconfiguration: "publicly reachable storage".
# The bucket policy grants read to everyone ("*"), but an aws:SourceIp
# condition limits it to allowed_cidr (our own IP only, by decision).
# A script containing a FAKE secret is left in the bucket.

terraform {
  required_providers {
    aws    = { source = "hashicorp/aws" }
    random = { source = "hashicorp/random" }
  }
}

resource "random_id" "suffix" {
  byte_length = 4
}

resource "aws_s3_bucket" "data" {
  bucket        = "${var.name_prefix}-data-${random_id.suffix.hex}"
  force_destroy = true

  tags = { "aegis:misconfig" = "public_storage" }
}

data "aws_iam_policy_document" "public_read_from_ip" {
  statement {
    sid       = "PublicReadRestrictedToOurIp"
    effect    = "Allow"
    actions   = ["s3:GetObject", "s3:ListBucket"]
    resources = [aws_s3_bucket.data.arn, "${aws_s3_bucket.data.arn}/*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "IpAddress"
      variable = "aws:SourceIp"
      values   = [var.allowed_cidr]
    }
  }
}

resource "aws_s3_bucket_policy" "data" {
  bucket = aws_s3_bucket.data.id
  policy = data.aws_iam_policy_document.public_read_from_ip.json
}

# Location: FAKE secret inside a script left in storage.
resource "aws_s3_object" "deploy_script" {
  bucket       = aws_s3_bucket.data.id
  key          = "scripts/deploy.sh"
  content_type = "text/x-shellscript"
  content      = <<-EOT
    #!/bin/sh
    # Aegis lab: FAKE secret planted for discovery. Not a real credential.
    export DB_PASSWORD="${var.fake_secret}"
    echo "deploying..."
  EOT

  tags = { "aegis:secret" = "s3_object" }
}
