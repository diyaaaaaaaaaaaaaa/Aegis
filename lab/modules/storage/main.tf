# Misconfiguration: "publicly reachable storage".
# The bucket policy grants read to everyone ("*"), but an aws:SourceIp
# condition limits it to allowed_cidr (our own IP only, by decision).
# A script left in the bucket holds a FAKE password and the lab's one REAL
# key: a low-power, IP-restricted, lab-only key (see modules/leaked_key).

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

  tags = { "aegis:misconfig" = "public_storage", "aegis:importance" = "crown_jewel", "aegis:logical-id" = "storage/data_bucket" }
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

# Fix switch fix-public-object (R7-4): no public read policy on the data bucket.
resource "aws_s3_bucket_policy" "data" {
  count = contains(var.fixes, "fix-public-object") ? 0 : 1

  bucket = aws_s3_bucket.data.id
  policy = data.aws_iam_policy_document.public_read_from_ip.json
}

# Location: secrets inside a script left in storage.
resource "aws_s3_object" "deploy_script" {
  bucket       = aws_s3_bucket.data.id
  key          = "scripts/deploy.sh"
  content_type = "text/x-shellscript"
  # The real key is written into the script only when plant_real_key is true,
  # which on real AWS happens only after the milestone 5 key gate passes.
  content = join("\n", concat(
    [
      "#!/bin/sh",
      "# Aegis lab: secrets planted for discovery.",
      "# DB_PASSWORD is FAKE. The AWS key (when planted) is REAL but lab-only: it",
      "# belongs to a low-power user that can only read one parameter, only from",
      "# our own IP, and it is destroyed with the lab.",
      "export DB_PASSWORD=\"${var.fake_secret}\"",
    ],
    var.plant_real_key ? [
      "export AWS_ACCESS_KEY_ID=\"${var.leaked_access_key_id}\"",
      "export AWS_SECRET_ACCESS_KEY=\"${var.leaked_secret_access_key}\"",
    ] : ["# (no AWS key planted: the milestone 5 key gate has not passed)"],
    ["echo \"deploying...\"", ""],
  ))

  tags = { "aegis:secret" = "s3_object" }
}

moved {
  from = aws_s3_bucket_policy.data
  to   = aws_s3_bucket_policy.data[0]
}
