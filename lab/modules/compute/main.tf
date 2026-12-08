# Compute resources that attack paths reach through:
# - an EC2 instance with a privileged instance role (target of SSM-SendCommand)
#   and a FAKE secret in its user data script
# - a Lambda function with a privileged execution role (target of
#   Lambda-EditExistingLambdaFunctionWithRole) and a FAKE secret in its
#   environment variables

terraform {
  required_providers {
    aws     = { source = "hashicorp/aws" }
    archive = { source = "hashicorp/archive" }
  }
}

locals {
  admin_policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

# ---------- EC2 ----------

data "aws_iam_policy_document" "ec2_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "ec2_privileged" {
  name               = "${var.name_prefix}-ec2-privileged-role"
  assume_role_policy = data.aws_iam_policy_document.ec2_trust.json

  tags = { "aegis:path" = "ssm-sendcommand", "aegis:importance" = "crown_jewel", "aegis:logical-id" = "compute/ec2_privileged_role" }
}

resource "aws_iam_role_policy_attachment" "ec2_admin" {
  role       = aws_iam_role.ec2_privileged.name
  policy_arn = local.admin_policy_arn
}

resource "aws_iam_role_policy_attachment" "ec2_ssm_core" {
  role       = aws_iam_role.ec2_privileged.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "ec2_privileged" {
  name = "${var.name_prefix}-ec2-privileged-profile"
  role = aws_iam_role.ec2_privileged.name

  tags = { "aegis:logical-id" = "compute/ec2_privileged_profile" }
}

resource "aws_instance" "app" {
  ami                         = var.ami_id
  instance_type               = var.instance_type
  subnet_id                   = var.subnet_id
  vpc_security_group_ids      = [var.security_group_id]
  iam_instance_profile        = aws_iam_instance_profile.ec2_privileged.name
  associate_public_ip_address = var.associate_public_ip

  # Hardening (decision R11/R16): no key pair (key_name is never set), IMDSv2
  # only, and nothing listening: sshd is stopped and disabled at boot.
  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = var.require_imdsv2 ? "required" : "optional"
  }

  # Location: FAKE secret in a startup script.
  user_data = <<-EOT
    #!/bin/bash
    # Aegis lab: FAKE secret planted for discovery. Not a real credential.
    export API_TOKEN="${var.fake_secret_user_data}"
    systemctl disable --now sshd || true
    echo "app starting"
  EOT

  tags = {
    "aegis:logical-id" = "compute/app_instance"
    Name               = "${var.name_prefix}-app"
    "aegis:path"       = "ssm-sendcommand"
    "aegis:secret"     = "ec2_user_data"
  }
}

# ---------- Lambda ----------

data "aws_iam_policy_document" "lambda_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "lambda_privileged" {
  name               = "${var.name_prefix}-lambda-exec-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_trust.json

  tags = { "aegis:path" = "lambda-editexistingfunction", "aegis:importance" = "crown_jewel", "aegis:logical-id" = "compute/lambda_exec_role" }
}

resource "aws_iam_role_policy_attachment" "lambda_admin" {
  role       = aws_iam_role.lambda_privileged.name
  policy_arn = local.admin_policy_arn
}

data "archive_file" "lambda" {
  type        = "zip"
  source_file = "${path.module}/lambda_src/handler.py"
  output_path = "${path.root}/.build/lambda_handler.zip"
}

resource "aws_lambda_function" "app" {
  function_name    = "${var.name_prefix}-app-fn"
  role             = aws_iam_role.lambda_privileged.arn
  runtime          = var.lambda_runtime
  handler          = "handler.handler"
  filename         = data.archive_file.lambda.output_path
  source_code_hash = data.archive_file.lambda.output_base64sha256

  # Location: FAKE secret in environment variables.
  environment {
    variables = {
      DB_PASSWORD = var.fake_secret_lambda_env
    }
  }

  tags = {
    "aegis:logical-id" = "compute/app_function"
    "aegis:path"       = "lambda-editexistingfunction"
    "aegis:secret"     = "lambda_env"
  }
}
