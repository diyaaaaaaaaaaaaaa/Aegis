# The 9 IAM privilege escalation paths ("Balanced 9"), modelled on
# IAM Vulnerable (BishopFox, MIT). Each path has one starting user that
# holds only the vulnerable permission, tagged aegis:path=<path id>.
#
# Family 1, permissions over permissions:
#   createnewpolicyversion, attachuserpolicy, putuserpolicy, createaccesskey
# Family 2, assuming stronger roles:
#   sts-assumerole, updateassumerolepolicy
# Family 3, handing power to a service:
#   lambda-passrole-invoke
# Family 4, reaching through other resources:
#   lambda-editexistingfunction, ssm-sendcommand

terraform {
  required_providers {
    aws = { source = "hashicorp/aws" }
  }
}

data "aws_caller_identity" "current" {}

data "aws_region" "current" {}

locals {
  account_id       = data.aws_caller_identity.current.account_id
  region           = data.aws_region.current.region
  admin_policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"

  # Starting user per path. ARNs are built from names so a user's policy
  # can refer to the user itself without a dependency cycle.
  path_ids = [
    "createnewpolicyversion",
    "attachuserpolicy",
    "putuserpolicy",
    "createaccesskey",
    "sts-assumerole",
    "updateassumerolepolicy",
    "lambda-passrole-invoke",
    "lambda-editexistingfunction",
    "ssm-sendcommand",
  ]
  user_name = { for p in local.path_ids : p => "${var.name_prefix}-${p}-user" }
  user_arn  = { for p, n in local.user_name : p => "arn:aws:iam::${local.account_id}:user/${n}" }

  # Built here (not taken from the instance) because Moto reports instance
  # ARNs without the account ID; this form is correct in real AWS too.
  ec2_instance_arn = "arn:aws:ec2:${local.region}:${local.account_id}:instance/${var.ec2_instance_id}"

  cnpv_policy_name = "${var.name_prefix}-createnewpolicyversion-policy"
  cnpv_policy_arn  = "arn:aws:iam::${local.account_id}:policy/${local.cnpv_policy_name}"

  # Inline policy for every path except createnewpolicyversion (which uses
  # a managed policy, because the attack edits that policy itself).
  inline_policies = {
    attachuserpolicy = {
      Version   = "2012-10-17"
      Statement = [{ Effect = "Allow", Action = "iam:AttachUserPolicy", Resource = local.user_arn["attachuserpolicy"] }]
    }
    putuserpolicy = {
      Version   = "2012-10-17"
      Statement = [{ Effect = "Allow", Action = "iam:PutUserPolicy", Resource = local.user_arn["putuserpolicy"] }]
    }
    createaccesskey = {
      Version   = "2012-10-17"
      Statement = [{ Effect = "Allow", Action = "iam:CreateAccessKey", Resource = aws_iam_user.target_admin.arn }]
    }
    sts-assumerole = {
      Version   = "2012-10-17"
      Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Resource = aws_iam_role.assumable_admin.arn }]
    }
    updateassumerolepolicy = {
      Version = "2012-10-17"
      Statement = [{
        Effect   = "Allow"
        Action   = ["iam:UpdateAssumeRolePolicy", "sts:AssumeRole"]
        Resource = aws_iam_role.locked_admin.arn
      }]
    }
    lambda-passrole-invoke = {
      Version = "2012-10-17"
      Statement = [
        { Effect = "Allow", Action = "iam:PassRole", Resource = aws_iam_role.lambda_passable_admin.arn },
        { Effect = "Allow", Action = ["lambda:CreateFunction", "lambda:InvokeFunction"], Resource = "*" },
      ]
    }
    lambda-editexistingfunction = {
      Version = "2012-10-17"
      Statement = [{
        Effect   = "Allow"
        Action   = ["lambda:UpdateFunctionCode", "lambda:InvokeFunction", "lambda:GetFunction"]
        Resource = var.lambda_function_arn
      }]
    }
    ssm-sendcommand = {
      Version = "2012-10-17"
      Statement = [
        {
          Effect = "Allow"
          Action = "ssm:SendCommand"
          Resource = [
            local.ec2_instance_arn,
            "arn:aws:ssm:${local.region}::document/AWS-RunShellScript",
          ]
        },
        { Effect = "Allow", Action = "ssm:GetCommandInvocation", Resource = "*" },
      ]
    }
  }
}

# ---------- Targets (what the paths escalate to) ----------

# Target of createaccesskey: a user with full admin rights.
resource "aws_iam_user" "target_admin" {
  name = "${var.name_prefix}-admin-user"
  tags = { "aegis:path" = "createaccesskey", "aegis:role" = "target", "aegis:importance" = "crown_jewel", "aegis:logical-id" = "iam_paths/target_admin_user" }
}

resource "aws_iam_user_policy_attachment" "target_admin" {
  user       = aws_iam_user.target_admin.name
  policy_arn = local.admin_policy_arn
}

# Target of sts-assumerole: admin role that trusts the whole account.
resource "aws_iam_role" "assumable_admin" {
  name = "${var.name_prefix}-admin-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { AWS = "arn:aws:iam::${local.account_id}:root" }
    }]
  })
  tags = { "aegis:path" = "sts-assumerole", "aegis:role" = "target", "aegis:importance" = "crown_jewel", "aegis:logical-id" = "iam_paths/admin_role" }
}

resource "aws_iam_role_policy_attachment" "assumable_admin" {
  role       = aws_iam_role.assumable_admin.name
  policy_arn = local.admin_policy_arn
}

# Target of updateassumerolepolicy: admin role that does NOT trust the
# starting user (only EC2), until the attacker rewrites its trust policy.
resource "aws_iam_role" "locked_admin" {
  name = "${var.name_prefix}-locked-admin-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "ec2.amazonaws.com" }
    }]
  })
  tags = { "aegis:path" = "updateassumerolepolicy", "aegis:role" = "target", "aegis:importance" = "crown_jewel", "aegis:logical-id" = "iam_paths/locked_admin_role" }
}

resource "aws_iam_role_policy_attachment" "locked_admin" {
  role       = aws_iam_role.locked_admin.name
  policy_arn = local.admin_policy_arn
}

# Target of lambda-passrole-invoke: admin role Lambda can assume.
resource "aws_iam_role" "lambda_passable_admin" {
  name = "${var.name_prefix}-lambda-passable-admin-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "lambda.amazonaws.com" }
    }]
  })
  tags = { "aegis:path" = "lambda-passrole-invoke", "aegis:role" = "target", "aegis:importance" = "crown_jewel", "aegis:logical-id" = "iam_paths/lambda_passable_admin_role" }
}

resource "aws_iam_role_policy_attachment" "lambda_passable_admin" {
  role       = aws_iam_role.lambda_passable_admin.name
  policy_arn = local.admin_policy_arn
}

# ---------- Starting users (one per path) ----------

resource "aws_iam_user" "start" {
  for_each = local.user_name

  name = each.value
  tags = { "aegis:path" = each.key, "aegis:role" = "start", "aegis:logical-id" = "iam_paths/start/${each.key}" }
}

# Fix switch fix-<path id> (R7-4): the start user loses its vulnerable permission.
resource "aws_iam_user_policy" "start" {
  for_each = { for p, doc in local.inline_policies : p => doc if !contains(var.fixes, "fix-${p}") }

  name   = "${var.name_prefix}-${each.key}-policy"
  user   = aws_iam_user.start[each.key].name
  policy = jsonencode(each.value)
}

# createnewpolicyversion: the user may publish a new version of the very
# policy attached to it, and so grant itself anything.
resource "aws_iam_policy" "cnpv" {
  name = local.cnpv_policy_name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "iam:CreatePolicyVersion", Resource = local.cnpv_policy_arn }]
  })
  tags = { "aegis:path" = "createnewpolicyversion", "aegis:logical-id" = "iam_paths/cnpv_policy" }
}

# Fix switch fix-createnewpolicyversion: the policy is no longer attached to the user.
resource "aws_iam_user_policy_attachment" "cnpv" {
  count = contains(var.fixes, "fix-createnewpolicyversion") ? 0 : 1

  user       = aws_iam_user.start["createnewpolicyversion"].name
  policy_arn = aws_iam_policy.cnpv.arn
}

# ---------- Canary policy (proof catalog: policy_logical_id) ----------

# Harmless policy that proofs attach to show "this identity can grant itself
# permissions": it allows only iam:GetAccountSummary. Attached to nothing, so
# it creates no path of its own.
resource "aws_iam_policy" "canary" {
  name = "${var.name_prefix}-canary-policy"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "iam:GetAccountSummary", Resource = "*" }]
  })
  tags = { "aegis:logical-id" = "iam_paths/canary_policy" }
}

# ---------- Proof keys (replica only, decision R6-3) ----------

# One key per starting user so Aegis can act as that user during an executed
# proof. Created only when create_proof_keys is true (the replica env).
resource "aws_iam_access_key" "proof" {
  for_each = var.create_proof_keys ? local.user_name : {}

  user = aws_iam_user.start[each.key].name
}

moved {
  from = aws_iam_user_policy_attachment.cnpv
  to   = aws_iam_user_policy_attachment.cnpv[0]
}
