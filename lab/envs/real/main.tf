# Real lab: the same modules as the emulator, plus real-AWS hardening
# (decision R11): AL2023 image from AWS's public SSM parameter, IMDSv2,
# t3.micro, no key pair, sshd stopped. The real key is planted only when
# plant_real_key is true (after the milestone 5 key gate).

data "aws_ssm_parameter" "al2023" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

module "secrets" {
  source      = "../../modules/secrets"
  name_prefix = var.name_prefix
}

module "network" {
  source       = "../../modules/network"
  fixes        = var.fixes
  name_prefix  = var.name_prefix
  allowed_cidr = var.allowed_cidr
}

module "leaked_key" {
  source            = "../../modules/leaked_key"
  fixes             = var.fixes
  name_prefix       = var.name_prefix
  ssm_parameter_arn = module.secrets.ssm_parameter_arn
  allowed_cidr      = var.allowed_cidr
}

module "storage" {
  source                   = "../../modules/storage"
  fixes                    = var.fixes
  name_prefix              = var.name_prefix
  allowed_cidr             = var.allowed_cidr
  fake_secret              = module.secrets.values["s3_object"]
  plant_real_key           = var.plant_real_key
  leaked_access_key_id     = module.leaked_key.access_key_id
  leaked_secret_access_key = module.leaked_key.secret_access_key
}

module "compute" {
  source                 = "../../modules/compute"
  name_prefix            = var.name_prefix
  subnet_id              = module.network.subnet_id
  security_group_id      = module.network.security_group_id
  ami_id                 = nonsensitive(data.aws_ssm_parameter.al2023.value)
  instance_type          = var.instance_type
  lambda_runtime         = var.lambda_runtime
  require_imdsv2         = true
  fake_secret_user_data  = module.secrets.values["ec2_user_data"]
  fake_secret_lambda_env = module.secrets.values["lambda_env"]
}

module "iam_paths" {
  source              = "../../modules/iam_paths"
  fixes               = var.fixes
  name_prefix         = var.name_prefix
  lambda_function_arn = module.compute.lambda_function_arn
  ec2_instance_id     = module.compute.instance_id
}

module "logging" {
  source      = "../../modules/logging"
  name_prefix = var.name_prefix
}
