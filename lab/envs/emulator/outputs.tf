output "path_start_users" {
  value = module.iam_paths.start_users
}

output "data_bucket" {
  value = module.storage.bucket_name
}

output "trail_name" {
  value = module.logging.trail_name
}

output "instance_id" {
  value = module.compute.instance_id
}

output "lambda_function_name" {
  value = module.compute.lambda_function_name
}

output "ssm_parameter_name" {
  value = module.secrets.ssm_parameter_name
}
