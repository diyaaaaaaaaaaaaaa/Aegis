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

output "real_key_planted" {
  value = var.plant_real_key
}

# For the key gate (G4) only: read in the operator's window by the gate,
# captured in memory and never printed. Sensitive, so `tofu output` hides it.
output "leaked_key" {
  value = {
    access_key_id     = module.leaked_key.access_key_id
    secret_access_key = module.leaked_key.secret_access_key
  }
  sensitive = true
}

# For the key gate's exposure scan (G-inst) only. Sensitive, so not printed.
output "instance_public_ip" {
  value     = module.compute.public_ip
  sensitive = true
}
