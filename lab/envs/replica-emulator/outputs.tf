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

# Replica only (R6-3): credentials for executed proofs, read by Aegis into
# memory with `tofu output -json`; never printed by Aegis.
output "proof_keys" {
  value = merge(module.iam_paths.proof_keys, {
    leaked = {
      access_key_id     = module.leaked_key.access_key_id
      secret_access_key = module.leaked_key.secret_access_key
    }
  })
  sensitive = true
}
