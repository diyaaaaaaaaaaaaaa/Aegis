output "start_users" {
  description = "Starting user name per path id."
  value       = { for p, u in aws_iam_user.start : p => u.name }
}

output "path_ids" {
  value = local.path_ids
}

output "proof_keys" {
  description = "Replica only: access key per starting user, for executed proofs. Empty when create_proof_keys is false."
  value = {
    for p, k in aws_iam_access_key.proof : p => { access_key_id = k.id, secret_access_key = k.secret }
  }
  sensitive = true
}
