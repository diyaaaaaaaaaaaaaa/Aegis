output "user_name" {
  value = aws_iam_user.leaked.name
}

output "access_key_id" {
  description = "Passed only to the storage module, to plant in the script."
  value       = aws_iam_access_key.leaked.id
  sensitive   = true
}

output "secret_access_key" {
  description = "Passed only to the storage module, to plant in the script."
  value       = aws_iam_access_key.leaked.secret
  sensitive   = true
}
