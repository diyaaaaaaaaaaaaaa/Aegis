output "start_users" {
  description = "Starting user name per path id."
  value       = { for p, u in aws_iam_user.start : p => u.name }
}

output "path_ids" {
  value = local.path_ids
}
