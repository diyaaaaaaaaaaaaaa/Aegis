output "values" {
  description = "Fake secret value per location (lambda_env, ec2_user_data, ssm_parameter, s3_object)."
  value       = { for k, v in random_password.fake : k => v.result }
  sensitive   = true
}

output "ssm_parameter_name" {
  value = aws_ssm_parameter.fake_db_password.name
}

output "ssm_parameter_arn" {
  value = aws_ssm_parameter.fake_db_password.arn
}
