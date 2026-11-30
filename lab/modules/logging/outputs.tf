output "trail_name" {
  value = aws_cloudtrail.weak.name
}

output "trail_bucket_name" {
  value = aws_s3_bucket.trail_logs.id
}
