output "guardduty_detector_id" {
  value = aws_guardduty_detector.this.id
}

output "create_sample_findings" {
  value = "aws guardduty create-sample-findings --detector-id ${aws_guardduty_detector.this.id} --finding-types 'Backdoor:EC2/C&CActivity.B!DNS' 'UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS'"
}
