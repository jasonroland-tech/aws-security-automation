# ---------- GuardDuty protection plans: coverage for every workload in the portfolio ----------
locals {
  guardduty_features = ["S3_DATA_EVENTS", "EKS_AUDIT_LOGS", "RDS_LOGIN_EVENTS", "EBS_MALWARE_PROTECTION", "LAMBDA_NETWORK_LOGS"]
}

resource "aws_guardduty_detector_feature" "protections" {
  for_each    = toset(local.guardduty_features)
  detector_id = aws_guardduty_detector.this.id
  name        = each.value
  status      = "ENABLED"
}

# Runtime monitoring: an agent watches processes and network activity inside EKS, ECS Fargate and EC2.
resource "aws_guardduty_detector_feature" "runtime" {
  detector_id = aws_guardduty_detector.this.id
  name        = "RUNTIME_MONITORING"
  status      = "ENABLED"

  additional_configuration {
    name   = "EKS_ADDON_MANAGEMENT"
    status = "ENABLED"
  }
  additional_configuration {
    name   = "ECS_FARGATE_AGENT_MANAGEMENT"
    status = "ENABLED"
  }
  additional_configuration {
    name   = "EC2_AGENT_MANAGEMENT"
    status = "ENABLED"
  }
}

# ---------- Amazon Inspector: vulnerability scanning for servers, container images and Lambda ----------
resource "aws_inspector2_enabler" "this" {
  account_ids    = [data.aws_caller_identity.current.account_id]
  resource_types = ["EC2", "ECR", "LAMBDA"]
}

# Critical vulnerabilities go to the security email, like high severity GuardDuty findings.
resource "aws_cloudwatch_event_rule" "inspector_critical" {
  name        = "lakeview-inspector-critical"
  description = "New critical Inspector findings"
  event_pattern = jsonencode({
    source        = ["aws.inspector2"]
    "detail-type" = ["Inspector2 Finding"]
    detail        = { severity = ["CRITICAL"], status = ["ACTIVE"] }
  })
}

resource "aws_cloudwatch_event_target" "inspector_critical" {
  rule = aws_cloudwatch_event_rule.inspector_critical.name
  arn  = aws_sns_topic.security.arn

  input_transformer {
    input_paths = {
      title    = "$.detail.title"
      resource = "$.detail.resources[0].id"
    }
    input_template = "\"Inspector CRITICAL: <title> on <resource>\""
  }
}
