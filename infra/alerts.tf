resource "aws_sns_topic" "security" {
  name = "lakeview-security-alerts"
}

resource "aws_sns_topic_subscription" "security_email" {
  topic_arn = aws_sns_topic.security.arn
  protocol  = "email"
  endpoint  = var.security_email
}

# EventBridge needs permission to publish to the topic.
resource "aws_sns_topic_policy" "security" {
  arn = aws_sns_topic.security.arn
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "EventBridgePublish"
      Effect    = "Allow"
      Principal = { Service = "events.amazonaws.com" }
      Action    = "sns:Publish"
      Resource  = aws_sns_topic.security.arn
    }]
  })
}

# High severity GuardDuty findings go straight to a person.
resource "aws_cloudwatch_event_rule" "guardduty_high" {
  name        = "lakeview-guardduty-high"
  description = "GuardDuty findings with severity ${var.guardduty_min_severity} or higher"
  event_pattern = jsonencode({
    source        = ["aws.guardduty"]
    "detail-type" = ["GuardDuty Finding"]
    detail        = { severity = [{ numeric = [">=", var.guardduty_min_severity] }] }
  })
}

resource "aws_cloudwatch_event_target" "guardduty_high" {
  rule = aws_cloudwatch_event_rule.guardduty_high.name
  arn  = aws_sns_topic.security.arn

  input_transformer {
    input_paths = {
      type     = "$.detail.type"
      severity = "$.detail.severity"
      title    = "$.detail.title"
      account  = "$.account"
      region   = "$.region"
    }
    input_template = "\"GuardDuty <severity> in <account>/<region>: <type>. <title>\""
  }
}
