# ---------- Auto remediation: public S3 bucket → Block Public Access back on within a minute ----------
data "archive_file" "remediate" {
  type        = "zip"
  source_file = "${path.module}/../lambda/remediate_public_bucket.py"
  output_path = "${path.module}/build/remediate_public_bucket.zip"
}

resource "aws_iam_role" "remediate" {
  name = "lakeview-remediate-public-bucket"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "remediate_logs" {
  role       = aws_iam_role.remediate.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

# Only what the fix needs: read tags, turn Block Public Access on, send the alert.
resource "aws_iam_role_policy" "remediate" {
  name = "remediate-public-bucket"
  role = aws_iam_role.remediate.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["s3:GetBucketTagging", "s3:PutBucketPublicAccessBlock"]
        Resource = "arn:aws:s3:::*"
      },
      {
        Effect   = "Allow"
        Action   = "sns:Publish"
        Resource = aws_sns_topic.security.arn
      },
    ]
  })
}

resource "aws_cloudwatch_log_group" "remediate" {
  name              = "/aws/lambda/lakeview-remediate-public-bucket"
  retention_in_days = 30
}

resource "aws_lambda_function" "remediate" {
  function_name    = "lakeview-remediate-public-bucket"
  role             = aws_iam_role.remediate.arn
  runtime          = "python3.12"
  handler          = "remediate_public_bucket.handler"
  filename         = data.archive_file.remediate.output_path
  source_code_hash = data.archive_file.remediate.output_base64sha256
  timeout          = 30

  environment {
    variables = {
      ALERT_TOPIC_ARN = aws_sns_topic.security.arn
    }
  }

  depends_on = [aws_cloudwatch_log_group.remediate]
}

# S3 API calls recorded by CloudTrail (the organization trail from aws-landing-zone covers this account).
resource "aws_cloudwatch_event_rule" "s3_public_change" {
  name        = "lakeview-s3-public-access-change"
  description = "Someone changed a bucket policy, ACL or Block Public Access"
  event_pattern = jsonencode({
    source        = ["aws.s3"]
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = ["s3.amazonaws.com"]
      eventName   = ["PutBucketPolicy", "PutBucketAcl", "DeletePublicAccessBlock", "PutPublicAccessBlock"]
    }
  })
}

resource "aws_cloudwatch_event_target" "remediate" {
  rule = aws_cloudwatch_event_rule.s3_public_change.name
  arn  = aws_lambda_function.remediate.arn
}

resource "aws_lambda_permission" "eventbridge" {
  statement_id  = "AllowEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.remediate.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.s3_public_change.arn
}
