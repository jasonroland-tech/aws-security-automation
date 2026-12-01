# Lab guide: detect, alert and auto remediate on AWS

**Scenario:** An auditor asks Lakeview, "How would you know if someone made a patient data bucket public, and how fast would you fix it?" Today the honest answer is "we wouldn't." You build the answer: threat detection, continuous compliance checks, a security score, alerts to a person, and a Lambda that undoes a public bucket within about a minute, with a documented exception process.

**Three parts, 35 to 45 minutes each. Cost:** GuardDuty and Security Hub are free for the first 30 days in an account; Config costs pennies at this size; Lambda and EventBridge are effectively free. **Destroy when you finish** so the trials don't turn into bills.

📸 = screenshot for the README. Redact account IDs and your email.

## Before you start

- [ ] [aws-landing-zone](https://github.com/jasonroland-tech/aws-landing-zone) done. Its **organization CloudTrail** is what feeds S3 API events to EventBridge in the dev account.
- [ ] `aws sso login --profile lakeview-dev && export AWS_PROFILE=lakeview-dev`
- [ ] Python 3.12 for the unit tests.

## Part 1: Turn on detection and read the score (40 min)

**1. Run the remediation tests first.** They mock AWS, so they're free and instant:
```bash
cd lambda && python3 -m pytest -q tests && cd ..     # 11 passed (needs pytest: pip3 install pytest)
```

**2. Apply.**
```bash
cd infra
cp terraform.tfvars.example terraform.tfvars          # your email
terraform init -backend-config="bucket=lakeview-tfstate-$(aws sts get-caller-identity --query Account --output text)"
terraform apply
```
Confirm the SNS email. (If apply says the Config service linked role exists: `terraform import aws_iam_service_linked_role.config arn:aws:iam::<account>:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig`.)

**What you turned on:**
| Service | Job |
| --- | --- |
| GuardDuty | Threat detection: compromised credentials, crypto mining, calls from known bad IPs |
| AWS Config + 5 rules | Records every change; flags public buckets, open SSH, unencrypted databases and volumes, root access keys |
| Security Hub (AWS best practices standard) | One list of findings and a security score |
| IAM Access Analyzer | Anything shared outside the account |
| GuardDuty protection plans | S3, EKS audit logs, RDS logins, EBS malware scanning, Lambda, runtime monitoring |
| Amazon Inspector | Vulnerability scanning for EC2, ECR images and Lambda, critical findings emailed |

**3. Fake an attack.**
```bash
eval "$(terraform output -raw create_sample_findings)"
```
GuardDuty > Findings shows the samples, and because they're **High** severity, you get an email within a few minutes (EventBridge > SNS). 📸 the email.

**4. Read the score.** Security Hub takes up to a day for the full score; some controls show within an hour. Pick the 3 most important failed controls and write a short triage table in `docs/findings-triage.md`: control, risk in one sentence, fix, owner. 📸 the summary page.
*Why:* real security work is deciding what matters first, not turning everything red to green.

## Part 2: A public bucket that fixes itself (40 min)

**5. Make a test bucket and break it the way people do.**
```bash
B=lakeview-test-public-$RANDOM
aws s3api create-bucket --bucket $B --region us-east-2 --create-bucket-configuration LocationConstraint=us-east-2
aws s3api delete-public-access-block --bucket $B
aws s3api put-bucket-policy --bucket $B --policy "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":\"s3:GetObject\",\"Resource\":\"arn:aws:s3:::$B/*\"}]}"
```
**6. Watch it get fixed.** Within about a minute:
- Email: **"Auto remediated public S3 bucket"**, naming you as the person who did it. 📸
- `aws s3api get-public-access-block --bucket $B`: all four settings **true** again.
- CloudWatch > `/aws/lambda/lakeview-remediate-public-bucket`: the JSON log line with bucket, event and actor. 📸
- Config > rule `s3-bucket-level-public-access-prohibited` shows the bucket compliant after its next evaluation.

**7. The exception process.** Real companies have approved public buckets (a public website, say). Tag one and try again:
```bash
aws s3api put-bucket-tagging --bucket $B --tagging 'TagSet=[{Key=public-approved,Value=true}]'
aws s3api delete-public-access-block --bucket $B
```
This time the log says **skipped: approved exception**, and nothing is reverted. 📸
*Interview point:* automation without an exception path gets turned off by frustrated teams. The tag is the paper trail; in production, only the security team could set it (an SCP or tag policy).

**8. Ask the audit log.** Every decision the function made is also in DynamoDB. The table was designed around two questions, and each is one query:
```bash
# "What happened to this bucket?" (partition key = bucket, sorted by time, newest first)
aws dynamodb query --table-name lakeview-remediation-log \
  --key-condition-expression "#b = :b" --expression-attribute-names '{"#b":"bucket"}' \
  --expression-attribute-values "{\":b\":{\"S\":\"$B\"}}" --no-scan-index-forward \
  --query "Items[].[timestamp.S,action.S,event.S]" --output table

# "Who keeps opening buckets?" (the by-actor index)
aws dynamodb query --table-name lakeview-remediation-log --index-name by-actor \
  --key-condition-expression "actor = :a" \
  --expression-attribute-values "{\":a\":{\"S\":\"$(aws sts get-caller-identity --query Arn --output text)\"}}" \
  --query "Items[].[timestamp.S,bucket.S,action.S]" --output table
```
You should see the **remediated** record from step 6 and the **skipped** one from step 7. 📸
*Why DynamoDB and not a database server:* the questions are known in advance, so the table is built around them; there's no server to patch, and on demand billing costs nothing while idle. Records expire after a year on their own (TTL), the same idea as an S3 lifecycle rule. If people needed to ask questions nobody planned for, a relational database (RDS) would be the better choice. Pick by access pattern.

**9. Read the code.** [`remediate_public_bucket.py`](lambda/remediate_public_bucket.py): it ignores failed calls, ignores its own fix so it can't loop, alerts with who did it, and writes each decision to the audit table. The tests cover each of those.

## Part 3: Find what's shared, then clean up (35 min)

**10. Access Analyzer.** Make the test bucket readable by another AWS account (any 12 digit ID, it doesn't need to exist):
```bash
aws s3api put-bucket-policy --bucket $B --policy "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":\"arn:aws:iam::123456789012:root\"},\"Action\":\"s3:GetObject\",\"Resource\":\"arn:aws:s3:::$B/*\"}]}"
```
IAM > Access Analyzer > findings: **external access** from account 123456789012. 📸
*Why it matters:* not every exposure is "public." Cross account sharing is how data quietly leaves, and this catches it.

**11. Vulnerability scanning across the portfolio.** Amazon Inspector is scanning every EC2 server, ECR image and Lambda in the account. If the Systems Manager fleet or the CI/CD project's images are deployed, Inspector > Findings lists their CVEs with a fix version for each. Pick the worst one and add it to `docs/findings-triage.md`: CVE, affected resource, fix (patch through the maintenance window, or rebuild the image on a newer base). 📸
GuardDuty also now covers S3 data events, EKS audit logs, RDS logins, malware on EBS volumes, Lambda network activity, and **runtime monitoring** inside EKS, ECS and EC2 (GuardDuty > Protection plans). 📸

**12. Wrap up the evidence.** Update the README results with your screenshots and the triage table.

**13. Clean up.**
```bash
aws s3 rb s3://$B --force
terraform destroy
```
Destroy turns off GuardDuty, Inspector, Security Hub and Config recording, so nothing keeps billing.

## Interview talking points

- **"How do you detect threats in AWS?"** GuardDuty for threats, Config for drift from policy, Security Hub to score and centralize, Access Analyzer for external sharing.
- **"Give me an example of security automation."** EventBridge on the CloudTrail event, Lambda with least privilege, alert naming the actor, an exception tag, tests that prove it doesn't loop.
- **"When would you pick DynamoDB over RDS?"** When you know the access patterns up front. The audit table answers "what happened to this bucket" and "who did it" in one query each, with no server and near zero idle cost. Unplanned questions and joins call for RDS.
- **"Production differences?"** Run these organization wide from a delegated admin security account, turn on account level S3 Block Public Access, and send findings to the ticketing system.
