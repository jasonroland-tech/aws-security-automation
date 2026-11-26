# Security Detection and Auto Remediation on AWS

> **Loom walkthrough:** _link coming soon_

How Lakeview Health would know, and how fast it would fix it, if someone exposed patient data. GuardDuty, AWS Config, Security Hub and IAM Access Analyzer detect and score; EventBridge routes high severity findings to a person; and a tested Lambda turns S3 Block Public Access back on within about a minute of a bucket being made public, with a tag based exception process.

## What this proves

| Skill | Evidence |
| --- | --- |
| Threat detection | GuardDuty with high severity findings emailed through EventBridge and SNS ([`alerts.tf`](infra/alerts.tf)) |
| Continuous compliance | AWS Config recorder and 5 managed rules; Security Hub AWS Foundational Security Best Practices ([`detection.tf`](infra/detection.tf)) |
| External access | IAM Access Analyzer finding a cross account bucket share |
| Vulnerability management | Amazon Inspector on EC2, ECR and Lambda; GuardDuty runtime monitoring and protection plans ([`protection.tf`](infra/protection.tf)) |
| Serverless automation | EventBridge on CloudTrail S3 events → Lambda (Python 3.12) → fix + alert ([`remediation.tf`](infra/remediation.tf)) |
| Tested code | 7 unit tests: remediation, exceptions, failed calls ignored, no self triggered loop ([`tests/`](lambda/tests)) |
| Least privilege | The Lambda can read tags, set Block Public Access and publish one topic. Nothing else |
| Governance | `public-approved=true` exception tag instead of turning the control off |

## Results

| Test | Expected | Result |
| --- | --- | --- |
| Sample GuardDuty findings | High severity email within minutes | _pending_ |
| Public bucket | Block Public Access restored automatically, alert names the actor | _pending_ |
| Approved exception | Tagged bucket skipped and logged | _pending_ |
| Cross account share | Access Analyzer finding | _pending_ |
| Vulnerabilities | Worst Inspector CVE triaged with a fix | _pending_ |
| Triage | Top 3 Security Hub findings prioritized ([`docs/findings-triage.md`](docs)) | _pending_ |

## Engineering standards

- **Every push:** format and validate checks, tests, and a Trivy scan for misconfigurations and committed secrets, published to the repo's Security tab.
- **Dependabot** opens weekly pull requests to keep GitHub Actions, Terraform providers, packages and base images current.
- **Changes go through pull requests** with a template (what and why, testing, risk and rollback, security impact) and a CODEOWNERS review.

## Run it

See [LAB-GUIDE.md](LAB-GUIDE.md).
