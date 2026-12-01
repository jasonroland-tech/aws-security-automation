# Security Detection and Auto Remediation on AWS

> **Loom walkthrough:** _link coming soon_

**AWS Lab 7 of the Lakeview Health cloud engineering series.**

How Lakeview Health would know, and how fast it would fix it, if someone exposed patient data. GuardDuty, AWS Config, Security Hub and IAM Access Analyzer detect and score; EventBridge routes high severity findings to a person; and a tested Lambda turns S3 Block Public Access back on within about a minute of a bucket being made public, with a tag based exception process.

## What this proves

| Skill | Evidence |
| --- | --- |
| Threat detection | GuardDuty with high severity findings emailed through EventBridge and SNS ([`alerts.tf`](infra/alerts.tf)) |
| Continuous compliance | AWS Config recorder and 5 managed rules; Security Hub AWS Foundational Security Best Practices ([`detection.tf`](infra/detection.tf)) |
| External access | IAM Access Analyzer finding a cross account bucket share |
| Vulnerability management | Amazon Inspector on EC2, ECR and Lambda; GuardDuty runtime monitoring and protection plans ([`protection.tf`](infra/protection.tf)) |
| Serverless automation | EventBridge on CloudTrail S3 events → Lambda (Python 3.12) → fix + alert ([`remediation.tf`](infra/remediation.tf)) |
| Audit trail in DynamoDB | Every decision recorded, keyed by bucket and time, with a by actor index; on demand billing, TTL expiry after a year, point in time recovery |
| Tested code | 11 unit tests: remediation, exceptions, failed calls ignored, no self triggered loop, audit records ([`tests/`](lambda/tests)) |
| Least privilege | The Lambda can read tags, set Block Public Access, publish one topic and add records to one table. Nothing else |
| Governance | `public-approved=true` exception tag instead of turning the control off |

## Results

| Test | Expected | Result |
| --- | --- | --- |
| Sample GuardDuty findings | High severity email within minutes | _pending_ |
| Public bucket | Block Public Access restored automatically, alert names the actor | _pending_ |
| Approved exception | Tagged bucket skipped and logged | _pending_ |
| Audit log | DynamoDB queries by bucket and by actor return both decisions | _pending_ |
| Cross account share | Access Analyzer finding | _pending_ |
| Vulnerabilities | Worst Inspector CVE triaged with a fix | _pending_ |
| Triage | Top 3 Security Hub findings prioritized ([`docs/findings-triage.md`](docs)) | _pending_ |

## Engineering standards

- **Every push:** format and validate checks, tests, and a Trivy scan for misconfigurations and committed secrets, published to the repo's Security tab.
- **Dependabot** (paused until this project is built) will open grouped monthly pull requests to keep GitHub Actions, Terraform providers, packages and base images current.
- **Changes go through pull requests** with a template (what and why, testing, risk and rollback, security impact) and a CODEOWNERS review.

## Run it

See [LAB-GUIDE.md](LAB-GUIDE.md).

---

## Lakeview Health cloud engineering series

| # | Project | Focus |
| --- | --- | --- |
| 1 | [aws-landing-zone](https://github.com/jasonroland-tech/aws-landing-zone) | Organizations, SCPs, org CloudTrail, Okta sign in |
| 2 | [aws-app-platform](https://github.com/jasonroland-tech/aws-app-platform) | VPC, ECS Fargate, ALB with WAF, Multi AZ RDS |
| 3 | [aws-cicd-oidc](https://github.com/jasonroland-tech/aws-cicd-oidc) | GitHub Actions to ECS with OIDC, no stored keys, then Terraform through a PR pipeline |
| 4 | [docker-kubernetes-lab](https://github.com/jasonroland-tech/docker-kubernetes-lab) | Docker, Kubernetes, Helm, then EKS |
| 5 | [aws-ssm-linux-ops](https://github.com/jasonroland-tech/aws-ssm-linux-ops) | Linux and Windows fleet ops with Systems Manager |
| 6 | [aws-observability-dr](https://github.com/jasonroland-tech/aws-observability-dr) | Alarms, backups, restore testing and a cost review |
| 7 | **aws-security-automation** (this repo) | GuardDuty, Security Hub, auto remediation, DynamoDB audit log |
| 8 | [aws-cloud-migration](https://github.com/jasonroland-tech/aws-cloud-migration) | Rehost an Azure VM with MGN, then make it highly available |

Identity and access management labs: see the [identity lab series](https://github.com/jasonroland-tech/active-directory-lab#lakeview-health-identity-lab-series).
