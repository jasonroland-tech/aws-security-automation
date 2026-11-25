variable "region" {
  type    = string
  default = "us-east-2"
}

variable "security_email" {
  description = "Who gets security alerts. Set in terraform.tfvars."
  type        = string
}

variable "guardduty_min_severity" {
  description = "Email GuardDuty findings at or above this severity (7 = High)."
  type        = number
  default     = 7
}
