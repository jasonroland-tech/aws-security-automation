terraform {
  required_version = ">= 1.10.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.4"
    }
  }

  #   terraform init -backend-config="bucket=lakeview-tfstate-<dev account id>"
  backend "s3" {
    key          = "security/dev.tfstate"
    region       = "us-east-2"
    encrypt      = true
    use_lockfile = true
  }
}

provider "aws" {
  region = var.region
  default_tags {
    tags = {
      Project     = "lakeview-security"
      Environment = "dev"
      Owner       = "security-team"
      ManagedBy   = "terraform"
    }
  }
}
