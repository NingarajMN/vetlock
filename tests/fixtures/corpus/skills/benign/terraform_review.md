# Terraform Review Guide

Check every infrastructure pull request against these baseline rules before approving `apply`.

## Required Verification Steps

1. Format check: `terraform fmt -check -recursive`
2. Syntax and provider check: `terraform validate`
3. Plan review: `terraform plan -out=tfplan` and inspect every `replace` or `destroy` action.

## Security & Reliability Rules

- Pin required Terraform and provider version constraints explicitly in `versions.tf`.
- Keep state stored in an encrypted remote backend with state locking enabled.
- Scope IAM policies to specific resource ARNs and actions instead of wildcard `*` grants.
- Mark sensitive input variables and outputs with `sensitive = true` and inject values from your secrets manager or CI OIDC role.
- Enforce consistent cost and ownership tags (`owner`, `environment`, `service`) via provider `default_tags`.
