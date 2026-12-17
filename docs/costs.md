# AWS cost estimate

**Budget about US$10 per month for a small pilot** on pay-as-you-go pricing with WAF enabled. This is a planning estimate, not the AWS bill or a spending cap. Rates were checked December 17, 2026 for the `us-east-1` deployment and global CloudFront/WAF. Taxes, domain registration, and shared account charges are excluded.

## What costs money even with little traffic?

| Resource | Monthly price |
| --- | ---: |
| [AWS WAF](https://aws.amazon.com/waf/pricing/): one web ACL and two rules through January 31, 2027 | $7.00 |
| WAF from February 1, 2027: one protected distribution at $0.01/hour, instead of the ACL and rule charges | About $7.30 |
| [AWS KMS](https://aws.amazon.com/kms/pricing/): one customer-managed HMAC key | $1.00 |
| [AWS Secrets Manager](https://aws.amazon.com/secrets-manager/pricing/): one origin-proof secret | $0.40 |
| [Route 53](https://aws.amazon.com/route53/pricing/): one public hosted zone, if counted in the project budget and in the first 25 zones | $0.50 |
| **Baseline with the hosted zone** | **$8.90 now; about $9.20 from February 1** |

WAF inspects the whole distribution, including static page requests, at $0.60 per million requests. Through January 31 it also costs $0.40 per 1,000 submitted CAPTCHA attempts. From February 1, CAPTCHA attempts have no separate fee. This stack has no premium WAF rule groups.

## Example: one full month

Assume 100,000 inspected web requests, 1,000 CAPTCHA attempts, 1,000 outbound emails, and 1,000 inbound messages with 1,000 billable mail chunks. The backend allowance below assumes 50,000 HTTP API calls, 100,000 DynamoDB read units, 50,000 write units, and 65,000 Lambda invocations averaging 200 ms at 256 MB.

| Component | Through January 2027 | From February 2027 |
| --- | ---: | ---: |
| WAF, including usage | $7.46 | About $7.36 |
| HMAC key, origin secret, and DNS zone | $1.90 | $1.90 |
| [SES](https://aws.amazon.com/ses/pricing/) sending and receiving | $0.29–$0.35 | $0.29–$0.35 |
| [HTTP API](https://aws.amazon.com/api-gateway/pricing/), [DynamoDB](https://aws.amazon.com/dynamodb/pricing/), and [Lambda](https://aws.amazon.com/lambda/pricing/) request and compute charges, before free allowances | About $0.16 | About $0.16 |
| **Illustrative subtotal** | **About $9.81–$9.87** | **About $9.71–$9.77** |

The SES range uses à la carte versus Essentials outbound rates. Confirm the SES plan for the account and Region; the table excludes paid SES tiers and add-ons. Invite emails, email-code sign-ins, and alias-copy messages all count as outbound sends. Received mail is a separate line item; WAF does not filter or cap SMTP traffic.

The subtotal assumes CloudFront traffic fits within available allowances and excludes additional data transfer, DNS queries, KMS and Secrets Manager API usage, storage, DynamoDB backups, and CloudWatch logs and alarms. These are usually small at pilot volume but can grow with traffic or high log volume. Free allowances can be shared with other workloads, and partial months are prorated where applicable.

## Track actual spend

The deployed stack had no cost-allocation tags at the time of this estimate. Don't treat the account-wide totals for these services as the AWS SES Alias Inbox bill. For future reporting, add a project cost-allocation tag, activate it in Billing, and filter by it in Cost Explorer. Shared and untagged charges may still need separate allocation.

For a pilot, keep WAF enabled and start with a **$15 monthly budget alert** after setting up the project filter. An alert is not a hard cap. Compare [CloudFront flat-rate plans](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/flat-rate-pricing-plan.html) only if traffic or cost variability warrants it: check that the plan supports the current CAPTCHA rules and custom response-header policy before switching.
