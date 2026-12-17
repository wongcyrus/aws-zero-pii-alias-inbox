# AWS cost estimate (Zero Free Tier assumed)

All estimates below use standard **`us-east-1` pay-as-you-go list prices with ZERO AWS Free Tier** (because Free Tier expires after 12 months or is shared across AWS Organizations accounts). Taxes, domain registration, and shared account charges are excluded. This is a planning estimate, not a billing cap.

## Why deployment mode changes fixed cost by ~80%

Most of the fixed baseline cost comes from protecting the public **Web UI** (`AWS WAF` + `Secrets Manager` origin proof). Choosing `deploymentMode` lets you pay only for the interface(s) you actually deploy:

- **`concierge-only` (lowest fixed cost):** Skips CloudFront, AWS WAF, ACM, `WebAssets` S3, `StudentApi`, `StudentEdgeProof` secret, and Web Push completely. Users interact exclusively by emailing `helper@inbox.<domain>` from their school inbox.
- **`web-only`:** Deploys the passkey/OTP web portal with CloudFront + WAF and skips the Bedrock Email Concierge.
- **`both`:** Deploys both the web portal (with the dynamic pre-login Email Assistant card) and the Zero-PII AI Email Concierge.

## Fixed monthly baseline (even at zero traffic, no Free Tier)

| Resource | `concierge-only` | `web-only` | `both` |
| :--- | ---: | ---: | ---: |
| [AWS WAF](https://aws.amazon.com/waf/pricing/) (WebACL + rules `$7.00` through Jan 2027; `$7.30` protected distribution from Feb 2027) | $0.00 | $7.00–$7.30 | $7.00–$7.30 |
| [AWS Secrets Manager](https://aws.amazon.com/secrets-manager/pricing/) (`StudentEdgeProof` origin-proof secret; add `$0.40` if `webPush: true`) | $0.00 | $0.40 | $0.40 |
| [AWS KMS](https://aws.amazon.com/kms/pricing/) (1 customer-managed HMAC-256 key) | $1.00 | $1.00 | $1.00 |
| [Route 53](https://aws.amazon.com/route53/pricing/) (1 public hosted zone; `$0.00` incremental if reusing an existing zone) | $0.50 | $0.50 | $0.50 |
| [CloudWatch Alarms](https://aws.amazon.com/cloudwatch/pricing/) (`$0.10`/alarm/month: 2 alarms in `web-only`, 3 alarms when concierge is enabled) | $0.30 | $0.20 | $0.30 |
| **Fixed baseline total (0 traffic, no Free Tier)** | **$1.80 / mo** | **$9.10–$9.40 / mo** | **$9.20–$9.50 / mo** |

## Example full-month pilot (no AWS Free Tier)

Assumptions for a realistic class/team pilot (every request billed at full list price):
- **Web traffic** (`web-only` & `both`): `100,000` CloudFront/WAF requests (`~0.5 GB` egress), `50,000` HTTP API calls, `1,000` CAPTCHA attempts.
- **Verification email traffic** (all modes): `1,000` inbound verification emails (`1,000` 256 KB mail chunks) + `1,000` outbound invitation/OTP/notice emails.
- **AI Email Concierge traffic** (`concierge-only` & `both`): `500` inbound student questions + `500` threaded replies on **Amazon Ergo 1.0** (`us.amazon.ergo-1.0`, measured ~1,450 input + ~320 output tokens per exchange = `0.725M` input at `$1.00/1M` + `0.16M` output at `$3.00/1M` = `$1.21/mo`), or **Amazon Nova 2 Lite** (`us.amazon.nova-2-lite-v1:0`, ~2,500 input + ~300 output = `1.25M` input at `$0.33/1M` + `0.15M` output at `$2.75/1M` = `$0.82/mo`).
- **Backend & logging** (all modes, no Free Tier): DynamoDB On-Demand (`$0.625/1M` writes, `$0.125/1M` reads), Lambda (`$0.20/1M` req + `$0.00001667/GB-s`), S3 API calls, KMS API calls (`$0.03/10k`), Route 53 queries (`$0.40/1M`), and CloudWatch Logs ingestion (`$0.50/GB`, `~100 MB/mo`).

| Component (Zero Free Tier) | `concierge-only` | `web-only` | `both` |
| :--- | ---: | ---: | ---: |
| **Fixed baseline** (table above) | $1.80 | $9.10–$9.40 | $9.20–$9.50 |
| **AWS WAF usage** (`$0.60/1M` requests; +`$0.40/1k` CAPTCHA through Jan 2027) | $0.00 | $0.06–$0.46 | $0.06–$0.46 |
| **Amazon CloudFront** (`100k` HTTPS req `$0.10` + `0.5 GB` egress `$0.04`) | $0.00 | $0.14 | $0.14 |
| **Amazon SES** (`$0.10/1k` inbound + `$0.09/1k` chunks + `$0.10/1k` outbound) | $0.39 | $0.29 | $0.44 |
| **Amazon Bedrock** (`us.amazon.ergo-1.0`: `$1.21`; or `us.amazon.nova-2-lite-v1:0`: `$0.82`; `$0` when idle) | $1.21 | $0.00 | $1.21 |
| **HTTP API, DynamoDB, Lambda, S3, KMS API, DNS queries, CW Logs** | $0.16 | $0.24 | $0.28 |
| **Estimated monthly total (Zero Free Tier, Ergo 1.0)** | **~$3.56 / mo** | **~$9.83–$10.53 / mo** | **~$11.33–$12.03 / mo** |
| **Estimated monthly total (Zero Free Tier, Nova 2 Lite)** | **~$3.17 / mo** | **~$9.83–$10.53 / mo** | **~$10.94–$11.64 / mo** |

*(Add `$0.40/month` for `WebPushVapidSeed` in Secrets Manager if `webPush: true` is enabled in `web-only` or `both` mode.)*

## Hard LLM cost ceilings (concierge modes)

Concierge token budgets (`maxTokensPerUserPerDay: 15000`, `globalMaxTokensPerDay: 300000`) and request caps (`cooldownSeconds: 30`, `maxRequestsPerHour: 15`, `maxRequestsPerDay: 50`, `globalMaxRequestsPerDay: 1000`) are enforced atomically in DynamoDB `EphemeralAuth` and Strands `InvokeLimits`. Even if every single daily global token budget (`300,000` tokens/day = `9M` tokens/month) were 100% saturated, Bedrock spend is mathematically bounded, and excess requests automatically degrade to **`$0` deterministic plain-text summaries** and **`$0` non-LLM rate-limit reminders**.

## Track actual spend

Add a project cost-allocation tag, activate it in AWS Billing, and set an AWS Budgets alert (`$5/month` for `concierge-only` or `$15/month` for `web-only` / `both`). Budget alerts are notifications, not hard spending caps.
