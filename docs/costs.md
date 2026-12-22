# AWS cost and security by deployment mode

Illustrative `us-east-1` pay-as-you-go estimates, in USD, without Free Tier or credits. These are fixed baseline estimates, not actual bills or spending caps. Usage, storage, backups, logs, taxes, domain registration, and optional features are excluded from the baseline.

## Compare the three main choices

| Mode | Fixed baseline per month | Usage that changes the bill | Main security trade-off |
| --- | ---: | --- | --- |
| `pull-only` | **$1.80** | SES requests and replies, plus Lambda, KMS and DynamoDB. No model or student WAF charges. | Narrowest student-facing surface: metadata-only requests and no student HTTP API or model. The school mailbox is the trust boundary; replies can remain there. |
| `email-only` | **$1.90** | The same mail path, plus SES and Bedrock usage when students email the separate AI helper. No student WAF charges. | Email pull (`<pullLocalPart>@`) stays deterministic and bypasses Bedrock. The helper (`<conciergeLocalPart>@`) separately stages raw requests briefly and adds model, tool, and prompt-injection risk. |
| `web-only` | **$11.20 through Jan 2027; ~$9.50 from Feb 2027** | CloudFront, API Gateway, WAF requests, and optional AppSync and Web Push usage. No model charges. | Passkeys and session-gated viewing avoid copying retrieved codes into the school inbox. The public student HTTP surface adds sessions, browser code, and optional email-code abuse to defend. |

The web estimates assume `captchaProtection: true` and Web Push off. `concierge-only` (AI helper without email pull) has the same fixed baseline as `email-only`. `both` (web plus AI helper) and `all` (web, email pull, and AI helper) have the same fixed baseline: **$11.30** through Jan 2027 and **~$9.60** from Feb 2027 under the same assumptions. Email pull adds usage charges, not another fixed resource in this estimate.

## How the fixed baseline is calculated

| Resource | `pull-only` | `email-only` | `web-only` |
| --- | ---: | ---: | ---: |
| [AWS KMS](https://aws.amazon.com/kms/pricing/): one HMAC key | $1.00 | $1.00 | $1.00 |
| [Route 53](https://aws.amazon.com/route53/pricing/): one public hosted zone | $0.50 | $0.50 | $0.50 |
| [CloudWatch](https://aws.amazon.com/cloudwatch/pricing/): standard alarms at $0.10 each | $0.30 | $0.40 | $0.30 |
| [Secrets Manager](https://aws.amazon.com/secrets-manager/pricing/): web origin proof | — | — | $0.40 |
| [AWS WAF](https://aws.amazon.com/waf/pricing/): one ACL and four rules through Jan 2027; one protected distribution from Feb 2027 | — | — | $9.00 / ~$7.30 |

The shared alarms cover mail processing, cleanup, and SES feedback. The AI helper adds one. Reusing an existing hosted zone removes its incremental fixed cost. Web Push adds a separate VAPID secret and usage. Starting February 1, 2027, WAF uses a protected-resource hourly rate instead of ACL/rule fees; the estimate assumes 730 hours. WAF request charges still apply to the protected web distribution.

## Example: 500 retrievals and optional AI requests

- **Email pull (`PullAddress`):** 500 incoming requests and 500 replies add **about $0.15 in SES charges alone** using [SES à-la-carte rates](https://aws.amazon.com/ses/pricing/) and assuming one billed inbound chunk per request. Verification messages arriving at aliases and backend work are separate. Check the account's SES plan before using this rate.
- **AI helper (`ConciergeAddress`):** Price the model separately with [Bedrock pricing](https://aws.amazon.com/bedrock/pricing/): `(input tokens × input rate) + (output tokens × output rate)`, using matching units. Count all tool turns and fallback calls, plus guardrail use and SES delivery. For example, 500 requests averaging 1,450 input and 320 output tokens consume 725,000 input and 160,000 output tokens before any extra retries or fallbacks. Email pull uses none of those tokens.
- **Web:** At 100,000 inspected requests and 1,000 CAPTCHA attempts, WAF usage adds **$0.46** under pricing through January 2027 or **$0.06** under the February 2027 base-request pricing, before CloudFront, API Gateway, or optional features.

All modes retain the IAM-protected staff API, shared alias data, and inbound SES processing. WAF protects web traffic only, not SMTP or the staff API. Email modes eliminate the student HTTP entry point, not the risk of mail abuse or school mailbox compromise. Set AWS Budget alerts based on the deployed mode and traffic; alerts are not hard limits.
