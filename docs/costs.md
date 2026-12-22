# AWS cost and security by enabled interface

Illustrative `us-east-1` pay-as-you-go estimates, in USD, without Free Tier or credits. These are fixed baseline estimates, not actual bills or spending caps. Usage, storage, backups, logs, taxes, domain registration, and optional features are excluded from the baseline.

## Composable fixed costs across the 3 independent interfaces

Every deployment includes the shared alias core (**$1.80/mo** fixed: KMS HMAC key + Route 53 hosted zone + 3 core CloudWatch alarms). From there, `webPortal`, `emailPull`, and `emailConcierge` are **independent boolean flags** that can be enabled in any combination (at least one `true`):

| Interface flag | Incremental fixed cost/mo | Usage that changes the bill | Main security trade-off |
| --- | ---: | --- | --- |
| **Shared core** *(always on)* | **$1.80** | Inbound alias SES receiving, Lambda, KMS, DynamoDB. | Closed-loop alias isolation and IAM-protected staff API remain active in every combination. |
| **`emailPull: true`** | **+$0.00** | SES pull requests and replies, plus Lambda, KMS, and DynamoDB. No model or WAF charges. | Narrowest student-facing surface: metadata-only requests, pre-KMS 60/min flood breaker, and no student HTTP API or model. The school mailbox is the trust boundary; replies can remain there. |
| **`emailConcierge: true`** | **+$0.10** | SES concierge requests/replies plus Amazon Bedrock tokens and Guardrail evaluations. No WAF charges. | Briefly stages raw request mail and adds model, tool, and prompt-injection risk; completely isolated from `emailPull` and `MailProcessor`. |
| **`webPortal: true`** | **+$9.40 through Jan 2027; ≈+$7.70 from Feb 2027** | CloudFront, API Gateway, WAF requests, and optional AppSync Events and Web Push usage. | Passkeys and session-gated viewing avoid copying retrieved codes into the school inbox. The public student HTTP surface adds sessions, browser code, and optional email-code abuse to defend. |

Add the shared core plus whichever flags you turn on (assuming `captchaProtection: true` and Web Push off whenever `webPortal: true`):
- `emailPull` alone: **$1.80/mo**
- `emailConcierge` alone, or `emailPull + emailConcierge`: **$1.90/mo**
- `webPortal` alone, or `webPortal + emailPull`: **$11.20/mo** through Jan 2027 (**≈$9.50/mo** from Feb 2027)
- `webPortal + emailConcierge`, or all three (`webPortal + emailPull + emailConcierge`): **$11.30/mo** through Jan 2027 (**≈$9.60/mo** from Feb 2027)

## How the fixed baseline is calculated

| Resource | Shared core | + `emailPull` | + `emailConcierge` | + `webPortal` |
| --- | ---: | ---: | ---: | ---: |
| [AWS KMS](https://aws.amazon.com/kms/pricing/): one HMAC key | $1.00 | — | — | — |
| [Route 53](https://aws.amazon.com/route53/pricing/): one public hosted zone | $0.50 | — | — | — |
| [CloudWatch](https://aws.amazon.com/cloudwatch/pricing/): standard alarms at $0.10 each | $0.30 | — | $0.10 | — |
| [Secrets Manager](https://aws.amazon.com/secrets-manager/pricing/): web origin proof | — | — | — | $0.40 |
| [AWS WAF](https://aws.amazon.com/waf/pricing/): one ACL and four rules through Jan 2027; one protected distribution from Feb 2027 | — | — | — | $9.00 / ≈$7.30 |

The shared alarms cover mail processing, cleanup, and SES feedback. Enabling `emailConcierge` adds one alarm. Reusing an existing hosted zone removes its incremental fixed cost. Web Push adds a separate VAPID secret and usage. Starting February 1, 2027, WAF uses a protected-resource hourly rate instead of ACL/rule fees; the estimate assumes 730 hours. WAF request charges still apply to the protected web distribution.

## Example: 500 retrievals and optional AI requests

- **Email pull (`PullAddress`):** 500 incoming requests and 500 replies add **about $0.15 in SES charges alone** using [SES à-la-carte rates](https://aws.amazon.com/ses/pricing/) and assuming one billed inbound chunk per request. Verification messages arriving at aliases and backend work are separate. Check the account's SES plan before using this rate.
- **AI concierge (`ConciergeAddress`):** Price the model separately with [Bedrock pricing](https://aws.amazon.com/bedrock/pricing/): `(input tokens × input rate) + (output tokens × output rate)`, using matching units. Count all tool turns and fallback calls, plus guardrail use and SES delivery. For example, 500 requests averaging 1,450 input and 320 output tokens consume 725,000 input and 160,000 output tokens before any extra retries or fallbacks. Email pull uses none of those tokens.
- **Web portal (`webPortal: true`):** At 100,000 inspected requests and 1,000 CAPTCHA attempts, WAF usage adds **$0.46** under pricing through January 2027 or **$0.06** under the February 2027 base-request pricing, before CloudFront, API Gateway, or optional features.

Every combination retains the IAM-protected staff API, shared alias data, and inbound SES processing. WAF protects web traffic only, not SMTP or the staff API. Turning off `webPortal` eliminates the student HTTP entry point, not the risk of mail abuse or school mailbox compromise. Set AWS Budget alerts based on your enabled interfaces and traffic; alerts are not hard limits.
