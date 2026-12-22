> **Series:** AWS Zero-PII Alias Inbox — **Part 3 of 3** (Email-Only Retrieval) · [Part 1: Alias inbox architecture](https://builder.aws.com/content/3NbdRyXs427ycP4y83VCy8gIHRn/part-1-building-a-closed-loop-zero-pii-alias-inbox-on-amazon-ses-and-aws-serverless) · [Part 2: AI email concierge](https://builder.aws.com/content/3NbeMiR217mH5T3xqGS5NgfcIDL/part-2-hands-on-with-amazon-ergo-10-building-a-zero-pii-ai-email-concierge-on-amazon-ses-and-strands-agents)

A student opens a cloud lab and enters the alias assigned to that lab. The service sends a sign-in code to the alias, not to the student's school address. Now the student needs that code. A second website can solve this, and so can a chatbot, but neither is necessary: the student already has a school inbox.

Send a message to the deployment's configured non-guessable pull address (**`<pullLocalPart>@<mailDomain>`**, required with zero guessable default like `myinbox@`) from the approved school address. No command or special subject is needed; the system doesn't read the body. The reply lists classroom aliases and recent verification codes or approved links. If the student never asks, the service's verification mail doesn't reach their school inbox. That is the difference between **on-demand retrieval** and forwarding.

## One domain, three mail routes

When both `emailPull` and `emailConcierge` are enabled, SES receives three kinds of mail on the same domain: verification mail from a classroom service, a retrieval request from a student, or a question for the AI concierge. The recipient tells SES which handler to invoke. Students don't need two accounts, and staff don't need to import the roster twice.

**Insert image 1 here using the Builder Center editor.**

The alias rule matches the domain and is evaluated first. Its admission handler stops that rule before staging if the recipient isn't an eligible alias. That lets the exact-address pull (`PullAddress`) and concierge (`ConciergeAddress`) rules handle their own traffic without passing those messages to the alias processor. Both local parts must be explicitly configured as non-guessable 6–32 character strings (no default fallbacks, and rotatable anytime via `mailbox.config.json` + `cdk deploy`). Email pull has no S3 action and no Bedrock permission. The concierge does need temporary request storage to read the question. The two paths share the roster, aliases, and verification messages, not an execution pipeline.

**What changes when `emailPull` runs without `webPortal` or `emailConcierge`?** The diagram loses the concierge and Bedrock branch. The alias pipeline still needs temporary S3 staging to extract codes and approved links from service mail, but it no longer puts subjects or bodies into new message records. Whenever `webPortal` or `emailConcierge` is also enabled, bounded service-message text is kept for those interfaces while `EmailPull` still reads only the extracted verification fields.

## From roster import to the first sign-in

Staff import the school roster through the IAM-protected staff API. Each student gets a separate, random alias for each approved service. Staff retain control of the original roster; DynamoDB stores a keyed lookup of the normalized school address, not the raw address. When a pending student sends their first valid pull request, the handler activates the account. A student who hasn't activated yet should start by emailing `PullAddress` to get their assigned aliases.

**Insert image 2 here using the Builder Center editor.**

The key security decision is **where the reply goes**. The pull handler ignores `Reply-To`. It requires the normalized envelope sender and `From` address to match, an exact approved school domain, SES DMARC, SPF, spam, and virus `PASS`, and no DKIM `FAIL`. These checks confirm the mail path, not who is physically at the keyboard; the school must secure access to that mailbox. Before calling KMS, an atomic 60/min fleet circuit breaker (`RATE#PULL#MIN#*`) stops flood amplification. The handler also rejects automated and bulk mail, checks the enabled roster entry, and skips revoked or suppressed accounts.

Before querying messages, a DynamoDB transaction reserves **one reply attempt per account per minute** and deduplicates repeat processing of the same SES delivery. The reply includes active aliases and up to ten eligible verification messages. A failed send can consume the slot; wait a minute and send a new request. An empty reply can simply mean the service hasn't delivered a message yet or the previous one expired.

## What expires, and what doesn't

**Insert image 3 here using the Builder Center editor.**

There are three separate controls: the outside service decides whether a credential still works, the app controls retrieval, and the school controls retention of delivered replies. An expired app record does not revoke the service's credential or erase a reply. If no additional mail copy can be created, choose passkey-based web viewing. Likewise, don't mistake a keyed roster hash for anonymity: it is pseudonymous, and SES still processes the real address and may retain suppression records.

## What you save, and what you still have to defend

| Enabled interface(s) | What students use | Fixed monthly baseline | Security trade-off |
| - | - | - | - |
| **`emailPull`** *(core + pull)* | Configured `PullAddress` for aliases, codes, and links | **$1.80** | No student HTTP endpoint or model. Defend SES admission and school mailbox access; delivered replies can persist. |
| **`emailConcierge`** *(with or without `emailPull`)* | `ConciergeAddress` for questions (+ optional `PullAddress`) | **$1.90** | Adds temporary raw-request staging and model/tool risk. Account-scoped tools, rate limits, and the default guardrail reduce risk but don't make model output trustworthy. |
| **`webPortal`** *(with or without `emailPull`)* | Browser inbox with passkey sign-in (+ optional `PullAddress`) | **$11.20 through Jan 2027; ≈$9.50 from Feb 2027** | No retrieval reply in school mail unless `emailPull` is also on. Defend a public student HTTP endpoint, browser sessions, and optional email-code sign-in. |
| **`webPortal` + `emailConcierge`** *(with or without `emailPull`)* | Web portal + AI concierge (+ optional `PullAddress`) | **$11.30 through Jan 2027; ≈$9.60 from Feb 2027** | Combines public web portal with AI concierge on shared aliases and accounts. |

Because `webPortal`, `emailPull`, and `emailConcierge` are **independent boolean toggles**, you can enable any combination of one, two, or all three—including `webPortal + emailPull` without Bedrock. These are fixed `us-east-1` estimates, not bills: one billed hosted zone, no Free Tier, and WAF enabled and Web Push off when `webPortal: true`. For a sense of scale, 500 successful pulls add about **$0.15 in SES charges alone** at the example à-la-carte rates, assuming one billed inbound chunk and one reply per pull. Service verification mail, backend usage, storage, and optional Bedrock calls are separate. See the [cost guide](https://github.com/wongcyrus/aws-zero-pii-alias-inbox/blob/main/docs/costs.md) for the exact composable breakdown.

Turning off `webPortal` removes the student web entry point and its WAF. It does not make SMTP private or remove the IAM-protected staff API. Start with `emailPull: true` alone if students only need aliases and codes; add `emailConcierge: true` if they need help navigating aliases, or enable `webPortal: true` when passkeys and avoiding extra mail copies matter more than omitting the web stack.

## Pilot it with one class before switching everyone

1. **Review the change.** Use the [migration instructions](https://github.com/wongcyrus/aws-zero-pii-alias-inbox/blob/main/README.md#deterministic-email-pull-emailpull-true) to review the CDK diff and active SES rule set. Check that accounts and aliases are retained and confirm that disabling `webPortal` (removing the student website and push registrations) is intentional.
2. **Prove the positive path.** From an approved school mailbox, send a first pull request, use the returned alias at an approved service, and verify that the service message alone sends no reply. After the cooldown, pull again and check that the expected code or link arrives only in the approved school inbox.
3. **Prove the boundaries.** Use a fresh message to check that an expired code is no longer returned. Confirm that an unrostered sender gets no reply and that an alternate `Reply-To` can't redirect delivery. When `emailConcierge: true` is also enabled, send a separate in-scope question to `ConciergeAddress` and verify that both addresses work independently.

Test from each school's actual mail gateway. Some gateways rewrite the envelope sender or yield a verdict that the stricter email-pull route won't accept, even when the concierge works. See the [retrieval architecture](https://github.com/wongcyrus/aws-zero-pii-alias-inbox/blob/main/docs/architecture.md#deterministic-email-retrieval) for the admission and storage details.

---

## References & Source Code

- **Source Code (Open Source):** [github.com/wongcyrus/aws-zero-pii-alias-inbox](https://github.com/wongcyrus/aws-zero-pii-alias-inbox)
- **Part 1 of this series:** [Building a Closed-Loop Zero-PII Alias Inbox on Amazon SES and AWS Serverless](https://builder.aws.com/content/3NbdRyXs427ycP4y83VCy8gIHRn/part-1-building-a-closed-loop-zero-pii-alias-inbox-on-amazon-ses-and-aws-serverless)
- **Part 2 of this series:** [Hands-On with Amazon Ergo 1.0 — Building a Zero-PII AI Email Concierge on Amazon SES and Strands Agents](https://builder.aws.com/content/3NbeMiR217mH5T3xqGS5NgfcIDL/part-2-hands-on-with-amazon-ergo-10-building-a-zero-pii-ai-email-concierge-on-amazon-ses-and-strands-agents)
- **Cost & Security Trade-Off Guide:** [docs/costs.md on GitHub](https://github.com/wongcyrus/aws-zero-pii-alias-inbox/blob/main/docs/costs.md)
- **Retrieval Architecture:** [docs/architecture.md on GitHub](https://github.com/wongcyrus/aws-zero-pii-alias-inbox/blob/main/docs/architecture.md#deterministic-email-retrieval)
