> **Series:** AWS Zero-PII Alias Inbox — **Part 3 of 3** (Deterministic Email Pull) · [Part 1: Alias inbox architecture](https://builder.aws.com/content/3NbdRyXs427ycP4y83VCy8gIHRn/part-1-building-a-closed-loop-zero-pii-alias-inbox-on-amazon-ses-and-aws-serverless) · [Part 2: AI email concierge](https://builder.aws.com/content/3NbeMiR217mH5T3xqGS5NgfcIDL/part-2-hands-on-with-amazon-ergo-10-building-a-zero-pii-ai-email-concierge-on-amazon-ses-and-strands-agents)

A student opens a cloud lab and enters the alias assigned to that lab. The service sends a sign-in code to the alias, not to the student's school address. Now the student needs that code. A second website can solve this, and so can an AI email concierge, but neither is necessary: the student already has a school inbox.

Send a message to the deployment's configured non-guessable pull address (**`pull-<12hex>@<mailDomain>`**, auto-generated as a 48-bit cryptographic random local part by quick setup unless explicitly overridden—with zero constant defaults or fallbacks) from the approved school address. No command or special subject is needed; the system never stages or reads the message body. The reply lists active classroom aliases and recent verification codes or approved links. If the student never asks, the service's verification mail never reaches their school inbox. That is the difference between **on-demand retrieval** and forwarding.

## One domain, three mail routes

Because `webPortal`, `emailPull`, and `emailConcierge` are **three independent boolean flags**, a single mail domain can serve any combination of student interfaces on top of the shared KMS and DynamoDB alias core. When `emailPull` and `emailConcierge` are enabled together, Amazon SES handles three distinct kinds of mail on the same domain: verification mail from classroom services, deterministic pull requests from students, and natural-language questions for the AI concierge. Students don't need two accounts, and staff don't need to import the roster twice.

**Insert image 1 here using the Builder Center editor.**

### Exact Amazon SES Receipt Rule evaluation order

AWS CDK deploys an explicit, ordered **Amazon SES Receipt Rule Set** (`student-mailbox` by default) where every rule enforces **`tlsPolicy: "Require"`** and **`scanEnabled: true`** (spam and virus scanning), and every Lambda invoke permission is locked with `sourceAccount` and exact receipt-rule `sourceArn`:

1. **Rule #1 — `student-mailbox-inbound` (`recipients: [<mailDomain>]`, Always On):** Evaluates first across the whole domain. SES invokes `MailAdmission` synchronously (`RequestResponse`) **before** the S3 staging action runs. If the recipient is not an active (or grace-window rotating) per-system alias—including mail addressed to `PullAddress` or `ConciergeAddress`—`MailAdmission` returns **`STOP_RULE`**. Stopping the rule skips S3 staging and `MailProcessor` completely while letting SES continue to the next receipt rule.
2. **Rule #2 — `student-mailbox-pull` (`after: student-mailbox-inbound`, `recipients: [PullAddress]`, `emailPull: true`):** Matches only the exact configured `PullAddress` (`<pullLocalPart>@<mailDomain>`) and executes a single synchronous **`RequestResponse`** Lambda action (`EmailPull`). There is **no S3 action**, **no MIME body parsing**, and **no Amazon Bedrock call**. `EmailPull` always returns `STOP_RULE_SET` so no downstream rule ever touches a pull request.
3. **Rule #3 — `student-mailbox-concierge` (`after: student-mailbox-pull` when pull is on, else `after: student-mailbox-inbound`; `recipients: [ConciergeAddress]`, `emailConcierge: true`):** Matches only the distinct configured `ConciergeAddress` (`<conciergeLocalPart>@<mailDomain>`) and runs its own isolated pipeline: `ConciergeAdmission` (`RequestResponse`, returning `STOP_RULE` on reject) → `RawStaging` S3 (`mail/` prefix) → `ConciergeProcessor` (`Event`, Strands Agents SDK + Amazon Bedrock + pinned Guardrail).

### Why randomizing `pullLocalPart` (and service endpoints) is safer

Quick setup (`npm run deploy:mailbox -- example.edu --pull`, `--concierge`, `--web` in any combination) automatically generates fresh **48-bit cryptographic random endpoints** (`pull-<12hex>`, `ask-<12hex>`, `web-<12hex>.<zoneName>`) for any enabled interface not explicitly named via `--pull-local-part`, `--concierge-local-part`, or `--web-subdomain`. CDK enforces non-guessable 6–32 character local parts with **zero default constants** (rejecting predictable names like `myinbox`, `helper`, `inbox`, `mailbox`, `portal`, `admin`, `support`, or `verify`, and rejecting duplicate `pullLocalPart` and `conciergeLocalPart` values), while Lambda handlers fail closed if their address env vars are unset.

- **Private SES receipt rules eliminate guessable targets:** Unlike public HTTPS certificates logged in global Certificate Transparency (CT) logs, **Amazon SES receipt rules stay private inside AWS**—they never appear in public DNS or CT logs. Removing constant defaults like `myinbox@` prevents attackers and scanners from guessing your retrieval address to hammer `EmailPull` or probe your domain, and neither `pullLocalPart` nor `conciergeLocalPart` is ever exposed in the web portal or unauthenticated `GET /api/config` (which returns booleans only).
- **Layered with DMARC `PASS`, pre-KMS circuit breaker, and one-command rotation:** Randomization pairs with strict DMARC `PASS` + `Return-Path === From` verification and the pre-KMS 60/min fleet circuit breaker (`RATE#PULL#MIN#*`). If a pull address is ever leaked, one command rotates it in `≈1 minute` without touching student accounts, aliases, passkeys, DynamoDB state, or KMS keys—CloudFormation updates the SES receipt rules, IAM `ses:FromAddress` conditions, and Lambda environment variables atomically:

```bash
npm run randomize-endpoints -- mailbox.config.json --pull
npx cdk deploy StudentMailbox -c config=mailbox.config.json
```

- **Honest security boundary for `webDomain` randomization:** When `webPortal: true` is also enabled, auto-randomizing `webDomain` (`web-<12hex>.<zoneName>`) is defense-in-depth: it eliminates predictable `mailbox.`/`portal.` targets and stops DNS guessing (Route 53 disables `AXFR`, so 48-bit random labels cannot be zone-transferred or brute-forced over DNS). Unlike private SES receipt rules, however, public ACM certificates still appear in global CT logs (`crt.sh`), and rotating `webDomain` via `npm run randomize-endpoints -- mailbox.config.json --web` changes the WebAuthn `rpID` (requiring students to re-enroll passkeys). Real web defense therefore still rests on AWS WAF, Secrets Manager origin proof, passkey/OTP authentication, and boolean-only `/api/config`.

### Least-privilege IAM boundaries for `EmailPull`

Isolation between the three mail routes is enforced at the IAM policy layer, not just in application code:

- **Zero S3 and zero Bedrock permissions:** The `EmailPull` execution role has no `s3:*` actions on `RawStaging` and no `bedrock:*` permissions. Even if the handler had a bug, it cannot read raw staged MIME objects or invoke a foundation model.
- **Scoped `dynamodb:LeadingKeys` (with `Null: false`):** Every DynamoDB grant uses `ForAllValues:StringLike` on `dynamodb:LeadingKeys` paired with `Null: { "dynamodb:LeadingKeys": "false" }`:
  - `Accounts` table: `GetItem` and `ConditionCheckItem` strictly on `WL#*` and `ACCOUNT#*`, plus `UpdateItem` strictly on `ACCOUNT#*` (for one-time `pending -> active` activation). Zero access to `ALIAS#*`.
  - `EphemeralAuth` table: `PutItem` strictly on `RATE#PULL#*` and `PULL#*`, plus `UpdateItem` strictly on `RATE#PULL#MIN#*`.
  - `ShortLivedMessages` table: read-only `dynamodb:Query`, using a strict `ProjectionExpression` (`system, recipient, label, code, link, expiresAt`) with `ConsistentRead: true`—never querying subjects or bodies.
- **KMS HMAC-only:** `kms:GenerateMac` on the single non-exportable HMAC-256 key (`WL#v1#<hmac>` lookup in Lambda RAM).
- **Locked outbound SES (`ses:SendEmail`):** Scoped to the mail domain identity ARN and `SendingConfigurationSet` ARN, with IAM conditions locking **`ses:FromAddress`** (`StringEquals`) to the exact configured `PullAddress` and locking **`ses:Recipients`** (`ForAllValues:StringLike` + `Null: false`) strictly to `*@<schoolDomain>` across `schoolDomains`.

**What changes when `emailPull` runs without `webPortal` or `emailConcierge`?** The diagram loses the concierge and Bedrock branch (and CDK omits CloudFront, WAF, the student HTTP API, Secrets Manager origin proof, AppSync Events, and Web Push). The alias pipeline still stages incoming service mail briefly in `RawStaging` S3 to extract codes and approved links, then sets `PULL_VERIFICATION_ONLY=true` so `MailProcessor` stops persisting subjects or bodies into new `ShortLivedMessages` records. Whenever `webPortal` or `emailConcierge` is also enabled, bounded service-message text is kept for those interfaces while `EmailPull` still projects only the extracted verification fields.

## From roster import to the first sign-in

Staff import the school roster through the IAM-protected `StaffApi`. Each student gets a separate, random five-word alias for each approved service. Staff retain control of the original roster; DynamoDB stores an AWS KMS HMAC-256 lookup (`WL#v1#<hmac>`) of the normalized school address, not the raw address. When a `pending` student sends their first valid pull request, `EmailPull` activates the account atomically. A student who hasn't activated yet simply emails `PullAddress` to receive their assigned aliases.

**Insert image 2 here using the Builder Center editor.**

### Admission, pre-KMS circuit breaker & atomic DynamoDB transaction

The key security decision is **where the reply goes**—and ensuring an unauthenticated internet flood cannot amplify AWS KMS calls or redirect replies:

1. **Strict metadata admission (fail-closed):** `EmailPull` fails closed if `PULL_ADDRESS` is unset. It requires an exact single SES record, SES **`dmarcVerdict = PASS`**, **`spfVerdict = PASS`**, **`spamVerdict = PASS`**, **`virusVerdict = PASS`**, and **`dkimVerdict != FAIL`**. The normalized envelope sender (`Return-Path`) must exactly match the single normalized `From` header inside an approved `schoolDomains` domain, the receipt timestamp must be fresh (`-120s` to `+30s`), and automated, bulk, or list headers are rejected. **`Reply-To` is ignored completely.** These checks verify the authenticated mail path, not who is physically at the keyboard; the school must still protect access to that mailbox.
2. **Pre-KMS 60/min fleet circuit breaker (`RATE#PULL#MIN#<minute>`):** *Before* calling KMS `GenerateMac`, `EmailPull` runs an atomic conditional DynamoDB `UpdateItem` on `RATE#PULL#MIN#<minute>` (`ADD requests :one` guarded by `attribute_not_exists(requests) OR requests < 60`, expiring after 2 minutes). Under a flood wave, excess requests short-circuit cleanly without triggering KMS API amplification.
3. **RAM-only lookup & 4-item atomic `TransactWriteItems`:** After hashing the verified sender in RAM (`WL#v1#<hmac>`) and verifying the enabled roster entry and non-disabled, non-suppressed `ACCOUNT#<id>`, `EmailPull` executes a single atomic DynamoDB **`TransactWriteItems`** call:
   - **`ConditionCheck` on `WL#v1#<hmac>`:** Confirms `enabled = true` and `id = account.id`.
   - **Conditional `Update` (or `ConditionCheck`) on `ACCOUNT#<id>`:** If the account is `pending`, atomically transitions `status` from `pending -> active` (`otpOnly = true`) guarded by `#status = :status`, matching `epoch`, and `mailSuppressed != true`. If already `active`, runs the same `ConditionCheck`.
   - **`Put` on `RATE#PULL#<id>`:** Atomically reserves **one reply attempt per account per minute** (`attribute_not_exists(pk) OR expiresAt <= :now`, 60-second cooldown).
   - **`Put` on `PULL#<sha256(messageId)>`:** Deduplicates repeat SES deliveries of the same `messageId` (`attribute_not_exists(pk)`).
4. **Consistent read, pre-send recheck & loop-guarded SESv2 reply:** `EmailPull` queries `ShortLivedMessages` (`ConsistentRead: true`, up to 10 unexpired codes or approved links matching active or grace-window rotating aliases), re-reads `ACCOUNT#<id>` to confirm the account wasn't revoked or suppressed mid-flight (`status = active`, unchanged `epoch`, `!mailSuppressed`), and sends a plain-text reply via Amazon SESv2 (`maxAttempts: 1`, 4-second abort timeout) strictly to the verified `From` address. Every reply attaches **`SendingConfigurationSet`** (enabling `BOUNCES_AND_COMPLAINTS` suppression and TLS-only SNS → `FeedbackProcessor` → `mailSuppressed = true` feedback) and sets three loop-prevention headers:
   - `Auto-Submitted: auto-replied`
   - `Precedence: auto_reply`
   - `X-Auto-Response-Suppress: All`

A failed send after the transaction can consume the 1-minute slot; wait a minute and send a new request. An empty reply simply means the service hasn't delivered a verification message yet or the previous one crossed the 15-minute cutoff.

## What expires, and what doesn't

**Insert image 3 here using the Builder Center editor.**

There are three separate controls: the outside service decides whether a credential still works, the app controls the 15-minute retrieval cutoff, and the school controls retention of delivered replies. An expired app record does not revoke the service's credential or erase a reply already delivered to the school mailbox. If policy requires that no additional mail copy of a verification code can ever exist, enable `webPortal: true` for passkey-based web viewing instead. Likewise, don't mistake a keyed roster hash for anonymity: it is pseudonymous, and SES still processes the real address and may retain suppression records.

## What you save, and what you still have to defend

### AWS service-by-service Zero-Free-Tier fixed baseline (`us-east-1`)

Assuming **ZERO AWS Free Tier** (one billed Route 53 public hosted zone, WAF enabled and Web Push off when `webPortal: true`), the shared alias core costs **`$1.80/mo` fixed**, and enabling **`emailPull: true` adds `$0.00/mo` in fixed cost**:

| AWS Resource (Zero Free Tier, `us-east-1`) | Shared Core | + `emailPull` | + `emailConcierge` | + `webPortal` |
| - | - | - | - | - |
| **AWS KMS** (1 HMAC-256 key) | $1.00/mo | — | — | — |
| **Amazon Route 53** (1 public hosted zone) | $0.50/mo | — | — | — |
| **Amazon CloudWatch** (standard alarms at $0.10 each) | $0.30/mo | — | +$0.10/mo | — |
| **AWS Secrets Manager** (web origin-proof secret) | — | — | — | +$0.40/mo |
| **AWS WAF** (1 ACL + 4 rules through Jan 2027 / 1 protected distribution from Feb 2027) | — | — | — | +$9.00 / ≈+$7.30/mo |
| **Fixed baseline subtotal** | **$1.80/mo** | **+$0.00/mo** | **+$0.10/mo** | **+$9.40 / ≈+$7.70/mo** |

### Composable interface combinations & security trade-offs

Add the `$1.80/mo` shared core plus whichever independent flags (`webPortal`, `emailPull`, `emailConcierge`) you turn on:

| Enabled interface(s) | What students use | Fixed monthly baseline | Security trade-off |
| - | - | - | - |
| **`emailPull`** *(core + pull)* | Configured `PullAddress` for aliases, codes, and links | **$1.80/mo** | Narrowest student-facing surface: metadata-only SES rule, zero S3/Bedrock, no student HTTP endpoint. Defend SES admission and school mailbox access; delivered replies can persist. |
| **`emailConcierge`** *(with or without `emailPull`)* | `ConciergeAddress` for questions (+ optional `PullAddress`) | **$1.90/mo** | Adds temporary raw-request S3 staging and model/tool risk. Closure-bound tools, rate/token limits, and the pinned Bedrock Guardrail reduce risk but don't make model output trustworthy. |
| **`webPortal`** *(with or without `emailPull`)* | Browser inbox with passkey sign-in (+ optional `PullAddress`) | **$11.20/mo through Jan 2027; ≈$9.50/mo from Feb 2027** | No retrieval reply in school mail unless `emailPull` is also on. Defend a public student HTTP endpoint, browser sessions, and optional email-code sign-in. |
| **`webPortal` + `emailConcierge`** *(with or without `emailPull`)* | Web portal + AI concierge (+ optional `PullAddress`) | **$11.30/mo through Jan 2027; ≈$9.60/mo from Feb 2027** | Combines public web portal with AI concierge on shared aliases and accounts. |

Because `webPortal`, `emailPull`, and `emailConcierge` are **independent boolean toggles**, you can enable any combination of one, two, or all three—including `webPortal + emailPull` without Bedrock. These are fixed `us-east-1` estimates, not bills or spending caps. For a sense of variable scale, 500 successful pulls add about **$0.15 in SES charges alone** at the example à-la-carte rates, assuming one billed inbound chunk and one reply per pull. Service verification mail, backend usage, storage, and optional Bedrock calls are separate. See the [cost guide](https://github.com/wongcyrus/aws-zero-pii-alias-inbox/blob/main/docs/costs.md) for the exact composable breakdown.

Turning off `webPortal` removes the student web entry point, CloudFront distribution, Secrets Manager origin proof, and WAF. It does not make SMTP private or remove the IAM-protected staff API. Start with `emailPull: true` alone if students only need aliases and codes; add `emailConcierge: true` if they need help navigating aliases, or enable `webPortal: true` when passkeys and avoiding extra mail copies matter more than omitting the web stack.

## Pilot it with one class before switching everyone

1. **Review the change.** Use the [migration instructions](https://github.com/wongcyrus/aws-zero-pii-alias-inbox/blob/main/README.md#deterministic-email-pull-emailpull-true) to review the CDK diff and active SES receipt rule set (`student-mailbox-inbound` → `student-mailbox-pull` → optional `student-mailbox-concierge`). Check that accounts and aliases are retained and confirm that disabling `webPortal` (removing the student website and push registrations) is intentional.
2. **Prove the positive path.** From an approved school mailbox, send a first pull request to `PullAddress`, confirm account activation (`pending -> active`), use the returned alias at an approved service, and verify that the service message alone triggers no reply. After the 1-minute cooldown, pull again and check that the expected code or link arrives only in the approved school inbox.
3. **Prove the boundaries.** Use a fresh message to check that an expired code (past the 15-minute cutoff) is no longer returned. Confirm that an unrostered sender gets no reply and that an alternate `Reply-To` header cannot redirect delivery. When `emailConcierge: true` is also enabled, send a separate in-scope question to `ConciergeAddress` and verify that both addresses work independently without crossing pipelines.

Test from each school's actual mail gateway. Some gateways rewrite the envelope sender or yield a DMARC verdict that the stricter `EmailPull` admission rule rejects, even when `ConciergeAdmission` accepts it. See the [retrieval architecture](https://github.com/wongcyrus/aws-zero-pii-alias-inbox/blob/main/docs/architecture.md#deterministic-email-retrieval) for the full admission and storage details.

---

## References & Source Code

- **Source Code (Open Source):** [github.com/wongcyrus/aws-zero-pii-alias-inbox](https://github.com/wongcyrus/aws-zero-pii-alias-inbox)
- **Part 1 of this series:** [Building a Closed-Loop Zero-PII Alias Inbox on Amazon SES and AWS Serverless](https://builder.aws.com/content/3NbdRyXs427ycP4y83VCy8gIHRn/part-1-building-a-closed-loop-zero-pii-alias-inbox-on-amazon-ses-and-aws-serverless)
- **Part 2 of this series:** [Hands-On with Amazon Ergo 1.0 — Building a Zero-PII AI Email Concierge on Amazon SES and Strands Agents](https://builder.aws.com/content/3NbeMiR217mH5T3xqGS5NgfcIDL/part-2-hands-on-with-amazon-ergo-10-building-a-zero-pii-ai-email-concierge-on-amazon-ses-and-strands-agents)
- **Cost & Security Trade-Off Guide:** [docs/costs.md on GitHub](https://github.com/wongcyrus/aws-zero-pii-alias-inbox/blob/main/docs/costs.md)
- **Retrieval Architecture:** [docs/architecture.md on GitHub](https://github.com/wongcyrus/aws-zero-pii-alias-inbox/blob/main/docs/architecture.md#deterministic-email-retrieval)
