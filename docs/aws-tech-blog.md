# Building a Closed-Loop Anonymous Email Authentication System and Zero-PII AI Email Concierge with Amazon SES, Strands Agents, and Amazon Ergo 1.0

> This article covers the original architecture and launch estimates. See [Part 3](blog-part3-email-only-inbox.md) for the newer email retrieval modes and the [current cost comparison](costs.md).

![Zero-PII Email Auth & AI Concierge on AWS Cover](images/blog-cover-1200x630.jpg)

*Categories: Amazon Ergo, Amazon Bedrock, Amazon SES, Strands Agents, AWS Serverless, Security, Identity & Compliance, AWS CDK*

Almost every modern application—identity providers like Amazon Cognito, cloud labs, learning portals, and third-party SaaS tools—still relies on an email address for **login, OTP, and forgot-password** flows. Yet today, a user's real email address is sensitive **Personally Identifiable Information (PII)**. Handing out real email addresses directly to every downstream system has become a serious privacy and compliance liability: every third-party app becomes another PII store, a breach in one system exposes real identities, and reusing the same email makes cross-system tracking trivial.

**AWS Zero-PII Alias Inbox** ([GitHub repository](https://github.com/wongcyrus/aws-zero-pii-alias-inbox)) solves this with a **closed-loop anonymous email authentication system** built around one clear idea: **hide real emails in one hardened place, serve only login, OTP, and forgot-password emails, make email rotation effortless when needed—and optionally let users chat with a Zero-PII AI Email Concierge right from their existing inbox without ever logging into a web portal**.

- **Zero PII in downstream systems:** Every connected app (such as an Amazon Cognito User Pool using `EMAIL_OTP`, password reset, and passkeys) never sees a user's real email address—only an admin-assigned, random five-word alias unique to that specific system.
- **Purpose-built for login, OTP, and forgot-password only:** Rather than running a permanent webmail server, the inbox is strictly receive-only, converts approved emails to safe plain text, and automatically deletes every message **15 minutes after receipt**.
- **One place to hide PII (without storing raw PII at rest):** Even inside the gateway itself, Amazon DynamoDB never stores raw institutional email addresses—only an **AWS KMS HMAC-256** digest.
- **Zero-login AI Email Concierge (inspired by the AWS SES + Strands Agents pattern):** Inspired by the AWS Messaging & Targeting blog post [*Answer customer email with Amazon SES and Amazon Bedrock AgentCore*](https://aws.amazon.com/blogs/messaging-and-targeting/answer-customer-email-with-amazon-ses-and-amazon-bedrock-agentcore/), an opt-in conversational email assistant built with the **Strands Agents TypeScript SDK** and **Amazon Bedrock**—supporting 3 selectable `conciergeModelMode` modes: **[Amazon Ergo 1.0](https://aws.amazon.com/products/ergo/)** (`ergo`, default), **Amazon Nova 2 Lite** (`nova2`), or **`nova2-ergo-fallback`** (tries Nova 2 Lite first and automatically escalates to Ergo 1.0 whenever Nova 2 Lite cannot answer or encounters an error)—lets students email a dedicated, non-guessable assistant address (`<conciergeLocalPart>@inbox.example.edu`, required with zero default fallback) from their school inbox to retrieve per-system aliases, rotation status, or recent OTP codes—with zero web login, zero stored email addresses, and strict per-user and fleet-wide rate and token limits.
- **Easy, lockout-free email rotation:** Administrators can rotate a user's alias for any individual system whenever needed using a two-phase dual-active grace window (or immediate emergency cutover), without touching other systems or breaking passkeys.

In this post, we walk through the closed-loop privacy design, the four-plane serverless AWS architecture, the Zero-PII Strands Agents email concierge, admin-managed per-system isolation, two-phase email rotation, portal UX, encrypted offline disaster recovery, three independent composable student interfaces (`webPortal`, `emailPull`, and `emailConcierge`), and the zero-free-tier cost profile (starting at `$1.80/month` fixed baseline).

**Full Demo Video:** Watch the [full end-to-end walkthrough on YouTube](https://youtu.be/9_fbLqJKpEM) covering all three independent student interfaces—deterministic email pull (`emailPull`), the passkey web portal (`webPortal`), and the Zero-PII AI Email Concierge (`emailConcierge`).

---

## Closed-loop anonymous authentication: one place to hide PII

In a conventional multi-app setup, every application stores real user emails in its own database, identity provider, and logs. Auditing, rotating, or revoking access means chasing PII across every system.

With a **closed-loop anonymous email authentication** architecture, PII is collapsed out of every downstream system and isolated behind a single AWS-managed privacy boundary:

| Property | Traditional multi-app email | Closed-loop anonymous alias inbox |
| :--- | :--- | :--- |
| **Downstream app identity (e.g., Cognito, SaaS)** | Real email address (PII replicated in every app) | Random per-system 5-word alias (`amber-river-...`)—zero real PII |
| **Cross-system correlation** | Trivial (same email across all systems) | Impossible—every `(user, system)` pair has an independent alias |
| **Where PII protection lives** | Spread across every app and vendor | **One hardened place** (and DynamoDB stores only KMS HMAC-256 digests) |
| **Inbound mail surface** | Open SMTP mailbox (spam, phishing, permanent archive) | **Closed loop:** DMARC `PASS` + exact approved sender per system + 15-minute plain-text retention |
| **User access options** | Separate logins per system | Passkey web portal **or** zero-login AI Email Concierge from their verified school inbox |
| **Admin mapping & audit** | Shared user directory across systems | System-scoped IAM export (`POST /staff/allowlist-export/{system}`)—operators only see their own system |

### Why not just use one centralized SSO system everywhere?

A natural question is: *why not federate every application through a single SAML/OIDC identity provider?* In reality, centralized SSO is often impossible across a real-world mix of systems:

- **No central IdP access or approval:** Individual teams, instructors, or project owners rarely have administrative access or IT approval to register external or experimental apps in a central institutional IdP (such as Entra ID, Okta, or Shibboleth)—making SSO unavailable even when a tool technically supports it.
- **Third-party systems you don't own:** External SaaS platforms, vendor sandboxes, and educational lab tools often lack SAML/OIDC support altogether or gate it behind enterprise-tier plans.
- **Legacy applications:** Older internal or departmental systems were built around classic email-and-password, OTP, and forgot-password flows and cannot be retrofitted with modern federation without a costly rewrite.
- **Email-layer compatibility with zero downstream changes:** Because **AWS Zero-PII Alias Inbox** operates at the universal email layer, it protects real PII across *any* external or legacy system—without needing central IdP integration, vendor contracts, or application code changes. When a system *does* have its own identity pool (such as Amazon Cognito), feeding it a per-system alias keeps that downstream directory completely PII-free.

### How the closed loop works end to end

![How Closed-Loop Zero-PII Aliases and Two-Phase Rotation Work](images/infographic-closed-loop-rotation.jpg)

1. **Admin provisions per-system aliases:** Staff import a roster for System A (`--system github`) and System B (`--system cloud-lab`). Each real email maps via a KMS HMAC to one internal account with separate random aliases per system.
2. **User retrieves their alias in one place (Web Portal or Email Concierge):** The user either signs into the Alias Inbox portal with a passkey (or email code) to copy their System A alias—or simply emails the deployment's configured AI Email Concierge (`<conciergeLocalPart>@inbox.example.edu`) from their school inbox without logging in at all.
3. **Closed-loop verification delivery:** System A (for instance, Amazon Cognito `EMAIL_OTP` sending from `noreply@inbox.example.edu`) emails the System A alias. Amazon SES verifies TLS, DMARC, spam, and virus verdicts; `MailAdmission` checks that the alias is active and the sender matches System A's exact policy; `MailProcessor` converts the email to safe plain text (using `mailparser` and `html-to-text`) and retains it for 15 minutes before automatic deletion.
4. **Centralized rotation & kill switch:** Rotating PII for System A uses a lockout-free two-phase grace window in one place; revoking a user globally blocks every downstream system's mail, blocks concierge access, and invalidates web sessions in a single write.

---

## Architecture overview

A core design principle of AWS Zero-PII Alias Inbox is **strict separation of entry paths, IAM permissions, and blast radii**. Public web traffic, IAM-authenticated staff operations, inbound verification mail, and the opt-in Zero-PII AI Email Concierge operate across **four isolated serverless planes** deployed with AWS CDK in `us-east-1` (where CloudFront ACM certificates, Amazon SES inbound receiving, and Amazon Bedrock cross-region inference profiles operate together):

![AWS Zero-PII Alias Inbox Serverless Architecture with Zero-PII AI Email Concierge](images/aws-architecture-diagram.jpg)

### 1. Public web & authentication plane
- **Amazon Route 53 & AWS Certificate Manager (ACM):** Terminates TLS 1.2+ on a dedicated, auto-randomized web subdomain (`https://web-<12hex>.example.edu` unless a custom non-guessable `--web-subdomain` is explicitly provided—never a predictable default like `mailbox.` or `portal.`) without modifying the parent domain's existing web or mail records.
- **Amazon CloudFront & AWS WAF:** Serves static web assets from a private **Amazon S3** bucket via Origin Access Control (OAC) with strict response headers (`Content-Security-Policy: default-src 'self'` plus a wildcard in-region AppSync Events host `wss://*.appsync-realtime-api.us-east-1.amazonaws.com` when real-time push is enabled so zero AWS tenant IDs leak before sign-in, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, HSTS). AWS WAF protects the distribution with:
  - Mandatory **CAPTCHA** on `POST /api/email-code/start` and `/captcha.html`
  - Burst **CAPTCHA** (30 requests per 5 minutes per IP) on `POST /api/email/start`
  - An IP-based **rate-limit block** (120 `POST` requests per 5 minutes per IP, plus 300 all-method requests per 5 minutes per IP) across `/api/*`
- **Runtime origin-proof enforcement:** CloudFront attaches a high-entropy `x-mailbox-origin-proof` header to `/api/*` origin requests. The `StudentApi` **AWS Lambda** function retrieves and caches the secret from **AWS Secrets Manager** at runtime and verifies it with constant-time comparison (`crypto.timingSafeEqual`), rejecting direct API Gateway calls that attempt to bypass CloudFront and AWS WAF.
- **Passwordless WebAuthn Passkeys + optional Email Code fallback:** Sessions use `__Host-mailbox` cookies (`Secure; HttpOnly; SameSite=Strict`), strict `Origin` validation, and `application/json` enforcement. One-time email codes use atomic DynamoDB conditional updates to enforce a 5-guess limit and 5-minute lifetime.
- **Boolean-only feature discovery (`GET /api/config`):** Public `GET /api/config` returns only boolean login-UI switches (`emailRecovery`, `schoolEmailOtp`, `captchaProtection`, optional `webPush`, and optional `realtimeEnabled`) and never exposes service email addresses (`pullLocalPart`, `conciergeLocalPart`) or AppSync hostnames before sign-in. Students receive `PullAddress` or `ConciergeAddress` privately from staff or invitation emails.

### 2. Isolated staff administration plane
- **Dedicated `StaffApi` HTTP API Gateway:** Staff allowlist provisioning, invitations, rotations, revocations, and roster exports run on a separate HTTP API with its own throttling pool and **AWS IAM (SigV4)** authorization (`HttpIamAuthorizer`).
- **Zero raw PII in DynamoDB:** `AdminImport` and `AllowlistExport` normalize institutional email addresses and compute a keyed lookup token (`WL#v1#<base64url>`) via **AWS KMS `GenerateMac` (`HMAC_256`)**. The durable `Accounts` table stores only the pseudonymous HMAC, account state, per-system aliases, and WebAuthn public keys.
- **Least-privilege IAM with `dynamodb:LeadingKeys`:** Every Lambda role is scoped to its exact key prefixes (`ForAllValues:StringLike` + `Null: false`). `StudentApi` has zero write or delete access to `ALIAS#*`—only IAM-authenticated `AdminImport` can provision, rotate, or disable aliases.

### 3. Closed-loop alias inbound, 15-minute expiry & payload-free Web Push plane
- **Amazon SES Receiving with pre-staging admission:** The `student-mailbox-inbound` receipt rule requires TLS, enables spam/virus scanning, and invokes `MailAdmission` synchronously (`RequestResponse`) **before** any raw bytes reach S3. Messages failing DMARC (`PASS`), spam (`PASS`), virus (`PASS`), active recipient lookup, or system-sender matching return `STOP_RULE` immediately.
- **Transient S3 staging & safe plain-text display:** Admitted mail (capped at 256 KB) is staged briefly in a private, unversioned S3 bucket, parsed with `mailparser` and `html-to-text` by `MailProcessor` (stripping scripts, remote images, and attachments while handling HTML-only or empty `text/plain` multipart emails cleanly), and **deleted immediately** upon completion. Every authenticated email from an approved sender—whether a 6-digit verification email, an 8-digit Cognito `EMAIL_OTP`, a temporary password, or an account notice—is stored in `ShortLivedMessages` for 15 minutes. Whenever an unambiguous code or allowlisted HTTPS link is detected, the UI surfaces a one-click **Copy code** or **Open verified link** action above the plain-text body.
- **Deterministic cleanup:** The API hides messages immediately at the 15-minute mark while an **Amazon EventBridge** rule triggers `Cleanup` every 5 minutes to purge expired DynamoDB items and any orphaned S3 staging objects (with DynamoDB TTL and S3 lifecycle rules as fallbacks).
- **Real-time inbox push via AWS AppSync Events (zero 5s polling):** Instead of polling `GET /api/inbox` every 5 seconds, `MailProcessor` publishes a payload-free `{"type":"new-mail"}` signal (`IAM`-only `appsync:EventPublish` on `channelNamespace/inbox`) over **AWS AppSync Events** (`$0.00/mo` fixed idle cost, `$0.08/1M` connection-minutes). Public `GET /api/config` exposes only `realtimeEnabled: true` (never AWS AppSync hostnames unauthenticated); after sign-in, authenticated `POST /api/realtime/token` returns the AppSync hostnames alongside a short-lived (15-min), per-account rate-limited subscribe-only token (keeping the `__Host-mailbox` cookie out of WebSocket headers); `RealtimeAuthorizer` verifies the active account and matching `epoch` (read-only on `RT#*` + `ACCOUNT#*`, 60s cache TTL, edge `validationRegex`), and the `inbox` namespace's `onSubscribe` handler locks every browser strictly to `/inbox/<accountId>` (blocking cross-student and wildcard subscriptions).
- **Opt-in, payload-free Web Push:** When enabled, `MailProcessor` enqueues only `{ id, expiresAt }` to an **Amazon SQS** queue. A separate `PushNotifier` Lambda sends an empty-payload VAPID push to allowlisted browser push services—showing a generic *"New mail in your Alias Inbox"* alert without ever leaking codes, senders, or aliases to third-party push relays.
- **Zero-PII SES bounce/complaint feedback & per-domain pacing:** Outbound sends (invites, OTPs, rotation notices, concierge replies) enforce a 10-second per-domain pacing slot on batches and attach a dedicated **SES Configuration Set** (`SendingConfigurationSet`, `BOUNCES_AND_COMPLAINTS` suppression) streaming `BOUNCE` and `COMPLAINT` events via TLS-only **Amazon SNS** to `FeedbackProcessor`. On permanent bounces or complaints, `FeedbackProcessor` hashes the recipient in RAM via KMS HMAC-256, flips `mailSuppressed = true` on the opaque `ACCOUNT#<id>` (with zero access to `ALIAS#*`), and discards the raw payload—stopping future outbound sends and Bedrock calls until an admin runs `--unsuppress`. On the inbound alias path, expired or revoked aliases return `STOP_RULE` (silent drop), avoiding backscatter and protecting SES-to-SES bounce rates.

### 4. Zero-PII AI Email Concierge plane (opt-in)
- **Dedicated SES Receipt Rule (`student-mailbox-concierge`):** Matches only the configured non-guessable assistant address (`<conciergeLocalPart>@inbox.example.edu`, zero default fallback) with TLS required and spam/virus scanning enabled.
- **Stateless Admission Lambda (`ConciergeAdmission`, 18 KB bundle):** Runs synchronously (`RequestResponse`) with **zero IAM data permissions** to enforce SPF verification, envelope alignment, school-domain membership, and RFC 3834 loop protection before a single byte is staged in S3.
- **Isolated Strands Agent Lambda (`ConciergeProcessor`):** Runs asynchronously (`Event`) with the **Strands Agents TypeScript SDK** (`@strands-agents/sdk`) backed by **Amazon Bedrock** in one of three configurable `conciergeModelMode` modes: **`ergo`** *(default, `us.amazon.ergo-1.0`)*, **`nova2`** *(`us.amazon.nova-2-lite-v1:0`)*, or **`nova2-ergo-fallback`** *(tries Nova 2 Lite first and automatically escalates to Ergo 1.0 whenever Nova 2 Lite cannot answer—via `escalate_to_advanced_model`, `modelCannotAnswer()`, `maxTokens`/`limitTurns`, or tool validation error—or fails with a runtime/throttling error)*. Its IAM policy is strictly separated from `MailProcessor`: read-only access to `WL#*`, `ACCOUNT#*`, and `ShortLivedMessages` (plus first-email `pending → active` activation on `ACCOUNT#*`), `RATE#CONCIERGE#*` counters in `EphemeralAuth`, `kms:GenerateMac`, `ses:SendEmail` conditioned on `ses:FromAddress = <conciergeLocalPart>@inbox.example.edu`, and least-privilege `bedrock:InvokeModel` scoped solely to the configured model(s)' cross-region inference profile and underlying foundation model ARNs—never `bedrock:*`.

---

## Zero-PII AI Email Concierge with Strands Agents and Amazon Ergo 1.0

This feature was directly inspired by the AWS Messaging & Targeting blog post [**Answer customer email with Amazon SES and Amazon Bedrock AgentCore**](https://aws.amazon.com/blogs/messaging-and-targeting/answer-customer-email-with-amazon-ses-and-amazon-bedrock-agentcore/), which demonstrates how **Amazon SES** and **Strands Agents** turn email itself into a natural conversational interface for users.

### Adapting the AWS blog pattern for Zero-PII authentication

![Zero-PII AI Email Concierge: 5-Stage Security and Token Budget Flow](images/infographic-ai-concierge-flow.jpg)

While the reference AWS blog focuses on persistent customer-support conversations backed by Amazon Bedrock AgentCore runtime and memory, a privacy-shielded verification inbox has very different constraints: **we must never persist a student's real email address or conversation history**, and we want `$0` idle compute cost. We therefore adapted the pattern to run **Strands Agents SDK inside an ephemeral AWS Lambda** with five defense-in-depth guardrails:

#### 1. Preventing forged emails—even when school domains publish `DMARC p=none`
Many real-world university and enterprise mail domains publish valid SPF records (such as Microsoft 365 or Cisco IronPort gateways) but keep DMARC at `p=none` in monitoring mode, which causes Amazon SES to report `dmarcVerdict = GRAY`. Simply checking `dmarcVerdict === "PASS"` would reject legitimate students, while skipping sender authentication would open the assistant to spoofing.

`ConciergeAdmission` solves this by requiring **all five checks together**:
1. **Verified transport & malware checks:** `spfVerdict === "PASS"`, `dkimVerdict !== "FAIL"`, `spamVerdict === "PASS"`, and `virusVerdict === "PASS"`.
2. **Institutional domain & single-header check:** Rejects RFC 5322 duplicate `From:` header smuggling and validates the single `From:` address against `schoolDomains`.
3. **Strict envelope alignment (`Return-Path === From`):** Proves SPF authenticated the exact sending mailbox, not an attacker's own domain spoofing the `From:` header. Optional enterprise gateway BATV bounce tags (for example `prvs=<tag>=user@staff.example.edu`) are normalized strictly while preserving exact `local@domain` alignment.
4. **Loop & mailing-list rejection:** Drops messages containing `Auto-Submitted` (other than `no`), `Precedence: bulk|junk|list|auto_reply`, `X-Auto-Response-Suppress`, `Resent-From`, `List-Id`, or `List-Unsubscribe`.
5. **Reply strictly to the verified `From` address:** `Reply-To` headers are completely ignored, and outbound replies set `Auto-Submitted: auto-replied`, `Precedence: auto_reply`, `X-Auto-Response-Suppress: All`, plus sanitized `In-Reply-To` and `References` threading headers.

#### 2. True Zero-PII execution (email exists in RAM only)
When `ConciergeProcessor` runs:
- A pre-KMS fleet-wide circuit breaker (`RATE#CONCIERGE#MIN#<minute>`, max 60/min) drops sudden flood waves before KMS or S3 reads occur.
- The verified `fromEmail` is passed to **AWS KMS `GenerateMac`** in memory to derive `WL#v1#<hmac>` → opaque `account.id`. Unknown or disabled accounts are silently ignored (preventing allowlist enumeration).
- If an allowlisted account is still `pending`, the first authenticated school email atomically activates it (`pending → active`, setting `otpOnly: true` so the student can still add a passkey later), meaning students genuinely **never have to sign into the web portal**.
- Before anything reaches Strands or Bedrock, `sanitizeUserQuestion()` strips quoted reply chains, truncates input (`maxInputChars: 1200`), and scrubs any occurrence of the sender's email address from subject and body.
- Strands runs with `printer: false` (never logging aliases, codes, or prompts to CloudWatch) and `ConciergeProcessor` deletes the staged MIME object from S3 inside a `finally` block regardless of outcome.

#### 3. Strands Agent design, Bedrock Guardrails & defense-in-depth protection

![Zero-PII Strands Agent Design & Defense-in-Depth Protection](images/diagram-concierge-agent-design.jpg)

Using `@strands-agents/sdk` (`Agent`, `BedrockModel`, `tool`) and `zod`, `ConciergeProcessor` enforces four defensive zones around every LLM invocation:

- **Closure-bound read-only tools (`account.id` locked in Lambda RAM, never exposed as a tool parameter):**
  - `list_my_aliases`: Returns only the authenticated account's active per-system aliases and active rotation deadlines.
  - `get_recent_messages`: Optionally filters by a validated `system` ID and clamped `limit` (1–10) over unexpired rows in `ShortLivedMessages` for `pk = account.id`, running `stripUntrustedUrlsFromText()` on message bodies before they reach the model.
  - `get_service_help`: Returns non-personal portal and privacy instructions.
  - `escalate_to_advanced_model` *(primary-only in `nova2-ergo-fallback`)*: Cancels the primary loop via `context.agent.cancel()` to hand off complex in-scope questions to Amazon Ergo 1.0 (Rule 9 forbids calling it on off-topic or abusive emails).
- **Managed Amazon Bedrock Guardrail (`CfnGuardrail` + immutable `CfnGuardrailVersion`):** Provisioned automatically by CDK (`conciergeGuardrail: true` by default, `$0.00/mo` fixed idle cost) and wired natively into Strands `BedrockModel.guardrailConfig` (`trace: "disabled"`, pinned numbered version, least-privilege `bedrock:ApplyGuardrail`) enforcing **`PROMPT_ATTACK: HIGH`**, content safety filters, and AWS-managed Denied Topics (`HomeworkAndCodingAssistance`, `GeneralChatAndTranslation`). Blocked requests return a fixed refusal at **`0` LLM tokens** and **never** escalate to a second model.
- **Strict Scope-Lock System Prompt, Neutral Delimiters & Output Phishing URL Guard:** Rule 8 strictly refuses off-topic requests (coding, homework, essays, translation, general chat) and `isScopeRefusal()` ensures refusals never trigger model failover. User email text is isolated between neutral `--- Student Email ---` / `--- End Student Email ---` delimiters (avoiding raw XML tags that can trigger false positives on Bedrock Guardrails' `PROMPT_ATTACK: HIGH` detector), and every LLM reply passes through `sanitizeConciergeReply()` before SES sends it—removing control/BiDi spoofing characters, bounding length (`1,500` chars), and replacing any URL that is not the portal `origin` or an exact pre-approved link from the student's live messages with `[link removed for security]`. Even under an adversarial prompt, the assistant cannot send phishing links from your domain.

#### 4. Multi-layer per-user & fleet-wide rate and token limits (with `$0` non-LLM fallbacks)
To protect Bedrock spend and prevent abuse or mail loops, every concierge request passes through both **DynamoDB TTL counters** (`RATE#CONCIERGE#*` in `EphemeralAuth`, keyed only by opaque `account.id`) and **native Strands `InvokeLimits`**:

| Control layer | Default limit | Scope | Behavior when exceeded |
| :--- | :--- | :--- | :--- |
| **Per-user cooldown** | `30s` between emails | Per `account.id` | Sends a `$0` non-LLM reminder (max 1 notice per 10 min) + portal link |
| **Per-user request caps** | `15` / hour, `50` / day | Per `account.id` | Sends a `$0` non-LLM rate-limit reminder (max 1 per 10 min) + portal link |
| **Fleet-wide request cap** | `1,000` / day | Global | Sends a `$0` non-LLM busy notice (max 1 per 10 min) + portal link |
| **Per-email LLM bounds** | `1,200` input chars, `1,024` output tokens/call (includes reasoning), `3` tool turns | Per email | Enforced via truncation + `BedrockModel.maxTokens` + Strands `InvokeLimits` |
| **Per-user token budget** | `15,000` tokens / day | Per `account.id` | Skips Bedrock (`$0` LLM) and replies with a deterministic plain-text summary |
| **Fleet-wide token budget** | `300,000` tokens / day | Global | Skips Bedrock (`$0` LLM) and replies with a deterministic plain-text summary |

Because both the rate-limit reminder and the token-budget fallback summary are pure TypeScript templates (`$0` Bedrock cost), students always get a clear answer or their urgent verification codes—even if the daily AI token budget is exhausted—while LLM spend stays strictly bounded.

---

## Admin-managed per-system aliases & cross-system isolation

Users never create or memorize separate throwaway emails. Instead, administrators define configured systems (such as `github` and `cloud-lab`) and enroll rosters per system:

- **One distinct alias per `(user, system)`:** Importing the same participant into `github` and `cloud-lab` reuses their single `account.id` while allocating two completely unrelated random five-word aliases. External services cannot correlate a user across platforms.
- **Technical cross-system inbound block:** Each `ALIAS#<address>` record is bound to its `system` ID, and `MailAdmission` matches senders strictly within that system's profile (including optional exact `fromAddress` locking such as `noreply@inbox.example.edu`). If a user accidentally pastes System A's alias into System B, System B's verification email is dropped before S3 staging.
- **IAM-scoped per-system export:** Staff exports use `POST /staff/allowlist-export/{system}`. AWS IAM policies can restrict each system's operator to invoking only their own `{system}` route (`.../POST/staff/allowlist-export/github`), returning strictly that system's `(temporary_email, school_email, status)` CSV—so no single system operator receives a cross-system mapping linking two platforms together.

---

## Two-phase email rotation (zero lockout)

Rotating an email address on real external systems requires care: signing in to change an email often sends a 2FA code to the **old** address, while confirming the change sends a verification code to the **new** address—and users migrate on different days.

AWS Zero-PII Alias Inbox implements **two-phase admin rotation** per `(user, system)`:

1. **Graceful rotation (`--rotate --grace-days 7`, default):**
   - Atomically mints `new-alias` while keeping `old-alias` active with an `expiresAt` deadline.
   - During the grace window, verified mail from that system's approved sender(s) is accepted for **both** addresses and tagged in the inbox (and surfaced by the AI Email Concierge) so users can tell authorizing codes on the retiring address apart from confirmation codes on the new address.
   - Rerunning `--rotate` on an interrupted batch is idempotent (`already-rotating`) and never prematurely kills `old-alias`.
   - `POST /staff/allowlist-export/{system}` includes both `active` (new) and `rotating` (previous) rows during the grace window so staff `VLOOKUP` sheets match migrated and unmigrated users alike.
   - Optional `--notify` sends a paced (10s/domain) reminder asking users to sign in (or email the assistant) and update their address before the deadline.
2. **Automatic cutover & emergency mode:**
   - The exact second `expiresAt` passes (no cron needed), `MailAdmission` rejects mail to `old-alias` (`STOP_RULE`), the portal hides it, and exports stop listing it. `ALIAS#<old>` stays tombstoned forever and is never recycled.
   - Admins can also finish a grace window early with `--cutover`, or cut off a compromised alias immediately with `--rotate --immediate`.
   - Because passkeys (`CRED#`), recovery codes (`REC#`), and Web Push (`DEVICES#`) are keyed by `account.id`, rotation never breaks sign-in or device notifications.

---

## User experience walkthrough

The web portal is built with vanilla HTML, TypeScript, and CSS—zero third-party UI frameworks, automatic Light and Dark mode, accessible touch targets, and strict `default-src 'self'` CSP compliance.

### Sign-in screen

Returning users sign in directly with a saved passkey or expand **Sign in with an email code** within the primary card. Public `GET /api/config` returns only boolean login-UI switches and never exposes service email addresses or AppSync hostnames before sign-in—students using `emailPull` or `emailConcierge` receive `PullAddress` or `ConciergeAddress` privately from staff or invitation emails.

![Sign-in screen with Passkey and Email Code options](images/ui-sign-in.png)

### Zero-login AI Email Concierge in action

Students who prefer not to open the web portal at all can simply email the assistant from their school inbox (for example, *"What is my login email?"* in Outlook on mobile or desktop). Within seconds, **Strands Agents** and **Amazon Ergo 1.0** (or **Amazon Nova 2 Lite**) query the student's server-bound read-only tools and reply directly inside the thread with their per-system aliases—and offer to check recent verification messages—without storing the student's real email address:

![Live threaded reply from the Zero-PII AI Email Concierge in Outlook with private aliases and domain redacted](images/ui-email-concierge-reply.png)

When using an email code on the web, visible `type="email"` input validation helps users avoid typos before requesting a code. Step 2 clearly displays the target email, an 8-digit `autocomplete="one-time-code"` field, an inline resend countdown, and a **Change email** button.

![Email code verification Step 2 with resend countdown and Change email button](images/ui-email-code.png)

### Multi-system portal & rotation banner

After signing in once, users see every system assigned to them with one-click **Copy address** buttons—nothing to memorize. When an administrator starts a graceful rotation, that system pins to the top with a clear **Rotation in progress** banner offering both **Copy new** and **Copy old** buttons alongside the cutover date.

Below the aliases, **Verification emails** provides system filter chips (`All`, `GitHub Classroom`, `Cloud Lab Portal`), a manual **Refresh** button alongside real-time **AWS AppSync Events** push updates, live expiry countdowns, **`Retiring address`** badges for mail arriving on an old alias during rotation, and one-click **Copy code** buttons. **Settings & security** groups Notifications, Passkeys, and Email me my aliases neatly at the bottom.

![Signed-in Alias Inbox in Light Mode showing multi-system aliases, active rotation banner, system filters, and verification codes](images/ui-inbox-light.png)

Dark mode adapts automatically via `prefers-color-scheme`. When a passkey is first created or recovered, a high-contrast **Save your recovery code** alert pins at the top of the inbox until dismissed.

![Signed-in Alias Inbox in Dark Mode with one-time recovery code banner and expanded Passkey settings](images/ui-inbox-dark.png)

---

## Offline encrypted backup & cross-account disaster recovery

Because the 15-minute mailbox (`ShortLivedMessages`), transient `RawStaging` S3 objects, and `EphemeralAuth` sessions/rate-limit counters are disposable, offline disaster recovery only needs the durable `Accounts` table (`WL#`, `ACCOUNT#`, `ALIAS#`, `CRED#`, `REC#`) and `mailbox.config.json`.

The project includes zero-dependency encrypted backup and restore CLI scripts (`scrypt` + **AES-256-GCM** authenticated encryption, atomic `0600` files):

```sh
# Take an encrypted offline backup (excludes the 15-minute mailbox)
npm run backup-state -- --mappings outputs/github-map.csv,outputs/cloud-lab-map.csv

# Dry-run restore verification (no AWS writes without --apply)
npm run restore-state -- backups/state-TIMESTAMP.bak.enc

# Same-account restore (direct) or cross-account rebuild (auto-rekeys WL# HMACs under the new KMS key)
npm run restore-state -- backups/state-TIMESTAMP.bak.enc --mappings outputs/github-map.csv --apply
```

Because AWS KMS HMAC keys cannot be exported from KMS hardware, including exported mapping CSVs enables **cross-account disaster recovery**: during restore into a new AWS account with a new KMS key, `restore-state` recomputes `WL#v1#<new-hmac>` while preserving every account, alias, rotation state, recovery code, and WebAuthn passkey (which keeps working seamlessly under the same domain).

---

## Independent student interfaces, required settings & testing

You can enable **any combination** of the three independent student interfaces—**`webPortal`**, **`emailPull`**, and **`emailConcierge`**—in `mailbox.config.json` (or override them at deploy time via `-c webPortal=true|false -c emailPull=true|false -c emailConcierge=true|false`, or `--web`, `--pull`, `--concierge` in quick setup). Turning off `webPortal` completely omits CloudFront, AWS WAF, ACM, `WebAssets` S3, `StudentApi`, Secrets Manager, AppSync Events, and Web Push—cutting fixed AWS baseline cost by **~80%** (from `$11.20–$11.30/mo` through Jan 2027 down to **`$1.80–$1.90/mo`** with zero Free Tier).

### Independent interface flags & required settings

| Flag | What is deployed | Required settings when `true` | Optional settings |
| :--- | :--- | :--- | :--- |
| **`emailPull`** | Deterministic, metadata-only email retrieval (`EmailPull` + pre-KMS 60/min breaker; no S3 request staging or Bedrock) | Core settings (`zoneId`, `zoneName`, `mailDomain`, `schoolDomains`, `systems`, `senders`) **+** `pullLocalPart` (6–32 chars, non-guessable, zero fallback) | `manageSenderDmarc`, `activeReceiptRuleSet` |
| **`emailConcierge`** | Zero-PII AI Email Concierge (Strands + Ergo 1.0 / Nova 2 + Bedrock Guardrail) | Core settings **+** `conciergeLocalPart` (6–32 chars, non-guessable, must differ from `pullLocalPart`) | `conciergeModelMode`, `conciergeModelId`, `conciergeLimits`, `conciergeGuardrail` |
| **`webPortal`** | Passkey / Email OTP Web Portal (CloudFront + WAF + Secrets Manager + StudentApi + AppSync Events) | Core settings **+** `webDomain` (auto-randomized `web-<12hex>.<zoneName>` in quick setup; predictable names like `mailbox`/`portal` rejected) | `captchaProtection`, `schoolEmailOtp`, `schoolEmailRecovery`, `webPush`, `realtimeEvents` |

### Cryptographic endpoint randomization (zero constant defaults) & why it is safer

Every student-facing endpoint follows one rule: **"unless specified, auto-random — never a default constant."**

- **How it works:** In `scripts/deploy-mailbox.ts`, any enabled interface (`--web`, `--pull`, `--concierge`) without an explicit custom flag (`--web-subdomain`, `--pull-local-part`, `--concierge-local-part`) automatically generates a fresh **48-bit cryptographic random identifier** (`web-<12hex>`, `pull-<12hex>`, `ask-<12hex>`). Predictable or guessable names (`mailbox`, `myinbox`, `helper`, `portal`, `login`, `admin`, `support`, `verify`, etc.) are rejected, and Lambda handlers fail closed if their required environment variables are missing. To rotate any combination of enabled endpoints later, run `npm run randomize-endpoints -- mailbox.config.json [--web] [--pull] [--concierge] [--all] [--dry-run]` followed by `npx cdk deploy StudentMailbox -c config=mailbox.config.json`.
- **Why email endpoints (`pull-<12hex>@`, `ask-<12hex>@`) are much safer:** Amazon SES receipt rules are private inside AWS and never appear in DNS or Certificate Transparency (CT) logs. Removing guessable defaults (`myinbox@`, `helper@`) eliminates opportunistic bot/scanner probing and trims Lambda, KMS, S3, and Bedrock flood surface. Neither address is ever shipped in `web/` or returned by unauthenticated `GET /api/config` (which returns booleans only, while CloudFront's CSP uses the wildcard in-region host `wss://*.appsync-realtime-api.us-east-1.amazonaws.com` so zero AWS tenant IDs leak before login). Rotating either address is an instant cutover with zero impact on student accounts, aliases, passkeys, DynamoDB, or KMS.
- **Why the web endpoint (`web-<12hex>.<zoneName>`) is safer — and its honest boundary:** Auto-randomization eliminates predictable `mailbox.` / `portal.` targets, resists Route 53 DNS enumeration (Route 53 disables `AXFR`, and 48-bit random labels cannot be brute-forced over DNS), and makes retiring a spammed URL easy. Be realistic about the boundary: public ACM certificates are logged in global Certificate Transparency (CT) logs (`crt.sh`), and rotating `webDomain` changes the WebAuthn `rpID` (requiring students to re-register passkeys after `cdk deploy`, while accounts, aliases, and school email-code sign-in remain intact). Real web defense therefore still rests on **AWS WAF**, **Secrets Manager origin proof**, **WebAuthn passkey / allowlisted OTP auth**, and **boolean-only `/api/config`**.

**AWS account & DNS prerequisites:**
- Deploy in **`us-east-1`** (required for CloudFront ACM certificates, Amazon SES inbound receiving, and cross-region Bedrock inference).
- An existing public **Amazon Route 53 hosted zone** delegated for `zoneName` (CDK only touches `<mailDomain>` and, when `webPortal: true`, `<webDomain>`—leaving parent domain MX/web records untouched).
- **Amazon SES production sending access** in `us-east-1` (sandbox restricts outbound replies/invitations to manually verified recipients).
- When `emailConcierge: true`: **Amazon Bedrock** access in `us-east-1` for `us.amazon.ergo-1.0` or `us.amazon.nova-2-lite-v1:0` and institutional `schoolDomains` with valid **SPF** records (`DMARC p=none` / `GRAY` is fully supported).

### Local validation & deployment commands

Clone the repository from [github.com/wongcyrus/aws-zero-pii-alias-inbox](https://github.com/wongcyrus/aws-zero-pii-alias-inbox) and validate TypeScript types, all 64 unit/concierge/security/multi-system/interface-combination/DR/CDK tests, CDK synthesis, and the full headless Chrome E2E suite (virtual WebAuthn authenticator + in-memory AWS mocks) locally without touching AWS:

```sh
git clone https://github.com/wongcyrus/aws-zero-pii-alias-inbox.git
cd aws-zero-pii-alias-inbox
npm ci
npm run typecheck
npm test
npm run test:browser
CDK_DEFAULT_ACCOUNT=111111111111 npm run synth -- -c config=mailbox.config.example.json --quiet
```

Example `mailbox.config.json` snippet enabling all three independent interfaces:

```json
{
  "webPortal": true,
  "emailPull": true,
  "emailConcierge": true,
  "pullLocalPart": "pull-7k4m2p",
  "conciergeLocalPart": "ask-9q3w8n",
  "conciergeModelMode": "ergo",
  "conciergeLimits": {
    "cooldownSeconds": 30,
    "maxRequestsPerHour": 15,
    "maxRequestsPerDay": 50,
    "globalMaxRequestsPerDay": 1000,
    "maxInputChars": 1200,
    "maxOutputTokens": 1024,
    "maxToolTurns": 3,
    "maxTokensPerUserPerDay": 15000,
    "globalMaxTokensPerDay": 300000
  }
}
```

Deploy any combination of interfaces (quick setup or advanced CDK):

```sh
# Quick setup: combine --web, --pull, and/or --concierge freely (auto-randomizes 48-bit web-<12hex>, pull-<12hex>, ask-<12hex> unless specified)
AWS_PROFILE=your-profile npm run deploy:mailbox -- example.edu --concierge
AWS_PROFILE=your-profile npm run deploy:mailbox -- example.edu --web --pull --concierge

# Or specify custom non-guessable names (predictable defaults like mailbox/portal/myinbox/helper are rejected):
AWS_PROFILE=your-profile npm run deploy:mailbox -- example.edu --web --web-subdomain web-5m8x2q --pull --pull-local-part pull-7k4m2p --concierge --concierge-local-part ask-9q3w8n

# Rotate any enabled endpoint combination in mailbox.config.json (add --dry-run to preview)
npm run randomize-endpoints -- mailbox.config.json --pull --concierge
npx cdk deploy StudentMailbox -c config=mailbox.config.json

# Or advanced CDK deploy with independent boolean overrides
npx cdk deploy StudentMailbox -c config=mailbox.config.json -c webPortal=false -c emailPull=false -c emailConcierge=true

# Provision users into separate systems and send paced 7-day invitations
npm run import-allowlist -- students.csv 'ALLOWLIST_ENDPOINT' --system github --invite
npm run import-allowlist -- students.csv 'ALLOWLIST_ENDPOINT' --system cloud-lab

# Two-phase graceful rotation (7-day dual-active window + optional paced notice)
npm run import-allowlist -- students.csv 'ALLOWLIST_ENDPOINT' --system github --rotate --grace-days 7 --notify
npm run import-allowlist -- students.csv 'ALLOWLIST_ENDPOINT' --system github --cutover

# System-scoped export for VLOOKUP (returns only that system's aliases)
npm run export-allowlist -- students.csv 'ALLOWLIST_EXPORT_ENDPOINT' github-map.csv --system github
```

---

## Monthly cost estimate (Zero AWS Free Tier assumed)

Because the AWS Free Tier expires after 12 months or is shared across AWS Organizations accounts, **every number below assumes zero Free Tier** using standard `us-east-1` pay-as-you-go list prices (including CloudWatch Alarms and Logs). Pilot workload: `100,000` web requests/month (when Web UI is enabled), `1,000` inbound + `1,000` outbound verification emails/month, and `500` AI Email Concierge conversations/month on **Amazon Ergo 1.0** (`us.amazon.ergo-1.0`: `1,773` measured tokens/exchange → `$1.21/month`; or `$0.82/month` on **Amazon Nova 2 Lite**):

| AWS service (Zero Free Tier) | `emailConcierge` alone | `webPortal` alone | `webPortal` + `emailConcierge` |
| :--- | ---: | ---: | ---: |
| **AWS WAF** (WebACL + rules `$7.00` / `$7.30` from Feb 2027 + request usage) | $0.00 | $7.06–$7.76 | $7.06–$7.76 |
| **AWS Secrets Manager** (`StudentEdgeProof` origin-proof secret; `+$0.40` if Web Push enabled) | $0.00 | $0.40 | $0.40 |
| **Amazon CloudFront** (`100k` HTTPS requests + `0.5 GB` egress) | $0.00 | $0.14 | $0.14 |
| **AWS KMS** (1 customer-managed HMAC-256 key) | $1.00 | $1.00 | $1.00 |
| **Route 53** (1 public hosted zone; `$0` if reusing an existing zone) | $0.50 | $0.50 | $0.50 |
| **CloudWatch Alarms** (`$0.10`/alarm/month) | $0.30 | $0.20 | $0.30 |
| **Amazon SES** (inbound + 256 KB chunks + outbound sends) | $0.39 | $0.29 | $0.44 |
| **Amazon Bedrock** (`us.amazon.ergo-1.0`, `500` replies: `$1.21`; or `us.amazon.nova-2-lite-v1:0`: `$0.82`; `$0` when idle) | $1.21 | $0.00 | $1.21 |
| **HTTP API, DynamoDB, Lambda, S3, KMS API, DNS queries, CW Logs** | $0.16 | $0.24 | $0.28 |
| **Fixed baseline (at zero traffic)** | **$1.80 / mo** | **$9.10–$9.40 / mo** | **$9.20–$9.50 / mo** |
| **Estimated pilot total (Zero Free Tier, Ergo 1.0)** | **~$3.56 / mo** | **~$9.83–$10.53 / mo** | **~$11.33–$12.03 / mo** |

*(See [docs/costs.md](costs.md) for full unit rates, Web Push add-on costs, and budget alert recommendations.)*

---

## References

- **Source Code Repository:** [wongcyrus/aws-zero-pii-alias-inbox on GitHub](https://github.com/wongcyrus/aws-zero-pii-alias-inbox)
- **AWS Messaging & Targeting Blog (inspiration for the SES + Strands Agents conversational email workflow):** [Answer customer email with Amazon SES and Amazon Bedrock AgentCore](https://aws.amazon.com/blogs/messaging-and-targeting/answer-customer-email-with-amazon-ses-and-amazon-bedrock-agentcore/)
- **Strands Agents SDK:** [Strands Agents Documentation](https://strandsagents.com/)
- **Amazon Ergo 1.0 on AWS:** [aws.amazon.com/products/ergo](https://aws.amazon.com/products/ergo/) · [Open Weights on Hugging Face](https://huggingface.co/amazon-fmr/ergo)
- **Amazon Bedrock Converse API & Cross-Region Inference:** [Amazon Bedrock User Guide](https://docs.aws.amazon.com/bedrock/latest/userguide/what-is-bedrock.html)

---

## Conclusion

By combining Amazon SES pre-staging admission Lambdas, KMS HMAC pseudonymization, admin-managed per-system aliases with two-phase rotation, IAM-scoped exports, encrypted offline DR, three independent composable student interfaces (`webPortal`, `emailPull`, and `emailConcierge` starting from `$1.80/month` fixed baseline with zero Free Tier), and an opt-in **Zero-PII AI Email Concierge** powered by **Strands Agents** and **[Amazon Ergo 1.0](https://aws.amazon.com/products/ergo/)** (with optional **Amazon Nova 2 Lite** and automatic **`nova2-ergo-fallback`** capability escalation), **AWS Zero-PII Alias Inbox** gives organizations a practical privacy shield for verification emails—without storing raw email addresses, operating a mail server, or forcing users into yet another login.
