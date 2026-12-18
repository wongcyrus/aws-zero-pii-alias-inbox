# Part 1: Building a Closed-Loop Zero-PII Alias Inbox on Amazon SES and AWS Serverless

![Part 1: Closed-Loop Zero-PII Alias Inbox on Amazon SES Cover](https://raw.githubusercontent.com/wongcyrus/aws-zero-pii-alias-inbox/main/docs/images/blog-cover-part1-1200x630.jpg)

> **Series:** AWS Zero-PII Alias Inbox — **Part 1 of 2** (Architecture, Rotation & Web Portal) · [Read Part 2: Hands-On with Amazon Ergo 1.0 — Zero-PII AI Email Concierge](https://builder.aws.com/content/3NbeMiR217mH5T3xqGS5NgfcIDL/part-2-hands-on-with-amazon-ergo-10-building-a-zero-pii-ai-email-concierge-on-amazon-ses-and-strands-agents)

Tags: `Amazon SES`, `AWS Serverless`, `Security`, `Identity & Compliance`, `AWS CDK`

Almost every application we use—Amazon Cognito user pools, cloud labs, learning portals, and third-party SaaS tools—still depends on an email address for **login, OTP, and forgot-password** flows. Yet a user's real email address is sensitive **Personally Identifiable Information (PII)**. Handing out real institutional or personal email addresses to every downstream app turns every vendor into another PII store, widens breach blast radius, and makes cross-system user tracking trivial.

**AWS Zero-PII Alias Inbox** ([github.com/wongcyrus/aws-zero-pii-alias-inbox](https://github.com/wongcyrus/aws-zero-pii-alias-inbox)) solves this with a **closed-loop anonymous email authentication architecture**: **hide real emails in one hardened AWS boundary, serve only 15-minute login/OTP/forgot-password emails, and make per-system email rotation effortless**.

- **Zero PII in downstream systems:** Connected apps never see a user's real email—only an admin-assigned, random five-word alias unique to that specific system.
- **No raw PII stored at rest:** Even inside DynamoDB, institutional email addresses are never saved in plaintext—only an **AWS KMS HMAC-256** digest (`WL#v1#<hmac>`).
- **15-minute plain-text retention:** Receive-only, DMARC-verified, converted to safe plain text, and purged automatically 15 minutes after receipt.
- **Lockout-free two-phase rotation:** Rotate any user's alias for a single system with a dual-active grace window without touching other systems or breaking passkeys.
- **Flexible deployment modes:** Deploy `web-only`, `concierge-only` (from **$1.80/month** fixed baseline, zero Free Tier), or `both`.

---

## Why not just use centralized SSO everywhere?

A common question is: *why not federate every app through a single SAML/OIDC identity provider?* In practice, centralized SSO is often impossible across real-world ecosystems:

- **No central IdP access or approval:** Instructors, project leads, and small teams rarely have permission to register external or experimental tools in an institutional Entra ID, Okta, or Shibboleth tenant.
- **Third-party SaaS you don't own:** Many vendor sandboxes and lab tools either lack SAML/OIDC support or gate it behind enterprise pricing tiers.
- **Legacy systems:** Older apps were built strictly around email-and-password, OTP, and forgot-password links and cannot be rewritten for SSO.

Because **AWS Zero-PII Alias Inbox** operates at the universal email layer, it protects real PII across *any* legacy, external, or Cognito-backed app with zero downstream code changes.

---

## Closed-loop per-system isolation & two-phase rotation

![How Closed-Loop Zero-PII Aliases and Two-Phase Rotation Work](https://raw.githubusercontent.com/wongcyrus/aws-zero-pii-alias-inbox/main/docs/images/infographic-closed-loop-rotation.jpg)

| Property | Traditional multi-app email | AWS Zero-PII Alias Inbox |
| - | - | - |
| **Downstream identity** | Real email (PII replicated everywhere) | Independent random 5-word alias per `(user, system)` |
| **Cross-system correlation** | Trivial (same email across apps) | Impossible—separate random aliases per system |
| **Database PII** | Plaintext email tables in every app | **One place**—and DynamoDB stores only KMS HMAC-256 digests |
| **Inbound mail surface** | Open SMTP mailbox (spam/phishing) | Closed loop: DMARC `PASS` + system-locked approved senders + 15-min TTL |
| **Admin mapping export** | Shared cross-app user directory | IAM-scoped per-system export (`POST /staff/allowlist-export/{system}`) |

### How per-system isolation works

1. **Admin-managed aliases:** Staff enroll rosters per system (`--system github`, `--system cloud-lab`). Importing the same user into two systems reuses one internal `account.id` while minting two completely unrelated five-word aliases.
2. **Technical cross-system inbound block:** Each `ALIAS#<address>` item is bound to its `system` ID, and `MailAdmission` validates senders strictly within that system's profile (including optional exact `fromAddress` locking such as `noreply@inbox.example.edu`). Pasting System A's alias into System B drops the mail before S3 staging.
3. **IAM-scoped exports:** Operators can be granted IAM permission to invoke only `POST /staff/allowlist-export/{their-system}`, preventing any single system admin from correlating users across platforms.

### Zero-lockout two-phase email rotation

Changing an email on a real external site often sends a 2FA code to the **old** address to authorize the change and a confirmation code to the **new** address. Two-phase rotation eliminates lockouts:

1. **Graceful rotation (`--rotate --grace-days 7`):** Atomically mints a new alias while keeping the old alias active until `expiresAt`. Both receive verified mail from that system's approved sender(s), tagged clearly in the inbox and included in staff exports (`active` + `rotating`). Reruns are idempotent (`already-rotating`).
2. **Automatic cutover & emergency revoke:** The instant `expiresAt` passes (no cron needed), `MailAdmission` drops mail to the old alias (`STOP_RULE`) and keeps it tombstoned forever. Admins can also cut over early (`--cutover`) or cut off a compromised alias immediately (`--rotate --immediate`). Passkeys (`CRED#`), recovery codes (`REC#`), and Web Push (`DEVICES#`) stay bound to `account.id` and never break.

---

## Serverless AWS architecture overview

Public web traffic, IAM-authenticated staff operations, inbound verification mail, and the optional AI Email Concierge run across **four isolated serverless planes** deployed with AWS CDK in `us-east-1`:

![AWS Zero-PII Alias Inbox Serverless Architecture](https://raw.githubusercontent.com/wongcyrus/aws-zero-pii-alias-inbox/main/docs/images/aws-architecture-diagram.jpg)

1. **Public Web & Auth Plane (`web-only` / `both`):**
   - **Route 53 + ACM + CloudFront + S3 (OAC):** Serves a vanilla HTML/TypeScript/CSS portal with strict CSP (`default-src 'self'`), HSTS, and `no-referrer`.
   - **AWS WAF:** Protects the distribution with mandatory **CAPTCHA** on `POST /api/email-code/start` and `/captcha.html`, burst CAPTCHA on recovery, plus IP rate limits (`120 POST / 5 min` and `300 all-method / 5 min` across `/api/*`).
   - **Runtime origin-proof:** CloudFront attaches an `x-mailbox-origin-proof` header stored in **AWS Secrets Manager**; `StudentApi` verifies it with constant-time comparison to block direct API Gateway bypasses.
   - **Passwordless WebAuthn Passkeys + optional 8-digit Email OTP:** `__Host-mailbox` cookies (`Secure; HttpOnly; SameSite=Strict`), atomic 5-guess / 5-minute OTP caps, and dynamic `GET /api/config` discovery.
2. **Isolated Staff Admin Plane:**
   - Dedicated `StaffApi` HTTP API with **AWS IAM (SigV4)** authorization. `AdminImport` and `AllowlistExport` hash emails in memory via **AWS KMS `GenerateMac` (`HMAC_256`)** and enforce `dynamodb:LeadingKeys` IAM scoping (`StudentApi` has zero write access to `ALIAS#*`).
3. **Closed-Loop Alias Inbound & 15-Minute Expiry Plane:**
   - **Amazon SES** enforces TLS + spam/virus scanning and runs `MailAdmission` synchronously (`RequestResponse`) **before** staging bytes in S3—rejecting duplicate-`From` smuggling, DMARC/spam/virus failures, inactive aliases, or mismatched senders.
   - `MailProcessor` converts staged mail (≤256 KB) to safe plain text using `mailparser` and `html-to-text`, deletes the S3 object immediately, stores the message in `ShortLivedMessages` for 15 minutes, publishes a payload-free `{"type":"new-mail"}` signal over **AWS AppSync Events** (`IAM`-only publish on `channelNamespace/inbox`; browser subscribers authenticated via a read-only `RealtimeAuthorizer` Lambda + `onSubscribe` enforcing exact `/inbox/<accountId>` channel isolation, eliminating 5-second HTTP polling at `$0.00/mo` fixed idle cost), and optionally enqueues `{ id, expiresAt }` to **Amazon SQS** for payload-free **Web Push** alerts.
   - **Amazon EventBridge** runs `Cleanup` every 5 minutes to purge expired messages and orphaned S3 objects.
4. **Zero-PII AI Email Concierge Plane (`concierge-only` / `both`):**
   - Covered in depth in **[Part 2](https://builder.aws.com/content/3NbeMiR217mH5T3xqGS5NgfcIDL/part-2-hands-on-with-amazon-ergo-10-building-a-zero-pii-ai-email-concierge-on-amazon-ses-and-strands-agents)**—lets users email `helper@inbox.example.edu` directly from their school inbox without logging in.

### Zero-PII SES bounce, complaint & sending-pacing controls

Protecting Amazon SES reputation without storing PII or linking identities across systems requires handling **both** directions cleanly:

- **Downstream apps to aliases (often SES-to-SES):** Because aliases are receive-only and never forward to external ISPs, downstream senders do not trigger consumer complaint loops. When a retiring alias expires or is revoked, `MailAdmission` returns `STOP_RULE` (silent drop) instead of a 550 bounce—preventing backscatter and protecting SES-to-SES sender bounce rates. Each alias maps to one `(user, system)` pair, so delivery telemetry on System A can never correlate to System B or the user's real email.
- **Our SES to real school inboxes (invites, OTPs, rotation notices, concierge replies):**
  - **Proactive pacing:** Batch invitations and rotation notices enforce a server-side **10-second per-domain pacing slot** (`RATE#SCHOOLINVITE#<sha256(domain)>`) so institutional mail gateways (such as Microsoft 365 or Cisco IronPort) are never hit with burst-triggered soft bounces or spam throttling.
  - **Reactive Zero-PII suppression:** All outbound `SendEmail` calls tag a dedicated **SES Configuration Set** (`SendingConfigurationSet` with `BOUNCES_AND_COMPLAINTS` suppression) that streams `BOUNCE` and `COMPLAINT` events over TLS-only **Amazon SNS** to a least-privilege `FeedbackProcessor` Lambda (`kms:GenerateMac`, `GetItem` on `WL#*`, `UpdateItem` on `ACCOUNT#*`—zero access to `ALIAS#*`). On a **permanent bounce** (ignoring transient soft bounces) or **complaint**, `FeedbackProcessor` hashes the recipient email in RAM via KMS HMAC-256, sets `mailSuppressed = true` on the opaque `ACCOUNT#<id>`, and discards the raw payload. All outbound sends (and Bedrock concierge calls) immediately skip suppressed accounts until an admin clears suppression with `--unsuppress`.

---

## Web portal experience

The sign-in screen offers passwordless passkey login, an expandable 8-digit email-code fallback, and—when the AI Email Concierge is enabled—a dynamic **Email Assistant** card loaded from `GET /api/config` (no hardcoded deployment domains):

![Sign-in screen with Passkey, Email Code, and dynamic Email Assistant option](https://raw.githubusercontent.com/wongcyrus/aws-zero-pii-alias-inbox/main/docs/images/ui-sign-in.png)

Inside the inbox, users see every assigned system with one-click **Copy address** buttons, pinned **Rotation in progress** banners with **Copy new / Copy old**, system filter chips, live expiry countdowns, **`Retiring address`** badges, and one-click **Copy code** buttons (with automatic Dark Mode and one-time recovery code alerts):

![Signed-in Alias Inbox in Light Mode](https://raw.githubusercontent.com/wongcyrus/aws-zero-pii-alias-inbox/main/docs/images/ui-inbox-light.png)

![Signed-in Alias Inbox in Dark Mode with one-time recovery code banner](https://raw.githubusercontent.com/wongcyrus/aws-zero-pii-alias-inbox/main/docs/images/ui-inbox-dark.png)

---

## Encrypted offline backup & cross-account disaster recovery

Because `ShortLivedMessages` (15-min TTL), `RawStaging` S3, and `EphemeralAuth` are disposable, offline DR only backs up the durable `Accounts` table and config using zero-dependency **`scrypt` + AES-256-GCM** encrypted files (`0600` atomic writes):

```bash
# Encrypted offline backup (excludes the 15-minute mailbox)
npm run backup-state -- --mappings outputs/github-map.csv,outputs/cloud-lab-map.csv

# Dry-run verification, then restore (same-account or cross-account KMS HMAC re-keying)
npm run restore-state -- backups/state-TIMESTAMP.bak.enc
npm run restore-state -- backups/state-TIMESTAMP.bak.enc --mappings outputs/github-map.csv --apply
```

Because KMS HMAC keys are non-exportable, supplying exported CSV mappings lets `restore-state` automatically recompute `WL#v1#<new-hmac>` in a brand-new AWS account while keeping every alias, rotation deadline, recovery code, and WebAuthn passkey working seamlessly.

---

## Quick deployment & Zero-Free-Tier cost overview

Clone and test locally (59 unit/security/DR/CDK tests + headless Chrome E2E, no AWS required):

```bash
git clone https://github.com/wongcyrus/aws-zero-pii-alias-inbox.git
cd aws-zero-pii-alias-inbox
npm ci && npm run typecheck && npm test
```

Deploy in any of three modes (`concierge-only`, `web-only`, or `both`) in `us-east-1` (requires a public Route 53 hosted zone and SES production sending access):

<SimpleTabs>

<SimpleTab name="Quick Setup CLI">

```bash
# Deploy both Web Portal + AI Email Concierge (default Amazon Ergo 1.0)
AWS_PROFILE=your-profile npm run deploy:mailbox -- example.edu --mode both

# Or cut fixed AWS costs by ~80% with Email Concierge only (no WAF/CloudFront/Secrets Manager)
AWS_PROFILE=your-profile npm run deploy:mailbox -- example.edu --mode concierge-only
```

</SimpleTab>

<SimpleTab name="Advanced CDK Deploy">

```bash
cp mailbox.config.example.json mailbox.config.json
npm run build
npx cdk deploy StudentMailbox -c config=mailbox.config.json -c mode=both -c modelMode=ergo
```

</SimpleTab>

</SimpleTabs>

Assuming **ZERO AWS Free Tier** (standard `us-east-1` list prices including CloudWatch Alarms & Logs; pilot of 100k web req, 1,000 verification emails, and 500 AI concierge replies/month on **Amazon Ergo 1.0**, or ≈$0.40/mo less with **Amazon Nova 2 Lite**):

| Mode | Fixed Baseline (0 traffic) | Pilot Total (Zero Free Tier, Ergo 1.0) |
| - | - | - |
| **`concierge-only`** (no WAF/CloudFront/Secrets Manager) | **$1.80 / mo** | **≈$3.56 / mo** (`≈$3.17` on Nova 2 Lite) |
| **`web-only`** (Web Portal + WAF, no Bedrock) | **$9.10–$9.40 / mo** | **≈$9.83–$10.53 / mo** |
| **`both`** (Web Portal + WAF + AI Concierge) | **$9.20–$9.50 / mo** | **≈$11.33–$12.03 / mo** (`≈$10.94–$11.64` on Nova 2 Lite) |

Full unit breakdown: [docs/costs.md on GitHub](https://github.com/wongcyrus/aws-zero-pii-alias-inbox/blob/main/docs/costs.md).

---

## Next: Part 2 — Zero-login AI Email Concierge

What if students never have to open a browser or sign into the portal at all? In **[Part 2: Hands-On with Amazon Ergo 1.0 — Building a Zero-PII AI Email Concierge on Amazon SES and Strands Agents](https://builder.aws.com/content/3NbeMiR217mH5T3xqGS5NgfcIDL/part-2-hands-on-with-amazon-ergo-10-building-a-zero-pii-ai-email-concierge-on-amazon-ses-and-strands-agents)**, we put AWS's newly launched **Amazon Ergo 1.0** (`us.amazon.ergo-1.0`, 1.1T MoE on AWS Trainium3 with Zero Data Retention) into production alongside **Amazon Nova 2 Lite**, automatic **`nova2-ergo-fallback`** capability escalation, and managed **Amazon Bedrock Guardrails**—covering spoofing prevention under `DMARC p=none`, prompt-injection and anti-abuse defenses, per-user & fleet-wide rate/token limits with `$0` fallbacks, and how `concierge-only` mode drops fixed AWS spend to `$1.80/month`.
