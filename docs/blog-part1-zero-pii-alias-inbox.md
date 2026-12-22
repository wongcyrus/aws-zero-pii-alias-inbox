# Part 1: Building a Closed-Loop Zero-PII Alias Inbox on Amazon SES and AWS Serverless

![Part 1: Closed-Loop Zero-PII Alias Inbox on Amazon SES Cover](https://raw.githubusercontent.com/wongcyrus/aws-zero-pii-alias-inbox/main/docs/images/blog-cover-part1-1200x630.jpg)

> **Series:** AWS Zero-PII Alias Inbox — **Part 1 of 3** (Architecture, Rotation & Retrieval) · [Part 2: AI Email Concierge](blog-part2-ai-email-concierge.md) · [Part 3: Email-only retrieval](blog-part3-email-only-inbox.md)

Tags: `Amazon SES`, `AWS Serverless`, `Security`, `Identity & Compliance`, `AWS CDK`

Almost every application we use—Amazon Cognito user pools, cloud labs, learning portals, and third-party SaaS tools—still depends on an email address for **login, OTP, and forgot-password** flows. Yet a user's real email address is sensitive **Personally Identifiable Information (PII)**. Handing out real institutional or personal email addresses to every downstream app turns every vendor into another PII store, widens breach blast radius, and makes cross-system user tracking trivial.

**AWS Zero-PII Alias Inbox** ([github.com/wongcyrus/aws-zero-pii-alias-inbox](https://github.com/wongcyrus/aws-zero-pii-alias-inbox)) lets staff assign a separate email alias for each classroom service. A student can retrieve a recent code by emailing the deployment's configured non-guessable pull address (`<pullLocalPart>@<mailDomain>`) from their approved school account, or use a passkey-protected portal in a web deployment. Incoming verification mail is never automatically forwarded.

- **Separate identity per service:** A connected app receives an admin-assigned, random five-word alias instead of the student's real email address.
- **No raw address in the roster database:** DynamoDB stores an **AWS KMS HMAC-256** digest (`WL#v1#<hmac>`) for lookup. It is pseudonymous, not anonymous. SES and the school mail system still handle real addresses, and staff should protect their local roster and mapping files.
- **15-minute retrieval window:** The app stops serving a message after expiry, even if physical deletion runs later. When `emailPull` is enabled without `webPortal` or `emailConcierge`, new records retain extracted verification fields and routing metadata rather than the subject and body.
- **Lockout-free two-phase rotation:** Rotate any user's alias for a single system with a dual-active grace window without touching other systems or breaking passkeys.
- **Three independent, composable student interfaces:** Toggle `webPortal`, `emailPull`, and `emailConcierge` independently in any combination (one, two, or all three—no rigid `-only` or `both` presets). Both service email local parts must be explicitly configured as non-guessable 6–32 character names with zero defaults or fallbacks, and can be rotated anytime with a single config edit and `cdk deploy`.

---

## Why not just use centralized SSO everywhere?

A common question is: *why not federate every app through a single SAML/OIDC identity provider?* In practice, centralized SSO is often impossible across real-world ecosystems:

- **No central IdP access or approval:** Instructors, project leads, and small teams rarely have permission to register external or experimental tools in an institutional Entra ID, Okta, or Shibboleth tenant.
- **Third-party SaaS you don't own:** Many vendor sandboxes and lab tools either lack SAML/OIDC support or gate it behind enterprise pricing tiers.
- **Legacy systems:** Older apps were built strictly around email-and-password, OTP, and forgot-password links and cannot be rewritten for SSO.

Because it operates at the email layer, **AWS Zero-PII Alias Inbox** can work without downstream code changes when a service accepts the alias and its verification sender and link destinations can be approved.

---

## Closed-loop per-system isolation & two-phase rotation

![A keyed roster lookup connects to one account with separate random aliases, and rotation keeps the old and new alias active during the grace window](images/blog-v2-alias-rotation.svg)

| Property | Traditional multi-app email | AWS Zero-PII Alias Inbox |
| - | - | - |
| **Downstream identity** | Real email (PII replicated everywhere) | Independent random 5-word alias per `(user, system)` |
| **Cross-system correlation by email** | Trivial (same email across apps) | Separate random aliases prevent direct matching by email alone |
| **Roster address storage** | Real addresses stored by each app | DynamoDB uses KMS HMAC-256 lookups; the school still holds its roster |
| **Inbound mail surface** | Open SMTP mailbox (spam/phishing) | Alias admission checks SES verdicts and system-specific approved senders; messages expire from view after 15 minutes |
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

All deployments share staff administration and verification-mail processing. AWS CDK deploys only the independent student interfaces you enable (`webPortal`, `emailPull`, `emailConcierge`) in `us-east-1`. The diagram shows all three student interfaces, which can be enabled in any combination (any single interface, any pair, or all three).

![Shared staff and alias pipelines with three student interface options: deterministic email, passkey web, and AI helper](images/blog-v2-shared-architecture.svg)

1. **Public Web & Auth Plane (`webPortal: true`):**
   - **Route 53 + ACM + CloudFront + S3 (OAC):** Serves a vanilla HTML/TypeScript/CSS portal with strict CSP (`default-src 'self'`), HSTS, and `no-referrer`.
   - **Optional AWS WAF:** With CAPTCHA protection enabled, WAF protects sign-in and recovery routes and rate-limits `/api/*`.
   - **Runtime origin-proof:** CloudFront attaches an `x-mailbox-origin-proof` header stored in **AWS Secrets Manager**; `StudentApi` verifies it with constant-time comparison to block direct API Gateway bypasses.
   - **Passwordless WebAuthn Passkeys + optional 8-digit Email OTP:** `__Host-mailbox` cookies (`Secure; HttpOnly; SameSite=Strict`), atomic 5-guess / 5-minute OTP caps, and dynamic `GET /api/config` discovery.
2. **Isolated Staff Admin Plane:**
   - Dedicated `StaffApi` HTTP API with **AWS IAM (SigV4)** authorization. `AdminImport` and `AllowlistExport` hash emails in memory via **AWS KMS `GenerateMac` (`HMAC_256`)** and enforce `dynamodb:LeadingKeys` IAM scoping (`StudentApi` has zero write access to `ALIAS#*`).
3. **Closed-Loop Alias Inbound & 15-Minute Expiry Plane:**
   - **Amazon SES** enforces TLS + spam/virus scanning and runs `MailAdmission` synchronously (`RequestResponse`) **before** staging bytes in S3—rejecting duplicate-`From` smuggling, DMARC/spam/virus failures, inactive aliases, or mismatched senders.
   - `MailProcessor` parses staged mail to extract verification codes and approved links, then deletes the raw S3 object on normal completion. When `emailPull` is enabled without `webPortal` or `emailConcierge`, new records omit subject and body text; when `webPortal` or `emailConcierge` is enabled, a subject and bounded plain-text body are kept. When `webPortal: true`, arrivals can signal the browser via **AWS AppSync Events** or optional **Web Push**, without including message contents in the notification.
   - **Amazon EventBridge** runs `Cleanup` every 5 minutes to purge expired messages and orphaned S3 objects.
4. **Deterministic Email Retrieval (`emailPull: true`):**
   - A dedicated SES receipt rule passes metadata to `EmailPull` (guarded by a pre-KMS 60/min fleet circuit breaker). There is no request-body staging, model invocation, or student website. The configured non-guessable `PullAddress` (`<pullLocalPart>@<mailDomain>`, required with zero fallback) returns active aliases and up to ten unexpired codes or approved links.
5. **AI Email Concierge (`emailConcierge: true`):**
   - A distinct SES receipt rule routes the configured non-guessable `ConciergeAddress` (`<conciergeLocalPart>@<mailDomain>`, required with zero fallback) to the concierge for supported questions. When both `emailPull` and `emailConcierge` are enabled, their local parts must differ and their processing paths stay completely isolated on top of the same account and alias data. See [Part 2](blog-part2-ai-email-concierge.md).

### Student workflow without a web portal

Staff import the roster and reserve aliases. A student emails the deployment's configured `PullAddress` from their approved school address; no command or special subject is required. The handler checks SES sender and malware verdicts, requires the envelope sender to match `From`, enforces a pre-KMS fleet circuit breaker, and uses the keyed roster lookup. The first valid request activates a pending account. The reply goes only to the matched school address, ignoring `Reply-To`, with one reply attempt per account per minute.

The school mailbox is now part of the authentication boundary. A delivered reply can outlive the app's 15-minute window; deleting a message from the app does not remove that reply or invalidate the service's code. Test from each school's actual mail gateway before rollout. [Part 3](blog-part3-email-only-inbox.md) explains how to choose between email and web retrieval.

### Zero-PII SES bounce, complaint & sending-pacing controls

Protecting Amazon SES reputation without storing PII or linking identities across systems requires handling **both** directions cleanly:

- **Downstream apps to aliases (often SES-to-SES):** Because aliases are receive-only and never forward to external ISPs, downstream senders do not trigger consumer complaint loops. When a retiring alias expires or is revoked, `MailAdmission` returns `STOP_RULE` (silent drop) instead of a 550 bounce—preventing backscatter and protecting SES-to-SES sender bounce rates. Each alias maps to one `(user, system)` pair, so delivery telemetry on System A can never correlate to System B or the user's real email.
- **Our SES to real school inboxes (invites, OTPs, rotation notices, retrieval and concierge replies):**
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

Clone and run the local checks:

```bash
git clone https://github.com/wongcyrus/aws-zero-pii-alias-inbox.git
cd aws-zero-pii-alias-inbox
npm ci && npm run typecheck && npm test
```

Quick setup requires a delegated public Route 53 hosted zone. Use SES production sending access in `us-east-1` for outbound mail to unverified student addresses:

<SimpleTabs>

<SimpleTab name="Quick Setup CLI">

```bash
# Combine any of the 3 independent interfaces (--web, --pull, --concierge; zero defaults)
AWS_PROFILE=your-profile npm run deploy:mailbox -- example.edu --pull --pull-local-part pull-7k4m2p
AWS_PROFILE=your-profile npm run deploy:mailbox -- example.edu --pull --concierge --pull-local-part pull-7k4m2p --concierge-local-part ask-9q3w8n
AWS_PROFILE=your-profile npm run deploy:mailbox -- example.edu --web
AWS_PROFILE=your-profile npm run deploy:mailbox -- example.edu --web --pull --concierge --pull-local-part pull-7k4m2p --concierge-local-part ask-9q3w8n
```

</SimpleTab>

<SimpleTab name="Advanced CDK Deploy">

```bash
# Use your existing private config, or override interface booleans directly
npm run build
npx cdk diff -c config=mailbox.config.json -c webPortal=false -c emailPull=true -c emailConcierge=false
npx cdk deploy -c config=mailbox.config.json -c webPortal=false -c emailPull=true -c emailConcierge=false
```

</SimpleTab>

</SimpleTabs>

Disabling `webPortal` on an existing deployment removes the student site and push registrations while retaining accounts, aliases, and the staff API. Confirm the active SES rule set and check the real mail path before switching students over. See the [setup and migration instructions](../README.md#deterministic-email-pull-emailpull-true).

| Enabled interface(s) | Illustrative fixed monthly baseline | Trade-off |
| - | - | - |
| **`emailPull`** *(core + pull)* | **$1.80** | No student web endpoint or model; replies remain in school mail under its retention policy. |
| **`emailConcierge`** *(or `emailPull` + `emailConcierge`)* | **$1.90** | Adds an isolated AI concierge with temporary raw-request staging and model risk; `emailPull` still bypasses AI. |
| **`webPortal`** *(or `webPortal` + `emailPull`)* | **$11.20 through January 2027; ≈$9.50 from February 2027** | Passkey viewing avoids creating a retrieval reply, but requires a public student web surface. |
| **`webPortal` + `emailConcierge`** *(with or without `emailPull`)* | **$11.30 through January 2027; ≈$9.60 from February 2027** | Full web + AI concierge (plus optional zero-fixed-cost `emailPull`). |

Estimates assume `us-east-1`, one billed hosted zone, no Free Tier, and WAF enabled and Web Push off when `webPortal: true`. Usage and storage are extra. See the [cost guide](costs.md) for the exact composable breakdown.

---

## Next: Part 2 & Part 3

- **[Part 2: Hands-On with Amazon Ergo 1.0 — AI Email Concierge](blog-part2-ai-email-concierge.md):** Covers the optional `emailConcierge` interface, account-scoped Strands tools, Bedrock Guardrails, and why its non-guessable address stays separate from `emailPull`.
- **[Part 3: An Email Inbox You Only Use When You Need It](blog-part3-email-only-inbox.md):** Deep dive into deterministic, metadata-only `emailPull` retrieval and how to compose `webPortal`, `emailPull`, and `emailConcierge` for your security and budget goals.
