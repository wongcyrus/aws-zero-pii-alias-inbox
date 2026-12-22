# Part 1: Building a Closed-Loop Zero-PII Alias Inbox on Amazon SES and AWS Serverless

![Part 1: Closed-Loop Zero-PII Alias Inbox on Amazon SES Cover](https://raw.githubusercontent.com/wongcyrus/aws-zero-pii-alias-inbox/main/docs/images/blog-cover-part1-1200x630.jpg)

> **Series:** AWS Zero-PII Alias Inbox — **Part 1 of 3** (Architecture, Rotation & Retrieval) · [Part 2: AI Email Concierge](blog-part2-ai-email-concierge.md) · [Part 3: Deterministic email pull](blog-part3-email-only-inbox.md)

Tags: `Amazon SES`, `AWS Serverless`, `Security`, `Identity & Compliance`, `AWS CDK`

Almost every application we use—Amazon Cognito user pools, cloud labs, learning portals, and third-party SaaS tools—still depends on an email address for **login, OTP, and forgot-password** flows. Yet a user's real email address is sensitive **Personally Identifiable Information (PII)**. Handing out real institutional or personal email addresses to every downstream app turns every vendor into another PII store, widens breach blast radius, and makes cross-system user tracking trivial.

**AWS Zero-PII Alias Inbox** ([github.com/wongcyrus/aws-zero-pii-alias-inbox](https://github.com/wongcyrus/aws-zero-pii-alias-inbox)) lets staff assign a separate email alias for each classroom service. A student can retrieve a recent code by emailing the deployment's configured non-guessable pull address (`<pullLocalPart>@<mailDomain>`) from their approved school account, or use a passkey-protected portal in a web deployment. Incoming verification mail is never automatically forwarded.

- **Separate identity per service:** A connected app receives an admin-assigned, random five-word alias instead of the student's real email address.
- **No raw address in the roster database:** DynamoDB stores an **AWS KMS HMAC-256** digest (`WL#v1#<hmac>`) for lookup. It is pseudonymous, not anonymous. SES and the school mail system still handle real addresses, and staff should protect their local roster and mapping files.
- **15-minute retrieval window:** The app stops serving a message after expiry, even if physical deletion runs later. When `emailPull` is enabled without `webPortal` or `emailConcierge`, new records retain extracted verification fields and routing metadata rather than the subject and body.
- **Lockout-free two-phase rotation:** Rotate any user's alias for a single system with a dual-active grace window without touching other systems or breaking passkeys.
- **Three independent, composable student interfaces:** Toggle `webPortal`, `emailPull`, and `emailConcierge` independently in any combination (one, two, or all three—no rigid `-only` or `both` presets). Quick setup automatically generates fresh 48-bit random endpoints (`web-<12hex>`, `pull-<12hex>`, `ask-<12hex>`) unless you specify explicit custom names—never falling back to constant defaults like `mailbox.`, `myinbox`, or `helper`—and `npm run randomize-endpoints` lets you rotate any enabled endpoint anytime before `cdk deploy`.

---

## Full End-to-End Demo

Watch the complete walkthrough covering all three independent student interfaces—deterministic email pull (`emailPull`), the passkey-protected web portal (`webPortal`), and the Zero-PII AI Email Concierge (`emailConcierge`)—running end to end on Amazon SES and AWS Serverless:

[![Watch the Full End-to-End Demo on YouTube](https://img.youtube.com/vi/9_fbLqJKpEM/maxresdefault.jpg)](https://youtu.be/9_fbLqJKpEM)

[Watch the full walkthrough on YouTube](https://youtu.be/9_fbLqJKpEM)

---

## Why not just use centralized SSO everywhere?

A common question is: *why not federate every app through a single SAML/OIDC identity provider?* In practice, centralized SSO is often impossible across real-world ecosystems:

- **No central IdP access or approval:** Instructors, project leads, and small teams rarely have permission to register external or experimental tools in an institutional Entra ID, Okta, or Shibboleth tenant.
- **Third-party SaaS you don't own:** Many vendor sandboxes and lab tools either lack SAML/OIDC support or gate it behind enterprise pricing tiers.
- **Legacy systems:** Older apps were built strictly around email-and-password, OTP, and forgot-password links and cannot be rewritten for SSO.

Because it operates at the email layer, **AWS Zero-PII Alias Inbox** can work without downstream code changes when a service accepts the alias and its verification sender and link destinations can be approved.

---

## Closed-loop per-system isolation & two-phase rotation

![How Closed-Loop Zero-PII Aliases and Two-Phase Rotation Work](images/infographic-closed-loop-rotation.jpg)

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

![AWS Zero-PII Alias Inbox — Serverless Architecture & 3 Independent Interfaces](images/aws-architecture-diagram.jpg)

1. **Plane 1 — Public Web, Auth & Real-Time Push (`webPortal: true`):**
   - **Amazon Route 53 + AWS Certificate Manager (ACM) + Amazon CloudFront + Amazon S3 (OAC):** Serves a zero-framework HTML/TypeScript/CSS portal on an auto-randomized subdomain (`web-<12hex>.<zoneName>` unless a custom non-guessable `--web-subdomain` is provided) with strict CSP (`default-src 'self'`, plus wildcard in-region `wss://*.appsync-realtime-api.us-east-1.amazonaws.com` when real-time push is enabled so zero AWS tenant IDs leak before sign-in), HSTS, `X-Frame-Options: DENY`, and `no-referrer`.
   - **Optional AWS WAF:** When `captchaProtection: true`, WAF enforces CAPTCHA on `/api/email-code/start` and recovery bursts plus IP rate limits on `/api/*`.
   - **Runtime origin-proof via AWS Secrets Manager:** CloudFront attaches an `x-mailbox-origin-proof` header stored in Secrets Manager; `StudentApi` verifies it with `timingSafeEqual` so attackers cannot bypass WAF by calling API Gateway directly.
   - **Passwordless WebAuthn Passkeys + optional 8-digit Email OTP:** `__Host-mailbox` cookies (`Secure; HttpOnly; SameSite=Strict`), atomic 5-guess / 5-minute OTP caps, and boolean-only `GET /api/config` login-UI switches (never exposing service email addresses or AppSync hostnames before sign-in).
   - **Real-time push via AWS AppSync Events (`realtimeEvents: true`, `$0.00/mo` fixed idle cost):** Public `GET /api/config` exposes only `realtimeEnabled: true` while CloudFront CSP uses the wildcard `wss://*.appsync-realtime-api.us-east-1.amazonaws.com`; authenticated `POST /api/realtime/token` returns the AppSync hostnames and a 15-minute subscribe-only token (keeping cookies out of WebSocket headers and AWS tenant IDs private until sign-in), `RealtimeAuthorizer` checks `RT#*` + `ACCOUNT#*` read-only, the `inbox` namespace `onSubscribe` handler locks each browser to `/inbox/<accountId>`, and `MailProcessor` alone holds IAM `appsync:EventPublish` to emit a payload-free `{"type":"new-mail"}` signal.
2. **Plane 2 — Isolated Staff Admin & Zero-PII Outbound Feedback (Always On):**
   - Dedicated `StaffApi` HTTP API with **AWS IAM (SigV4)** authorization. `AdminImport` and `AllowlistExport` hash emails in Lambda RAM via **AWS KMS `GenerateMac` (`HMAC_256`)** and enforce `dynamodb:LeadingKeys` IAM scoping (`StudentApi` has zero write access to `ALIAS#*`).
   - All outbound-sending Lambdas (`AdminImport`, `StudentApi`, `EmailPull`, `ConciergeProcessor`) restrict IAM `ses:Recipients` strictly to `*@<schoolDomain>` (`ForAllValues:StringLike` + `Null: false`) and lock `ses:FromAddress` to their exact sender address.
3. **Plane 3 — Closed-Loop Alias Inbound & 15-Minute Expiry (Always On):**
   - **Amazon SES** enforces TLS + spam/virus scanning on Receipt Rule #1 (`@<mailDomain>`) and runs `MailAdmission` synchronously (`RequestResponse`) **before** staging bytes in `RawStaging` S3—rejecting duplicate-`From` smuggling, DMARC/spam/virus failures, inactive aliases, or mismatched senders (`STOP_RULE`).
   - `MailProcessor` parses staged MIME via `mailparser` + `html-to-text`, extracts verification codes and allowlisted HTTPS links, writes to `ShortLivedMessages` (15-min cutoff + TTL), publishes the payload-free AppSync Events / optional SQS `PushNotifier` signal, and deletes the raw S3 object immediately. When `emailPull` is enabled without `webPortal` or `emailConcierge`, new records omit subject and body text (`PULL_VERIFICATION_ONLY=true`).
   - **Amazon EventBridge** triggers `Cleanup` every 5 minutes to purge expired DynamoDB records and orphaned S3 objects.
4. **Plane 4A — Deterministic Email Retrieval (`emailPull: true`, Zero S3 / Zero Bedrock):**
   - SES Receipt Rule #2 matches the explicitly configured non-guessable `PullAddress` (`<pullLocalPart>@<mailDomain>`, 6–32 chars, zero fallback) and invokes `EmailPull` synchronously with **metadata only** (no S3 staging, no Bedrock). Enforces DMARC/SPF/spam/virus `PASS`, aligned `Return-Path === From`, a **pre-KMS 60/min fleet circuit breaker** (`RATE#PULL#MIN#*`), KMS HMAC lookup, and atomic 1/min per-account cooldown, returning active aliases and up to 10 unexpired codes/links.
5. **Plane 4B — AI Email Concierge (`emailConcierge: true`):**
   - SES Receipt Rule #3 routes the separate configured non-guessable `ConciergeAddress` (`<conciergeLocalPart>@<mailDomain>`, 6–32 chars, zero fallback) through `ConciergeAdmission` → `RawStaging` S3 → `ConciergeProcessor` (Strands Agents SDK + Amazon Ergo 1.0 / Nova 2 Lite + pinned Amazon Bedrock Guardrail). When both `emailPull` and `emailConcierge` are enabled, their local parts must differ and their pipelines stay completely isolated on top of the shared KMS + DynamoDB core. See [Part 2](blog-part2-ai-email-concierge.md).

### Student workflow without a web portal

Staff import the roster and reserve aliases. A student emails the deployment's configured `PullAddress` from their approved school address; no command or special subject is required. The handler checks SES sender and malware verdicts, requires the envelope sender to match `From`, enforces a pre-KMS fleet circuit breaker, and uses the keyed roster lookup. The first valid request activates a pending account. The reply goes only to the matched school address, ignoring `Reply-To`, with one reply attempt per account per minute.

The school mailbox is now part of the authentication boundary. A delivered reply can outlive the app's 15-minute window; deleting a message from the app does not remove that reply or invalidate the service's code. Test from each school's actual mail gateway before rollout. [Part 3](blog-part3-email-only-inbox.md) explains how to choose between email and web retrieval.

### Cryptographic endpoint randomization: zero constant defaults and why it is safer

Hardcoded default endpoints (`mailbox.example.edu`, `myinbox@`, `helper@`) turn every deployment into a predictable target for automated scanners. AWS Zero-PII Alias Inbox enforces one rule across every student interface: **"unless specified, auto-random — never a default constant."**

- **How it works:** In `scripts/deploy-mailbox.ts`, any enabled interface (`--web`, `--pull`, `--concierge`) without an explicit custom flag (`--web-subdomain`, `--pull-local-part`, `--concierge-local-part`) automatically generates a fresh **48-bit cryptographic random identifier** (`web-<12hex>`, `pull-<12hex>`, `ask-<12hex>`). Common or guessable names (`mailbox`, `myinbox`, `helper`, `portal`, `login`, `admin`, `support`, `verify`, etc.) are rejected, and Lambda handlers fail closed if their required environment variables are missing. Any enabled combination can be rotated in one command with `npm run randomize-endpoints -- mailbox.config.json [--web] [--pull] [--concierge] [--all] [--dry-run]`, followed by `npx cdk deploy StudentMailbox -c config=mailbox.config.json`.
- **Why email endpoints (`pull-<12hex>@`, `ask-<12hex>@`) are much safer:** Amazon SES receipt rules live privately inside AWS and never appear in DNS or Certificate Transparency (CT) logs. Removing guessable defaults (`myinbox@`, `helper@`) eliminates opportunistic bot/scanner probing and cuts Lambda, KMS, S3, and Bedrock flood surface. Neither address is ever shipped in `web/` or returned by unauthenticated `GET /api/config` (which returns boolean switches only, while CloudFront CSP uses the wildcard in-region host `wss://*.appsync-realtime-api.us-east-1.amazonaws.com` so zero AWS tenant IDs leak before login). Rotating either address is an instant cutover with zero impact on student accounts, aliases, passkeys, DynamoDB, or KMS.
- **Why the web endpoint (`web-<12hex>.<zoneName>`) is safer — and its honest security boundary:** Randomizing the portal subdomain eliminates predictable `mailbox.` / `portal.` targets, resists Route 53 DNS enumeration (Route 53 disables `AXFR`, and 48-bit random labels cannot be brute-forced over DNS), and makes retiring a spammed URL easy. Be honest about the boundary: public ACM certificates are logged in global Certificate Transparency (CT) logs (`crt.sh`), and rotating `webDomain` changes the WebAuthn `rpID` (requiring students to re-register passkeys after `cdk deploy`, while accounts, aliases, and school email-code sign-in remain intact). Real web defense therefore still rests on **AWS WAF**, **Secrets Manager Origin Proof**, **passkey / allowlisted OTP authentication**, and **boolean-only `/api/config`**.

| Endpoint | Where it appears publicly | Why randomization helps | Honest boundary & rotation impact |
| - | - | - | - |
| **Email (`pull-<12hex>@`, `ask-<12hex>@`)** | Nowhere (SES receipt rules are private inside AWS; absent from DNS, CT logs, `web/`, and `GET /api/config`) | Eliminates opportunistic `myinbox@` / `helper@` scanner probing and cuts Lambda, KMS, S3, and Bedrock flood surface | Instant cutover with zero impact on student accounts, aliases, passkeys, DynamoDB, or KMS |
| **Web (`web-<12hex>.<zoneName>`)** | Public ACM certificate appears in global CT logs (`crt.sh`); hidden from DNS enumeration (Route 53 disables `AXFR`) | Eliminates predictable `mailbox.` / `portal.` targets, defeats DNS brute-forcing, and makes retiring a spammed URL easy | Rotating `webDomain` changes WebAuthn `rpID` (passkey re-enrollment required); real defense rests on WAF, Secrets Manager Origin Proof, passkey/OTP auth, and boolean-only `/api/config` |

### Zero-PII SES bounce, complaint & sending-pacing controls

Protecting Amazon SES reputation without storing PII or linking identities across systems requires handling **both** directions cleanly:

- **Downstream apps to aliases (often SES-to-SES):** Because aliases are receive-only and never forward to external ISPs, downstream senders do not trigger consumer complaint loops. When a retiring alias expires or is revoked, `MailAdmission` returns `STOP_RULE` (silent drop) instead of a 550 bounce—preventing backscatter and protecting SES-to-SES sender bounce rates. Each alias maps to one `(user, system)` pair, so delivery telemetry on System A can never correlate to System B or the user's real email.
- **Our SES to real school inboxes (invites, OTPs, rotation notices, retrieval and concierge replies):**
  - **Proactive pacing:** Batch invitations and rotation notices enforce a server-side **10-second per-domain pacing slot** (`RATE#SCHOOLINVITE#<sha256(domain)>`) so institutional mail gateways (such as Microsoft 365 or Cisco IronPort) are never hit with burst-triggered soft bounces or spam throttling.
  - **Reactive Zero-PII suppression:** All outbound `SendEmail` calls tag a dedicated **SES Configuration Set** (`SendingConfigurationSet` with `BOUNCES_AND_COMPLAINTS` suppression) that streams `BOUNCE` and `COMPLAINT` events over TLS-only **Amazon SNS** to a least-privilege `FeedbackProcessor` Lambda (`kms:GenerateMac`, `GetItem` on `WL#*`, `UpdateItem` on `ACCOUNT#*`—zero access to `ALIAS#*`). On a **permanent bounce** (ignoring transient soft bounces) or **complaint**, `FeedbackProcessor` hashes the recipient email in RAM via KMS HMAC-256, sets `mailSuppressed = true` on the opaque `ACCOUNT#<id>`, and discards the raw payload. All outbound sends (and Bedrock concierge calls) immediately skip suppressed accounts until an admin clears suppression with `--unsuppress`.

---

## Web portal experience

The sign-in screen offers passwordless passkey login and an expandable 8-digit email-code fallback. Public `GET /api/config` returns only boolean login-UI switches and never exposes service email addresses or AppSync hostnames before sign-in—students receive `PullAddress` or `ConciergeAddress` privately from staff or invitation emails:

![Sign-in screen with Passkey and Email Code options](https://raw.githubusercontent.com/wongcyrus/aws-zero-pii-alias-inbox/main/docs/images/ui-sign-in.png)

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
# Combine any of the 3 independent interfaces (auto-randomizes every enabled endpoint unless specified; zero constant defaults)
AWS_PROFILE=your-profile npm run deploy:mailbox -- example.edu --pull
AWS_PROFILE=your-profile npm run deploy:mailbox -- example.edu --pull --concierge
AWS_PROFILE=your-profile npm run deploy:mailbox -- example.edu --web
AWS_PROFILE=your-profile npm run deploy:mailbox -- example.edu --web --pull --concierge

# Or supply explicit custom non-guessable labels/local parts (6-32 chars):
AWS_PROFILE=your-profile npm run deploy:mailbox -- example.edu --web --web-subdomain web-5m8x2q --pull --pull-local-part pull-7k4m2p --concierge --concierge-local-part ask-9q3w8n
```

</SimpleTab>

<SimpleTab name="Advanced CDK Deploy">

```bash
# Optional: rotate any enabled endpoint combination in mailbox.config.json (add --dry-run to preview)
npm run randomize-endpoints -- mailbox.config.json --pull --concierge
# Or rotate all enabled endpoints including webDomain (note: changes WebAuthn rpID):
npm run randomize-endpoints -- mailbox.config.json --all --dry-run

# Apply updated endpoints or override interface booleans directly
npm run build
npx cdk diff -c config=mailbox.config.json -c webPortal=false -c emailPull=true -c emailConcierge=false
npx cdk deploy StudentMailbox -c config=mailbox.config.json
```

</SimpleTab>

</SimpleTabs>

Disabling `webPortal` on an existing deployment removes the student site and push registrations while retaining accounts, aliases, and the staff API. Note that rotating `webDomain` with `npm run randomize-endpoints -- mailbox.config.json --web` (or `--all`) changes the WebAuthn Relying Party ID (`rpID`), so students must re-register passkeys after `cdk deploy`, and ACM certificates for `webDomain` still appear in public Certificate Transparency logs (randomization prevents guessing predictable defaults rather than hiding the host from CT monitors). Confirm the active SES rule set and check the real mail path before switching students over. See the [setup and migration instructions](../README.md#deterministic-email-pull-emailpull-true).

| AWS Resource (Zero Free Tier, `us-east-1`) | Shared Core | + `emailPull` | + `emailConcierge` | + `webPortal` |
| - | - | - | - | - |
| **AWS KMS** (1 HMAC-256 key) | $1.00/mo | — | — | — |
| **Amazon Route 53** (1 public hosted zone) | $0.50/mo | — | — | — |
| **Amazon CloudWatch** (alarms at $0.10 each) | $0.30/mo | — | +$0.10/mo | — |
| **AWS Secrets Manager** (web origin proof) | — | — | — | +$0.40/mo |
| **AWS WAF** (ACL + 4 rules through Jan 2027 / protected distribution from Feb 2027) | — | — | — | +$9.00 / ≈+$7.30/mo |
| **Fixed baseline subtotal** | **$1.80/mo** | **+$0.00/mo** | **+$0.10/mo** | **+$9.40 / ≈+$7.70/mo** |

Add the shared core (`$1.80/mo`) plus whichever independent flags you enable (assuming WAF enabled and Web Push off when `webPortal: true`, zero Free Tier):
- **`emailPull` alone:** **`$1.80/mo`** fixed (usage only; no student web endpoint or Bedrock)
- **`emailConcierge` alone**, or **`emailPull + emailConcierge`:** **`$1.90/mo`** fixed (+ SES & Bedrock usage)
- **`webPortal` alone**, or **`webPortal + emailPull`:** **`$11.20/mo`** through Jan 2027 (**`≈$9.50/mo`** from Feb 2027)
- **`webPortal + emailConcierge`**, or **all three (`webPortal + emailPull + emailConcierge`):** **`$11.30/mo`** through Jan 2027 (**`≈$9.60/mo`** from Feb 2027)

Usage, storage, SES chunks, AppSync Events connections, optional Web Push, and Bedrock tokens are billed on top of the fixed baseline. See the [cost guide](costs.md) for the full unit-rate breakdown.

---

## Next: Part 2 & Part 3

- **[Part 2: Hands-On with Amazon Ergo 1.0 — AI Email Concierge](blog-part2-ai-email-concierge.md):** Covers the optional `emailConcierge` interface, account-scoped Strands tools, Bedrock Guardrails, and why its non-guessable address stays separate from `emailPull`.
- **[Part 3: An Email Inbox You Only Use When You Need It](blog-part3-email-only-inbox.md):** Deep dive into deterministic, metadata-only `emailPull` retrieval and how to compose `webPortal`, `emailPull`, and `emailConcierge` for your security and budget goals.
