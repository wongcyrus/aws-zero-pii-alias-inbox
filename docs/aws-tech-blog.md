# Building a Passkey-Protected, Receive-Only Verification Inbox on Amazon SES and AWS Serverless

*By the Engineering Team | Categories: Amazon SES, AWS Serverless, Security, Identity & Compliance, AWS CDK*

When schools, bootcamps, or workshops ask learners to sign up for external cloud labs and developer tools, participants are routinely forced to hand out their real institutional email addresses to dozens of third-party services. On the flip side, building a full webmail system introduces spam exposure, long-term PII storage, phishing risk, and high operational overhead.

**AWS SES Alias Inbox** solves this with a focused, serverless architecture on AWS: every invited participant gets a single stable, random five-word alias (such as `cedar-harbor-quartz-linen-orbit@inbox.example.edu`) backed by a receive-only, passkey-protected web inbox. Only authenticated verification codes and allowlisted HTTPS sign-in links from approved senders are displayed, every message vanishes automatically **15 minutes after receipt**, and the application database never stores raw institutional email addresses—only an **AWS KMS HMAC-256** digest.

In this post, we walk through the serverless AWS architecture, the security hardening decisions behind every control plane, the human-centered UX design (with real application captures), and the ~$10/month cost profile for a small pilot.

---

## Architecture overview

A core design principle of AWS SES Alias Inbox is **strict separation of entry paths and blast radii**. Public web traffic, IAM-authenticated staff operations, and inbound SMTP mail never share the same trust boundary or throttling pool.

![AWS SES Alias Inbox Serverless Architecture](images/aws-architecture-diagram.jpg)

The AWS CDK stack (`us-east-1`, where CloudFront certificates and Amazon SES inbound receiving operate together) partitions the workload into three serverless planes:

### 1. Public web & authentication plane
- **Amazon Route 53 & AWS Certificate Manager (ACM):** Terminates TLS 1.2+ on a dedicated web subdomain (`https://mailbox.example.edu`) without touching the parent domain's existing web or mail records.
- **Amazon CloudFront & AWS WAF:** Serves the static web assets from a private **Amazon S3** bucket via Origin Access Control (OAC) with a strict Content Security Policy (`default-src 'self'; frame-ancestors 'none'; object-src 'none'; form-action 'self'`). AWS WAF protects the distribution with:
  - Mandatory **CAPTCHA** on `POST /api/email-code/start` and `/captcha.html`
  - Burst **CAPTCHA** (30 requests per 5 minutes per IP) on `POST /api/email/start`
  - An IP-based **rate-limit block** (120 `POST` requests per 5 minutes per IP) across `/api/*` to prevent unauthenticated DynamoDB write amplification
- **Origin-proof enforcement with AWS Secrets Manager:** CloudFront attaches a high-entropy `x-mailbox-origin-proof` header when forwarding `/api/*` requests to the public **Amazon API Gateway (HTTP API)**. Rather than baking that secret into plaintext Lambda environment variables, the `StudentApi` **AWS Lambda** function retrieves and caches the secret directly from **AWS Secrets Manager** at runtime and verifies it using constant-time comparison (`crypto.timingSafeEqual`). Direct calls to API Gateway that try to bypass CloudFront and AWS WAF receive `403 Forbidden`.
- **Passwordless WebAuthn Passkeys + optional Email Code fallback:** Sessions use `__Host-mailbox` cookies (`Secure; HttpOnly; SameSite=Strict`), strict `Origin` header validation, and `application/json` content-type enforcement.

### 2. Isolated staff administration plane
- **Dedicated `StaffApi` HTTP API Gateway:** Staff allowlist imports, invitations, revocations, and roster mapping exports live on a **separate** API Gateway HTTP API with its own stage throttle and **AWS IAM (SigV4)** authorizer (`HttpIamAuthorizer`). A public traffic spike on `/api/*` can never starve staff administrative actions.
- **Zero raw PII in DynamoDB:** Both `AdminImport` and `AllowlistExport` Lambda functions normalize email addresses and derive a keyed lookup token (`WL#v1#<base64url>`) via **AWS KMS `GenerateMac` (`HMAC_256`)**. The application database holds only the pseudonymous HMAC, account state (`pending` → `active` → `disabled`), and assigned alias.
- **Least-privilege DynamoDB IAM policies:** Every Lambda role is restricted with `dynamodb:LeadingKeys` IAM condition keys (`ForAllValues:StringLike` plus `Null: false`) so functions can only touch their exact key prefixes (for example, `AllowlistExport` has strictly `dynamodb:GetItem` on `WL#*` and `ACCOUNT#*` and `kms:GenerateMac`—zero write permissions).

### 3. Inbound mail, 15-minute expiry & zero-content Web Push plane
- **Amazon SES Receiving with synchronous pre-staging admission:** The SES receipt rule requires TLS, runs spam and virus scanning, and invokes the `MailAdmission` Lambda synchronously (`RequestResponse`) **before** any bytes touch Amazon S3. Messages that fail DMARC (`PASS`), spam (`PASS`), virus (`PASS`), single-recipient alias lookup, or approved-sender domain matching return `STOP_RULE` and are dropped immediately.
- **Transient S3 staging & strict extraction:** Admitted mail (capped at 256 KB) is staged briefly in a private, unversioned S3 bucket, parsed by `MailProcessor`, and **deleted immediately** upon completion. Only messages containing an unambiguous verification code or an allowlisted HTTPS link (strict host, exact/subtree path prefix, no credentials, no ports, no percent-encoded path traversal) are saved to the `ShortLivedMessages` **Amazon DynamoDB** table with a 15-minute expiry. HTML-only emails are converted to plain text; remote images, scripts, and attachments are never rendered.
- **Deterministic expiry cleanup:** The API filters out expired messages immediately at 15 minutes, while an **Amazon EventBridge** schedule triggers the `Cleanup` Lambda every 5 minutes to physically purge expired DynamoDB items and any orphaned S3 staging objects (with DynamoDB TTL and S3 lifecycle rules as defense-in-depth fallbacks).
- **Opt-in, payload-free Web Push:** When enabled, `MailProcessor` enqueues only `{ id, expiresAt }` to an **Amazon SQS** queue (`WebPushQueue`). A separate `PushNotifier` Lambda reads the VAPID seed from Secrets Manager and sends an **empty-payload** VAPID push notification to allowlisted browser push endpoints (`fcm.googleapis.com`, `updates.push.services.mozilla.com`, `*.push.apple.com`, `*.notify.windows.com`). The browser displays a generic *"New mail in your Alias Inbox"* alert—never leaking codes, senders, or aliases through third-party push relays.

---

## Security hardening deep dive

During a thorough security review of the codebase, we identified and fixed several subtle authentication, concurrency, and infrastructure vulnerabilities worth highlighting for anyone building serverless auth systems on AWS:

| Security area | Risk identified | Defensive fix implemented |
| :--- | :--- | :--- |
| **Invitation & recovery link binding** | `startRegistration` and `finishRegistration` only validated `input.email` when present (`!== undefined`), allowing anyone with a leaked `#verify=` link to omit `email`, skip ownership verification, and suppress the victim's alias-copy email alert. | Made `matchingSchoolEmail` mandatory on all `enroll` and `email-recovery` start/finish calls. |
| **Pseudonymity / KMS oracle protection** | `POST /api/email/alias` and `POST /api/passkey/register/start` ran `matchingSchoolEmail` (KMS HMAC + DynamoDB lookup) before any rate limit, allowing a stolen session or 7-day invite token to brute-force which real email owns an alias. | Added atomic DynamoDB attempt caps (`RATE#ALIAS_TRY#` per hour and `attempts` on `VERIFY#` records) checked **before** invoking KMS. |
| **OTP brute-force race condition** | `checkOtp` read `attempts` with `GetItem` and incremented only after a mismatch, allowing parallel requests to exceed the 5-guess cap before the counter updated. | Replaced with an atomic `UpdateCommand` (`ADD attempts :one` with `ConditionExpression: "attribute_exists(pk) AND expiresAt > :time AND attempts < :limit"`) returning `ALL_NEW` **before** verifying the HMAC. |
| **Origin-proof secret handling** | Passing `.secretValue.unsafeUnwrap()` into Lambda environment variables exposed the WAF-bypass header in plaintext to any principal with `lambda:GetFunctionConfiguration`. | Switched `StudentApi` to fetch and cache `EDGE_ORIGIN_PROOF_SECRET` from Secrets Manager via IAM `secretsmanager:GetSecretValue`. |
| **Control-plane throttle isolation** | Public `/api/*` and IAM `/staff/*` shared one API Gateway stage throttle (`50 req/s`), letting unauthenticated bursts throttle staff imports/revocations. | Separated `/staff/*` onto a dedicated `StaffApi` HTTP API and added a WAF IP rate-based block rule on `POST /api/*`. |
| **Push endpoint lock cleanup** | `deletePushDevice` removed the device from `DEVICES#<id>` but left `ENDPOINT#<hash>` locked to the old account for 90 days, blocking re-registration on shared devices. | Granted scoped `dynamodb:DeleteItem` on `ENDPOINT#*` and conditionally deleted `ENDPOINT#<hash>` (`#owner = :id`) atomically on opt-out. |

---

## Designing a human-centered UI (zero frameworks, strict CSP)

Security tools fail when their UI fights human intuition. The initial prototype masked email inputs with `type="password"` (making typos invisible behind anti-enumeration error messages), scattered notifications and account settings above and below the inbox with nested `<details>` accordions, and omitted basic essentials like a one-click **Copy code** button or live expiry countdowns.

We redesigned the entire frontend in vanilla HTML, TypeScript, and CSS—with zero third-party UI frameworks, zero inline scripts/styles, automatic light and dark color schemes, WCAG-friendly touch targets, and full compatibility with `default-src 'self'` CSP.

### Clear, intent-based sign-in grouping

On the sign-out screen, returning users immediately see **Sign in** with Passkey as the primary action and Email code grouped cleanly right beneath an `OR` divider. Onboarding instructions (**First time here?**) and **Lost your passkey? Recover your account** (combining email recovery and saved recovery codes, with an accessible `Show`/`Hide` toggle) sit cleanly below as secondary cards.

![Sign-in screen with Passkey and Email Code grouped cleanly](images/ui-sign-in.png)

When signing in with an email code, visible `type="email"` validation lets users verify their address before requesting a code. Submitting transitions cleanly into **Step 2**, displaying the target address, an 8-digit `autocomplete="one-time-code"` field, an inline resend cooldown timer, and a **Change email** escape hatch so users are never stuck fighting two overlapping forms.

![Email code verification Step 2 with cooldown timer and Change email option](images/ui-email-code.png)

### Action-first inbox & unified settings

Once signed in, the interface follows the exact priority order a user cares about:

1. **Your alias address:** Clearly labeled, monospace, selectable, with instant `"Copied!"` feedback.
2. **Verification emails:** Front and center with a manual **Refresh** button (alongside 5-second auto-polling), live per-message **expiry badges** (`Expires in 14m`, turning urgent in the final 2 minutes), prominent extracted codes with one-click **Copy code** buttons, and verified HTTPS links clearly separated from the plain-text body.
3. **Settings & security:** Notifications (with live status pill), Passkeys (context-aware: *"Set up a passkey"* for OTP-only accounts vs. *"Add a backup passkey"*), and **Email me my alias** are grouped together as flat, scannable rows below the inbox—no nested accordions.

![Signed-in Alias Inbox in Light Mode showing alias card, verification codes, live expiry, and unified settings](images/ui-inbox-light.png)

Both light and dark themes adapt automatically to `prefers-color-scheme`. When a user enrolls or recovers a passkey, a high-contrast **Save your recovery code** alert pins cleanly at the top of the inbox until dismissed.

![Signed-in Alias Inbox in Dark Mode with one-time recovery code banner and expanded Passkey settings](images/ui-inbox-dark.png)

---

## Deploying and testing locally

You can validate TypeScript types, unit/security tests, CDK synthesis, and the full end-to-end headless Chrome integration test (with a virtual WebAuthn authenticator and in-memory AWS mocks) without touching an AWS account:

```sh
npm ci
npm run typecheck
npm test
npm run test:browser
CDK_DEFAULT_ACCOUNT=111111111111 npm run synth -- -c config=mailbox.config.example.json --quiet
```

To deploy to an AWS account with an existing Route 53 public hosted zone:

```sh
# Quick setup (provisions mailbox.<domain> and @inbox.<domain> in us-east-1)
AWS_PROFILE=your-profile npm run deploy:mailbox -- example.edu

# Import a roster and send paced 7-day invitations
npm run import-allowlist -- students.csv 'ALLOWLIST_ENDPOINT_OUTPUT' --invite

# Export the private alias-to-email mapping locally (roster admin IAM role only)
npm run export-allowlist -- students.csv 'ALLOWLIST_EXPORT_ENDPOINT_OUTPUT' class-map.csv
```

---

## Monthly cost estimate

Because every tier scales to zero when idle—Lambda, HTTP API Gateway, DynamoDB on-demand, S3, SQS, and SES—fixed baseline costs dominate a small pilot (~100,000 web requests and ~1,000 inbound/outbound emails per month):

| AWS service | Estimated monthly cost (pilot) |
| :--- | ---: |
| **AWS WAF** (WebACL + CAPTCHA & rate-limit rules) | ~$7.36–$7.46 |
| **AWS KMS** (1 customer-managed HMAC-256 key) | $1.00 |
| **Route 53** (1 public hosted zone) | $0.50 |
| **AWS Secrets Manager** (origin-proof secret) | $0.40 |
| **Amazon SES** (1,000 inbound + 1,000 outbound emails) | ~$0.29–$0.35 |
| **HTTP API Gateway, DynamoDB, Lambda** (before free tier) | ~$0.16 |
| **Estimated total** | **~$9.75–$9.90 / month** |

*(See [docs/costs.md](costs.md) for detailed pricing notes and budget alert recommendations.)*

---

## Conclusion

By combining Amazon SES receipt-rule admission Lambdas, KMS HMAC pseudonymization, isolated IAM and public HTTP APIs, CloudFront + AWS WAF, and a clean WebAuthn-first frontend, **AWS SES Alias Inbox** delivers a practical privacy shield for verification emails at roughly $10/month—without storing raw user email addresses or managing a single server.
