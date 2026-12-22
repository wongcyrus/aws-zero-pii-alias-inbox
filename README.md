# AWS Zero-PII Alias Inbox

![AWS Zero-PII Alias Inbox logo](web/logo.svg)

A verification inbox built on Amazon Simple Email Service (Amazon SES). Give each classroom service a different random alias instead of your school address. Students can retrieve short-lived verification messages through a passkey-protected web inbox or by emailing a configured non-guessable pull address (`<pullLocalPart>@<mailDomain>`). An optional AI helper uses a separate configured address (`<conciergeLocalPart>@<mailDomain>`). Staff manage aliases, rotation, and encrypted offline disaster recovery.

Amazon SES receives mail sent to an alias and sends invitations, sign-in codes, rotation notices, and alias copies to approved addresses. When `emailConcierge: true` is enabled, users can also email the deployment's configured assistant address (`<conciergeLocalPart>@<mailDomain>`, required with no guessable default) directly from their school inbox to retrieve their aliases or recent verification codes without logging into the web portal—while never storing their real email address.

Enrollment is administrator-managed: administrators import approved email addresses and invite users. The system processes those addresses during upload and verification, but the application database stores a KMS-generated HMAC instead of the address.

**Need to match an alias to an invited address?** Follow [Get the email mapping (admin only)](#get-the-email-mapping-admin-only).

**Want to see how it works?** See the [AWS architecture and flow diagrams](docs/architecture.md) for deployment, invitations, sign-in, roster export, mail expiry, and the Zero-PII AI Email Concierge.

**Looking for the AWS Builder Center blog series?**
- **Part 1:** [Building a Closed-Loop Zero-PII Alias Inbox on Amazon SES and AWS Serverless](https://builder.aws.com/content/3NbdRyXs427ycP4y83VCy8gIHRn/part-1-building-a-closed-loop-zero-pii-alias-inbox-on-amazon-ses-and-aws-serverless) ([Markdown source](docs/blog-part1-zero-pii-alias-inbox.md))
- **Part 2:** [Hands-On with Amazon Ergo 1.0 — Building a Zero-PII AI Email Concierge on Amazon SES and Strands Agents](https://builder.aws.com/content/3NbeMiR217mH5T3xqGS5NgfcIDL/part-2-hands-on-with-amazon-ergo-10-building-a-zero-pii-ai-email-concierge-on-amazon-ses-and-strands-agents) ([Markdown source](docs/blog-part2-ai-email-concierge.md), inspired by [Answer customer email with Amazon SES and Amazon Bedrock AgentCore](https://aws.amazon.com/blogs/messaging-and-targeting/answer-customer-email-with-amazon-ses-and-amazon-bedrock-agentcore/))
- [Full combined single-page article](docs/aws-tech-blog.md)
- **Part 3:** [An Email Inbox You Only Use When You Need It](https://builder.aws.com/content/3NoGWMlDF2DSgRaheOJh6k3Wyif/part-3-an-email-inbox-you-only-use-when-you-need-it) ([Markdown source](docs/blog-part3-email-only-inbox.md)) — deep dive into deterministic `emailPull` retrieval and composing `webPortal`, `emailPull`, and `emailConcierge`.

**Full Demo Video:** Watch the [full end-to-end walkthrough on YouTube](https://youtu.be/9_fbLqJKpEM) covering all three independent student interfaces: deterministic email pull (`emailPull`), the passkey web portal (`webPortal`), and the Zero-PII AI Email Concierge (`emailConcierge`).

**Planning a budget?** See the [AWS cost estimate](docs/costs.md) for baseline charges, example usage, Bedrock concierge estimates, and the WAF pricing change.

## Run locally

Use Node.js 22 or later. These checks do not contact AWS:

```sh
npm ci
npm run typecheck
npm test
CDK_DEFAULT_ACCOUNT=111111111111 npm run synth -- -c config=mailbox.config.example.json --quiet
```

Tests check the synthesized infrastructure and exercise the allowlist and verification handlers with simulated AWS responses. They do not prove live SES delivery or browser passkey compatibility.

Run `npm run test:browser` for a headless Chrome integration test. Install Google Chrome or set `CHROME_BIN` to a compatible Chrome/Chromium executable. The test serves the built app on loopback and uses a virtual WebAuthn authenticator, synthetic addresses, and in-memory AWS responses. It covers CSV import, invitation and alias-copy email contents, passkey and school-code sign-in, roster export, inbound code/link extraction and expiry, recovery, and revocation. It does not contact AWS or send real mail.

## Deploy

Keep real domain names, hosted zone IDs, and approved sender domains in the ignored `mailbox.config.json` or `config/private/`. Only commit the placeholder example. CDK templates, diffs, and deployment outputs can contain these details; keep them local and out of shared logs, issues, and pull requests.

### Independent student interfaces & required settings

Three student interfaces are **independent boolean toggles** in `mailbox.config.json` (`webPortal`, `emailPull`, `emailConcierge`)—enable any combination of one, two, or all three (at least one must be `true`, with zero defaults or fallbacks):

| Interface flag | What it provisions | Required settings when `true` | Incremental fixed cost (Zero Free Tier) |
| :--- | :--- | :--- | ---: |
| **`webPortal`** | Passkey / optional email-OTP Web Portal (CloudFront, WAF, Secrets Manager, AppSync Events, optional Web Push) | `webDomain` | **+$9.40/mo** through Jan 2027 (**≈+$7.70/mo** from Feb 2027) |
| **`emailPull`** | Deterministic, metadata-only email retrieval (`EmailPull`, no S3 request staging or Bedrock) | `pullLocalPart` (6–32 chars, non-guessable) | **$0.00/mo** fixed (usage only) |
| **`emailConcierge`** | Zero-PII AI Email Concierge (Strands Agents + Amazon Bedrock + Guardrail) | `conciergeLocalPart` (6–32 chars, non-guessable, must differ from `pullLocalPart`) | **+$0.10/mo** fixed (1 CloudWatch alarm + usage) |

All deployments share the core alias pipeline, KMS HMAC key, Route 53 hosted zone, staff IAM API, and SES bounce/complaint feedback pipeline (**$1.80/mo** fixed baseline). See [docs/costs.md](docs/costs.md) for the exact breakdown across combinations.

**Prerequisites:**
- Deploy in `us-east-1` with an existing public Route 53 hosted zone delegated for `zoneName`, and set `zoneId`, `zoneName`, `mailDomain`, `schoolDomains`, `systems`, `senders`, plus explicit `webPortal`, `emailPull`, `emailConcierge` booleans.
- Amazon SES production sending access in `us-east-1` (sandbox restricts outbound replies/invitations to verified addresses).
- When `emailPull: true`: Test from each school's real mail system before rollout. Pull requires SES DMARC, SPF, spam, and virus `PASS`, no DKIM `FAIL`, and a matching envelope sender and From address. Gateways that rewrite the envelope or yield DMARC `GRAY` may not work.
- When `emailConcierge: true`: Amazon Bedrock access to `conciergeModelId` in `us-east-1` and `schoolDomains` with valid SPF records.

### Quick setup: provide only your domain

With Node.js 22+, AWS CLI v2, `npm ci` already run, and an authenticated deployment profile, combine any of `--web`, `--pull`, and `--concierge`. **Every enabled endpoint is automatically randomized with 48-bit cryptographic randomness (`web-<12hex>`, `pull-<12hex>`, `ask-<12hex>`) unless you specify an explicit custom value—there are never constant defaults like `mailbox.`, `myinbox`, or `helper`:**

```sh
# Any single interface, pair, or all three (auto-randomized endpoints by default; zero constant defaults):
AWS_PROFILE=your-profile npm run deploy:mailbox -- example.edu --web
AWS_PROFILE=your-profile npm run deploy:mailbox -- example.edu --pull
AWS_PROFILE=your-profile npm run deploy:mailbox -- example.edu --concierge --model-mode ergo
AWS_PROFILE=your-profile npm run deploy:mailbox -- example.edu --web --pull
AWS_PROFILE=your-profile npm run deploy:mailbox -- example.edu --pull --concierge
AWS_PROFILE=your-profile npm run deploy:mailbox -- example.edu --web --pull --concierge --model-mode nova2-ergo-fallback

# Or specify explicit custom non-guessable names (6-32 chars; predictable defaults like mailbox/portal/myinbox/helper are rejected):
AWS_PROFILE=your-profile npm run deploy:mailbox -- example.edu --web --web-subdomain web-5m8x2q --pull --pull-local-part pull-7k4m2p --concierge --concierge-local-part ask-9q3w8n
```

In the selected AWS account, the command finds the domain's existing public Route 53 zone and checks delegation, bootstraps CDK if needed, builds and shows the CDK diff, then deploys in `us-east-1`. CDK provisions `https://<web-subdomain>.example.edu` (when `--web` is set—auto-randomized `web-<12hex>.example.edu` unless `--web-subdomain` is passed) with TLS and CAPTCHA protection, and `@inbox.example.edu` with SES, MX, DKIM, and DMARC. The command activates the inbox's dedicated SES receipt rule set and checks that it is active. It leaves the parent domain's web and mail records alone. Generated configs and staff endpoint outputs stay under `cdk.out-private/domain-setup/`. Rerunning quick setup with the same domain and flags reuses the saved endpoints from `cdk.out-private/domain-setup/<account>.json` idempotently; for ongoing endpoint rotation, copy that config to `mailbox.config.json` and use `npm run randomize-endpoints` + `npx cdk deploy`.

Quick setup is for unused subdomains and an account with no existing SES receiving setup in `us-east-1`. It stops on conflicts rather than replacing DNS, an active rule set, or a stack installed through the advanced path. If your domain isn't already delegated to Route 53, [set up its public hosted zone](#if-you-dont-have-a-public-hosted-zone) first. Use an AWS Region/account that meets your school's data location requirements.

### Deterministic email pull (`emailPull: true`)

For an existing deployment, toggle `webPortal`, `emailPull`, and `emailConcierge` in your private config (or override via `-c`) and review the diff before deploying:

```sh
npm run build
npx cdk diff -c config=mailbox.config.json -c webPortal=false -c emailPull=true -c emailConcierge=false
npx cdk deploy -c config=mailbox.config.json -c webPortal=false -c emailPull=true -c emailConcierge=false
```

Setting `webPortal=false` removes the student website and push registrations, if present, while retaining accounts, aliases, the staff API, and the verification message table. Verify the active SES rule set and make sure no earlier shared rule stages or intercepts mail for the inbox domain. Use the `PullAddress` stack output to tell students where to write.

1. Staff imports addresses and reserves aliases using the existing roster CLI. `--invite` is optional; it sends instructions instead of a web enrollment link when `webPortal` is disabled.
2. A student sends an email from their approved school inbox to the configured `PullAddress` (`<pullLocalPart>@<mailDomain>`). No subject or command is needed. The first authenticated request activates their reserved aliases. When `emailConcierge: true` is also enabled, questions go to the separate `ConciergeAddress`.
3. The reply lists active aliases and up to ten recent, unexpired verification codes or approved links. Verification mail expires after 15 minutes. Incoming service mail never triggers a reply to a student; they must send a new pull request to retrieve it.

The pull request body is never staged or read. The address from the authenticated request is used in memory for the keyed roster lookup and sent to SES as the reply recipient; `Reply-To` is ignored. Unknown, revoked, suppressed, automated, and throttled requests receive no reply. Requests are limited to one reply attempt per account per minute (plus a pre-KMS 60/min fleet circuit breaker). If a reply fails, wait a minute and send a new request. When `emailPull` is enabled without `webPortal` or `emailConcierge`, new service-message records retain only the extracted verification fields and routing metadata, not the raw subject or body. Existing messages may retain their former fields until expiry. Replies remain in the school's mailbox under its retention policy; SES may also retain bounce or complaint suppression records.

The default invitation domain is exactly `example.edu`, and the only approved inbound sender is the project's own SES sender for the six-digit test below. For other student email domains or external services, copy the generated config to `mailbox.config.json`, customize those policies, and deploy using the advanced path thereafter. Rerunning quick setup checks or resumes SES activation; it does not redeploy an existing stack. AWS still controls SES production sending approval; the sandbox restricts outbound invitations to verified recipients. Wait for DKIM and DNS propagation, then import your roster and run the live inbound test before relying on the inbox.

### Advanced deployment

1. Copy `mailbox.config.example.json` to `mailbox.config.json` and enter the existing public Route 53 hosted zone ID and name, two unused subdomains, exact school email domains, and approved sender profiles. This stack deploys in `us-east-1` for the CloudFront certificate and SES receiving. Check school data location requirements before deploying.
2. Check the [active SES receipt rule set](https://docs.aws.amazon.com/ses/latest/APIReference/API_DescribeActiveReceiptRuleSet.html) in that account and Region. If it already handles other domains, put its name in `activeReceiptRuleSet` and make sure no existing rule or catch-all matches the new inbox subdomain. Otherwise, use a dedicated receiving account. The application adds a rule only for the inbox subdomain and does not change the active rule set. It does not change the parent domain's MX record.
3. Use your AWS profile, bootstrap if necessary, then review the changes:

   ```sh
   export AWS_PROFILE=your-profile
   npx cdk bootstrap aws://YOUR_ACCOUNT_ID/us-east-1
   npm run build
   npx cdk synth --strict -c config=mailbox.config.json
   npx cdk diff -c config=mailbox.config.json
   npx cdk deploy -c config=mailbox.config.json
   # Optional: override interface flags or concierge model mode from CLI
   npx cdk deploy -c config=mailbox.config.json -c webPortal=false -c emailPull=true -c emailConcierge=true -c modelMode=nova2-ergo-fallback
   ```

4. If you did not specify an existing active rule set, check again that the Region has no active mail setup before activating the newly created one:

   ```sh
   aws ses describe-active-receipt-rule-set --region us-east-1
   aws ses set-active-receipt-rule-set --region us-east-1 --rule-set-name student-mailbox
   ```

   Wait for SES domain verification and DKIM DNS propagation. Obtain [SES production sending access](https://docs.aws.amazon.com/ses/latest/dg/request-production-access.html) for verification emails to arbitrary allowlisted school recipients; sending sandbox restrictions still apply. Configure alarm notifications and run a test with an actual school inbox and a supported sender before the first class.

An approved sender profile matches an authenticated From domain and requires SES DMARC, spam, and virus checks to pass. A sender pattern like `*.example.org` matches subdomains, not `example.org` itself. Use wildcards only when you trust all matching senders. An exact match wins over a wildcard; otherwise, the most specific wildcard wins. For links, specify exact HTTPS hosts and paths; a path ending in `/` permits that subtree. Choose only dedicated authentication endpoints, not general redirect or link-tracking endpoints. Codes must be accompanied by a verification, sign-in, or similar label. Unsupported templates are discarded rather than displayed as raw email.

When a message contains a supported code or link, the inbox displays its original subject and plain-text body for up to 15 minutes. If an email only has an HTML body, the parser converts it to plain text. Formatting and images are not displayed, and no remote images or attachments are loaded. Long text is clipped, and any personal details included by the sender can be visible in that text. Only an extracted link that passes the sender's allowlist is clickable.

### Optional Zero-PII AI Email Concierge

Set `"emailConcierge": true` in your private `mailbox.config.json` and choose `"conciergeModelMode"` (`"ergo"`, `"nova2"`, or `"nova2-ergo-fallback"`) to enable a zero-login conversational email assistant built with **Strands Agents TypeScript SDK** (`@strands-agents/sdk`) and **Amazon Bedrock**:
- **`ergo`** *(default)*: **Amazon Ergo 1.0** (`us.amazon.ergo-1.0`)
- **`nova2`**: **Amazon Nova 2 Lite** (`us.amazon.nova-2-lite-v1:0`)
- **`nova2-ergo-fallback`**: Tries **Amazon Nova 2 Lite** first and automatically escalates to **Amazon Ergo 1.0** whenever Nova 2 Lite **cannot answer the request** (invokes `escalate_to_advanced_model`, returns an empty/inability reply detected by `modelCannotAnswer()`, hits `maxTokens`/`limitTurns`/`contentFiltered`, or fails tool validation) or encounters throttling/runtime error—before falling back to the `$0` deterministic summary, with IAM scoped strictly to those two models.

- **Non-guessable, private addressing (never published on the web page):** When enabled, `conciergeLocalPart` must be explicitly configured (6–32 chars; common/reserved names like `helper`, `myinbox`, `admin`, `support`, `verify` are rejected with zero fallback). Public `GET /api/config` returns only boolean login-UI switches and never exposes service email addresses or AppSync hostnames before sign-in; students receive `PullAddress` or `ConciergeAddress` privately from staff or in invitation emails.
- **Anti-spoofing & loop protection:** A lightweight 18 KB `ConciergeAdmission` Lambda requires `spfVerdict === "PASS"`, `dkimVerdict !== "FAIL"`, `spamVerdict === "PASS"`, `virusVerdict === "PASS"`, exact `schoolDomains` match, strict `Return-Path === From` envelope alignment (with enterprise BATV normalization), and rejects `Auto-Submitted` / `Precedence` loop headers—working cleanly even when institutional domains publish `DMARC p=none` (`dmarcVerdict: GRAY`). Replies go strictly to the verified `From` address (`Reply-To` is ignored).
- **Zero-PII, Bedrock Guardrails & prompt-injection isolation:** The sender's school email exists only in Lambda RAM to compute `WL#v1#HMAC_KMS(fromEmail)` → opaque `account.id`, is scrubbed from subject/body before calling Strands, and staged raw MIME in S3 is deleted in `finally`. Server-bound read-only Zod tools (`list_my_aliases`, `get_recent_messages`, `get_service_help`, plus `escalate_to_advanced_model` in fallback mode) bind `account.id` in closure and never accept user identifiers from the model. By default (`conciergeGuardrail: true`, `$0` fixed idle cost), CDK provisions an immutable **Amazon Bedrock Guardrail** (`PROMPT_ATTACK: HIGH`, content filters, plus Denied Topics blocking coding/homework and general chat/translation) wired natively into Strands `BedrockModel.guardrailConfig` (`trace: "disabled"`, least-privilege `bedrock:ApplyGuardrail`), paired with a strict scope-lock system prompt so off-topic abuse is refused and never escalated across models. Allowlisted `pending` accounts auto-activate on their first authenticated email. See [docs/architecture.md](docs/architecture.md#ai-email-concierge-agent-design--defense-in-depth-protection) for the full agent design diagram and threat-to-control matrix.
- **Rate & token limits (with `$0` non-LLM fallbacks):** Tunable via `conciergeLimits` in `mailbox.config.json`:
  - Per-user & global request caps (`cooldownSeconds: 30`, `maxRequestsPerHour: 15`, `maxRequestsPerDay: 50`, `globalMaxRequestsPerDay: 1000`) — sends a helpful `$0` non-LLM rate-limit reminder (capped at 1 per 10 minutes per user) with the web portal link; unknown/disabled senders are silently dropped.
  - Per-user & global LLM token caps (`maxInputChars: 1200`, `maxOutputTokens: 1024`, `maxToolTurns: 3`, `maxTokensPerUserPerDay: 15000`, `globalMaxTokensPerDay: 300000`) enforced via DynamoDB TTL counters and Strands `InvokeLimits` — falls back to a `$0` deterministic plain-text summary when the daily token budget is exhausted or Bedrock is unavailable.

### Cryptographic endpoint randomization & rotation (why it is safer)

In `mailbox.config.json`, `webDomain`, `pullLocalPart`, and `conciergeLocalPart` have **zero constant defaults or fallbacks**—"unless specified, auto-random, never a default constant." In `scripts/deploy-mailbox.ts`, any enabled interface (`--web`, `--pull`, `--concierge`) without an explicit custom flag (`--web-subdomain`, `--pull-local-part`, `--concierge-local-part`) automatically generates a fresh **48-bit cryptographic random identifier** (`web-<12hex>`, `pull-<12hex>`, `ask-<12hex>`). Common or guessable names (`mailbox`, `myinbox`, `helper`, `portal`, `login`, `admin`, `support`, `verify`, and other reserved labels) are rejected at config/CLI validation time, and the Lambda handlers fail closed if their environment variables are missing.

**Why it is safer (honest threat model):**

- **Email endpoints (`pull-<12hex>@<mailDomain>`, `ask-<12hex>@<mailDomain>`):**
  - **Private inside AWS:** Amazon SES receipt rules never appear in public DNS records or Certificate Transparency (CT) logs. Removing guessable defaults (`myinbox@`, `helper@`) eliminates opportunistic bot/scanner probing and reduces Lambda, KMS, S3, and Bedrock flood surface.
  - **Zero pre-login leakage:** Neither address is ever shipped in `web/` or returned by unauthenticated `GET /api/config` (which returns boolean login-UI switches only, while CloudFront's CSP uses the wildcard in-region AppSync Events host `wss://*.appsync-realtime-api.us-east-1.amazonaws.com` so zero AWS tenant IDs leak before login). Students receive `PullAddress` or `ConciergeAddress` privately from staff or in invitation emails.
  - **Instant, zero-impact rotation:** Rotating `--pull` or `--concierge` is an immediate cutover—the old address stops matching the SES receipt rule right away—with zero impact on student accounts, aliases, passkeys, DynamoDB tables, or KMS keys.
- **Web endpoint (`web-<12hex>.<zoneName>`):**
  - **Eliminates predictable targets & resists DNS enumeration:** Replaces guessable `mailbox.` / `portal.` hostnames, resists Route 53 DNS enumeration (Route 53 disables zone transfers / `AXFR`, and 48-bit random labels cannot be brute-forced over DNS), and makes retiring a spammed URL straightforward.
  - **Honest security boundary:** Public ACM TLS certificates are recorded in global Certificate Transparency (CT) logs (such as `crt.sh`), and rotating `webDomain` changes the WebAuthn Relying Party ID (`rpID`), requiring students to re-register passkeys after `cdk deploy` (their accounts, aliases, and school email-code sign-in remain intact). Real web defense therefore still rests on **AWS WAF**, the **Secrets Manager origin-proof header**, **WebAuthn passkey / allowlisted OTP authentication**, and **boolean-only `/api/config`**.

To rotate any combination of enabled endpoints in your private `mailbox.config.json` in one command:

```sh
# 1. Rotate email service addresses only (zero passkey impact; add --dry-run to preview first)
npm run randomize-endpoints -- mailbox.config.json --pull --concierge

# Or rotate any combination including webDomain (or preview with --dry-run):
npm run randomize-endpoints -- mailbox.config.json --all
npm run randomize-endpoints -- mailbox.config.json --web --dry-run

# 2. Redeploy (updates SES receipt rules, IAM ses:FromAddress locks, ACM/CloudFront/Route 53, and Lambda env vars in sync)
npx cdk deploy StudentMailbox -c config=mailbox.config.json
```

`npm run randomize-endpoints` validates the file with `parseConfig`, updates only the requested enabled targets while preserving all other fields, writes atomically with mode `0600`, and fails clearly if you request a disabled interface.

### Optional browser notifications & real-time inbox push (AWS AppSync Events)

Whenever `webPortal: true` is enabled, live inbox updates use **AWS AppSync Events** (`realtimeEvents: true` by default, `$0.00/mo` fixed idle cost, `$0.08 / 1M` connection-minutes) instead of 5-second HTTP polling. Public `GET /api/config` exposes only a `realtimeEnabled: true` boolean switch and CloudFront's Content Security Policy uses the wildcard in-region host `wss://*.appsync-realtime-api.us-east-1.amazonaws.com` (never exposing AWS AppSync tenant IDs or service email addresses before sign-in); after sign-in, authenticated `POST /api/realtime/token` returns the AppSync hostnames alongside a short-lived (15-min), per-account rate-limited subscribe-only token (keeping the `__Host-mailbox` cookie out of WebSocket headers), `RealtimeAuthorizer` verifies active account + matching `epoch` (60s cache TTL, read-only on `RT#*` and `ACCOUNT#*`), the `inbox` namespace `onSubscribe` handler locks every browser strictly to `/inbox/<accountId>` (blocking cross-student and wildcard subscriptions), and `MailProcessor` alone holds IAM `appsync:EventPublish` to send a payload-free `{"type":"new-mail"}` signal (zero PII or OTPs over WebSocket).

Set `"webPush": true` in your private config and redeploy to enable opt-in Web Push. In a supported browser, sign in, select **Manage** next to **Notifications**, and choose **Enable notifications on this device**. On iPhone and iPad, add the inbox to the Home Screen first and open it from there. Use notifications only on personal devices: signing out does not stop them. To turn them off, use the same section on that device or block notifications in browser settings.

The browser shows a generic **New mail in your Alias Inbox** alert. It opens the inbox but never includes the alias, sender, verification code, or reset link. AWS stores the browser subscription against the internal account ID, not a real email address or phone number. Each account can enable up to five devices; registrations expire after 90 days and can be enabled again. Revocation and passkey recovery make old subscriptions ineligible. Browser push delivery is best-effort; AWS bills separately for the queue, Lambda, device table, secret, and related usage. Web Push uses service-managed encryption and does not add a customer-managed KMS key. The existing roster HMAC key is separate and unchanged. Do not rotate or replace the VAPID seed without planning to re-enroll devices.

For a live check, enable notifications on a personal test device, close the inbox tab, and send a [supported test message](#live-inbound-test-with-the-projects-ses-sender) to an active alias. Confirm the generic alert opens the inbox and shows no message contents itself. Turn off notifications and repeat; the code should still reach the inbox without an alert.

### Live inbound test with the project's SES sender

1. If your mail subdomain is dedicated to this project and has no existing DMARC record, set `manageSenderDmarc` to `true` in the private config and deploy. CDK adds a Route 53 TXT record at `_dmarc.<mailDomain>` with `v=DMARC1; p=quarantine`. It does not change the parent domain. If you already manage a DMARC record for the mail subdomain elsewhere, leave this setting off and maintain that record in its current stack or DNS configuration. Never create two DMARC records at the same name.
2. Verify that the TXT record resolves publicly and that the SES sending identity has successful DKIM signing. To send from `verify@<mailDomain>`, add an exact approved sender profile for `<mailDomain>` with a `codeLength` of `6` if it isn't already covered. **An allowlisted From domain alone is not enough:** SES can report DMARC `GRAY` when the domain has no DMARC policy or uses `p=none`, and the admission Lambda requires `PASS`.
3. Use SES to send a plain-text message with a subject and `Your verification code is: 123456` from that verified sender to an **active** alias. Open **Your inbox** as that alias's owner and confirm that its subject, text, and code appear, then disappear 15 minutes after receipt. SES accepting the outbound send does not prove inbound admission.

### If you don't have a public hosted zone

1. In Route 53, choose **Hosted zones → Create hosted zone**. Enter the domain you own and select **Public hosted zone**. Use an existing public zone if you find one in the correct AWS account; do not create a duplicate.
2. Before changing nameservers at your registrar, copy or import existing DNS records from your previous provider into the new zone. Keep the new zone's own apex NS and SOA records. Plan the migration separately if your domain uses DNSSEC. Then set the registrar's nameservers to the four assigned by Route 53 and verify delegation and existing mail locally before deployment.
3. Put the new hosted zone ID in your ignored config's `zoneId`. Check `aws ses describe-active-receipt-rule-set --region us-east-1 --query Metadata.Name --output text`. If there is an active set, put its name in `activeReceiptRuleSet` so CDK adds to it rather than creating a separate set. These are private deployment values.

## Import and revoke

Use an authorized teacher or staff AWS IAM/SSO role. Grant it only `execute-api:Invoke` on the `AllowlistInvokeArn` stack output; no direct access to DynamoDB, S3, or KMS is needed. The importer signs requests to the `AllowlistEndpoint` output and never sends the file to any other endpoint.

```csv
email
example.student@students.example.edu
```

```sh
npm run import-allowlist -- students.csv 'ALLOWLIST_ENDPOINT_OUTPUT' --system classroom-app
npm run import-allowlist -- students.csv 'ALLOWLIST_ENDPOINT_OUTPUT' --system classroom-app --invite
npm run import-allowlist -- selected-students.csv 'ALLOWLIST_ENDPOINT_OUTPUT' --system classroom-app --resend-invite
npm run import-allowlist -- students.csv 'ALLOWLIST_ENDPOINT_OUTPUT' --system classroom-app --rotate --grace-days 7 --notify
npm run import-allowlist -- students.csv 'ALLOWLIST_ENDPOINT_OUTPUT' --system classroom-app --cutover
npm run import-allowlist -- leaving-students.csv 'ALLOWLIST_ENDPOINT_OUTPUT' --revoke
npm run import-allowlist -- fixed-students.csv 'ALLOWLIST_ENDPOINT_OUTPUT' --unsuppress
```

Outbound SES sends (invitations, rotation notices, sign-in codes, alias copies, and concierge replies) use a dedicated **SES Configuration Set** (`SendingConfigurationSet`) with bounce/complaint suppression enabled and an SNS event destination routed to `FeedbackProcessor`. On any permanent bounce or complaint, `FeedbackProcessor` hashes the recipient email **in Lambda RAM** via KMS HMAC-256 (`WL#v1#...`), marks the opaque `ACCOUNT#<id>` suppressed (`mailSuppressed = true`) without storing the email or linking aliases, and immediately stops future outbound sends (and Bedrock calls) until an admin clears suppression with `--unsuppress`.

### Offline encrypted backup and cross-account DR

Durable account state (`Accounts` table + `mailbox.config.json`) can be backed up offline with AES-256-GCM + `scrypt` (excluding the disposable 15-minute mailbox) and restored to the same account or re-keyed into a new AWS account:

```sh
npm run backup-state -- --mappings outputs/class-map.csv
npm run restore-state -- backups/state-TIMESTAMP.bak.enc
npm run restore-state -- backups/state-TIMESTAMP.bak.enc --mappings outputs/class-map.csv --apply
```

CSV uploads reserve aliases and are idempotent. They report status by row without exposing aliases or listing students. Use `--invite` to reserve the batch first, then send seven-day enrollment invitations to students who haven't activated their mailbox. The API allows one invitation per school domain every ten seconds across all batches. The CLI waits on the teacher's computer between single-recipient requests; AWS Lambda processes each request and Amazon SES sends the email. Keep the command running until it finishes. If interrupted, rerun `--invite`: it skips students with a current invitation attempt. If delivery could not be confirmed or a student needs another copy before expiry, use `--resend-invite` on a CSV containing only those students. The school can still delay or quarantine mail, so test a small batch first.

### One classroom address per school email

The first import atomically reserves one random five-word alias for the school address. Repeated rows, overlapping class rosters, and concurrent imports reuse the same account and alias. The lookup is a KMS-generated HMAC of the school address after trimming whitespace and converting to lowercase. The domain must match a configured school domain exactly; dots and `+` suffixes are not collapsed.

The rule is **one alias per school email, not one alias per person**. If the school gives a student two eligible addresses, the app cannot tell that they belong to the same person. Import only the official address from the roster. Students cannot create aliases themselves, and signing in, adding a passkey, or recovering access does not create another alias.

The app does not save the CSV; handle the source file under the school's data policy. Revocation blocks new mail and future sign-ins and invalidates existing sessions. Re-import does not re-enable a revoked address or recycle its alias. Check for reassigned school addresses before imports and disable old mappings before the school reassigns an address.

## Get the email mapping (admin only)

There is no export button on the student site. A roster admin runs the read-only export from a terminal and shares the resulting CSV privately with the teacher. The export does not send emails, change accounts, or list the full database. It looks up only the school addresses in your input file.

1. Reuse the original import CSV or make `class-roster.csv` with an `email` header and one official school address per row:

   ```csv
   email
   example.student@students.example.edu
   ```

2. From the project root, sign in with the roster admin AWS profile. It needs `execute-api:Invoke` on the `AllowlistExportInvokeArn` stack output, which is separate from permission to import students. If you have the local deployment outputs file, run:

   ```sh
   npm run export-allowlist -- class-roster.csv \
     "$(node -p 'require("./cdk.out-private/deployment-outputs.json").StudentMailbox.AllowlistExportEndpoint')" \
     class-map.csv
   ```

   If you don't have that file, get `AllowlistExportEndpoint` from **CloudFormation > StudentMailbox > Outputs** in `us-east-1`, or ask the stack administrator for it if you can't view the stack. Pass that URL as the second argument. Use the export URL, not `AllowlistEndpoint` or the student website.

3. Open `outputs/class-map.csv`. The columns are `temporary_email`, `school_email`, and `status`. The file includes reserved (`pending`) and claimed (`active`) addresses; unknown or revoked addresses are skipped. Rerun the same command to refresh the file. A successful export replaces the existing mapping; a failed fetch leaves the previous CSV unchanged. Reopen or refresh the CSV in your spreadsheet to see the latest statuses.

4. In Excel, import the CSV into a sheet named `class-map`. If cell `A2` on another sheet contains the student's temporary address, use this exact-match lookup to get the school address:

   ```excel
   =VLOOKUP(A2,'class-map'!$A:$B,2,FALSE)
   ```

This file identifies students. Keep it in approved, access-controlled school storage, share it only with the relevant teacher, and don't upload it to services where students use their aliases. Delete it when no longer needed under the school's policy.

## Student access

Use your **school email** to receive the teacher's invitation and optional sign-in codes. Give classroom services your **random mailbox address**, not your school email.

See the [sign-in sequence diagram](docs/architecture.md#passkey-and-email-code-sign-in) for what the browser, device, and server do in each flow.

```text
Administrator CSV import -> reserves one alias -> sends the invitation
    |
    +-- Set up a passkey: open invitation -> create passkey -> open mailbox
    |   Next time: Sign in with a passkey -> choose saved passkey -> open mailbox
    |
    +-- If enabled: Sign in with an email code -> request code
        Invited email address -> receive code -> enter it in the same tab
        Unknown or uninvited address -> no email, same on-screen message
```

### Passkey setup and sign-in

Only staff can issue enrollment invitations. A teacher's invitation is tied to the reserved account, is single-use, and expires after seven days. The setup page asks for the original school address and checks any address supplied against the account. Treat the invitation link as a credential: it is not protected by a second, fresh email code. Do not forward it.

The passkey is bound to the mailbox website. The server stores its credential ID and public key against an internal account ID; the password manager can display the alias as its label. **Sign in with a passkey** verifies a signed challenge and opens the account linked to the saved credential. It ignores the school-email input and sends no email. Without a valid saved passkey, this button cannot sign the student in. Passkey sessions last eight hours.

Students can add a backup passkey or use a one-time printed recovery code to register a replacement and invalidate old passkeys and sessions. The setup flow can email a copy of the classroom address to the matching school inbox. A signed-in student can also request a copy; this email contains the address and site URL, not a sign-in link or recovery credential.

### Email code sign-in

With `schoolEmailOtp` enabled, only addresses invited by an administrator can receive a sign-in code. **Send me a sign-in code** requests an eight-digit code for that account. The same on-screen message appears whether a code was sent or not, so it does not reveal who is invited or confirm delivery. The code is single-use, expires in five minutes, permits at most five guesses, and must be entered in the same tab as the request. The server limits sends to once per minute and five times per clock hour per account. The configuration names and the export's `school_email` column keep their existing spelling for compatibility; they apply to any configured organization, not just schools.

A successful first sign-in by code activates the already reserved alias. The student can add their first passkey later, but a code cannot replace an existing passkey. Code sessions last one hour and give access to the classroom inbox, so anyone who controls the corresponding school inbox can use this fallback. This is separate from `schoolEmailRecovery`, which permits resetting classroom passkeys and is off by default. For students invited before code sign-in was introduced, rerun `--invite` to enable eligibility without changing the alias or resending an invitation to an active account.

## Privacy and message retention

School addresses go to SES when sending invitations, sign-in codes, or alias copies. The application's database keeps the HMAC mapping, not the raw address. That mapping is pseudonymous, not anonymous. Services that use classroom aliases do not receive school addresses from the application.

The API hides messages 15 minutes after SES receipt. A five-minute cleanup job physically removes expired items and orphaned raw mail; S3 lifecycle and DynamoDB TTL are fallbacks, not minute-level guarantees. Raw MIME is encrypted, unversioned, and normally deleted as soon as processing completes. Neither raw mail nor extracted messages are backed up. Durable account data and the KMS HMAC key are retained on stack deletion. Plan a key migration or a fresh import before retiring the HMAC key; historical HMACs cannot be rederived without the original school addresses.

## AWS WAF CAPTCHA

Set `captchaProtection` to `true` to protect the CloudFront site. Every email-code send request requires a valid AWS WAF CAPTCHA token, starting with the first request. Select **Verify you are human** to open the puzzle in a new tab. After solving it, choose **Continue to email sign-in** to open the email field directly, or return to the original tab. If verification expires while entering an address, the field stays visible, but sending is disabled until verification succeeds again. WAF accepts a solved token for five minutes, so it may not show a new puzzle during that time. The separate email-recovery send route, if enabled, is challenged only during bursts (30 requests per IP per five-minute window). Passkey sign-in and the IAM-only staff routes aren't challenged. Request sampling is off; WAF publishes counts to CloudWatch instead.

When enabling this on an existing live stack, deploy first with `-c stageEdgeOrigin=true` and verify the site still serves `/api/config` through CloudFront. Then deploy without that flag. This stages the CloudFront origin header before the student API starts requiring it. In the final state, direct student API calls without the shared origin proof return `403`; the staff API remains available through IAM. Treat the CloudFront origin configuration and student Lambda environment as privileged because they hold the origin proof. Standard AWS WAF and Secrets Manager charges apply.
