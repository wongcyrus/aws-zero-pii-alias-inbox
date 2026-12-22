# AWS Zero-PII Alias Inbox architecture and flows

- [AWS architecture](#aws-architecture)
- [Cryptographic endpoint randomization & threat model](#cryptographic-endpoint-randomization--threat-model)
- [Alias provisioning and account states](#alias-provisioning-and-account-states)
- [Passkey and email code sign-in](#passkey-and-email-code-sign-in)
- [Admin-only roster export](#admin-only-roster-export)
- [Inbound mail and expiry](#inbound-mail-and-expiry)
- [Deterministic email retrieval](#deterministic-email-retrieval)
- [Zero-PII AI Email Concierge (opt-in)](#zero-pii-ai-email-concierge-opt-in)
- [AI Email Concierge agent design & defense-in-depth protection](#ai-email-concierge-agent-design--defense-in-depth-protection)

## AWS architecture

![AWS Zero-PII Alias Inbox — Serverless Architecture & 3 Independent Interfaces](images/aws-architecture-diagram.jpg)

The site, staff API, inbound verification email, deterministic email pull (`emailPull`), and opt-in AI Email Concierge (`emailConcierge`) have separate entry paths. WAF covers requests to CloudFront, not inbound SMTP or the direct IAM-authenticated staff routes.

Enable any combination of the three independent student interfaces (`webPortal`, `emailPull`, `emailConcierge`) in `mailbox.config.json` or with `-c webPortal=... -c emailPull=... -c emailConcierge=...` (at least one must be `true`; see [independent student interfaces](../README.md#independent-student-interfaces--required-settings)). When `webPortal` is `false`, CloudFront, WAF, the student HTTP API, AppSync Events, and Web Push are omitted completely. `webDomain`, `pullLocalPart`, and `conciergeLocalPart` have zero constant defaults—quick setup (`scripts/deploy-mailbox.ts`) automatically generates fresh 48-bit random identifiers (`web-<12hex>`, `pull-<12hex>`, `ask-<12hex>`) unless explicit non-guessable overrides are supplied, and Lambda handlers fail closed if their environment variables are missing. The staff API and per-system alias pipeline remain in every deployment.

```mermaid
flowchart LR
    Browser["Student browser"] -->|"HTTPS"| CDN["CloudFront + optional AWS WAF"]
    DNS["Route 53<br/>Site records and mail MX"] -.-> CDN
    TLS["ACM certificate"] -.-> CDN
    CDN -->|"Static site through origin access control"| Site["Private S3 web assets"]
    CDN -->|"/api/*"| API["Student HTTP API Gateway"]
    Secret["Secrets Manager<br/>Shared origin proof"] -.-> CDN
    Secret -.-> Student
    Staff["Staff or roster admin CLI"] -->|"IAM-signed /staff requests"| StaffAPI["Staff HTTP API Gateway"]
    API -->|"Student routes"| Student["Student Lambda"]
    StaffAPI -->|"Separate IAM routes"| Admin["Import and export Lambdas"]
    Student --> State["DynamoDB<br/>Accounts and auth state"]
    Admin --> State
    Student --> KMS["KMS HMAC key"]
    Admin --> KMS
    Admin -->|"Import Lambda only: invites & rotation"| Sending["SES sending + Configuration Set<br/>10s/domain pacing & suppression"]
    Student -->|"Codes and alias copies"| Sending
    Sending --> School["School inbox"]
    Sending -->|"Bounce & Complaint events"| FeedbackSNS["Amazon SNS (TLS)"]
    FeedbackSNS --> Feedback["FeedbackProcessor Lambda<br/>KMS HMAC in RAM -> mailSuppressed"]
    Feedback --> KMS
    Feedback --> State
    Sender["Supported outside service"] -->|"SMTP to per-system alias"| Receiving["SES receiving"]
    DNS -.-> Receiving
    Receiving --> Pipeline["MailAdmission & MailProcessor Lambdas<br/>Private S3 mail staging"]
    Pipeline --> Messages["DynamoDB<br/>Short-lived messages (15m)"]
    Pipeline -->|"IAM EventPublish: payload-free new-mail"| AppSync["AWS AppSync Events<br/>inbox namespace (onSubscribe isolation)"]
    AppSync -->|"WSS new-mail signal (zero PII)"| Browser
    AppSync --> RTAuth["RealtimeAuthorizer Lambda<br/>Read-only RT#* + ACCOUNT#* check"]
    RTAuth --> State
    Student -->|"Read account inbox"| Messages
    School -->|"Optional (emailPull): pull-<random>@..."| PullRule["SES pull receipt rule<br/>Metadata-only (no S3 / Bedrock)"]
    PullRule --> EmailPull["EmailPull Lambda<br/>DMARC PASS + Pre-KMS 60/m breaker"]
    EmailPull --> KMS
    EmailPull --> State
    EmailPull --> Messages
    EmailPull -->|"Verified From only"| Sending
    School -->|"Optional (emailConcierge): ask-<random>@..."| ConciergeRule["SES concierge receipt rule"]
    ConciergeRule --> ConciergeGate["ConciergeAdmission Lambda<br/>SPF + aligned envelope + loop guard"]
    ConciergeGate --> Concierge["ConciergeProcessor Lambda<br/>Strands Agents SDK + rate/token limits"]
    Concierge --> KMS
    Concierge --> State
    Concierge --> Messages
    Concierge --> Bedrock["Amazon Bedrock<br/>Amazon Ergo 1.0 / Nova 2 Lite + Guardrail"]
    Concierge -->|"Threaded reply to verified From"| Sending
```

In the WAF-enabled configuration, CloudFront adds the shared origin proof on requests to API Gateway. The student Lambda requires it, so callers cannot bypass WAF by using the direct student API. Public `GET /api/config` returns only boolean UI switches, and CloudFront's CSP uses the wildcard in-region AppSync Events host `wss://*.appsync-realtime-api.us-east-1.amazonaws.com` so zero service email addresses or AWS tenant IDs leak before sign-in. The staff routes instead use IAM and grant separate permissions for import and export.

## Cryptographic endpoint randomization & threat model

The deployment model enforces **"unless specified, auto-random — never a default constant"** across all three student-facing endpoints:

- **Automatic 48-bit cryptographic generation:** In `scripts/deploy-mailbox.ts`, any enabled interface (`--web`, `--pull`, `--concierge`) without an explicit custom flag (`--web-subdomain`, `--pull-local-part`, `--concierge-local-part`) automatically generates a 48-bit random identifier (`web-<12hex>`, `pull-<12hex>`, `ask-<12hex>`). Common or guessable names (`mailbox`, `myinbox`, `helper`, `portal`, `login`, `admin`, `support`, `verify`, etc.) are rejected, and Lambda handlers fail closed if required environment variables are absent.
- **One-command rotation:** Run `npm run randomize-endpoints -- mailbox.config.json [--web] [--pull] [--concierge] [--all] [--dry-run]` followed by `npx cdk deploy StudentMailbox -c config=mailbox.config.json` to rotate any subset atomically while keeping SES receipt rules, IAM `ses:FromAddress` locks, ACM/CloudFront/Route 53 records, and Lambda environment variables in sync.

| Endpoint | Public visibility & enumeration posture | Rotation impact | Primary defense boundary |
| :--- | :--- | :--- | :--- |
| **Email (`pull-<12hex>@`, `ask-<12hex>@`)** | **Private inside AWS:** SES receipt rules never appear in DNS or Certificate Transparency (CT) logs, and neither address is ever exposed in `web/` or unauthenticated `GET /api/config`. Eliminates opportunistic `myinbox@`/`helper@` probing and trims Lambda, KMS, S3, and Bedrock flood surface. | **Instant cutover, zero user impact:** Accounts, aliases, passkeys, DynamoDB tables, and KMS keys are untouched. | Non-guessable SES receipt rule + SPF/DKIM/DMARC/envelope alignment + pre-KMS 60/min breaker + allowlist HMAC + rate/token budgets. |
| **Web (`web-<12hex>.<zoneName>`)** | Eliminates predictable `mailbox.` / `portal.` targets, resists Route 53 DNS enumeration (Route 53 disables `AXFR`; 48-bit random labels cannot be DNS brute-forced), and makes retiring a spammed URL easy. **Boundary:** Public ACM TLS certificates are logged in global CT logs (`crt.sh`). | **Passkey re-enrollment required:** Changing `webDomain` changes WebAuthn `rpID` (accounts, aliases, and school email-code sign-in remain intact). | **AWS WAF**, **Secrets Manager origin proof**, **WebAuthn passkey / allowlisted OTP auth**, and **boolean-only `GET /api/config`** (plus wildcard `wss://*.appsync-realtime-api.us-east-1.amazonaws.com` CSP). |

## Alias provisioning and account states

```mermaid
flowchart TD
    CSV["Staff import: official school email from roster"] --> Match{"Eligible school address?"}
    Match -->|"No"| Reject["Reject the row"]
    Match -->|"Yes"| Key["Normalize address and compute KMS HMAC"]
    Key --> Lookup{"Does the HMAC already have a record?"}
    Lookup -->|"Yes, enabled"| Reuse["Reuse the same alias"]
    Lookup -->|"Yes, revoked"| Disabled["Do not re-enable or issue another alias"]
    Lookup -->|"No"| Pending["Atomically reserve one alias<br/>Account starts pending"]
    Pending --> Invite["Staff invite: SES sends a seven-day link"]
    Reuse -->|"If still pending and invite is due"| Invite
    Invite -->|"Passkey enrollment or successful code sign-in, if enabled"| Active["Existing alias becomes active"]
    Pending -->|"Staff revoke"| Revoked["Account disabled<br/>Alias stays reserved"]
    Active -->|"Staff revoke"| Revoked
```

The uniqueness key is the normalized school address, not the student or the class. Repeated and concurrent imports reuse the same record. For batches, the CLI submits invitations one recipient at a time; the server enforces a ten-second spacing per school domain, and SES sends the email.

## Passkey and email code sign-in

```mermaid
sequenceDiagram
    participant B as Browser
    participant P as Device or password manager
    participant A as Student API
    participant S as SES and invited inbox

    alt Sign in with a saved passkey
        B->>A: Start WebAuthn sign-in with no email
        A-->>B: Return a fresh challenge
        B->>P: Ask for a passkey for this site
        P-->>B: Return selected credential ID and signed proof
        B->>A: Submit proof
        A->>A: Look up account by credential ID and verify signature
        A-->>B: Open that account with an eight-hour session if valid
    else Request an email code
        B->>A: Submit invited email address
        opt Account is invited and send limits allow it
            A->>S: Send an eight-digit code
        end
        A-->>B: Return a challenge and the same generic message
        B->>A: Submit code and challenge from the same tab
        A->>A: Verify and consume the code if valid
        A-->>B: Open the linked mailbox with a one-hour session if valid
    end
```

The passkey button ignores the school-email input and sends no email. The code flow is optional; a valid code can activate a pending mailbox but cannot replace an existing passkey. Codes expire after five minutes and allow at most five guesses.

## Admin-only roster export

```mermaid
flowchart LR
    Roster["Original roster CSV<br/>School emails"] --> CLI["Roster admin CLI"]
    CLI -->|"IAM-signed roster lookup"| API["Staff export API"]
    API --> Lambda["Export Lambda<br/>Compute HMAC and look up each row"]
    Lambda -->|"Read only"| State["DynamoDB<br/>Allowlist and account records"]
    Lambda -->|"Alias and status by row"| CLI
    CLI -->|"Join with school addresses locally"| Mapping["Private CSV<br/>Temporary email, school email, status"]
    Mapping --> Teacher["Authorized teacher<br/>Exact-match VLOOKUP"]
```

The API won't list the database or export raw school addresses. The CLI already has the source roster and builds the mapping locally. Unknown and revoked addresses are omitted. See [the README export instructions](../README.md#get-the-email-mapping-admin-only).

## Inbound mail and expiry

```mermaid
flowchart TD
    Send["Outside service emails an alias"] --> SES["SES receipt rule<br/>Requires TLS and scans the message"]
    SES --> Gate{"Admission Lambda<br/>Active recipient, approved sender,<br/>DMARC, spam and virus checks pass?"}
    Gate -->|"No"| Stop["Stop rule before S3 staging"]
    Gate -->|"Yes"| S3["Stage raw MIME in private S3"]
    S3 --> Process["SES invokes processing Lambda<br/>Read staged object and recheck account"]
    Process --> Extract{"Allowed code or HTTPS link?"}
    Extract -->|"Yes"| Store["Save extracted value in DynamoDB<br/>Expiry is 15 minutes after SES receipt"]
    Extract -->|"No"| Skip["Do not create a mailbox item"]
    Store --> Delete["Delete staged raw mail on normal completion"]
    Skip --> Delete
    Store --> Read["Student API displays only unexpired items"]
    Schedule["EventBridge every five minutes"] --> Cleanup["Cleanup Lambda removes expired items<br/>and orphaned raw mail"]
```

For accepted verification email, the inbox displays the subject and a bounded plain-text body (converted via `mailparser` and `html-to-text`), not the raw MIME, rendered HTML, or attachments. Only approved extracted links are clickable. The API enforces the 15-minute cutoff even if physical deletion has not run yet. DynamoDB TTL and the S3 lifecycle policy provide fallback cleanup.

For **outbound SES bounce and complaint handling**, every outbound send uses a dedicated `SendingConfigurationSet` (`BOUNCES_AND_COMPLAINTS` suppression) that streams `BOUNCE` and `COMPLAINT` events over a TLS-only SNS topic (`SendingFeedbackTopic`) to `FeedbackProcessor`. On permanent bounces (ignoring transient soft bounces) or complaints, `FeedbackProcessor` hashes the recipient in RAM via `KMS GenerateMac`, sets `mailSuppressed = true` on the opaque `ACCOUNT#<id>` (with zero IAM access to `ALIAS#*`), and drops the raw payload—immediately stopping future outbound sends and Bedrock concierge calls until an admin runs `--unsuppress`.

## Deterministic email retrieval

When `emailPull: true` is enabled, students email the deployment's configured non-guessable pull address (`<pullLocalPart>@<mailDomain>`, required with no default or fallback) from their approved school inbox. A dedicated SES receipt rule invokes `EmailPull` synchronously with metadata only: no S3 action, body parsing, or Bedrock invocation on this request path. SES must report DMARC, SPF, spam, and virus `PASS`, with no DKIM `FAIL`; the envelope sender must match the normalized `From`. Automated and bulk requests are ignored, and `EmailPull` fails closed if `PULL_ADDRESS` is unset.

Before calling KMS, an atomic fleet-wide per-minute circuit breaker (`RATE#PULL#MIN#<minute>`, max 60/min) stops flood waves from amplifying KMS calls. The Lambda then hashes the sender with KMS and checks the enabled roster entry and account. The first valid request activates a pending account. A DynamoDB transaction reserves one reply attempt per account per minute and deduplicates repeat processing of the same SES delivery. The reply goes only to the matched school address, never to `Reply-To`, with `Auto-Submitted`, `Precedence: auto_reply`, and `X-Auto-Response-Suppress` loop-prevention headers. It lists active aliases and up to ten unexpired codes or approved links for them. Mail arriving at an alias never triggers this reply.

When `emailPull: true` runs without `webPortal` or `emailConcierge`, `MailProcessor` stores only extracted verification fields and routing metadata for new service messages after temporary MIME staging. When `webPortal` or `emailConcierge` is also enabled, bounded service-message text is kept for those interfaces, while the `EmailPull` query still reads only the extracted verification fields. The app does not store the pull request or the raw school address in its database; the delivered reply remains in the school mailbox and SES may maintain suppression records. To rotate `pullLocalPart` (or `conciergeLocalPart`), run `npm run randomize-endpoints -- mailbox.config.json --pull --concierge` and `npx cdk deploy StudentMailbox -c config=mailbox.config.json`—CloudFormation updates SES receipt rules, IAM `ses:FromAddress` locks, and Lambda env vars together with zero impact on student accounts, aliases, passkeys, DynamoDB state, or KMS keys.

## Zero-PII AI Email Concierge (opt-in)

When `emailConcierge: true` is configured, students can email the deployment's explicitly configured non-guessable assistant address (`<conciergeLocalPart>@<mailDomain>`, 6–32 chars, no default or fallback) directly from their institutional inbox without logging into the web portal. Inspired by the AWS Messaging & Targeting blog post [*Answer customer email with Amazon SES and Amazon Bedrock AgentCore*](https://aws.amazon.com/blogs/messaging-and-targeting/answer-customer-email-with-amazon-ses-and-amazon-bedrock-agentcore/), the concierge adapts that SES + Strands Agents pattern for strict Zero-PII privacy and hard rate/token budgets:

```mermaid
flowchart TD
    School["Student school inbox"] -->|"SMTP to <conciergeLocalPart>@inbox.example.edu"| SES["SES concierge receipt rule<br/>TLS + spam/virus scan"]
    SES --> Admit{"ConciergeAdmission Lambda (18 KB)<br/>SPF=PASS, DKIM!=FAIL, schoolDomains,<br/>aligned Return-Path==From, no loop headers?"}
    Admit -->|"No"| Stop["STOP_RULE before S3 staging"]
    Admit -->|"Yes"| Stage["Stage raw MIME in private S3"]
    Stage --> Proc["ConciergeProcessor Lambda<br/>KMS HMAC in RAM -> opaque account.id"]
    Proc --> Allow{"Allowlisted & not disabled?"}
    Allow -->|"No"| Drop["Delete S3 & ignore (no enumeration)"]
    Allow -->|"Yes"| Rate{"Within cooldown, hourly, daily<br/>and global rate limits?"}
    Rate -->|"No"| Notice["Send $0 non-LLM rate-limit notice<br/>(max 1 per 10 min) + delete S3"]
    Rate -->|"Yes"| Budget{"Within per-user & global<br/>daily LLM token budget?"}
    Budget -->|"No"| Fallback["Send $0 deterministic alias & code<br/>summary + delete S3"]
    Budget -->|"Yes"| Agent["Strands Agents SDK + Amazon Ergo 1.0 (or Nova 2 Lite)<br/>Server-bound Zod tools + InvokeLimits<br/>(email scrubbed, zero PII sent)"]
    Agent --> Record["Record exact token usage in EphemeralAuth<br/>Send threaded reply strictly to verified From"]
    Record --> Delete["Delete staged raw MIME in finally"]
```

- **Zero PII at rest or in Bedrock:** The verified `From` address exists only in Lambda RAM for KMS HMAC lookup and the SES reply destination (`Reply-To` is ignored). Occurrences of the email address are scrubbed from subject/body before calling Strands, and `printer: false` prevents logging sensitive contents.
- **First-email activation:** An allowlisted `pending` account is atomically activated (`pending → active`) on its first authenticated school email so users can use their aliases without ever visiting the web portal.
- **Least-privilege IAM:** `ConciergeAdmission` has zero data permissions; `ConciergeProcessor` is isolated from `MailProcessor` and scoped strictly to `bedrock:InvokeModel` (configured inference profile + foundation model ARNs) and `bedrock:ApplyGuardrail` (the pinned guardrail ARN).

## AI Email Concierge agent design & defense-in-depth protection

Inside `ConciergeProcessor`, the conversational agent runs on the **Strands Agents TypeScript SDK** (`@strands-agents/sdk`) and **Amazon Bedrock** across four layered protection zones so students get fast, natural answers about their aliases and 15-minute verification messages—without exposing PII, cross-account data, phishing URLs, or free general-purpose AI compute:

![Zero-PII Strands Agent Design & Defense-in-Depth Protection](images/diagram-concierge-agent-design.jpg)

### Agent routing & failover state flow (`runConciergeWithFallback`)

```mermaid
flowchart TD
    In["Sanitized email<br/>--- Student Email --- delimiters<br/>(email scrubbed, <= 1,200 chars)"] --> Guard{"Amazon Bedrock Guardrail<br/>Pinned version, trace: disabled<br/>PROMPT_ATTACK: HIGH + Denied Topics"}
    Guard -->|"Blocked (0 LLM tokens)"| Refusal["Return fixed scope refusal<br/>(NEVER escalate to fallback model)"]
    Guard -->|"Allowed"| Primary["Primary Strands Agent<br/>ergo | nova2 | nova2-ergo-fallback<br/>InvokeLimits: 3 turns, 1,024 out tok"]
    Primary -->|"Valid in-scope answer"| Out["sanitizeConciergeReply()<br/>Phishing URL Guard + BiDi strip + 1,500 cap"]
    Primary -->|"On-policy scope refusal<br/>(isScopeRefusal / refusal / contentFiltered)"| Out
    Primary -->|"Token budget exhausted"| Det["$0 Deterministic Fallback<br/>Direct alias & OTP summary"]
    Primary -->|"In-scope inability or error<br/>(escalate_to_advanced_model, modelCannotAnswer,<br/>maxTokens/limitTurns, tool error, API error)"| HasFB{"nova2-ergo-fallback<br/>with remaining budget?"}
    HasFB -->|"Yes"| Ergo["Fallback Strands Agent<br/>Amazon Ergo 1.0 (us.amazon.ergo-1.0)<br/>Same Guardrail + remaining token budget"]
    HasFB -->|"No"| Det
    Ergo -->|"Answer or Guardrail refusal"| Out
    Ergo -->|"Failed or budget exhausted"| Det
    Out --> SES["Record exact token usage<br/>SES reply strictly to verified From<br/>Delete S3 MIME in finally"]
    Refusal --> SES
    Det --> SES
```

### Closure-bound read-only Zod tools

Every tool is instantiated per request inside `buildConciergeTools()` with `account.id` locked in server closure—the LLM can **never** pass an email address or account ID as a tool argument:

| Tool | Inputs (Zod-validated) | Data Access | Built-In Guard |
| :--- | :--- | :--- | :--- |
| `list_my_aliases` | None | `Accounts` (read-only closure snapshot) | Returns only active per-system aliases and active rotation cutover dates for `account.id` |
| `get_recent_messages` | Optional `system` (≤64 chars), `limit` (`1..10`) | `ShortLivedMessages` (`pk = account.id`) | Validates `system` against the account's own aliases; runs `stripUntrustedUrlsFromText()` on every message body before the LLM sees it |
| `get_service_help` | None | Static non-PII instructions | Includes portal URL only when `webPortal: true` is enabled |
| `escalate_to_advanced_model` | Optional `reason` (≤200 chars) | Control only *(exposed solely to primary model in `nova2-ergo-fallback`)* | Calls `context.agent.cancel()` immediately to hand off complex in-scope questions to Amazon Ergo 1.0; Rule 9 forbids calling it on off-topic/abuse emails |

### Threat-to-control protection matrix

| Threat / Abuse Vector | Primary Control(s) | Secondary / Fail-Safe Control |
| :--- | :--- | :--- |
| **Sender spoofing (`DMARC p=none`) & header smuggling** | `ConciergeAdmission`: `SPF=PASS`, `DKIM!=FAIL`, single `From` in `schoolDomains`, strict aligned `Return-Path === From` (with BATV normalization) | Replies go strictly to verified `From` (`Reply-To` ignored); unknown/revoked users silently dropped |
| **Coding homework / free general-purpose AI abuse** | **Amazon Bedrock Guardrail** (`CfnGuardrail` + pinned `CfnGuardrailVersion`, `trace: "disabled"`) with Denied Topics (`HomeworkAndCodingAssistance`, `GeneralChatAndTranslation`) → blocked at **0 LLM tokens** | Hardened Scope-Lock System Prompt (Rule 8) + `isScopeRefusal()` ensures refusals **never** escalate to Ergo 1.0 + `1,500`-char reply cap |
| **Direct & indirect prompt injection** | Bedrock Guardrail **`PROMPT_ATTACK: HIGH`** + neutral `--- Student Email ---` delimiters (avoiding XML false positives) + `stripUntrustedUrlsFromText()` on inbound tool bodies | Closure-bound read-only tools (`account.id` never exposed as input) + `sanitizeConciergeReply()` Output Phishing URL Guard & BiDi stripping |
| **PII leakage into DB, logs, or Bedrock** | RAM-only KMS HMAC lookup (`WL#v1#...`) + `sanitizeUserQuestion()` email scrubbing + Bedrock Guardrail `trace: "disabled"` + Amazon Ergo ZDR/ZOA | Strands `printer: false` + S3 raw MIME deleted in `finally` |
| **Token / cost DoS or mail loops** | Pre-KMS fleet breaker (`60/min`) + loop/list header rejection + atomic DynamoDB cooldown (`30s`), hourly (`15`), daily (`50` / `1,000` global), and token caps (`15k` user / `300k` global) | Strands `InvokeLimits` (`3` turns, `1,024` out tok) + `$0` non-LLM rate-limit notices (1 per 10 min) + `$0` deterministic alias/OTP summary |
