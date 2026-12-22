> **Series:** AWS Zero-PII Alias Inbox — **Part 2 of 3** (AI Email Concierge) · [Part 1: Alias inbox architecture](https://builder.aws.com/content/3NbdRyXs427ycP4y83VCy8gIHRn/part-1-building-a-closed-loop-zero-pii-alias-inbox-on-amazon-ses-and-aws-serverless) · [Part 3: Deterministic email pull](https://builder.aws.com/content/3NoGWMlDF2DSgRaheOJh6k3Wyif/part-3-an-email-inbox-you-only-use-when-you-need-it)

In [Part 1](https://builder.aws.com/content/3NbdRyXs427ycP4y83VCy8gIHRn/part-1-building-a-closed-loop-zero-pii-alias-inbox-on-amazon-ses-and-aws-serverless), we built **AWS Zero-PII Alias Inbox** ([github.com/wongcyrus/aws-zero-pii-alias-inbox](https://github.com/wongcyrus/aws-zero-pii-alias-inbox)) to shield real email addresses behind admin-managed, per-system random aliases with a 15-minute retrieval window and two-phase rotation.

Students don't need an AI assistant just to get a code. When `emailPull` and `emailConcierge` are enabled together, they send a blank message to the deployment's configured non-guessable pull address (`pull-<12hex>@<mailDomain>`) to retrieve their aliases and recent codes or approved links, and email a separate configured non-guessable concierge address (`ask-<12hex>@<mailDomain>`) to ask supported questions, such as *"Which address should I use while my alias is rotating?"* Quick setup auto-generates 48-bit cryptographic random local parts whenever custom values aren't specified, neither requires `webPortal: true`, neither accepts a predictable default local-part (zero constant defaults in config or Lambda runtime), and verification mail is never automatically forwarded.

The addresses share the same roster and alias data, not the same handler. The pull route reads SES metadata only, requires a DMARC `PASS`, enforces a pre-KMS 60/min fleet circuit breaker, and never stages the request body or calls Bedrock. The concierge has its own SES admission and Lambda processor; it briefly stages raw mail so it can read the question. The concierge can also answer verification questions through account-scoped tools, but routine retrieval need not take that path.

Inspired by the AWS Messaging & Targeting blog post [**Answer customer email with Amazon SES and Amazon Bedrock AgentCore**](https://aws.amazon.com/blogs/messaging-and-targeting/answer-customer-email-with-amazon-ses-and-amazon-bedrock-agentcore/), we put **Amazon Ergo 1.0** (`us.amazon.ergo-1.0`) into production inside our **Zero-PII AI Email Concierge** using the **Strands Agents TypeScript SDK** (`@strands-agents/sdk`)—while also supporting **Amazon Nova 2 Lite** (`us.amazon.nova-2-lite-v1:0`) and an intelligent **`nova2-ergo-fallback`** capability-escalation mode via a single `conciergeModelMode` setting.

Here is a real threaded reply from the live **Amazon Ergo 1.0** concierge in Outlook (with private domain and live aliases redacted):

**Insert image 1 here using the Builder Center editor.**

---

## Putting Amazon Ergo 1.0 to the Test (Why Everyone Is Talking About It)

**[Amazon Ergo 1.0](https://aws.amazon.com/products/ergo/)** is AWS's newly launched open-weight frontier Mixture-of-Experts model built by Amazon's Frontier Model Research team specifically for **multi-step agentic workflows, tool calling, and software engineering**—and it happens to be an extraordinary fit for a privacy-first serverless email agent:

- **Frontier scale at lightning speed on AWS Trainium3:** With **1.1T total parameters (55B active)** running on **AWS Trainium3**, Amazon Ergo 1.0 streams at **400+ output tokens/second** on Amazon Bedrock—and scales up to **2,200 output tokens/second** in preview Turbo mode on **Trainium3SR** (SRAM-accelerated decode).
- **Zero Data Retention (ZDR) & Zero Operator Access (ZOA):** AWS advertises these controls for Ergo on Bedrock. They do not govern SES, temporary S3 staging, application logging, or the student's school inbox.
- **Open-weights freedom:** Unlike closed proprietary models, Amazon Ergo weights are also published on [Hugging Face](https://huggingface.co/amazon-fmr/ergo) for self-hosting (vLLM / SGLang) or fine-tuning on **Amazon SageMaker AI** whenever teams need dedicated deployments.
- **Works immediately on HK & global AWS accounts:** As an Amazon first-party model on Bedrock, `us.amazon.ergo-1.0` and `global.amazon.ergo-1.0` invoke directly in `us-east-1` with **zero third-party Marketplace geo-restrictions**—we verified it live on a Hong Kong AWS account on day one.
- **Real production numbers (Amazon Ergo 1.0 vs. Amazon Nova 2 Lite):** Testing the exact same multi-turn Strands tool-use email prompt (`list_my_aliases` → `get_recent_messages` → plain-text reply) live on Amazon Bedrock:

| Metric (Live Strands Tool-Use Exchange) | Amazon Ergo 1.0 (`us.amazon.ergo-1.0`) | Amazon Nova 2 Lite (`us.amazon.nova-2-lite-v1:0`) |
| - | - | - |
| **Bedrock pricing (`us-east-1`)** | `$1.00 / 1M` input (`$0.03` cached), `$3.00 / 1M` output | `$0.33 / 1M` input, `$2.75 / 1M` output |
| **Measured tokens per exchange** | **1,773 tokens** (37% fewer tokens!) | 2,837 tokens |
| **End-to-end tool-loop latency** | **≈4.1s** | ≈4.5s |
| **Plain-text rule adherence** | Crisp plain text, zero stray markdown | Good, occasionally verbose |
| **SDK integration gotcha handled** | Rejects `temperature` param (auto-omitted by `supportsTemperature()`); internal `reasoningContent` counted in `maxTokens` (we default `maxOutputTokens: 1024`) | Accepts `temperature: 0.2` |

- **3 configurable model modes (`conciergeModelMode` / `-c modelMode=...`):**
  - **`ergo`** *(default)* — runs **Amazon Ergo 1.0** (`us.amazon.ergo-1.0`) directly for frontier tool reasoning and clean plain-text replies.
  - **`nova2`** — runs **Amazon Nova 2 Lite** (`us.amazon.nova-2-lite-v1:0`) for lowest input token cost.
  - **`nova2-ergo-fallback`** — tries **Amazon Nova 2 Lite** first for simple, low-cost lookups and automatically hands off to **Amazon Ergo 1.0** whenever Nova 2 Lite **cannot answer the request** (calls the built-in `escalate_to_advanced_model` tool on complex/ambiguous questions, returns an empty or inability/refusal reply detected by `modelCannotAnswer()`, hits `maxTokens`/`limitTurns`, or fails tool validation) **or** encounters a runtime error/throttling—before falling back to the `$0` deterministic summary if both models fail or the daily token budget is reached, with IAM scoped strictly to those two models.

---

## Adapting the AWS SES + Strands Agents pattern for Zero-PII

The reference AWS blog shows how Amazon SES and Strands Agents turn email itself into a conversational interface for persistent customer-support workflows backed by Bedrock AgentCore. For an anonymous verification gateway, however, we have two opposite requirements:

1. **No raw address in the roster or persistent chat history:** The roster lookup uses a keyed KMS HMAC (`WL#v1#HMAC_KMS(email)`), which is pseudonymous rather than storing raw addresses, and no conversation history is written to DynamoDB, S3, CloudWatch Logs, or Bedrock memory. The concierge's temporary S3 object holds raw MIME only for the duration of the Lambda invocation before `finally` deletion; sender-address scrubbing reduces what the model sees (without claiming general PII redaction), while SES and the student's school mailbox still handle real addresses and delivered replies.
2. **Near-zero idle cost & keeping routine retrieval off the model path:** Running Strands Agents directly inside an ephemeral **AWS Lambda** (`Node.js 22`, `512 MB`) scales to `$0` when idle. Deploying with `webPortal: false` omits CloudFront, AWS WAF, ACM, `WebAssets` S3, `StudentApi`, and Secrets Manager completely—cutting fixed AWS baseline cost by over **80%** (down to **`$1.90/month`** for `emailConcierge` with or without `emailPull`, zero Free Tier)—while pairing `emailPull: true` keeps deterministic code retrieval available even if the concierge is throttled or Bedrock is unavailable. Concierge limits bound request and token usage; they aren't an AWS spending cap.

**Insert image 2 here using the Builder Center editor.**

---

## Engineering the 5-stage defense-in-depth pipeline

Turning inbound email into an LLM trigger introduces risks: sender spoofing, mail loops, prompt injection, phishing amplification, and runaway token bills. Here is how each stage reduces those risks.

### Stage 1 & 2: Preventing forged emails—even when school domains use `DMARC p=none`

Many universities and enterprises publish valid **SPF** records (Microsoft 365, Cisco IronPort) while keeping **DMARC at `p=none`** in monitoring mode, causing Amazon SES to report `dmarcVerdict = GRAY`. Requiring `dmarcVerdict === "PASS"` would reject legitimate students; skipping sender authentication would invite spoofing.

Our dedicated, stateless **18 KB `ConciergeAdmission` Lambda** (with **zero IAM data permissions**, running synchronously in SES `RequestResponse` before S3 staging) requires **all five checks together**:

1. **Transport & malware verdicts:** `spfVerdict === "PASS"`, `dkimVerdict !== "FAIL"`, `spamVerdict === "PASS"`, and `virusVerdict === "PASS"`.
2. **Single-header & domain check:** Rejects RFC 5322 duplicate `From:` header smuggling (`> 1` raw `From:` headers) and validates the single `From:` address against `schoolDomains`.
3. **Strict envelope alignment (`Return-Path === From`):** SPF verifies the sending infrastructure for the envelope domain, not the person or mailbox. Requiring the normalized envelope and header addresses to match prevents accepting an unrelated SPF-passing domain with a forged school `From:` address. Recognized enterprise gateway BATV bounce tags (e.g. `prvs=<tag>=user@staff.example.edu`) are normalized strictly while preserving exact `local@domain` alignment.
4. **Loop & list-reflection guards:** Drops messages containing `Auto-Submitted` (other than `no`), `Precedence: bulk|junk|list|auto_reply`, `X-Auto-Response-Suppress`, `Resent-From`, `List-Id`, or `List-Unsubscribe`.
5. **Reply strictly to the verified `From` address:** `Reply-To` is ignored, and outbound replies set `Auto-Submitted: auto-replied`, `Precedence: auto_reply`, `X-Auto-Response-Suppress: All`, plus sanitized `In-Reply-To` and `References` threading headers.

### Stage 3: Keyed roster lookup and short-lived mail staging

Once admitted and briefly staged in private S3 (`RawStaging`), `ConciergeProcessor` runs asynchronously:

- **Pre-KMS flood circuit breaker:** An atomic per-minute fleet cap (`RATE#CONCIERGE#MIN#<minute>`, max `60/min`) stops sudden flood waves before KMS or S3 reads run.
- **RAM-only HMAC lookup before S3 read:** Computes `WL#v1#HMAC_KMS(fromEmail)` in memory via **AWS KMS `GenerateMac`** and verifies `WL#` and `ACCOUNT#` *before* calling `s3:GetObject` on the staged MIME object. Unknown, disabled, or revoked senders are silently dropped without reading S3 or invoking Bedrock (preventing allowlist enumeration and S3/LLM amplification).
- **First-email auto-activation:** If an admin-imported account is still `pending`, its first authenticated school email atomically activates it (`pending → active`, setting `otpOnly: true` so the user can still add a passkey later if the web portal is enabled).
- **Email scrubbing and cleanup:** `sanitizeUserQuestion()` strips quoted reply chains, truncates input (`maxInputChars: 1200`), and scrubs the sender's email from subject and body before Bedrock sees it. Strands runs with `printer: false`. The processor attempts to delete staged MIME in `finally`; scheduled and lifecycle cleanup cover leftover objects.

### Stage 4: Multi-layer per-user & global rate and token limits (with `$0` fallbacks)

Every authenticated request passes through atomic DynamoDB TTL counters (`RATE#CONCIERGE#*` in `EphemeralAuth`, keyed only by opaque `account.id`) plus native **Strands `InvokeLimits`**:

| Control layer | Default limit | Scope | When exceeded |
| - | - | - | - |
| **Cooldown** | `30s` between emails | Per `account.id` | Sends a `$0` non-LLM reminder (max 1 per 10 min) |
| **Request caps** | `15` / hour, `50` / day | Per `account.id` | Sends a `$0` non-LLM reminder (max 1 per 10 min) |
| **Fleet request cap** | `1,000` / day | Global | Sends a `$0` non-LLM busy notice (max 1 per 10 min) |
| **Per-email LLM bounds** | `1,200` input chars, `1,024` output tokens/call (includes reasoning), `3` tool turns | Per email | Truncation + `BedrockModel.maxTokens` + Strands `InvokeLimits` |
| **Per-user token budget** | `15,000` tokens / day | Per `account.id` | Skips Bedrock (`$0`) → replies with deterministic alias & OTP summary |
| **Fleet token budget** | `300,000` tokens / day | Global | Skips Bedrock (`$0`) → replies with deterministic alias & OTP summary |

The concierge can send a loop-safe, non-LLM reminder, limited to one per ten minutes. When a daily token budget is exhausted or Bedrock is busy, its deterministic fallback can still return aliases and codes without another model call. That fallback is part of the AI concierge, not the deterministic email-pull route. SES and backend processing still incur usage charges.

### Stage 5: Inside the Strands Agent — Design, Smart Failover & 6-Layer Protection

Running an LLM behind an email address—especially a 1.1T frontier coding model like **Amazon Ergo 1.0**—means you must defend against two very different adversaries: **external attackers** (prompt injection, phishing link injection, spoofing) and **legitimate allowlisted users trying to free-ride** (emailing the concierge to solve Python homework or translate essays on your AWS bill).

Here is the complete internal agent design and defense-in-depth protection flow inside `ConciergeProcessor`: a guardrail or scope refusal never triggers escalation, whereas an in-scope model failure can hand off to the configured fallback model or a `$0` deterministic reply if no model call is available.

**Insert image 3 here using the Builder Center editor.**

```mermaid
flowchart TD
    In["Sanitized email · neutral delimiters (email scrubbed, ≤ 1,200 chars)"] --> Guard{"Amazon Bedrock Guardrail · Pinned version, trace: disabled · PROMPT_ATTACK: HIGH + Denied Topics"}
    Guard -->|"Blocked (0 LLM tokens)"| Refusal["Return fixed scope refusal (NEVER escalate to fallback model)"]
    Guard -->|"Allowed"| Primary["Primary Strands Agent · ergo | nova2 | nova2-ergo-fallback · InvokeLimits: 3 turns, 1,024 out tok"]
    Primary -->|"Valid in-scope answer"| Out["sanitizeConciergeReply() · Phishing URL Guard + BiDi strip + 1,500 cap"]
    Primary -->|"On-policy scope refusal (isScopeRefusal / refusal / contentFiltered)"| Out
    Primary -->|"Token budget exhausted"| Det["$0 Deterministic Fallback · Direct alias & OTP summary"]
    Primary -->|"In-scope inability or error (escalate_to_advanced_model, modelCannotAnswer, maxTokens/limitTurns, tool/API error)"| HasFB{"nova2-ergo-fallback with remaining budget?"}
    HasFB -->|"Yes"| Ergo["Fallback Strands Agent · Amazon Ergo 1.0 (us.amazon.ergo-1.0) · Same Guardrail + remaining budget"]
    HasFB -->|"No"| Det
    Ergo -->|"Answer or Guardrail refusal"| Out
    Ergo -->|"Failed or budget exhausted"| Det
    Out --> SES["Record exact token usage · SES reply strictly to verified From · Delete S3 MIME in finally"]
    Refusal --> SES
    Det --> SES
```

Using `@strands-agents/sdk` (`Agent`, `BedrockModel`, `tool`) and `zod`, every request flows through four isolated defensive zones:

1. **Zone 1 — Input Sanitization, Neutral Delimiters & Scope Lock:** `sanitizeUserQuestion()` strips quoted reply threads, scrubs any occurrence of the sender's email (`[redacted-email]`), and caps input at `1,200` chars. User text is wrapped in neutral `--- Student Email ---` / `--- End Student Email ---` delimiters (tip: avoiding raw XML tags like `<untrusted_user_email>` prevents false positives on Bedrock Guardrails' `PROMPT_ATTACK: HIGH` detector while still catching real attacks!). Strands `InvokeLimits` bounds every run to `3` tool turns and `1,024` output tokens/call.
2. **Zone 2 — Managed Amazon Bedrock Guardrail (Pinned Version, `trace: "disabled"`):** Provisioned automatically by CDK (`conciergeGuardrail: true` by default, **`$0.00/mo` fixed idle cost**) and wired natively into Strands `BedrockModel.guardrailConfig` with `trace: "disabled"` (never exposing matched text in trace responses) and an immutable `CfnGuardrailVersion` (never mutable `DRAFT`). Enforces **`PROMPT_ATTACK: HIGH`**, content safety filters (`HATE`, `INSULTS`, `SEXUAL`, `VIOLENCE`, `MISCONDUCT`), and two AWS-managed **Denied Topics** (`HomeworkAndCodingAssistance` and `GeneralChatAndTranslation`). In our live test on `us.amazon.ergo-1.0`, both a Python quicksort homework request and a system-prompt extraction attack were blocked in **≈1.1s with `0` model tokens burned**.
3. **Zone 3 — Strands Agent Loop, Smart Routing & Closure-Bound Read-Only Tools:**
   - **Closure-bound Zod tools (`account.id` locked in Lambda RAM, never a tool argument):**
     - `list_my_aliases`: Returns active per-system aliases and rotation cutover dates for the closure-bound `account.id`.
     - `get_recent_messages`: Queries unexpired 15-minute messages for `account.id` (validating optional `system` filter against the user's own aliases and clamping `limit` 1–10), running `stripUntrustedUrlsFromText()` on message bodies before the model sees them.
     - `get_service_help`: Returns non-personal instructions and includes a portal URL only when the web portal is deployed.
     - `escalate_to_advanced_model` *(exposed only to Nova 2 Lite in `nova2-ergo-fallback`)*: Immediately calls `context.agent.cancel()` to hand off complex **in-scope** questions to Amazon Ergo 1.0.
   - **Non-escalating refusal invariant:** When Bedrock Guardrails intervenes (`guardrailIntervened`), content filtering triggers, or the primary model refuses an off-topic email under Rule 8 (`isScopeRefusal()`), `runConciergeWithFallback()` returns the refusal immediately and **never** escalates an abusive email to a second model. If the daily token budget is hit or both models fail, the `$0` deterministic summary still delivers the student's aliases and urgent OTP codes.
4. **Zone 4 — Post-LLM Output Guard, Token Accounting & Least-Privilege IAM:** Before SES sends any reply strictly to the verified `From` address, `sanitizeConciergeReply()` removes Unicode BiDi spoofing characters (`\u202A–\u202E`, `\u2066–\u2069`), caps visible output at `1,500` chars, and replaces any URL not matching the deployment portal `origin` or an exact pre-approved `msg.link` with `[link removed for security]`. `ConciergeProcessor` is completely isolated from `MailProcessor` and granted only `bedrock:InvokeModel` (exact configured model ARNs) plus `bedrock:ApplyGuardrail` (the guardrail ARN)—never `bedrock:*`.

| Threat / Abuse Vector | Control |
| - | - |
| **Coding homework / free general-purpose AI abuse** | Bedrock Guardrail Denied Topics (`HomeworkAndCodingAssistance`, `GeneralChatAndTranslation`) block at `0` LLM tokens + Scope-Lock Rule 8 + non-escalating refusals + `1,500`-char cap |
| **Direct & indirect prompt injection** | Bedrock Guardrail `PROMPT_ATTACK: HIGH` + neutral `--- Student Email ---` delimiters + `stripUntrustedUrlsFromText()` on tool bodies |
| **Cross-account data access** | `account.id` bound in Lambda RAM closure—never exposed as a tool input parameter |
| **Phishing link or BiDi spoofing in replies** | `sanitizeConciergeReply()` allows only portal `origin` and exact pre-verified `msg.link`, stripping all other URLs and BiDi control characters |
| **Sensitive data exposure** | RAM-only KMS HMAC lookup + sender-address scrubbing + Guardrail `trace: "disabled"` + Amazon Ergo ZDR/ZOA on Bedrock + Strands `printer: false` + temporary S3 staging deleted in `finally` (with scheduled/lifecycle backup cleanup); these controls reduce exposure but do not guarantee against all PII in free-form email text reaching the model |

---

## Composing the three independent student interfaces (Zero-Free-Tier Cost Breakdown)

`webPortal`, `emailPull`, and `emailConcierge` are **three independent boolean flags** in `mailbox.config.json`—enable any single interface, any pair (including `webPortal + emailPull` without Bedrock), or all three together on the same shared accounts and aliases. When `webPortal: false`, CDK omits CloudFront, AWS WAF, ACM, `WebAssets` S3, `StudentApi`, and Secrets Manager completely (`webDomain` isn't even required).

### Cryptographic endpoint randomization (zero constant defaults)

Quick setup (`--web`, `--pull`, `--concierge` in any combination) automatically generates fresh **48-bit cryptographic random endpoints** (`web-<12hex>.<zoneName>`, `pull-<12hex>`, `ask-<12hex>`) for every enabled interface unless you explicitly pass `--web-subdomain`, `--pull-local-part`, or `--concierge-local-part`. CDK enforces non-guessable 6–32 character values with **zero constant defaults** (rejecting predictable names like `helper`, `myinbox`, `inbox`, `mailbox`, `portal`, `admin`, `support`, or `verify`), and Lambda handlers fail closed if their configured address env vars are missing.

**Why randomizing `conciergeLocalPart`—and never exposing it on the web portal or `GET /api/config`—is safer:** Amazon SES receipt rules stay private inside AWS and never appear in public DNS or Certificate Transparency (CT) logs. Using a 48-bit random `ask-<12hex>@<mailDomain>` blocks opportunistic spam and scanner probing against your Bedrock/S3/KMS pipeline before `ConciergeAdmission` even runs, while `ConciergeProcessor` also verifies `WL#` and `ACCOUNT#` before reading staged S3 MIME. Neither email address is ever rendered in `web/` or returned by unauthenticated `GET /api/config` (which returns booleans only). If an address is ever posted publicly, one command rotates it in `≈1 minute` with zero impact on student accounts, aliases, or passkeys: `npm run randomize-endpoints -- mailbox.config.json --concierge` followed by `npx cdk deploy StudentMailbox -c config=mailbox.config.json`. (When `webPortal: true` is also enabled, `web-<12hex>.<zoneName>` provides defense-in-depth against DNS guessing because Route 53 disables `AXFR`, though public ACM certificates still appear in CT logs and rotating `webDomain` resets WebAuthn passkeys via `rpID`—so web protection still relies on AWS WAF, Origin Proof, passkey/OTP auth, and boolean-only `/api/config`.)

For a new installation, the examples below use quick setup (`--web`, `--pull`, `--concierge` in any combination). For an existing stack, keep its private config and review `npx cdk diff -c config=mailbox.config.json -c webPortal=false -c emailPull=true -c emailConcierge=true` before deploying. Verify both SES routes with an approved school mailbox: `emailPull` requires stricter sender checks than `emailConcierge`, so a working concierge reply does not prove the retrieval address will work. See the [setup and migration instructions](https://github.com/wongcyrus/aws-zero-pii-alias-inbox/blob/main/README.md#deterministic-email-pull-emailpull-true).

Choose a concierge model via `conciergeModelMode` in `mailbox.config.json` (or `-c modelMode=...` / `--model-mode ...`):

<SimpleTabs>

<SimpleTab name="Amazon Ergo 1.0 (Default)">

```bash
# Quick setup auto-generates 48-bit cryptographic random pull-<12hex> and ask-<12hex> (zero constant defaults)
# Pass --pull-local-part <custom> or --concierge-local-part <custom> only to override
AWS_PROFILE=your-profile npm run deploy:mailbox -- example.edu \
  --pull --concierge --model-mode ergo

# Rotate a leaked concierge address in ≈1 minute (accounts, aliases, and passkeys unchanged)
npm run randomize-endpoints -- mailbox.config.json --concierge
npx cdk deploy StudentMailbox -c config=mailbox.config.json \
  -c webPortal=false -c emailPull=true -c emailConcierge=true -c modelMode=ergo
```

- Uses `us.amazon.ergo-1.0` (`$1.00 / 1M` input, `$3.00 / 1M` output) with native Zero Data Retention & Zero Operator Access.

</SimpleTab>

<SimpleTab name="Nova 2 Lite (Budget)">

```bash
# Lowest input token cost; auto-generates 48-bit random pull-<12hex> and ask-<12hex> automatically
# Optional explicit overrides: --pull-local-part <custom> --concierge-local-part <custom>
AWS_PROFILE=your-profile npm run deploy:mailbox -- example.edu \
  --pull --concierge --model-mode nova2

# Or rotate / deploy an existing config with CDK
npm run randomize-endpoints -- mailbox.config.json --concierge
npx cdk deploy StudentMailbox -c config=mailbox.config.json \
  -c webPortal=false -c emailPull=true -c emailConcierge=true -c modelMode=nova2
```

- Uses `us.amazon.nova-2-lite-v1:0` (`$0.33 / 1M` input, `$2.75 / 1M` output).

</SimpleTab>

<SimpleTab name="Nova 2 + Ergo Auto-Escalation">

```bash
# Try Nova 2 Lite first; escalate to Amazon Ergo 1.0 when Nova 2 cannot answer or errors
# Auto-generates 48-bit random pull-<12hex> and ask-<12hex> unless --pull-local-part / --concierge-local-part is set
AWS_PROFILE=your-profile npm run deploy:mailbox -- example.edu \
  --pull --concierge --model-mode nova2-ergo-fallback

# Or rotate / deploy an existing config with CDK
npm run randomize-endpoints -- mailbox.config.json --concierge
npx cdk deploy StudentMailbox -c config=mailbox.config.json \
  -c webPortal=false -c emailPull=true -c emailConcierge=true -c modelMode=nova2-ergo-fallback
```

- Tries `us.amazon.nova-2-lite-v1:0` first, automatically escalates to `us.amazon.ergo-1.0` on `escalate_to_advanced_model`, `modelCannotAnswer()`, `maxTokens`/`limitTurns`, tool error, or API error (never on Guardrail or scope refusals), then falls back to the `$0` deterministic summary if both fail.

</SimpleTab>

</SimpleTabs>

### AWS service-by-service Zero-Free-Tier cost breakdown (`us-east-1`)

Monthly estimates assuming **ZERO AWS Free Tier** (`us-east-1` list prices, one billed Route 53 hosted zone, WAF enabled and Web Push off when `webPortal: true`, and a pilot workload of **500 concierge exchanges/month** plus optional **500 `emailPull` retrievals/month**). On **Amazon Ergo 1.0** (`us.amazon.ergo-1.0`), 500 exchanges averaging `≈1,773` measured tokens (`≈0.725M` input at `$1.00/1M` = `$0.73` + `≈0.16M` output at `$3.00/1M` = `$0.48`) cost **`$1.21/mo`**, compared to **`$0.82/mo`** on **Amazon Nova 2 Lite** (`us.amazon.nova-2-lite-v1:0`); **Amazon Bedrock Guardrail** adds **`≈$0.30/mo`** at 500 exchanges and **`$0.00/mo`** when idle (`emailPull` consumes `$0.00` in Bedrock tokens):

| AWS Service (Zero Free Tier, `us-east-1`) | `emailConcierge` alone | `emailPull` + `emailConcierge` | `webPortal` + `emailConcierge` *(with or without `emailPull`)* |
| - | - | - | - |
| **AWS KMS** (1 HMAC-256 key) | $1.00 | $1.00 | $1.00 |
| **Amazon Route 53** (1 public hosted zone) | $0.50 | $0.50 | $0.50 |
| **Amazon CloudWatch Alarms** (`$0.30` core + `$0.10` concierge) | $0.40 | $0.40 | $0.40 |
| **AWS Secrets Manager** (web origin proof secret) | $0.00 | $0.00 | $0.40 |
| **AWS WAF** (ACL + 4 rules through Jan 2027 / protected distribution from Feb 2027) | $0.00 | $0.00 | $9.00 / ≈$7.30 |
| **Fixed baseline (at zero traffic)** | **$1.90 / mo** | **$1.90 / mo** | **$11.30 / mo through Jan 2027; ≈$9.60 / mo from Feb 2027** |
| **Amazon SES** (inbound + 256 KB chunks + outbound; `+$0.15` per 500 pulls) | ≈$0.39 | ≈$0.54 | ≈$0.44–$0.59 |
| **Amazon Bedrock** (`us.amazon.ergo-1.0` `$1.21` + Guardrail `≈$0.30`; Nova 2 Lite `$0.82`; `$0` idle) | ≈$1.51 | ≈$1.51 | ≈$1.51 |
| **Lambda, DynamoDB, S3, API Gateway, KMS API, CW Logs** *(+ CloudFront & WAF requests if web enabled)* | ≈$0.16 | ≈$0.18 | ≈$0.74 through Jan 2027 / ≈$0.34 from Feb 2027 |
| **Estimated pilot total (500 Ergo 1.0 exchanges, Zero Free Tier)** | **≈$3.96 / mo** | **≈$4.13 / mo** | **≈$13.99–$14.14 / mo through Jan 2027; ≈$11.89–$12.04 / mo from Feb 2027** |

For deployments without `emailConcierge`, the fixed baseline drops by `$0.10/mo` (one fewer CloudWatch alarm): **`emailPull` alone** is **`$1.80/mo`** fixed, and **`webPortal` alone** (or `webPortal + emailPull`) is **`$11.20/mo`** through January 2027 (**`≈$9.50/mo`** from February 2027). Starting February 1, 2027, AWS WAF switches from ACL/rule fees to a protected-resource hourly rate (estimated at 730 hours), and WAF usage at 100,000 requests + 1,000 CAPTCHAs drops from `$0.46` to `$0.06`. Estimate real model spend using observed input and output tokens across all concierge turns and fallbacks, and set AWS Budget alerts for your expected traffic. See the [cost and security guide](https://github.com/wongcyrus/aws-zero-pii-alias-inbox/blob/main/docs/costs.md) for the full composable rate breakdown.

The two email paths share a residual risk: anyone with access to the student's school inbox may see delivered replies, even after the app stops serving the original message. For a deployment that must avoid creating mail copies of retrieved codes, enable `webPortal: true` with passkeys and keep `emailPull` and `emailConcierge` disabled. [Part 3](https://builder.aws.com/content/3NoGWMlDF2DSgRaheOJh6k3Wyif/part-3-an-email-inbox-you-only-use-when-you-need-it) walks through that choice.

---

## References & Source Code

- **Source Code (Open Source):** [github.com/wongcyrus/aws-zero-pii-alias-inbox](https://github.com/wongcyrus/aws-zero-pii-alias-inbox)
- **Part 1 of this series:** [Building a Closed-Loop Zero-PII Alias Inbox on Amazon SES and AWS Serverless](https://builder.aws.com/content/3NbdRyXs427ycP4y83VCy8gIHRn/part-1-building-a-closed-loop-zero-pii-alias-inbox-on-amazon-ses-and-aws-serverless)
- **Part 3 of this series:** [An Email Inbox You Only Use When You Need It](https://builder.aws.com/content/3NoGWMlDF2DSgRaheOJh6k3Wyif/part-3-an-email-inbox-you-only-use-when-you-need-it)
- **Agent Design & Threat Matrix:** [docs/architecture.md on GitHub](https://github.com/wongcyrus/aws-zero-pii-alias-inbox/blob/main/docs/architecture.md#ai-email-concierge-agent-design--defense-in-depth-protection)
- **Amazon Ergo 1.0 on AWS:** [aws.amazon.com/products/ergo](https://aws.amazon.com/products/ergo/) · [Open Weights on Hugging Face](https://huggingface.co/amazon-fmr/ergo)
- **Inspiration (AWS Messaging & Targeting Blog):** [Answer customer email with Amazon SES and Amazon Bedrock AgentCore](https://aws.amazon.com/blogs/messaging-and-targeting/answer-customer-email-with-amazon-ses-and-amazon-bedrock-agentcore/)
- **Strands Agents TypeScript SDK:** [strandsagents.com](https://strandsagents.com/)
