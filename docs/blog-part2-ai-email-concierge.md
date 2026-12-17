# Part 2: Hands-On with Amazon Ergo 1.0 — Building a Zero-PII AI Email Concierge on Amazon SES and Strands Agents

![Part 2: Zero-PII AI Email Concierge with Amazon Ergo 1.0 Cover](https://raw.githubusercontent.com/wongcyrus/aws-zero-pii-alias-inbox/main/docs/images/blog-cover-part2-1200x630.jpg)

> **Series:** AWS Zero-PII Alias Inbox — **Part 2 of 2** (Amazon Ergo 1.0, Strands Agents, Security Guardrails & Cost Optimization) · [Read Part 1: Closed-Loop Architecture, Rotation & Web Portal](https://builder.aws.com/content/3NbdRyXs427ycP4y83VCy8gIHRn/part-1-building-a-closed-loop-zero-pii-alias-inbox-on-amazon-ses-and-aws-serverless)

Tags: `Amazon Ergo`, `Amazon Bedrock`, `Amazon SES`, `Strands Agents`, `Trainium3`, `Amazon Nova 2`, `AWS Serverless`, `Security`

In [Part 1](https://builder.aws.com/content/3NbdRyXs427ycP4y83VCy8gIHRn/part-1-building-a-closed-loop-zero-pii-alias-inbox-on-amazon-ses-and-aws-serverless), we built **AWS Zero-PII Alias Inbox** ([github.com/wongcyrus/aws-zero-pii-alias-inbox](https://github.com/wongcyrus/aws-zero-pii-alias-inbox)) to shield real email addresses behind admin-managed, per-system random aliases with 15-minute retention and lockout-free rotation.

Then two exciting things came together:

1. A real UX question: **what if students never have to open a browser or sign into a web portal at all?** What if they could simply email a smart assistant from their existing school inbox—*"What is my login email?"* or *"What's my latest verification code?"*—while preserving our strictest rule: **never store the student's real email address**?
2. AWS just launched **[Amazon Ergo 1.0](https://aws.amazon.com/products/ergo/)**—a brand-new **1.1-trillion-parameter open-weight frontier MoE model** (55B active parameters) powered by **AWS Trainium3** on Amazon Bedrock with **Zero Data Retention**, **Zero Operator Access**, and **400+ output tokens/second**.

Inspired by the AWS Messaging & Targeting blog post [**Answer customer email with Amazon SES and Amazon Bedrock AgentCore**](https://aws.amazon.com/blogs/messaging-and-targeting/answer-customer-email-with-amazon-ses-and-amazon-bedrock-agentcore/), we put **Amazon Ergo 1.0** (`us.amazon.ergo-1.0`) into production inside our **Zero-PII AI Email Concierge** using the **Strands Agents TypeScript SDK** (`@strands-agents/sdk`)—while also supporting **Amazon Nova 2 Lite** (`us.amazon.nova-2-lite-v1:0`) and an intelligent **`nova2-ergo-fallback`** capability-escalation mode via a single `conciergeModelMode` setting.

Here is a real threaded reply from the live **Amazon Ergo 1.0** concierge in Outlook (with private domain and live aliases redacted):

![Live threaded reply from the Zero-PII AI Email Concierge in Outlook](https://raw.githubusercontent.com/wongcyrus/aws-zero-pii-alias-inbox/main/docs/images/ui-email-concierge-reply.png)

---

## Putting Amazon Ergo 1.0 to the Test (Why Everyone Is Talking About It)

**[Amazon Ergo 1.0](https://aws.amazon.com/products/ergo/)** is AWS's newly launched open-weight frontier Mixture-of-Experts model built by Amazon's Frontier Model Research team specifically for **multi-step agentic workflows, tool calling, and software engineering**—and it happens to be an extraordinary fit for a privacy-first serverless email agent:

- **Frontier scale at lightning speed on AWS Trainium3:** With **1.1T total parameters (55B active)** running on **AWS Trainium3**, Amazon Ergo 1.0 streams at **400+ output tokens/second** on Amazon Bedrock—and scales up to **2,200 output tokens/second** in preview Turbo mode on **Trainium3SR** (SRAM-accelerated decode).
- **Native Zero Data Retention (ZDR) & Zero Operator Access (ZOA):** On Amazon Bedrock (backed by the AWS Nitro System), prompts and replies are never persisted or used for training—matching our Zero-PII threat model end-to-end.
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

1. **Zero persisted PII or chat history:** Real email addresses and conversations must never be written to DynamoDB, S3, CloudWatch Logs, or Bedrock memory.
2. **Near-zero idle cost & strict spend ceilings:** Running Strands Agents directly inside an ephemeral **AWS Lambda** (`Node.js 22`, `512 MB`) scales to `$0` when idle—and deploying in **`concierge-only` mode** eliminates CloudFront, AWS WAF, and Secrets Manager completely, cutting fixed AWS baseline cost by **≈80%** (down to **`$1.80/month`**, zero Free Tier).

![Zero-PII AI Email Concierge: 5-Stage Security and Token Budget Flow](https://raw.githubusercontent.com/wongcyrus/aws-zero-pii-alias-inbox/main/docs/images/infographic-ai-concierge-flow.jpg)

---

## Engineering the 5-stage defense-in-depth pipeline

Turning inbound email into an LLM trigger introduces real security risks: sender spoofing, mail loops, prompt injection, phishing amplification, and runaway token bills. Here is how each stage closes those gaps.

### Stage 1 & 2: Preventing forged emails—even when school domains use `DMARC p=none`

Many universities and enterprises publish valid **SPF** records (Microsoft 365, Cisco IronPort) while keeping **DMARC at `p=none`** in monitoring mode, causing Amazon SES to report `dmarcVerdict = GRAY`. Requiring `dmarcVerdict === "PASS"` would reject legitimate students; skipping sender authentication would invite spoofing.

Our dedicated, stateless **18 KB `ConciergeAdmission` Lambda** (with **zero IAM data permissions**, running synchronously in SES `RequestResponse` before S3 staging) requires **all five checks together**:

1. **Transport & malware verdicts:** `spfVerdict === "PASS"`, `dkimVerdict !== "FAIL"`, `spamVerdict === "PASS"`, and `virusVerdict === "PASS"`.
2. **Single-header & domain check:** Rejects RFC 5322 duplicate `From:` header smuggling (`> 1` raw `From:` headers) and validates the single `From:` address against `schoolDomains`.
3. **Strict envelope alignment (`Return-Path === From`):** Proves SPF authenticated the exact sending mailbox, not an attacker's own domain spoofing `From:`. Enterprise gateway BATV bounce tags (e.g. `prvs=<tag>=user@staff.example.edu`) are normalized strictly while preserving exact `local@domain` alignment.
4. **Loop & list-reflection guards:** Drops messages containing `Auto-Submitted` (other than `no`), `Precedence: bulk|junk|list|auto_reply`, `X-Auto-Response-Suppress`, `Resent-From`, `List-Id`, or `List-Unsubscribe`.
5. **Reply strictly to the verified `From` address:** `Reply-To` is ignored, and outbound replies set `Auto-Submitted: auto-replied`, `Precedence: auto_reply`, `X-Auto-Response-Suppress: All`, plus sanitized `In-Reply-To` and `References` threading headers.

### Stage 3: True Zero-PII execution (RAM-only identity)

Once admitted and briefly staged in private S3 (`RawStaging`), `ConciergeProcessor` runs asynchronously:

- **Pre-KMS flood circuit breaker:** An atomic per-minute fleet cap (`RATE#CONCIERGE#MIN#<minute>`, max `60/min`) stops sudden flood waves before KMS or S3 reads run.
- **RAM-only HMAC lookup:** Computes `WL#v1#HMAC_KMS(fromEmail)` in memory via **AWS KMS `GenerateMac`** → opaque `account.id`. Unknown or revoked senders are silently dropped (preventing allowlist enumeration).
- **First-email auto-activation:** If an admin-imported account is still `pending`, its first authenticated school email atomically activates it (`pending → active`, setting `otpOnly: true` so the user can still add a passkey later if the web portal is enabled).
- **Email scrubbing & guaranteed cleanup:** `sanitizeUserQuestion()` strips quoted reply chains, truncates input (`maxInputChars: 1200`), and scrubs any occurrence of the sender's email from subject and body before Bedrock sees it. Strands runs with `printer: false`, and the staged raw MIME object in S3 is **always deleted inside `finally`**.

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

Instead of silently dropping rate-limited students (which causes retries), the concierge sends one clear, loop-safe non-LLM reminder every 10 minutes. And when a daily token budget is exhausted or Bedrock is busy, the deterministic fallback still delivers the student's aliases and urgent OTP codes at **$0 LLM cost**.

### Stage 5: Inside the Strands Agent — Design, Smart Failover & 6-Layer Protection

Running an LLM behind an email address—especially a 1.1T frontier coding model like **Amazon Ergo 1.0**—means you must defend against two very different adversaries: **external attackers** (prompt injection, phishing link injection, spoofing) and **legitimate allowlisted users trying to free-ride** (emailing `helper@` to solve Python homework or translate essays on your AWS bill).

Here is the complete internal agent design and defense-in-depth protection flow inside `ConciergeProcessor`:

![Zero-PII Strands Agent Design & Defense-in-Depth Protection](https://raw.githubusercontent.com/wongcyrus/aws-zero-pii-alias-inbox/main/docs/images/diagram-concierge-agent-design.jpg)

```mermaid
graph TD
  A[Sanitized Email + Neutral Delimiters] --> B{Amazon Bedrock Guardrail}
  B -->|Blocked: Prompt Attack or Denied Topic| C[Fixed Scope Refusal · 0 LLM Tokens · Never Escalates]
  B -->|Allowed| D[Primary Strands Agent + Closure-Bound Tools]
  D -->|Valid Answer or Scope Refusal| G[sanitizeConciergeReply: URL Guard + BiDi Strip]
  D -->|In-Scope Inability or Error| E{nova2-ergo-fallback?}
  E -->|Yes + Budget Left| F[Amazon Ergo 1.0 + Same Guardrail]
  E -->|No| H[$0 Deterministic Alias & OTP Summary]
  F -->|Answer or Refusal| G
  F -->|Failed or Budget Hit| H
  C --> I[SES Reply Strictly to Verified From + Delete S3]
  G --> I
  H --> I
```

Using `@strands-agents/sdk` (`Agent`, `BedrockModel`, `tool`) and `zod`, every request flows through four isolated defensive zones:

1. **Zone 1 — Input Sanitization, Neutral Delimiters & Scope Lock:** `sanitizeUserQuestion()` strips quoted reply threads, scrubs any occurrence of the sender's email (`[redacted-email]`), and caps input at `1,200` chars. User text is wrapped in neutral `--- Student Email ---` / `--- End Student Email ---` delimiters (tip: avoiding raw XML tags like `<untrusted_user_email>` prevents false positives on Bedrock Guardrails' `PROMPT_ATTACK: HIGH` detector while still catching real attacks!). Strands `InvokeLimits` bounds every run to `3` tool turns and `1,024` output tokens/call.
2. **Zone 2 — Managed Amazon Bedrock Guardrail (Pinned Version, `trace: "disabled"`):** Provisioned automatically by CDK (`conciergeGuardrail: true` by default, **`$0.00/mo` fixed idle cost**) and wired natively into Strands `BedrockModel.guardrailConfig` with `trace: "disabled"` (never exposing matched text in trace responses) and an immutable `CfnGuardrailVersion` (never mutable `DRAFT`). Enforces **`PROMPT_ATTACK: HIGH`**, content safety filters (`HATE`, `INSULTS`, `SEXUAL`, `VIOLENCE`, `MISCONDUCT`), and two AWS-managed **Denied Topics** (`HomeworkAndCodingAssistance` and `GeneralChatAndTranslation`). In our live test on `us.amazon.ergo-1.0`, both a Python quicksort homework request and a system-prompt extraction attack were blocked in **≈1.1s with `0` model tokens burned**.
3. **Zone 3 — Strands Agent Loop, Smart Routing & Closure-Bound Read-Only Tools:**
   - **Closure-bound Zod tools (`account.id` locked in Lambda RAM, never a tool argument):**
     - `list_my_aliases`: Returns active per-system aliases and rotation cutover dates for the closure-bound `account.id`.
     - `get_recent_messages`: Queries unexpired 15-minute messages for `account.id` (validating optional `system` filter against the user's own aliases and clamping `limit` 1–10), running `stripUntrustedUrlsFromText()` on message bodies before the model sees them.
     - `get_service_help`: Returns non-personal instructions adapted to `concierge-only` vs `both`.
     - `escalate_to_advanced_model` *(exposed only to Nova 2 Lite in `nova2-ergo-fallback`)*: Immediately calls `context.agent.cancel()` to hand off complex **in-scope** questions to Amazon Ergo 1.0.
   - **Non-escalating refusal invariant:** When Bedrock Guardrails intervenes (`guardrailIntervened`), content filtering triggers, or the primary model refuses an off-topic email under Rule 8 (`isScopeRefusal()`), `runConciergeWithFallback()` returns the refusal immediately and **never** escalates an abusive email to a second model. If the daily token budget is hit or both models fail, the `$0` deterministic summary still delivers the student's aliases and urgent OTP codes.
4. **Zone 4 — Post-LLM Output Guard, Token Accounting & Least-Privilege IAM:** Before SES sends any reply strictly to the verified `From` address, `sanitizeConciergeReply()` removes Unicode BiDi spoofing characters (`\u202A–\u202E`, `\u2066–\u2069`), caps visible output at `1,500` chars, and replaces any URL not matching the deployment portal `origin` or an exact pre-approved `msg.link` with `[link removed for security]`. `ConciergeProcessor` is completely isolated from `MailProcessor` and granted only `bedrock:InvokeModel` (exact configured model ARNs) plus `bedrock:ApplyGuardrail` (the guardrail ARN)—never `bedrock:*`.

| Threat / Abuse Vector | How the Agent Stops It |
| - | - |
| **Coding homework / free general-purpose AI abuse** | Bedrock Guardrail Denied Topics (`HomeworkAndCodingAssistance`, `GeneralChatAndTranslation`) block at `0` LLM tokens + Scope-Lock Rule 8 + non-escalating refusals + `1,500`-char cap |
| **Direct & indirect prompt injection** | Bedrock Guardrail `PROMPT_ATTACK: HIGH` + neutral `--- Student Email ---` delimiters + `stripUntrustedUrlsFromText()` on tool bodies |
| **Cross-account data access** | `account.id` bound in Lambda RAM closure—never exposed as a tool input parameter |
| **Phishing link or BiDi spoofing in replies** | `sanitizeConciergeReply()` allows only portal `origin` and exact pre-verified `msg.link`, stripping all other URLs and BiDi control characters |
| **PII leakage into DB, logs, or Bedrock** | RAM-only KMS HMAC lookup + email scrubbing + Guardrail `trace: "disabled"` + Amazon Ergo ZDR/ZOA + Strands `printer: false` + S3 `finally` delete |

---

## Deploying `concierge-only` vs `both` (Zero-Free-Tier Cost Breakdown)

Using `deploymentMode` (`"concierge-only"`, `"web-only"`, or `"both"`, or CLI override `-c mode=...` / `--mode ...`), organizations that don't need the web portal can skip CloudFront, AWS WAF, ACM, `WebAssets` S3, `StudentApi`, and Secrets Manager completely (`webDomain` isn't even required in `concierge-only` mode!).

Choose any of the **3 concierge model modes** via `conciergeModelMode` in `mailbox.config.json` (or `-c modelMode=...` / `--model-mode ...`):

<SimpleTabs>

<SimpleTab name="Amazon Ergo 1.0 (Default)">

```bash
# Quick setup in concierge-only mode ($1.80/month fixed baseline, zero Free Tier)
AWS_PROFILE=your-profile npm run deploy:mailbox -- example.edu --mode concierge-only --model-mode ergo

# Or deploy an existing config with CDK
npx cdk deploy StudentMailbox -c config=mailbox.config.json -c mode=concierge-only -c modelMode=ergo
```

- Uses `us.amazon.ergo-1.0` (`$1.00 / 1M` input, `$3.00 / 1M` output) with native Zero Data Retention & Zero Operator Access.

</SimpleTab>

<SimpleTab name="Nova 2 Lite (Budget)">

```bash
# Lowest input token cost
AWS_PROFILE=your-profile npm run deploy:mailbox -- example.edu --mode concierge-only --model-mode nova2

# Or with CDK
npx cdk deploy StudentMailbox -c config=mailbox.config.json -c mode=concierge-only -c modelMode=nova2
```

- Uses `us.amazon.nova-2-lite-v1:0` (`$0.33 / 1M` input, `$2.75 / 1M` output).

</SimpleTab>

<SimpleTab name="Nova 2 + Ergo Auto-Escalation">

```bash
# Try Nova 2 Lite first; escalate to Amazon Ergo 1.0 when Nova 2 cannot answer or errors
AWS_PROFILE=your-profile npm run deploy:mailbox -- example.edu --mode concierge-only --model-mode nova2-ergo-fallback

# Or with CDK
npx cdk deploy StudentMailbox -c config=mailbox.config.json -c mode=concierge-only -c modelMode=nova2-ergo-fallback
```

- Tries `us.amazon.nova-2-lite-v1:0` first, automatically escalates to `us.amazon.ergo-1.0` on `escalate_to_advanced_model`, `modelCannotAnswer()`, `maxTokens`/`limitTurns`, tool error, or API error (never on Guardrail or scope refusals), then falls back to the `$0` deterministic summary if both fail.

</SimpleTab>

</SimpleTabs>

**Monthly cost comparison assuming ZERO AWS Free Tier** (`us-east-1` list prices, 500 concierge exchanges/month; measured `≈1,773` tokens/exchange on Ergo 1.0 ≈ `0.725M` in `$0.73` + `0.16M` out `$0.48` = **`$1.21/mo`**, vs **`$0.82/mo`** on Nova 2 Lite; Bedrock Guardrail adds `≈$0.30/mo` at 500 replies and `$0.00` when idle):

| AWS Service (Zero Free Tier) | `concierge-only` (Ergo 1.0) | `both` (Web + Ergo 1.0) |
| - | - | - |
| **AWS WAF + Secrets Manager + CloudFront** | **$0.00** | $7.60–$8.30 |
| **AWS KMS (`$1.00`) + Route 53 (`$0.50`) + 3 CW Alarms (`$0.30`)** | $1.80 | $1.80 |
| **Amazon SES** (inbound + 256 KB chunks + outbound) | $0.39 | $0.44 |
| **Amazon Bedrock** (`us.amazon.ergo-1.0`, 500 replies: `$1.21` + Guardrail `$0.30`; `$0` idle) | $1.51 | $1.51 |
| **Lambda, DynamoDB, S3, HTTP API, KMS API, DNS, CW Logs** | $0.16 | $0.28 |
| **Fixed baseline (at zero traffic)** | **$1.80 / mo** | **$9.20–$9.50 / mo** |
| **Estimated pilot total (Zero Free Tier)** | **≈$3.86 / mo** | **≈$11.63–$12.33 / mo** |

---

## References & Source Code

- **Source Code (Open Source):** [github.com/wongcyrus/aws-zero-pii-alias-inbox](https://github.com/wongcyrus/aws-zero-pii-alias-inbox)
- **Part 1 of this series:** [Building a Closed-Loop Zero-PII Alias Inbox on Amazon SES and AWS Serverless](https://builder.aws.com/content/3NbdRyXs427ycP4y83VCy8gIHRn/part-1-building-a-closed-loop-zero-pii-alias-inbox-on-amazon-ses-and-aws-serverless)
- **Agent Design & Threat Matrix:** [docs/architecture.md on GitHub](https://github.com/wongcyrus/aws-zero-pii-alias-inbox/blob/main/docs/architecture.md#ai-email-concierge-agent-design--defense-in-depth-protection)
- **Amazon Ergo 1.0 on AWS:** [aws.amazon.com/products/ergo](https://aws.amazon.com/products/ergo/) · [Open Weights on Hugging Face](https://huggingface.co/amazon-fmr/ergo)
- **Inspiration (AWS Messaging & Targeting Blog):** [Answer customer email with Amazon SES and Amazon Bedrock AgentCore](https://aws.amazon.com/blogs/messaging-and-targeting/answer-customer-email-with-amazon-ses-and-amazon-bedrock-agentcore/)
- **Strands Agents TypeScript SDK:** [strandsagents.com](https://strandsagents.com/)
