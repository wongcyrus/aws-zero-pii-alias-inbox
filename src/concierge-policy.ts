import type { SESMessage } from "aws-lambda";
import { normalizeSchoolEmail } from "./policy.js";

export type ConciergeLimits = {
  cooldownSeconds: number;
  maxRequestsPerHour: number;
  maxRequestsPerDay: number;
  globalMaxRequestsPerDay: number;
  maxInputChars: number;
  maxOutputTokens: number;
  maxToolTurns: number;
  maxTokensPerUserPerDay: number;
  globalMaxTokensPerDay: number;
};

export const defaultConciergeLimits: ConciergeLimits = {
  cooldownSeconds: 30,
  maxRequestsPerHour: 15,
  maxRequestsPerDay: 50,
  globalMaxRequestsPerDay: 1000,
  maxInputChars: 1200,
  maxOutputTokens: 1024,
  maxToolTurns: 3,
  maxTokensPerUserPerDay: 15_000,
  globalMaxTokensPerDay: 300_000,
};

export const nova2ModelId = "us.amazon.nova-2-lite-v1:0";
export const ergoModelId = "us.amazon.ergo-1.0";
export const defaultConciergeModelId = ergoModelId;

export type ConciergeModelMode = "nova2" | "ergo" | "nova2-ergo-fallback";
export const defaultConciergeModelMode: ConciergeModelMode = "ergo";

const validConciergeModelModes = new Set<ConciergeModelMode>(["nova2", "ergo", "nova2-ergo-fallback"]);

export function isConciergeModelMode(value: unknown): value is ConciergeModelMode {
  return typeof value === "string" && validConciergeModelModes.has(value as ConciergeModelMode);
}

export function resolveConciergeModels(
  mode: ConciergeModelMode,
  primaryOverride?: string,
  fallbackOverride?: string,
): { primaryModelId: string; fallbackModelId?: string } {
  if (mode === "nova2") {
    return { primaryModelId: primaryOverride ?? nova2ModelId };
  }
  if (mode === "ergo") {
    return { primaryModelId: primaryOverride ?? ergoModelId };
  }
  return {
    primaryModelId: primaryOverride ?? nova2ModelId,
    fallbackModelId: fallbackOverride ?? ergoModelId,
  };
}

const reservedLocalParts = new Set([
  "verify",
  "noreply",
  "no-reply",
  "postmaster",
  "abuse",
  "mailer-daemon",
  "helper",
  "myinbox",
  "inbox",
  "help",
  "support",
  "admin",
  "bot",
  "ai",
  "concierge",
  "mail",
  "pull",
  "assistant",
  "info",
  "contact",
]);
const geoPrefixPattern = /^(us|eu|apac|global|us-gov|au|jp|ca)\.(.+)$/;

export function supportsTemperature(modelId: string): boolean {
  return !/(?:^|\.)amazon\.ergo/i.test(modelId);
}

export const offTopicRefusalMessage =
  "I can only help with your Alias Inbox email aliases, recent 15-minute verification emails, and alias rotation. Please ask a question about your Alias Inbox.";

const scopeRefusalPattern = /(?:(?:only\s+(?:help|assist|answer)\s+(?:with|about)|outside\s+(?:the\s+)?scope|limited\s+to).{0,120}(?:alias\s+inbox|email\s+alias|verification\s+(?:email|message|code)|rotation))|(?:(?:只能|僅能)(?:協助|回答|處理|协助|处理).{0,60}(?:alias\s+inbox|別名|驗證|别名|验证))/i;

const cannotAnswerPattern = /(?:(?:\b(?:i\s+(?:cannot|can't|am\s+unable\s+to)|i'm\s+unable\s+to|unable\s+to)\s+(?:answer|assist|help|fulfill|process|handle|complete|determine|understand|resolve)\b)|(?:\b(?:i\s+(?:do\s+not|don't)\s+(?:know\s+how\s+to|understand)|i'm\s+not\s+sure\s+(?:how\s+to|what\s+you))\b)|(?:\b(?:cannot|can't)\s+(?:answer|assist\s+with|help\s+with|process|handle)\s+(?:this|your)\s+(?:request|question|inquiry)\b)|(?:(?:無法|不能|无法)(?:回答|協助|處理|协助|处理)))/i;

export function isScopeRefusal(reply: string | undefined): boolean {
  const trimmed = reply?.trim() ?? "";
  return trimmed.length > 0 && scopeRefusalPattern.test(trimmed);
}

/**
 * Detects when a smaller primary model (e.g. Nova 2 Lite) returned a non-answer
 * or inability reply without providing an alias or actionable answer, so
 * nova2-ergo-fallback can escalate the request to Amazon Ergo 1.0.
 * Proper on-policy scope refusals (off-topic/abuse requests) never escalate.
 */
export function modelCannotAnswer(reply: string | undefined): boolean {
  const trimmed = reply?.trim() ?? "";
  if (!trimmed) return true;
  if (isScopeRefusal(trimmed)) return false;
  if (trimmed.length < 400 && cannotAnswerPattern.test(trimmed) && !/@[a-z0-9.-]+\.[a-z]{2,}/i.test(trimmed)) {
    return true;
  }
  return false;
}

export function isGuardrailId(value: unknown): value is string {
  return typeof value === "string" && /^[a-z0-9]{8,64}$/.test(value);
}

/**
 * Production Bedrock Guardrails must pin a numbered version (e.g. "1", "2"),
 * never mutable "DRAFT".
 */
export function isGuardrailVersion(value: unknown): value is string {
  return typeof value === "string" && /^[1-9][0-9]{0,5}$/.test(value);
}

export function isServiceLocalPart(value: unknown): value is string {
  return typeof value === "string" && /^[a-z0-9][a-z0-9._-]{5,31}$/.test(value) && !reservedLocalParts.has(value);
}

export const isConciergeLocalPart = isServiceLocalPart;

export function isBedrockModelId(value: unknown): value is string {
  return typeof value === "string" &&
    /^(?:(?:us|eu|apac|global|us-gov|au|jp|ca)\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)+(?::\d+)?$/.test(value);
}

export function parseConciergeLimits(value: unknown): ConciergeLimits {
  if (value === undefined) return { ...defaultConciergeLimits };
  if (!value || typeof value !== "object") throw new Error("Invalid conciergeLimits");
  const raw = value as Record<string, unknown>;
  const bounds: Record<keyof ConciergeLimits, [number, number]> = {
    cooldownSeconds: [5, 3600],
    maxRequestsPerHour: [1, 200],
    maxRequestsPerDay: [1, 1000],
    globalMaxRequestsPerDay: [1, 50_000],
    maxInputChars: [100, 4000],
    maxOutputTokens: [64, 2048],
    maxToolTurns: [1, 6],
    maxTokensPerUserPerDay: [500, 500_000],
    globalMaxTokensPerDay: [1000, 10_000_000],
  };
  const parsed = { ...defaultConciergeLimits };
  for (const [key, [min, max]] of Object.entries(bounds) as [keyof ConciergeLimits, [number, number]][]) {
    if (raw[key] === undefined) continue;
    const n = raw[key];
    if (typeof n !== "number" || !Number.isInteger(n) || n < min || n > max) {
      throw new Error(`Invalid conciergeLimits.${key}`);
    }
    parsed[key] = n;
  }
  if (parsed.maxRequestsPerHour > parsed.maxRequestsPerDay) {
    throw new Error("conciergeLimits.maxRequestsPerHour cannot exceed maxRequestsPerDay");
  }
  if (parsed.maxTokensPerUserPerDay > parsed.globalMaxTokensPerDay) {
    throw new Error("conciergeLimits.maxTokensPerUserPerDay cannot exceed globalMaxTokensPerDay");
  }
  return parsed;
}

/**
 * Returns least-privilege IAM resource ARNs for bedrock:InvokeModel.
 * Cross-region inference profiles require BOTH the profile ARN in the caller's region
 * and the underlying foundation-model ARN across routed regions.
 */
export function bedrockResourceArns(modelId: string, region: string, account: string): string[] {
  const geoMatch = geoPrefixPattern.exec(modelId);
  if (geoMatch) {
    const baseModelId = geoMatch[2];
    return [
      `arn:aws:bedrock:${region}:${account}:inference-profile/${modelId}`,
      `arn:aws:bedrock:*::foundation-model/${baseModelId}`,
    ];
  }
  return [`arn:aws:bedrock:${region}::foundation-model/${modelId}`];
}

export function bedrockResourceArnsForModels(modelIds: readonly string[], region: string, account: string): string[] {
  const unique = new Set<string>();
  for (const id of modelIds) {
    for (const arn of bedrockResourceArns(id, region, account)) unique.add(arn);
  }
  return [...unique];
}

function headerValues(message: SESMessage, name: string): string[] {
  const target = name.toLowerCase();
  return (message.mail.headers ?? [])
    .filter((header) => header.name?.toLowerCase() === target && typeof header.value === "string")
    .map((header) => header.value.trim());
}

function isAutoOrBulkMail(message: SESMessage): boolean {
  const autoSubmitted = headerValues(message, "auto-submitted");
  if (autoSubmitted.some((value) => value.toLowerCase() !== "no")) return true;
  const precedence = headerValues(message, "precedence");
  if (precedence.some((value) => /^(bulk|junk|list|auto_reply|autoreply)$/i.test(value))) return true;
  if (headerValues(message, "x-auto-response-suppress").length > 0) return true;
  if (headerValues(message, "auto-response-suppress").length > 0) return true;
  if (headerValues(message, "resent-from").length > 0) return true;
  if (headerValues(message, "list-id").length > 0) return true;
  if (headerValues(message, "list-unsubscribe").length > 0) return true;
  return false;
}

function extractAddress(raw: string): string | undefined {
  const trimmed = raw.trim();
  const address = trimmed.includes("<") ? /^[^<>]*<([^<>]+)>$/.exec(trimmed)?.[1] : trimmed;
  return address?.trim().toLowerCase();
}

/**
 * Normalizes optional enterprise gateway BATV tags
 * (e.g. prvs=1234abcd=user@staff.example.edu -> user@staff.example.edu) while preserving
 * strict local-part + domain alignment against the authenticated From address.
 */
export function normalizeEnvelopeSource(source: string | undefined): string | undefined {
  if (!source) return;
  const normalized = source.trim().toLowerCase();
  const batv = /^prvs=[a-z0-9]{4,32}=([^@\s]+@[^@\s]+)$/.exec(normalized);
  return batv ? batv[1] : normalized;
}

export type AdmittedConciergeMail = {
  fromEmail: string;
  recipient: string;
  received: number;
  messageId: string;
  headerMessageId?: string;
};

/**
 * Strict admission check for school-sender emails to the Zero-PII Email Concierge.
 * Note: Many university domains publish DMARC p=none
 * (SES dmarcVerdict=GRAY), so we enforce SPF=PASS + DKIM!=FAIL + spam/virus=PASS +
 * strict envelope alignment (Return-Path === From) + schoolDomains allowlist + loop guards.
 */
export function admittedConciergeMail(
  message: SESMessage,
  conciergeAddress: string,
  schoolDomains: readonly string[],
): AdmittedConciergeMail | undefined {
  const { mail, receipt } = message;
  const expectedRecipient = conciergeAddress.trim().toLowerCase();
  if (!expectedRecipient || !expectedRecipient.includes("@")) return;
  if (
    receipt.spamVerdict?.status !== "PASS" ||
    receipt.virusVerdict?.status !== "PASS" ||
    receipt.spfVerdict?.status !== "PASS" ||
    receipt.dkimVerdict?.status === "FAIL" ||
    mail.headersTruncated ||
    !/^[a-zA-Z0-9-]{1,160}$/.test(mail.messageId)
  ) return;
  if (isAutoOrBulkMail(message)) return;

  const recipients = [...new Set(receipt.recipients.map((recipient) => recipient.trim().toLowerCase()))];
  if (recipients.length !== 1 || recipients[0] !== expectedRecipient) return;

  const rawFromHeaders = headerValues(message, "from");
  if (rawFromHeaders.length > 1) return;

  const fromHeaders = mail.commonHeaders?.from ?? [];
  if (fromHeaders.length !== 1) return;
  const extractedFrom = extractAddress(fromHeaders[0]);
  const fromEmail = normalizeSchoolEmail(extractedFrom, schoolDomains);
  if (!fromEmail || fromEmail === expectedRecipient) return;

  const envelopeSource = normalizeEnvelopeSource(mail.source);
  if (!envelopeSource || envelopeSource !== fromEmail) return;

  const received = Math.floor(Date.parse(mail.timestamp) / 1000);
  if (!Number.isSafeInteger(received)) return;

  const headerMessageId = safeMessageIdHeader(mail.commonHeaders?.messageId);
  return {
    fromEmail,
    recipient: expectedRecipient,
    received,
    messageId: mail.messageId,
    ...(headerMessageId ? { headerMessageId } : {}),
  };
}

export function safeMessageIdHeader(value: unknown): string | undefined {
  if (typeof value !== "string") return;
  const trimmed = value.trim();
  if (!/^<[^\s<>@]{1,120}@[^\s<>@]{1,120}>$/.test(trimmed)) return;
  return trimmed;
}

export function buildReplySubject(subject: string | undefined): string {
  const cleaned = (subject ?? "").replace(/[\r\n]+/g, " ").replace(/\s+/g, " ").trim();
  if (!cleaned) return "Re: Alias Inbox Assistant";
  const prefixed = /^re:/i.test(cleaned) ? cleaned : `Re: ${cleaned}`;
  return prefixed.length > 160 ? `${prefixed.slice(0, 159)}…` : prefixed;
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function stripQuotedReply(text: string): string {
  const lines = text.replace(/\r\n?/g, "\n").split("\n");
  const kept: string[] = [];
  for (const line of lines) {
    const trimmed = line.trim();
    if (/^>/.test(trimmed)) continue;
    if (/^on .+ wrote:$/i.test(trimmed)) break;
    if (/^-{2,}\s*(original message|forwarded message)/i.test(trimmed)) break;
    if (/^from:\s+.+@/i.test(trimmed) && kept.length > 0) break;
    if (trimmed === "--") break;
    kept.push(line);
  }
  return kept.join("\n");
}

/**
 * Strips quoted history, scrubs the sender's real email address (Zero-PII),
 * and enforces strict input length caps before any text reaches Amazon Bedrock.
 */
export function sanitizeUserQuestion(
  subject: string | undefined,
  body: string | undefined,
  fromEmail: string,
  maxInputChars: number,
): { subject: string; body: string } {
  const scrub = (input: string) => {
    const pattern = new RegExp(escapeRegExp(fromEmail), "gi");
    return input
      .replace(pattern, "[redacted-email]")
      .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, " ")
      .replace(/[ \t]+/g, " ")
      .replace(/\n{3,}/g, "\n\n")
      .trim();
  };
  const cleanSubject = scrub(subject ?? "").slice(0, 160);
  const cleanBody = scrub(stripQuotedReply(body ?? "")).slice(0, maxInputChars);
  return { subject: cleanSubject, body: cleanBody };
}

export type ConciergeAliasView = {
  systemId: string;
  label: string;
  address: string;
  retiringAddress?: string;
  retiringExpiresAt?: number;
};

export type ConciergeMessageView = {
  systemId: string;
  label: string;
  receivedAt: number;
  expiresAt: number;
  retiring?: boolean;
  subject?: string;
  body?: string;
  code?: string;
  link?: string;
};

export type ConciergeAccountSnapshot = {
  origin: string;
  aliases: ConciergeAliasView[];
  messages: ConciergeMessageView[];
};

export type RateLimitReason = "cooldown" | "hourly" | "daily" | "global_daily";

const bidiAndControl = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u202A-\u202E\u2066-\u2069]/g;
const urlPattern = /https?:\/\/[^\s<>"')\]}]+/gi;

/**
 * Strips any untrusted URLs from inbound message text before passing to the LLM
 * (preventing indirect prompt-injection phishing links), retaining only an exact
 * pre-validated allowlisted link if present.
 */
export function stripUntrustedUrlsFromText(text: string, allowedLink?: string): string {
  return text
    .replace(bidiAndControl, "")
    .replace(urlPattern, (match) => {
      const cleaned = match.replace(/[.,;!?]+$/, "");
      return allowedLink && cleaned === allowedLink ? match : "[url removed]";
    });
}

/**
 * Post-generation output guard on LLM replies:
 * - Removes control and Unicode BiDi override characters (prevents visual spoofing)
 * - Strips any URL not matching the deployment portal origin or an exact pre-approved
 *   link from the student's live messages (blocks prompt-injected phishing links)
 * - Caps maximum reply length
 */
export function sanitizeConciergeReply(
  reply: string,
  origin: string,
  allowedLinks: readonly string[],
  maxChars = 1500,
): string {
  const normalizedOrigin = origin.replace(/\/+$/, "").toLowerCase();
  const allowedExact = new Set(allowedLinks);
  const scrubbed = reply
    .replace(bidiAndControl, "")
    .replace(urlPattern, (match) => {
      const trailing = /[.,;!?]+$/.exec(match)?.[0] ?? "";
      const candidate = trailing ? match.slice(0, -trailing.length) : match;
      const lower = candidate.toLowerCase();
      if (normalizedOrigin && (lower === normalizedOrigin || lower === `${normalizedOrigin}/`)) return match;
      if (allowedExact.has(candidate)) return match;
      return `[link removed for security]${trailing}`;
    })
    .trim();
  return scrubbed.length > maxChars ? `${scrubbed.slice(0, maxChars - 1)}…` : scrubbed;
}

export function formatRateLimitNotice(
  reason: RateLimitReason,
  limits: ConciergeLimits,
  origin: string,
): string {
  const explanation =
    reason === "cooldown"
      ? `You sent another email too soon. Please wait ${limits.cooldownSeconds} seconds between requests to the email assistant.`
      : reason === "hourly"
        ? `You reached the hourly limit of ${limits.maxRequestsPerHour} emails to the email assistant. Please try again in the next hour.`
        : reason === "daily"
          ? `You reached the daily limit of ${limits.maxRequestsPerDay} emails to the email assistant. Please try again tomorrow (UTC).`
          : "The email assistant is temporarily busy and reached its daily system limit. Please try again tomorrow (UTC).";
  const lines = [explanation];
  if (origin) {
    lines.push("", `You can check your aliases and 15-minute verification emails anytime on the web portal: ${origin}/`);
  }
  lines.push("", "(To prevent email loops, this reminder is sent at most once every 10 minutes.)");
  return lines.join("\n");
}

export function formatDeterministicFallback(
  snapshot: ConciergeAccountSnapshot,
  reason: "token_budget" | "model_unavailable",
  nowSeconds = Math.floor(Date.now() / 1000),
): string {
  const lines: string[] = [];
  if (reason === "token_budget") {
    lines.push("The AI email assistant reached its daily token budget, so here is a direct summary of your Alias Inbox:");
  } else {
    lines.push("The AI email assistant is temporarily busy, so here is a direct summary of your Alias Inbox:");
  }
  lines.push("");
  lines.push("Your active system aliases:");
  if (snapshot.aliases.length === 0) {
    lines.push("- No active aliases are assigned yet.");
  } else {
    for (const item of snapshot.aliases) {
      let row = `- ${item.label} (${item.systemId}): ${item.address}`;
      if (item.retiringAddress && item.retiringExpiresAt && item.retiringExpiresAt > nowSeconds) {
        const date = new Date(item.retiringExpiresAt * 1000).toISOString().slice(0, 10);
        row += ` [rotating from ${item.retiringAddress} until ${date}]`;
      }
      lines.push(row);
    }
  }
  lines.push("");
  lines.push("Recent verification emails (messages disappear 15 minutes after arrival):");
  if (snapshot.messages.length === 0) {
    lines.push("- No unexpired messages right now.");
  } else {
    for (const msg of snapshot.messages.slice(0, 5)) {
      const minsLeft = Math.max(1, Math.ceil((msg.expiresAt - nowSeconds) / 60));
      const parts = [`- [${msg.label}] ${msg.subject || "Verification message"} (${minsLeft} min left)`];
      if (msg.code) parts.push(`  Code: ${msg.code}`);
      if (msg.link) parts.push(`  Link: ${msg.link}`);
      if (msg.body) {
        const cleanBody = stripUntrustedUrlsFromText(msg.body, msg.link);
        const snippet = cleanBody.length > 280 ? `${cleanBody.slice(0, 279)}…` : cleanBody;
        parts.push(`  ${snippet}`);
      }
      lines.push(parts.join("\n"));
    }
  }
  if (snapshot.origin) {
    lines.push("");
    lines.push(`Web portal: ${snapshot.origin}/`);
  }
  return lines.join("\n");
}
