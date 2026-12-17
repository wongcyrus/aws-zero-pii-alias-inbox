import assert from "node:assert/strict";
import { test } from "node:test";
import type { SESMessage, SESReceiptStatus } from "aws-lambda";
import {
  Model,
  type BaseModelConfig,
  type Message,
  type ModelStreamEvent,
  type StreamOptions,
} from "@strands-agents/sdk";
import {
  admittedConciergeMail,
  bedrockResourceArns,
  buildReplySubject,
  defaultConciergeLimits,
  formatDeterministicFallback,
  formatRateLimitNotice,
  normalizeEnvelopeSource,
  parseConciergeLimits,
  safeMessageIdHeader,
  sanitizeConciergeReply,
  sanitizeUserQuestion,
  stripUntrustedUrlsFromText,
  supportsTemperature,
} from "../src/concierge-policy.js";
import { admitted } from "../src/inbound-policy.js";
import { runConciergeAgent } from "../src/concierge.js";

const conciergeAddress = "helper@inbox.example.edu";
const schoolDomains = ["students.example.edu", "staff.example.edu"];

function makeSesMessage(overrides?: {
  source?: string;
  from?: string[];
  recipients?: string[];
  spf?: SESReceiptStatus["status"];
  dkim?: SESReceiptStatus["status"];
  dmarc?: SESReceiptStatus["status"];
  spam?: SESReceiptStatus["status"];
  virus?: SESReceiptStatus["status"];
  headers?: { name: string; value: string }[];
  messageIdHeader?: string;
}): SESMessage {
  return {
    mail: {
      timestamp: "2026-12-17T11:00:00.000Z",
      source: overrides?.source ?? "student@students.example.edu",
      messageId: "abc123msg001",
      destination: overrides?.recipients ?? [conciergeAddress],
      headersTruncated: false,
      headers: overrides?.headers ?? [],
      commonHeaders: {
        returnPath: overrides?.source ?? "student@students.example.edu",
        from: overrides?.from ?? ["Student <student@students.example.edu>"],
        date: "Thu, 17 Dec 2026 11:00:00 +0000",
        to: overrides?.recipients ?? [conciergeAddress],
        messageId: overrides?.messageIdHeader ?? "<msg-1@students.example.edu>",
        subject: "What is my Classroom app alias?",
      },
    },
    receipt: {
      timestamp: "2026-12-17T11:00:00.000Z",
      processingTimeMillis: 50,
      recipients: overrides?.recipients ?? [conciergeAddress],
      spamVerdict: { status: overrides?.spam ?? "PASS" },
      virusVerdict: { status: overrides?.virus ?? "PASS" },
      spfVerdict: { status: overrides?.spf ?? "PASS" },
      dkimVerdict: { status: overrides?.dkim ?? "PASS" },
      dmarcVerdict: { status: overrides?.dmarc ?? "GRAY" },
      action: { type: "Lambda", functionArn: "arn:aws:lambda:us-east-1:111111111111:function:test", invocationType: "RequestResponse" },
    },
  };
}

class ScriptedStrandsModel extends Model<BaseModelConfig> {
  private config: BaseModelConfig = { modelId: "us.amazon.nova-2-lite-v1:0", maxTokens: 256 };
  public calls: { messages: Message[]; options?: StreamOptions }[] = [];
  constructor(private readonly turns: ModelStreamEvent[][]) {
    super();
  }
  updateConfig(modelConfig: BaseModelConfig): void {
    this.config = { ...this.config, ...modelConfig };
  }
  getConfig(): BaseModelConfig {
    return this.config;
  }
  async *stream(messages: Message[], options?: StreamOptions): AsyncIterable<ModelStreamEvent> {
    const idx = this.calls.length;
    this.calls.push({ messages: [...messages], options });
    const events = this.turns[Math.min(idx, this.turns.length - 1)] ?? [];
    for (const event of events) yield event;
  }
}

test("admittedConciergeMail accepts SPF-verified aligned school email even when DMARC is GRAY (p=none)", () => {
  const result = admittedConciergeMail(makeSesMessage({ dmarc: "GRAY", dkim: "GRAY" }), conciergeAddress, schoolDomains);
  assert.deepEqual(result, {
    fromEmail: "student@students.example.edu",
    recipient: conciergeAddress,
    received: Math.floor(Date.parse("2026-12-17T11:00:00.000Z") / 1000),
    messageId: "abc123msg001",
    headerMessageId: "<msg-1@students.example.edu>",
  });
});

test("admittedConciergeMail accepts enterprise BATV envelope aligned to school sender", () => {
  assert.equal(normalizeEnvelopeSource("prvs=1234abcd=teacher@staff.example.edu"), "teacher@staff.example.edu");
  const result = admittedConciergeMail(
    makeSesMessage({
      source: "prvs=9a8b7c6d=teacher@staff.example.edu",
      from: ["teacher@staff.example.edu"],
      dkim: "GRAY",
      dmarc: "GRAY",
    }),
    conciergeAddress,
    schoolDomains,
  );
  assert.equal(result?.fromEmail, "teacher@staff.example.edu");
});

test("admittedConciergeMail rejects spoofed From, failed SPF/DKIM, external domains, and auto-reply loops", () => {
  assert.equal(
    admittedConciergeMail(makeSesMessage({ source: "attacker@evil.example" }), conciergeAddress, schoolDomains),
    undefined,
  );
  assert.equal(
    admittedConciergeMail(makeSesMessage({ source: "other@students.example.edu" }), conciergeAddress, schoolDomains),
    undefined,
  );
  assert.equal(
    admittedConciergeMail(makeSesMessage({ spf: "FAIL" }), conciergeAddress, schoolDomains),
    undefined,
  );
  assert.equal(
    admittedConciergeMail(makeSesMessage({ spf: "GRAY" }), conciergeAddress, schoolDomains),
    undefined,
  );
  assert.equal(
    admittedConciergeMail(makeSesMessage({ dkim: "FAIL" }), conciergeAddress, schoolDomains),
    undefined,
  );
  assert.equal(
    admittedConciergeMail(
      makeSesMessage({ source: "student@external.example", from: ["student@external.example"] }),
      conciergeAddress,
      schoolDomains,
    ),
    undefined,
  );
  assert.equal(
    admittedConciergeMail(
      makeSesMessage({ headers: [{ name: "Auto-Submitted", value: "auto-replied" }] }),
      conciergeAddress,
      schoolDomains,
    ),
    undefined,
  );
  assert.equal(
    admittedConciergeMail(
      makeSesMessage({ headers: [{ name: "Precedence", value: "bulk" }] }),
      conciergeAddress,
      schoolDomains,
    ),
    undefined,
  );
  assert.equal(
    admittedConciergeMail(
      makeSesMessage({ headers: [{ name: "X-Auto-Response-Suppress", value: "All" }] }),
      conciergeAddress,
      schoolDomains,
    ),
    undefined,
  );
  assert.ok(
    admittedConciergeMail(
      makeSesMessage({ headers: [{ name: "Auto-Submitted", value: "no" }] }),
      conciergeAddress,
      schoolDomains,
    ),
  );
});

test("sanitizeUserQuestion removes sender email, quoted history, and enforces input char cap", () => {
  const sanitized = sanitizeUserQuestion(
    "Help for STUDENT@STUDENTS.EXAMPLE.EDU",
    "Hi, please give me my Classroom app code.\nMy email is student@students.example.edu.\n\nOn Thu, Dec 17 wrote:\n> old quoted text\n--\nSignature",
    "student@students.example.edu",
    100,
  );
  assert.equal(sanitized.subject.includes("student@students.example.edu"), false);
  assert.equal(sanitized.subject.includes("STUDENT@STUDENTS.EXAMPLE.EDU"), false);
  assert.equal(sanitized.body.includes("student@students.example.edu"), false);
  assert.equal(sanitized.body.includes("old quoted text"), false);
  assert.equal(sanitized.body.includes("Signature"), false);
  assert.ok(sanitized.body.length <= 100);
});

test("parseConciergeLimits validates bounds and bedrockResourceArns formats least-privilege ARNs", () => {
  const defaults = parseConciergeLimits(undefined);
  assert.deepEqual(defaults, defaultConciergeLimits);
  assert.throws(() => parseConciergeLimits({ maxRequestsPerHour: 100, maxRequestsPerDay: 50 }));
  assert.throws(() => parseConciergeLimits({ maxTokensPerUserPerDay: 500_000, globalMaxTokensPerDay: 100_000 }));
  assert.throws(() => parseConciergeLimits({ maxOutputTokens: 5000 }));

  assert.deepEqual(bedrockResourceArns("us.amazon.ergo-1.0", "us-east-1", "111111111111"), [
    "arn:aws:bedrock:us-east-1:111111111111:inference-profile/us.amazon.ergo-1.0",
    "arn:aws:bedrock:*::foundation-model/amazon.ergo-1.0",
  ]);
  assert.deepEqual(bedrockResourceArns("us.amazon.nova-2-lite-v1:0", "us-east-1", "111111111111"), [
    "arn:aws:bedrock:us-east-1:111111111111:inference-profile/us.amazon.nova-2-lite-v1:0",
    "arn:aws:bedrock:*::foundation-model/amazon.nova-2-lite-v1:0",
  ]);
  assert.equal(supportsTemperature("us.amazon.ergo-1.0"), false);
  assert.equal(supportsTemperature("global.amazon.ergo-1.0"), false);
  assert.equal(supportsTemperature("us.amazon.nova-2-lite-v1:0"), true);
  assert.deepEqual(bedrockResourceArns("amazon.nova-lite-v1:0", "us-east-1", "111111111111"), [
    "arn:aws:bedrock:us-east-1::foundation-model/amazon.nova-lite-v1:0",
  ]);
  assert.equal(buildReplySubject("My code\r\nInjected: bad"), "Re: My code Injected: bad");
  assert.equal(safeMessageIdHeader("<ok-1@students.example.edu>"), "<ok-1@students.example.edu>");
  assert.equal(safeMessageIdHeader("<bad\r\n@evil>"), undefined);
});

test("runConciergeAgent runs Strands Agent with server-bound Zod tools and accumulates token usage", async () => {
  const seenToolCalls: string[] = [];
  const model = new ScriptedStrandsModel([
    [
      { type: "modelMessageStartEvent", role: "assistant" },
      { type: "modelContentBlockStartEvent", start: { type: "toolUseStart", name: "list_my_aliases", toolUseId: "t1" } },
      { type: "modelContentBlockDeltaEvent", delta: { type: "toolUseInputDelta", input: "{}" } },
      { type: "modelContentBlockStopEvent" },
      { type: "modelContentBlockStartEvent", start: { type: "toolUseStart", name: "get_recent_messages", toolUseId: "t2" } },
      { type: "modelContentBlockDeltaEvent", delta: { type: "toolUseInputDelta", input: JSON.stringify({ system: "classroom-app", limit: 5 }) } },
      { type: "modelContentBlockStopEvent" },
      { type: "modelMessageStopEvent", stopReason: "toolUse" },
      { type: "modelMetadataEvent", usage: { inputTokens: 220, outputTokens: 45, totalTokens: 265 } },
    ],
    [
      { type: "modelMessageStartEvent", role: "assistant" },
      { type: "modelContentBlockStartEvent" },
      {
        type: "modelContentBlockDeltaEvent",
        delta: {
          type: "textDelta",
          text: "Your alias is amber-river-lantern-cedar-harbor@inbox.example.edu and your code is 12345678.",
        },
      },
      { type: "modelContentBlockStopEvent" },
      { type: "modelMessageStopEvent", stopReason: "endTurn" },
      { type: "modelMetadataEvent", usage: { inputTokens: 380, outputTokens: 60, totalTokens: 440 } },
    ],
  ]);

  const result = await runConciergeAgent({
    subject: "My Classroom app code?",
    body: "Please check my alias and latest OTP.",
    modelId: "us.amazon.nova-2-lite-v1:0",
    limits: { ...defaultConciergeLimits, maxOutputTokens: 256, maxToolTurns: 3 },
    maxTokensBudgetForRequest: 2000,
    model,
    tools: {
      getAliases: () => {
        seenToolCalls.push("list_my_aliases");
        return [
          {
            systemId: "classroom-app",
            label: "Classroom app",
            address: "amber-river-lantern-cedar-harbor@inbox.example.edu",
          },
        ];
      },
      getMessages: async (systemFilter) => {
        seenToolCalls.push(`get_recent_messages:${systemFilter ?? "all"}`);
        return [
          {
            systemId: systemFilter ?? "classroom-app",
            label: "Classroom app",
            receivedAt: 1700000000,
            expiresAt: 1700000900,
            subject: "Your authentication code",
            code: "12345678",
            body: "Your authentication code is 12345678.",
          },
        ];
      },
      origin: "https://mailbox.example.edu",
      nowSeconds: () => 1700000100,
    },
  });

  assert.equal(model.calls.length, 2);
  assert.ok(seenToolCalls.includes("list_my_aliases"));
  assert.ok(seenToolCalls.includes("get_recent_messages:classroom-app"));
  assert.equal(result.tokensUsed, 705);
  assert.equal(result.exhaustedBudget, false);
  assert.match(result.reply ?? "", /12345678/);
});

test("runConciergeAgent stops via Strands InvokeLimits when token budget is exceeded and fallback formats summary", async () => {
  const model = new ScriptedStrandsModel([
    [
      { type: "modelMessageStartEvent", role: "assistant" },
      { type: "modelContentBlockStartEvent", start: { type: "toolUseStart", name: "list_my_aliases", toolUseId: "t1" } },
      { type: "modelContentBlockDeltaEvent", delta: { type: "toolUseInputDelta", input: "{}" } },
      { type: "modelContentBlockStopEvent" },
      { type: "modelMessageStopEvent", stopReason: "toolUse" },
      { type: "modelMetadataEvent", usage: { inputTokens: 280, outputTokens: 50, totalTokens: 330 } },
    ],
  ]);

  const result = await runConciergeAgent({
    subject: "Help",
    body: "List everything",
    modelId: "us.amazon.nova-2-lite-v1:0",
    limits: { ...defaultConciergeLimits, maxOutputTokens: 256, maxToolTurns: 3 },
    maxTokensBudgetForRequest: 300,
    model,
    tools: {
      getAliases: () => [],
      getMessages: async () => [],
      origin: "https://mailbox.example.edu",
      nowSeconds: () => 1700000100,
    },
  });

  assert.equal(model.calls.length, 1);
  assert.equal(result.stopReason, "limitTotalTokens");
  assert.equal(result.reply, undefined);
  assert.equal(result.exhaustedBudget, true);
  assert.equal(result.tokensUsed, 330);

  const fallback = formatDeterministicFallback(
    {
      origin: "https://mailbox.example.edu",
      aliases: [
        {
          systemId: "classroom-app",
          label: "Classroom app",
          address: "new-alias@inbox.example.edu",
          retiringAddress: "old-alias@inbox.example.edu",
          retiringExpiresAt: 1700500000,
        },
      ],
      messages: [
        {
          systemId: "classroom-app",
          label: "Classroom app",
          receivedAt: 1700000000,
          expiresAt: 1700000900,
          subject: "Your authentication code",
          code: "87654321",
        },
      ],
    },
    "token_budget",
    1700000100,
  );
  assert.match(fallback, /daily token budget/i);
  assert.match(fallback, /new-alias@inbox\.example\.edu/);
  assert.match(fallback, /old-alias@inbox\.example\.edu/);
  assert.match(fallback, /87654321/);
});

test("formatRateLimitNotice explains cooldown, hourly, daily, and global limits with portal fallback", () => {
  const origin = "https://mailbox.example.edu";
  assert.match(formatRateLimitNotice("cooldown", defaultConciergeLimits, origin), /30 seconds/);
  assert.match(formatRateLimitNotice("hourly", defaultConciergeLimits, origin), /15 emails/);
  assert.match(formatRateLimitNotice("daily", defaultConciergeLimits, origin), /50 emails/);
  assert.match(formatRateLimitNotice("global_daily", defaultConciergeLimits, origin), /daily system limit/);
  assert.match(formatRateLimitNotice("cooldown", defaultConciergeLimits, origin), /https:\/\/mailbox\.example\.edu\//);
});

test("security hardening blocks duplicate From smuggling, list headers, BiDi spoofing, and prompt-injected phishing URLs", () => {
  // Duplicate From header smuggling rejected on concierge
  assert.equal(
    admittedConciergeMail(
      makeSesMessage({
        headers: [
          { name: "From", value: "student@students.example.edu" },
          { name: "From", value: "attacker@evil.example" },
        ],
      }),
      conciergeAddress,
      schoolDomains,
    ),
    undefined,
  );
  // Resent-From / List-Id rejected on concierge
  assert.equal(
    admittedConciergeMail(
      makeSesMessage({ headers: [{ name: "Resent-From", value: "relay@students.example.edu" }] }),
      conciergeAddress,
      schoolDomains,
    ),
    undefined,
  );
  assert.equal(
    admittedConciergeMail(
      makeSesMessage({ headers: [{ name: "List-Id", value: "<students.example.edu>" }] }),
      conciergeAddress,
      schoolDomains,
    ),
    undefined,
  );
  // Duplicate From header smuggling rejected on standard alias inbound mail
  const aliasMsg = makeSesMessage({
    dmarc: "PASS",
    recipients: ["amber-river@inbox.example.edu"],
    from: ["noreply@login.example.org"],
    headers: [
      { name: "From", value: "noreply@login.example.org" },
      { name: "From", value: "spoof@evil.example" },
    ],
  });
  assert.equal(
    admitted(aliasMsg, "inbox.example.edu", [{
      system: "classroom-app",
      domain: "login.example.org",
      label: "Classroom",
      linkHosts: [],
      linkPathPrefixes: [],
      codeLength: 6,
    }]),
    undefined,
  );
  // Indirect prompt injection URL stripping on tool input
  const scrubbedBody = stripUntrustedUrlsFromText(
    "Click https://evil.example/steal or use https://login.example.org/verify?t=1",
    "https://login.example.org/verify?t=1",
  );
  assert.equal(scrubbedBody.includes("evil.example"), false);
  assert.equal(scrubbedBody.includes("https://login.example.org/verify?t=1"), true);

  // Post-LLM output sanitizer strips injected phishing links & BiDi overrides while keeping verified links + portal URL
  const safeReply = sanitizeConciergeReply(
    "Code \u202E123456. Visit https://evil-phish.example/login or https://login.example.org/verify?t=1 or https://mailbox.example.edu/",
    "https://mailbox.example.edu",
    ["https://login.example.org/verify?t=1"],
  );
  assert.equal(safeReply.includes("\u202E"), false);
  assert.equal(safeReply.includes("evil-phish.example"), false);
  assert.match(safeReply, /\[link removed for security\]/);
  assert.equal(safeReply.includes("https://login.example.org/verify?t=1"), true);
  assert.equal(safeReply.includes("https://mailbox.example.edu/"), true);
});
