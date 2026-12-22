import assert from "node:assert/strict";
import { test } from "node:test";
import type { SESEvent } from "aws-lambda";
import { GenerateMacCommand, KMSClient } from "@aws-sdk/client-kms";
import { SESv2Client, SendEmailCommand } from "@aws-sdk/client-sesv2";
import { DynamoDBDocumentClient, GetCommand, QueryCommand, TransactWriteCommand, UpdateCommand } from "@aws-sdk/lib-dynamodb";

test("email pull activates an approved account and replies only to its authenticated school inbox", async (t) => {
  const domain = "students.example.edu";
  const schoolEmail = `student@${domain}`;
  const stranger = `stranger@${domain}`;
  const inboxDomain = "inbox.example.edu";
  const address = `pull-7k4m2p@${inboxDomain}`;
  Object.assign(process.env, {
    PULL_ADDRESS: address, SCHOOL_DOMAINS: JSON.stringify([domain]), STATE_TABLE: "accounts",
    EPHEMERAL_TABLE: "ephemeral", MESSAGES_TABLE: "messages", MAC_KEY: "test-key",
  });
  const fixed = 1_800_000_000;
  let clock = fixed;
  t.mock.method(Date, "now", () => clock * 1000);
  const { handler } = await import("../src/email-pull.js");
  const alias = `one-two-three-four-five@${inboxDomain}`;
  const pending = { id: "account", epoch: 0, status: "pending", alias };
  const account = { ...pending };
  const allowed = { id: account.id, enabled: true };
  const locks = new Map<string, number>();
  const sent: SendEmailCommand[] = [];
  let suspended = false;
  let fleetThrottle = false;
  let kmsCalls = 0;
  t.mock.method(KMSClient.prototype, "send", async ({ input }: GenerateMacCommand) => {
    kmsCalls++;
    return {
      Mac: Buffer.from(Buffer.from(input.Message!).toString().endsWith(schoolEmail) ? "approved" : "unknown"),
    };
  });
  t.mock.method(SESv2Client.prototype, "send", async (command: SendEmailCommand) => { sent.push(command); return {}; });
  t.mock.method(DynamoDBDocumentClient.prototype, "send", async (command: GetCommand | TransactWriteCommand | QueryCommand | UpdateCommand) => {
    if (command instanceof UpdateCommand) {
      assert.match(String(command.input.Key?.pk), /^RATE#PULL#MIN#\d+$/);
      if (fleetThrottle) throw Object.assign(new Error(), { name: "ConditionalCheckFailedException" });
      return {};
    }
    if (command instanceof GetCommand) {
      const pk = command.input.Key?.pk;
      return { Item: pk === `WL#v1#${Buffer.from("approved").toString("base64url")}`
        ? allowed : pk === "ACCOUNT#account" ? { ...account, mailSuppressed: suspended } : undefined };
    }
    if (command instanceof QueryCommand) {
      assert.equal(command.input.ExpressionAttributeValues?.[":id"], account.id);
      assert.doesNotMatch(command.input.ProjectionExpression!, /subject|body/);
      return { Items: [
        { label: "Example service", code: "123456", link: "https://login.example.org/verify", recipient: alias, expiresAt: fixed + 180 },
        { label: "Expired", code: "expired-code", recipient: alias, expiresAt: fixed },
        { label: "Wrong alias", code: "wrong-alias-code", recipient: `other@${inboxDomain}`, expiresAt: fixed + 180 },
      ] };
    }
    assert.ok(command instanceof TransactWriteCommand);
    const actions = command.input.TransactItems!;
    const puts = actions.flatMap(({ Put }) => Put ? [Put] : []);
    assert.equal(puts.length, 2);
    assert.ok(puts.every(({ Item }) => Object.keys(Item!).sort().join(",") === "expiresAt,pk"));
    if (puts.some(({ Item, ExpressionAttributeValues }) => {
      const previous = locks.get(Item!.pk);
      return previous !== undefined && (ExpressionAttributeValues === undefined || previous > clock);
    })) throw Object.assign(new Error(), { name: "ConditionalCheckFailedException" });
    for (const { Item } of puts) locks.set(Item!.pk, Item!.expiresAt);
    if (actions[1].Update) account.status = "active";
    return {};
  });

  const event = (sender = schoolEmail, messageId = "message-1", auth = "PASS", envelope = sender) => ({
    Records: [{ ses: {
      mail: { source: envelope, messageId, timestamp: new Date(fixed * 1000).toISOString(),
        commonHeaders: { from: [sender] }, headers: [{ name: "Reply-To", value: stranger }] },
      receipt: { recipients: [address], dmarcVerdict: { status: auth }, spfVerdict: { status: "PASS" },
        spamVerdict: { status: "PASS" }, virusVerdict: { status: "PASS" } },
    } }],
  }) as SESEvent;
  const automatic = event();
  automatic.Records[0].ses.mail.headers.push({ name: "Auto-Submitted", value: "auto-replied" });
  for (const denied of [event(stranger), event(schoolEmail, "spoof", "GRAY"), event(schoolEmail, "mismatch", "PASS", stranger), automatic]) {
    assert.deepEqual(await handler(denied), { disposition: "STOP_RULE_SET" });
  }
  assert.equal(sent.length, 0);
  assert.equal(locks.size, 0);

  assert.deepEqual(await handler(event()), { disposition: "STOP_RULE_SET" });
  assert.equal(account.status, "active");
  assert.equal(sent.length, 1);
  const reply = sent[0].input;
  assert.deepEqual(reply.Destination?.ToAddresses, [schoolEmail]);
  const body = reply.Content?.Simple?.Body?.Text?.Data ?? "";
  assert.ok(body.includes(alias) && body.includes("123456") && body.includes("https://login.example.org/verify"));
  assert.doesNotMatch(body, /expired-code|wrong-alias-code/);
  assert.ok(reply.Content?.Simple?.Headers?.some(h => h.Name === "Auto-Submitted" && h.Value === "auto-replied"));
  assert.ok(reply.Content?.Simple?.Headers?.some(h => h.Name === "Precedence" && h.Value === "auto_reply"));

  // Pre-KMS fleet circuit breaker blocks before calling KMS
  const kmsBefore = kmsCalls;
  fleetThrottle = true;
  await handler(event(schoolEmail, "flood-message"));
  assert.equal(kmsCalls, kmsBefore, "fleet circuit breaker must stop flood before KMS GenerateMac");
  fleetThrottle = false;

  await handler(event(schoolEmail, "another-message"));
  clock += 61;
  await handler(event());
  assert.equal(sent.length, 1, "separate requests are throttled; redelivery stays deduplicated after cooldown");
  suspended = true;
  await handler(event(schoolEmail, "suppressed"));
  suspended = false;
  allowed.enabled = false;
  await handler(event(schoolEmail, "revoked"));
  assert.equal(sent.length, 1);
  allowed.enabled = true;
  await handler(event(schoolEmail, "fresh"));
  assert.equal(sent.length, 2);
});
