import type { SESEvent } from "aws-lambda";
import { SendEmailCommand, SESv2Client } from "@aws-sdk/client-sesv2";
import { QueryCommand, UpdateCommand } from "@aws-sdk/lib-dynamodb";
import { emailKey, systemLabel } from "./allowlist.js";
import { admittedConciergeMail } from "./concierge-policy.js";
import { accountAliases, conflict, db, ephemeral, get, messages, state, transact } from "./db.js";
import type { Account, Allowlisted } from "./db.js";
import { defaultSystemId, digest, now } from "./policy.js";

const address = process.env.PULL_ADDRESS?.trim().toLowerCase() ?? "";
const schoolDomains: string[] = JSON.parse(process.env.SCHOOL_DOMAINS ?? "[]");
const ses = new SESv2Client({ maxAttempts: 1 });
const configurationSet = process.env.SES_CONFIGURATION_SET;
const cooldown = 60;
const maxRequestAge = 120;
const inboxLifetime = 900;
const globalMaxPerMinute = 60;

type PullMessage = {
  system?: string;
  recipient?: string;
  label: string;
  code?: string;
  link?: string;
  expiresAt: number;
};

function reply(account: Account, items: PullMessage[], time: number) {
  const aliases = accountAliases(account);
  const active = Object.entries(aliases).filter(([, item]) => item.status === "active");
  const aliasLines = active.map(([system, item]) => {
    const prior = item.previous;
    return `${systemLabel(system)}: ${item.address}${prior && prior.expiresAt > time
      ? `\n  Previous alias (until ${new Date(prior.expiresAt * 1000).toISOString()}): ${prior.address}` : ""}`;
  });
  const messageLines = items.flatMap((item) => {
    const system = item.system ?? defaultSystemId;
    const alias = aliases[system];
    if (alias?.status !== "active" || item.expiresAt <= time || (!item.code && !item.link)) return [];
    if (item.recipient !== alias.address &&
        !(alias.previous && alias.previous.expiresAt > time && item.recipient === alias.previous.address) &&
        !(item.recipient === undefined && !account.aliases)) return [];
    return [[`${systemLabel(system)} - ${item.label}`,
      ...(item.code ? [`Code or temporary password: ${item.code}`] : []),
      ...(item.link ? [`Verified link: ${item.link}`] : []),
    ].join("\n")];
  }).slice(0, 10);
  return [
    "Your classroom aliases:",
    aliasLines.join("\n") || "No active aliases.",
    "Recent verification messages (up to 10):",
    messageLines.join("\n\n") || "No unexpired verification codes or links.",
    "Use the alias with your classroom service. Do not forward this reply.",
  ].join("\n\n");
}

async function reserve(pk: string, account: Account, messageId: string, time: number, received: number) {
  const pending = account.status === "pending";
  const accountCheck = {
    TableName: state, Key: { pk: `ACCOUNT#${account.id}` },
    ConditionExpression: "#status = :status AND epoch = :epoch AND (attribute_not_exists(mailSuppressed) OR mailSuppressed = :no)",
    ExpressionAttributeNames: { "#status": "status" },
    ExpressionAttributeValues: { ":status": account.status, ":epoch": account.epoch, ":no": false },
  };
  try {
    await transact([
      { ConditionCheck: {
        TableName: state, Key: { pk }, ConditionExpression: "enabled = :yes AND id = :id",
        ExpressionAttributeValues: { ":yes": true, ":id": account.id },
      } },
      pending ? { Update: {
        ...accountCheck,
        UpdateExpression: "SET #status = :active, otpOnly = :yes",
        ExpressionAttributeValues: { ...accountCheck.ExpressionAttributeValues, ":active": "active", ":yes": true },
      } } : { ConditionCheck: accountCheck },
      { Put: {
        TableName: ephemeral, Item: { pk: `RATE#PULL#${account.id}`, expiresAt: time + cooldown },
        ConditionExpression: "attribute_not_exists(pk) OR expiresAt <= :now",
        ExpressionAttributeValues: { ":now": time },
      } },
      { Put: {
        TableName: ephemeral, Item: { pk: `PULL#${digest(messageId)}`, expiresAt: received + maxRequestAge + 1 },
        ConditionExpression: "attribute_not_exists(pk)",
      } },
    ]);
    return true;
  } catch (error) {
    if (conflict(error)) return false;
    throw error;
  }
}

async function reserveGlobalMinuteSlot(time: number): Promise<boolean> {
  const minute = Math.floor(time / 60);
  try {
    await db.send(new UpdateCommand({
      TableName: ephemeral,
      Key: { pk: `RATE#PULL#MIN#${minute}` },
      UpdateExpression: "SET expiresAt = :expires ADD requests :one",
      ConditionExpression: "attribute_not_exists(requests) OR requests < :limit",
      ExpressionAttributeValues: { ":expires": (minute + 2) * 60, ":one": 1, ":limit": globalMaxPerMinute },
    }));
    return true;
  } catch (error) {
    if (conflict(error)) return false;
    throw error;
  }
}

async function processRequest(event: SESEvent) {
  if (!address) return;
  const message = event.Records.length === 1 ? event.Records[0].ses : undefined;
  if (!message || message.receipt.dmarcVerdict?.status !== "PASS") return;
  const candidate = admittedConciergeMail(message, address, schoolDomains);
  const time = now();
  if (!candidate || candidate.received < time - maxRequestAge || candidate.received > time + 30) return;
  if (!await reserveGlobalMinuteSlot(time)) return;
  const pk = await emailKey(candidate.fromEmail);
  const entry = await get<Allowlisted>(state, pk);
  const account = entry?.enabled ? await get<Account>(state, `ACCOUNT#${entry.id}`) : undefined;
  if (!account || account.status === "disabled" || account.mailSuppressed ||
      !await reserve(pk, account, candidate.messageId, time, candidate.received)) return;
  const { Items } = await db.send(new QueryCommand({
    TableName: messages, KeyConditionExpression: "pk = :id AND sk > :old",
    FilterExpression: "expiresAt > :now AND (attribute_exists(#code) OR attribute_exists(link))",
    ExpressionAttributeValues: { ":id": account.id, ":old": `${time - inboxLifetime}#\uffff`, ":now": time },
    ProjectionExpression: "#system, recipient, #label, #code, link, expiresAt",
    ExpressionAttributeNames: { "#system": "system", "#label": "label", "#code": "code" },
    ScanIndexForward: false, Limit: 30, ConsistentRead: true,
  }));
  const latest = await get<Account>(state, `ACCOUNT#${account.id}`);
  if (!latest || latest.status !== "active" || latest.epoch !== account.epoch || latest.mailSuppressed) return;
  await ses.send(new SendEmailCommand({
    FromEmailAddress: address,
    Destination: { ToAddresses: [candidate.fromEmail] },
    ...(configurationSet ? { ConfigurationSetName: configurationSet } : {}),
    Content: { Simple: {
      Subject: { Data: "Your Alias Inbox", Charset: "UTF-8" },
      Body: { Text: { Data: reply(latest, (Items ?? []) as PullMessage[], now()), Charset: "UTF-8" } },
      Headers: [
        { Name: "Auto-Submitted", Value: "auto-replied" },
        { Name: "Precedence", Value: "auto_reply" },
        { Name: "X-Auto-Response-Suppress", Value: "All" },
      ],
    } },
  }), { abortSignal: AbortSignal.timeout(4000) });
}

export async function handler(event: SESEvent) {
  try {
    await processRequest(event);
  } catch {
    console.error("Email pull request failed");
  }
  return { disposition: "STOP_RULE_SET" };
}
