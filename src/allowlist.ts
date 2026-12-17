import { GenerateMacCommand, KMSClient } from "@aws-sdk/client-kms";
import { conflict, get, state, transact } from "./db.js";
import type { Allowlisted } from "./db.js";
import { newAlias, normalizeSchoolEmail, opaque } from "./policy.js";

const kms = new KMSClient({});
const key = process.env.MAC_KEY!;
const domain = process.env.MAIL_DOMAIN!;
const domains: string[] = JSON.parse(process.env.SCHOOL_DOMAINS ?? "[]");

export function schoolEmail(value: unknown) {
  return normalizeSchoolEmail(value, domains);
}

async function keyedDigest(value: string) {
  const result = await kms.send(new GenerateMacCommand({
    KeyId: key,
    MacAlgorithm: "HMAC_SHA_256",
    Message: Buffer.from(value),
  }));
  if (!result.Mac) throw new Error("MAC unavailable");
  return Buffer.from(result.Mac).toString("base64url");
}

export async function emailKey(email: string): Promise<string> {
  return `WL#v1#${await keyedDigest(`classroom-mailbox:v1:${email}`)}`;
}

export const otpDigest = (challenge: string, code: string) =>
  keyedDigest(`classroom-mailbox:school-otp:v1:${challenge}:${code}`);

export async function matchingSchoolEmail(input: unknown, accountId: string): Promise<string | null> {
  const email = schoolEmail(input);
  if (!email) return null;
  const entry = await get<Allowlisted>(state, await emailKey(email));
  return entry?.enabled && entry.id === accountId ? email : null;
}

export async function importAddress(pk: string) {
  for (let attempt = 0; attempt < 8; attempt++) {
    const existing = await get<Allowlisted>(state, pk);
    if (existing) return existing.enabled ? "existing" : "disabled";
    const id = opaque();
    const alias = newAlias(domain);
    try {
      await transact([
        { Put: { TableName: state, Item: { pk, id, enabled: true }, ConditionExpression: "attribute_not_exists(pk)" } },
        { Put: { TableName: state, Item: { pk: `ACCOUNT#${id}`, id, alias, status: "pending", epoch: 0 }, ConditionExpression: "attribute_not_exists(pk)" } },
        { Put: { TableName: state, Item: { pk: `ALIAS#${alias}`, id }, ConditionExpression: "attribute_not_exists(pk)" } },
      ]);
      return "added";
    } catch (error) {
      if (!conflict(error)) throw error;
    }
  }
  throw new Error("Could not allocate a unique address");
}

export async function revokeAddress(pk: string) {
  const existing = await get<Allowlisted>(state, pk);
  if (!existing) return "missing";
  if (!existing.enabled) return "disabled";
  try {
    await transact([
      { Update: {
        TableName: state, Key: { pk }, UpdateExpression: "SET enabled = :no",
        ConditionExpression: "enabled = :yes",
        ExpressionAttributeValues: { ":yes": true, ":no": false },
      } },
      { Update: {
        TableName: state, Key: { pk: `ACCOUNT#${existing.id}` },
        UpdateExpression: "SET #status = :disabled ADD epoch :one REMOVE recoveryHash",
        ConditionExpression: "attribute_exists(pk)",
        ExpressionAttributeNames: { "#status": "status" },
        ExpressionAttributeValues: { ":disabled": "disabled", ":one": 1 },
      } },
    ]);
  } catch (error) {
    if (conflict(error) && (await get<Allowlisted>(state, pk))?.enabled === false) return "disabled";
    throw error;
  }
  return "revoked";
}
