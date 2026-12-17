import { randomInt, timingSafeEqual } from "node:crypto";
import { UpdateCommand } from "@aws-sdk/lib-dynamodb";
import { emailKey, otpDigest, schoolEmail } from "./allowlist.js";
import { conflict, db, ephemeral, get, state, transact } from "./db.js";
import type { Account, Allowlisted } from "./db.js";
import { digest, now, opaque, validToken } from "./policy.js";
import { sendSchoolMail } from "./verification.js";

export const schoolEmailOtp = process.env.SCHOOL_EMAIL_OTP === "true";
const lifetime = 300;
const limit = 5;

type Challenge = { id: string; epoch: number; mac: string; attempts: number; expiresAt: number };

export async function requestOtp(input: unknown) {
  const challenge = opaque();
  const result = { challenge, message: "If this email address was invited, you'll receive an eight-digit code." };
  const email = schoolEmail(input);
  if (!email) return result;
  const entry = await get<Allowlisted>(state, await emailKey(email));
  const account = entry?.enabled ? await get<Account>(state, `ACCOUNT#${entry.id}`) : undefined;
  if (!account?.invited || account.status === "disabled" || account.mailSuppressed) return result;
  const code = String(randomInt(100_000_000)).padStart(8, "0");
  const mac = await otpDigest(challenge, code);
  const time = now();
  const hour = Math.floor(time / 3600);
  try {
    await transact([
      { ConditionCheck: {
        TableName: state, Key: { pk: `ACCOUNT#${account.id}` },
        ConditionExpression: "#status <> :disabled AND invited = :yes AND epoch = :epoch",
        ExpressionAttributeNames: { "#status": "status" },
        ExpressionAttributeValues: { ":disabled": "disabled", ":yes": true, ":epoch": account.epoch },
      } },
      { Put: {
        TableName: ephemeral, Item: { pk: `RATE#OTP#${account.id}`, expiresAt: time + 60 },
        ConditionExpression: "attribute_not_exists(pk) OR expiresAt <= :now",
        ExpressionAttributeValues: { ":now": time },
      } },
      { Update: {
        TableName: ephemeral, Key: { pk: `RATE#OTP#${account.id}#${hour}` },
        UpdateExpression: "SET expiresAt = :expires ADD sends :one",
        ConditionExpression: "attribute_not_exists(sends) OR sends < :limit",
        ExpressionAttributeValues: { ":expires": (hour + 1) * 3600, ":one": 1, ":limit": limit },
      } },
      { Put: {
        TableName: ephemeral,
        Item: { pk: `OTP#${digest(challenge)}`, id: account.id, epoch: account.epoch, mac, attempts: 0, expiresAt: time + lifetime },
        ConditionExpression: "attribute_not_exists(pk)",
      } },
    ]);
  } catch (error) {
    if (conflict(error)) return result;
    throw error;
  }
  try {
    await sendSchoolMail(email, "AWS Zero-PII Alias Inbox sign-in code",
      `Your AWS Zero-PII Alias Inbox sign-in code is: ${code}\n\nIt expires in five minutes. Enter it in the tab where you requested it. Do not share this code with anyone.`);
  } catch {
    console.warn("Email sign-in code delivery failed");
  }
  return result;
}

export async function checkOtp(challenge: unknown, code: unknown) {
  if (!validToken(challenge) || typeof code !== "string" || !/^[0-9]{8}$/.test(code)) return;
  const pk = `OTP#${digest(challenge)}`;
  const time = now();
  let proof: Challenge | undefined;
  try {
    const updated = await db.send(new UpdateCommand({
      TableName: ephemeral, Key: { pk }, UpdateExpression: "ADD attempts :one",
      ConditionExpression: "attribute_exists(pk) AND expiresAt > :time AND attempts < :limit",
      ExpressionAttributeValues: { ":one": 1, ":time": time, ":limit": limit },
      ReturnValues: "ALL_NEW",
    }));
    proof = updated.Attributes as Challenge | undefined;
  } catch (error) {
    if (conflict(error)) return;
    throw error;
  }
  if (!proof || proof.expiresAt <= time) return;
  const candidate = await otpDigest(challenge, code);
  if (!timingSafeEqual(Buffer.from(proof.mac, "base64url"), Buffer.from(candidate, "base64url"))) return;
  const account = await get<Account>(state, `ACCOUNT#${proof.id}`);
  if (!account?.invited || account.status === "disabled" || account.epoch !== proof.epoch) return;
  return {
    account,
    consume: {
      TableName: ephemeral, Key: { pk },
      ConditionExpression: "expiresAt > :time AND attempts <= :limit AND #otpMac = :mac",
      ExpressionAttributeNames: { "#otpMac": "mac" },
      ExpressionAttributeValues: { ":time": now(), ":limit": limit, ":mac": candidate },
    },
  };
}
