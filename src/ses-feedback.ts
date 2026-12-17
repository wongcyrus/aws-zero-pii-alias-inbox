import type { SNSEvent } from "aws-lambda";
import { UpdateCommand } from "@aws-sdk/lib-dynamodb";
import { emailKey } from "./allowlist.js";
import { conflict, db, get, state } from "./db.js";
import type { Allowlisted } from "./db.js";
import { now } from "./policy.js";
import { extractSuppressibleFeedback, type SuppressionReason } from "./ses-feedback-policy.js";

const schoolDomains: string[] = JSON.parse(process.env.SCHOOL_DOMAINS ?? "[]");

export async function suppressAccountByEmail(
  email: string,
  reason: SuppressionReason,
  deps?: {
    computeKey?: (addr: string) => Promise<string>;
    findAllowlisted?: (pk: string) => Promise<Allowlisted | undefined>;
    markSuppressed?: (accountId: string, reason: SuppressionReason, at: number) => Promise<void>;
    nowSeconds?: () => number;
  },
): Promise<"suppressed" | "unknown"> {
  const computeKey = deps?.computeKey ?? emailKey;
  const findAllowlisted = deps?.findAllowlisted ?? ((pk) => get<Allowlisted>(state, pk));
  const at = (deps?.nowSeconds ?? now)();
  const markSuppressed = deps?.markSuppressed ?? (async (accountId, why, timestamp) => {
    try {
      await db.send(new UpdateCommand({
        TableName: state,
        Key: { pk: `ACCOUNT#${accountId}` },
        UpdateExpression: "SET mailSuppressed = :yes, mailSuppressedReason = :reason, mailSuppressedAt = :at",
        ConditionExpression: "attribute_exists(pk)",
        ExpressionAttributeValues: { ":yes": true, ":reason": why, ":at": timestamp },
      }));
    } catch (error) {
      if (!conflict(error)) throw error;
    }
  });

  // Zero-PII lookup: raw school email exists only in Lambda RAM to derive KMS HMAC -> opaque account.id.
  const entry = await findAllowlisted(await computeKey(email));
  if (!entry?.id) return "unknown";
  await markSuppressed(entry.id, reason, at);
  return "suppressed";
}

export async function processFeedback(event: SNSEvent): Promise<{ suppressed: number; ignored: number }> {
  let suppressed = 0;
  let ignored = 0;

  for (const record of event.Records ?? []) {
    const items = extractSuppressibleFeedback(record?.Sns?.Message ?? "", schoolDomains);
    if (items.length === 0) {
      ignored++;
      continue;
    }
    for (const item of items) {
      try {
        const outcome = await suppressAccountByEmail(item.email, item.reason);
        if (outcome === "suppressed") suppressed++;
        else ignored++;
      } catch {
        // Never log raw email addresses or SNS event payloads.
        console.warn("Could not apply outbound mail suppression");
        throw new Error("SES feedback suppression failed");
      }
    }
  }

  return { suppressed, ignored };
}
