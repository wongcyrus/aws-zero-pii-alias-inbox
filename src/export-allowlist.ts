import type { APIGatewayProxyEventV2, APIGatewayProxyStructuredResultV2 } from "aws-lambda";
import { emailKey, schoolEmail } from "./allowlist.js";
import { get, state } from "./db.js";
import type { Account, Allowlisted } from "./db.js";

function json(statusCode: number, body: unknown): APIGatewayProxyStructuredResultV2 {
  return {
    statusCode,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
    body: JSON.stringify(body),
  };
}

export async function handler(event: APIGatewayProxyEventV2) {
  if (event.isBase64Encoded || !event.body || event.body.length > 12000) {
    return json(400, { error: "Invalid batch" });
  }
  let input: { addresses?: unknown[] } | null;
  try { input = JSON.parse(event.body); } catch { input = null; }
  if (!input || !Array.isArray(input.addresses) || !input.addresses.length || input.addresses.length > 40) {
    return json(400, { error: "Invalid batch" });
  }
  try {
    const results = [];
    for (const [index, raw] of input.addresses.entries()) {
      const row = index + 1;
      const email = schoolEmail(raw);
      if (!email) {
        results.push({ row, status: "invalid" });
        continue;
      }
      const entry = await get<Allowlisted>(state, await emailKey(email));
      const account = entry?.enabled ? await get<Account>(state, `ACCOUNT#${entry.id}`) : undefined;
      if (account?.status === "pending" || account?.status === "active") {
        results.push({ row, status: account.status, alias: account.alias });
      } else {
        results.push({ row, status: entry ? "disabled" : "missing" });
      }
    }
    return json(200, { results });
  } catch {
    return json(500, { error: "Export failed; safe to retry" });
  }
}
