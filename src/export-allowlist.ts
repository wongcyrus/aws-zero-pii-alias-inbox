import type { APIGatewayProxyEventV2, APIGatewayProxyStructuredResultV2 } from "aws-lambda";
import { emailKey, resolveSystem, schoolEmail } from "./allowlist.js";
import { accountAliases, get, state } from "./db.js";
import type { Account, Allowlisted } from "./db.js";
import { now } from "./policy.js";

function json(statusCode: number, body: unknown): APIGatewayProxyStructuredResultV2 {
  return {
    statusCode,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
    body: JSON.stringify(body),
  };
}

function requestedSystem(event: APIGatewayProxyEventV2, bodySystem: unknown) {
  const fromPath = event.pathParameters?.system
    ?? /^\/staff\/allowlist-export\/([^/]+)$/.exec(event.rawPath ?? "")?.[1];
  if (fromPath !== undefined && bodySystem !== undefined && bodySystem !== fromPath) return undefined;
  return resolveSystem(fromPath ?? bodySystem);
}

export async function handler(event: APIGatewayProxyEventV2) {
  if (event.isBase64Encoded || !event.body || event.body.length > 12000) {
    return json(400, { error: "Invalid batch" });
  }
  let input: { addresses?: unknown[]; system?: unknown } | null;
  try { input = JSON.parse(event.body); } catch { input = null; }
  if (!input || typeof input !== "object" || Array.isArray(input) || !Array.isArray(input.addresses) || !input.addresses.length || input.addresses.length > 40) {
    return json(400, { error: "Invalid batch" });
  }
  const system = requestedSystem(event, input.system);
  if (!system) {
    return json(400, { error: "Specify a valid configured system" });
  }
  try {
    const time = now();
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
      if (!account || account.status === "disabled") {
        results.push({ row, status: entry ? "disabled" : "missing" });
        continue;
      }
      const sys = accountAliases(account)[system.id];
      if (!sys) {
        results.push({ row, status: "missing" });
        continue;
      }
      if (sys.status === "disabled") {
        results.push({ row, status: "disabled" });
        continue;
      }
      const rotatingAlias = sys.previous && sys.previous.expiresAt > time ? sys.previous.address : undefined;
      results.push({
        row,
        status: account.status,
        alias: sys.address,
        ...(rotatingAlias ? { rotatingAlias } : {}),
      });
    }
    return json(200, { results });
  } catch {
    return json(500, { error: "Export failed; safe to retry" });
  }
}
