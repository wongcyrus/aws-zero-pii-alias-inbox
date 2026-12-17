import type { APIGatewayProxyEventV2, APIGatewayProxyStructuredResultV2 } from "aws-lambda";
import { emailKey, importAddress, revokeAddress, schoolEmail } from "./allowlist.js";
import { sendTeacherInvitation } from "./verification.js";
import { get, state } from "./db.js";
import type { Allowlisted } from "./db.js";
import { teacherInviteSpacingSeconds } from "./invite-policy.js";

const headers = { "content-type": "application/json", "cache-control": "no-store" };

export async function handler(event: APIGatewayProxyEventV2): Promise<APIGatewayProxyStructuredResultV2> {
  try {
    if (event.isBase64Encoded || !event.body || event.body.length > 12000) {
      return { statusCode: 400, headers, body: '{"error":"Invalid batch"}' };
    }
    let input: { addresses?: unknown[]; action?: string } | null;
    try { input = JSON.parse(event.body); } catch { input = null; }
    const inviting = input?.action === "invite" || input?.action === "resend-invite";
    if (!input || !Array.isArray(input.addresses) || !input.addresses.length ||
        (inviting ? input.addresses.length !== 1 : input.addresses.length > 40 ||
          (input.action !== "import" && input.action !== "revoke"))) {
      return { statusCode: 400, headers, body: '{"error":"Invalid batch"}' };
    }
    const results = [];
    for (const [index, raw] of input.addresses.entries()) {
      const email = schoolEmail(raw);
      if (!email) {
        results.push({ row: index + 1, status: "invalid" });
        continue;
      }
      const pk = await emailKey(email);
      const current = input.action === "resend-invite" ? await get<Allowlisted>(state, pk) : undefined;
      const status = input.action === "resend-invite" ? (current ? (current.enabled ? "existing" : "disabled") : "missing") :
        await (input.action === "revoke" ? revokeAddress : importAddress)(pk);
      const invite = inviting && status !== "disabled" && status !== "missing"
        ? await sendTeacherInvitation(email, pk, input.action === "resend-invite") : undefined;
      results.push({ row: index + 1, status, invite });
    }
    return { statusCode: 200, headers, body: JSON.stringify({ results, ...(inviting ? { pacingSeconds: teacherInviteSpacingSeconds } : {}) }) };
  } catch {
    return { statusCode: 500, headers, body: '{"error":"Batch interrupted; safe to retry"}' };
  }
}
