import type { APIGatewayProxyEventV2, APIGatewayProxyStructuredResultV2 } from "aws-lambda";
import {
  cutoverSystemAlias, emailKey, importAddress, resolveSystem,
  revokeAddress, revokeSystemAlias, rotateSystemAlias, schoolEmail, unsuppressAddress,
} from "./allowlist.js";
import { sendRotationNotice, sendTeacherInvitation } from "./verification.js";
import { get, state } from "./db.js";
import type { Allowlisted } from "./db.js";
import { teacherInviteSpacingSeconds } from "./invite-policy.js";

const headers = { "content-type": "application/json", "cache-control": "no-store" };
const defaultGraceDays = 7;

type AdminRequest = {
  addresses?: unknown[];
  action?: string;
  system?: unknown;
  graceDays?: unknown;
  notify?: unknown;
};

export async function handler(event: APIGatewayProxyEventV2): Promise<APIGatewayProxyStructuredResultV2> {
  try {
    if (event.isBase64Encoded || !event.body || event.body.length > 12000) {
      return { statusCode: 400, headers, body: '{"error":"Invalid batch"}' };
    }
    let input: AdminRequest | null;
    try { input = JSON.parse(event.body); } catch { input = null; }
    const action = input?.action;
    const validActions = new Set(["import", "invite", "resend-invite", "revoke", "rotate", "cutover", "unsuppress"]);
    if (!input || typeof input !== "object" || Array.isArray(input) || !action || !validActions.has(action) || !Array.isArray(input.addresses) || !input.addresses.length) {
      return { statusCode: 400, headers, body: '{"error":"Invalid batch"}' };
    }
    const inviting = action === "invite" || action === "resend-invite";
    const notifyingRotate = action === "rotate" && input.notify === true;
    const singleRecipient = inviting || notifyingRotate;
    if (singleRecipient ? input.addresses.length !== 1 : input.addresses.length > 40) {
      return { statusCode: 400, headers, body: '{"error":"Invalid batch"}' };
    }
    const needsSystem = action === "import" || action === "invite" || action === "rotate" || action === "cutover";
    const system = input.system !== undefined || needsSystem ? resolveSystem(input.system) : undefined;
    if ((needsSystem || input.system !== undefined) && !system) {
      return { statusCode: 400, headers, body: '{"error":"Specify a valid configured system"}' };
    }
    let graceDays = defaultGraceDays;
    if (action === "rotate" && input.graceDays !== undefined) {
      if (typeof input.graceDays !== "number" || !Number.isInteger(input.graceDays) || input.graceDays < 0 || input.graceDays > 30) {
        return { statusCode: 400, headers, body: '{"error":"graceDays must be an integer between 0 and 30"}' };
      }
      graceDays = input.graceDays;
    }

    const results = [];
    for (const [index, raw] of input.addresses.entries()) {
      const email = schoolEmail(raw);
      if (!email) {
        results.push({ row: index + 1, status: "invalid" });
        continue;
      }
      const pk = await emailKey(email);
      if (action === "rotate") {
        const rotated = await rotateSystemAlias(pk, system!.id, graceDays);
        const notify = notifyingRotate && rotated.status === "rotated"
          ? await sendRotationNotice(email, pk, system!.id, rotated.expiresAt) : undefined;
        results.push({
          row: index + 1,
          status: rotated.status,
          ...(rotated.expiresAt ? { expiresAt: rotated.expiresAt } : {}),
          ...(notify ? { notify } : {}),
        });
        continue;
      }
      if (action === "cutover") {
        results.push({ row: index + 1, status: await cutoverSystemAlias(pk, system!.id) });
        continue;
      }
      if (action === "revoke") {
        const status = system ? await revokeSystemAlias(pk, system.id) : await revokeAddress(pk);
        results.push({ row: index + 1, status });
        continue;
      }
      if (action === "unsuppress") {
        results.push({ row: index + 1, status: await unsuppressAddress(pk) });
        continue;
      }
      const current = action === "resend-invite" ? await get<Allowlisted>(state, pk) : undefined;
      const status = action === "resend-invite"
        ? (current ? (current.enabled ? "existing" : "disabled") : "missing")
        : await importAddress(pk, system!.id);
      const invite = inviting && status !== "disabled" && status !== "missing"
        ? await sendTeacherInvitation(email, pk, action === "resend-invite") : undefined;
      results.push({ row: index + 1, status, ...(invite ? { invite } : {}) });
    }
    return {
      statusCode: 200,
      headers,
      body: JSON.stringify({ results, ...(singleRecipient ? { pacingSeconds: teacherInviteSpacingSeconds } : {}) }),
    };
  } catch {
    return { statusCode: 500, headers, body: '{"error":"Batch interrupted; safe to retry"}' };
  }
}
