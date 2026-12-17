import { normalizeSchoolEmail } from "./policy.js";

export type SuppressionReason = "permanent_bounce" | "complaint";

export type FeedbackSuppression = {
  email: string;
  reason: SuppressionReason;
};

type SesFeedbackPayload = {
  eventType?: string;
  notificationType?: string;
  bounce?: {
    bounceType?: string;
    bouncedRecipients?: { emailAddress?: unknown }[];
  };
  complaint?: {
    complainedRecipients?: { emailAddress?: unknown }[];
  };
};

/**
 * Extracts school email addresses that must be suppressed from outbound SES
 * sends based on an SES Bounce/Complaint event payload.
 *
 * - Suppresses ONLY permanent bounces (ignores transient/undetermined soft bounces
 *   so temporary mailbox-full or network errors do not lock out legitimate users).
 * - Suppresses ALL complaints immediately to protect SES sender reputation.
 * - Filters strictly to configured schoolDomains (ignoring aliases or unknown domains).
 */
export function extractSuppressibleFeedback(
  rawMessage: string,
  schoolDomains: readonly string[],
): FeedbackSuppression[] {
  if (!rawMessage || !schoolDomains.length) return [];
  let payload: SesFeedbackPayload;
  try {
    const parsed = JSON.parse(rawMessage);
    if (!parsed || typeof parsed !== "object") return [];
    payload = parsed as SesFeedbackPayload;
  } catch {
    return [];
  }

  const kind = (payload.eventType ?? payload.notificationType ?? "").toLowerCase();
  const seen = new Map<string, SuppressionReason>();

  if (kind === "bounce") {
    if ((payload.bounce?.bounceType ?? "").toLowerCase() !== "permanent") return [];
    for (const recipient of payload.bounce?.bouncedRecipients ?? []) {
      const normalized = normalizeSchoolEmail(recipient?.emailAddress, schoolDomains);
      if (normalized) seen.set(normalized, "permanent_bounce");
    }
  } else if (kind === "complaint") {
    for (const recipient of payload.complaint?.complainedRecipients ?? []) {
      const normalized = normalizeSchoolEmail(recipient?.emailAddress, schoolDomains);
      if (normalized) seen.set(normalized, "complaint");
    }
  }

  return [...seen.entries()].map(([email, reason]) => ({ email, reason }));
}
