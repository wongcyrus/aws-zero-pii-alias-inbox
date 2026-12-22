import type { SESEvent } from "aws-lambda";
import { admittedConciergeMail } from "./concierge-policy.js";

const schoolDomains: string[] = JSON.parse(process.env.SCHOOL_DOMAINS ?? "[]");
const conciergeAddress = process.env.CONCIERGE_ADDRESS?.trim().toLowerCase() ?? "";

export async function admit(event: SESEvent) {
  try {
    if (!conciergeAddress) return { disposition: "STOP_RULE" };
    const candidate = event.Records.length === 1 &&
      admittedConciergeMail(event.Records[0].ses, conciergeAddress, schoolDomains);
    if (candidate) return { disposition: "CONTINUE" };
  } catch {
    console.error("Concierge admission failed");
  }
  return { disposition: "STOP_RULE" };
}
