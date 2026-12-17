import type { SESEvent } from "aws-lambda";
import { admittedConciergeMail, defaultConciergeLocalPart } from "./concierge-policy.js";

const mailDomain = process.env.MAIL_DOMAIN!;
const schoolDomains: string[] = JSON.parse(process.env.SCHOOL_DOMAINS ?? "[]");
const conciergeAddress = (process.env.CONCIERGE_ADDRESS ?? `${defaultConciergeLocalPart}@${mailDomain}`).toLowerCase();

export async function admit(event: SESEvent) {
  try {
    const candidate = event.Records.length === 1 &&
      admittedConciergeMail(event.Records[0].ses, conciergeAddress, schoolDomains);
    if (candidate) return { disposition: "CONTINUE" };
  } catch {
    console.error("Concierge admission failed");
  }
  return { disposition: "STOP_RULE" };
}
