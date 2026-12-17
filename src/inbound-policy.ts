import type { SESMessage } from "aws-lambda";
import { allowedLink, senderForDomain, temporaryPassword, verificationCode } from "./policy.js";
import type { Sender } from "./policy.js";

export function admitted(message: SESMessage, mailDomain: string, senders: Sender[], system?: string) {
  const { mail, receipt } = message;
  if (receipt.dmarcVerdict?.status !== "PASS" || receipt.spamVerdict?.status !== "PASS" ||
      receipt.virusVerdict?.status !== "PASS" || mail.headersTruncated ||
      !/^[a-zA-Z0-9-]{1,160}$/.test(mail.messageId)) return;
  const rawFromHeaders = (mail.headers ?? []).filter((h) => h.name?.toLowerCase() === "from");
  if (rawFromHeaders.length > 1) return;
  const aliases = [...new Set(receipt.recipients.map((recipient) => recipient.toLowerCase()))];
  if (aliases.length !== 1 || !aliases[0].endsWith(`@${mailDomain}`)) return;
  const from = mail.commonHeaders?.from ?? [];
  if (from.length !== 1) return;
  const address = from[0].includes("<") ? /^[^<>]*<([^<>]+)>$/.exec(from[0].trim())?.[1] : from[0].trim();
  const normalizedAddress = address?.trim().toLowerCase();
  const match = /^[^@<>,\s]+@([a-z0-9.-]+)$/i.exec(normalizedAddress ?? "");
  const sender = match && senderForDomain(match[1].toLowerCase(), senders, system, normalizedAddress);
  const received = Math.floor(Date.parse(mail.timestamp) / 1000);
  if (sender && Number.isSafeInteger(received)) return { alias: aliases[0], sender, received, messageId: mail.messageId };
}

export function extractSecrets(text: string, anchors: string[], sender: Sender) {
  const lengths = sender.codeLengths ?? (sender.codeLength !== undefined ? [sender.codeLength] : []);
  const numericCode = lengths.length ? verificationCode(text, lengths) : undefined;
  const code = numericCode ?? (sender.allowTemporaryPassword ? temporaryPassword(text) : undefined);
  const plainLinks = Array.from(text.matchAll(/https:\/\/[^\s<>"'[\]]+/gi), ([url]) => url);
  const links = new Set([...anchors, ...plainLinks].flatMap((url) => allowedLink(url, sender) ?? []));
  const link = links.size === 1 ? [...links][0] : undefined;
  return { code, link };
}
