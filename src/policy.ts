import { createHash, randomBytes, randomInt } from "node:crypto";
import { wordlist } from "@scure/bip39/wordlists/english.js";

export const now = () => Math.floor(Date.now() / 1000);
export const opaque = (bytes = 32) => randomBytes(bytes).toString("base64url");
export const digest = (value: string) => createHash("sha256").update(value).digest("base64url");
export const validToken = (value: unknown): value is string =>
  typeof value === "string" && /^[A-Za-z0-9_-]{43}$/.test(value);

const words = wordlist.filter((word) => !/^(abuse|assault|bomb|crime|cruel|dumb|evil|gun|hate|hell|idiot|kill|nasty|sex|slave|stupid|suicide|ugly|war|weapon)/.test(word));
export function newAlias(domain: string) {
  return `${Array.from({ length: 5 }, () => words[randomInt(words.length)]).join("-")}@${domain}`;
}

export function normalizeSchoolEmail(input: unknown, domains: readonly string[]): string | null {
  if (typeof input !== "string") return null;
  const address = input.trim().toLowerCase();
  const match = /^([a-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[a-z0-9!#$%&'*+/=?^_`{|}~-]+)*)@([a-z0-9.-]+)$/.exec(address);
  if (!match || address.length > 254 || match[1].length > 64 || !domains.includes(match[2])) return null;
  return address;
}

export type Sender = {
  domain: string;
  label: string;
  linkHosts: string[];
  linkPathPrefixes: string[];
  codeLength?: number;
};

function isDnsName(value: unknown): value is string {
  return typeof value === "string" && value.length <= 253 &&
    /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(value);
}

export { isDnsName };

function isSenderDomain(value: unknown): value is string {
  return isDnsName(value) || (typeof value === "string" && value.startsWith("*.") && isDnsName(value.slice(2)));
}

export function senderForDomain(domain: string, senders: Sender[]): Sender | undefined {
  if (!isDnsName(domain)) return;
  const exact = senders.find((sender) => sender.domain === domain);
  if (exact) return exact;
  let best: Sender | undefined;
  for (const sender of senders) {
    if (sender.domain.startsWith("*.") && domain.endsWith(sender.domain.slice(1)) &&
        (!best || sender.domain.length > best.domain.length)) best = sender;
  }
  return best;
}

export function parseSenders(value: unknown): Sender[] {
  if (!Array.isArray(value) || value.length < 1 || value.length > 20) {
    throw new Error("Provide between 1 and 20 approved sender profiles");
  }
  const profiles = value.map((sender: Partial<Sender> | null) => {
    if (!sender || !isSenderDomain(sender.domain) || typeof sender.label !== "string" ||
        !/^[a-zA-Z0-9 .&()-]{1,60}$/.test(sender.label) ||
        !Array.isArray(sender.linkHosts) || !sender.linkHosts.every(isDnsName) ||
        !Array.isArray(sender.linkPathPrefixes) ||
        !sender.linkPathPrefixes.every((path) => typeof path === "string" && /^\/[a-zA-Z0-9/_-]+$/.test(path)) ||
        (sender.linkHosts.length > 0) !== (sender.linkPathPrefixes.length > 0) ||
        (sender.codeLength !== undefined && (!Number.isInteger(sender.codeLength) || sender.codeLength < 4 || sender.codeLength > 10)) ||
        (sender.codeLength === undefined && sender.linkHosts.length === 0)) {
      throw new Error("Invalid approved sender profile");
    }
    return sender as Sender;
  });
  if (new Set(profiles.map((profile) => profile.domain)).size !== profiles.length) {
    throw new Error("Sender domains must be unique");
  }
  return profiles;
}

export function allowedLink(candidate: string, sender: Sender): string | undefined {
  if (candidate.length > 2048) return;
  try {
    const url = new URL(candidate);
    if (url.protocol === "https:" && !url.username && !url.password && !url.port &&
        !url.pathname.includes("%") &&
        sender.linkHosts.includes(url.hostname) &&
        sender.linkPathPrefixes.some((path) =>
          path.endsWith("/") ? url.pathname.startsWith(path) : url.pathname === path)) return url.href;
  } catch {
    return;
  }
}

export function verificationCode(text: string, length: number): string | undefined {
  const matches = text.matchAll(new RegExp(
    `\\b(?:verification|security|sign[ -]?in|login|one[ -]time)\\s+(?:code|password|passcode)\\b\\s*(?:is\\b\\s*)?[:\\-]?\\s*(\\d{${length}})\\b`, "gi",
  ));
  const codes = new Set(Array.from(matches, (match) => match[1]));
  return codes.size === 1 ? [...codes][0] : undefined;
}
