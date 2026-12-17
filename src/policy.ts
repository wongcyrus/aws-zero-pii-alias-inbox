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

export const defaultSystemId = "default";

export type System = {
  id: string;
  label: string;
};

export type Sender = {
  system: string;
  domain: string;
  fromAddress?: string;
  label: string;
  linkHosts: string[];
  linkPathPrefixes: string[];
  codeLength?: number;
  codeLengths?: number[];
  allowTemporaryPassword?: boolean;
};

export function isSystemId(value: unknown): value is string {
  return typeof value === "string" && /^[a-z0-9][a-z0-9-]{0,31}$/.test(value);
}

function isDnsName(value: unknown): value is string {
  return typeof value === "string" && value.length <= 253 &&
    /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(value);
}

export { isDnsName };

function isSenderDomain(value: unknown): value is string {
  return isDnsName(value) || (typeof value === "string" && value.startsWith("*.") && isDnsName(value.slice(2)));
}

export function senderForDomain(domain: string, senders: Sender[], system?: string, fromAddress?: string): Sender | undefined {
  if (!isDnsName(domain)) return;
  const scoped = senders.filter((sender) =>
    (system === undefined || sender.system === system) &&
    (!sender.fromAddress || (fromAddress !== undefined && sender.fromAddress === fromAddress)),
  );
  const exact = scoped.find((sender) => sender.domain === domain);
  if (exact) return exact;
  let best: Sender | undefined;
  for (const sender of scoped) {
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
    const system = sender?.system ?? defaultSystemId;
    const hasSingle = sender?.codeLength !== undefined;
    const hasMulti = sender?.codeLengths !== undefined;
    const validSingle = !hasSingle || (Number.isInteger(sender.codeLength) && sender.codeLength! >= 4 && sender.codeLength! <= 10);
    const validMulti = !hasMulti || (Array.isArray(sender.codeLengths) && sender.codeLengths.length >= 1 && sender.codeLengths.length <= 4 &&
      sender.codeLengths.every((n) => Number.isInteger(n) && n >= 4 && n <= 10));
    const fromAddress = sender?.fromAddress === undefined ? undefined
      : typeof sender.fromAddress === "string" ? sender.fromAddress.trim().toLowerCase() : null;
    const validFrom = fromAddress === undefined || (
      fromAddress !== null &&
      /^[^@<>,\s]+@([a-z0-9.-]+)$/.test(fromAddress) &&
      sender?.domain !== undefined &&
      (sender.domain.startsWith("*.")
        ? fromAddress.slice(fromAddress.lastIndexOf("@") + 1).endsWith(sender.domain.slice(1))
        : fromAddress.slice(fromAddress.lastIndexOf("@") + 1) === sender.domain)
    );
    if (!sender || !isSystemId(system) || !isSenderDomain(sender.domain) || !validFrom || typeof sender.label !== "string" ||
        !/^[a-zA-Z0-9 .&()-]{1,60}$/.test(sender.label) ||
        !Array.isArray(sender.linkHosts) || !sender.linkHosts.every(isDnsName) ||
        !Array.isArray(sender.linkPathPrefixes) ||
        !sender.linkPathPrefixes.every((path) => typeof path === "string" && /^\/[a-zA-Z0-9/_-]+$/.test(path)) ||
        (sender.linkHosts.length > 0) !== (sender.linkPathPrefixes.length > 0) ||
        !validSingle || !validMulti ||
        (sender.allowTemporaryPassword !== undefined && typeof sender.allowTemporaryPassword !== "boolean")) {
      throw new Error("Invalid approved sender profile");
    }
    return { ...sender, system, ...(fromAddress ? { fromAddress } : {}) } as Sender;
  });
  if (new Set(profiles.map((profile) => `${profile.system}\0${profile.domain}`)).size !== profiles.length) {
    throw new Error("Sender domains must be unique within each system");
  }
  return profiles;
}

export function parseSystems(value: unknown, senders: Sender[]): System[] {
  if (value === undefined) {
    const derived = new Map<string, System>();
    for (const sender of senders) {
      if (!derived.has(sender.system)) derived.set(sender.system, { id: sender.system, label: sender.label });
    }
    return [...derived.values()];
  }
  if (!Array.isArray(value) || value.length < 1 || value.length > 20) {
    throw new Error("Provide between 1 and 20 system definitions");
  }
  const systems = value.map((item: Partial<System> | null) => {
    if (!item || !isSystemId(item.id) || typeof item.label !== "string" || !/^[a-zA-Z0-9 .&()-]{1,60}$/.test(item.label)) {
      throw new Error("Invalid system definition");
    }
    return { id: item.id, label: item.label };
  });
  const ids = new Set(systems.map((system) => system.id));
  if (ids.size !== systems.length) throw new Error("System IDs must be unique");
  if (!senders.every((sender) => ids.has(sender.system))) {
    throw new Error("Every approved sender must reference a configured system");
  }
  return systems;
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

export function verificationCode(text: string, lengths: number | readonly number[]): string | undefined {
  const list = [...new Set(Array.isArray(lengths) ? lengths : [lengths])].sort((a, b) => b - a);
  if (!list.length) return;
  const digits = list.map((n) => `\\d{${n}}`).join("|");
  const afterLabel = text.matchAll(new RegExp(
    `\\b(?:(?:verification|authentication|confirmation|security|sign[ -]?in|login|one[ -]time)\\s+(?:code|password|passcode)|(?:your|the|this)\\s+(?:code|passcode|otp))\\b\\s*(?:(?:for|to)\\s+[a-z0-9 .'-]{1,40}\\s+)?(?:is\\b\\s*)?[:\\-]?\\s*(${digits})\\b`, "gi",
  ));
  const beforeLabel = text.matchAll(new RegExp(
    `\\b(${digits})\\s+is\\s+your\\s+(?:(?:verification|authentication|confirmation|security|sign[ -]?in|login|one[ -]time)\\s+)?(?:code|password|passcode)\\b`, "gi",
  ));
  const codes = new Set([
    ...Array.from(afterLabel, (match) => match[1]),
    ...Array.from(beforeLabel, (match) => match[1]),
  ]);
  return codes.size === 1 ? [...codes][0] : undefined;
}

export function temporaryPassword(text: string): string | undefined {
  const matches = text.matchAll(/\btemporary\s+password\b\s*(?:is\b\s*)?[:\-]?\s*([^\s"'<>]{6,64})/gi);
  const values = new Set(Array.from(matches, (match) => match[1].replace(/[.,;!?]+$/, "")).filter((v) => v.length >= 6));
  return values.size === 1 ? [...values][0] : undefined;
}
