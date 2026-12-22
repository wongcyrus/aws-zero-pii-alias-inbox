import { randomBytes } from "node:crypto";

const predictableWebSubdomains = new Set([
  "mailbox",
  "mail",
  "inbox",
  "webmail",
  "portal",
  "login",
  "auth",
  "admin",
  "www",
]);

const customWebSubdomainPattern = /^[a-z0-9](?:[a-z0-9-]{4,30}[a-z0-9])$/;

function randomHex48(): string {
  return randomBytes(6).toString("hex");
}

export function isCustomWebSubdomain(value: unknown): value is string {
  return typeof value === "string"
    && customWebSubdomainPattern.test(value)
    && !predictableWebSubdomains.has(value);
}

export function randomWebSubdomain(): string {
  return `web-${randomHex48()}`;
}

export function randomPullLocalPart(): string {
  return `pull-${randomHex48()}`;
}

export function randomConciergeLocalPart(): string {
  return `ask-${randomHex48()}`;
}
