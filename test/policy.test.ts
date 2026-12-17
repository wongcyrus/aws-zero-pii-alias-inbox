import assert from "node:assert/strict";
import { test } from "node:test";
import type { SESMessage } from "aws-lambda";
import { admitted, extractSecrets } from "../src/inbound-policy.js";
import { normalizeSchoolEmail, parseSenders } from "../src/policy.js";
import { spreadsheetCell } from "../scripts/allowlist-client.js";

const domain = "inbox.example.edu";
const senders = parseSenders([{
  domain: "service.example.org", label: "Class app", codeLength: 6,
  linkHosts: ["login.example.org"], linkPathPrefixes: ["/signin/finish"],
}]);
const envelope = "words-go-here-for-now@inbox.example.edu";

function event() {
  return {
    mail: {
      commonHeaders: { from: ["Class app <noreply@service.example.org>"], to: ["other@inbox.example.edu"] },
      timestamp: "2026-12-17T00:00:00Z", messageId: "ses-inbound-message",
    },
    receipt: {
      recipients: [envelope],
      dmarcVerdict: { status: "PASS" },
      spamVerdict: { status: "PASS" },
      virusVerdict: { status: "PASS" },
    },
  } as SESMessage;
}

test("school domains are exact and provider aliases are not collapsed", () => {
  const domains = ["students.example.edu"];
  assert.equal(normalizeSchoolEmail(" A.B+class@STUDENTS.EXAMPLE.EDU ", domains), "a.b+class@students.example.edu");
  assert.equal(normalizeSchoolEmail("a..b@students.example.edu", domains), null);
  assert.equal(normalizeSchoolEmail("a@students.example.edu.attacker.example", domains), null);
  assert.equal(normalizeSchoolEmail("a@teachers.students.example.edu", domains), null);
});

test("mail routes by matched envelope recipient, not the To header", () => {
  assert.equal(admitted(event(), domain, senders)?.alias, envelope);
  const ambiguous = event();
  ambiguous.receipt.recipients.push("second@inbox.example.edu");
  assert.equal(admitted(ambiguous, domain, senders), undefined);
});

test("spoofed senders and failing verdicts do not get through", () => {
  const spoofed = event();
  spoofed.mail.commonHeaders.from = ["service.example.org <noreply@attacker.example>"];
  assert.equal(admitted(spoofed, domain, senders), undefined);
  const unauthenticated = event();
  unauthenticated.receipt.dmarcVerdict.status = "FAIL";
  assert.equal(admitted(unauthenticated, domain, senders), undefined);
});

test("authenticated sender wildcards match only subdomains, and exact or narrower rules take precedence", () => {
  const base = { linkHosts: [], linkPathPrefixes: [], codeLength: 6 };
  const profiles = parseSenders([
    { ...base, domain: "*.example.org", label: "General sender" },
    { ...base, domain: "*.service.example.org", label: "Service sender" },
    { ...base, domain: "login.service.example.org", label: "Exact sender" },
  ]);
  const from = (host: string) => {
    const message = event();
    message.mail.commonHeaders.from = [`noreply@${host}`];
    return admitted(message, domain, profiles)?.sender.label;
  };
  assert.equal(from("service.example.org"), "General sender");
  assert.equal(from("other.service.example.org"), "Service sender");
  assert.equal(from("login.service.example.org"), "Exact sender");
  assert.equal(from("example.org"), undefined);
  assert.equal(from("notexample.org"), undefined);
  assert.equal(from("service.example.org.evil.example"), undefined);
  assert.equal(from("foo..example.org"), undefined);
  assert.throws(() => parseSenders([{ ...base, domain: "service.*.example.org", label: "Invalid" }]));
  assert.throws(() => parseSenders([{ ...base, domain: "service.example.org", label: "Invalid",
    linkHosts: ["*.example.org"], linkPathPrefixes: ["/signin"] }]));
});

test("extracts only unambiguous codes and links on exact trusted endpoints", () => {
  const valid = "https://login.example.org/signin/finish?token=fake";
  assert.deepEqual(extractSecrets("Your one-time password is: 123456", [
    valid, "https://login.example.org.evil.example/signin/finish?token=fake",
    "https://login.example.org@evil.example/signin/finish", "https://login.example.org/signin/finish-extra",
    "http://login.example.org/signin/finish", "https://login.example.org:8443/signin/finish",
  ], senders[0]), { code: "123456", link: valid });
  assert.deepEqual(extractSecrets("Verification code 123456 or verification code 987654.", [
    valid, `${valid}2`,
  ], senders[0]), { code: undefined, link: undefined });
  assert.deepEqual(extractSecrets(`Continue [${valid}]Help [https://unapproved.example/help]`, [valid], senders[0]),
    { code: undefined, link: valid });
});

test("exported CSV cells quote text and neutralize spreadsheet formulas", () => {
  assert.equal(spreadsheetCell("abc@example.org"), '"abc@example.org"');
  assert.equal(spreadsheetCell("=formula@example.org"), '"\'=formula@example.org"');
  assert.equal(spreadsheetCell('value,"quoted"'), '"value,""quoted"""');
});
