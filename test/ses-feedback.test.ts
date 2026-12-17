import assert from "node:assert/strict";
import { test } from "node:test";
import { extractSuppressibleFeedback } from "../src/ses-feedback-policy.js";
import { suppressAccountByEmail } from "../src/ses-feedback.js";

const schoolDomains = ["students.example.edu", "staff.example.edu"];

test("extractSuppressibleFeedback suppresses permanent bounces and complaints on school domains only", () => {
  // Permanent bounce (Configuration Set eventType format)
  const permBounce = JSON.stringify({
    eventType: "Bounce",
    bounce: {
      bounceType: "Permanent",
      bouncedRecipients: [
        { emailAddress: "Student@Students.Example.Edu" },
        { emailAddress: "amber-river@inbox.example.edu" },
        { emailAddress: "unlisted@outside.example" },
      ],
    },
  });
  assert.deepEqual(extractSuppressibleFeedback(permBounce, schoolDomains), [
    { email: "student@students.example.edu", reason: "permanent_bounce" },
  ]);

  // Transient soft bounce MUST be ignored
  const softBounce = JSON.stringify({
    eventType: "Bounce",
    bounce: {
      bounceType: "Transient",
      bouncedRecipients: [{ emailAddress: "student@students.example.edu" }],
    },
  });
  assert.deepEqual(extractSuppressibleFeedback(softBounce, schoolDomains), []);

  // Complaint (both eventType and legacy notificationType)
  const complaint = JSON.stringify({
    notificationType: "Complaint",
    complaint: {
      complainedRecipients: [{ emailAddress: "student@students.example.edu" }],
    },
  });
  assert.deepEqual(extractSuppressibleFeedback(complaint, schoolDomains), [
    { email: "student@students.example.edu", reason: "complaint" },
  ]);

  // Unrelated delivery event or malformed JSON safely ignored
  assert.deepEqual(extractSuppressibleFeedback(JSON.stringify({ eventType: "Delivery" }), schoolDomains), []);
  assert.deepEqual(extractSuppressibleFeedback("not-json", schoolDomains), []);
});

test("suppressAccountByEmail hashes in RAM and suppresses opaque account without storing email", async () => {
  const marked: { accountId: string; reason: string; at: number }[] = [];

  const found = await suppressAccountByEmail("student@students.example.edu", "permanent_bounce", {
    computeKey: async (addr) => `WL#v1#hmac(${addr})`,
    findAllowlisted: async (pk) => (pk === "WL#v1#hmac(student@students.example.edu)" ? { id: "acct-42", enabled: true } : undefined),
    markSuppressed: async (accountId, reason, at) => { marked.push({ accountId, reason, at }); },
    nowSeconds: () => 1700000123,
  });
  assert.equal(found, "suppressed");
  assert.deepEqual(marked, [{ accountId: "acct-42", reason: "permanent_bounce", at: 1700000123 }]);

  const unknown = await suppressAccountByEmail("student@students.example.edu", "complaint", {
    computeKey: async () => "WL#v1#missing",
    findAllowlisted: async () => undefined,
    markSuppressed: async () => { throw new Error("should not mark unknown"); },
  });
  assert.equal(unknown, "unknown");
});
