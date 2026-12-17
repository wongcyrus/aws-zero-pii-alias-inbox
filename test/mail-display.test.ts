import assert from "node:assert/strict";
import test from "node:test";
import { mailDisplay } from "../src/mail-display.js";

test("mail display retains plain text, normalizes header whitespace, and bounds stored content", () => {
  const result = mailDisplay(" Signed in\r\n  from\u202E another device ", "Code: 123456\r\n<img>\u0000");
  assert.deepEqual(result, { subject: "Signed in from another device", body: "Code: 123456\n<img>" });
  const long = mailDisplay("A".repeat(201), `${"📨".repeat(8000)}discard`);
  assert.equal(long.subject, `${"A".repeat(200)}...`);
  assert.equal(long.body, "📨".repeat(8000));
  assert.equal(long.bodyTruncated, true);
});
