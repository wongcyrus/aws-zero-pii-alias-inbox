import assert from "node:assert/strict";
import test from "node:test";
import { App } from "aws-cdk-lib";
import { Template } from "aws-cdk-lib/assertions";
import { MailboxStack } from "../infra/mailbox-stack.js";
import { assertReceiptSet, quickstartConfig, selectZone } from "../scripts/deploy-mailbox.js";

test("quick setup only selects an unambiguous exact public hosted zone", () => {
  const zone = { Id: "/hostedzone/ZPUBLIC", Name: "example.edu.", Config: { PrivateZone: false } };
  const privateZone = { ...zone, Id: "ZPRIVATE", Config: { PrivateZone: true } };
  assert.equal(selectZone("example.edu", [privateZone, zone]), "ZPUBLIC");
  assert.throws(() => selectZone("example.edu", [privateZone, { ...zone, Name: "edu." }]));
  assert.throws(() => selectZone("example.edu", [zone, { ...zone, Id: "ZOTHER" }]));
});

test("a single domain configures dedicated hosts without approving external senders", () => {
  const config = quickstartConfig("example.edu", "ZPUBLIC");
  assert.equal(config.webDomain, "mailbox.example.edu");
  assert.equal(config.mailDomain, "inbox.example.edu");
  assert.deepEqual(config.schoolDomains, ["example.edu"]);
  assert.deepEqual(config.senders.map(({ domain }) => domain), [config.mailDomain]);
  assert.throws(() => quickstartConfig("https://example.edu", "ZPUBLIC"));

  const template = Template.fromStack(new MailboxStack(new App(), "Quickstart", {
    env: { account: "111111111111", region: "us-east-1" }, config,
  }));
  for (const [Name, Type] of [["mailbox.example.edu.", "A"], ["inbox.example.edu.", "MX"],
    ["_dmarc.inbox.example.edu.", "TXT"]]) {
    template.hasResourceProperties("AWS::Route53::RecordSet", { HostedZoneId: "ZPUBLIC", Name, Type });
  }
  template.hasResourceProperties("AWS::SES::ReceiptRule", { Rule: { Recipients: ["inbox.example.edu"] } });
});

test("quick setup will not activate or accept a receipt set with unrelated rules", () => {
  const domain = "inbox.example.edu";
  const rule = { Name: "student-mailbox-inbound", Enabled: true, Recipients: [domain] };
  const own = { Metadata: { Name: "student-mailbox" }, Rules: [rule] };
  assert.doesNotThrow(() => assertReceiptSet({}, domain, false));
  assert.doesNotThrow(() => assertReceiptSet(own, domain, true));
  assert.throws(() => assertReceiptSet({}, domain, true));
  assert.throws(() => assertReceiptSet({ ...own, Metadata: { Name: "another-set" } }, domain, false));
  assert.throws(() => assertReceiptSet({ ...own, Rules: [rule, { ...rule, Name: "catch-all", Recipients: [] }] }, domain, true));
  assert.throws(() => assertReceiptSet({ ...own, Rules: [{ ...rule, Recipients: ["other.example.edu"] }] }, domain, true));
});
