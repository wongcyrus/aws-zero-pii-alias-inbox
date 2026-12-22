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

test("pull-only setup checks the exact SES rule and omits the student and AI infrastructure", () => {
  const config = quickstartConfig("example.edu", "ZPUBLIC", "pull-only");
  assert.equal(config.webDomain, undefined);
  assert.equal(config.emailConcierge, false);
  const domain = config.mailDomain;
  const address = `myinbox@${domain}`;
  const set = { Metadata: { Name: "student-mailbox" }, Rules: [
    { Name: "student-mailbox-inbound", Enabled: true, Recipients: [domain] },
    { Name: "student-mailbox-pull", Enabled: true, Recipients: [address] },
  ] };
  assert.doesNotThrow(() => assertReceiptSet(set, domain, true, undefined, address));
  assert.throws(() => assertReceiptSet(set, domain, true, address));
  const template = Template.fromStack(new MailboxStack(new App(), "PullQuickstart", {
    env: { account: "111111111111", region: "us-east-1" }, config,
  }));
  for (const resource of ["AWS::CloudFront::Distribution", "AWS::WAFv2::WebACL", "AWS::AppSync::Api",
    "AWS::Bedrock::Guardrail", "AWS::SecretsManager::Secret", "AWS::SQS::Queue", "AWS::CertificateManager::Certificate"]) {
    template.resourceCountIs(resource, 0);
  }
  template.resourceCountIs("AWS::ApiGatewayV2::Api", 1);
  template.resourceCountIs("AWS::S3::Bucket", 1);
  template.hasResourceProperties("AWS::SES::ReceiptRule", {
    After: "student-mailbox-inbound",
    Rule: { Recipients: [address], TlsPolicy: "Require", ScanEnabled: true },
  });
  const rules = Object.values(template.findResources("AWS::SES::ReceiptRule"));
  const pull = rules.find(x => x.Properties.Rule.Name === "student-mailbox-pull")!;
  assert.deepEqual(pull.Properties.Rule.Actions.map((a: object) => Object.keys(a)), [["LambdaAction"]]);
  assert.equal(pull.Properties.Rule.Actions[0].LambdaAction.InvocationType, "RequestResponse");
  template.hasOutput("PullAddress", { Value: address });
  template.hasOutput("DeploymentMode", { Value: "pull-only" });
});

test("email-only routes myinbox before the separate AI helper, without a student web stack", () => {
  const config = quickstartConfig("example.edu", "ZPUBLIC", "email-only");
  assert.equal(config.webDomain, undefined);
  const template = Template.fromStack(new MailboxStack(new App(), "EmailOnly", {
    env: { account: "111111111111", region: "us-east-1" }, config,
  }));
  const rules = Object.values(template.findResources("AWS::SES::ReceiptRule")).map(x => x.Properties);
  const ordered = ["student-mailbox-inbound", "student-mailbox-pull", "student-mailbox-concierge"]
    .map(name => rules.find(x => x.Rule.Name === name)!);
  const pull = `myinbox@${config.mailDomain}`;
  const helper = `${config.conciergeLocalPart}@${config.mailDomain}`;
  assert.equal(ordered[2].After, ordered[1].Rule.Name);
  assert.notDeepEqual(ordered[1].Rule.Actions[0], ordered[2].Rule.Actions[0]);
  assert.doesNotThrow(() => assertReceiptSet({ Metadata: { Name: "student-mailbox" },
    Rules: ordered.map(({ Rule }) => Rule) }, config.mailDomain, true, helper, pull));
  template.resourceCountIs("AWS::CloudFront::Distribution", 0);
  template.resourceCountIs("AWS::WAFv2::WebACL", 0);
  template.resourceCountIs("AWS::ApiGatewayV2::Api", 1);
});
