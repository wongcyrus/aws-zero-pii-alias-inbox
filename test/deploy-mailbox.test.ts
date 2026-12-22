import assert from "node:assert/strict";
import test from "node:test";
import { App } from "aws-cdk-lib";
import { Template } from "aws-cdk-lib/assertions";
import { MailboxStack, parseConfig } from "../infra/mailbox-stack.js";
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

const testPullLocalPart = "pull-7k4m2p";
const testConciergeLocalPart = "ask-9q3w8n";

test("pull-only combination checks the exact SES rule and omits the student web and AI infrastructure", () => {
  const pullOnly = { webPortal: false, emailPull: true, emailConcierge: false };
  assert.throws(() => quickstartConfig("example.edu", "ZPUBLIC", pullOnly), /pullLocalPart is required/);
  const config = quickstartConfig("example.edu", "ZPUBLIC", pullOnly, undefined, { pullLocalPart: testPullLocalPart });
  assert.equal(config.webDomain, undefined);
  assert.equal(config.webPortal, false);
  assert.equal(config.emailPull, true);
  assert.equal(config.emailConcierge, false);
  const domain = config.mailDomain;
  const address = `${testPullLocalPart}@${domain}`;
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
  template.hasOutput("EnabledInterfaces", { Value: "pull" });
});

test("pull + concierge routes email pull before the separate AI concierge, without a student web stack", () => {
  const pullAndConcierge = { webPortal: false, emailPull: true, emailConcierge: true };
  assert.throws(() => quickstartConfig("example.edu", "ZPUBLIC", pullAndConcierge, undefined, { pullLocalPart: testPullLocalPart }), /conciergeLocalPart is required/);
  const config = quickstartConfig("example.edu", "ZPUBLIC", pullAndConcierge, undefined, {
    pullLocalPart: testPullLocalPart,
    conciergeLocalPart: testConciergeLocalPart,
  });
  assert.equal(config.webDomain, undefined);
  const template = Template.fromStack(new MailboxStack(new App(), "EmailOnly", {
    env: { account: "111111111111", region: "us-east-1" }, config,
  }));
  const rules = Object.values(template.findResources("AWS::SES::ReceiptRule")).map(x => x.Properties);
  const ordered = ["student-mailbox-inbound", "student-mailbox-pull", "student-mailbox-concierge"]
    .map(name => rules.find(x => x.Rule.Name === name)!);
  const pull = `${testPullLocalPart}@${config.mailDomain}`;
  const helper = `${testConciergeLocalPart}@${config.mailDomain}`;
  assert.equal(ordered[2].After, ordered[1].Rule.Name);
  assert.notDeepEqual(ordered[1].Rule.Actions[0], ordered[2].Rule.Actions[0]);
  assert.doesNotThrow(() => assertReceiptSet({ Metadata: { Name: "student-mailbox" },
    Rules: ordered.map(({ Rule }) => Rule) }, config.mailDomain, true, helper, pull));
  template.resourceCountIs("AWS::CloudFront::Distribution", 0);
  template.resourceCountIs("AWS::WAFv2::WebACL", 0);
  template.resourceCountIs("AWS::ApiGatewayV2::Api", 1);
  template.hasOutput("EnabledInterfaces", { Value: "pull,concierge" });
});

test("web + pull works independently without enabling AI concierge or Bedrock", () => {
  const config = quickstartConfig("example.edu", "ZPUBLIC", { webPortal: true, emailPull: true, emailConcierge: false }, undefined, {
    pullLocalPart: testPullLocalPart,
  });
  const template = Template.fromStack(new MailboxStack(new App(), "WebPlusPull", {
    env: { account: "111111111111", region: "us-east-1" }, config,
  }));
  template.resourceCountIs("AWS::CloudFront::Distribution", 1);
  template.resourceCountIs("AWS::Bedrock::Guardrail", 0);
  template.hasOutput("StudentUrl", { Value: "https://mailbox.example.edu" });
  template.hasOutput("PullAddress", { Value: `${testPullLocalPart}@${config.mailDomain}` });
  template.hasOutput("EnabledInterfaces", { Value: "web,pull" });
});

test("all three independent interfaces compose cleanly and enforce zero-fallback validation", () => {
  const config = quickstartConfig("example.edu", "ZPUBLIC", { webPortal: true, emailPull: true, emailConcierge: true }, undefined, {
    pullLocalPart: testPullLocalPart,
    conciergeLocalPart: testConciergeLocalPart,
  });
  const template = Template.fromStack(new MailboxStack(new App(), "AllChannels", {
    env: { account: "111111111111", region: "us-east-1" }, config,
  }));
  const pull = `${testPullLocalPart}@${config.mailDomain}`;
  const helper = `${testConciergeLocalPart}@${config.mailDomain}`;
  template.hasOutput("StudentUrl", { Value: "https://mailbox.example.edu" });
  template.hasOutput("PullAddress", { Value: pull });
  template.hasOutput("ConciergeAddress", { Value: helper });
  template.hasOutput("EnabledInterfaces", { Value: "web,pull,concierge" });
  template.resourceCountIs("AWS::CloudFront::Distribution", 1);
  template.hasResourceProperties("AWS::SES::ReceiptRule", {
    After: "student-mailbox-inbound", Rule: { Name: "student-mailbox-pull", Recipients: [pull] },
  });
  template.hasResourceProperties("AWS::SES::ReceiptRule", {
    After: "student-mailbox-pull", Rule: { Name: "student-mailbox-concierge", Recipients: [helper] },
  });
  // Every outbound-sending Lambda must restrict ses:Recipients strictly to schoolDomains in IAM
  for (const prefix of ["AdminImport", "StudentApi", "EmailPull", "ConciergeProcessor"]) {
    const policy = Object.entries(template.findResources("AWS::IAM::Policy"))
      .find(([id]) => id.startsWith(`${prefix}ServiceRoleDefaultPolicy`))?.[1];
    assert.ok(policy, `Missing IAM policy for ${prefix}`);
    const sendStmt = (policy.Properties.PolicyDocument.Statement as Array<{
      Action: string | string[];
      Condition?: Record<string, Record<string, unknown>>;
    }>).find((s) => (Array.isArray(s.Action) ? s.Action : [s.Action]).includes("ses:SendEmail"));
    assert.ok(sendStmt, `Missing ses:SendEmail statement for ${prefix}`);
    assert.deepEqual(sendStmt.Condition?.["ForAllValues:StringLike"]?.["ses:Recipients"], ["*@example.edu"]);
    assert.equal(sendStmt.Condition?.Null?.["ses:Recipients"], "false");
  }
  assert.throws(() => parseConfig({ ...config, conciergeLocalPart: testPullLocalPart }), /must differ/);
  // Rejects guessable/reserved names, missing local parts, all-disabled, omitted booleans, and legacy deploymentMode
  for (const bad of ["helper", "myinbox", "inbox", "admin", "help", "support", "verify", "abc"]) {
    assert.throws(() => parseConfig({ ...config, pullLocalPart: bad }), /pullLocalPart is required/);
    assert.throws(() => parseConfig({ ...config, conciergeLocalPart: bad }), /conciergeLocalPart is required/);
  }
  assert.throws(() => parseConfig({ ...config, pullLocalPart: undefined }), /pullLocalPart is required/);
  assert.throws(() => parseConfig({ ...config, conciergeLocalPart: undefined }), /conciergeLocalPart is required/);
  assert.throws(() => parseConfig({ ...config, webPortal: false, emailPull: false, emailConcierge: false }), /At least one student interface/);
  assert.throws(() => parseConfig({ ...config, emailPull: undefined }), /must each be explicitly set/);
  assert.throws(() => parseConfig({ ...config, deploymentMode: "both" }), /deploymentMode is no longer supported/);
});
