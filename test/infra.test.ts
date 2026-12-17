import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { App } from "aws-cdk-lib";
import { Match, Template } from "aws-cdk-lib/assertions";
import { MailboxStack, parseConfig } from "../infra/mailbox-stack.js";
import { validEdgeOrigin } from "../src/edge-origin.js";

test("CAPTCHA gates the first email-code request and locks the student API to CloudFront", () => {
    const config = parseConfig({ ...JSON.parse(readFileSync("mailbox.config.example.json", "utf8")), captchaProtection: true });
    const template = Template.fromStack(new MailboxStack(new App(), "ProtectedMailbox", {
      env: { account: "111111111111", region: "us-east-1" }, config,
    }));
    const acl = Object.values(template.findResources("AWS::WAFv2::WebACL"))[0]?.Properties;
    assert.equal(acl.Scope, "CLOUDFRONT");
    assert.equal(acl.VisibilityConfig.SampledRequestsEnabled, false);
    const [emailCode, burst, publicLimit] = acl.Rules;
    assert.deepEqual(emailCode.Action, { Captcha: {} });
    const [landing, request] = emailCode.Statement.OrStatement.Statements;
    assert.equal(landing.ByteMatchStatement.SearchString, "/captcha.html");
    const [codeMethod, codePath] = request.AndStatement.Statements;
    assert.equal(codeMethod.ByteMatchStatement.SearchString, "POST");
    assert.equal(codePath.ByteMatchStatement.SearchString, "/api/email-code/start");
    assert.deepEqual(burst.Action, { Captcha: {} });
    const rate = burst.Statement.RateBasedStatement;
    assert.equal(rate.AggregateKeyType, "IP");
    assert.equal(rate.Limit, 30);
    assert.equal(rate.EvaluationWindowSec, 300);
    const [method, routes] = rate.ScopeDownStatement.AndStatement.Statements;
    assert.equal(method.ByteMatchStatement.SearchString, "POST");
    assert.equal(routes.ByteMatchStatement.SearchString, "/api/email/start");
    assert.deepEqual(publicLimit.Action, { Block: {} });
    assert.equal(publicLimit.Statement.RateBasedStatement.Limit, 120);
    const cloudFront = Object.values(template.findResources("AWS::CloudFront::Distribution"))[0].Properties.DistributionConfig;
    assert.ok(cloudFront.WebACLId);
    const header = cloudFront.Origins.flatMap(({ OriginCustomHeaders }: { OriginCustomHeaders?: unknown[] }) => OriginCustomHeaders ?? [])
      .find(({ HeaderName }: { HeaderName: string }) => HeaderName === "x-mailbox-origin-proof");
    assert.ok(header);
    const student = Object.entries(template.findResources("AWS::Lambda::Function")).find(([id]) => id.startsWith("StudentApi"))?.[1];
    assert.equal(student?.Properties.Environment.Variables.EDGE_ORIGIN_PROOF, undefined);
    assert.ok(student?.Properties.Environment.Variables.EDGE_ORIGIN_PROOF_SECRET);
    assert.match(JSON.stringify(header.HeaderValue), /resolve:secretsmanager:/);
    template.resourceCountIs("AWS::ApiGatewayV2::Api", 2);
});

test("student origin proof rejects missing, incorrect, or malformed headers", () => {
  assert.equal(validEdgeOrigin("same-proof", "same-proof"), true);
  assert.equal(validEdgeOrigin("same-proof", "some-proof"), false);
  assert.equal(validEdgeOrigin("same-proof", "samé-proof"), false);
  assert.equal(validEdgeOrigin("same-proof", undefined), false);
});

test("Web Push is opt-in and separates the mail writer from the notification worker", () => {
  const raw = JSON.parse(readFileSync("mailbox.config.example.json", "utf8"));
  const synth = (webPush: boolean) => Template.fromStack(new MailboxStack(new App(), "PushMailbox", {
    env: { account: "111111111111", region: "us-east-1" }, config: parseConfig({ ...raw, webPush }),
  }));
  synth(false).resourceCountIs("AWS::Lambda::EventSourceMapping", 0);
  const template = synth(true);
  template.resourceCountIs("AWS::KMS::Key", 1); // The existing roster HMAC key only.
  template.hasResourceProperties("AWS::SQS::Queue", { SqsManagedSseEnabled: true, MessageRetentionPeriod: 900 });
  template.hasResourceProperties("AWS::Lambda::EventSourceMapping", { BatchSize: 1 });
  const functions = Object.entries(template.findResources("AWS::Lambda::Function"));
  const vars = (prefix: string) => functions.find(([id]) => id.startsWith(prefix))?.[1].Properties.Environment.Variables;
  assert.ok(vars("MailProcessor").PUSH_QUEUE_URL);
  assert.ok(!vars("MailProcessor").PUSH_VAPID_SECRET);
  assert.ok(!vars("MailAdmission").PUSH_QUEUE_URL);
  assert.ok(vars("PushNotifier").PUSH_VAPID_SECRET);
  assert.ok(!vars("PushNotifier").MESSAGES_TABLE);
});

test("CDK manages DMARC only when opted in and only on the dedicated sending subdomain", () => {
  const raw = JSON.parse(readFileSync("mailbox.config.example.json", "utf8"));
  const synth = (value: unknown) => Template.fromStack(new MailboxStack(new App(), "DmarcMailbox", {
    env: { account: "111111111111", region: "us-east-1" }, config: parseConfig(value),
  }));
  const dmarcRecords = (template: Template) => Object.values(template.findResources("AWS::Route53::RecordSet"))
    .map(({ Properties }) => Properties).filter(({ Name }) => typeof Name === "string" && Name.startsWith("_dmarc."));
  assert.deepEqual(dmarcRecords(synth(raw)), []);
  const [record, ...others] = dmarcRecords(synth({ ...raw, manageSenderDmarc: true }));
  assert.equal(others.length, 0);
  assert.equal(record.Name, "_dmarc.inbox.example.edu.");
  assert.equal(record.Type, "TXT");
  assert.deepEqual(record.ResourceRecords, ['"v=DMARC1; p=quarantine"']);
});

test("stack gates staff imports with IAM and validates inbound mail before staging", () => {
  const app = new App();
  const config = parseConfig(JSON.parse(readFileSync("mailbox.config.example.json", "utf8")));
  const template = Template.fromStack(new MailboxStack(app, "TestMailbox", {
    env: { account: "111111111111", region: "us-east-1" }, config,
  }));
  template.hasResourceProperties("AWS::ApiGatewayV2::Route", {
    AuthorizationType: "AWS_IAM", RouteKey: "POST /staff/allowlist",
  });
  template.hasResourceProperties("AWS::ApiGatewayV2::Route", {
    AuthorizationType: "AWS_IAM", RouteKey: "POST /staff/allowlist-export",
  });
  const exportPolicy = Object.entries(template.findResources("AWS::IAM::Policy"))
    .find(([id]) => id.startsWith("AllowlistExportServiceRoleDefaultPolicy"))?.[1];
  assert.ok(exportPolicy);
  const actions = exportPolicy.Properties.PolicyDocument.Statement.flatMap(({ Action }: { Action: string | string[] }) => Action);
  assert.deepEqual(actions.sort(), ["dynamodb:GetItem", "kms:GenerateMac"]);
  template.hasResourceProperties("AWS::SES::ReceiptRule", {
    Rule: Match.objectLike({
      Recipients: ["inbox.example.edu"],
      ScanEnabled: true,
      Actions: [
        { LambdaAction: { FunctionArn: Match.anyValue(), InvocationType: "RequestResponse" } },
        { S3Action: { BucketName: Match.anyValue(), ObjectKeyPrefix: "mail/" } },
        { LambdaAction: { FunctionArn: Match.anyValue(), InvocationType: "Event" } },
      ],
    }),
  });
  template.hasResourceProperties("AWS::DynamoDB::Table", {
    DeletionProtectionEnabled: true, PointInTimeRecoverySpecification: { PointInTimeRecoveryEnabled: true },
  });
  template.hasResourceProperties("AWS::KMS::Key", { KeySpec: "HMAC_256", KeyUsage: "GENERATE_VERIFY_MAC" });
  assert.ok(Object.values(template.findResources("AWS::Route53::RecordSet")).some(
    ({ Properties }) => Properties.Type === "MX" && Properties.Name === "inbox.example.edu.",
  ));
});
