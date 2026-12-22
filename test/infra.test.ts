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
    const [emailCode, burst, publicLimit, allMethodsLimit] = acl.Rules;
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
    assert.deepEqual(allMethodsLimit.Action, { Block: {} });
    assert.equal(allMethodsLimit.Statement.RateBasedStatement.Limit, 300);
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
    AuthorizationType: "AWS_IAM", RouteKey: "POST /staff/allowlist-export/{system}",
  });
  const studentPolicy = Object.entries(template.findResources("AWS::IAM::Policy"))
    .find(([id]) => id.startsWith("StudentApiServiceRoleDefaultPolicy"))?.[1];
  assert.ok(studentPolicy);
  const aliasWriteStatements = studentPolicy.Properties.PolicyDocument.Statement.filter((stmt: { Action: string | string[]; Condition?: { "ForAllValues:StringLike"?: { "dynamodb:LeadingKeys"?: string[] } } }) => {
    const actions = Array.isArray(stmt.Action) ? stmt.Action : [stmt.Action];
    const keys = stmt.Condition?.["ForAllValues:StringLike"]?.["dynamodb:LeadingKeys"] ?? [];
    return keys.some((k) => k.startsWith("ALIAS#")) && actions.some((a) => /PutItem|UpdateItem|DeleteItem/.test(a));
  });
  assert.deepEqual(aliasWriteStatements, [], "StudentApi must never have write access to ALIAS#*");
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

test("Email Concierge is opt-in, least-privilege scoped to Bedrock model ARNs, and isolated from MailProcessor", () => {
  const raw = JSON.parse(readFileSync("mailbox.config.example.json", "utf8"));
  const conciergeLocalPart = "ask-9q3w8n";
  const synth = (emailConcierge: boolean) => Template.fromStack(new MailboxStack(new App(), "ConciergeMailbox", {
    env: { account: "111111111111", region: "us-east-1" },
    config: parseConfig({
      ...raw,
      webPortal: true,
      emailPull: false,
      emailConcierge,
      ...(emailConcierge ? { conciergeLocalPart } : {}),
    }),
  }));

  // Disabled by default
  const off = synth(false);
  off.resourceCountIs("AWS::SES::ReceiptRule", 1);
  const studentOff = Object.entries(off.findResources("AWS::Lambda::Function"))
    .find(([id]) => id.startsWith("StudentApi"))?.[1];
  assert.equal(studentOff?.Properties.Environment.Variables.CONCIERGE_ADDRESS, undefined);

  // Enabled opt-in: StudentApi NEVER receives CONCIERGE_ADDRESS or PULL_ADDRESS; AdminImport retains them for staff invites
  const on = synth(true);
  on.resourceCountIs("AWS::SES::ReceiptRule", 2);
  const studentOn = Object.entries(on.findResources("AWS::Lambda::Function"))
    .find(([id]) => id.startsWith("StudentApi"))?.[1];
  assert.equal(studentOn?.Properties.Environment.Variables.CONCIERGE_ADDRESS, undefined);
  assert.equal(studentOn?.Properties.Environment.Variables.PULL_ADDRESS, undefined);
  const adminOn = Object.entries(on.findResources("AWS::Lambda::Function"))
    .find(([id]) => id.startsWith("AdminImport"))?.[1];
  assert.equal(adminOn?.Properties.Environment.Variables.CONCIERGE_ADDRESS, `${conciergeLocalPart}@inbox.example.edu`);
  on.hasResourceProperties("AWS::SES::ReceiptRule", {
    Rule: Match.objectLike({
      Name: "student-mailbox-concierge",
      Recipients: [`${conciergeLocalPart}@inbox.example.edu`],
      ScanEnabled: true,
      TlsPolicy: "Require",
    }),
  });

  const conciergePolicy = Object.entries(on.findResources("AWS::IAM::Policy"))
    .find(([id]) => id.startsWith("ConciergeProcessorServiceRoleDefaultPolicy"))?.[1];
  assert.ok(conciergePolicy);
  const statements = conciergePolicy.Properties.PolicyDocument.Statement as Array<{
    Action: string | string[];
    Resource: unknown;
    Condition?: Record<string, Record<string, string | string[]>>;
  }>;

  // Must scope bedrock:InvokeModel and bedrock:ApplyGuardrail specifically (never bedrock:*)
  const bedrockStmts = statements.filter((s) => (Array.isArray(s.Action) ? s.Action : [s.Action]).some((a) => a.startsWith("bedrock:")));
  assert.equal(bedrockStmts.length, 2);
  const invokeStmt = bedrockStmts.find((s) => s.Action === "bedrock:InvokeModel");
  const guardrailStmt = bedrockStmts.find((s) => s.Action === "bedrock:ApplyGuardrail");
  assert.ok(invokeStmt);
  assert.ok(guardrailStmt);
  assert.deepEqual(invokeStmt.Resource, [
    "arn:aws:bedrock:us-east-1:111111111111:inference-profile/us.amazon.ergo-1.0",
    "arn:aws:bedrock:*::foundation-model/amazon.ergo-1.0",
  ]);

  // Also supports all 3 conciergeModelMode options: nova2, ergo, and nova2-ergo-fallback
  const novaTemplate = Template.fromStack(new MailboxStack(new App(), "ConciergeNovaMailbox", {
    env: { account: "111111111111", region: "us-east-1" },
    config: parseConfig({ ...raw, webPortal: true, emailPull: false, emailConcierge: true, conciergeLocalPart, conciergeModelMode: "nova2" }),
  }));
  const novaPolicy = Object.entries(novaTemplate.findResources("AWS::IAM::Policy"))
    .find(([id]) => id.startsWith("ConciergeProcessorServiceRoleDefaultPolicy"))?.[1];
  const novaBedrock = (novaPolicy?.Properties.PolicyDocument.Statement as Array<{ Action: string | string[]; Resource: unknown }>)
    .find((s) => (Array.isArray(s.Action) ? s.Action : [s.Action]).includes("bedrock:InvokeModel"));
  assert.deepEqual(novaBedrock?.Resource, [
    "arn:aws:bedrock:us-east-1:111111111111:inference-profile/us.amazon.nova-2-lite-v1:0",
    "arn:aws:bedrock:*::foundation-model/amazon.nova-2-lite-v1:0",
  ]);
  novaTemplate.hasOutput("ConciergeModelMode", { Value: "nova2" });

  const fallbackTemplate = Template.fromStack(new MailboxStack(new App(), "ConciergeFallbackMailbox", {
    env: { account: "111111111111", region: "us-east-1" },
    config: parseConfig({ ...raw, webPortal: true, emailPull: false, emailConcierge: true, conciergeLocalPart }, undefined, "nova2-ergo-fallback"),
  }));
  const fallbackPolicy = Object.entries(fallbackTemplate.findResources("AWS::IAM::Policy"))
    .find(([id]) => id.startsWith("ConciergeProcessorServiceRoleDefaultPolicy"))?.[1];
  const fallbackBedrock = (fallbackPolicy?.Properties.PolicyDocument.Statement as Array<{ Action: string | string[]; Resource: unknown }>)
    .find((s) => (Array.isArray(s.Action) ? s.Action : [s.Action]).includes("bedrock:InvokeModel"));
  assert.deepEqual(fallbackBedrock?.Resource, [
    "arn:aws:bedrock:us-east-1:111111111111:inference-profile/us.amazon.nova-2-lite-v1:0",
    "arn:aws:bedrock:*::foundation-model/amazon.nova-2-lite-v1:0",
    "arn:aws:bedrock:us-east-1:111111111111:inference-profile/us.amazon.ergo-1.0",
    "arn:aws:bedrock:*::foundation-model/amazon.ergo-1.0",
  ]);
  const fallbackFn = Object.entries(fallbackTemplate.findResources("AWS::Lambda::Function"))
    .find(([id]) => id.startsWith("ConciergeProcessor"))?.[1];
  assert.equal(fallbackFn?.Properties.Environment.Variables.CONCIERGE_MODEL_ID, "us.amazon.nova-2-lite-v1:0");
  assert.equal(fallbackFn?.Properties.Environment.Variables.CONCIERGE_FALLBACK_MODEL_ID, "us.amazon.ergo-1.0");
  fallbackTemplate.hasOutput("ConciergeModelMode", { Value: "nova2-ergo-fallback" });

  // Must NEVER write to ALIAS#* or WL#*
  const forbiddenWrites = statements.filter((s) => {
    const actions = Array.isArray(s.Action) ? s.Action : [s.Action];
    const keys = s.Condition?.["ForAllValues:StringLike"]?.["dynamodb:LeadingKeys"] ?? [];
    const keyList = Array.isArray(keys) ? keys : [keys];
    return keyList.some((k) => k.startsWith("ALIAS#") || k.startsWith("WL#")) &&
      actions.some((a) => /PutItem|UpdateItem|DeleteItem/.test(a));
  });
  assert.deepEqual(forbiddenWrites, []);

  // MailProcessor must NOT have Bedrock or SES permissions
  const mailProcPolicy = Object.entries(on.findResources("AWS::IAM::Policy"))
    .find(([id]) => id.startsWith("MailProcessorServiceRoleDefaultPolicy"))?.[1];
  assert.ok(mailProcPolicy);
  const mailProcActions = mailProcPolicy.Properties.PolicyDocument.Statement.flatMap((s: { Action: string | string[] }) => s.Action);
  assert.equal(mailProcActions.some((a: string) => a.startsWith("bedrock:") || a.startsWith("ses:")), false);
});

test("independent interface flags support concierge without web (no WAF/CloudFront/SecretsManager) and CLI overrides", () => {
  const raw = JSON.parse(readFileSync("mailbox.config.example.json", "utf8"));
  const conciergeLocalPart = "ask-9q3w8n";
  const { webDomain: _omitted, ...noWebDomain } = raw;

  // emailConcierge alone works without webDomain and strips all web/WAF fixed-cost resources
  const conciergeOnlyConfig = parseConfig({ ...noWebDomain, webPortal: false, emailPull: false, emailConcierge: true, conciergeLocalPart, captchaProtection: true, webPush: true });
  assert.equal(conciergeOnlyConfig.webPortal, false);
  assert.equal(conciergeOnlyConfig.emailPull, false);
  assert.equal(conciergeOnlyConfig.emailConcierge, true);
  assert.equal(conciergeOnlyConfig.captchaProtection, false);
  assert.equal(conciergeOnlyConfig.webPush, false);

  const conciergeTemplate = Template.fromStack(new MailboxStack(new App(), "ConciergeOnlyStack", {
    env: { account: "111111111111", region: "us-east-1" },
    config: conciergeOnlyConfig,
  }));
  conciergeTemplate.resourceCountIs("AWS::CloudFront::Distribution", 0);
  conciergeTemplate.resourceCountIs("AWS::WAFv2::WebACL", 0);
  conciergeTemplate.resourceCountIs("AWS::CertificateManager::Certificate", 0);
  conciergeTemplate.resourceCountIs("AWS::SecretsManager::Secret", 0);
  conciergeTemplate.resourceCountIs("AWS::ApiGatewayV2::Api", 1); // StaffApi only
  conciergeTemplate.resourceCountIs("AWS::S3::Bucket", 1); // RawStaging only
  conciergeTemplate.resourceCountIs("AWS::SES::ReceiptRule", 2);
  conciergeTemplate.hasOutput("EnabledInterfaces", { Value: "concierge" });
  conciergeTemplate.hasOutput("ConciergeAddress", { Value: `${conciergeLocalPart}@inbox.example.edu` });

  // CLI boolean overrides work cleanly on an existing config
  const overridden = parseConfig({ ...raw, conciergeLocalPart, captchaProtection: true }, { webPortal: false, emailConcierge: true });
  assert.equal(overridden.webPortal, false);
  assert.equal(overridden.emailPull, false);
  assert.equal(overridden.emailConcierge, true);

  // Invalid configurations are rejected with zero fallback
  assert.throws(() => parseConfig({ ...raw, webPortal: false, emailPull: false, emailConcierge: false }));
  assert.throws(() => parseConfig({ ...noWebDomain, webPortal: true, emailPull: false, emailConcierge: false }));
  assert.throws(() => parseConfig({ ...raw, deploymentMode: "both" }));
});

test("Concierge provisions an immutable Bedrock Guardrail by default, scopes ApplyGuardrail IAM, and rejects DRAFT", () => {
  const raw = JSON.parse(readFileSync("mailbox.config.example.json", "utf8"));
  const conciergeLocalPart = "ask-9q3w8n";
  const withGuardrail = Template.fromStack(new MailboxStack(new App(), "ConciergeGuardrailStack", {
    env: { account: "111111111111", region: "us-east-1" },
    config: parseConfig({ ...raw, webPortal: false, emailPull: false, emailConcierge: true, conciergeLocalPart }),
  }));

  withGuardrail.resourceCountIs("AWS::Bedrock::Guardrail", 1);
  withGuardrail.resourceCountIs("AWS::Bedrock::GuardrailVersion", 1);
  withGuardrail.hasResourceProperties("AWS::Bedrock::Guardrail", {
    ContentPolicyConfig: {
      FiltersConfig: Match.arrayWith([
        Match.objectLike({ Type: "PROMPT_ATTACK", InputStrength: "HIGH", OutputStrength: "NONE" }),
      ]),
    },
    TopicPolicyConfig: {
      TopicsConfig: Match.arrayWith([
        Match.objectLike({ Name: "HomeworkAndCodingAssistance", Type: "DENY" }),
        Match.objectLike({ Name: "GeneralChatAndTranslation", Type: "DENY" }),
      ]),
    },
  });
  const policy = Object.entries(withGuardrail.findResources("AWS::IAM::Policy"))
    .find(([id]) => id.startsWith("ConciergeProcessorServiceRoleDefaultPolicy"))?.[1];
  assert.ok(policy);
  const statements = policy.Properties.PolicyDocument.Statement as Array<{ Action: string | string[]; Resource: unknown }>;
  const applyGuardrail = statements.find((s) => (Array.isArray(s.Action) ? s.Action : [s.Action]).includes("bedrock:ApplyGuardrail"));
  assert.ok(applyGuardrail);
  assert.notEqual(applyGuardrail.Resource, "*");

  const fn = Object.entries(withGuardrail.findResources("AWS::Lambda::Function"))
    .find(([id]) => id.startsWith("ConciergeProcessor"))?.[1];
  assert.ok(fn?.Properties.Environment.Variables.CONCIERGE_GUARDRAIL_ID);
  assert.ok(fn?.Properties.Environment.Variables.CONCIERGE_GUARDRAIL_VERSION);
  withGuardrail.hasOutput("ConciergeGuardrailId", {});

  // Can opt out cleanly
  const withoutGuardrail = Template.fromStack(new MailboxStack(new App(), "ConciergeNoGuardrailStack", {
    env: { account: "111111111111", region: "us-east-1" },
    config: parseConfig({ ...raw, webPortal: false, emailPull: false, emailConcierge: true, conciergeLocalPart, conciergeGuardrail: false }),
  }));
  withoutGuardrail.resourceCountIs("AWS::Bedrock::Guardrail", 0);
  withoutGuardrail.resourceCountIs("AWS::Bedrock::GuardrailVersion", 0);

  // Rejects mutable DRAFT or half-specified guardrail config
  assert.throws(() => parseConfig({ ...raw, emailConcierge: true, conciergeLocalPart, conciergeGuardrailId: "abc12345def", conciergeGuardrailVersion: "DRAFT" }));
  assert.throws(() => parseConfig({ ...raw, emailConcierge: true, conciergeLocalPart, conciergeGuardrailId: "abc12345def" }));
});

test("SES Configuration Set routes bounces and complaints to Zero-PII FeedbackProcessor with least-privilege IAM", () => {
  const raw = JSON.parse(readFileSync("mailbox.config.example.json", "utf8"));
  const template = Template.fromStack(new MailboxStack(new App(), "FeedbackStack", {
    env: { account: "111111111111", region: "us-east-1" },
    config: parseConfig({ ...raw, webPortal: true, emailPull: false, emailConcierge: true, conciergeLocalPart: "ask-9q3w8n" }),
  }));

  template.resourceCountIs("AWS::SES::ConfigurationSet", 1);
  template.resourceCountIs("AWS::SES::ConfigurationSetEventDestination", 1);
  template.resourceCountIs("AWS::SNS::Topic", 1);
  template.hasResourceProperties("AWS::SES::ConfigurationSetEventDestination", {
    EventDestination: Match.objectLike({
      Enabled: true,
      MatchingEventTypes: Match.arrayWith(["bounce", "complaint"]),
    }),
  });
  template.hasOutput("SendingConfigurationSetName", {});

  const feedbackPolicy = Object.entries(template.findResources("AWS::IAM::Policy"))
    .find(([id]) => id.startsWith("FeedbackProcessorServiceRoleDefaultPolicy"))?.[1];
  assert.ok(feedbackPolicy);
  const stmts = feedbackPolicy.Properties.PolicyDocument.Statement as Array<{
    Action: string | string[];
    Condition?: Record<string, Record<string, string | string[]>>;
  }>;
  const actions = stmts.flatMap((s) => (Array.isArray(s.Action) ? s.Action : [s.Action]));
  assert.equal(actions.includes("kms:GenerateMac"), true);
  assert.equal(actions.includes("dynamodb:GetItem"), true);
  assert.equal(actions.includes("dynamodb:UpdateItem"), true);
  assert.equal(actions.some((a) => a.startsWith("ses:") || a.startsWith("bedrock:") || a.startsWith("s3:")), false);

  // FeedbackProcessor must never read/write ALIAS#*
  const aliasAccess = stmts.filter((s) => {
    const keys = s.Condition?.["ForAllValues:StringLike"]?.["dynamodb:LeadingKeys"] ?? [];
    return (Array.isArray(keys) ? keys : [keys]).some((k) => k.startsWith("ALIAS#"));
  });
  assert.deepEqual(aliasAccess, []);

  // AdminImport & ConciergeProcessor receive SES_CONFIGURATION_SET
  const adminFn = Object.entries(template.findResources("AWS::Lambda::Function"))
    .find(([id]) => id.startsWith("AdminImport"))?.[1];
  const conciergeFn = Object.entries(template.findResources("AWS::Lambda::Function"))
    .find(([id]) => id.startsWith("ConciergeProcessor"))?.[1];
  assert.ok(adminFn?.Properties.Environment.Variables.SES_CONFIGURATION_SET);
  assert.ok(conciergeFn?.Properties.Environment.Variables.SES_CONFIGURATION_SET);
});

test("AppSync Events provisions IAM-only publish, Lambda-authorized per-account subscribe, and omits API when webPortal is false", () => {
  const raw = JSON.parse(readFileSync("mailbox.config.example.json", "utf8"));
  const webTemplate = Template.fromStack(new MailboxStack(new App(), "RealtimeWebStack", {
    env: { account: "111111111111", region: "us-east-1" },
    config: parseConfig({ ...raw, webPortal: true, emailPull: false, emailConcierge: true, conciergeLocalPart: "ask-9q3w8n" }),
  }));

  webTemplate.resourceCountIs("AWS::AppSync::Api", 1);
  webTemplate.resourceCountIs("AWS::AppSync::ChannelNamespace", 1);
  webTemplate.hasResourceProperties("AWS::AppSync::ChannelNamespace", {
    Name: "inbox",
    PublishAuthModes: [{ AuthType: "AWS_IAM" }],
    SubscribeAuthModes: [{ AuthType: "AWS_LAMBDA" }],
  });
  webTemplate.hasOutput("RealtimeEndpoint", {});

  // RealtimeAuthorizer must be strictly read-only on RT#* and ACCOUNT#*
  const authPolicy = Object.entries(webTemplate.findResources("AWS::IAM::Policy"))
    .find(([id]) => id.startsWith("RealtimeAuthorizerServiceRoleDefaultPolicy"))?.[1];
  assert.ok(authPolicy);
  const authStmts = authPolicy.Properties.PolicyDocument.Statement as Array<{ Action: string | string[] }>;
  const authActions = authStmts.flatMap((s) => (Array.isArray(s.Action) ? s.Action : [s.Action]));
  assert.deepEqual(authActions, ["dynamodb:GetItem", "dynamodb:GetItem"]);

  // MailProcessor gets appsync:EventPublish scoped to channelNamespace/inbox
  const mailPolicy = Object.entries(webTemplate.findResources("AWS::IAM::Policy"))
    .find(([id]) => id.startsWith("MailProcessorServiceRoleDefaultPolicy"))?.[1];
  assert.ok(mailPolicy);
  const mailStmts = mailPolicy.Properties.PolicyDocument.Statement as Array<{ Action: string | string[]; Resource: unknown }>;
  const publishStmt = mailStmts.find((s) => (Array.isArray(s.Action) ? s.Action : [s.Action]).includes("appsync:EventPublish"));
  assert.ok(publishStmt);

  // CloudFront HTML CSP uses regional wildcard (never leaks specific AppSync API hostname) and /api/* uses strict default-src 'none'
  const headerPolicies = Object.entries(webTemplate.findResources("AWS::CloudFront::ResponseHeadersPolicy"));
  const htmlPolicy = headerPolicies.find(([id]) => id.startsWith("Headers"))?.[1];
  const apiPolicy = headerPolicies.find(([id]) => id.startsWith("ApiHeaders"))?.[1];
  assert.ok(htmlPolicy);
  assert.ok(apiPolicy);
  const htmlCsp = htmlPolicy.Properties.ResponseHeadersPolicyConfig.SecurityHeadersConfig.ContentSecurityPolicy.ContentSecurityPolicy;
  assert.equal(typeof htmlCsp, "string", "HTML CSP must be a static string without AppSync Fn::GetAtt/Fn::Join tokens");
  assert.ok(htmlCsp.includes("connect-src 'self' wss://*.appsync-realtime-api.us-east-1.amazonaws.com"));
  assert.equal(
    apiPolicy.Properties.ResponseHeadersPolicyConfig.SecurityHeadersConfig.ContentSecurityPolicy.ContentSecurityPolicy,
    "default-src 'none'; frame-ancestors 'none'",
  );
  const expectedRemoved = ["server", "x-amz-server-side-encryption", "x-amz-request-id", "x-amz-id-2"].sort();
  for (const policy of [htmlPolicy, apiPolicy]) {
    const removed = (policy.Properties.ResponseHeadersPolicyConfig.RemoveHeadersConfig.Items as Array<{ Header: string }>)
      .map((item) => item.Header).sort();
    assert.deepEqual(removed, expectedRemoved);
  }
  const distConfig = Object.values(webTemplate.findResources("AWS::CloudFront::Distribution"))[0].Properties.DistributionConfig;
  const apiBehavior = (distConfig.CacheBehaviors as Array<{ PathPattern: string; ResponseHeadersPolicyId?: { Ref?: string } }>)
    .find((b) => b.PathPattern === "/api/*");
  assert.ok(apiBehavior?.ResponseHeadersPolicyId?.Ref?.startsWith("ApiHeaders"));

  // Omitting webPortal omits AppSync Events completely
  const { webDomain: _omitted, ...noWeb } = raw;
  const conciergeOnly = Template.fromStack(new MailboxStack(new App(), "RealtimeConciergeOnlyStack", {
    env: { account: "111111111111", region: "us-east-1" },
    config: parseConfig({ ...noWeb, webPortal: false, emailPull: false, emailConcierge: true, conciergeLocalPart: "ask-9q3w8n" }),
  }));
  conciergeOnly.resourceCountIs("AWS::AppSync::Api", 0);
  conciergeOnly.resourceCountIs("AWS::AppSync::ChannelNamespace", 0);
});

test("GET /api/config returns only boolean flags (no email addresses or AppSync hostnames) while POST /api/realtime/token returns AppSync DNS only when authenticated", async () => {
  const { mockAws } = await import("./fixtures/aws.js");
  const { digest, opaque } = await import("../src/policy.js");
  const { tables } = mockAws();

  const httpDns = "abc123.appsync-api.us-east-1.amazonaws.com";
  const realtimeDns = "abc123.appsync-realtime-api.us-east-1.amazonaws.com";
  const conciergeLocalPart = "ask-9q3w8n";
  Object.assign(process.env, {
    AWS_REGION: "us-east-1",
    STATE_TABLE: "state",
    EPHEMERAL_TABLE: "ephemeral",
    MESSAGES_TABLE: "messages",
    MAC_KEY: "test-key",
    MAIL_DOMAIN: "inbox.example.edu",
    SCHOOL_DOMAINS: '["students.example.edu"]',
    ORIGIN: "https://mailbox.example.edu",
    RP_ID: "mailbox.example.edu",
    VERIFICATION_SENDER: "verify@inbox.example.edu",
    SCHOOL_EMAIL_RECOVERY: "false",
    SCHOOL_EMAIL_OTP: "true",
    PUSH_TABLE: "push",
    CONCIERGE_ADDRESS: `${conciergeLocalPart}@inbox.example.edu`,
    REALTIME_HTTP_DNS: httpDns,
    REALTIME_WS_DNS: realtimeDns,
  });
  const { handler } = await import("../src/student.js");

  const makeEvent = (method: "GET" | "POST", path: string, extra?: { cookies?: string[]; body?: string }) => ({
    version: "2.0" as const,
    routeKey: `${method} ${path}`,
    rawPath: path,
    rawQueryString: "",
    isBase64Encoded: false,
    headers: { origin: "https://mailbox.example.edu", "content-type": "application/json" },
    ...(extra?.cookies ? { cookies: extra.cookies } : {}),
    ...(extra?.body !== undefined ? { body: extra.body } : {}),
    requestContext: {
      accountId: "test", apiId: "test", domainName: "mailbox.example.edu", domainPrefix: "mailbox",
      http: { method, path, protocol: "HTTP/1.1", sourceIp: "127.0.0.1", userAgent: "test" },
      requestId: "req-1", routeKey: `${method} ${path}`, stage: "$default", time: "", timeEpoch: 0,
    },
  });

  // Unauthenticated GET /api/config must return ONLY booleans
  const configRes = await handler(makeEvent("GET", "/api/config"));
  assert.equal(configRes.statusCode, 200);
  const rawBody = configRes.body ?? "";
  assert.doesNotMatch(rawBody, /@|ask-9q3w8n|appsync-api|appsync-realtime-api|amazonaws\.com/i);
  const parsed = JSON.parse(rawBody) as Record<string, unknown>;
  for (const [key, value] of Object.entries(parsed)) {
    assert.equal(typeof value, "boolean", `GET /api/config key "${key}" must be boolean`);
  }
  assert.deepEqual(parsed, {
    emailRecovery: false,
    schoolEmailOtp: true,
    captchaProtection: false,
    webPush: true,
    realtimeEnabled: true,
  });

  // Unauthenticated POST /api/realtime/token must fail with 401 and leak no hostnames
  const unauthTokenRes = await handler(makeEvent("POST", "/api/realtime/token", { body: "{}" }));
  assert.equal(unauthTokenRes.statusCode, 401);
  assert.doesNotMatch(unauthTokenRes.body ?? "", /appsync-api|appsync-realtime-api|amazonaws\.com/i);

  // Authenticated POST /api/realtime/token returns httpDns, realtimeDns, channel, token, expiresAt
  const sessionToken = opaque();
  const nowSec = Math.floor(Date.now() / 1000);
  tables.set(`ephemeral/SESSION#${digest(sessionToken)}`, {
    pk: `SESSION#${digest(sessionToken)}`, id: "acct-rt-1", epoch: 1, verifiedAt: nowSec, expiresAt: nowSec + 3600,
  });
  tables.set("state/ACCOUNT#acct-rt-1", {
    pk: "ACCOUNT#acct-rt-1", id: "acct-rt-1", alias: "amber-river@inbox.example.edu", status: "active", epoch: 1,
  });
  const authTokenRes = await handler(makeEvent("POST", "/api/realtime/token", {
    cookies: [`__Host-mailbox=${sessionToken}`],
    body: "{}",
  }));
  assert.equal(authTokenRes.statusCode, 200);
  const tokenBody = JSON.parse(authTokenRes.body ?? "{}") as Record<string, unknown>;
  assert.equal(tokenBody.httpDns, httpDns);
  assert.equal(tokenBody.realtimeDns, realtimeDns);
  assert.equal(tokenBody.channel, "/inbox/acct-rt-1");
  assert.equal(typeof tokenBody.token, "string");
  assert.equal(typeof tokenBody.expiresAt, "number");
});
