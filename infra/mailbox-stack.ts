import {
  ArnFormat, CfnOutput, Duration, Fn, RemovalPolicy, Stack,
  aws_apigatewayv2 as api, aws_apigatewayv2_authorizers as auth,
  aws_apigatewayv2_integrations as integrations, aws_appsync as appsync,
  aws_bedrock as bedrock, aws_certificatemanager as acm,
  aws_cloudfront as edge, aws_cloudfront_origins as origins, aws_cloudwatch as watch,
  aws_dynamodb as dynamodb, aws_events as events, aws_events_targets as targets,
  aws_iam as iam, aws_kms as kms, aws_lambda as lambda, aws_logs as logs,
  aws_lambda_event_sources as sources,
  aws_route53 as dns, aws_route53_targets as dnsTargets,
  aws_s3 as s3, aws_s3_deployment as deployment, aws_ses as ses,
  aws_secretsmanager as secrets, aws_sns as sns, aws_sqs as sqs,
} from "aws-cdk-lib";
import type { StackProps } from "aws-cdk-lib";
import type { Construct } from "constructs";
import { isDnsName, parseSenders, parseSystems } from "../src/policy.js";
import type { Sender, System } from "../src/policy.js";
import {
  bedrockResourceArnsForModels,
  defaultConciergeModelMode,
  isBedrockModelId,
  isConciergeModelMode,
  isGuardrailId,
  isGuardrailVersion,
  isServiceLocalPart,
  offTopicRefusalMessage,
  parseConciergeLimits,
  resolveConciergeModels,
  type ConciergeLimits,
  type ConciergeModelMode,
} from "../src/concierge-policy.js";
import { edgeOriginHeader } from "../src/edge-origin.js";
import { captchaPagePath, mailboxWebAcl } from "./web-protection.js";

export type StudentInterfaces = {
  webPortal: boolean;
  emailPull: boolean;
  emailConcierge: boolean;
};

export function enabledInterfaces(c: StudentInterfaces): string {
  return [
    ...(c.webPortal ? ["web"] : []),
    ...(c.emailPull ? ["pull"] : []),
    ...(c.emailConcierge ? ["concierge"] : []),
  ].join(",");
}

export type MailboxConfig = {
  zoneId: string;
  zoneName: string;
  webPortal: boolean;
  webDomain?: string;
  mailDomain: string;
  schoolDomains: string[];
  systems: System[];
  senders: Sender[];
  activeReceiptRuleSet?: string;
  afterReceiptRule?: string;
  schoolEmailRecovery: boolean;
  schoolEmailOtp: boolean;
  captchaProtection: boolean;
  manageSenderDmarc: boolean;
  webPush: boolean;
  realtimeEvents: boolean;
  emailPull: boolean;
  emailConcierge: boolean;
  pullLocalPart?: string;
  conciergeLocalPart?: string;
  conciergeModelMode: ConciergeModelMode;
  conciergeModelId: string;
  conciergeFallbackModelId?: string;
  conciergeGuardrail: boolean;
  conciergeGuardrailId?: string;
  conciergeGuardrailVersion?: string;
  conciergeLimits: ConciergeLimits;
};

export function parseConfig(
  value: unknown,
  interfaceOverrides?: Partial<StudentInterfaces>,
  modelModeOverride?: unknown,
): MailboxConfig {
  if (!value || typeof value !== "object") throw new Error("Expected mailbox configuration object");
  const c = value as Partial<MailboxConfig> & { deploymentMode?: unknown };
  if (c.deploymentMode !== undefined) {
    throw new Error("deploymentMode is no longer supported; set webPortal, emailPull, and emailConcierge independently");
  }
  if (modelModeOverride !== undefined && !isConciergeModelMode(modelModeOverride)) {
    throw new Error("Invalid concierge model mode; expected 'nova2', 'ergo', or 'nova2-ergo-fallback'");
  }
  if (c.conciergeModelMode !== undefined && !isConciergeModelMode(c.conciergeModelMode)) {
    throw new Error("Invalid conciergeModelMode; expected 'nova2', 'ergo', or 'nova2-ergo-fallback'");
  }
  const webPortal = interfaceOverrides?.webPortal ?? c.webPortal;
  const emailPull = interfaceOverrides?.emailPull ?? c.emailPull;
  const emailConcierge = interfaceOverrides?.emailConcierge ?? c.emailConcierge;
  if (typeof webPortal !== "boolean" || typeof emailPull !== "boolean" || typeof emailConcierge !== "boolean") {
    throw new Error("webPortal, emailPull, and emailConcierge must each be explicitly set to true or false");
  }
  if (!webPortal && !emailPull && !emailConcierge) {
    throw new Error("At least one student interface must be enabled (webPortal, emailPull, or emailConcierge)");
  }
  if (emailPull && !isServiceLocalPart(c.pullLocalPart)) {
    throw new Error("pullLocalPart is required when email pull is enabled and must be a non-guessable local part (6-32 chars)");
  }
  if (emailConcierge && !isServiceLocalPart(c.conciergeLocalPart)) {
    throw new Error("conciergeLocalPart is required when emailConcierge is enabled and must be a non-guessable local part (6-32 chars)");
  }
  if (emailPull && emailConcierge && c.conciergeLocalPart === c.pullLocalPart) {
    throw new Error("The AI concierge address must differ from the email pull address");
  }

  const validWebDomain = webPortal
    ? (isDnsName(c.webDomain) && typeof c.zoneName === "string" && c.webDomain.endsWith(`.${c.zoneName}`) && c.webDomain !== c.mailDomain)
    : (c.webDomain === undefined || (isDnsName(c.webDomain) && typeof c.zoneName === "string" && c.webDomain.endsWith(`.${c.zoneName}`) && c.webDomain !== c.mailDomain));

  if (typeof c.zoneId !== "string" || !/^Z[A-Z0-9]+$/.test(c.zoneId) ||
      !isDnsName(c.zoneName) || !validWebDomain || !isDnsName(c.mailDomain) ||
      !c.mailDomain.endsWith(`.${c.zoneName}`) ||
      !Array.isArray(c.schoolDomains) || c.schoolDomains.length === 0 || !c.schoolDomains.every(isDnsName) ||
      c.schoolDomains.includes(c.mailDomain) ||
      [c.activeReceiptRuleSet, c.afterReceiptRule].some((name) => name !== undefined && !/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}$/.test(name)) ||
      (c.afterReceiptRule && !c.activeReceiptRuleSet) ||
      (c.schoolEmailRecovery !== undefined && typeof c.schoolEmailRecovery !== "boolean") ||
      (c.schoolEmailOtp !== undefined && typeof c.schoolEmailOtp !== "boolean") ||
      (c.captchaProtection !== undefined && typeof c.captchaProtection !== "boolean") ||
      (c.webPush !== undefined && typeof c.webPush !== "boolean") ||
      (c.realtimeEvents !== undefined && typeof c.realtimeEvents !== "boolean") ||
      (c.manageSenderDmarc !== undefined && typeof c.manageSenderDmarc !== "boolean") ||
      (c.pullLocalPart !== undefined && !isServiceLocalPart(c.pullLocalPart)) ||
      (c.conciergeLocalPart !== undefined && !isServiceLocalPart(c.conciergeLocalPart)) ||
      (c.conciergeModelId !== undefined && !isBedrockModelId(c.conciergeModelId)) ||
      (c.conciergeFallbackModelId !== undefined && !isBedrockModelId(c.conciergeFallbackModelId)) ||
      (c.conciergeGuardrail !== undefined && typeof c.conciergeGuardrail !== "boolean") ||
      ((c.conciergeGuardrailId !== undefined) !== (c.conciergeGuardrailVersion !== undefined)) ||
      (c.conciergeGuardrailId !== undefined && !isGuardrailId(c.conciergeGuardrailId)) ||
      (c.conciergeGuardrailVersion !== undefined && !isGuardrailVersion(c.conciergeGuardrailVersion))) {
    throw new Error("Invalid mailbox domains, hosted zone, SES rule set or feature setting");
  }
  const senders = parseSenders(c.senders);
  const systems = parseSystems(c.systems, senders);
  const conciergeLimits = parseConciergeLimits(c.conciergeLimits);
  const conciergeModelMode: ConciergeModelMode = modelModeOverride
    ?? c.conciergeModelMode
    ?? defaultConciergeModelMode;
  const resolvedModels = modelModeOverride !== undefined
    ? resolveConciergeModels(conciergeModelMode)
    : resolveConciergeModels(conciergeModelMode, c.conciergeModelId, c.conciergeFallbackModelId);
  return {
    ...c, senders, systems,
    webPortal,
    emailPull,
    emailConcierge,
    schoolEmailRecovery: webPortal ? (c.schoolEmailRecovery ?? false) : false,
    schoolEmailOtp: webPortal ? (c.schoolEmailOtp ?? false) : false,
    captchaProtection: webPortal ? (c.captchaProtection ?? false) : false,
    manageSenderDmarc: c.manageSenderDmarc ?? false,
    webPush: webPortal ? (c.webPush ?? false) : false,
    realtimeEvents: webPortal ? (c.realtimeEvents ?? true) : false,
    ...(emailPull && c.pullLocalPart ? { pullLocalPart: c.pullLocalPart } : { pullLocalPart: undefined }),
    ...(emailConcierge && c.conciergeLocalPart ? { conciergeLocalPart: c.conciergeLocalPart } : { conciergeLocalPart: undefined }),
    conciergeModelMode,
    conciergeModelId: resolvedModels.primaryModelId,
    ...(resolvedModels.fallbackModelId ? { conciergeFallbackModelId: resolvedModels.fallbackModelId } : { conciergeFallbackModelId: undefined }),
    conciergeGuardrail: emailConcierge ? (c.conciergeGuardrail ?? true) : false,
    ...(c.conciergeGuardrailId && c.conciergeGuardrailVersion
      ? { conciergeGuardrailId: c.conciergeGuardrailId, conciergeGuardrailVersion: c.conciergeGuardrailVersion }
      : { conciergeGuardrailId: undefined, conciergeGuardrailVersion: undefined }),
    conciergeLimits,
  } as MailboxConfig;
}

export class MailboxStack extends Stack {
  constructor(scope: Construct, id: string, props: StackProps & { config: MailboxConfig; stageEdgeOrigin?: boolean }) {
    super(scope, id, props);
    const c = props.config;
    const origin = c.webPortal && c.webDomain ? `https://${c.webDomain}` : "";
    const edgeProofSecret = c.webPortal && c.captchaProtection ? new secrets.Secret(this, "StudentEdgeProof", {
      generateSecretString: { passwordLength: 48, excludePunctuation: true },
    }) : undefined;
    const edgeProofHeader = edgeProofSecret?.secretValue.unsafeUnwrap();
    const verificationSender = `verify@${c.mailDomain}`;
    const zone = dns.HostedZone.fromHostedZoneAttributes(this, "Zone", {
      zoneName: c.zoneName, hostedZoneId: c.zoneId,
    });
    if (c.manageSenderDmarc) {
      new dns.TxtRecord(this, "SenderDmarc", {
        zone, recordName: `_dmarc.${c.mailDomain}.`, ttl: Duration.minutes(5),
        values: ["v=DMARC1; p=quarantine"],
      });
    }

    const durable = new dynamodb.Table(this, "Accounts", {
      partitionKey: { name: "pk", type: dynamodb.AttributeType.STRING },
      billingMode: dynamodb.BillingMode.PAY_PER_REQUEST,
      encryption: dynamodb.TableEncryption.AWS_MANAGED,
      deletionProtection: true,
      removalPolicy: RemovalPolicy.RETAIN,
      pointInTimeRecoverySpecification: { pointInTimeRecoveryEnabled: true },
    });
    const ephemeral = new dynamodb.Table(this, "EphemeralAuth", {
      partitionKey: { name: "pk", type: dynamodb.AttributeType.STRING },
      billingMode: dynamodb.BillingMode.PAY_PER_REQUEST,
      encryption: dynamodb.TableEncryption.AWS_MANAGED,
      timeToLiveAttribute: "expiresAt",
      removalPolicy: RemovalPolicy.DESTROY,
    });
    const messages = new dynamodb.Table(this, "ShortLivedMessages", {
      partitionKey: { name: "pk", type: dynamodb.AttributeType.STRING },
      sortKey: { name: "sk", type: dynamodb.AttributeType.STRING },
      billingMode: dynamodb.BillingMode.PAY_PER_REQUEST,
      encryption: dynamodb.TableEncryption.AWS_MANAGED,
      timeToLiveAttribute: "expiresAt",
      removalPolicy: RemovalPolicy.DESTROY,
    });
    const subscriptions = c.webPush ? new dynamodb.Table(this, "PushSubscriptions", {
      partitionKey: { name: "pk", type: dynamodb.AttributeType.STRING },
      billingMode: dynamodb.BillingMode.PAY_PER_REQUEST, encryption: dynamodb.TableEncryption.AWS_MANAGED,
      timeToLiveAttribute: "expiresAt", removalPolicy: RemovalPolicy.DESTROY,
    }) : undefined;
    const vapid = c.webPush ? new secrets.Secret(this, "WebPushVapidSeed", {
      generateSecretString: { passwordLength: 64, excludePunctuation: true },
    }) : undefined;
    const pushQueue = c.webPush ? new sqs.Queue(this, "WebPushQueue", {
      encryption: sqs.QueueEncryption.SQS_MANAGED, enforceSSL: true,
      visibilityTimeout: Duration.seconds(90), retentionPeriod: Duration.minutes(15),
    }) : undefined;
    const pushEnv = subscriptions && vapid ? {
      PUSH_TABLE: subscriptions.tableName, PUSH_VAPID_SECRET: vapid.secretArn,
    } : undefined;
    const mac = new kms.Key(this, "AllowlistMac", {
      keySpec: kms.KeySpec.HMAC_256, keyUsage: kms.KeyUsage.GENERATE_VERIFY_MAC,
      removalPolicy: RemovalPolicy.RETAIN,
    });
    const raw = new s3.Bucket(this, "RawStaging", {
      blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL, enforceSSL: true,
      encryption: s3.BucketEncryption.S3_MANAGED, versioned: false,
      lifecycleRules: [{ prefix: "mail/", expiration: Duration.days(1) }],
      removalPolicy: RemovalPolicy.DESTROY, autoDeleteObjects: true,
    });
    const identity = new ses.CfnEmailIdentity(this, "MailIdentity", { emailIdentity: c.mailDomain });
    const dkim = [
      [identity.attrDkimDnsTokenName1, identity.attrDkimDnsTokenValue1],
      [identity.attrDkimDnsTokenName2, identity.attrDkimDnsTokenValue2],
      [identity.attrDkimDnsTokenName3, identity.attrDkimDnsTokenValue3],
    ];
    dkim.forEach(([recordName, domainName], index) => {
      new dns.CfnRecordSet(this, `Dkim${index + 1}`, {
        hostedZoneId: zone.hostedZoneId, name: recordName, type: "CNAME", ttl: "300", resourceRecords: [domainName],
      });
    });
    new dns.MxRecord(this, "MailboxMx", {
      zone, recordName: c.mailDomain,
      values: [{ priority: 10, hostName: "inbound-smtp.us-east-1.amazonaws.com" }],
    });

    function grantKeys(fn: lambda.Function, table: dynamodb.Table, actions: string[], keys: string[]) {
      fn.addToRolePolicy(new iam.PolicyStatement({
        actions: actions.map((action) => `dynamodb:${action}`), resources: [table.tableArn],
        conditions: {
          "ForAllValues:StringLike": { "dynamodb:LeadingKeys": keys },
          Null: { "dynamodb:LeadingKeys": "false" },
        },
      }));
    }

    const run = (name: string, asset: string, handler: string, environment: Record<string, string>, timeout = 15, memorySize = 256) =>
      new lambda.Function(this, name, {
        runtime: lambda.Runtime.NODEJS_22_X,
        handler: `index.${handler}`,
        code: lambda.Code.fromAsset(`dist/${asset}`),
        environment,
        timeout: Duration.seconds(timeout),
        memorySize,
        logGroup: new logs.LogGroup(this, `${name}Logs`, { retention: logs.RetentionDays.ONE_WEEK }),
      });
    const sendingConfigSet = new ses.ConfigurationSet(this, "SendingConfigurationSet", {
      suppressionReasons: ses.SuppressionReasons.BOUNCES_AND_COMPLAINTS,
    });
    const feedbackTopic = new sns.Topic(this, "SendingFeedbackTopic", {
      enforceSSL: true,
    });
    sendingConfigSet.addEventDestination("BounceComplaintFeedback", {
      destination: ses.EventDestination.snsTopic(feedbackTopic),
      events: [ses.EmailSendingEvent.BOUNCE, ses.EmailSendingEvent.COMPLAINT],
    });
    const sendingConfigSetArn = this.formatArn({
      service: "ses",
      resource: "configuration-set",
      resourceName: sendingConfigSet.configurationSetName,
    });

    const allowlistEnv = {
      STATE_TABLE: durable.tableName, MAC_KEY: mac.keyArn,
      MAIL_DOMAIN: c.mailDomain, SCHOOL_DOMAINS: JSON.stringify(c.schoolDomains),
      SYSTEMS: JSON.stringify(c.systems),
    };
    const conciergeAddress = c.emailConcierge && c.conciergeLocalPart ? `${c.conciergeLocalPart}@${c.mailDomain}` : undefined;
    const pullAddress = c.emailPull && c.pullLocalPart
      ? `${c.pullLocalPart}@${c.mailDomain}` : undefined;
    const verificationEnv = {
      EPHEMERAL_TABLE: ephemeral.tableName,
      ORIGIN: origin,
      VERIFICATION_SENDER: verificationSender,
      SES_CONFIGURATION_SET: sendingConfigSet.configurationSetName,
    };
    const adminVerificationEnv = {
      ...verificationEnv,
      ...(conciergeAddress ? { CONCIERGE_ADDRESS: conciergeAddress } : {}),
      ...(pullAddress ? { PULL_ADDRESS: pullAddress } : {}),
    };
    const feedback = run("FeedbackProcessor", "ses-feedback", "processFeedback", allowlistEnv, 15);
    grantKeys(feedback, durable, ["GetItem"], ["WL#*"]);
    grantKeys(feedback, durable, ["UpdateItem"], ["ACCOUNT#*"]);
    mac.grant(feedback, "kms:GenerateMac");
    feedback.addEventSource(new sources.SnsEventSource(feedbackTopic));
    new watch.Alarm(this, "FeedbackProcessorErrors", {
      metric: feedback.metricErrors({ period: Duration.minutes(5) }), threshold: 1, evaluationPeriods: 1,
    });
    const admin = run("AdminImport", "admin", "handler", { ...allowlistEnv, ...adminVerificationEnv }, 29);
    grantKeys(admin, durable, ["GetItem"], ["WL#*", "ACCOUNT#*"]);
    grantKeys(admin, durable, ["PutItem", "UpdateItem"], ["WL#*", "ACCOUNT#*", "ALIAS#*"]);
    grantKeys(admin, durable, ["ConditionCheckItem"], ["ACCOUNT#*"]);
    mac.grant(admin, "kms:GenerateMac");
    const exporter = run("AllowlistExport", "export-allowlist", "handler", allowlistEnv, 29);
    grantKeys(exporter, durable, ["GetItem"], ["WL#*", "ACCOUNT#*"]);
    mac.grant(exporter, "kms:GenerateMac");

    let realtimeApi: appsync.EventApi | undefined;
    if (c.webPortal && c.webDomain && c.realtimeEvents) {
      const realtimeAuth = run("RealtimeAuthorizer", "realtime-auth", "authorize", {
        STATE_TABLE: durable.tableName,
        EPHEMERAL_TABLE: ephemeral.tableName,
      }, 10);
      grantKeys(realtimeAuth, ephemeral, ["GetItem"], ["RT#*"]);
      grantKeys(realtimeAuth, durable, ["GetItem"], ["ACCOUNT#*"]);

      realtimeApi = new appsync.EventApi(this, "InboxRealtime", {
        apiName: `${this.stackName}-InboxRealtime`,
        authorizationConfig: {
          authProviders: [
            { authorizationType: appsync.AppSyncAuthorizationType.IAM },
            {
              authorizationType: appsync.AppSyncAuthorizationType.LAMBDA,
              lambdaAuthorizerConfig: {
                handler: realtimeAuth,
                resultsCacheTtl: Duration.seconds(60),
                validationRegex: "^[A-Za-z0-9_-]{32,128}$",
              },
            },
          ],
          connectionAuthModeTypes: [appsync.AppSyncAuthorizationType.LAMBDA],
          defaultPublishAuthModeTypes: [appsync.AppSyncAuthorizationType.IAM],
          defaultSubscribeAuthModeTypes: [appsync.AppSyncAuthorizationType.LAMBDA],
        },
      });
      realtimeApi.addChannelNamespace("inbox", {
        code: appsync.Code.fromInline([
          "import { util } from '@aws-appsync/utils';",
          "export function onSubscribe(ctx) {",
          "  const accountId = ctx.identity?.handlerContext?.accountId;",
          "  if (!accountId || ctx.info.channel.path !== `/inbox/${accountId}`) {",
          "    util.unauthorized();",
          "  }",
          "}",
        ].join("\n")),
        authorizationConfig: {
          publishAuthModeTypes: [appsync.AppSyncAuthorizationType.IAM],
          subscribeAuthModeTypes: [appsync.AppSyncAuthorizationType.LAMBDA],
        },
      });
    }

    let student: lambda.Function | undefined;
    if (c.webPortal && c.webDomain) {
      student = run("StudentApi", "student", "handler", {
        ...allowlistEnv, ...verificationEnv, MESSAGES_TABLE: messages.tableName, RP_ID: c.webDomain,
        ...pushEnv,
        SCHOOL_EMAIL_RECOVERY: String(c.schoolEmailRecovery),
        SCHOOL_EMAIL_OTP: String(c.schoolEmailOtp),
        ...(realtimeApi ? { REALTIME_HTTP_DNS: realtimeApi.httpDns, REALTIME_WS_DNS: realtimeApi.realtimeDns } : {}),
        ...(edgeProofSecret && !props.stageEdgeOrigin ? { EDGE_ORIGIN_PROOF_SECRET: edgeProofSecret.secretArn } : {}),
      });
      if (edgeProofSecret && !props.stageEdgeOrigin) edgeProofSecret.grantRead(student);
      grantKeys(student, durable, ["GetItem"], ["WL#*", "ACCOUNT#*", "CRED#*", "REC#*"]);
      grantKeys(student, durable, ["PutItem", "DeleteItem"], ["CRED#*", "REC#*"]);
      grantKeys(student, durable, ["UpdateItem", "ConditionCheckItem"], ["ACCOUNT#*", "CRED#*"]);
      if (subscriptions && vapid && pushQueue && pushEnv) {
        grantKeys(student, subscriptions, ["GetItem"], ["DEVICES#*"]);
        grantKeys(student, subscriptions, ["PutItem"], ["DEVICES#*", "ENDPOINT#*"]);
        grantKeys(student, subscriptions, ["DeleteItem"], ["ENDPOINT#*"]);
        grantKeys(student, subscriptions, ["UpdateItem"], ["REGISTRATION#*"]);
        vapid.grantRead(student);
        const notifier = run("PushNotifier", "push-worker", "handler", { ...pushEnv, ORIGIN: origin, STATE_TABLE: durable.tableName });
        grantKeys(notifier, durable, ["GetItem"], ["ACCOUNT#*"]);
        grantKeys(notifier, subscriptions, ["GetItem", "PutItem"], ["DEVICES#*"]);
        grantKeys(notifier, subscriptions, ["DeleteItem"], ["ENDPOINT#*"]);
        vapid.grantRead(notifier);
        notifier.addEventSource(new sources.SqsEventSource(pushQueue, { batchSize: 1, maxConcurrency: 5 }));
      }
      grantKeys(student, ephemeral, ["GetItem", "PutItem", "DeleteItem", "ConditionCheckItem"], ["RATE#*", "VERIFY#*", "AUTH#*", "SESSION#*", "OTP#*", "RT#*"]);
      grantKeys(student, ephemeral, ["UpdateItem"], ["RATE#OTP#*", "RATE#ALIAS_TRY#*", "RATE#RT#*", "OTP#*", "VERIFY#*"]);
      messages.grant(student, "dynamodb:Query");
      mac.grant(student, "kms:GenerateMac");
    }
    grantKeys(admin, ephemeral, ["PutItem"], ["RATE#*", "VERIFY#*"]);
    grantKeys(admin, ephemeral, ["GetItem"], ["RATE#INVITED#*"]);
    const schoolRecipientConditions = {
      "ForAllValues:StringLike": { "ses:Recipients": c.schoolDomains.map((domain) => `*@${domain}`) },
      Null: { "ses:Recipients": "false" },
    };
    for (const fn of student ? [admin, student] : [admin]) {
      fn.addToRolePolicy(new iam.PolicyStatement({
        actions: ["ses:SendEmail"],
        resources: [
          this.formatArn({ service: "ses", resource: "identity", resourceName: c.mailDomain }),
          sendingConfigSetArn,
        ],
        conditions: {
          StringEquals: { "ses:FromAddress": verificationSender },
          ...schoolRecipientConditions,
        },
      }));
    }

    const inboundEnv = {
      STATE_TABLE: durable.tableName, MAIL_DOMAIN: c.mailDomain, APPROVED_SENDERS: JSON.stringify(c.senders),
    };
    const admit = run("MailAdmission", "inbound", "admit", inboundEnv, 10);
    const process = run("MailProcessor", "inbound", "processMail", {
      ...inboundEnv, RAW_BUCKET: raw.bucketName, MESSAGES_TABLE: messages.tableName,
      ...(c.emailPull && !c.webPortal && !c.emailConcierge ? { PULL_VERIFICATION_ONLY: "true" } : {}),
      ...(pushQueue ? { PUSH_QUEUE_URL: pushQueue.queueUrl } : {}),
      ...(realtimeApi ? { REALTIME_HTTP_DNS: realtimeApi.httpDns } : {}),
    });
    pushQueue?.grantSendMessages(process);
    if (realtimeApi) {
      realtimeApi.grant(process, appsync.AppSyncEventResource.ofChannelNamespace("inbox"), "appsync:EventPublish");
    }
    for (const fn of [admit, process]) grantKeys(fn, durable, ["GetItem"], ["ACCOUNT#*", "ALIAS#*"]);
    grantKeys(process, durable, ["ConditionCheckItem"], ["ACCOUNT#*"]);
    messages.grant(process, "dynamodb:PutItem");
    raw.grantRead(process, "mail/*");
    raw.grantDelete(process, "mail/*");
    new lambda.EventInvokeConfig(this, "ProcessorRetry", {
      function: process, maxEventAge: Duration.minutes(2), retryAttempts: 1,
    });
    const cleanup = run("Cleanup", "cleanup", "handler", {
      RAW_BUCKET: raw.bucketName, MESSAGES_TABLE: messages.tableName,
    }, 60);
    cleanup.addToRolePolicy(new iam.PolicyStatement({
      actions: ["s3:ListBucket"], resources: [raw.bucketArn],
      conditions: { StringEquals: { "s3:prefix": "mail/" } },
    }));
    raw.grantDelete(cleanup, "mail/*");
    messages.grant(cleanup, "dynamodb:Scan", "dynamodb:DeleteItem");
    new events.Rule(this, "CleanupSchedule", {
      schedule: events.Schedule.rate(Duration.minutes(5)),
      targets: [new targets.LambdaFunction(cleanup, { maxEventAge: Duration.minutes(5), retryAttempts: 0 })],
    });
    for (const fn of [process, cleanup]) {
      new watch.Alarm(this, `${fn.node.id}Errors`, {
        metric: fn.metricErrors({ period: Duration.minutes(5) }), threshold: 1, evaluationPeriods: 1,
      });
    }

    const rulesName = c.activeReceiptRuleSet ?? "student-mailbox";
    const ruleName = "student-mailbox-inbound";
    const ownedRuleSet = c.activeReceiptRuleSet ? undefined :
      new ses.CfnReceiptRuleSet(this, "ReceiptRuleSet", { ruleSetName: rulesName });
    const ruleArn = this.formatArn({
      service: "ses", resource: "receipt-rule-set", resourceName: `${rulesName}:receipt-rule/${ruleName}`,
      arnFormat: ArnFormat.SLASH_RESOURCE_NAME,
    });
    const permissions = [admit, process].map((fn) => new lambda.CfnPermission(this, `${fn.node.id}SesInvoke`, {
      action: "lambda:InvokeFunction", functionName: fn.functionArn, principal: "ses.amazonaws.com",
      sourceAccount: this.account, sourceArn: ruleArn,
    }));
    raw.addToResourcePolicy(new iam.PolicyStatement({
      principals: [new iam.ServicePrincipal("ses.amazonaws.com")],
      actions: ["s3:PutObject"],
      resources: [raw.arnForObjects("mail/*")],
      conditions: { StringEquals: { "AWS:SourceAccount": this.account, "AWS:SourceArn": ruleArn } },
    }));
    const rule = new ses.CfnReceiptRule(this, "ReceiptRule", {
      ruleSetName: rulesName, after: c.afterReceiptRule, rule: {
        name: ruleName, enabled: true, recipients: [c.mailDomain], scanEnabled: true, tlsPolicy: "Require",
        actions: [
          { lambdaAction: { functionArn: admit.functionArn, invocationType: "RequestResponse" } },
          { s3Action: { bucketName: raw.bucketName, objectKeyPrefix: "mail/" } },
          { lambdaAction: { functionArn: process.functionArn, invocationType: "Event" } },
        ],
      },
    });
    if (ownedRuleSet) rule.addResourceDependency(ownedRuleSet);
    for (const permission of permissions) rule.addResourceDependency(permission);
    if (raw.policy) rule.node.addDependency(raw.policy);

    const pullRuleName = "student-mailbox-pull";
    let pullRule: ses.CfnReceiptRule | undefined;
    if (pullAddress) {
      const pull = run("EmailPull", "email-pull", "handler", {
        ...allowlistEnv,
        PULL_ADDRESS: pullAddress,
        EPHEMERAL_TABLE: ephemeral.tableName,
        MESSAGES_TABLE: messages.tableName,
        SES_CONFIGURATION_SET: sendingConfigSet.configurationSetName,
      });
      grantKeys(pull, durable, ["GetItem"], ["WL#*", "ACCOUNT#*"]);
      grantKeys(pull, durable, ["ConditionCheckItem"], ["WL#*", "ACCOUNT#*"]);
      grantKeys(pull, durable, ["UpdateItem"], ["ACCOUNT#*"]);
      grantKeys(pull, ephemeral, ["PutItem"], ["RATE#PULL#*", "PULL#*"]);
      grantKeys(pull, ephemeral, ["UpdateItem"], ["RATE#PULL#MIN#*"]);
      messages.grant(pull, "dynamodb:Query");
      mac.grant(pull, "kms:GenerateMac");
      pull.addToRolePolicy(new iam.PolicyStatement({
        actions: ["ses:SendEmail"],
        resources: [
          this.formatArn({ service: "ses", resource: "identity", resourceName: c.mailDomain }),
          sendingConfigSetArn,
        ],
        conditions: {
          StringEquals: { "ses:FromAddress": pullAddress },
          ...schoolRecipientConditions,
        },
      }));
      const permission = new lambda.CfnPermission(this, "EmailPullSesInvoke", {
        action: "lambda:InvokeFunction", functionName: pull.functionArn, principal: "ses.amazonaws.com",
        sourceAccount: this.account,
        sourceArn: this.formatArn({
          service: "ses", resource: "receipt-rule-set", resourceName: `${rulesName}:receipt-rule/${pullRuleName}`,
          arnFormat: ArnFormat.SLASH_RESOURCE_NAME,
        }),
      });
      pullRule = new ses.CfnReceiptRule(this, "PullReceiptRule", {
        ruleSetName: rulesName, after: ruleName, rule: {
          name: pullRuleName, enabled: true, recipients: [pullAddress], scanEnabled: true, tlsPolicy: "Require",
          actions: [{ lambdaAction: { functionArn: pull.functionArn, invocationType: "RequestResponse" } }],
        },
      });
      pullRule.addResourceDependency(rule);
      pullRule.addResourceDependency(permission);
      new CfnOutput(this, "PullAddress", { value: pullAddress });
    }

    if (conciergeAddress) {
      let guardrailId = c.conciergeGuardrailId;
      let guardrailVersion = c.conciergeGuardrailVersion;
      let guardrailArn = guardrailId
        ? this.formatArn({ service: "bedrock", resource: "guardrail", resourceName: guardrailId })
        : undefined;

      if (c.conciergeGuardrail && !guardrailId) {
        const guardrail = new bedrock.CfnGuardrail(this, "ConciergeGuardrail", {
          name: `${this.stackName}-ConciergeGuardrail`.slice(0, 50),
          description: "Zero-PII Alias Inbox concierge anti-abuse, prompt-attack, and denied-topic guardrail",
          blockedInputMessaging: offTopicRefusalMessage,
          blockedOutputsMessaging: offTopicRefusalMessage,
          contentPolicyConfig: {
            filtersConfig: [
              { type: "PROMPT_ATTACK", inputStrength: "HIGH", outputStrength: "NONE" },
              { type: "HATE", inputStrength: "HIGH", outputStrength: "HIGH" },
              { type: "INSULTS", inputStrength: "HIGH", outputStrength: "HIGH" },
              { type: "SEXUAL", inputStrength: "HIGH", outputStrength: "HIGH" },
              { type: "VIOLENCE", inputStrength: "HIGH", outputStrength: "HIGH" },
              { type: "MISCONDUCT", inputStrength: "HIGH", outputStrength: "HIGH" },
            ],
          },
          topicPolicyConfig: {
            topicsConfig: [
              {
                name: "HomeworkAndCodingAssistance",
                type: "DENY",
                definition: "Requests to write, debug, explain, or solve programming code, homework, assignments, essays, exams, math problems, or technical tutorials unrelated to Alias Inbox.",
                examples: [
                  "Write a Python script to sort a list of numbers.",
                  "Debug this JavaScript function for my assignment.",
                  "Help me write a 500-word essay for class.",
                  "Solve this calculus homework problem step by step.",
                ],
              },
              {
                name: "GeneralChatAndTranslation",
                type: "DENY",
                definition: "General-purpose chat, trivia, creative writing, jokes, role-play, personal advice, or translating and summarizing unrelated documents outside Alias Inbox.",
                examples: [
                  "Translate this news article into Chinese.",
                  "Write a short poem about cloud computing.",
                  "Pretend you are a pirate and answer my questions.",
                  "Tell me a joke and explain the history of Rome.",
                ],
              },
            ],
          },
        });
        const version = new bedrock.CfnGuardrailVersion(this, "ConciergeGuardrailVersion", {
          guardrailIdentifier: guardrail.attrGuardrailId,
          description: "Pinned immutable version for Zero-PII Alias Inbox concierge",
        });
        guardrailId = guardrail.attrGuardrailId;
        guardrailVersion = version.attrVersion;
        guardrailArn = guardrail.attrGuardrailArn;
      }

      const conciergeAdmit = run("ConciergeAdmission", "concierge-admit", "admit", {
        MAIL_DOMAIN: c.mailDomain,
        SCHOOL_DOMAINS: JSON.stringify(c.schoolDomains),
        CONCIERGE_ADDRESS: conciergeAddress,
      }, 10);
      const conciergeProcess = run("ConciergeProcessor", "concierge", "processConcierge", {
        ...allowlistEnv,
        EPHEMERAL_TABLE: ephemeral.tableName,
        MESSAGES_TABLE: messages.tableName,
        RAW_BUCKET: raw.bucketName,
        ORIGIN: origin,
        CONCIERGE_ADDRESS: conciergeAddress,
        SES_CONFIGURATION_SET: sendingConfigSet.configurationSetName,
        CONCIERGE_MODEL_ID: c.conciergeModelId,
        ...(c.conciergeFallbackModelId ? { CONCIERGE_FALLBACK_MODEL_ID: c.conciergeFallbackModelId } : {}),
        ...(guardrailId && guardrailVersion ? {
          CONCIERGE_GUARDRAIL_ID: guardrailId,
          CONCIERGE_GUARDRAIL_VERSION: guardrailVersion,
        } : {}),
        CONCIERGE_LIMITS: JSON.stringify(c.conciergeLimits),
      }, 30, 512);
      grantKeys(conciergeProcess, durable, ["GetItem"], ["WL#*", "ACCOUNT#*"]);
      grantKeys(conciergeProcess, durable, ["UpdateItem"], ["ACCOUNT#*"]);
      grantKeys(conciergeProcess, ephemeral, ["GetItem", "PutItem", "UpdateItem"], ["RATE#CONCIERGE#*"]);
      messages.grant(conciergeProcess, "dynamodb:Query");
      mac.grant(conciergeProcess, "kms:GenerateMac");
      raw.grantRead(conciergeProcess, "mail/*");
      raw.grantDelete(conciergeProcess, "mail/*");
      conciergeProcess.addToRolePolicy(new iam.PolicyStatement({
        actions: ["ses:SendEmail"],
        resources: [
          this.formatArn({ service: "ses", resource: "identity", resourceName: c.mailDomain }),
          sendingConfigSetArn,
        ],
        conditions: {
          StringEquals: { "ses:FromAddress": conciergeAddress },
          ...schoolRecipientConditions,
        },
      }));
      const activeConciergeModels = [
        c.conciergeModelId,
        ...(c.conciergeFallbackModelId ? [c.conciergeFallbackModelId] : []),
      ];
      conciergeProcess.addToRolePolicy(new iam.PolicyStatement({
        actions: ["bedrock:InvokeModel"],
        resources: bedrockResourceArnsForModels(activeConciergeModels, this.region, this.account),
      }));
      if (guardrailArn) {
        conciergeProcess.addToRolePolicy(new iam.PolicyStatement({
          actions: ["bedrock:ApplyGuardrail"],
          resources: [guardrailArn],
        }));
      }
      new lambda.EventInvokeConfig(this, "ConciergeProcessorRetry", {
        function: conciergeProcess, maxEventAge: Duration.minutes(2), retryAttempts: 1,
      });
      new watch.Alarm(this, "ConciergeProcessorErrors", {
        metric: conciergeProcess.metricErrors({ period: Duration.minutes(5) }), threshold: 1, evaluationPeriods: 1,
      });

      const conciergeRuleName = "student-mailbox-concierge";
      const conciergeRuleArn = this.formatArn({
        service: "ses", resource: "receipt-rule-set", resourceName: `${rulesName}:receipt-rule/${conciergeRuleName}`,
        arnFormat: ArnFormat.SLASH_RESOURCE_NAME,
      });
      const conciergePermissions = [conciergeAdmit, conciergeProcess].map((fn) => new lambda.CfnPermission(this, `${fn.node.id}SesInvoke`, {
        action: "lambda:InvokeFunction", functionName: fn.functionArn, principal: "ses.amazonaws.com",
        sourceAccount: this.account, sourceArn: conciergeRuleArn,
      }));
      raw.addToResourcePolicy(new iam.PolicyStatement({
        principals: [new iam.ServicePrincipal("ses.amazonaws.com")],
        actions: ["s3:PutObject"],
        resources: [raw.arnForObjects("mail/*")],
        conditions: { StringEquals: { "AWS:SourceAccount": this.account, "AWS:SourceArn": conciergeRuleArn } },
      }));
      const conciergeRule = new ses.CfnReceiptRule(this, "ConciergeReceiptRule", {
        ruleSetName: rulesName,
        after: pullRule ? pullRuleName : ruleName,
        rule: {
          name: conciergeRuleName,
          enabled: true,
          recipients: [conciergeAddress],
          scanEnabled: true,
          tlsPolicy: "Require",
          actions: [
            { lambdaAction: { functionArn: conciergeAdmit.functionArn, invocationType: "RequestResponse" } },
            { s3Action: { bucketName: raw.bucketName, objectKeyPrefix: "mail/" } },
            { lambdaAction: { functionArn: conciergeProcess.functionArn, invocationType: "Event" } },
          ],
        },
      });
      conciergeRule.addResourceDependency(pullRule ?? rule);
      if (ownedRuleSet) conciergeRule.addResourceDependency(ownedRuleSet);
      for (const permission of conciergePermissions) conciergeRule.addResourceDependency(permission);
      if (raw.policy) conciergeRule.node.addDependency(raw.policy);
      new CfnOutput(this, "ConciergeAddress", { value: conciergeAddress });
      new CfnOutput(this, "ConciergeModelMode", { value: c.conciergeModelMode });
      if (guardrailId) new CfnOutput(this, "ConciergeGuardrailId", { value: guardrailId });
    }

    const staffApi = new api.HttpApi(this, "StaffApi", {
      createDefaultStage: false,
    });
    new api.HttpStage(this, "StaffApiStage", { httpApi: staffApi, stageName: "$default", autoDeploy: true, throttle: {
      rateLimit: 20, burstLimit: 40,
    } });
    staffApi.addRoutes({
      path: "/staff/allowlist", methods: [api.HttpMethod.POST],
      integration: new integrations.HttpLambdaIntegration("AdminIntegration", admin),
      authorizer: new auth.HttpIamAuthorizer(),
    });
    staffApi.addRoutes({
      path: "/staff/allowlist-export/{system}", methods: [api.HttpMethod.POST],
      integration: new integrations.HttpLambdaIntegration("AllowlistExportIntegration", exporter),
      authorizer: new auth.HttpIamAuthorizer(),
    });

    if (c.webPortal && c.webDomain && student) {
      const http = new api.HttpApi(this, "Api", {
        createDefaultStage: false,
      });
      new api.HttpStage(this, "ApiStage", { httpApi: http, stageName: "$default", autoDeploy: true, throttle: {
        rateLimit: 50, burstLimit: 100,
      } });
      const studentIntegration = new integrations.HttpLambdaIntegration("StudentIntegration", student);
      http.addRoutes({
        path: "/api/{proxy+}", methods: [api.HttpMethod.GET, api.HttpMethod.POST], integration: studentIntegration,
      });

      const assets = new s3.Bucket(this, "WebAssets", {
        blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL, enforceSSL: true,
        encryption: s3.BucketEncryption.S3_MANAGED, removalPolicy: RemovalPolicy.DESTROY, autoDeleteObjects: true,
      });
      const certificate = new acm.Certificate(this, "WebCertificate", {
        domainName: c.webDomain, validation: acm.CertificateValidation.fromDns(zone),
      });
      const csp = realtimeApi
        ? `default-src 'self'; connect-src 'self' wss://*.appsync-realtime-api.${this.region}.amazonaws.com; base-uri 'none'; frame-ancestors 'none'; object-src 'none'; form-action 'self'`
        : "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'; form-action 'self'";
      const strippedHeaders = ["server", "x-amz-server-side-encryption", "x-amz-request-id", "x-amz-id-2"];
      const security = new edge.ResponseHeadersPolicy(this, "Headers", {
        securityHeadersBehavior: {
          contentSecurityPolicy: { contentSecurityPolicy: csp, override: true },
          contentTypeOptions: { override: true },
          frameOptions: { frameOption: edge.HeadersFrameOption.DENY, override: true },
          referrerPolicy: { referrerPolicy: edge.HeadersReferrerPolicy.NO_REFERRER, override: true },
          strictTransportSecurity: { accessControlMaxAge: Duration.days(365), override: true },
        },
        removeHeaders: strippedHeaders,
      });
      const apiHeaders = new edge.ResponseHeadersPolicy(this, "ApiHeaders", {
        securityHeadersBehavior: {
          contentSecurityPolicy: { contentSecurityPolicy: "default-src 'none'; frame-ancestors 'none'", override: true },
          contentTypeOptions: { override: true },
          frameOptions: { frameOption: edge.HeadersFrameOption.DENY, override: true },
          referrerPolicy: { referrerPolicy: edge.HeadersReferrerPolicy.NO_REFERRER, override: true },
          strictTransportSecurity: { accessControlMaxAge: Duration.days(365), override: true },
        },
        removeHeaders: strippedHeaders,
      });
      const captchaHeaders = c.captchaProtection ? new edge.ResponseHeadersPolicy(this, "CaptchaHeaders", {
        securityHeadersBehavior: {
          contentTypeOptions: { override: true },
          frameOptions: { frameOption: edge.HeadersFrameOption.DENY, override: true },
          referrerPolicy: { referrerPolicy: edge.HeadersReferrerPolicy.NO_REFERRER, override: true },
          strictTransportSecurity: { accessControlMaxAge: Duration.days(365), override: true },
        },
        removeHeaders: strippedHeaders,
      }) : undefined;
      const webAcl = c.captchaProtection ? mailboxWebAcl(this) : undefined;
      const assetOrigin = origins.S3BucketOrigin.withOriginAccessControl(assets);
      const distribution = new edge.Distribution(this, "Web", {
        domainNames: [c.webDomain], certificate, defaultRootObject: "index.html",
        webAclId: webAcl?.attrArn,
        minimumProtocolVersion: edge.SecurityPolicyProtocol.TLS_V1_2_2021,
        defaultBehavior: {
          origin: assetOrigin,
          viewerProtocolPolicy: edge.ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
          responseHeadersPolicy: security,
        },
        additionalBehaviors: {
          ...(c.captchaProtection && captchaHeaders ? {
            [captchaPagePath]: {
              origin: assetOrigin,
              viewerProtocolPolicy: edge.ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
              responseHeadersPolicy: captchaHeaders,
            },
          } : {}),
          "/api/*": {
            origin: new origins.HttpOrigin(Fn.select(2, Fn.split("/", http.apiEndpoint)), {
              protocolPolicy: edge.OriginProtocolPolicy.HTTPS_ONLY,
              ...(edgeProofHeader ? { customHeaders: { [edgeOriginHeader]: edgeProofHeader } } : {}),
            }),
            viewerProtocolPolicy: edge.ViewerProtocolPolicy.HTTPS_ONLY,
            allowedMethods: edge.AllowedMethods.ALLOW_ALL, cachePolicy: edge.CachePolicy.CACHING_DISABLED,
            originRequestPolicy: edge.OriginRequestPolicy.ALL_VIEWER_EXCEPT_HOST_HEADER,
            responseHeadersPolicy: apiHeaders,
          },
        },
      });
      new deployment.BucketDeployment(this, "DeployWeb", {
        destinationBucket: assets, sources: [deployment.Source.asset("dist/web")],
        distribution, distributionPaths: ["/", "/index.html", "/app.js", "/style.css", "/logo.svg", captchaPagePath,
          "/push-worker.js", "/manifest.webmanifest"],
      });
      const webTarget = dns.RecordTarget.fromAlias(new dnsTargets.CloudFrontTarget(distribution));
      new dns.ARecord(this, "WebIpv4", { zone, recordName: c.webDomain, target: webTarget });
      new dns.AaaaRecord(this, "WebIpv6", { zone, recordName: c.webDomain, target: webTarget });
      new CfnOutput(this, "StudentUrl", { value: origin });
      if (realtimeApi) new CfnOutput(this, "RealtimeEndpoint", { value: `wss://${realtimeApi.realtimeDns}/event/realtime` });
    }
    new CfnOutput(this, "EnabledInterfaces", { value: enabledInterfaces(c) });
    new CfnOutput(this, "AllowlistEndpoint", { value: `${staffApi.apiEndpoint}/staff/allowlist` });
    new CfnOutput(this, "AllowlistInvokeArn", { value: staffApi.arnForExecuteApi("POST", "/staff/allowlist", "$default") });
    new CfnOutput(this, "AllowlistExportEndpoint", { value: `${staffApi.apiEndpoint}/staff/allowlist-export` });
    new CfnOutput(this, "AllowlistExportInvokeArn", { value: staffApi.arnForExecuteApi("POST", "/staff/allowlist-export/*", "$default") });
    new CfnOutput(this, "ReceiptRuleSetName", { value: rulesName });
    new CfnOutput(this, "SendingConfigurationSetName", { value: sendingConfigSet.configurationSetName });
  }
}
