import { aws_wafv2 as waf } from "aws-cdk-lib";
import type { Construct } from "constructs";

export const captchaPagePath = "/captcha.html";

export function mailboxWebAcl(scope: Construct) {
  const visibility = (metricName: string) => ({
    cloudWatchMetricsEnabled: true, sampledRequestsEnabled: false, metricName,
  });
  const uri = (searchString: string): waf.CfnWebACL.StatementProperty => ({
    byteMatchStatement: {
      fieldToMatch: { uriPath: {} }, positionalConstraint: "EXACTLY", searchString,
      textTransformations: [{ priority: 0, type: "URL_DECODE" }, { priority: 1, type: "NORMALIZE_PATH" }],
    },
  });
  const post: waf.CfnWebACL.StatementProperty = {
    byteMatchStatement: {
      fieldToMatch: { method: {} }, positionalConstraint: "EXACTLY", searchString: "POST",
      textTransformations: [{ priority: 0, type: "NONE" }],
    },
  };
  const postTo = (path: string): waf.CfnWebACL.StatementProperty => ({
    andStatement: { statements: [post, uri(path)] },
  });
  return new waf.CfnWebACL(scope, "StudentWebAcl", {
    scope: "CLOUDFRONT",
    defaultAction: { allow: {} },
    visibilityConfig: visibility("ClassroomMailbox"),
    captchaConfig: { immunityTimeProperty: { immunityTime: 300 } },
    rules: [
      {
        name: "EmailCodeCaptcha", priority: 0, action: { captcha: {} },
        visibilityConfig: visibility("EmailCodeCaptcha"),
        statement: { orStatement: { statements: [uri(captchaPagePath), postTo("/api/email-code/start")] } },
      },
      {
        name: "EmailRecoveryBurstCaptcha", priority: 1, action: { captcha: {} },
        visibilityConfig: visibility("EmailRecoveryBurstCaptcha"),
        statement: { rateBasedStatement: {
          aggregateKeyType: "IP", limit: 30, evaluationWindowSec: 300,
          scopeDownStatement: postTo("/api/email/start"),
        } },
      },
      {
        name: "PublicApiRateLimit", priority: 2, action: { block: {} },
        visibilityConfig: visibility("PublicApiRateLimit"),
        statement: { rateBasedStatement: {
          aggregateKeyType: "IP", limit: 120, evaluationWindowSec: 300,
          scopeDownStatement: { andStatement: { statements: [
            post,
            { byteMatchStatement: {
              fieldToMatch: { uriPath: {} }, positionalConstraint: "STARTS_WITH", searchString: "/api/",
              textTransformations: [{ priority: 0, type: "URL_DECODE" }, { priority: 1, type: "NORMALIZE_PATH" }],
            } },
          ] } },
        } },
      },
      {
        name: "PublicApiAllMethodsRateLimit", priority: 3, action: { block: {} },
        visibilityConfig: visibility("PublicApiAllMethodsRateLimit"),
        statement: { rateBasedStatement: {
          aggregateKeyType: "IP", limit: 300, evaluationWindowSec: 300,
          scopeDownStatement: { byteMatchStatement: {
            fieldToMatch: { uriPath: {} }, positionalConstraint: "STARTS_WITH", searchString: "/api/",
            textTransformations: [{ priority: 0, type: "URL_DECODE" }, { priority: 1, type: "NORMALIZE_PATH" }],
          } },
        } },
      },
    ],
  });
}
