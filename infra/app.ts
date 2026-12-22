import { readFileSync } from "node:fs";
import { App } from "aws-cdk-lib";
import { MailboxStack, parseConfig, type StudentInterfaces } from "./mailbox-stack.js";

const app = new App();
const path = app.node.tryGetContext("config");
if (typeof path !== "string") throw new Error("Specify a config file using -c config=mailbox.config.json");
if (app.node.tryGetContext("mode") !== undefined) {
  throw new Error("-c mode is no longer supported; use -c webPortal=true|false -c emailPull=true|false -c emailConcierge=true|false");
}
function booleanContext(name: keyof StudentInterfaces): boolean | undefined {
  const value = app.node.tryGetContext(name);
  if (value === undefined) return undefined;
  if (value === true || value === "true") return true;
  if (value === false || value === "false") return false;
  throw new Error(`Invalid -c ${name} value; expected true or false`);
}
const interfaceOverrides: Partial<StudentInterfaces> = {
  ...(booleanContext("webPortal") !== undefined ? { webPortal: booleanContext("webPortal") } : {}),
  ...(booleanContext("emailPull") !== undefined ? { emailPull: booleanContext("emailPull") } : {}),
  ...(booleanContext("emailConcierge") !== undefined ? { emailConcierge: booleanContext("emailConcierge") } : {}),
};
const modelModeOverride = app.node.tryGetContext("modelMode");
const config = parseConfig(
  JSON.parse(readFileSync(path, "utf8")),
  Object.keys(interfaceOverrides).length ? interfaceOverrides : undefined,
  modelModeOverride,
);
const account = process.env.CDK_DEFAULT_ACCOUNT;
if (!account || !/^\d{12}$/.test(account)) throw new Error("CDK requires a valid AWS account");
new MailboxStack(app, "StudentMailbox", {
  env: { account, region: "us-east-1" }, config, stageEdgeOrigin: app.node.tryGetContext("stageEdgeOrigin") === "true",
});
