import { readFileSync } from "node:fs";
import { App } from "aws-cdk-lib";
import { MailboxStack, parseConfig } from "./mailbox-stack.js";

const app = new App();
const path = app.node.tryGetContext("config");
if (typeof path !== "string") throw new Error("Specify a config file using -c config=mailbox.config.json");
const modeOverride = app.node.tryGetContext("mode");
const modelModeOverride = app.node.tryGetContext("modelMode");
const config = parseConfig(JSON.parse(readFileSync(path, "utf8")), modeOverride, modelModeOverride);
const account = process.env.CDK_DEFAULT_ACCOUNT;
if (!account || !/^\d{12}$/.test(account)) throw new Error("CDK requires a valid AWS account");
new MailboxStack(app, "StudentMailbox", {
  env: { account, region: "us-east-1" }, config, stageEdgeOrigin: app.node.tryGetContext("stageEdgeOrigin") === "true",
});
