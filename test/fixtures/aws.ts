import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { mock } from "node:test";
import { GenerateMacCommand, KMSClient } from "@aws-sdk/client-kms";
import { SESv2Client, SendEmailCommand } from "@aws-sdk/client-sesv2";
import { DynamoDBDocumentClient, GetCommand, PutCommand, QueryCommand, TransactWriteCommand, UpdateCommand } from "@aws-sdk/lib-dynamodb";

export function mockAws() {
  const tables = new Map<string, Record<string, unknown>>();
  const sent: SendEmailCommand[] = [];
  mock.method(KMSClient.prototype, "send", async (command: GenerateMacCommand) => {
    assert.ok(command instanceof GenerateMacCommand);
    return { Mac: createHmac("sha256", "non-production-test-key").update(command.input.Message!).digest() };
  });
  const conditional = (index = 0) => Object.assign(new Error(), { name: "TransactionCanceledException",
    CancellationReasons: Array.from({ length: index + 1 }, (_, i) => ({ Code: i === index ? "ConditionalCheckFailed" : "None" })) });
  const keyOf = (table: string | undefined, row: Record<string, unknown> | undefined) =>
    `${table}/${row?.pk}${row?.sk ? `/${row.sk}` : ""}`;
  mock.method(DynamoDBDocumentClient.prototype, "send", async (command: GetCommand | PutCommand | QueryCommand | UpdateCommand | TransactWriteCommand) => {
    if (command instanceof GetCommand) return { Item: tables.get(keyOf(command.input.TableName, command.input.Key)) };
    if (command instanceof PutCommand) {
      tables.set(keyOf(command.input.TableName, command.input.Item), command.input.Item!);
      return {};
    }
    if (command instanceof QueryCommand) {
      const { TableName, ExpressionAttributeValues: values } = command.input;
      assert.equal(command.input.KeyConditionExpression, "pk = :id AND sk > :old");
      assert.equal(command.input.FilterExpression, "expiresAt > :now");
      return { Items: [...tables.entries()].filter(([key, row]) =>
        key.startsWith(`${TableName}/${values?.[":id"]}/`) &&
        String(row.sk) > String(values?.[":old"]) && Number(row.expiresAt) > Number(values?.[":now"]),
      ).map(([, row]) => row) };
    }
    if (command instanceof UpdateCommand) {
      const key = keyOf(command.input.TableName, command.input.Key);
      let current = tables.get(key);
      const args = command.input.ExpressionAttributeValues ?? {};
      const condition = command.input.ConditionExpression ?? "";
      if (condition.includes("attribute_exists(pk)") && !current) throw conditional();
      if (args[":time"] !== undefined && (!current || Number(current.expiresAt) <= Number(args[":time"]))) throw conditional();
      const attempts = Number(current?.attempts ?? 0);
      if (args[":limit"] !== undefined && attempts >= Number(args[":limit"])) throw conditional();
      if (!current) {
        current = { ...command.input.Key };
        tables.set(key, current);
      }
      current.attempts = attempts + Number(args[":one"] ?? 1);
      if (args[":expires"] !== undefined) current.expiresAt = args[":expires"];
      return command.input.ReturnValues === "ALL_NEW" ? { Attributes: { ...current } } : {};
    }
    assert.ok(command instanceof TransactWriteCommand);
    for (const [index, action] of (command.input.TransactItems ?? []).entries()) {
      if (action.Put) {
        const { TableName, Item } = action.Put;
        const current = tables.get(keyOf(TableName, Item));
        const condition = action.Put.ConditionExpression;
        if (TableName === "push") {
          if (/(?<!#)\bowner\b/i.test(condition ?? "")) {
            throw Object.assign(new Error("DynamoDB expressions require an alias for the reserved word OWNER"), {
              name: "ValidationException",
            });
          }
          const args = action.Put.ExpressionAttributeValues ?? {};
          const valid = !current || (Item?.pk.startsWith("DEVICES#")
            ? current.version === args[":version"]
            : current.owner === args[":id"] || Number(current.expiresAt) <= Number(args[":now"]));
          if (!valid) throw conditional(index);
          continue;
        }
        const field = condition?.includes("nextInviteAt") ? "nextInviteAt" : "expiresAt";
        if (current && condition && (!action.Put.ExpressionAttributeValues ||
            Number(current[field]) > Number(action.Put.ExpressionAttributeValues[":now"]))) {
          throw conditional(index);
        }
      }
      if (action.Update?.UpdateExpression?.includes("ADD sends")) {
        const row = tables.get(keyOf(action.Update.TableName, action.Update.Key));
        if (row && Number(row.sends) >= Number(action.Update.ExpressionAttributeValues?.[":limit"])) throw conditional();
      }
      if (action.Update?.TableName === "push") {
        const row = tables.get(keyOf("push", action.Update.Key));
        if (row && Number(row.registrations) >= Number(action.Update.ExpressionAttributeValues?.[":limit"])) throw conditional(index);
      }
      if (action.Delete?.TableName === "push") {
        const condition = action.Delete.ConditionExpression ?? "";
        if (/(?<!#)\bowner\b/i.test(condition)) {
          throw Object.assign(new Error("DynamoDB expressions require an alias for the reserved word OWNER"), {
            name: "ValidationException",
          });
        }
        const current = tables.get(keyOf("push", action.Delete.Key));
        const args = action.Delete.ExpressionAttributeValues ?? {};
        if (current && current.owner !== args[":id"]) throw conditional(index);
      }
    }
    for (const action of command.input.TransactItems ?? []) {
      if (action.Put) tables.set(keyOf(action.Put.TableName, action.Put.Item), action.Put.Item!);
      if (action.Delete) tables.delete(keyOf(action.Delete.TableName, action.Delete.Key));
      if (action.Update) {
        const key = keyOf(action.Update.TableName, action.Update.Key);
        const current = tables.get(key) ?? {};
        tables.set(key, current);
        if (action.Update.UpdateExpression?.includes("SET invited")) current.invited = true;
        if (action.Update.UpdateExpression?.includes("ADD sends")) {
          current.sends = Number(current.sends ?? 0) + 1;
          current.expiresAt = action.Update.ExpressionAttributeValues?.[":expires"];
        }
        if (action.Update.TableName === "push") current.registrations = Number(current.registrations ?? 0) + 1;
        if (action.Update.ExpressionAttributeValues?.[":no"] === false) {
          current.enabled = false;
          if (action.Update.UpdateExpression?.includes("REMOVE expiresAt")) delete current.expiresAt;
        }
        if (action.Update.UpdateExpression?.includes("enabled = :yes, expiresAt = :expires")) {
          current.enabled = true;
          current.expiresAt = action.Update.ExpressionAttributeValues?.[":expires"];
        }
        if (action.Update.ExpressionAttributeValues?.[":aliases"] !== undefined) {
          current.aliases = action.Update.ExpressionAttributeValues[":aliases"];
        }
        if (action.Update.ExpressionAttributeValues?.[":alias"] !== undefined) {
          current.alias = action.Update.ExpressionAttributeValues[":alias"];
        }
        if (action.Update.UpdateExpression?.includes("#status = :disabled")) {
          current.status = "disabled";
          current.epoch = Number(current.epoch) + 1;
          delete current.recoveryHash;
        }
        if (action.Update.ExpressionAttributeValues?.[":active"] === "active") {
          current.status = "active";
          current.epoch = action.Update.ExpressionAttributeValues[":epoch"];
          if (action.Update.UpdateExpression?.includes("otpOnly = :yes")) current.otpOnly = true;
          else {
            current.recoveryHash = action.Update.ExpressionAttributeValues[":hash"];
            delete current.otpOnly;
          }
        }
        if (action.Update.ExpressionAttributeValues?.[":new"] !== undefined) {
          current.counter = action.Update.ExpressionAttributeValues[":new"];
        }
      }
    }
    return {};
  });
  mock.method(SESv2Client.prototype, "send", async (command: SendEmailCommand) => {
    assert.ok(command instanceof SendEmailCommand);
    sent.push(command);
    return {};
  });
  return { tables, sent };
}
