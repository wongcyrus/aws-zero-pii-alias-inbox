import { DynamoDBClient } from "@aws-sdk/client-dynamodb";
import { DynamoDBDocumentClient, GetCommand, TransactWriteCommand } from "@aws-sdk/lib-dynamodb";
import type { TransactWriteCommandInput } from "@aws-sdk/lib-dynamodb";

export const db = DynamoDBDocumentClient.from(new DynamoDBClient({}));
export const state = process.env.STATE_TABLE!;
export const ephemeral = process.env.EPHEMERAL_TABLE!;
export const messages = process.env.MESSAGES_TABLE!;

export async function get<T>(table: string, pk: string) {
  const result = await db.send(new GetCommand({ TableName: table, Key: { pk }, ConsistentRead: true }));
  return result.Item as T | undefined;
}

export const transact = (items: NonNullable<TransactWriteCommandInput["TransactItems"]>) =>
  db.send(new TransactWriteCommand({ TransactItems: items }));

export function conflict(error: unknown) {
  if (!(error instanceof Error)) return false;
  if (error.name === "ConditionalCheckFailedException") return true;
  return error.name === "TransactionCanceledException" &&
    (error as Error & { CancellationReasons?: { Code?: string }[] }).CancellationReasons
      ?.some(({ Code }) => Code === "ConditionalCheckFailed") === true;
}

import { defaultSystemId } from "./policy.js";

export type SystemAlias = {
  address: string;
  status: "active" | "disabled";
  updatedAt: number;
  previous?: { address: string; expiresAt: number };
};

export type Account = {
  id: string;
  alias: string;
  aliases?: Record<string, SystemAlias>;
  status: "pending" | "active" | "disabled";
  epoch: number;
  recoveryHash?: string;
  invited?: boolean;
  otpOnly?: boolean;
  mailSuppressed?: boolean;
  mailSuppressedReason?: "permanent_bounce" | "complaint";
  mailSuppressedAt?: number;
};
export type Allowlisted = { id: string; enabled: boolean };
export type Alias = { id: string; system?: string; enabled?: boolean; expiresAt?: number };

export function accountAliases(account: Account): Record<string, SystemAlias> {
  if (account.aliases) return account.aliases;
  return {
    [defaultSystemId]: {
      address: account.alias,
      status: account.status === "disabled" ? "disabled" : "active",
      updatedAt: 0,
    },
  };
}
