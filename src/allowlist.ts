import { GenerateMacCommand, KMSClient } from "@aws-sdk/client-kms";
import { accountAliases, conflict, get, state, transact } from "./db.js";
import type { Account, Allowlisted, SystemAlias } from "./db.js";
import { defaultSystemId, isSystemId, newAlias, normalizeSchoolEmail, now, opaque } from "./policy.js";
import type { System } from "./policy.js";

const kms = new KMSClient({});
const key = process.env.MAC_KEY!;
const domain = process.env.MAIL_DOMAIN!;
const domains: string[] = JSON.parse(process.env.SCHOOL_DOMAINS ?? "[]");
const systems: System[] = process.env.SYSTEMS
  ? JSON.parse(process.env.SYSTEMS)
  : [{ id: defaultSystemId, label: "Alias Inbox" }];

export function configuredSystems(): readonly System[] {
  return systems;
}

export function resolveSystem(input: unknown): System | undefined {
  if (input === undefined) return systems.length === 1 ? systems[0] : undefined;
  if (!isSystemId(input)) return undefined;
  return systems.find((system) => system.id === input);
}

export function systemLabel(id: string): string {
  return systems.find((system) => system.id === id)?.label ?? id;
}

export function schoolEmail(value: unknown) {
  return normalizeSchoolEmail(value, domains);
}

async function keyedDigest(value: string) {
  const result = await kms.send(new GenerateMacCommand({
    KeyId: key,
    MacAlgorithm: "HMAC_SHA_256",
    Message: Buffer.from(value),
  }));
  if (!result.Mac) throw new Error("MAC unavailable");
  return Buffer.from(result.Mac).toString("base64url");
}

export async function emailKey(email: string): Promise<string> {
  return `WL#v1#${await keyedDigest(`classroom-mailbox:v1:${email}`)}`;
}

export const otpDigest = (challenge: string, code: string) =>
  keyedDigest(`classroom-mailbox:school-otp:v1:${challenge}:${code}`);

export async function matchingSchoolEmail(input: unknown, accountId: string): Promise<string | null> {
  const email = schoolEmail(input);
  if (!email) return null;
  const entry = await get<Allowlisted>(state, await emailKey(email));
  return entry?.enabled && entry.id === accountId ? email : null;
}

export async function importAddress(pk: string, systemId = systems[0].id) {
  for (let attempt = 0; attempt < 8; attempt++) {
    const existing = await get<Allowlisted>(state, pk);
    const time = now();
    if (!existing) {
      const id = opaque();
      const alias = newAlias(domain);
      const aliases: Record<string, SystemAlias> = {
        [systemId]: { address: alias, status: "active", updatedAt: time },
      };
      try {
        await transact([
          { Put: { TableName: state, Item: { pk, id, enabled: true }, ConditionExpression: "attribute_not_exists(pk)" } },
          { Put: { TableName: state, Item: { pk: `ACCOUNT#${id}`, id, alias, aliases, status: "pending", epoch: 0 }, ConditionExpression: "attribute_not_exists(pk)" } },
          { Put: { TableName: state, Item: { pk: `ALIAS#${alias}`, id, system: systemId, enabled: true }, ConditionExpression: "attribute_not_exists(pk)" } },
        ]);
        return "added";
      } catch (error) {
        if (!conflict(error)) throw error;
        continue;
      }
    }
    if (!existing.enabled) return "disabled";
    const account = await get<Account>(state, `ACCOUNT#${existing.id}`);
    if (!account || account.status === "disabled") return "disabled";
    const currentAliases = accountAliases(account);
    const existingSystem = currentAliases[systemId];
    if (existingSystem) return existingSystem.status === "disabled" ? "disabled" : "existing";
    const alias = newAlias(domain);
    const nextAliases: Record<string, SystemAlias> = {
      ...currentAliases,
      [systemId]: { address: alias, status: "active", updatedAt: time },
    };
    try {
      await transact([
        { Update: {
          TableName: state, Key: { pk: `ACCOUNT#${account.id}` },
          UpdateExpression: "SET aliases = :aliases",
          ConditionExpression: "#status <> :disabled AND epoch = :epoch",
          ExpressionAttributeNames: { "#status": "status" },
          ExpressionAttributeValues: { ":aliases": nextAliases, ":disabled": "disabled", ":epoch": account.epoch },
        } },
        { Put: { TableName: state, Item: { pk: `ALIAS#${alias}`, id: account.id, system: systemId, enabled: true }, ConditionExpression: "attribute_not_exists(pk)" } },
      ]);
      return "added";
    } catch (error) {
      if (!conflict(error)) throw error;
    }
  }
  throw new Error("Could not allocate a unique address");
}

export async function rotateSystemAlias(pk: string, systemId: string, graceDays: number): Promise<{ status: string; expiresAt?: number }> {
  for (let attempt = 0; attempt < 8; attempt++) {
    const entry = await get<Allowlisted>(state, pk);
    if (!entry) return { status: "missing" };
    if (!entry.enabled) return { status: "disabled" };
    const account = await get<Account>(state, `ACCOUNT#${entry.id}`);
    if (!account || account.status === "disabled") return { status: "disabled" };
    const currentAliases = accountAliases(account);
    const current = currentAliases[systemId];
    if (!current) return { status: "missing" };
    if (current.status === "disabled") return { status: "disabled" };
    const time = now();
    const inGrace = Boolean(current.previous && current.previous.expiresAt > time);
    if (graceDays > 0 && inGrace) {
      return { status: "already-rotating", expiresAt: current.previous!.expiresAt };
    }
    const immediate = graceDays === 0 || account.status === "pending";
    const expiresAt = immediate ? undefined : time + graceDays * 86400;
    const replacement = newAlias(domain);
    const nextEntry: SystemAlias = {
      address: replacement, status: "active", updatedAt: time,
      ...(expiresAt ? { previous: { address: current.address, expiresAt } } : {}),
    };
    const nextAliases: Record<string, SystemAlias> = { ...currentAliases, [systemId]: nextEntry };
    const nextPrimary = account.alias === current.address ? replacement : account.alias;
    const actions: Parameters<typeof transact>[0] = [
      { Put: { TableName: state, Item: { pk: `ALIAS#${replacement}`, id: account.id, system: systemId, enabled: true }, ConditionExpression: "attribute_not_exists(pk)" } },
      { Update: {
        TableName: state, Key: { pk: `ALIAS#${current.address}` },
        UpdateExpression: immediate ? "SET enabled = :no REMOVE expiresAt" : "SET enabled = :yes, expiresAt = :expires",
        ConditionExpression: "attribute_exists(pk) AND id = :id",
        ExpressionAttributeValues: immediate
          ? { ":no": false, ":id": account.id }
          : { ":yes": true, ":expires": expiresAt, ":id": account.id },
      } },
      { Update: {
        TableName: state, Key: { pk: `ACCOUNT#${account.id}` },
        UpdateExpression: "SET #alias = :alias, aliases = :aliases",
        ConditionExpression: "#status = :status AND epoch = :epoch",
        ExpressionAttributeNames: { "#alias": "alias", "#status": "status" },
        ExpressionAttributeValues: { ":alias": nextPrimary, ":aliases": nextAliases, ":status": account.status, ":epoch": account.epoch },
      } },
    ];
    if (immediate && current.previous && current.previous.address !== current.address) {
      actions.push({ Update: {
        TableName: state, Key: { pk: `ALIAS#${current.previous.address}` },
        UpdateExpression: "SET enabled = :no REMOVE expiresAt",
        ConditionExpression: "attribute_exists(pk) AND id = :id",
        ExpressionAttributeValues: { ":no": false, ":id": account.id },
      } });
    }
    try {
      await transact(actions);
      return { status: "rotated", ...(expiresAt ? { expiresAt } : {}) };
    } catch (error) {
      if (!conflict(error)) throw error;
    }
  }
  throw new Error("Could not rotate alias");
}

export async function cutoverSystemAlias(pk: string, systemId: string) {
  const entry = await get<Allowlisted>(state, pk);
  if (!entry) return "missing";
  if (!entry.enabled) return "disabled";
  const account = await get<Account>(state, `ACCOUNT#${entry.id}`);
  if (!account || account.status === "disabled") return "disabled";
  const currentAliases = accountAliases(account);
  const current = currentAliases[systemId];
  if (!current) return "missing";
  if (current.status === "disabled") return "disabled";
  if (!current.previous) return "none";
  const previousAddress = current.previous.address;
  const nextAliases: Record<string, SystemAlias> = {
    ...currentAliases,
    [systemId]: { address: current.address, status: "active", updatedAt: now() },
  };
  await transact([
    { Update: {
      TableName: state, Key: { pk: `ALIAS#${previousAddress}` },
      UpdateExpression: "SET enabled = :no REMOVE expiresAt",
      ConditionExpression: "attribute_exists(pk) AND id = :id",
      ExpressionAttributeValues: { ":no": false, ":id": account.id },
    } },
    { Update: {
      TableName: state, Key: { pk: `ACCOUNT#${account.id}` },
      UpdateExpression: "SET aliases = :aliases",
      ConditionExpression: "#status <> :disabled AND epoch = :epoch",
      ExpressionAttributeNames: { "#status": "status" },
      ExpressionAttributeValues: { ":aliases": nextAliases, ":disabled": "disabled", ":epoch": account.epoch },
    } },
  ]);
  return "cutover";
}

export async function revokeSystemAlias(pk: string, systemId: string) {
  const entry = await get<Allowlisted>(state, pk);
  if (!entry) return "missing";
  if (!entry.enabled) return "disabled";
  const account = await get<Account>(state, `ACCOUNT#${entry.id}`);
  if (!account || account.status === "disabled") return "disabled";
  const currentAliases = accountAliases(account);
  const current = currentAliases[systemId];
  if (!current) return "missing";
  if (current.status === "disabled") return "disabled";
  const nextAliases: Record<string, SystemAlias> = {
    ...currentAliases,
    [systemId]: { address: current.address, status: "disabled", updatedAt: now() },
  };
  const fallback = Object.values(nextAliases).find((item) => item.status === "active")?.address ?? account.alias;
  const nextPrimary = account.alias === current.address ? fallback : account.alias;
  const actions: Parameters<typeof transact>[0] = [
    { Update: {
      TableName: state, Key: { pk: `ALIAS#${current.address}` },
      UpdateExpression: "SET enabled = :no REMOVE expiresAt",
      ConditionExpression: "attribute_exists(pk) AND id = :id",
      ExpressionAttributeValues: { ":no": false, ":id": account.id },
    } },
    { Update: {
      TableName: state, Key: { pk: `ACCOUNT#${account.id}` },
      UpdateExpression: "SET #alias = :alias, aliases = :aliases",
      ConditionExpression: "#status <> :disabled AND epoch = :epoch",
      ExpressionAttributeNames: { "#alias": "alias", "#status": "status" },
      ExpressionAttributeValues: { ":alias": nextPrimary, ":aliases": nextAliases, ":disabled": "disabled", ":epoch": account.epoch },
    } },
  ];
  if (current.previous && current.previous.address !== current.address) {
    actions.push({ Update: {
      TableName: state, Key: { pk: `ALIAS#${current.previous.address}` },
      UpdateExpression: "SET enabled = :no REMOVE expiresAt",
      ConditionExpression: "attribute_exists(pk) AND id = :id",
      ExpressionAttributeValues: { ":no": false, ":id": account.id },
    } });
  }
  await transact(actions);
  return "revoked";
}

export async function revokeAddress(pk: string) {
  const existing = await get<Allowlisted>(state, pk);
  if (!existing) return "missing";
  if (!existing.enabled) return "disabled";
  try {
    await transact([
      { Update: {
        TableName: state, Key: { pk }, UpdateExpression: "SET enabled = :no",
        ConditionExpression: "enabled = :yes",
        ExpressionAttributeValues: { ":yes": true, ":no": false },
      } },
      { Update: {
        TableName: state, Key: { pk: `ACCOUNT#${existing.id}` },
        UpdateExpression: "SET #status = :disabled ADD epoch :one REMOVE recoveryHash",
        ConditionExpression: "attribute_exists(pk)",
        ExpressionAttributeNames: { "#status": "status" },
        ExpressionAttributeValues: { ":disabled": "disabled", ":one": 1 },
      } },
    ]);
  } catch (error) {
    if (conflict(error) && (await get<Allowlisted>(state, pk))?.enabled === false) return "disabled";
    throw error;
  }
  return "revoked";
}

export async function unsuppressAddress(pk: string) {
  const existing = await get<Allowlisted>(state, pk);
  if (!existing) return "missing";
  if (!existing.enabled) return "disabled";
  const account = await get<Account>(state, `ACCOUNT#${existing.id}`);
  if (!account || account.status === "disabled") return "disabled";
  if (!account.mailSuppressed) return "not-suppressed";
  await transact([
    { Update: {
      TableName: state,
      Key: { pk: `ACCOUNT#${existing.id}` },
      UpdateExpression: "REMOVE mailSuppressed, mailSuppressedReason, mailSuppressedAt",
      ConditionExpression: "#status <> :disabled AND epoch = :epoch",
      ExpressionAttributeNames: { "#status": "status" },
      ExpressionAttributeValues: { ":disabled": "disabled", ":epoch": account.epoch },
    } },
  ]);
  return "unsuppressed";
}
