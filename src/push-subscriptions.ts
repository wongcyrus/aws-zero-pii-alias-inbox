import { conflict, get, state, transact } from "./db.js";
import { digest, now, opaque } from "./policy.js";

export type PushDevice = { endpoint: string; epoch: number; expiresAt: number; revision: string };
type Devices = { pk: string; version: string; expiresAt: number; devices: PushDevice[] };

const table = process.env.PUSH_TABLE;
const lifetime = 90 * 86400;
const maxDevices = 5;

export function pushEndpoint(value: unknown): string | undefined {
  if (typeof value !== "string" || value.length > 2048) return;
  try {
    const url = new URL(value);
    if (url.protocol !== "https:" || url.port || url.username || url.password || url.hash || url.href !== value) return;
    const host = url.hostname;
    const path = url.pathname;
    if (host === "fcm.googleapis.com" && path.startsWith("/fcm/send/") ||
        host === "updates.push.services.mozilla.com" && path.startsWith("/wpush/") ||
        host === "web.push.apple.com" || host.endsWith(".push.apple.com") ||
        host.endsWith(".notify.windows.com") && path.startsWith("/")) return value;
  } catch { /* Invalid URL. */ }
}

export async function pushDevices(id: string) {
  return table ? get<Devices>(table, `DEVICES#${id}`) : undefined;
}

function keep(devices: PushDevice[] | undefined, epoch: number) {
  return (devices ?? []).filter((device) => device.epoch === epoch && device.expiresAt > now());
}

function writeDevices(record: Devices | undefined, id: string, devices: PushDevice[]) {
  return {
    TableName: table!,
    Item: { pk: `DEVICES#${id}`, devices, version: opaque(), expiresAt: Math.max(now() + 60, ...devices.map((d) => d.expiresAt)) },
    ...(record ? { ConditionExpression: "#version = :version", ExpressionAttributeNames: { "#version": "version" },
      ExpressionAttributeValues: { ":version": record.version } } : { ConditionExpression: "attribute_not_exists(pk)" }),
  };
}

export async function savePushDevice(id: string, epoch: number, endpoint: string) {
  const record = await pushDevices(id);
  const live = keep(record?.devices, epoch);
  const others = live.filter((device) => device.endpoint !== endpoint);
  if (others.length >= maxDevices) return "limit";
  const current = live.find((device) => device.endpoint === endpoint);
  if (current && current.expiresAt > now() + lifetime - 86400) return "saved";
  const expiresAt = now() + lifetime;
  const day = Math.floor(now() / 86400);
  try {
    await transact([
      { ConditionCheck: {
        TableName: state, Key: { pk: `ACCOUNT#${id}` }, ConditionExpression: "#status = :active AND epoch = :epoch",
        ExpressionAttributeNames: { "#status": "status" }, ExpressionAttributeValues: { ":active": "active", ":epoch": epoch },
      } },
      { Put: writeDevices(record, id, [...others, { endpoint, epoch, expiresAt, revision: opaque() }]) },
      { Put: {
        TableName: table!, Item: { pk: `ENDPOINT#${digest(endpoint)}`, owner: id, expiresAt },
        ConditionExpression: "attribute_not_exists(pk) OR #owner = :id OR expiresAt <= :now",
        ExpressionAttributeNames: { "#owner": "owner" },
        ExpressionAttributeValues: { ":id": id, ":now": now() },
      } },
      ...(!current ? [{ Update: {
        TableName: table!, Key: { pk: `REGISTRATION#${id}#${day}` },
        UpdateExpression: "SET expiresAt = :expires ADD registrations :one",
        ConditionExpression: "attribute_not_exists(registrations) OR registrations < :limit",
        ExpressionAttributeValues: { ":expires": (day + 1) * 86400, ":one": 1, ":limit": 20 },
      } }] : []),
    ]);
    return "saved";
  } catch (error) {
    if (conflict(error)) return "conflict";
    throw error;
  }
}

export async function deletePushDevice(id: string, epoch: number, endpoint: string, revision?: string) {
  for (let attempt = 0; attempt < 3; attempt++) {
    const record = await pushDevices(id);
    const live = keep(record?.devices, epoch);
    const others = live.filter((device) => device.endpoint !== endpoint || (revision && device.revision !== revision));
    if (live.length === others.length) return;
    try {
      await transact([
        { Put: writeDevices(record, id, others) },
        { Delete: {
          TableName: table!, Key: { pk: `ENDPOINT#${digest(endpoint)}` },
          ConditionExpression: "attribute_not_exists(pk) OR #owner = :id",
          ExpressionAttributeNames: { "#owner": "owner" },
          ExpressionAttributeValues: { ":id": id },
        } },
      ]);
      return;
    } catch (error) {
      if (!conflict(error) || attempt === 2) throw error;
    }
  }
}
