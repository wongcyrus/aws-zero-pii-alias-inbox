import type { SQSEvent } from "aws-lambda";
import webPush from "web-push";
import { get, state } from "./db.js";
import type { Account } from "./db.js";
import { now, validToken } from "./policy.js";
import { pushKeys } from "./push-keys.js";
import { deletePushDevice, pushDevices, pushEndpoint } from "./push-subscriptions.js";

export function emptyPushTarget(endpoint: string) {
  // web-push only needs device encryption keys when a payload is supplied.
  return { endpoint } as webPush.PushSubscription;
}

export async function handler(event: SQSEvent) {
  for (const record of event.Records) {
    const { id, expiresAt } = JSON.parse(record.body);
    if (!validToken(id) || !Number.isSafeInteger(expiresAt) || expiresAt <= now()) continue;
    const account = await get<Account>(state, `ACCOUNT#${id}`);
    if (!account || account.status !== "active") continue;
    const devices = (await pushDevices(id))?.devices.filter((device) =>
      device.epoch === account.epoch && device.expiresAt > now() && pushEndpoint(device.endpoint));
    if (!devices?.length) continue;
    const keys = await pushKeys();
    const completed = await Promise.allSettled(devices.map(async (device) => {
      const TTL = Math.min(300, expiresAt - now());
      if (TTL <= 0) return;
      try {
        await webPush.sendNotification(emptyPushTarget(device.endpoint), null, {
          vapidDetails: { ...keys, subject: process.env.ORIGIN! }, TTL, timeout: 3000, topic: "alias-inbox",
        });
      } catch (error) {
        const status = (error as { statusCode?: number } | null)?.statusCode;
        if (status === 404 || status === 410) {
          await deletePushDevice(id, account.epoch, device.endpoint, device.revision);
          return;
        }
        if (status === undefined || status === 408 || status === 429 || status >= 500) throw new Error("Web Push temporarily failed");
        console.warn("Web Push provider refused a notification", status);
      }
    }));
    if (completed.some(({ status }) => status === "rejected")) throw new Error("Web Push delivery failed");
  }
}
