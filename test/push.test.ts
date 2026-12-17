import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { runInNewContext } from "node:vm";
import webPush from "web-push";
import { deriveVapidKeys } from "../src/push-keys.js";
import { pushEndpoint } from "../src/push-subscriptions.js";
import { emptyPushTarget } from "../src/push-worker.js";

test("push egress is limited to expected HTTPS push providers", () => {
  for (const endpoint of [
    "https://fcm.googleapis.com/fcm/send/subscription",
    "https://updates.push.services.mozilla.com/wpush/v2/subscription",
    "https://web.push.apple.com/subscription",
    "https://wns2-example.notify.windows.com/w/?token=subscription",
  ]) assert.equal(pushEndpoint(endpoint), endpoint);
  for (const endpoint of [
    "http://fcm.googleapis.com/fcm/send/subscription",
    "https://updates.push.services.mozilla.com:444/wpush/v2/subscription",
    "https://fcm.googleapis.com@elsewhere.example/fcm/send/subscription",
    "https://fcm.googleapis.com.evil.example/fcm/send/subscription",
    "https://fcm.googleapis.com/unrelated/api",
    "https://169.254.169.254/latest/meta-data/",
  ]) assert.equal(pushEndpoint(endpoint), undefined);
});

test("VAPID authenticates an empty Web Push request without device encryption keys", () => {
  const keys = deriveVapidKeys("synthetic-secret");
  assert.deepEqual(deriveVapidKeys("synthetic-secret"), keys);
  const request = webPush.generateRequestDetails(emptyPushTarget("https://fcm.googleapis.com/fcm/send/subscription"), null, {
    vapidDetails: { ...keys, subject: "https://mailbox.example.edu" }, TTL: 300, topic: "alias-inbox",
  });
  assert.equal(request.method, "POST");
  assert.equal(request.body, null);
  assert.match(String(request.headers.Authorization), /^vapid /i);
});

test("the service worker ignores push payloads and opens only the site's inbox", async () => {
  type Listener = (event: Record<string, unknown> & { waitUntil: (promise: Promise<unknown>) => void }) => void;
  const listeners = new Map<string, Listener>();
  const notifications: string[] = [];
  const opened: string[] = [];
  const source = readFileSync(new URL("../web/push-worker.js", import.meta.url), "utf8");
  runInNewContext(source, { URL, self: {
    addEventListener: (name: string, handler: Listener) => listeners.set(name, handler),
    registration: { showNotification: async (title: string, options: object) => notifications.push(JSON.stringify({ title, options })) },
    location: { origin: "https://mailbox.example.edu" },
    clients: { matchAll: async () => [], openWindow: async (url: string) => opened.push(url) },
  } });
  let pending: Promise<unknown> | undefined;
  const waitUntil = (promise: Promise<unknown>) => { pending = promise; };
  listeners.get("push")!({ data: { text: () => "verification code 725193" }, waitUntil });
  await pending;
  assert.match(notifications[0], /New mail in your Alias Inbox/);
  assert.doesNotMatch(notifications[0], /725193/);
  listeners.get("notificationclick")!({ notification: { close() {}, data: { url: "https://other.example" } }, waitUntil });
  await pending;
  assert.deepEqual(opened, ["https://mailbox.example.edu/"]);
});
