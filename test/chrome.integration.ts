import assert from "node:assert/strict";
import { once } from "node:events";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, mock } from "node:test";
import type { AddressInfo } from "node:net";
import type { APIGatewayProxyEventV2, SESEvent, SQSEvent } from "aws-lambda";
import { DeleteObjectCommand, GetObjectCommand, HeadObjectCommand, S3Client } from "@aws-sdk/client-s3";
import { SendMessageCommand, SQSClient } from "@aws-sdk/client-sqs";
import { GetSecretValueCommand, SecretsManagerClient } from "@aws-sdk/client-secrets-manager";
import webPush from "web-push";
import { readRoster } from "../scripts/allowlist-client.js";
import { mockAws } from "./fixtures/aws.js";
import { headlessChrome } from "./fixtures/chrome.js";

test("Chrome integrates roster import, passkey and email sign-in, mail delivery, recovery, and revoke", { timeout: 90000 }, async (t) => {
  const { sent, tables } = mockAws();
  const directory = await mkdtemp(join(tmpdir(), "alias-inbox-roster-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const assets = new Map(await Promise.all(
    [["/", "index.html", "text/html"], ["/app.js", "app.js", "text/javascript"],
      ["/style.css", "style.css", "text/css"], ["/logo.svg", "logo.svg", "image/svg+xml"],
      ["/captcha.html", "captcha.html", "text/html"],
      ["/push-worker.js", "push-worker.js", "text/javascript"], ["/manifest.webmanifest", "manifest.webmanifest", "application/manifest+json"],
    ].map(async ([route, name, type]) => [route, { type, body: await readFile(`dist/web/${name}`) }] as const),
  ));
  let serveStudent: (event: APIGatewayProxyEventV2) => Promise<import("aws-lambda").APIGatewayProxyStructuredResultV2>;
  let requireCaptcha = true;
  let codeRequests = 0;
  const originProof = "test-origin-proof";
  const server = createServer(async (req, res) => {
    try {
      const { pathname } = new URL(req.url!, "http://localhost");
      if (pathname === "/captcha.html" && requireCaptcha) {
        res.writeHead(405, { "x-amzn-waf-action": "captcha" }).end();
        return;
      }
      if (pathname.startsWith("/api/")) {
        if (requireCaptcha && pathname === "/api/email-code/start" && req.method === "POST") {
          res.writeHead(405, { "x-amzn-waf-action": "captcha" }).end();
          return;
        }
        if (pathname === "/api/email-code/start" && req.method === "POST") codeRequests++;
        const body: Buffer[] = [];
        for await (const chunk of req) body.push(chunk);
        const event = request(pathname, Buffer.concat(body).toString(), req.method);
        event.headers = {
          origin: req.headers.origin, "content-type": req.headers["content-type"], "x-mailbox-origin-proof": originProof,
        };
        event.cookies = req.headers.cookie?.split(/;\s*/);
        const result = await serveStudent(event);
        res.writeHead(result.statusCode ?? 200, { ...result.headers, ...(result.cookies && { "set-cookie": result.cookies }) });
        res.end(result.body);
        return;
      }
      const asset = assets.get(pathname);
      res.writeHead(asset ? 200 : 404, asset ? { "content-type": asset.type } : {});
      res.end(asset?.body);
    } catch { res.writeHead(500).end(); }
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => { server.close(); server.closeAllConnections(); });
  const origin = `http://localhost:${(server.address() as AddressInfo).port}`;
  Object.assign(process.env, {
    AWS_REGION: "us-east-1", STATE_TABLE: "state", EPHEMERAL_TABLE: "ephemeral", MESSAGES_TABLE: "messages",
    MAC_KEY: "test-key", MAIL_DOMAIN: "inbox.example.edu", SCHOOL_DOMAINS: '["students.example.edu"]',
    ORIGIN: origin, RP_ID: "localhost", VERIFICATION_SENDER: "verify@inbox.example.edu",
    SCHOOL_EMAIL_RECOVERY: "false", SCHOOL_EMAIL_OTP: "true", RAW_BUCKET: "test-raw",
    EDGE_ORIGIN_PROOF: originProof,
    PUSH_TABLE: "push", PUSH_QUEUE_URL: "https://sqs.us-east-1.amazonaws.com/111111111111/test", PUSH_VAPID_SECRET: "test-seed",
    APPROVED_SENDERS: JSON.stringify([{ domain: "service.example.org", label: "Example service", codeLength: 6,
      linkHosts: ["service.example.org"], linkPathPrefixes: ["/sign-in/"] }]),
  });
  const { handler: admin } = await import("../src/admin.js");
  const { handler: exporter } = await import("../src/export-allowlist.js");
  serveStudent = (await import("../src/student.js")).handler;
  const { admit, processMail } = await import("../src/inbound.js");
  const { handler: notify } = await import("../src/push-worker.js");
  mock.method(SecretsManagerClient.prototype, "send", async (command: GetSecretValueCommand) => {
    assert.ok(command instanceof GetSecretValueCommand);
    return { SecretString: "a deliberately synthetic test seed for the browser test only" };
  });

  function request(path: string, body: string, method = "POST"): APIGatewayProxyEventV2 {
    return {
      version: "2.0", routeKey: `${method} ${path}`, rawPath: path, rawQueryString: "", isBase64Encoded: false,
      headers: { origin, "content-type": "application/json" }, body,
      requestContext: {
        accountId: "test", apiId: "test", domainName: "localhost", domainPrefix: "localhost",
        http: { method, path, protocol: "HTTP/1.1", sourceIp: "127.0.0.1", userAgent: "Chrome" },
        requestId: "request", routeKey: `${method} ${path}`, stage: "$default", time: "", timeEpoch: 0,
      },
    };
  }
  const email = "student@students.example.edu";
  const roster = join(directory, "roster.csv");
  await writeFile(roster, `email\n${email}\n`, { mode: 0o600 });
  const addresses = (await readRoster(roster)).map(({ address }) => address);
  const operate = async (action: string, extra: Record<string, unknown> = {}) => {
    const result = await admin(request("/staff/allowlist", JSON.stringify({ action, addresses, ...extra })));
    assert.equal(result.statusCode, 200);
    return JSON.parse(result.body!).results[0];
  };
  const message = (index = -1) => sent.at(index)?.input.Content?.Simple?.Body?.Text?.Data ?? "";
  const status = "document.querySelector('#status')?.textContent";
  const visible = (id: string) => `Boolean(document.querySelector('${id}')?.getClientRects().length)`;

  assert.equal((await operate("import")).status, "added");
  assert.equal((await operate("import")).status, "existing");
  assert.equal((await operate("invite")).invite, "sent");
  assert.equal(sent.length, 1);
  assert.deepEqual(sent[0].input.Destination?.ToAddresses, [email]);
  assert.match(message(0), /Sign in with an email code/);
  assert.doesNotMatch(message(0), /\b(?:school|teacher|student)\b/i);
  const token = /#verify=([\w-]{43})/.exec(message(0))?.[1];
  assert.ok(token);
  const chrome = await headlessChrome(t);
  await chrome.navigate(`${origin}/#verify=${token}`);
  await chrome.wait("invitation and page configuration", visible("#invitation-otp"));
  const publicConfig = await (await fetch(`${origin}/api/config`)).json() as Record<string, unknown>;
  assert.ok(Object.values(publicConfig).every((v) => typeof v === "boolean"), "Public /api/config must return only booleans");
  assert.equal(await chrome.evaluate("document.querySelector('#email-concierge')"), null);
  assert.match(await chrome.evaluate<string>("document.querySelector('#verification').innerText"), /Invited email address/);
  assert.doesNotMatch(await chrome.evaluate<string>("document.querySelector('#verification').innerText"), /\b(?:school|teacher|student)\b/i);
  assert.ok(await chrome.evaluate(`['verification-email', 'otp-email', 'school-email', 'copy-email'].every(id => {
    const field = document.getElementById(id);
    field.value = 'missing-at-sign.example.org';
    const invalid = !field.checkValidity();
    field.value = ${JSON.stringify(email)};
    const valid = field.checkValidity();
    field.value = '';
    return field.type === 'email' && field.inputMode === 'email' && invalid && valid;
  })`), "Email fields stay visible as type=email while preserving format validation");
  await chrome.fill("#verification-email", email);
  await chrome.click("#finish-verification button");
  await chrome.wait("alias and recovery code after passkey enrollment", `${visible("#recovery")} && ${status}.includes('A copy')`);
  const alias = await chrome.evaluate<string>("document.querySelector('#alias').textContent");
  const recovery = await chrome.evaluate<string>("document.querySelector('#recovery-value').textContent");
  assert.match(alias, /^(?:[a-z]+-){4}[a-z]+@inbox\.example\.edu$/);
  assert.match(recovery, /^[\w-]{43}$/);
  assert.ok(message().includes(alias) && !message().includes(recovery));
  assert.ok(!JSON.stringify([...tables.values()]).includes(email));
  const mapping = await exporter(request("/staff/allowlist-export", JSON.stringify({ addresses })));
  assert.equal(mapping.statusCode, 200);
  assert.deepEqual(JSON.parse(mapping.body!).results, [{ row: 1, status: "active", alias }]);
  t.diagnostic("CSV import, invitation, virtual passkey enrollment, alias copy and roster export passed");

  await chrome.click("#sign-out");
  await chrome.wait("sign-out", visible("#signed-out"));
  await chrome.click("#sign-in");
  await chrome.wait("passkey sign-in without a school address", visible("#signed-in"));
  assert.equal(await chrome.evaluate("document.querySelector('#alias').textContent"), alias);
  await chrome.click("#sign-out");
  await chrome.wait("second sign-out", visible("#signed-out"));
  await chrome.click("#school-otp summary");
  await chrome.wait("CAPTCHA instructions in the email-code form", visible("#email-code-captcha"));
  assert.ok(!await chrome.evaluate(visible("#otp-email")));
  assert.equal(await chrome.evaluate("document.querySelector('#email-code-verify').getAttribute('href')"), "/captcha.html");
  await chrome.navigate(`${origin}/?signin=email`);
  await chrome.wait("direct return opens the email field but cannot bypass CAPTCHA",
    `${visible("#otp-email")} && document.querySelector('#otp-send').disabled && ${visible("#email-code-captcha")}`);
  requireCaptcha = false;
  await chrome.navigate(`${origin}/captcha.html`);
  await chrome.wait("CAPTCHA completion page", visible('a[href="/?signin=email"]'));
  await chrome.click('a[href="/?signin=email"]');
  await chrome.wait("the CAPTCHA continuation opens and focuses the email field",
    `${visible("#otp-email")} && !document.querySelector('#otp-send').disabled && document.activeElement?.id === 'otp-email'`);
  assert.ok(await chrome.evaluate(visible("#otp-email-next")));
  const requestCode = async (address: string) => {
    await chrome.fill("#otp-email", address);
    await chrome.evaluate("document.querySelector('#otp-email').dispatchEvent(new Event('input'))");
    await chrome.click("#school-otp-send button");
    await chrome.wait("generic code request response", `${status}.includes('If this email address was invited')`);
  };
  const previouslySent = sent.length;
  requireCaptcha = true;
  await chrome.fill("#otp-email", email);
  await chrome.click("#school-otp-send button");
  await chrome.wait("expired verification keeps the entered address visible but disables sending",
    `${visible("#email-code-captcha")} && ${visible("#otp-email")} && document.querySelector('#otp-send').disabled`);
  assert.equal(await chrome.evaluate("document.querySelector('#otp-email').value"), email);
  assert.equal(sent.length, previouslySent);
  requireCaptcha = false;
  await chrome.wait("a new verification unlocks sending",
    "(window.dispatchEvent(new Event('focus')), !document.querySelector('#otp-send').disabled)");
  await requestCode("unknown@students.example.edu");
  assert.equal(sent.length, previouslySent);
  assert.equal(await chrome.evaluate("document.querySelector('#otp-target-email').textContent"), "unknown@students.example.edu");
  assert.ok(await chrome.evaluate("document.querySelector('#otp-resend').disabled"));
  await chrome.click("#otp-change-email");
  await chrome.wait("change email returns to the email input", visible("#otp-email"));
  await requestCode(email);
  assert.equal(sent.length, previouslySent + 1);
  assert.equal(await chrome.evaluate("document.querySelector('#otp-target-email').textContent"), email);
  const requestsAfterSend = codeRequests;
  await chrome.wait("disabled resend button with an inline countdown",
    "document.querySelector('#otp-resend').disabled && /Resend in \\d+s/.test(document.querySelector('#otp-resend').textContent)");
  await chrome.evaluate("document.querySelector('#otp-resend').click()");
  assert.equal(codeRequests, requestsAfterSend);
  await chrome.evaluate("window.originalDateNow = Date.now; Date.now = () => window.originalDateNow() + 61000");
  await chrome.wait("resend re-enabled after a minute",
    "!document.querySelector('#otp-resend').disabled && document.querySelector('#otp-resend').textContent === 'Resend code'");
  await chrome.evaluate("Date.now = window.originalDateNow; delete window.originalDateNow");
  const otp = /code is: (\d{8})/.exec(message())?.[1];
  assert.ok(otp);
  await chrome.fill("#school-code", otp);
  await chrome.click("#otp-verify");
  await chrome.wait("code sign-in to the same alias", visible("#signed-in"));
  assert.equal(await chrome.evaluate("document.querySelector('#alias').textContent"), alias);
  assert.ok(!await chrome.evaluate(visible("#add-passkey")));
  t.diagnostic("Passwordless sign-in, uninvited address suppression and school-email code fallback passed");

  const event: SESEvent = { Records: [{
    eventSource: "aws:ses", eventVersion: "1.0", ses: {
      mail: {
        timestamp: new Date().toISOString(), source: "auth@service.example.org", messageId: "synthetic-1",
        destination: [alias], headersTruncated: false, headers: [],
        commonHeaders: {
          from: ["auth@service.example.org"], returnPath: "auth@service.example.org",
          date: new Date().toUTCString(), messageId: "<synthetic-1@service.example.org>",
        },
      },
      receipt: {
        timestamp: new Date().toISOString(), processingTimeMillis: 0, recipients: [alias],
        spamVerdict: { status: "PASS" }, virusVerdict: { status: "PASS" }, dmarcVerdict: { status: "PASS" },
        spfVerdict: { status: "PASS" }, dkimVerdict: { status: "PASS" },
        action: {
          type: "Lambda", invocationType: "Event",
          functionArn: "arn:aws:lambda:us-east-1:111111111111:function:test-mail-processor",
        },
      },
    },
  }] };
  const raw = Buffer.from("Subject: Your Example service sign-in\r\nContent-Type: text/plain\r\n\r\n" +
    "Your verification code is: 725193\r\nhttps://service.example.org/sign-in/example\r\n" +
    '<img src="https://unapproved.example/image"> https://unapproved.example/redirect');
  const rich = Buffer.from("Subject: Example HTML verification\r\nContent-Type: text/html; charset=UTF-8\r\n\r\n" +
    "<h1>Continue to your account</h1><p>Your verification code is: <strong>725193</strong></p>" +
    '<a href="https://service.example.org/sign-in/example">Sign in</a>' +
    '<a href="https://unapproved.example/redirect">Unapproved</a><img src="https://unapproved.example/pixel">' +
    "<script>not a message</script>");
  const subscription = { endpoint: "https://fcm.googleapis.com/fcm/send/test-device" };
  await chrome.evaluate(`(() => {
    const data = ${JSON.stringify(subscription)};
    let active = null;
    Object.defineProperty(Notification, 'permission', { value: 'granted' });
    Notification.requestPermission = async () => 'granted';
    PushManager.prototype.getSubscription = async () => active;
    PushManager.prototype.subscribe = async () => active = {
      endpoint: data.endpoint, unsubscribe: async () => { active = null; return true; }
    };
  })()`);
  await chrome.wait("notification summary and collapsed settings below inbox", "document.querySelector('#push-state').textContent === 'Off' && " +
    "!document.querySelector('#passkey-settings').open && !document.querySelector('#alias-copy-settings').open && " +
    "Boolean(document.querySelector('#verification-emails').compareDocumentPosition(document.querySelector('#account-settings')) & Node.DOCUMENT_POSITION_FOLLOWING) && " +
    "Boolean(document.querySelector('#verification-emails').compareDocumentPosition(document.querySelector('#push-settings')) & Node.DOCUMENT_POSITION_FOLLOWING)");
  await chrome.click("#push-settings summary");
  await chrome.wait("notification settings with a real service worker", visible("#push-enable"));
  assert.match(await chrome.evaluate<string>("document.querySelector('#push-status').textContent"), /device is not registered/);
  await chrome.click("#push-enable");
  await chrome.wait("device registration", "document.querySelector('#push-status').textContent.includes('are on')");
  await chrome.click("#push-settings summary");
  assert.equal(await chrome.evaluate("document.querySelector('#push-state').textContent"), "On");
  const queued: string[] = [];
  let queueUnavailable = false;
  mock.method(SQSClient.prototype, "send", async (command: SendMessageCommand) => {
    assert.ok(command instanceof SendMessageCommand);
    assert.ok([...tables.entries()].some(([key, row]) => key.startsWith("messages/") && row.code === "725193"));
    if (queueUnavailable) throw new Error("Synthetic queue outage");
    queued.push(command.input.MessageBody!);
    return {};
  });
  let pushes = 0;
  mock.method(webPush, "sendNotification", async (target: typeof subscription, payload: unknown) => {
    assert.deepEqual(target, subscription);
    assert.equal(payload, null);
    pushes++;
  });
  let rawDeleted = false;
  mock.method(S3Client.prototype, "send", async (command: HeadObjectCommand | GetObjectCommand | DeleteObjectCommand) => {
    assert.match(command.input.Key!, /^mail\/synthetic-[12]$/);
    const message = command.input.Key!.endsWith("-2") ? rich : raw;
    if (command instanceof HeadObjectCommand) return { ContentLength: message.length, ETag: '"synthetic"' };
    if (command instanceof GetObjectCommand) return { Body: { transformToByteArray: async () => message } };
    assert.ok(command instanceof DeleteObjectCommand);
    rawDeleted = true;
    return {};
  });
  assert.deepEqual(await admit(event), { disposition: "CONTINUE" });
  await processMail(event);
  assert.ok(rawDeleted);
  assert.equal(queued.length, 1);
  assert.deepEqual(Object.keys(JSON.parse(queued[0])).sort(), ["expiresAt", "id"]);
  const pushJob = { Records: [{ body: queued[0] }] } as SQSEvent;
  tables.set("push/DEVICES#unrelated-account", { devices: [{
    endpoint: "https://fcm.googleapis.com/fcm/send/unrelated", epoch: 0, expiresAt: Math.floor(Date.now() / 1000) + 3600,
  }] });
  await chrome.click("#sign-out");
  await chrome.wait("sign-out before notification delivery", visible("#signed-out"));
  await notify(pushJob);
  assert.equal(pushes, 1);
  await chrome.click("#sign-in");
  await chrome.wait("passkey sign-in after the background notification", visible("#signed-in"));
  await chrome.wait("collapsed notification summary remembers enabled status", "document.querySelector('#push-state').textContent === 'On'");
  await chrome.click("#push-settings summary");
  await chrome.wait("notification settings remember the registered device", visible("#push-disable"));
  queueUnavailable = true;
  const secondEvent = structuredClone(event);
  secondEvent.Records[0].ses.mail.messageId = "synthetic-2";
  rawDeleted = false;
  await processMail(secondEvent);
  assert.ok(rawDeleted);
  assert.ok([...tables.entries()].some(([key, row]) => key.endsWith("#synthetic-2") && row.code === "725193"));
  t.diagnostic("Account-specific notification delivery after sign-out, opt-out, and inbox delivery during a queue outage passed");
  await chrome.click("#push-disable");
  await chrome.wait("notification opt-out", "document.querySelector('#push-status').textContent.includes('are off')");
  await notify(pushJob);
  assert.equal(pushes, 1);
  await chrome.click("#refresh-inbox");
  await chrome.wait("both plain-text and HTML-only verification emails appear in the inbox",
    "document.querySelectorAll('#messages article').length === 2 && document.querySelector('#messages code')?.textContent === '725193' && " +
    "document.querySelector('#messages a')?.href === 'https://service.example.org/sign-in/example'");
  assert.deepEqual(await chrome.evaluate("[...document.querySelectorAll('#messages article h3')].map(h => h.textContent).sort()"),
    ["Example HTML verification", "Your Example service sign-in"]);
  assert.ok(await chrome.evaluate("[...document.querySelectorAll('#messages article')].every(mail => mail.querySelector('.copy-code-btn') && /Expires in \\d+[ms]/.test(mail.querySelector('.expiry-pill')?.textContent ?? ''))"),
    "Each code message includes a copy button and live expiry countdown");
  assert.equal(await chrome.evaluate("document.querySelector('#messages article time').dateTime"),
    new Date(Math.floor(Date.parse(event.Records[0].ses.mail.timestamp) / 1000) * 1000).toISOString());
  assert.ok(await chrome.evaluate("[...document.querySelectorAll('.mail-body')].some(body => body.textContent.includes('<img src='))"));
  assert.ok(await chrome.evaluate("[...document.querySelectorAll('.mail-body')].some(body => /continue to your account/i.test(body.textContent))"));
  assert.ok(await chrome.evaluate("!document.querySelector('#messages img, #messages strong, #messages script') && " +
    "![...document.querySelectorAll('.mail-body')].some(body => body.textContent.includes('not a message')) && " +
    "[...document.querySelectorAll('#messages article')].every(mail => mail.querySelectorAll('a').length === 1 && " +
    "mail.querySelector('a').href === 'https://service.example.org/sign-in/example')"));
  const timestamp = Date.now();
  const clock = mock.method(Date, "now", () => timestamp + 901000);
  await chrome.click("#refresh-inbox");
  await chrome.wait("expired message disappears on inbox refresh", `${visible("#empty")} && !document.querySelector('#messages article')`);
  clock.mock.restore();
  t.diagnostic("SES-event admission, extraction of code and link, raw deletion and 15-minute inbox expiry passed");

  // Admin initiates a 7-day graceful rotation: portal displays both new & retiring addresses
  const rotated = await operate("rotate", { system: "default", graceDays: 7 });
  assert.equal(rotated.status, "rotated");
  assert.ok(rotated.expiresAt);
  await chrome.click("#refresh-inbox");
  await chrome.wait("rotation banner displays both new and previous aliases",
    `${visible("#alias-list .system-row-rotating")} && document.querySelector('#alias-list').textContent.includes(${JSON.stringify(alias)})`);
  const rotatedAlias = await chrome.evaluate<string>("document.querySelector('#alias-list .alias-inline .alias-value').textContent");
  assert.notEqual(rotatedAlias, alias);
  assert.deepEqual(await admit(event), { disposition: "CONTINUE" });
  const rotatedExport = await exporter(request("/staff/allowlist-export/default", JSON.stringify({ addresses })));
  assert.equal(rotatedExport.statusCode, 200);
  assert.deepEqual(JSON.parse(rotatedExport.body!).results, [{ row: 1, status: "active", alias: rotatedAlias, rotatingAlias: alias }]);

  // Admin ends grace window early via cutover -> old alias rejected, new alias active
  assert.equal((await operate("cutover", { system: "default" })).status, "cutover");
  await chrome.click("#refresh-inbox");
  await chrome.wait("cutover hides the retiring alias and restores single-alias view",
    `${visible("#alias-single")} && document.querySelector('#alias').textContent === ${JSON.stringify(rotatedAlias)}`);
  assert.deepEqual(await admit(event), { disposition: "STOP_RULE" });
  const newAliasEvent = structuredClone(event);
  newAliasEvent.Records[0].ses.mail.destination = [rotatedAlias];
  newAliasEvent.Records[0].ses.receipt.recipients = [rotatedAlias];
  assert.deepEqual(await admit(newAliasEvent), { disposition: "CONTINUE" });
  t.diagnostic("Two-phase alias rotation, dual-active portal banner, system-scoped export, and cutover passed");

  await chrome.click("#sign-out");
  await chrome.wait("sign out before printed recovery", visible("#signed-out"));
  await chrome.click("#recovery-disclosure summary");
  await chrome.fill("#code", recovery);
  await chrome.click("#toggle-code");
  assert.equal(await chrome.evaluate("document.querySelector('#code').type"), "text");
  await chrome.click("#code-form button[type='submit']");
  await chrome.wait("printed code enrolls a replacement passkey", visible("#recovery"));
  assert.equal(await chrome.evaluate("document.querySelector('#alias').textContent"), rotatedAlias);
  assert.notEqual(await chrome.evaluate("document.querySelector('#recovery-value').textContent"), recovery);
  assert.equal((await operate("revoke")).status, "revoked");
  await chrome.click("#refresh-inbox");
  await chrome.wait("revocation invalidates the signed-in browser", visible("#signed-out"));
  assert.deepEqual(await admit(newAliasEvent), { disposition: "STOP_RULE" });
  t.diagnostic("Printed recovery and revocation of the active browser session and inbound mail passed");
});
