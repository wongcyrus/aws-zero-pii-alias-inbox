import assert from "node:assert/strict";
import { test, mock } from "node:test";
import type { APIGatewayProxyEventV2, SESEvent } from "aws-lambda";
import { DeleteObjectCommand, GetObjectCommand, HeadObjectCommand, S3Client } from "@aws-sdk/client-s3";
import { mockAws } from "./fixtures/aws.js";

Object.assign(process.env, {
  AWS_REGION: "us-east-1",
  STATE_TABLE: "state",
  EPHEMERAL_TABLE: "ephemeral",
  MESSAGES_TABLE: "messages",
  RAW_BUCKET: "test-raw",
  MAC_KEY: "test-key",
  MAIL_DOMAIN: "inbox.example.edu",
  SCHOOL_DOMAINS: '["students.example.edu"]',
  ORIGIN: "https://mailbox.example.edu",
  RP_ID: "mailbox.example.edu",
  VERIFICATION_SENDER: "verify@inbox.example.edu",
  SCHOOL_EMAIL_OTP: "true",
  SYSTEMS: JSON.stringify([
    { id: "github", label: "GitHub Classroom" },
    { id: "cloud-lab", label: "Cloud Lab Portal" },
  ]),
  APPROVED_SENDERS: JSON.stringify([
    { system: "github", domain: "github.example.org", label: "GitHub Classroom", codeLength: 6, linkHosts: [], linkPathPrefixes: [] },
    { system: "cloud-lab", domain: "lab.example.org", label: "Cloud Lab Portal", codeLength: 6, linkHosts: [], linkPathPrefixes: [] },
  ]),
});

const { sent, tables } = mockAws();
const admin = await import("../src/admin.js");
const exporter = await import("../src/export-allowlist.js");
const student = await import("../src/student.js");
const inbound = await import("../src/inbound.js");

function request(path: string, body: unknown, pathParameters?: Record<string, string>): APIGatewayProxyEventV2 {
  return {
    version: "2.0", routeKey: `POST ${path}`, rawPath: path, rawQueryString: "", isBase64Encoded: false,
    headers: { origin: "https://mailbox.example.edu", "content-type": "application/json" },
    body: JSON.stringify(body),
    ...(pathParameters ? { pathParameters } : {}),
    requestContext: {
      accountId: "test", apiId: "test", domainName: "mailbox.example.edu", domainPrefix: "mailbox",
      http: { method: "POST", path, protocol: "HTTP/1.1", sourceIp: "127.0.0.1", userAgent: "test" },
      requestId: "req", routeKey: `POST ${path}`, stage: "$default", time: "", timeEpoch: 0,
    },
  };
}

function sesEvent(from: string, recipient: string, messageId: string): SESEvent {
  return {
    Records: [{
      eventSource: "aws:ses", eventVersion: "1.0", ses: {
        mail: {
          timestamp: new Date().toISOString(), source: from, messageId, destination: [recipient],
          headersTruncated: false, headers: [],
          commonHeaders: { from: [from], returnPath: from, date: new Date().toUTCString(), messageId: `<${messageId}@test>` },
        },
        receipt: {
          timestamp: new Date().toISOString(), processingTimeMillis: 0, recipients: [recipient],
          spamVerdict: { status: "PASS" }, virusVerdict: { status: "PASS" }, dmarcVerdict: { status: "PASS" },
          spfVerdict: { status: "PASS" }, dkimVerdict: { status: "PASS" },
          action: { type: "Lambda", invocationType: "Event", functionArn: "arn:aws:lambda:us-east-1:111111111111:function:test" },
        },
      },
    }],
  };
}

test("per-system aliases prevent cross-system correlation, enforce sender binding, and support two-phase rotation", async () => {
  const email = "student@students.example.edu";

  // Must specify a valid system when multiple systems are configured
  assert.equal((await admin.handler(request("/staff/allowlist", { action: "import", addresses: [email] }))).statusCode, 400);
  assert.equal((await admin.handler(request("/staff/allowlist", { action: "import", system: "unknown", addresses: [email] }))).statusCode, 400);

  // Import into system 1 (github) + invite
  const ghImport = JSON.parse((await admin.handler(request("/staff/allowlist", { action: "invite", system: "github", addresses: [email] }))).body!);
  assert.equal(ghImport.results[0].status, "added");
  assert.equal(ghImport.results[0].invite, "sent");

  // Import same real user into system 2 (cloud-lab) -> reuses account, creates distinct alias
  const labImport = JSON.parse((await admin.handler(request("/staff/allowlist", { action: "import", system: "cloud-lab", addresses: [email] }))).body!);
  assert.equal(labImport.results[0].status, "added");
  const labRepeat = JSON.parse((await admin.handler(request("/staff/allowlist", { action: "import", system: "cloud-lab", addresses: [email] }))).body!);
  assert.equal(labRepeat.results[0].status, "existing");

  // System-scoped export returns ONLY that system's alias
  const ghExport = JSON.parse((await exporter.handler(request("/staff/allowlist-export/github", { addresses: [email] }, { system: "github" }))).body!);
  const labExport = JSON.parse((await exporter.handler(request("/staff/allowlist-export/cloud-lab", { addresses: [email] }, { system: "cloud-lab" }))).body!);
  const ghAlias: string = ghExport.results[0].alias;
  const labAlias: string = labExport.results[0].alias;
  assert.ok(ghAlias && labAlias && ghAlias !== labAlias);
  assert.ok(!JSON.stringify(ghExport).includes(labAlias));
  assert.ok(!JSON.stringify(labExport).includes(ghAlias));

  // Activate account via email OTP
  const otpStart = JSON.parse((await student.handler(request("/api/email-code/start", { email }))).body!);
  const otp = /code is: (\d{8})/.exec(sent.at(-1)!.input.Content!.Simple!.Body!.Text!.Data!)![1];
  const login = await student.handler(request("/api/email-code/finish", { challenge: otpStart.challenge, email, code: otp }));
  assert.equal(login.statusCode, 200);
  const cookie = login.cookies![0].split(";")[0];

  // Cross-system inbound check: github sender -> github alias PASSES, cloud-lab sender -> github alias DROPPED
  assert.deepEqual(await inbound.admit(sesEvent("auth@github.example.org", ghAlias, "msg-gh-1")), { disposition: "CONTINUE" });
  assert.deepEqual(await inbound.admit(sesEvent("auth@lab.example.org", labAlias, "msg-lab-1")), { disposition: "CONTINUE" });
  assert.deepEqual(await inbound.admit(sesEvent("auth@lab.example.org", ghAlias, "msg-cross-1")), { disposition: "STOP_RULE" });
  assert.deepEqual(await inbound.admit(sesEvent("auth@github.example.org", labAlias, "msg-cross-2")), { disposition: "STOP_RULE" });

  // Clear the per-domain invite pacing slot before testing rotation --notify
  for (const [key, row] of tables) if (key.startsWith("ephemeral/RATE#SCHOOLINVITE#")) row.nextInviteAt = 0;

  // Graceful rotation (7-day dual-active grace window) on github with --notify
  const rotateRes = JSON.parse((await admin.handler(request("/staff/allowlist", {
    action: "rotate", system: "github", graceDays: 7, notify: true, addresses: [email],
  }))).body!);
  assert.equal(rotateRes.results[0].status, "rotated");
  assert.equal(rotateRes.results[0].notify, "sent");
  assert.ok(rotateRes.results[0].expiresAt);

  // Rerun graceful rotate -> idempotent already-rotating (never kills old alias prematurely!)
  const rotateAgain = JSON.parse((await admin.handler(request("/staff/allowlist", {
    action: "rotate", system: "github", graceDays: 7, addresses: [email],
  }))).body!);
  assert.equal(rotateAgain.results[0].status, "already-rotating");

  // During grace window: export returns BOTH active new alias AND rotating old alias (never cloud-lab!)
  const ghExportRotating = JSON.parse((await exporter.handler(request("/staff/allowlist-export/github", { addresses: [email] }, { system: "github" }))).body!);
  const newGhAlias: string = ghExportRotating.results[0].alias;
  assert.notEqual(newGhAlias, ghAlias);
  assert.equal(ghExportRotating.results[0].rotatingAlias, ghAlias);

  // During grace window: BOTH new and old github aliases accept github mail, cloud-lab untouched
  assert.deepEqual(await inbound.admit(sesEvent("auth@github.example.org", newGhAlias, "msg-gh-new")), { disposition: "CONTINUE" });
  assert.deepEqual(await inbound.admit(sesEvent("auth@github.example.org", ghAlias, "msg-gh-old")), { disposition: "CONTINUE" });
  assert.deepEqual(await inbound.admit(sesEvent("auth@lab.example.org", labAlias, "msg-lab-2")), { disposition: "CONTINUE" });

  // Process a message to the retiring alias, a general plain-text email, AND a Cognito multipart/alternative with empty text/plain + HTML body
  const rawOld = Buffer.from("Subject: Authorize email change\r\nContent-Type: text/plain\r\n\r\nYour verification code is: 884120");
  const rawNotice = Buffer.from("Subject: Welcome to Cloud Lab\r\nContent-Type: text/plain\r\n\r\nYour account is ready to use.");
  const rawMultipart = Buffer.from(
    'Subject: Your authentication code\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary="b1"\r\n\r\n' +
    '--b1\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n\r\n' +
    '--b1\r\nContent-Type: text/html; charset=UTF-8\r\n\r\n' +
    '<html><head><style>body{color:red}</style></head><body><p>Your authentication code is <strong>123456</strong>.</p><script>bad()</script></body></html>\r\n--b1--',
  );
  mock.method(S3Client.prototype, "send", async (cmd: HeadObjectCommand | GetObjectCommand | DeleteObjectCommand) => {
    const raw = cmd.input.Key?.includes("msg-lab-notice") ? rawNotice
      : cmd.input.Key?.includes("msg-gh-multipart") ? rawMultipart : rawOld;
    if (cmd instanceof HeadObjectCommand) return { ContentLength: raw.length, ETag: '"e"' };
    if (cmd instanceof GetObjectCommand) return { Body: { transformToByteArray: async () => raw } };
    return {};
  });
  await inbound.processMail(sesEvent("auth@github.example.org", ghAlias, "msg-gh-old"));
  await inbound.processMail(sesEvent("auth@lab.example.org", labAlias, "msg-lab-notice"));
  await inbound.processMail(sesEvent("auth@github.example.org", newGhAlias, "msg-gh-multipart"));

  const inboxReq = request("/api/inbox", {});
  inboxReq.requestContext.http.method = "GET";
  inboxReq.cookies = [cookie];
  const inboxData = JSON.parse((await student.handler(inboxReq)).body!);
  assert.equal(inboxData.aliases.length, 2);
  const ghView = inboxData.aliases.find((a: { system: string }) => a.system === "github");
  assert.equal(ghView.address, newGhAlias);
  assert.equal(ghView.previous.address, ghAlias);
  const retiringMsg = inboxData.messages.find((m: { recipient?: string }) => m.recipient === ghAlias);
  const noticeMsg = inboxData.messages.find((m: { recipient?: string }) => m.recipient === labAlias);
  const multipartMsg = inboxData.messages.find((m: { recipient?: string }) => m.recipient === newGhAlias);
  assert.equal(retiringMsg.retiring, true);
  assert.equal(noticeMsg.subject, "Welcome to Cloud Lab");
  assert.equal(noticeMsg.code, undefined);
  assert.equal(multipartMsg.code, "123456");
  assert.match(multipartMsg.body, /Your authentication code is 123456/);
  assert.doesNotMatch(multipartMsg.body, /color:red|bad\(\)/);

  process.env.PULL_VERIFICATION_ONLY = "true";
  try {
    await inbound.processMail(sesEvent("auth@lab.example.org", labAlias, "msg-lab-notice-pull"));
    await inbound.processMail(sesEvent("auth@github.example.org", newGhAlias, "msg-gh-multipart-pull"));
    const stored = [...tables.values()];
    assert.ok(!stored.some(row => String(row.sk).endsWith("#msg-lab-notice-pull")));
    const verification = stored.find(row => String(row.sk).endsWith("#msg-gh-multipart-pull"));
    assert.equal(verification?.code, "123456");
    assert.ok(!("subject" in verification!) && !("body" in verification!));
  } finally {
    delete process.env.PULL_VERIFICATION_ONLY;
  }

  // Automatic cutover once grace window expires (clock forward 8 days)
  const baseNow = Date.now();
  const clock = mock.method(Date, "now", () => baseNow + 8 * 86400 * 1000);
  assert.deepEqual(await inbound.admit(sesEvent("auth@github.example.org", ghAlias, "msg-gh-expired")), { disposition: "STOP_RULE" });
  assert.deepEqual(await inbound.admit(sesEvent("auth@github.example.org", newGhAlias, "msg-gh-still-ok")), { disposition: "CONTINUE" });
  const afterExpiryExport = JSON.parse((await exporter.handler(request("/staff/allowlist-export/github", { addresses: [email] }, { system: "github" }))).body!);
  assert.equal(afterExpiryExport.results[0].alias, newGhAlias);
  assert.equal(afterExpiryExport.results[0].rotatingAlias, undefined);
  clock.mock.restore();

  // Admin early cutover & immediate emergency rotation
  const cutoverRes = JSON.parse((await admin.handler(request("/staff/allowlist", { action: "cutover", system: "github", addresses: [email] }))).body!);
  assert.equal(cutoverRes.results[0].status, "cutover");
  assert.deepEqual(await inbound.admit(sesEvent("auth@github.example.org", ghAlias, "msg-gh-cutover")), { disposition: "STOP_RULE" });

  const emergencyRes = JSON.parse((await admin.handler(request("/staff/allowlist", { action: "rotate", system: "github", graceDays: 0, addresses: [email] }))).body!);
  assert.equal(emergencyRes.results[0].status, "rotated");
  assert.equal(emergencyRes.results[0].expiresAt, undefined);
  assert.deepEqual(await inbound.admit(sesEvent("auth@github.example.org", newGhAlias, "msg-gh-killed")), { disposition: "STOP_RULE" });

  // System-specific revoke disables ONLY github; cloud-lab remains active!
  const revokeGh = JSON.parse((await admin.handler(request("/staff/allowlist", { action: "revoke", system: "github", addresses: [email] }))).body!);
  assert.equal(revokeGh.results[0].status, "revoked");
  const afterRevokeGh = JSON.parse((await exporter.handler(request("/staff/allowlist-export/github", { addresses: [email] }, { system: "github" }))).body!);
  assert.equal(afterRevokeGh.results[0].status, "disabled");
  assert.deepEqual(await inbound.admit(sesEvent("auth@lab.example.org", labAlias, "msg-lab-still-live")), { disposition: "CONTINUE" });

  // Global account revoke kills cloud-lab too
  const globalRevoke = JSON.parse((await admin.handler(request("/staff/allowlist", { action: "revoke", addresses: [email] }))).body!);
  assert.equal(globalRevoke.results[0].status, "revoked");
  assert.deepEqual(await inbound.admit(sesEvent("auth@lab.example.org", labAlias, "msg-lab-dead")), { disposition: "STOP_RULE" });
  assert.ok(!JSON.stringify([...tables.values()]).includes(email));
});
