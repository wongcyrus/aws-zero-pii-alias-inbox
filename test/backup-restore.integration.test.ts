import assert from "node:assert/strict";
import { createHash, createHmac, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { mkdtemp, readFile, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, mock } from "node:test";
import type { APIGatewayProxyEventV2, SESEvent } from "aws-lambda";
import { GenerateMacCommand, KMSClient } from "@aws-sdk/client-kms";
import { isoCBOR } from "@simplewebauthn/server/helpers";
import { mockAws } from "./fixtures/aws.js";
import { spreadsheetCell } from "../scripts/allowlist-client.js";
import { writeExport } from "../scripts/export-file.js";
import {
  decryptBackup, encryptBackup, prepareRestoreItems, readMappingCsv, writePrivateFile,
} from "../scripts/state-backup.js";
import type { BackupPayload } from "../scripts/state-backup.js";

Object.assign(process.env, {
  AWS_REGION: "us-east-1",
  STATE_TABLE: "state",
  EPHEMERAL_TABLE: "ephemeral",
  MESSAGES_TABLE: "messages",
  RAW_BUCKET: "test-raw",
  MAC_KEY: "kms-key-account-a",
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

// Override KMS mock so we can simulate switching from Account A's KMS key to Account B's brand-new KMS key.
let activeKmsSecret = "account-a-kms-hmac-secret";
mock.method(KMSClient.prototype, "send", async (command: GenerateMacCommand) => {
  assert.ok(command instanceof GenerateMacCommand);
  return { Mac: createHmac("sha256", activeKmsSecret).update(command.input.Message!).digest() };
});

const admin = await import("../src/admin.js");
const exporter = await import("../src/export-allowlist.js");
const student = await import("../src/student.js");
const inbound = await import("../src/inbound.js");

const rp = createHash("sha256").update("mailbox.example.edu").digest();
const encode = (data: Uint8Array) => Buffer.from(data).toString("base64url");
const decode = (data: string) => Buffer.from(data, "base64url");
const makeClientData = (type: string, challenge: string) => Buffer.from(JSON.stringify({ type, challenge, origin: "https://mailbox.example.edu" }));
const sha256 = (data: Buffer) => createHash("sha256").update(data).digest();

function request(path: string, body: unknown, method = "POST", cookie?: string, pathParameters?: Record<string, string>): APIGatewayProxyEventV2 {
  return {
    version: "2.0", routeKey: `${method} ${path}`, rawPath: path, rawQueryString: "", isBase64Encoded: false,
    headers: { origin: "https://mailbox.example.edu", "content-type": "application/json" },
    ...(method === "POST" ? { body: JSON.stringify(body) } : {}),
    ...(cookie ? { cookies: [cookie] } : {}),
    ...(pathParameters ? { pathParameters } : {}),
    requestContext: {
      accountId: "test", apiId: "test", domainName: "mailbox.example.edu", domainPrefix: "mailbox",
      http: { method, path, protocol: "HTTP/1.1", sourceIp: "127.0.0.1", userAgent: "test" },
      requestId: "req", routeKey: `${method} ${path}`, stage: "$default", time: "", timeEpoch: 0,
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

async function enrollPasskey(proof: { token: string; email?: string; purpose?: "code-recovery" }) {
  const start = await student.handler(request("/api/passkey/register/start", proof));
  assert.equal(start.statusCode, 200, start.body);
  const { ceremony, options } = JSON.parse(start.body!);
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const jwk = publicKey.export({ format: "jwk" });
  const cose = isoCBOR.encode(new Map<number, number | Uint8Array>([
    [1, 2], [3, -7], [-1, 1], [-2, decode(jwk.x!)], [-3, decode(jwk.y!)],
  ]));
  const credential = randomBytes(32);
  const id = encode(credential);
  const authData = Buffer.concat([rp, Buffer.from([0x45]), Buffer.alloc(20), Buffer.from([0, credential.length]), credential, cose]);
  const attestation = isoCBOR.encode(new Map<string, Parameters<typeof isoCBOR.encode>[0]>([
    ["fmt", "none"], ["attStmt", new Map()], ["authData", authData],
  ]));
  const response = {
    id, rawId: id, type: "public-key", clientExtensionResults: {},
    response: { clientDataJSON: encode(makeClientData("webauthn.create", options.challenge)), attestationObject: encode(attestation) },
  };
  const finish = await student.handler(request("/api/passkey/register/finish", { ceremony, response, ...(proof.email ? { email: proof.email } : {}) }));
  assert.equal(finish.statusCode, 200, finish.body);
  return { privateKey, id, userHandle: options.user.id, ...JSON.parse(finish.body!), cookie: finish.cookies![0].split(";")[0] };
}

async function passkeyLogin(device: { privateKey: ReturnType<typeof generateKeyPairSync>["privateKey"]; id: string; userHandle: string }, counter: number) {
  const start = await student.handler(request("/api/passkey/login/start", {}));
  assert.equal(start.statusCode, 200, start.body);
  const { ceremony, options } = JSON.parse(start.body!);
  const clientDataJSON = makeClientData("webauthn.get", options.challenge);
  const counterBytes = Buffer.alloc(4);
  counterBytes.writeUInt32BE(counter);
  const authenticatorData = Buffer.concat([rp, Buffer.from([0x05]), counterBytes]);
  const signature = sign("sha256", Buffer.concat([authenticatorData, sha256(clientDataJSON)]), device.privateKey);
  return student.handler(request("/api/passkey/login/finish", {
    ceremony,
    response: {
      id: device.id, rawId: device.id, type: "public-key", clientExtensionResults: {},
      response: {
        clientDataJSON: encode(clientDataJSON), authenticatorData: encode(authenticatorData),
        signature: encode(signature), userHandle: device.userHandle,
      },
    },
  }));
}

function durableStateSnapshot() {
  return [...tables.entries()]
    .filter(([key]) => key.startsWith("state/"))
    .map(([, item]) => structuredClone(item));
}

function restoreStateItems(items: Record<string, unknown>[]) {
  for (const item of items) {
    tables.set(`state/${item.pk}`, structuredClone(item));
  }
}

test("full DR integration: multi-system enroll, rotate, offline encrypted backup, wipe + new KMS key, restore, and live auth/mail", async () => {
  const email = "student@students.example.edu";
  const dir = await mkdtemp(join(tmpdir(), "alias-dr-integration-"));
  try {
    // 1. Provision across two systems and enroll passkey under Account A's KMS key
    const inviteRes = await admin.handler(request("/staff/allowlist", { action: "invite", system: "github", addresses: [email] }));
    assert.equal(inviteRes.statusCode, 200);
    const inviteToken = /#verify=([\w-]{43})/.exec(sent.at(-1)!.input.Content!.Simple!.Body!.Text!.Data!)![1];
    assert.equal((await admin.handler(request("/staff/allowlist", { action: "import", system: "cloud-lab", addresses: [email] }))).statusCode, 200);

    const passkey = await enrollPasskey({ token: inviteToken, email });
    assert.ok(passkey.recoveryCode);

    // Start a 7-day graceful rotation on github so dual-active rotation state is also backed up & restored
    const rotateRes = JSON.parse((await admin.handler(request("/staff/allowlist", {
      action: "rotate", system: "github", graceDays: 7, addresses: [email],
    }))).body!);
    assert.equal(rotateRes.results[0].status, "rotated");

    // Seed an ephemeral mailbox message (should NOT be included in the offline state backup)
    tables.set("messages/acct-ephemeral/123#msg", { pk: "acct-ephemeral", sk: "123#msg", code: "999999", expiresAt: Math.floor(Date.now() / 1000) + 900 });

    // Export system-scoped mapping CSV for github (includes both active & rotating alias)
    const ghExport = JSON.parse((await exporter.handler(request("/staff/allowlist-export/github", { addresses: [email] }, "POST", undefined, { system: "github" }))).body!);
    const labExport = JSON.parse((await exporter.handler(request("/staff/allowlist-export/cloud-lab", { addresses: [email] }, "POST", undefined, { system: "cloud-lab" }))).body!);
    const newGhAlias: string = ghExport.results[0].alias;
    const oldGhAlias: string = ghExport.results[0].rotatingAlias;
    const labAlias: string = labExport.results[0].alias;
    assert.ok(newGhAlias && oldGhAlias && labAlias);

    const outDir = join(dir, "outputs");
    await writeExport(outDir, "github-map.csv", [
      [newGhAlias, email, "active"].map(spreadsheetCell).join(","),
      [oldGhAlias, email, "rotating"].map(spreadsheetCell).join(","),
    ]);

    // 2. Take encrypted offline backup of durable Accounts state only (no mailbox!)
    const passphrase = "offline-dr-test-passphrase-2026";
    const backupPayload: BackupPayload = {
      version: 1,
      createdAt: new Date().toISOString(),
      stackName: "StudentMailbox",
      region: "us-east-1",
      accountId: "111111111111",
      tableName: "state",
      kmsKeyId: "kms-key-account-a",
      config: { webDomain: "mailbox.example.edu", mailDomain: "inbox.example.edu" },
      accountsItems: durableStateSnapshot(),
    };
    assert.ok(!JSON.stringify(backupPayload).includes("999999"), "Backup excludes ephemeral mailbox messages");
    const backupFile = join(dir, "backups", "state.bak.enc");
    await writePrivateFile(backupFile, encryptBackup(backupPayload, passphrase));
    assert.equal((await stat(backupFile)).mode & 0o777, 0o600);
    const rawCiphertext = await readFile(backupFile, "utf8");
    assert.ok(!rawCiphertext.includes(newGhAlias) && !rawCiphertext.includes(email));

    // 3A. Test SAME-ACCOUNT restore after total table wipe (no mapping CSV needed)
    tables.clear();
    assert.equal((await passkeyLogin(passkey, 1)).statusCode, 400);
    assert.deepEqual(await inbound.admit(sesEvent("auth@github.example.org", newGhAlias, "pre-restore")), { disposition: "STOP_RULE" });

    const decryptedSame = decryptBackup(rawCiphertext, passphrase);
    const samePlan = await prepareRestoreItems(decryptedSame, { targetKmsKeyId: "kms-key-account-a" });
    assert.equal(samePlan.rekeyed, false);
    restoreStateItems(samePlan.items);

    const sameLogin = await passkeyLogin(passkey, 1);
    assert.equal(sameLogin.statusCode, 200, "Existing passkey works immediately after same-account restore");

    // 3B. Test CROSS-ACCOUNT DR: wipe all tables + switch to a brand-new AWS KMS key
    tables.clear();
    activeKmsSecret = "account-b-brand-new-kms-hmac-secret";
    const decryptedCross = decryptBackup(rawCiphertext, passphrase);
    await assert.rejects(
      () => prepareRestoreItems(decryptedCross, { targetKmsKeyId: "kms-key-account-b" }),
      /mapping CSV/,
    );

    const mappings = await readMappingCsv(join(outDir, "github-map.csv"));
    const crossPlan = await prepareRestoreItems(decryptedCross, {
      targetKmsKeyId: "kms-key-account-b",
      extraMappings: mappings,
    });
    assert.equal(crossPlan.rekeyed, true);
    assert.equal(crossPlan.rekeyedCount, 1);
    assert.equal(crossPlan.unmatchedAccounts, 0);
    restoreStateItems(crossPlan.items);

    // 4. Verify EVERYTHING works in the brand-new AWS account with the new KMS key:
    // (a) Existing WebAuthn passkey still signs in seamlessly!
    const crossLogin = await passkeyLogin(passkey, 2);
    assert.equal(crossLogin.statusCode, 200, crossLogin.body);
    const crossCookie = crossLogin.cookies![0].split(";")[0];

    // (b) Inbox shows BOTH systems AND the active github rotation state, with zero restored mailbox messages
    const inboxRes = await student.handler(request("/api/inbox", undefined, "GET", crossCookie));
    assert.equal(inboxRes.statusCode, 200, inboxRes.body);
    const inboxData = JSON.parse(inboxRes.body!);
    assert.equal(inboxData.messages.length, 0);
    assert.equal(inboxData.aliases.length, 2);
    const restoredGh = inboxData.aliases.find((a: { system: string }) => a.system === "github");
    const restoredLab = inboxData.aliases.find((a: { system: string }) => a.system === "cloud-lab");
    assert.equal(restoredGh.address, newGhAlias);
    assert.equal(restoredGh.previous.address, oldGhAlias);
    assert.equal(restoredLab.address, labAlias);

    // (c) Email-code OTP sign-in works with the newly re-keyed KMS HMAC!
    const otpStart = JSON.parse((await student.handler(request("/api/email-code/start", { email }))).body!);
    const otp = /code is: (\d{8})/.exec(sent.at(-1)!.input.Content!.Simple!.Body!.Text!.Data!)?.[1];
    assert.ok(otp, "OTP email was sent using re-keyed WL# HMAC under Account B's KMS key");
    const otpFinish = await student.handler(request("/api/email-code/finish", { challenge: otpStart.challenge, email, code: otp }));
    assert.equal(otpFinish.statusCode, 200, otpFinish.body);

    // (d) Alias copy email works with the newly re-keyed KMS HMAC!
    const copyRes = await student.handler(request("/api/email/alias", { email }, "POST", crossCookie));
    assert.equal(copyRes.statusCode, 200, copyRes.body);
    const copyBody = sent.at(-1)!.input.Content!.Simple!.Body!.Text!.Data!;
    assert.ok(copyBody.includes(newGhAlias) && copyBody.includes(labAlias));

    // (e) Inbound SES mail enforces per-system binding AND dual-active rotation window after restore!
    assert.deepEqual(await inbound.admit(sesEvent("auth@github.example.org", newGhAlias, "post-dr-1")), { disposition: "CONTINUE" });
    assert.deepEqual(await inbound.admit(sesEvent("auth@github.example.org", oldGhAlias, "post-dr-2")), { disposition: "CONTINUE" });
    assert.deepEqual(await inbound.admit(sesEvent("auth@lab.example.org", labAlias, "post-dr-3")), { disposition: "CONTINUE" });
    assert.deepEqual(await inbound.admit(sesEvent("auth@lab.example.org", newGhAlias, "post-dr-cross")), { disposition: "STOP_RULE" });

    // (f) System-scoped export works under the new KMS key for BOTH systems without cross-system leakage!
    const postGhExport = JSON.parse((await exporter.handler(request("/staff/allowlist-export/github", { addresses: [email] }, "POST", undefined, { system: "github" }))).body!);
    const postLabExport = JSON.parse((await exporter.handler(request("/staff/allowlist-export/cloud-lab", { addresses: [email] }, "POST", undefined, { system: "cloud-lab" }))).body!);
    assert.deepEqual(postGhExport.results, [{ row: 1, status: "active", alias: newGhAlias, rotatingAlias: oldGhAlias }]);
    assert.deepEqual(postLabExport.results, [{ row: 1, status: "active", alias: labAlias }]);

    // (g) Printed recovery code from before the disaster STILL works to enroll a replacement passkey!
    const recovered = await enrollPasskey({ purpose: "code-recovery", token: passkey.recoveryCode });
    assert.notEqual(recovered.recoveryCode, passkey.recoveryCode);
    assert.equal((await passkeyLogin(recovered, 1)).statusCode, 200);
    assert.equal((await passkeyLogin(passkey, 3)).statusCode, 400, "Old passkey invalidated after recovery");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
