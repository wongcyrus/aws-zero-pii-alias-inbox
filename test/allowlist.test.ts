import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { afterEach, beforeEach, mock, test } from "node:test";
import type { APIGatewayProxyEventV2 } from "aws-lambda";
import { isoCBOR } from "@simplewebauthn/server/helpers";
import { mockAws } from "./fixtures/aws.js";

Object.assign(process.env, {
  AWS_REGION: "us-east-1", STATE_TABLE: "state", EPHEMERAL_TABLE: "ephemeral", MESSAGES_TABLE: "messages",
  MAC_KEY: "test-key", MAIL_DOMAIN: "inbox.example.edu", SCHOOL_DOMAINS: '["students.example.edu","students.other.example.edu"]',
  ORIGIN: "https://mailbox.example.edu", RP_ID: "mailbox.example.edu",
  VERIFICATION_SENDER: "verify@inbox.example.edu", SCHOOL_EMAIL_RECOVERY: "false",
  SCHOOL_EMAIL_OTP: "true",
});
const admin = await import("../src/admin.js");
const student = await import("../src/student.js");
const exporter = await import("../src/export-allowlist.js");
let tables: ReturnType<typeof mockAws>["tables"];
let sent: ReturnType<typeof mockAws>["sent"];
beforeEach(() => { ({ tables, sent } = mockAws()); });
afterEach(() => mock.restoreAll());

function request(path: string, input: unknown, origin = "https://mailbox.example.edu") {
  const event: APIGatewayProxyEventV2 = {
    version: "2.0", routeKey: `POST ${path}`, rawPath: path, rawQueryString: "", isBase64Encoded: false,
    headers: { origin, "content-type": "application/json" }, body: JSON.stringify(input),
    requestContext: {
      accountId: "111111111111", apiId: "test-api", domainName: "mailbox.example.edu", domainPrefix: "mailbox",
      http: { method: "POST", path, protocol: "HTTP/2", sourceIp: "192.0.2.1", userAgent: "test" },
      requestId: "request", routeKey: `POST ${path}`, stage: "$default", time: "", timeEpoch: 0,
    },
  };
  return event;
}
const email = "student@students.example.edu";
const batch = (action: string, addresses = [email]) =>
  admin.handler(request("/staff/allowlist", { action, addresses }));
const start = (address: string, purpose = "enroll") =>
  student.handler(request("/api/email/start", { email: address, purpose }));
const startOtp = (address: string) => student.handler(request("/api/email-code/start", { email: address }));
const completeOtp = (challenge: string, code: string, address = email) =>
  student.handler(request("/api/email-code/finish", { challenge, code, email: address }));
const latestOtp = () => /code is: ([0-9]{8})/.exec(sent.at(-1)?.input.Content?.Simple?.Body?.Text?.Data ?? "")?.[1];

test("an import assigns a reserved alias once and persists neither the email nor the key", async () => {
  assert.deepEqual(JSON.parse((await batch("import", [email, "outside@example.net"])).body!), {
    results: [{ row: 1, status: "added" }, { row: 2, status: "invalid" }],
  });
  const entries = [...tables.entries()];
  assert.equal(entries.length, 3);
  assert.ok(entries.some(([key]) => /^state\/WL#v1#[A-Za-z0-9_-]{43}$/.test(key)));
  assert.ok(entries.some(([key]) => /^state\/ALIAS#(?:[a-z]+-){4}[a-z]+@inbox.example.edu$/.test(key)));
  const serialised = JSON.stringify(entries);
  assert.ok(!serialised.includes(email));
  assert.ok(!serialised.includes("non-production-test-key"));
  assert.equal(JSON.parse((await batch("import", [" STUDENT@STUDENTS.EXAMPLE.EDU "])).body!).results[0].status, "existing");
  assert.equal(JSON.stringify([...tables.entries()]), serialised);
});

test("students cannot request enrollment even after a teacher has reserved their alias", async () => {
  await batch("import");
  const unknown = await start("unknown@students.example.edu");
  const outside = await start("unknown@elsewhere.example");
  const reserved = await start(email);
  assert.equal(reserved.statusCode, 403);
  assert.equal(reserved.body, unknown.body);
  assert.equal(reserved.body, outside.body);
  assert.equal(sent.length, 0);
});

test("teacher invitation lasts a week and rerunning a batch does not send duplicate mail", async () => {
  await batch("invite");
  await batch("invite", ["unknown@elsewhere.example"]);
  const repeated = await batch("invite");
  assert.deepEqual(JSON.parse(repeated.body!).results, [{ row: 1, status: "existing", invite: "already-issued" }]);
  assert.equal(JSON.parse((await batch("resend-invite")).body!).results[0].invite, "throttled");
  assert.equal(sent.length, 1);
  assert.deepEqual(sent[0].input.Destination?.ToAddresses, [email]);
  const text = sent[0].input.Content?.Simple?.Body?.Text?.Data;
  const token = /#verify=([A-Za-z0-9_-]{43})/.exec(text ?? "")?.[1];
  assert.ok(token);
  assert.match(text ?? "", /expires in 7 days/);
  const verification = [...tables.values()].find((item) => item.purpose === "enroll");
  assert.ok(Number(verification?.expiresAt) >= Math.floor(Date.now() / 1000) + 6 * 86400);
  const persisted = JSON.stringify([...tables.entries()]);
  assert.ok(!persisted.includes(email));
  assert.ok(!persisted.includes(token));
  assert.ok(!text?.includes("@inbox.example.edu"));
});

test("revoked addresses are ignored, including after a repeated import", async () => {
  await batch("import");
  assert.equal(JSON.parse((await batch("revoke")).body!).results[0].status, "revoked");
  assert.equal(JSON.parse((await batch("import")).body!).results[0].status, "disabled");
  assert.equal((await start(email)).statusCode, 403);
  assert.deepEqual(JSON.parse((await batch("invite")).body!).results, [{ row: 1, status: "disabled" }]);
  assert.equal(sent.length, 0);
});

test("staff batch invites send only to eligible school addresses and never return the address or alias", async () => {
  assert.equal((await batch("invite", [email, "unlisted@outside.example"])).statusCode, 400);
  assert.deepEqual(JSON.parse((await batch("invite", ["unlisted@outside.example"])).body!).results, [{ row: 1, status: "invalid" }]);
  const result = await batch("invite");
  assert.deepEqual(JSON.parse(result.body!).results, [{ row: 1, status: "added", invite: "sent" }]);
  assert.equal(sent.length, 1);
  assert.deepEqual(sent[0].input.Destination?.ToAddresses, [email]);
  assert.ok(!result.body?.includes(email));
});

test("separate requests share the same school pacing slot but different schools do not", async () => {
  const second = "second@students.example.edu";
  const otherSchool = "other@students.other.example.edu";
  const firstResults = await Promise.all([batch("invite"), batch("invite", [second])]);
  const states = firstResults.map((result) => JSON.parse(result.body!).results[0].invite);
  assert.deepEqual([...states].sort(), ["paced", "sent"]);
  const waiting = [email, second][states.indexOf("paced")];
  assert.equal(sent.length, 1);
  assert.equal(JSON.parse((await batch("invite", [otherSchool])).body!).results[0].invite, "sent");
  for (const [key, state] of tables) {
    if (key.startsWith("ephemeral/RATE#SCHOOLINVITE#")) state.nextInviteAt = Date.now() - 1;
  }
  assert.equal(JSON.parse((await batch("invite", [waiting])).body!).results[0].invite, "sent");
  assert.equal(sent.length, 3);
});

test("the roster export returns only matched aliases by row and never echoes school addresses or changes state", async () => {
  const revoked = "revoked@students.example.edu";
  await batch("import", [email, revoked]);
  await batch("revoke", [revoked]);
  const alias = [...tables.values()].find((item) => item.status === "pending")?.alias;
  assert.ok(alias);
  const previous = JSON.stringify([...tables.entries()]);
  const result = await exporter.handler(request("/staff/allowlist-export", {
    addresses: [" STUDENT@STUDENTS.EXAMPLE.EDU ", "missing@students.example.edu", revoked, "other@example.net"],
  }));
  assert.equal(result.statusCode, 200);
  assert.equal(result.headers?.["cache-control"], "no-store");
  assert.deepEqual(JSON.parse(result.body!), { results: [
    { row: 1, status: "pending", alias }, { row: 2, status: "missing" },
    { row: 3, status: "disabled" }, { row: 4, status: "invalid" },
  ] });
  assert.ok(!result.body?.includes(email));
  assert.equal(JSON.stringify([...tables.entries()]), previous);
  assert.equal(sent.length, 0);
});

test("origin checks and default-disabled school email recovery are enforced", async () => {
  await batch("import");
  assert.equal((await student.handler(request("/api/email/start", { email }, "https://unknown.example"))).statusCode, 400);
  assert.equal((await start(email, "email-recovery")).statusCode, 403);
  assert.equal(sent.length, 0);
});

test("school-email codes activate only teacher-invited addresses, and cannot be reused", async () => {
  await batch("import");
  const noInvite = await startOtp(email);
  assert.equal(noInvite.statusCode, 202);
  assert.equal(sent.length, 0);
  assert.equal((await completeOtp(JSON.parse(noInvite.body!).challenge, "00000000")).statusCode, 400);
  const existing = JSON.parse((await batch("invite")).body!);
  assert.equal(existing.results[0].status, "existing");
  const { challenge, message } = JSON.parse((await startOtp(email)).body!);
  assert.equal(message, JSON.parse(noInvite.body!).message);
  const code = latestOtp()!;
  assert.ok(code);
  const stateBeforeLogin = JSON.stringify([...tables.values()]);
  assert.ok(!stateBeforeLogin.includes(code));
  assert.ok(!stateBeforeLogin.includes(email));
  const firstLogin = await completeOtp(challenge, code);
  assert.equal(firstLogin.statusCode, 200, firstLogin.body);
  assert.match(firstLogin.cookies![0], /Max-Age=3600/);
  const account = [...tables.values()].find((item) => item.alias);
  assert.equal(JSON.parse(firstLogin.body!).alias, account?.alias);
  assert.equal(account?.status, "active");
  assert.equal(account?.otpOnly, true);
  assert.equal((await completeOtp(challenge, code)).statusCode, 400);
  const setup = request("/api/passkey/register/start", { purpose: "add" });
  setup.cookies = [firstLogin.cookies![0].split(";")[0]];
  assert.equal((await student.handler(setup)).statusCode, 200);
  await batch("revoke");
  assert.equal((await student.handler(setup)).statusCode, 401);
});

test("codes expire, lock after five guesses, and school-email sends have an hourly cap", async () => {
  await batch("invite");
  const { challenge } = JSON.parse((await startOtp(email)).body!);
  const code = latestOtp()!;
  assert.ok(code);
  const wrong = code === "00000000" ? "00000001" : "00000000";
  for (let i = 0; i < 5; i++) assert.equal((await completeOtp(challenge, wrong)).statusCode, 400);
  assert.equal((await completeOtp(challenge, code)).statusCode, 400);
  const priorSendCount = sent.length;
  await startOtp(email);
  assert.equal(sent.length, priorSendCount);
  for (let i = 0; i < 5; i++) {
    for (const [key, row] of tables) {
      if (key.startsWith("ephemeral/RATE#OTP#") && key.split("#").length === 3) row.expiresAt = 0;
    }
    const next = JSON.parse((await startOtp(email)).body!).challenge;
    if (i === 0) {
      for (const [key, row] of tables) if (key.startsWith("ephemeral/OTP#")) row.expiresAt = 0;
      assert.equal((await completeOtp(next, latestOtp()!)).statusCode, 400);
    }
  }
  assert.equal(sent.length, priorSendCount + 4);
});

test("a verified student can claim, sign in without an alias, and recover only once with the printed code", async () => {
  const rp = createHash("sha256").update("mailbox.example.edu").digest();
  const origin = "https://mailbox.example.edu";
  const encode = (data: Uint8Array) => Buffer.from(data).toString("base64url");
  const decode = (data: string) => Buffer.from(data, "base64url");
  const makeClientData = (type: string, challenge: string) => Buffer.from(JSON.stringify({ type, challenge, origin }));
  const record = (data: Buffer) => createHash("sha256").update(data).digest();
  const register = async (proof: { token: string; email?: string; purpose?: "code-recovery" }) => {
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
      response: {
        clientDataJSON: encode(makeClientData("webauthn.create", options.challenge)),
        attestationObject: encode(attestation),
      },
    };
    const finish = await student.handler(request("/api/passkey/register/finish", { ceremony, response, email: proof.email }));
    assert.equal(finish.statusCode, 200, finish.body);
    const replay = await student.handler(request("/api/passkey/register/finish", { ceremony, response }));
    assert.equal(replay.statusCode, 400);
    return { privateKey, id, userHandle: options.user.id, ...JSON.parse(finish.body!) };
  };
  const inbox = (cookie: string) => {
    const event = request("/api/inbox", {});
    event.requestContext.http.method = "GET";
    event.cookies = [cookie.split(";")[0]];
    return student.handler(event);
  };
  const login = async (device: Awaited<ReturnType<typeof register>>, counter: number) => {
    const result = await student.handler(request("/api/passkey/login/start", {}));
    const { ceremony, options } = JSON.parse(result.body!);
    assert.deepEqual(options.allowCredentials ?? [], []);
    const clientDataJSON = makeClientData("webauthn.get", options.challenge);
    const counterBytes = Buffer.alloc(4);
    counterBytes.writeUInt32BE(counter);
    const authenticatorData = Buffer.concat([rp, Buffer.from([0x05]), counterBytes]);
    const signature = sign("sha256", Buffer.concat([authenticatorData, record(clientDataJSON)]), device.privateKey);
    return student.handler(request("/api/passkey/login/finish", {
      ceremony, response: {
        id: device.id, rawId: device.id, type: "public-key", clientExtensionResults: {},
        response: { clientDataJSON: encode(clientDataJSON), authenticatorData: encode(authenticatorData),
          signature: encode(signature), userHandle: device.userHandle },
      },
    }));
  };
  await batch("invite");
  const link = sent[0].input.Content!.Simple!.Body!.Text!.Data!;
  const token = /#verify=([A-Za-z0-9_-]{43})/.exec(link)![1];
  const otherEmail = "other@students.example.edu";
  await batch("import", [otherEmail]);
  assert.equal((await student.handler(request("/api/passkey/register/start", { token }))).statusCode, 400);
  assert.equal((await student.handler(request("/api/passkey/register/start", { token, email: otherEmail }))).statusCode, 400);
  const verification = [...tables.values()].find((item) => item.purpose === "enroll")!;
  delete verification.teacherInvitation;
  assert.equal((await student.handler(request("/api/passkey/register/start", { token, email }))).statusCode, 400);
  verification.teacherInvitation = true;
  const first = await register({ token, email });
  assert.match(first.alias, /@inbox\.example\.edu$/);
  assert.equal(first.aliasCopy, "sent");
  assert.equal(sent.length, 2);
  const copy = sent.at(-1)!;
  assert.deepEqual(copy.input.Destination?.ToAddresses, [email]);
  const copyText = copy.input.Content?.Simple?.Body?.Text?.Data;
  assert.ok(copyText?.includes(first.alias));
  assert.ok(!copyText?.includes(first.recoveryCode));
  assert.ok(!copyText?.includes("#verify="));
  assert.ok(!JSON.stringify([...tables.values()]).includes(email));
  const loginResult = await login(first, 1);
  assert.equal(loginResult.statusCode, 200, loginResult.body);
  assert.equal((await inbox(loginResult.cookies![0])).statusCode, 200);
  const schoolSignIn = JSON.parse((await startOtp(email)).body!);
  const limited = await completeOtp(schoolSignIn.challenge, latestOtp()!);
  assert.equal(limited.statusCode, 200);
  const addFromOtp = request("/api/passkey/register/start", { purpose: "add" });
  addFromOtp.cookies = [limited.cookies![0].split(";")[0]];
  assert.equal((await student.handler(addFromOtp)).statusCode, 403);
  const sendsBeforeResend = sent.length;
  const resend = (address: string, authenticated = true) => {
    const event = request("/api/email/alias", { email: address });
    if (authenticated) event.cookies = [loginResult.cookies![0].split(";")[0]];
    return student.handler(event);
  };
  assert.equal((await resend(email, false)).statusCode, 401);
  assert.equal((await resend(otherEmail)).statusCode, 400);
  assert.equal((await resend(email)).statusCode, 429);
  assert.equal(sent.length, sendsBeforeResend);
  for (const [key, value] of tables) if (key.startsWith("ephemeral/RATE#ALIAS#")) value.expiresAt = 0;
  assert.equal((await resend(email)).statusCode, 200);
  assert.deepEqual(sent.at(-1)?.input.Destination?.ToAddresses, [email]);
  for (let i = 0; i < 7; i++) assert.equal((await resend(otherEmail)).statusCode, 400);
  assert.equal((await resend(otherEmail)).statusCode, 429);
  const recovered = await register({ purpose: "code-recovery", token: first.recoveryCode });
  assert.equal(recovered.alias, first.alias);
  assert.notEqual(recovered.recoveryCode, first.recoveryCode);
  assert.equal((await inbox(loginResult.cookies![0])).statusCode, 401);
  assert.equal((await login(first, 2)).statusCode, 400);
  assert.equal((await login(recovered, 1)).statusCode, 200);
  assert.equal((await student.handler(request("/api/passkey/register/start", {
    purpose: "code-recovery", token: first.recoveryCode,
  }))).statusCode, 400);
});
