import { PutCommand, QueryCommand, UpdateCommand } from "@aws-sdk/lib-dynamodb";
import {
  generateAuthenticationOptions, generateRegistrationOptions,
  verifyAuthenticationResponse, verifyRegistrationResponse,
} from "@simplewebauthn/server";
import type { AuthenticationResponseJSON, RegistrationResponseJSON } from "@simplewebauthn/server";
import type { APIGatewayProxyEventV2, APIGatewayProxyStructuredResultV2 } from "aws-lambda";
import { configuredSystems, emailKey, matchingSchoolEmail, schoolEmail, systemLabel } from "./allowlist.js";
import { accountAliases, conflict, db, ephemeral, get, messages, state, transact } from "./db.js";
import type { Account } from "./db.js";
import { digest, now, opaque, validToken } from "./policy.js";
import { emailRecovery, sendAliasCopy, sendEmailRecovery } from "./verification.js";
import { checkOtp, requestOtp, schoolEmailOtp } from "./school-otp.js";
import { edgeOriginHeader, expectedEdgeOrigin, validEdgeOrigin } from "./edge-origin.js";
import { pushKeys } from "./push-keys.js";
import { deletePushDevice, pushDevices, pushEndpoint, savePushDevice } from "./push-subscriptions.js";

const origin = process.env.ORIGIN!;
const captchaProtected = process.env.EDGE_ORIGIN_PROOF !== undefined || Boolean(process.env.EDGE_ORIGIN_PROOF_SECRET);
const rpID = process.env.RP_ID!;
const sessionSeconds = 8 * 60 * 60;
const otpSessionSeconds = 60 * 60;
const ceremonySeconds = 5 * 60;
const emailCheckLimit = 10;
const webPush = Boolean(process.env.PUSH_TABLE);
const conciergeAddress = process.env.CONCIERGE_ADDRESS?.trim() || undefined;
const realtimeHttpDns = process.env.REALTIME_HTTP_DNS?.trim() || undefined;
const realtimeWsDns = process.env.REALTIME_WS_DNS?.trim() || undefined;
const realtimeTokenSeconds = 15 * 60;
const realtimeMintLimitPer5Min = 12;

type Purpose = "enroll" | "email-recovery" | "code-recovery" | "add";
type Verification = { id: string; epoch: number; purpose: "enroll" | "email-recovery"; expiresAt: number; teacherInvitation?: true };
type Session = { id: string; epoch: number; verifiedAt: number; expiresAt: number; method?: "passkey" | "school-otp" };
type Ceremony = { kind: "login" | "register"; challenge: string; expiresAt: number; id?: string;
  epoch?: number; purpose?: Purpose; proof?: string };
type Credential = { id: string; epoch: number; key: string; counter: number };
type Recovery = { id: string; epoch: number };

class RequestError extends Error {
  constructor(readonly status: number, message: string) { super(message); }
}
const invalidProof = () => new RequestError(400, "Invalid or expired verification");
const reauthenticate = () => new RequestError(403, "Sign out and sign in again before adding a passkey");
const wrongSchoolEmail = () => new RequestError(400, "Enter the email address that received your invitation");
const invalidOtp = () => new RequestError(400, "Invalid or expired code. Request a new code if needed");

function json(body: unknown, statusCode = 200, cookies?: string[]): APIGatewayProxyStructuredResultV2 {
  return {
    statusCode,
    headers: {
      "content-type": "application/json",
      "cache-control": "no-store",
      "content-security-policy": "default-src 'none'; frame-ancestors 'none'",
      "referrer-policy": "no-referrer",
      "x-content-type-options": "nosniff",
      "x-frame-options": "DENY",
    },
    body: JSON.stringify(body),
    ...(cookies ? { cookies } : {}),
  };
}

function cookie(token: string, age: number) {
  return `__Host-mailbox=${token}; Path=/; Max-Age=${age}; Secure; HttpOnly; SameSite=Strict`;
}

function sessionKey(event: APIGatewayProxyEventV2) {
  const token = (event.cookies ?? []).find((value) => value.startsWith("__Host-mailbox="))?.slice("__Host-mailbox=".length);
  return validToken(token) ? `SESSION#${digest(token)}` : null;
}

async function session(event: APIGatewayProxyEventV2) {
  const pk = sessionKey(event);
  const current = pk && await get<Session>(ephemeral, pk);
  if (!pk || !current || current.expiresAt <= now() || (current.method === "school-otp" && !schoolEmailOtp)) {
    throw new RequestError(401, "Sign in first");
  }
  const account = await get<Account>(state, `ACCOUNT#${current.id}`);
  if (!account || account.status !== "active" || account.epoch !== current.epoch) {
    throw new RequestError(401, "Sign in first");
  }
  return { pk, current, account };
}

function mayAddPasskey(current: Session, account: Account) {
  return current.method !== "school-otp" || account.otpOnly === true;
}

async function registrationSession(event: APIGatewayProxyEventV2) {
  const active = await session(event);
  if (!mayAddPasskey(active.current, active.account)) {
    throw new RequestError(403, "Sign in with an existing passkey to add another one");
  }
  if (active.current.verifiedAt + ceremonySeconds <= now()) throw reauthenticate();
  return active;
}

async function startEmailRecovery(input: Record<string, unknown>) {
  if (input.purpose !== "email-recovery") {
    throw new RequestError(403, "Ask your administrator to send you an invitation");
  }
  if (!emailRecovery) throw new RequestError(403, "Email recovery is not available");
  const email = schoolEmail(input.email);
  if (email) await sendEmailRecovery(email, await emailKey(email));
  return { message: "If this email address is eligible, you'll receive an email with the next step." };
}

async function startRegistration(input: Record<string, unknown>, event: APIGatewayProxyEventV2) {
  let account: Account | undefined;
  let purpose: Purpose;
  let proof: string;
  if (input.purpose === "add") {
    const active = await registrationSession(event);
    ({ account, pk: proof } = active);
    purpose = "add";
  } else {
    if (!validToken(input.token)) throw invalidProof();
    if (input.purpose === "code-recovery") {
      proof = `REC#${digest(input.token)}`;
      const recovery = await get<Recovery>(state, proof);
      if (!recovery) throw invalidProof();
      account = await get<Account>(state, `ACCOUNT#${recovery.id}`);
      if (!account || account.status !== "active" || account.epoch !== recovery.epoch ||
          account.recoveryHash !== digest(input.token)) throw invalidProof();
      purpose = "code-recovery";
    } else {
      proof = `VERIFY#${digest(input.token)}`;
      const verification = await get<Verification>(ephemeral, proof);
      if (!verification || verification.expiresAt <= now() ||
          (verification.purpose === "enroll" && !verification.teacherInvitation)) throw invalidProof();
      purpose = verification.purpose;
      account = await get<Account>(state, `ACCOUNT#${verification.id}`);
      if (!account || account.epoch !== verification.epoch ||
          account.status !== (purpose === "enroll" ? "pending" : "active") ||
          (purpose === "email-recovery" && !emailRecovery)) throw invalidProof();
      try {
        await db.send(new UpdateCommand({
          TableName: ephemeral, Key: { pk: proof }, UpdateExpression: "ADD attempts :one",
          ConditionExpression: "attribute_exists(pk) AND expiresAt > :time AND (attribute_not_exists(attempts) OR attempts < :limit)",
          ExpressionAttributeValues: { ":one": 1, ":time": now(), ":limit": emailCheckLimit },
        }));
      } catch (error) {
        if (conflict(error)) throw invalidProof();
        throw error;
      }
      if (!await matchingSchoolEmail(input.email, account.id)) throw wrongSchoolEmail();
    }
  }
  const options = await generateRegistrationOptions({
    rpName: "AWS Zero-PII Alias Inbox", rpID, userName: account.alias,
    userID: new Uint8Array(Buffer.from(account.id, "base64url")),
    attestationType: "none",
    authenticatorSelection: { residentKey: "required", userVerification: "required" },
  });
  const ceremony = opaque();
  await db.send(new PutCommand({
    TableName: ephemeral, Item: { pk: `AUTH#${digest(ceremony)}`, kind: "register", challenge: options.challenge,
      id: account.id, epoch: account.epoch, purpose, proof, expiresAt: now() + ceremonySeconds },
  }));
  return { ceremony, options };
}

function sessionItem(id: string, epoch: number, method: "passkey" | "school-otp" = "passkey") {
  const token = opaque();
  const time = now();
  const lifetime = method === "school-otp" ? otpSessionSeconds : sessionSeconds;
  return { token, item: { pk: `SESSION#${digest(token)}`, id, epoch, method, verifiedAt: time, expiresAt: time + lifetime } };
}

async function finishOtpLogin(input: Record<string, unknown>) {
  if (!schoolEmailOtp) throw new RequestError(403, "Email code sign-in is not available");
  const verified = await checkOtp(input.challenge, input.code);
  if (!verified) throw invalidOtp();
  const { account, consume } = verified;
  const activating = account.status === "pending";
  const contact = activating && input.email !== undefined ? await matchingSchoolEmail(input.email, account.id) : null;
  if (activating && input.email !== undefined && !contact) throw invalidOtp();
  const fresh = sessionItem(account.id, account.epoch, "school-otp");
  const guard = {
    TableName: state, Key: { pk: `ACCOUNT#${account.id}` }, ConditionExpression: "#status = :status AND epoch = :epoch AND invited = :yes",
    ExpressionAttributeNames: { "#status": "status" },
    ExpressionAttributeValues: { ":status": account.status, ":epoch": account.epoch, ":yes": true },
  };
  try {
    await transact([
      { Delete: consume },
      activating ? { Update: {
        ...guard, UpdateExpression: "SET #status = :active, otpOnly = :yes",
        ExpressionAttributeValues: { ...guard.ExpressionAttributeValues, ":active": "active" },
      } } : { ConditionCheck: guard },
      { Put: { TableName: ephemeral, Item: fresh.item, ConditionExpression: "attribute_not_exists(pk)" } },
    ]);
  } catch (error) {
    if (conflict(error)) throw invalidOtp();
    throw error;
  }
  const aliasCopy = contact ? await sendAliasCopy(contact, { ...account, status: "active" }) : undefined;
  return json({ alias: account.alias, aliasCopy }, 200, [cookie(fresh.token, otpSessionSeconds)]);
}

async function finishRegistration(input: Record<string, unknown>, event: APIGatewayProxyEventV2) {
  if (!validToken(input.ceremony)) throw invalidProof();
  const pk = `AUTH#${digest(input.ceremony)}`;
  const ceremony = await get<Ceremony>(ephemeral, pk);
  const time = now();
  if (!ceremony || ceremony.kind !== "register" || ceremony.expiresAt <= time ||
      !ceremony.id || ceremony.epoch === undefined || !ceremony.purpose || !ceremony.proof) throw invalidProof();
  const account = await get<Account>(state, `ACCOUNT#${ceremony.id}`);
  const { purpose, proof } = ceremony;
  if (!account || account.epoch !== ceremony.epoch ||
      account.status !== (purpose === "enroll" ? "pending" : "active")) throw invalidProof();
  const adding = purpose === "add" ? await registrationSession(event) : undefined;
  if (adding && adding.pk !== proof) throw reauthenticate();
  const firstPasskey = adding?.current.method === "school-otp";
  if (purpose === "email-recovery" && !emailRecovery) throw invalidProof();
  let contact: string | null = null;
  if (purpose === "enroll" || purpose === "email-recovery") {
    contact = await matchingSchoolEmail(input.email, account.id);
    if (!contact) throw wrongSchoolEmail();
  }
  const result = await verifyRegistrationResponse({
    response: input.response as RegistrationResponseJSON, expectedChallenge: ceremony.challenge,
    expectedOrigin: origin, expectedRPID: rpID, requireUserVerification: true,
  }).catch(() => { throw invalidProof(); });
  if (!result.verified || !result.registrationInfo) throw invalidProof();
  const { credential } = result.registrationInfo;
  const rotating = purpose === "email-recovery" || purpose === "code-recovery";
  const epoch = account.epoch + Number(rotating);
  const fresh = sessionItem(account.id, epoch);
  const recoveryCode = purpose === "add" && !firstPasskey ? undefined : opaque();
  const actions: Parameters<typeof transact>[0] = [
    { Delete: {
      TableName: ephemeral, Key: { pk }, ConditionExpression: "expiresAt > :now",
      ExpressionAttributeValues: { ":now": time },
    } },
    { Put: {
      TableName: state,
      Item: { pk: `CRED#${credential.id}`, id: account.id, epoch, key: Buffer.from(credential.publicKey).toString("base64url"), counter: credential.counter },
      ConditionExpression: "attribute_not_exists(pk)",
    } },
    { Put: { TableName: ephemeral, Item: fresh.item, ConditionExpression: "attribute_not_exists(pk)" } },
  ];
  if (purpose === "add") {
    actions.push({ ConditionCheck: {
      TableName: ephemeral, Key: { pk: proof },
      ConditionExpression: "expiresAt > :now AND verifiedAt > :cutoff AND epoch = :epoch",
      ExpressionAttributeValues: { ":now": time, ":cutoff": time - ceremonySeconds, ":epoch": epoch },
    } });
  } else if (purpose !== "code-recovery") {
    const teacherOnly = purpose === "enroll";
    actions.push({ Delete: {
      TableName: ephemeral, Key: { pk: proof },
      ConditionExpression: "expiresAt > :now AND epoch = :old" + (teacherOnly ? " AND teacherInvitation = :teacher" : ""),
      ExpressionAttributeValues: { ":now": time, ":old": account.epoch, ...(teacherOnly ? { ":teacher": true } : {}) },
    } });
  }
  const accountGuard = {
    TableName: state, Key: { pk: `ACCOUNT#${account.id}` }, ConditionExpression: "#status = :status AND epoch = :old",
    ExpressionAttributeNames: { "#status": "status" },
    ExpressionAttributeValues: { ":status": account.status, ":old": account.epoch },
  };
  if (recoveryCode) {
    const recoveryHash = digest(recoveryCode);
    actions.push(
      { Update: {
        ...accountGuard,
        ConditionExpression: accountGuard.ConditionExpression + (firstPasskey ? " AND otpOnly = :yes" : ""),
        UpdateExpression: "SET #status = :active, epoch = :epoch, recoveryHash = :hash REMOVE otpOnly",
        ExpressionAttributeValues: { ...accountGuard.ExpressionAttributeValues, ":active": "active", ":epoch": epoch,
          ":hash": recoveryHash, ...(firstPasskey ? { ":yes": true } : {}) },
      } },
      { Put: { TableName: state, Item: { pk: `REC#${recoveryHash}`, id: account.id, epoch }, ConditionExpression: "attribute_not_exists(pk)" } },
    );
    if (account.recoveryHash) {
      actions.push({ Delete: {
        TableName: state, Key: { pk: `REC#${account.recoveryHash}` },
        ...(purpose === "code-recovery" ? {
          ConditionExpression: "epoch = :old", ExpressionAttributeValues: { ":old": account.epoch },
        } : {}),
      } });
    }
  } else {
    actions.push({ ConditionCheck: accountGuard });
  }
  await transact(actions);
  const aliasCopy = contact ? await sendAliasCopy(contact, { ...account, epoch, status: "active" }) : undefined;
  return json({ alias: account.alias, recoveryCode, aliasCopy }, 200, [cookie(fresh.token, sessionSeconds)]);
}

async function emailAddressCopy(input: Record<string, unknown>, event: APIGatewayProxyEventV2) {
  const { account } = await session(event);
  const time = now();
  const hour = Math.floor(time / 3600);
  try {
    await db.send(new UpdateCommand({
      TableName: ephemeral, Key: { pk: `RATE#ALIAS_TRY#${account.id}#${hour}` },
      UpdateExpression: "SET expiresAt = :expires ADD attempts :one",
      ConditionExpression: "attribute_not_exists(attempts) OR attempts < :limit",
      ExpressionAttributeValues: { ":expires": (hour + 1) * 3600, ":one": 1, ":limit": emailCheckLimit },
    }));
  } catch (error) {
    if (conflict(error)) throw new RequestError(429, "Too many attempts; try again later");
    throw error;
  }
  const email = await matchingSchoolEmail(input.email, account.id);
  if (!email) throw wrongSchoolEmail();
  const result = await sendAliasCopy(email, account);
  if (result === "suppressed") throw new RequestError(403, "Outbound email to your address is suppressed after a bounce or complaint. Contact an administrator.");
  if (result === "throttled") throw new RequestError(429, "Wait a minute before requesting another copy");
  if (result === "failed") throw new RequestError(503, "Couldn't email the address. Try again in a minute");
  return json({ message: "A copy was sent to your invited email address." });
}

async function startLogin() {
  const options = await generateAuthenticationOptions({ rpID, userVerification: "required" });
  const ceremony = opaque();
  await db.send(new PutCommand({
    TableName: ephemeral, Item: { pk: `AUTH#${digest(ceremony)}`, kind: "login", challenge: options.challenge,
      expiresAt: now() + ceremonySeconds },
  }));
  return { ceremony, options };
}

async function finishLogin(input: Record<string, unknown>) {
  if (!validToken(input.ceremony)) throw invalidProof();
  const pk = `AUTH#${digest(input.ceremony)}`;
  const ceremony = await get<Ceremony>(ephemeral, pk);
  if (ceremony?.kind !== "login" || ceremony.expiresAt <= now()) throw invalidProof();
  const response = input.response as AuthenticationResponseJSON | undefined;
  if (typeof response?.id !== "string" || !/^[A-Za-z0-9_-]{1,1400}$/.test(response.id)) throw invalidProof();
  const credentialPK = `CRED#${response.id}`;
  const credential = await get<Credential>(state, credentialPK);
  if (!credential || response.response?.userHandle !== credential.id) throw invalidProof();
  const account = await get<Account>(state, `ACCOUNT#${credential.id}`);
  if (!account || account.status !== "active" || account.epoch !== credential.epoch) throw invalidProof();
  const verified = await verifyAuthenticationResponse({
    response, expectedChallenge: ceremony.challenge, expectedOrigin: origin, expectedRPID: rpID,
    requireUserVerification: true,
    credential: { id: response.id, publicKey: new Uint8Array(Buffer.from(credential.key, "base64url")), counter: credential.counter },
  }).catch(() => { throw invalidProof(); });
  if (!verified.verified) throw invalidProof();
  const fresh = sessionItem(account.id, account.epoch);
  await transact([
    { Delete: { TableName: ephemeral, Key: { pk }, ConditionExpression: "expiresAt > :now", ExpressionAttributeValues: { ":now": now() } } },
    { ConditionCheck: {
      TableName: state, Key: { pk: `ACCOUNT#${account.id}` }, ConditionExpression: "#status = :active AND epoch = :epoch",
      ExpressionAttributeNames: { "#status": "status" }, ExpressionAttributeValues: { ":active": "active", ":epoch": account.epoch },
    } },
    { Update: {
      TableName: state, Key: { pk: credentialPK }, UpdateExpression: "SET #counter = :new",
      ConditionExpression: "#counter = :old AND epoch = :epoch", ExpressionAttributeNames: { "#counter": "counter" },
      ExpressionAttributeValues: { ":new": verified.authenticationInfo.newCounter, ":old": credential.counter, ":epoch": account.epoch },
    } },
    { Put: { TableName: ephemeral, Item: fresh.item, ConditionExpression: "attribute_not_exists(pk)" } },
  ]);
  return json({ alias: account.alias }, 200, [cookie(fresh.token, sessionSeconds)]);
}

function visibleAliases(account: Account) {
  const time = now();
  const map = accountAliases(account);
  const configured = configuredSystems().map((s) => s.id);
  const ordered = [...configured, ...Object.keys(map).filter((id) => !configured.includes(id))];
  return ordered.flatMap((id) => {
    const item = map[id];
    if (!item || item.status !== "active") return [];
    const previous = item.previous && item.previous.expiresAt > time ? item.previous : undefined;
    return [{
      system: id,
      label: systemLabel(id),
      address: item.address,
      ...(previous ? { previous } : {}),
    }];
  });
}

function ownsAlias(account: Account, candidate: unknown): boolean {
  if (typeof candidate !== "string") return false;
  if (candidate === account.alias) return true;
  const map = accountAliases(account);
  return Object.values(map).some((item) => item.address === candidate || item.previous?.address === candidate);
}

async function inbox(event: APIGatewayProxyEventV2) {
  const { account, current } = await session(event);
  const { Items } = await db.send(new QueryCommand({
    TableName: messages, KeyConditionExpression: "pk = :id AND sk > :old",
    FilterExpression: "expiresAt > :now",
    ExpressionAttributeValues: { ":id": account.id, ":old": `${now() - 900}#\uffff`, ":now": now() },
    ProjectionExpression: "sk, #label, #system, recipient, retiring, #code, link, expiresAt, #subject, #body, bodyTruncated",
    ExpressionAttributeNames: { "#label": "label", "#system": "system", "#code": "code", "#subject": "subject", "#body": "body" },
    ScanIndexForward: false, Limit: 30, ConsistentRead: true,
  }));
  const aliases = visibleAliases(account);
  return {
    alias: aliases[0]?.address ?? account.alias,
    aliases,
    messages: Items ?? [],
    canAddPasskey: mayAddPasskey(current, account),
    hasPasskey: !account.otpOnly,
  };
}

async function managePush(path: string, input: Record<string, unknown>, event: APIGatewayProxyEventV2) {
  if (!webPush) throw new RequestError(404, "Notifications are not available");
  const { account } = await session(event);
  if (!ownsAlias(account, input.alias)) throw new RequestError(409, "The signed-in inbox changed; reopen notification settings");
  const endpoint = input.endpoint === undefined ? undefined : pushEndpoint(input.endpoint);
  if (input.endpoint !== undefined && !endpoint) throw new RequestError(400, "Invalid or unsupported browser notification subscription");
  if (path === "/api/push/save") {
    if (!endpoint) throw new RequestError(400, "Invalid notification subscription");
    const result = await savePushDevice(account.id, account.epoch, endpoint);
    if (result === "limit") throw new RequestError(409, "Turn off notifications on another device first (maximum five)");
    if (result === "conflict") throw new RequestError(409, "Could not register this device; try again");
    return {};
  }
  if (path === "/api/push/delete") {
    if (endpoint) await deletePushDevice(account.id, account.epoch, endpoint);
    return {};
  }
  const { publicKey } = await pushKeys();
  const enabled = endpoint ? (await pushDevices(account.id))?.devices.some((device) =>
    device.endpoint === endpoint && device.epoch === account.epoch && device.expiresAt > now()) : false;
  return { publicKey, enabled: Boolean(enabled) };
}

async function issueRealtimeToken(event: APIGatewayProxyEventV2) {
  if (!realtimeHttpDns || !realtimeWsDns) throw new RequestError(404, "Realtime updates are not enabled");
  const { account } = await session(event);
  const time = now();
  const window5m = Math.floor(time / 300);
  const token = opaque();
  const expiresAt = time + realtimeTokenSeconds;
  try {
    await transact([
      { ConditionCheck: {
        TableName: state, Key: { pk: `ACCOUNT#${account.id}` },
        ConditionExpression: "#status = :active AND epoch = :epoch",
        ExpressionAttributeNames: { "#status": "status" },
        ExpressionAttributeValues: { ":active": "active", ":epoch": account.epoch },
      } },
      { Update: {
        TableName: ephemeral,
        Key: { pk: `RATE#RT#${account.id}#${window5m}` },
        UpdateExpression: "SET expiresAt = :expires ADD sends :one",
        ConditionExpression: "attribute_not_exists(sends) OR sends < :limit",
        ExpressionAttributeValues: { ":expires": (window5m + 2) * 300, ":one": 1, ":limit": realtimeMintLimitPer5Min },
      } },
      { Put: {
        TableName: ephemeral,
        Item: { pk: `RT#${digest(token)}`, id: account.id, epoch: account.epoch, expiresAt },
        ConditionExpression: "attribute_not_exists(pk)",
      } },
    ]);
  } catch (error) {
    if (conflict(error)) throw new RequestError(429, "Too many realtime connection requests; try again shortly");
    throw error;
  }
  return { channel: `/inbox/${account.id}`, token, expiresAt };
}

export async function handler(event: APIGatewayProxyEventV2): Promise<APIGatewayProxyStructuredResultV2> {
  try {
    const edgeOriginProof = await expectedEdgeOrigin();
    if (edgeOriginProof !== undefined && !validEdgeOrigin(edgeOriginProof, event.headers[edgeOriginHeader])) {
      return json({ error: "Use the AWS Zero-PII Alias Inbox website" }, 403);
    }
    const method = event.requestContext.http.method;
    if (method === "GET" && event.rawPath === "/api/inbox") return json(await inbox(event));
    if (method === "GET" && event.rawPath === "/api/config") {
      return json({
        emailRecovery,
        schoolEmailOtp,
        captchaProtection: captchaProtected,
        ...(webPush ? { webPush } : {}),
        ...(conciergeAddress ? { conciergeAddress } : {}),
        ...(realtimeHttpDns && realtimeWsDns ? { realtime: { httpDns: realtimeHttpDns, realtimeDns: realtimeWsDns } } : {}),
      });
    }
    if (method !== "POST" || event.headers.origin !== origin || event.isBase64Encoded ||
        !/^application\/json(?:$|;)/i.test(event.headers["content-type"] ?? "") ||
        !event.body || event.body.length > 20000) return json({ error: "Invalid request" }, 400);
    let input: Record<string, unknown>;
    try { input = JSON.parse(event.body); } catch { return json({ error: "Invalid request" }, 400); }
    if (!input || typeof input !== "object" || Array.isArray(input)) return json({ error: "Invalid request" }, 400);
    switch (event.rawPath) {
      case "/api/email/start": return json(await startEmailRecovery(input), 202);
      case "/api/email/alias": return await emailAddressCopy(input, event);
      case "/api/email-code/start":
        if (!schoolEmailOtp) throw new RequestError(403, "Email code sign-in is not available");
        return json(await requestOtp(input.email), 202);
      case "/api/email-code/finish": return await finishOtpLogin(input);
      case "/api/passkey/register/start": return json(await startRegistration(input, event));
      case "/api/passkey/register/finish": return await finishRegistration(input, event);
      case "/api/passkey/login/start": return json(await startLogin());
      case "/api/passkey/login/finish": return await finishLogin(input);
      case "/api/push/status":
      case "/api/push/save":
      case "/api/push/delete": return json(await managePush(event.rawPath, input, event));
      case "/api/realtime/token": return json(await issueRealtimeToken(event));
      case "/api/logout": {
        const pk = sessionKey(event);
        if (pk) await transact([{ Delete: { TableName: ephemeral, Key: { pk } } }]);
        return json({}, 200, [cookie("", 0)]);
      }
      default: return json({ error: "Not found" }, 404);
    }
  } catch (error) {
    if (error instanceof RequestError) return json({ error: error.message }, error.status);
    if (conflict(error)) return json({ error: "Verification was already used or expired" }, 409);
    console.error("Student request failed");
    return json({ error: "Request failed; please try again" }, 500);
  }
}
