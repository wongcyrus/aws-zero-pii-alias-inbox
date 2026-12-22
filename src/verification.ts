import { SendEmailCommand, SESv2Client } from "@aws-sdk/client-sesv2";
import { configuredSystems, systemLabel } from "./allowlist.js";
import { accountAliases, conflict, ephemeral, get, state, transact } from "./db.js";
import type { Account, Allowlisted } from "./db.js";
import { digest, now, opaque } from "./policy.js";
import { failedConditionAt, inviteWriteConflict, teacherInviteDays, teacherInviteSpacingSeconds } from "./invite-policy.js";

const mail = new SESv2Client({});
const origin = process.env.ORIGIN?.trim() ?? "";
const conciergeAddress = process.env.CONCIERGE_ADDRESS?.trim() ?? "";
const pullAddress = process.env.PULL_ADDRESS?.trim() ?? "";
const verificationSender = process.env.VERIFICATION_SENDER!;
const configurationSet = process.env.SES_CONFIGURATION_SET?.trim() || undefined;
export const emailRecovery = process.env.SCHOOL_EMAIL_RECOVERY === "true";

export async function sendSchoolMail(email: string, subject: string, body: string) {
  await mail.send(new SendEmailCommand({
    FromEmailAddress: verificationSender,
    Destination: { ToAddresses: [email] },
    ...(configurationSet ? { ConfigurationSetName: configurationSet } : {}),
    Content: { Simple: { Subject: { Data: subject }, Body: { Text: { Data: body } } } },
  }), { abortSignal: AbortSignal.timeout(4000) });
}

export async function sendTeacherInvitation(email: string, pk: string, resend = false) {
  const entry = await get<Allowlisted>(state, pk);
  const account = entry?.enabled ? await get<Account>(state, `ACCOUNT#${entry.id}`) : undefined;
  if (!account || account.status === "disabled") return "inactive";
  if (account.mailSuppressed) return "suppressed";
  if (!account.invited) {
    try {
      await transact([{ Update: {
        TableName: state, Key: { pk: `ACCOUNT#${account.id}` }, UpdateExpression: "SET invited = :yes",
        ConditionExpression: "attribute_exists(pk) AND #status <> :disabled AND epoch = :epoch",
        ExpressionAttributeNames: { "#status": "status" },
        ExpressionAttributeValues: { ":yes": true, ":disabled": "disabled", ":epoch": account.epoch },
      } }]);
    } catch (error) {
      if (conflict(error)) return "inactive";
      if (inviteWriteConflict(error)) return "paced";
      throw error;
    }
  }
  if (account.status !== "pending") return "already-active";
  const token = opaque();
  const timeMs = Date.now();
  const time = Math.floor(timeMs / 1000);
  const expiresAt = time + teacherInviteDays * 86400;
  const issuedKey = `RATE#INVITED#${account.id}`;
  if (!resend && ((await get<{ expiresAt: number }>(ephemeral, issuedKey))?.expiresAt ?? 0) > time) {
    return "already-issued";
  }
  const nextInviteAt = timeMs + teacherInviteSpacingSeconds * 1000;
  const school = digest(email.slice(email.lastIndexOf("@") + 1));
  try {
    await transact([
      { ConditionCheck: {
        TableName: state, Key: { pk: `ACCOUNT#${account.id}` },
        ConditionExpression: "#status = :pending AND invited = :yes AND epoch = :epoch",
        ExpressionAttributeNames: { "#status": "status" },
        ExpressionAttributeValues: { ":pending": "pending", ":yes": true, ":epoch": account.epoch },
      } },
      { Put: {
        TableName: ephemeral, Item: { pk: issuedKey, expiresAt },
        ...(resend ? {} : {
          ConditionExpression: "attribute_not_exists(pk) OR expiresAt <= :now",
          ExpressionAttributeValues: { ":now": time },
        }),
      } },
      { Put: {
        TableName: ephemeral, Item: { pk: `RATE#TEACHER#${pk}`, expiresAt: time + 60 },
        ConditionExpression: "attribute_not_exists(pk) OR expiresAt <= :now",
        ExpressionAttributeValues: { ":now": time },
      } },
      { Put: {
        TableName: ephemeral,
        Item: { pk: `RATE#SCHOOLINVITE#${school}`, nextInviteAt, expiresAt: Math.ceil(nextInviteAt / 1000) + 60 },
        ConditionExpression: "attribute_not_exists(pk) OR nextInviteAt <= :now",
        ExpressionAttributeValues: { ":now": timeMs },
      } },
      ...(!pullAddress ? [{ Put: {
        TableName: ephemeral,
        Item: { pk: `VERIFY#${digest(token)}`, id: account.id, epoch: account.epoch, purpose: "enroll", expiresAt, teacherInvitation: true },
        ConditionExpression: "attribute_not_exists(pk)",
      } }] : []),
    ]);
  } catch (error) {
    if (failedConditionAt(error, 0)) return "inactive";
    if (failedConditionAt(error, 1)) return "already-issued";
    if (failedConditionAt(error, 2)) return "throttled";
    if (failedConditionAt(error, 3) || inviteWriteConflict(error)) return "paced";
    throw error;
  }
  try {
    const inviteBody = origin
      ? `An administrator reserved an address for you on AWS Zero-PII Alias Inbox. This invitation expires in ${teacherInviteDays} days.\n\n${origin}/#verify=${token}\n\nIf email code sign-in is available and you cannot save a passkey, open ${origin}/ and choose "Sign in with an email code".`
      : `An administrator reserved an alias address for you on AWS Zero-PII Alias Inbox.\n\nTo check your assigned aliases or recent verification codes anytime, send an email from this school address to ${pullAddress || conciergeAddress || verificationSender}.`;
    await sendSchoolMail(email, "AWS Zero-PII Alias Inbox invitation", inviteBody);
    return "sent";
  } catch {
    console.warn("Invitation delivery could not be confirmed");
    return "failed";
  }
}

export async function sendEmailRecovery(email: string, pk: string) {
  if (!emailRecovery) return "inactive";
  const eligible = await get<Allowlisted>(state, pk);
  if (!eligible?.enabled) return "inactive";
  const account = await get<Account>(state, `ACCOUNT#${eligible.id}`);
  if (!account || account.status !== "active" || account.mailSuppressed) return "inactive";
  const token = opaque();
  const time = now();
  try {
    await transact([
      { Put: {
        TableName: ephemeral, Item: { pk: `RATE#${pk}`, expiresAt: time + 60 },
        ConditionExpression: "attribute_not_exists(pk) OR expiresAt <= :now",
        ExpressionAttributeValues: { ":now": time },
      } },
      { Put: {
        TableName: ephemeral,
        Item: {
          pk: `VERIFY#${digest(token)}`, id: account.id, epoch: account.epoch, purpose: "email-recovery", expiresAt: time + 600,
        },
        ConditionExpression: "attribute_not_exists(pk)",
      } },
    ]);
  } catch (error) {
    if (conflict(error)) return "throttled";
    throw error;
  }
  try {
    await sendSchoolMail(email, "AWS Zero-PII Alias Inbox verification",
      `Open this link to continue. It expires in 10 minutes.\n\n${origin}/#verify=${token}\n\nIf you did not request this, you can ignore this message.`);
    return "sent";
  } catch {
    console.warn("Verification delivery failed");
    return "failed";
  }
}

export async function sendRotationNotice(email: string, pk: string, systemId: string, expiresAt?: number) {
  const entry = await get<Allowlisted>(state, pk);
  const account = entry?.enabled ? await get<Account>(state, `ACCOUNT#${entry.id}`) : undefined;
  if (!account || account.status === "disabled") return "inactive";
  if (account.mailSuppressed) return "suppressed";
  const timeMs = Date.now();
  const time = Math.floor(timeMs / 1000);
  const nextInviteAt = timeMs + teacherInviteSpacingSeconds * 1000;
  const school = digest(email.slice(email.lastIndexOf("@") + 1));
  try {
    await transact([
      { Put: {
        TableName: ephemeral, Item: { pk: `RATE#ROTATE#${pk}#${systemId}`, expiresAt: time + 60 },
        ConditionExpression: "attribute_not_exists(pk) OR expiresAt <= :now",
        ExpressionAttributeValues: { ":now": time },
      } },
      { Put: {
        TableName: ephemeral,
        Item: { pk: `RATE#SCHOOLINVITE#${school}`, nextInviteAt, expiresAt: Math.ceil(nextInviteAt / 1000) + 60 },
        ConditionExpression: "attribute_not_exists(pk) OR nextInviteAt <= :now",
        ExpressionAttributeValues: { ":now": timeMs },
      } },
    ]);
  } catch (error) {
    if (failedConditionAt(error, 0)) return "throttled";
    if (failedConditionAt(error, 1) || inviteWriteConflict(error)) return "paced";
    throw error;
  }
  const label = systemLabel(systemId);
  const deadline = expiresAt ? ` before ${new Date(expiresAt * 1000).toISOString().slice(0, 10)}` : "";
  const accessPrompt = origin
    ? `Sign in at ${origin}/`
    : `Email ${pullAddress || conciergeAddress || verificationSender} from this school inbox`;
  const body = expiresAt
    ? `Your administrator started an email alias rotation for ${label}.\n\n${accessPrompt} to copy your new address and update your account on ${label}${deadline}. Until then, verification messages sent to both your new and previous addresses will arrive in your inbox.`
    : `Your administrator rotated your email alias for ${label}. Your previous address is no longer active.\n\n${accessPrompt} to copy your new address for ${label}.`;
  try {
    await sendSchoolMail(email, `Action needed: ${label} alias updated`, body);
    return "sent";
  } catch {
    console.warn("Rotation notice delivery could not be confirmed");
    return "failed";
  }
}

export async function sendAliasCopy(email: string, account: Account) {
  if (account.mailSuppressed) return "suppressed";
  const time = now();
  try {
    await transact([
      { ConditionCheck: {
        TableName: state, Key: { pk: `ACCOUNT#${account.id}` },
        ConditionExpression: "#status = :active AND epoch = :epoch",
        ExpressionAttributeNames: { "#status": "status" },
        ExpressionAttributeValues: { ":active": "active", ":epoch": account.epoch },
      } },
      { Put: {
        TableName: ephemeral, Item: { pk: `RATE#ALIAS#${account.id}`, expiresAt: time + 60 },
        ConditionExpression: "attribute_not_exists(pk) OR expiresAt <= :now",
        ExpressionAttributeValues: { ":now": time },
      } },
    ]);
  } catch (error) {
    if (conflict(error)) return "throttled";
    console.warn("Could not reserve alias email delivery");
    return "failed";
  }
  const map = accountAliases(account);
  const ordered = [
    ...configuredSystems().map((s) => s.id),
    ...Object.keys(map).filter((id) => !configuredSystems().some((s) => s.id === id)),
  ];
  const activeEntries = ordered
    .map((id) => [id, map[id]] as const)
    .filter(([, item]) => item?.status === "active");
  const addressText = activeEntries.length <= 1
    ? (activeEntries[0]?.[1].address ?? account.alias)
    : activeEntries.map(([id, item]) => `${systemLabel(id)}: ${item.address}`).join("\n");
  const heading = activeEntries.length <= 1
    ? "Your AWS Zero-PII Alias Inbox address is:"
    : "Your AWS Zero-PII Alias Inbox addresses are:";
  try {
    await sendSchoolMail(email, "Your AWS Zero-PII Alias Inbox address",
      `${heading}\n\n${addressText}\n\nUse the matching alias with each supported service instead of your usual email address. To read messages, open ${origin}/ and sign in. You don't need to type your alias to sign in.`);
    return "sent";
  } catch {
    console.warn("Alias email delivery failed");
    return "failed";
  }
}
