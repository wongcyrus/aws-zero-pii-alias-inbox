import { SendEmailCommand, SESv2Client } from "@aws-sdk/client-sesv2";
import { conflict, ephemeral, get, state, transact } from "./db.js";
import type { Account, Allowlisted } from "./db.js";
import { digest, now, opaque } from "./policy.js";
import { failedConditionAt, inviteWriteConflict, teacherInviteDays, teacherInviteSpacingSeconds } from "./invite-policy.js";

const mail = new SESv2Client({});
const origin = process.env.ORIGIN!;
const verificationSender = process.env.VERIFICATION_SENDER!;
export const emailRecovery = process.env.SCHOOL_EMAIL_RECOVERY === "true";

export async function sendSchoolMail(email: string, subject: string, body: string) {
  await mail.send(new SendEmailCommand({
    FromEmailAddress: verificationSender,
    Destination: { ToAddresses: [email] },
    Content: { Simple: { Subject: { Data: subject }, Body: { Text: { Data: body } } } },
  }), { abortSignal: AbortSignal.timeout(4000) });
}

export async function sendTeacherInvitation(email: string, pk: string, resend = false) {
  const entry = await get<Allowlisted>(state, pk);
  const account = entry?.enabled ? await get<Account>(state, `ACCOUNT#${entry.id}`) : undefined;
  if (!account || account.status === "disabled") return "inactive";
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
      { Put: {
        TableName: ephemeral,
        Item: { pk: `VERIFY#${digest(token)}`, id: account.id, epoch: account.epoch, purpose: "enroll", expiresAt, teacherInvitation: true },
        ConditionExpression: "attribute_not_exists(pk)",
      } },
    ]);
  } catch (error) {
    if (failedConditionAt(error, 0)) return "inactive";
    if (failedConditionAt(error, 1)) return "already-issued";
    if (failedConditionAt(error, 2)) return "throttled";
    if (failedConditionAt(error, 3) || inviteWriteConflict(error)) return "paced";
    throw error;
  }
  try {
    await sendSchoolMail(email, "AWS SES Alias Inbox invitation",
      `An administrator reserved an address for you on AWS SES Alias Inbox. This invitation expires in ${teacherInviteDays} days.\n\n${origin}/#verify=${token}\n\nIf email code sign-in is available and you cannot save a passkey, open ${origin}/ and choose "Sign in with an email code".`);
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
  if (!account || account.status !== "active") return "inactive";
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
    await sendSchoolMail(email, "AWS SES Alias Inbox verification",
      `Open this link to continue. It expires in 10 minutes.\n\n${origin}/#verify=${token}\n\nIf you did not request this, you can ignore this message.`);
    return "sent";
  } catch {
    console.warn("Verification delivery failed");
    return "failed";
  }
}

export async function sendAliasCopy(email: string, account: Account) {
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
  try {
    await sendSchoolMail(email, "Your AWS SES Alias Inbox address",
      `Your AWS SES Alias Inbox address is:\n\n${account.alias}\n\nUse this alias with supported services instead of your usual email address. To read messages, open ${origin}/ and sign in. You don't need to type your alias to sign in.`);
    return "sent";
  } catch {
    console.warn("Alias email delivery failed");
    return "failed";
  }
}
