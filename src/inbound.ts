import type { SESEvent } from "aws-lambda";
import { DeleteObjectCommand, GetObjectCommand, HeadObjectCommand, S3Client } from "@aws-sdk/client-s3";
import { SendMessageCommand, SQSClient } from "@aws-sdk/client-sqs";
import { simpleParser } from "mailparser";
import { parse, type DefaultTreeAdapterTypes } from "parse5";
import { get, messages, state, transact, conflict } from "./db.js";
import type { Account, Alias } from "./db.js";
import { admitted, extractSecrets } from "./inbound-policy.js";
import { now, parseSenders } from "./policy.js";
import { mailDisplay } from "./mail-display.js";

const s3 = new S3Client({});
const bucket = process.env.RAW_BUCKET!;
const domain = process.env.MAIL_DOMAIN!;
const senders = parseSenders(JSON.parse(process.env.APPROVED_SENDERS ?? "[]"));
const maxBytes = 256 * 1024;
const retention = 15 * 60;
const queue = process.env.PUSH_QUEUE_URL;
const sqs = queue ? new SQSClient({ maxAttempts: 1 }) : undefined;

async function queuePush(id: string, expiresAt: number) {
  if (!sqs || !queue) return;
  try {
    await sqs.send(new SendMessageCommand({
      QueueUrl: queue, MessageBody: JSON.stringify({ id, expiresAt }),
    }), { abortSignal: AbortSignal.timeout(1500) });
  } catch {
    console.warn("Could not queue Web Push notification");
  }
}

async function active(alias: string) {
  const item = await get<Alias>(state, `ALIAS#${alias}`);
  const account = item && await get<Account>(state, `ACCOUNT#${item.id}`);
  return account?.status === "active" ? account : undefined;
}

export async function admit(event: SESEvent) {
  try {
    const record = event.Records.length === 1 && admitted(event.Records[0].ses, domain, senders);
    if (record && await active(record.alias)) return { disposition: "CONTINUE" };
  } catch {
    console.error("Inbound admission failed");
    // Fail shut so a dependency error cannot cause unfiltered mail to be saved.
  }
  return { disposition: "STOP_RULE" };
}

function missing(error: unknown) {
  return error instanceof Error && (error.name === "NoSuchKey" || error.name === "NotFound" ||
    (error as Error & { $metadata?: { httpStatusCode?: number } }).$metadata?.httpStatusCode === 404);
}

function links(html: string | false | undefined) {
  if (!html) return [];
  const pending: DefaultTreeAdapterTypes.Node[] = [parse(html)];
  const result = [];
  while (pending.length) {
    const node = pending.pop()!;
    if ("tagName" in node && node.tagName === "a") {
      const href = node.attrs.find(({ name }) => name === "href")?.value;
      if (href) result.push(href);
    }
    if ("childNodes" in node) pending.push(...node.childNodes);
  }
  return result;
}

export async function processMail(event: SESEvent) {
  try {
    const record = event.Records.length === 1 && admitted(event.Records[0].ses, domain, senders);
    if (!record) return;
    const object = { Bucket: bucket, Key: `mail/${record.messageId}` };
    const account = await active(record.alias);
    const expiresAt = record.received + retention;
    if (account && expiresAt > now()) {
      let raw: Buffer | undefined;
      try {
        const head = await s3.send(new HeadObjectCommand(object));
        if (head.ContentLength && head.ContentLength <= maxBytes && head.ETag) {
          const output = await s3.send(new GetObjectCommand({ ...object, IfMatch: head.ETag }));
          if (output.Body) raw = Buffer.from(await output.Body.transformToByteArray());
        }
      } catch (error) {
        if (!missing(error)) throw error;
      }
      if (raw && raw.length <= maxBytes) {
        let parsed;
        try {
          parsed = await simpleParser(raw, { skipImageLinks: true, skipTextToHtml: true });
        } catch {
          console.warn("Inbound mail could not be parsed");
        }
        if (parsed) {
          const { code, link } = extractSecrets(parsed.text ?? "", links(parsed.html), record.sender);
          if ((code || link) && expiresAt > now()) {
            try {
              await transact([
                { ConditionCheck: {
                  TableName: state, Key: { pk: `ACCOUNT#${account.id}` }, ConditionExpression: "#status = :active",
                  ExpressionAttributeNames: { "#status": "status" }, ExpressionAttributeValues: { ":active": "active" },
                } },
                { Put: { TableName: messages, Item: {
                  pk: account.id, sk: `${record.received}#${record.messageId}`, label: record.sender.label, expiresAt,
                  ...mailDisplay(parsed.subject, parsed.text),
                  ...(code ? { code } : {}), ...(link ? { link } : {}),
                }, ConditionExpression: "attribute_not_exists(pk)" } },
              ]);
              await queuePush(account.id, expiresAt);
            } catch (error) {
              if (!conflict(error)) throw error;
            }
          }
        }
      }
    }
    await s3.send(new DeleteObjectCommand(object));
  } catch {
    throw new Error("Inbound processing failed");
  }
}
