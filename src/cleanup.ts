import { DeleteObjectsCommand, paginateListObjectsV2, S3Client } from "@aws-sdk/client-s3";
import { DeleteCommand, paginateScan } from "@aws-sdk/lib-dynamodb";
import { db, messages } from "./db.js";
import { now } from "./policy.js";

const s3 = new S3Client({});
const bucket = process.env.RAW_BUCKET!;

async function cleanRaw() {
  const cutoff = Date.now() - 5 * 60 * 1000;
  for await (const page of paginateListObjectsV2({ client: s3 }, { Bucket: bucket, Prefix: "mail/" })) {
    const objects = (page.Contents ?? []).flatMap(({ Key, LastModified }) =>
      Key && LastModified && LastModified.getTime() <= cutoff ? [{ Key }] : []);
    if (objects.length) {
      const result = await s3.send(new DeleteObjectsCommand({ Bucket: bucket, Delete: { Objects: objects, Quiet: true } }));
      if (result.Errors?.length) throw new Error("Raw cleanup incomplete");
    }
  }
}

async function cleanMessages() {
  for await (const page of paginateScan({ client: db, pageSize: 50 }, {
    TableName: messages, FilterExpression: "expiresAt <= :now", ExpressionAttributeValues: { ":now": now() },
    ProjectionExpression: "pk, sk",
  })) {
    await Promise.all((page.Items ?? []).map(({ pk, sk }) => db.send(new DeleteCommand({
      TableName: messages, Key: { pk, sk },
    }))));
  }
}

export async function handler() {
  const results = await Promise.allSettled([cleanRaw(), cleanMessages()]);
  if (results.some(({ status }) => status === "rejected")) throw new Error("Mailbox cleanup incomplete");
}
