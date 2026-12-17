import { execFileSync } from "node:child_process";
import { readFile } from "node:fs/promises";
import { setTimeout as sleep } from "node:timers/promises";
import { DynamoDBClient } from "@aws-sdk/client-dynamodb";
import { BatchWriteCommand, DynamoDBDocumentClient } from "@aws-sdk/lib-dynamodb";
import { KMSClient } from "@aws-sdk/client-kms";
import { OperatorError } from "./allowlist-client.js";
import { decryptBackup, prepareRestoreItems, readMappingCsv, summarizeItems, writePrivateFile } from "./state-backup.js";
import type { MappingRow } from "./state-backup.js";

const usage = "Usage: npm run restore-state -- backups/file.bak.enc [--stack StudentMailbox] [--region us-east-1] [--table <name>] [--rekey-kms <keyIdOrArn>] [--mappings a.csv,b.csv] [--write-config restored.config.json] [--apply]";

function parseArgs(argv: string[]) {
  const [backupFile, ...rest] = argv;
  if (!backupFile || backupFile.startsWith("--")) throw new OperatorError(usage);
  let stackName = "StudentMailbox";
  let region = process.env.AWS_REGION || "us-east-1";
  let tableName: string | undefined;
  let rekeyKms: string | undefined;
  let forceRekey = false;
  const mappingFiles: string[] = [];
  let writeConfigPath: string | undefined;
  let apply = false;

  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i];
    if (arg === "--stack" && rest[i + 1]) stackName = rest[++i];
    else if (arg === "--region" && rest[i + 1]) region = rest[++i];
    else if (arg === "--table" && rest[i + 1]) tableName = rest[++i];
    else if (arg === "--rekey-kms" && rest[i + 1]) { rekeyKms = rest[++i]; forceRekey = true; }
    else if (arg === "--mappings" && rest[i + 1]) {
      mappingFiles.push(...rest[++i].split(",").map((s) => s.trim()).filter(Boolean));
    } else if (arg === "--write-config" && rest[i + 1]) writeConfigPath = rest[++i];
    else if (arg === "--apply") apply = true;
    else throw new OperatorError(usage);
  }
  return { backupFile, stackName, region, tableName, rekeyKms, forceRekey, mappingFiles, writeConfigPath, apply };
}

function discoverResources(stackName: string, region: string) {
  const out = execFileSync("aws", [
    "cloudformation", "describe-stack-resources", "--stack-name", stackName,
    "--region", region, "--output", "json", "--no-cli-pager",
  ], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
  const resources = (JSON.parse(out) as { StackResources: { LogicalResourceId: string; ResourceType: string; PhysicalResourceId: string }[] }).StackResources;
  return {
    table: resources.find((r) => r.ResourceType === "AWS::DynamoDB::Table" && r.LogicalResourceId.startsWith("Accounts"))?.PhysicalResourceId,
    kmsKey: resources.find((r) => r.ResourceType === "AWS::KMS::Key" && r.LogicalResourceId.startsWith("AllowlistMac"))?.PhysicalResourceId,
  };
}

async function promptPassphrase(): Promise<string> {
  if (process.env.BACKUP_PASSPHRASE) return process.env.BACKUP_PASSPHRASE;
  if (!process.stdin.isTTY) throw new OperatorError("Set BACKUP_PASSPHRASE in non-interactive environments.");
  process.stderr.write("Enter backup passphrase: ");
  return new Promise((resolve, reject) => {
    const stdin = process.stdin;
    const prevRaw = stdin.isRaw;
    stdin.setRawMode(true);
    stdin.resume();
    let value = "";
    const cleanup = () => {
      stdin.off("data", onData);
      stdin.setRawMode(Boolean(prevRaw));
      stdin.pause();
    };
    const onData = (chunk: Buffer) => {
      for (const ch of chunk.toString("utf8")) {
        if (ch === "\r" || ch === "\n") {
          cleanup();
          process.stderr.write("\n");
          resolve(value);
          return;
        }
        if (ch === "\u0003") {
          cleanup();
          process.stderr.write("\n");
          reject(new OperatorError("Restore cancelled."));
          return;
        }
        if (ch === "\u007f" || ch === "\b") value = value.slice(0, -1);
        else value += ch;
      }
    };
    stdin.on("data", onData);
  });
}

async function batchWriteAll(doc: DynamoDBDocumentClient, tableName: string, items: Record<string, unknown>[]) {
  for (let offset = 0; offset < items.length; offset += 25) {
    let pending = items.slice(offset, offset + 25).map((Item) => ({ PutRequest: { Item } }));
    for (let attempt = 0; pending.length > 0; attempt++) {
      if (attempt > 6) throw new OperatorError("DynamoDB BatchWrite throttled repeatedly; safe to rerun restore.");
      const response = await doc.send(new BatchWriteCommand({ RequestItems: { [tableName]: pending } }));
      pending = (response.UnprocessedItems?.[tableName] ?? []) as typeof pending;
      if (pending.length > 0) await sleep(200 * 2 ** attempt);
    }
  }
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const passphrase = await promptPassphrase();
  const payload = decryptBackup(await readFile(args.backupFile, "utf8"), passphrase);

  let tableName = args.tableName;
  let targetKmsKeyId = args.rekeyKms;
  if (!tableName || !targetKmsKeyId) {
    try {
      const discovered = discoverResources(args.stackName, args.region);
      tableName ??= discovered.table;
      targetKmsKeyId ??= discovered.kmsKey;
    } catch {
      if (args.apply && !tableName) {
        throw new OperatorError("Could not discover target Accounts table. Pass --table <name>.");
      }
    }
  }

  const extraMappings: MappingRow[] = [];
  for (const file of args.mappingFiles) {
    extraMappings.push(...await readMappingCsv(file));
  }

  const kmsClient = new KMSClient({ region: args.region });
  const prepared = await prepareRestoreItems(payload, {
    targetKmsKeyId,
    forceRekey: args.forceRekey,
    extraMappings,
    kmsClient,
  });
  const summary = summarizeItems(prepared.items);

  console.log(`Backup created: ${payload.createdAt} (source account ${payload.accountId}, stack ${payload.stackName})`);
  console.log(`Target table: ${tableName ?? "(not specified)"} | Mode: ${prepared.rekeyed ? `cross-account KMS re-key (${prepared.rekeyedCount} allowlist entries recomputed)` : "same-account direct restore"}`);
  console.log(`Items to write: ${prepared.items.length} (${summary.accounts} accounts, ${summary.aliases} aliases, ${summary.passkeys} passkeys, ${summary.allowlist} allowlist HMACs, ${summary.recoveryCodes} recovery codes)`);
  if (prepared.unmatchedAccounts > 0) {
    console.warn(`Warning: ${prepared.unmatchedAccounts} account(s) had no matching row in mapping CSVs and will not get a new WL# allowlist entry.`);
  }

  if (args.writeConfigPath) {
    if (!payload.config) throw new OperatorError("This backup does not contain a mailbox config.");
    await writePrivateFile(args.writeConfigPath, `${JSON.stringify(payload.config, null, 2)}\n`);
    console.log(`Extracted config to ${args.writeConfigPath} (mode 0600).`);
  }

  if (!args.apply) {
    console.log("Dry-run complete (no AWS writes made). Re-run with --apply to restore items into DynamoDB.");
    return;
  }
  if (!tableName) throw new OperatorError("Pass --table <name> or deploy the target stack before running with --apply.");

  const doc = DynamoDBDocumentClient.from(new DynamoDBClient({ region: args.region }));
  await batchWriteAll(doc, tableName, prepared.items);
  console.log(`Restored ${prepared.items.length} items into ${tableName}.`);
}

main().catch((error: unknown) => {
  console.error(error instanceof OperatorError ? error.message : `Restore failed: ${error instanceof Error ? error.message : String(error)}`);
  process.exitCode = 1;
});
