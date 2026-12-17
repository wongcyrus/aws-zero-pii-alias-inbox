import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { DynamoDBClient } from "@aws-sdk/client-dynamodb";
import { DynamoDBDocumentClient, paginateScan } from "@aws-sdk/lib-dynamodb";
import { OperatorError } from "./allowlist-client.js";
import { encryptBackup, readMappingCsv, summarizeItems, writePrivateFile } from "./state-backup.js";
import type { BackupPayload, MappingRow } from "./state-backup.js";

const usage = "Usage: npm run backup-state -- [--stack StudentMailbox] [--region us-east-1] [--table <name>] [--kms-key <id>] [--config mailbox.config.json] [--mappings a.csv,b.csv] [--out backups/file.bak.enc]";

function parseArgs(argv: string[]) {
  let stackName = "StudentMailbox";
  let region = process.env.AWS_REGION || "us-east-1";
  let tableName: string | undefined;
  let kmsKeyId: string | undefined;
  let configPath: string | undefined = "mailbox.config.json";
  const mappingFiles: string[] = [];
  let outPath: string | undefined;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--stack" && argv[i + 1]) stackName = argv[++i];
    else if (arg === "--region" && argv[i + 1]) region = argv[++i];
    else if (arg === "--table" && argv[i + 1]) tableName = argv[++i];
    else if (arg === "--kms-key" && argv[i + 1]) kmsKeyId = argv[++i];
    else if (arg === "--config" && argv[i + 1]) configPath = argv[++i];
    else if (arg === "--no-config") configPath = undefined;
    else if (arg === "--mappings" && argv[i + 1]) {
      mappingFiles.push(...argv[++i].split(",").map((s) => s.trim()).filter(Boolean));
    } else if (arg === "--out" && argv[i + 1]) outPath = argv[++i];
    else throw new OperatorError(usage);
  }
  return { stackName, region, tableName, kmsKeyId, configPath, mappingFiles, outPath };
}

function awsJson<T>(region: string, ...args: string[]): T {
  const out = execFileSync("aws", [...args, "--region", region, "--output", "json", "--no-cli-pager"], {
    encoding: "utf8", stdio: ["ignore", "pipe", "pipe"],
  });
  return JSON.parse(out) as T;
}

function discoverResources(stackName: string, region: string) {
  const identity = awsJson<{ Account: string }>(region, "sts", "get-caller-identity");
  const resources = awsJson<{ StackResources: { LogicalResourceId: string; ResourceType: string; PhysicalResourceId: string }[] }>(
    region, "cloudformation", "describe-stack-resources", "--stack-name", stackName,
  ).StackResources;
  const table = resources.find((r) => r.ResourceType === "AWS::DynamoDB::Table" && r.LogicalResourceId.startsWith("Accounts"))?.PhysicalResourceId;
  const kmsKey = resources.find((r) => r.ResourceType === "AWS::KMS::Key" && r.LogicalResourceId.startsWith("AllowlistMac"))?.PhysicalResourceId;
  return { accountId: identity.Account, table, kmsKey };
}

async function promptSecret(prompt: string): Promise<string> {
  if (!process.stdin.isTTY) {
    throw new OperatorError("Set BACKUP_PASSPHRASE in non-interactive environments.");
  }
  process.stderr.write(prompt);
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
      const str = chunk.toString("utf8");
      for (const ch of str) {
        if (ch === "\r" || ch === "\n") {
          cleanup();
          process.stderr.write("\n");
          resolve(value);
          return;
        }
        if (ch === "\u0003") {
          cleanup();
          process.stderr.write("\n");
          reject(new OperatorError("Backup cancelled."));
          return;
        }
        if (ch === "\u007f" || ch === "\b") {
          value = value.slice(0, -1);
        } else {
          value += ch;
        }
      }
    };
    stdin.on("data", onData);
  });
}

async function getPassphrase(): Promise<string> {
  if (process.env.BACKUP_PASSPHRASE) return process.env.BACKUP_PASSPHRASE;
  const first = await promptSecret("Enter backup passphrase (min 12 chars): ");
  const second = await promptSecret("Confirm backup passphrase: ");
  if (first !== second) throw new OperatorError("Passphrases do not match.");
  return first;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  let accountId = "unknown";
  let tableName = args.tableName;
  let kmsKeyId = args.kmsKeyId;

  if (!tableName || !kmsKeyId) {
    const discovered = discoverResources(args.stackName, args.region);
    accountId = discovered.accountId;
    tableName ??= discovered.table;
    kmsKeyId ??= discovered.kmsKey;
  }
  if (!tableName) {
    throw new OperatorError("Could not discover Accounts DynamoDB table. Pass --table <name>.");
  }

  const passphrase = await getPassphrase();
  const doc = DynamoDBDocumentClient.from(new DynamoDBClient({ region: args.region }));
  const accountsItems: Record<string, unknown>[] = [];
  for await (const page of paginateScan({ client: doc }, { TableName: tableName, ConsistentRead: true })) {
    if (page.Items) accountsItems.push(...page.Items);
  }

  let config: Record<string, unknown> | undefined;
  if (args.configPath && existsSync(args.configPath)) {
    config = JSON.parse(await readFile(args.configPath, "utf8")) as Record<string, unknown>;
  }

  const mappings: MappingRow[] = [];
  for (const file of args.mappingFiles) {
    mappings.push(...await readMappingCsv(file));
  }

  const createdAt = new Date().toISOString();
  const payload: BackupPayload = {
    version: 1,
    createdAt,
    stackName: args.stackName,
    region: args.region,
    accountId,
    tableName,
    ...(kmsKeyId ? { kmsKeyId } : {}),
    ...(config ? { config } : {}),
    accountsItems,
    ...(mappings.length ? { mappings } : {}),
  };

  const encrypted = encryptBackup(payload, passphrase);
  const stamp = createdAt.replace(/[:.]/g, "").replace(/-\d{3}Z$|Z$/, "Z");
  const outPath = args.outPath ?? `backups/state-${stamp}.bak.enc`;
  await writePrivateFile(outPath, encrypted);

  const summary = summarizeItems(accountsItems);
  console.log(`Encrypted offline backup saved to ${outPath} (mode 0600).`);
  console.log(`Summary: ${accountsItems.length} durable items (${summary.accounts} accounts, ${summary.aliases} aliases, ${summary.passkeys} passkeys, ${summary.allowlist} allowlist HMACs, ${summary.recoveryCodes} recovery codes).`);
  console.log(`Config included: ${config ? "yes" : "no"} | Cross-account mapping rows included: ${mappings.length}`);
  if (!mappings.length) {
    console.log("Note: No mapping CSV was included. This backup restores 100% in the same AWS account; include --mappings for cross-account KMS re-keying.");
  }
}

main().catch((error: unknown) => {
  console.error(error instanceof OperatorError ? error.message : `Backup failed: ${error instanceof Error ? error.message : String(error)}`);
  process.exitCode = 1;
});
