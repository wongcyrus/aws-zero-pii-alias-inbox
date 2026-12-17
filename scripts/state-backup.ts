import { createCipheriv, createDecipheriv, randomBytes, scryptSync } from "node:crypto";
import { lstat, mkdir, mkdtemp, readFile, rename, rm, rmdir, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { gunzipSync, gzipSync } from "node:zlib";
import { GenerateMacCommand, KMSClient } from "@aws-sdk/client-kms";
import { parse } from "csv-parse/sync";
import { OperatorError } from "./allowlist-client.js";

const FORMAT = "aws-ses-alias-inbox-backup-v1";
const SCRYPT_N = 32768;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const MIN_PASSPHRASE_LENGTH = 12;

export type MappingRow = {
  temporary_email: string;
  school_email: string;
  status: string;
};

export type BackupPayload = {
  version: 1;
  createdAt: string;
  stackName: string;
  region: string;
  accountId: string;
  tableName: string;
  kmsKeyId?: string;
  config?: Record<string, unknown>;
  accountsItems: Record<string, unknown>[];
  mappings?: MappingRow[];
};

type EncryptedEnvelope = {
  format: typeof FORMAT;
  kdf: "scrypt";
  kdfParams: { N: number; r: number; p: number };
  cipher: "aes-256-gcm";
  salt: string;
  iv: string;
  tag: string;
  ciphertext: string;
};

function deriveKey(passphrase: string, salt: Buffer, params: { N: number; r: number; p: number }) {
  return scryptSync(passphrase, salt, 32, { ...params, maxmem: 128 * 1024 * 1024 });
}

export function encryptBackup(payload: BackupPayload, passphrase: string): string {
  if (passphrase.length < MIN_PASSPHRASE_LENGTH) {
    throw new OperatorError(`Backup passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters.`);
  }
  const salt = randomBytes(32);
  const iv = randomBytes(12);
  const key = deriveKey(passphrase, salt, { N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P });
  const compressed = gzipSync(Buffer.from(JSON.stringify(payload), "utf8"), { level: 9 });
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(Buffer.from(FORMAT, "utf8"));
  const ciphertext = Buffer.concat([cipher.update(compressed), cipher.final()]);
  const tag = cipher.getAuthTag();
  const envelope: EncryptedEnvelope = {
    format: FORMAT,
    kdf: "scrypt",
    kdfParams: { N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P },
    cipher: "aes-256-gcm",
    salt: salt.toString("base64"),
    iv: iv.toString("base64"),
    tag: tag.toString("base64"),
    ciphertext: ciphertext.toString("base64"),
  };
  return `${JSON.stringify(envelope, null, 2)}\n`;
}

export function decryptBackup(raw: string, passphrase: string): BackupPayload {
  let envelope: EncryptedEnvelope;
  try {
    envelope = JSON.parse(raw) as EncryptedEnvelope;
  } catch {
    throw new OperatorError("Backup file is not valid JSON.");
  }
  if (envelope.format !== FORMAT || envelope.kdf !== "scrypt" || envelope.cipher !== "aes-256-gcm" ||
      !envelope.salt || !envelope.iv || !envelope.tag || !envelope.ciphertext || !envelope.kdfParams) {
    throw new OperatorError("Unsupported or corrupted backup file format.");
  }
  const { N, r, p } = envelope.kdfParams;
  if (!Number.isInteger(N) || N < 16384 || N > 1048576 || !Number.isInteger(r) || r < 1 || r > 32 || !Number.isInteger(p) || p < 1 || p > 8) {
    throw new OperatorError("Invalid backup key derivation parameters.");
  }
  try {
    const key = deriveKey(passphrase, Buffer.from(envelope.salt, "base64"), { N, r, p });
    const decipher = createDecipheriv("aes-256-gcm", key, Buffer.from(envelope.iv, "base64"));
    decipher.setAAD(Buffer.from(FORMAT, "utf8"));
    decipher.setAuthTag(Buffer.from(envelope.tag, "base64"));
    const compressed = Buffer.concat([
      decipher.update(Buffer.from(envelope.ciphertext, "base64")),
      decipher.final(),
    ]);
    const payload = JSON.parse(gunzipSync(compressed).toString("utf8")) as BackupPayload;
    if (payload.version !== 1 || !Array.isArray(payload.accountsItems)) {
      throw new OperatorError("Unsupported backup payload version.");
    }
    return payload;
  } catch (error) {
    if (error instanceof OperatorError) throw error;
    throw new OperatorError("Could not decrypt backup. Check your passphrase or file integrity.");
  }
}

export async function writePrivateFile(destination: string, content: string, overwrite = false) {
  const dir = dirname(destination);
  await mkdir(dir, { mode: 0o700, recursive: true });
  if (!(await lstat(dir)).isDirectory()) {
    throw new OperatorError(`Refusing to write into symlink directory: ${dir}`);
  }
  const existing = await lstat(destination).catch((error: NodeJS.ErrnoException) => {
    if (error.code !== "ENOENT") throw error;
    return undefined;
  });
  if (existing) {
    if (!overwrite) throw new OperatorError(`Refusing to overwrite existing file: ${destination}`);
    if (!existing.isFile()) throw new OperatorError(`Refusing to overwrite non-regular file: ${destination}`);
  }
  const staging = await mkdtemp(join(dir, ".backup-"));
  const temporary = join(staging, "payload");
  try {
    await writeFile(temporary, content, { flag: "wx", mode: 0o600 });
    await rename(temporary, destination);
  } finally {
    await rm(temporary, { force: true });
    await rmdir(staging);
  }
}

export async function readMappingCsv(file: string): Promise<MappingRow[]> {
  const content = await readFile(file, "utf8");
  const records = parse(content, { bom: true, trim: true, skip_empty_lines: true }) as string[][];
  if (!records.length || records[0].join(",") !== "temporary_email,school_email,status") {
    throw new OperatorError(`Expected mapping CSV header "temporary_email,school_email,status" in ${file}.`);
  }
  const unquoteFormula = (value: string) => (value.startsWith("'") ? value.slice(1) : value);
  return records.slice(1).map((cols, index) => {
    if (cols.length !== 3 || !cols[0] || !cols[1]) {
      throw new OperatorError(`Invalid mapping row ${index + 2} in ${file}.`);
    }
    return {
      temporary_email: unquoteFormula(cols[0]).trim().toLowerCase(),
      school_email: unquoteFormula(cols[1]).trim().toLowerCase(),
      status: unquoteFormula(cols[2]).trim().toLowerCase(),
    };
  });
}

export function summarizeItems(items: Record<string, unknown>[]) {
  const counts = { allowlist: 0, accounts: 0, aliases: 0, passkeys: 0, recoveryCodes: 0, other: 0 };
  for (const item of items) {
    const pk = String(item.pk ?? "");
    if (pk.startsWith("WL#")) counts.allowlist++;
    else if (pk.startsWith("ACCOUNT#")) counts.accounts++;
    else if (pk.startsWith("ALIAS#")) counts.aliases++;
    else if (pk.startsWith("CRED#")) counts.passkeys++;
    else if (pk.startsWith("REC#")) counts.recoveryCodes++;
    else counts.other++;
  }
  return counts;
}

export async function prepareRestoreItems(
  payload: BackupPayload,
  options: { targetKmsKeyId?: string; forceRekey?: boolean; extraMappings?: MappingRow[]; kmsClient?: KMSClient },
): Promise<{ items: Record<string, unknown>[]; rekeyed: boolean; rekeyedCount: number; unmatchedAccounts: number }> {
  const needsRekey = Boolean(
    options.forceRekey ||
    (options.targetKmsKeyId && payload.kmsKeyId && options.targetKmsKeyId !== payload.kmsKeyId),
  );
  if (!needsRekey) {
    return { items: payload.accountsItems, rekeyed: false, rekeyedCount: 0, unmatchedAccounts: 0 };
  }
  if (!options.targetKmsKeyId) {
    throw new OperatorError("Cross-account restore requires --rekey-kms <keyIdOrArn>.");
  }
  const mappings = [...(payload.mappings ?? []), ...(options.extraMappings ?? [])];
  if (!mappings.length) {
    throw new OperatorError(
      "Target KMS key differs from the backup's KMS key. Supply per-system mapping CSV(s) via --mappings (or include them during backup) to recompute allowlist HMACs.",
    );
  }

  const aliasToAccount = new Map<string, string>();
  const accountStatus = new Map<string, string>();
  for (const item of payload.accountsItems) {
    const pk = String(item.pk ?? "");
    if (pk.startsWith("ALIAS#") && typeof item.id === "string") {
      aliasToAccount.set(pk.slice("ALIAS#".length).toLowerCase(), item.id);
    } else if (pk.startsWith("ACCOUNT#") && typeof item.id === "string") {
      accountStatus.set(item.id, String(item.status ?? "active"));
    }
  }

  const accountEmails = new Map<string, string>();
  for (const row of mappings) {
    const accountId = aliasToAccount.get(row.temporary_email);
    if (!accountId) continue;
    const existing = accountEmails.get(accountId);
    if (existing && existing !== row.school_email) {
      throw new OperatorError(`Conflicting school emails mapped to the same account (${accountId}).`);
    }
    accountEmails.set(accountId, row.school_email);
  }

  const kms = options.kmsClient ?? new KMSClient({});
  const nonAllowlist = payload.accountsItems.filter((item) => !String(item.pk ?? "").startsWith("WL#"));
  const newAllowlist: Record<string, unknown>[] = [];
  for (const [accountId, email] of accountEmails) {
    const result = await kms.send(new GenerateMacCommand({
      KeyId: options.targetKmsKeyId,
      MacAlgorithm: "HMAC_SHA_256",
      Message: Buffer.from(`classroom-mailbox:v1:${email}`),
    }));
    if (!result.Mac) throw new Error("KMS GenerateMac returned no MAC");
    const pk = `WL#v1#${Buffer.from(result.Mac).toString("base64url")}`;
    const enabled = accountStatus.get(accountId) !== "disabled";
    newAllowlist.push({ pk, id: accountId, enabled });
  }

  const unmatchedAccounts = [...accountStatus.keys()].filter((id) => !accountEmails.has(id)).length;
  return {
    items: [...nonAllowlist, ...newAllowlist],
    rekeyed: true,
    rekeyedCount: newAllowlist.length,
    unmatchedAccounts,
  };
}
