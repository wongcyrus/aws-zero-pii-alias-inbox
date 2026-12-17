import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { mkdtemp, readFile, rm, stat, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import type { GenerateMacCommand, KMSClient } from "@aws-sdk/client-kms";
import {
  decryptBackup, encryptBackup, prepareRestoreItems, readMappingCsv,
  summarizeItems, writePrivateFile,
} from "../scripts/state-backup.js";
import type { BackupPayload } from "../scripts/state-backup.js";

function fakeKms(secret: string) {
  return {
    send: async (cmd: GenerateMacCommand) => ({
      Mac: createHmac("sha256", secret).update(cmd.input.Message!).digest(),
    }),
  } as unknown as KMSClient;
}

const samplePayload: BackupPayload = {
  version: 1,
  createdAt: "2026-12-17T09:30:00.000Z",
  stackName: "StudentMailbox",
  region: "us-east-1",
  accountId: "111111111111",
  tableName: "StudentMailbox-Accounts",
  kmsKeyId: "old-kms-key-id",
  config: { webDomain: "mailbox.example.edu", mailDomain: "inbox.example.edu" },
  accountsItems: [
    { pk: "WL#v1#old-hmac-value", id: "acct-1", enabled: true },
    { pk: "ACCOUNT#acct-1", id: "acct-1", alias: "cedar-harbor-quartz-linen-orbit@inbox.example.edu", status: "active", epoch: 1 },
    { pk: "ALIAS#cedar-harbor-quartz-linen-orbit@inbox.example.edu", id: "acct-1", system: "github", enabled: true },
    { pk: "CRED#passkey-1", id: "acct-1", epoch: 1, key: "pub", counter: 3 },
    { pk: "REC#rec-hash-1", id: "acct-1", epoch: 1 },
  ],
};

test("offline backup encrypts with AES-256-GCM and rejects wrong passphrases or tampering", () => {
  assert.throws(() => encryptBackup(samplePayload, "short"), /at least 12/);
  const passphrase = "correct-horse-battery-staple";
  const encrypted = encryptBackup(samplePayload, passphrase);
  assert.ok(!encrypted.includes("cedar-harbor"));
  assert.ok(!encrypted.includes("acct-1"));
  assert.deepEqual(decryptBackup(encrypted, passphrase), samplePayload);
  assert.throws(() => decryptBackup(encrypted, "wrong-passphrase-123"), /Could not decrypt/);
  const tampered = JSON.parse(encrypted);
  tampered.ciphertext = `${tampered.ciphertext.slice(0, -4)}AAAA`;
  assert.throws(() => decryptBackup(JSON.stringify(tampered), passphrase), /Could not decrypt/);
});

test("restore preserves items in same account and re-keys allowlist HMACs across AWS accounts", async () => {
  const same = await prepareRestoreItems(samplePayload, { targetKmsKeyId: "old-kms-key-id" });
  assert.equal(same.rekeyed, false);
  assert.deepEqual(same.items, samplePayload.accountsItems);

  await assert.rejects(
    () => prepareRestoreItems(samplePayload, { targetKmsKeyId: "new-kms-key-id", kmsClient: fakeKms("new-key") }),
    /mapping CSV/,
  );

  const dir = await mkdtemp(join(tmpdir(), "alias-backup-test-"));
  try {
    const csv = join(dir, "github-map.csv");
    await writeFile(csv, 'temporary_email,school_email,status\r\n"cedar-harbor-quartz-linen-orbit@inbox.example.edu","student@students.example.edu","active"\r\n');
    const mappings = await readMappingCsv(csv);
    const cross = await prepareRestoreItems(samplePayload, {
      targetKmsKeyId: "new-kms-key-id",
      extraMappings: mappings,
      kmsClient: fakeKms("new-key-secret"),
    });
    assert.equal(cross.rekeyed, true);
    assert.equal(cross.rekeyedCount, 1);
    assert.equal(cross.unmatchedAccounts, 0);
    const expectedHmac = createHmac("sha256", "new-key-secret")
      .update("classroom-mailbox:v1:student@students.example.edu")
      .digest("base64url");
    assert.ok(!cross.items.some((item) => item.pk === "WL#v1#old-hmac-value"));
    assert.deepEqual(cross.items.find((item) => String(item.pk).startsWith("WL#")), {
      pk: `WL#v1#${expectedHmac}`, id: "acct-1", enabled: true,
    });
    assert.deepEqual(summarizeItems(cross.items), {
      allowlist: 1, accounts: 1, aliases: 1, passkeys: 1, recoveryCodes: 1, other: 0,
    });
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("private backup file writer sets 0600 permissions and refuses overwrite or symlink targets", async () => {
  const dir = await mkdtemp(join(tmpdir(), "alias-backup-file-"));
  try {
    const out = join(dir, "out.bak.enc");
    await writePrivateFile(out, "secret");
    assert.equal((await stat(out)).mode & 0o777, 0o600);
    assert.equal(await readFile(out, "utf8"), "secret");
    await assert.rejects(() => writePrivateFile(out, "new"), /Refusing to overwrite/);
    const link = join(dir, "link.bak.enc");
    await symlink(out, link);
    await assert.rejects(() => writePrivateFile(link, "new", true), /non-regular file/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
