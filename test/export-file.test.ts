import assert from "node:assert/strict";
import { mkdtemp, readFile, readdir, rm, stat, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { writeExport } from "../scripts/export-file.js";

test("refreshing an export replaces the snapshot and keeps the file private", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "alias-inbox-export-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const filename = "mapping.csv";
  const destination = join(directory, filename);
  const mapping = '"alias@example.org","contact@example.edu"';
  await writeExport(directory, filename, [`${mapping},"pending"`]);
  await writeExport(directory, filename, [`${mapping},"active"`]);
  assert.equal(await readFile(destination, "utf8"), `temporary_email,school_email,status\r\n${mapping},"active"\r\n`);
  assert.equal((await stat(destination)).mode & 0o777, 0o600);
  assert.deepEqual(await readdir(directory), [filename]);
});

test("refreshing a mapping does not overwrite a roster or follow a symlink", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "alias-inbox-export-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const roster = join(directory, "roster.csv");
  const original = "email\ncontact@example.edu\n";
  await writeFile(roster, original);
  await symlink(roster, join(directory, "mapping.csv"));
  for (const filename of ["roster.csv", "mapping.csv"]) {
    await assert.rejects(writeExport(directory, filename, []), /Refusing to overwrite/);
  }
  assert.equal(await readFile(roster, "utf8"), original);
});
