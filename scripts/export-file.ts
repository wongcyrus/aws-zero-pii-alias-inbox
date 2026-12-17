import { lstat, mkdir, mkdtemp, readFile, rename, rm, rmdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { OperatorError } from "./allowlist-client.js";

export const exportHeader = "temporary_email,school_email,status";

export async function writeExport(directory: string, filename: string, rows: string[]) {
  await mkdir(directory, { mode: 0o700, recursive: true });
  if (!(await lstat(directory)).isDirectory()) throw new OperatorError("The private outputs directory must not be a symlink.");
  const destination = join(directory, filename);
  const existing = await lstat(destination).catch((error: NodeJS.ErrnoException) => {
    if (error.code !== "ENOENT") throw error;
    return undefined;
  });
  if (existing) {
    if (!existing.isFile() || (await readFile(destination, "utf8")).split(/\r?\n/, 1)[0] !== exportHeader) {
      throw new OperatorError("Refusing to overwrite a file that isn't an existing mapping export.");
    }
  }

  const staging = await mkdtemp(join(directory, ".mapping-"));
  const temporary = join(staging, "export.csv");
  try {
    await writeFile(temporary, `${[exportHeader, ...rows].join("\r\n")}\r\n`, { flag: "wx", mode: 0o600 });
    await rename(temporary, destination);
  } finally {
    await rm(temporary, { force: true });
    await rmdir(staging);
  }
}
