import { adminClient, OperatorError, readRoster, spreadsheetCell } from "./allowlist-client.js";
import { writeExport } from "./export-file.js";

const usage = "Usage: npm run export-allowlist -- students.csv 'ALLOWLIST_EXPORT_ENDPOINT_OUTPUT' class-map.csv --system <id>";

function parseArgs(argv: string[]) {
  const [roster, endpoint, filename, ...rest] = argv;
  if (!roster || !endpoint || !filename || !/^[a-zA-Z0-9_-]+\.csv$/.test(filename)) {
    throw new OperatorError(usage);
  }
  let system: string | undefined;
  for (let i = 0; i < rest.length; i++) {
    if (rest[i] === "--system" && rest[i + 1] && system === undefined) {
      system = rest[++i];
    } else {
      throw new OperatorError(usage);
    }
  }
  return { roster, endpoint, filename, system };
}

async function main() {
  const { roster, endpoint, filename, system } = parseArgs(process.argv.slice(2));
  const post = adminClient(endpoint, "/staff/allowlist-export", system);
  const rows = await readRoster(roster);
  const resultRows: string[] = [];
  let skipped = 0;
  for (let offset = 0; offset < rows.length; offset += 40) {
    const batch = rows.slice(offset, offset + 40);
    const response = await post({ addresses: batch.map(({ address }) => address) });
    if (!response.ok) throw new OperatorError(`Export stopped (HTTP ${response.status}) at CSV record ${batch[0].row}. No CSV was written.`);
    const data = await response.json() as {
      results: { row: number; status: string; alias?: string; rotatingAlias?: string }[];
    };
    if (!Array.isArray(data.results) || data.results.length !== batch.length ||
        data.results.some((item, index) => item?.row !== index + 1)) {
      throw new OperatorError("Export returned an incomplete batch. The previous CSV was not changed.");
    }
    for (const result of data.results) {
      const row = batch[result.row - 1];
      if (!row) throw new Error("Invalid response row");
      if (result.alias && (result.status === "active" || result.status === "pending")) {
        resultRows.push([result.alias, row.address.toLowerCase(), result.status].map(spreadsheetCell).join(","));
        if (result.rotatingAlias) {
          resultRows.push([result.rotatingAlias, row.address.toLowerCase(), "rotating"].map(spreadsheetCell).join(","));
        }
      } else {
        skipped++;
      }
    }
  }
  await writeExport("outputs", filename, resultRows);
  console.log(`Exported ${resultRows.length} mappings; skipped ${skipped} unmatched or disabled records. CSV saved to outputs/${filename}.`);
}

main().catch((error: unknown) => {
  console.error(error instanceof OperatorError ? error.message :
    "Export failed. Check the roster format, AWS credentials, and connectivity.");
  process.exitCode = 1;
});
