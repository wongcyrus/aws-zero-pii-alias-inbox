import { setTimeout as sleep } from "node:timers/promises";
import { adminClient, OperatorError, readRoster } from "./allowlist-client.js";
import { teacherInviteSpacingSeconds } from "../src/invite-policy.js";

type Row = Awaited<ReturnType<typeof readRoster>>[number];
type BatchResult = { results: { row: number; status: string; invite?: string }[]; pacingSeconds?: number };

async function main() {
  const [file, endpoint, option, ...extra] = process.argv.slice(2);
  if (!file || !endpoint || extra.length || (option && !["--revoke", "--invite", "--resend-invite"].includes(option))) {
    console.error("Usage: npm run import-allowlist -- students.csv 'ALLOWLIST_ENDPOINT_OUTPUT' [--invite|--resend-invite|--revoke]");
    return 1;
  }
  const post = adminClient(endpoint, "/staff/allowlist");
  const rows = await readRoster(file);
  const totals: Record<string, number> = Object.create(null);
  const action = option?.slice(2) ?? "import";
  const count = (status: string) => { totals[status] = (totals[status] ?? 0) + 1; };
  const report = (row: Row, status: string) => {
    count(status);
    if (["invalid", "disabled", "missing"].includes(status)) console.error(`CSV record ${row.row}: ${status}`);
  };
  async function send(batch: Row[], operation: string): Promise<BatchResult> {
    const response = await post({ action: operation, addresses: batch.map(({ address }) => address) });
    if (!response.ok) {
      throw new OperatorError(`Upload stopped (HTTP ${response.status}) at CSV record ${batch[0].row}.`);
    }
    const data = await response.json() as BatchResult;
    if (data.results.length !== batch.length || data.results.some((item, index) => item.row !== index + 1)) {
      throw new Error("Unexpected batch results");
    }
    return data;
  }
  const invited: Row[] = [];
  if (action !== "resend-invite") {
    for (let offset = 0; offset < rows.length; offset += 20) {
      const batch = rows.slice(offset, offset + 20);
      const { results } = await send(batch, action === "invite" ? "import" : action);
      for (const result of results) {
        const row = batch[result.row - 1];
        report(row, result.status);
        if (action === "invite" && ["added", "existing"].includes(result.status)) invited.push(row);
      }
    }
  }
  const nextAt = new Map<string, number>();
  const deliveryRows = action === "resend-invite" ? rows : invited;
  if (deliveryRows.length > 1) console.error(`Processing ${deliveryRows.length} invitations with per-domain pacing. Keep this command running.`);
  for (const row of deliveryRows) {
    const school = row.address.slice(row.address.lastIndexOf("@") + 1).toLowerCase();
    const duration = (nextAt.get(school) ?? 0) - Date.now();
    if (duration > 0) await sleep(duration);
    for (let tries = 0; ; tries++) {
      const { results: [item], pacingSeconds } = await send([row], action);
      const spacing = Math.max(teacherInviteSpacingSeconds, pacingSeconds ?? 0) * 1000;
      if (item.invite === "paced" && tries < 12) {
        await sleep(spacing);
        continue;
      }
      if (action === "resend-invite" || item.status === "disabled" || item.status === "missing") report(row, item.status);
      if (item.invite) count(`invite_${item.invite}`);
      if (item.invite === "sent" || item.invite === "failed") nextAt.set(school, Date.now() + spacing);
      if (item.invite === "failed") console.error(`CSV record ${row.row}: delivery could not be confirmed; use --resend-invite for this student if needed.`);
      if (item.invite === "paced") console.error(`CSV record ${row.row}: this domain's sending slot is busy; retry that row later.`);
      if (item.invite === "throttled") console.error(`CSV record ${row.row}: wait a minute before resending to this address.`);
      break;
    }
  }
  console.log(JSON.stringify(totals));
  return totals.invalid || totals.invite_failed || totals.invite_paced || totals.invite_throttled ? 1 : 0;
}

main().then((status) => { process.exitCode = status; }).catch((error: unknown) => {
  console.error(error instanceof OperatorError ? error.message :
    "Import failed. Check the CSV format, AWS credentials, and connectivity. Normal imports and --invite are safe to rerun.");
  process.exitCode = 1;
});
