import { setTimeout as sleep } from "node:timers/promises";
import { adminClient, OperatorError, readRoster } from "./allowlist-client.js";
import { teacherInviteSpacingSeconds } from "../src/invite-policy.js";
import { isSystemId } from "../src/policy.js";

type Row = Awaited<ReturnType<typeof readRoster>>[number];
type BatchResult = {
  results: { row: number; status: string; invite?: string; notify?: string; expiresAt?: number }[];
  pacingSeconds?: number;
};

const usage = "Usage: npm run import-allowlist -- students.csv 'ALLOWLIST_ENDPOINT_OUTPUT' [--system <id>] [--invite|--resend-invite|--revoke|--rotate|--cutover|--unsuppress] [--grace-days <0..30>|--immediate] [--notify]";

function parseArgs(argv: string[]) {
  const [file, endpoint, ...rest] = argv;
  if (!file || !endpoint) throw new OperatorError(usage);
  let action: string | undefined;
  let system: string | undefined;
  let graceDays: number | undefined;
  let notify = false;
  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i];
    if (["--invite", "--resend-invite", "--revoke", "--rotate", "--cutover", "--unsuppress"].includes(arg)) {
      if (action) throw new OperatorError(usage);
      action = arg.slice(2);
    } else if (arg === "--system") {
      const value = rest[++i];
      if (!value || !isSystemId(value) || system !== undefined) throw new OperatorError(usage);
      system = value;
    } else if (arg === "--grace-days") {
      const raw = rest[++i];
      const value = Number(raw);
      if (!raw || !Number.isInteger(value) || value < 0 || value > 30 || graceDays !== undefined) throw new OperatorError(usage);
      graceDays = value;
    } else if (arg === "--immediate") {
      if (graceDays !== undefined) throw new OperatorError(usage);
      graceDays = 0;
    } else if (arg === "--notify") {
      notify = true;
    } else {
      throw new OperatorError(usage);
    }
  }
  const op = action ?? "import";
  if ((graceDays !== undefined || notify) && op !== "rotate") throw new OperatorError(usage);
  if ((op === "rotate" || op === "cutover") && !system) {
    throw new OperatorError(`--${op} requires --system <id>.`);
  }
  return { file, endpoint, action: op, system, graceDays, notify };
}

async function main() {
  const { file, endpoint, action, system, graceDays, notify } = parseArgs(process.argv.slice(2));
  const post = adminClient(endpoint, "/staff/allowlist");
  const rows = await readRoster(file);
  const totals: Record<string, number> = Object.create(null);
  const count = (status: string) => { totals[status] = (totals[status] ?? 0) + 1; };
  const report = (row: Row, status: string) => {
    count(status);
    if (["invalid", "disabled", "missing"].includes(status)) console.error(`CSV record ${row.row}: ${status}`);
  };
  async function send(batch: Row[], operation: string, extra: Record<string, unknown> = {}): Promise<BatchResult> {
    const response = await post({
      action: operation,
      addresses: batch.map(({ address }) => address),
      ...(system ? { system } : {}),
      ...extra,
    });
    if (!response.ok) {
      throw new OperatorError(`Upload stopped (HTTP ${response.status}) at CSV record ${batch[0].row}.`);
    }
    const data = await response.json() as BatchResult;
    if (data.results.length !== batch.length || data.results.some((item, index) => item.row !== index + 1)) {
      throw new Error("Unexpected batch results");
    }
    return data;
  }

  const extra = action === "rotate" ? { ...(graceDays !== undefined ? { graceDays } : {}), ...(notify ? { notify: true } : {}) } : {};

  if (action === "rotate" && notify) {
    const nextAt = new Map<string, number>();
    if (rows.length > 1) console.error(`Processing ${rows.length} rotations with per-domain email pacing. Keep this command running.`);
    for (const row of rows) {
      const school = row.address.slice(row.address.lastIndexOf("@") + 1).toLowerCase();
      const duration = (nextAt.get(school) ?? 0) - Date.now();
      if (duration > 0) await sleep(duration);
      for (let tries = 0; ; tries++) {
        const { results: [item], pacingSeconds } = await send([row], "rotate", extra);
        const spacing = Math.max(teacherInviteSpacingSeconds, pacingSeconds ?? 0) * 1000;
        if (item.notify === "paced" && tries < 12) {
          await sleep(spacing);
          continue;
        }
        report(row, item.status);
        if (item.notify) count(`notify_${item.notify}`);
        if (item.notify === "sent" || item.notify === "failed") nextAt.set(school, Date.now() + spacing);
        if (item.notify === "failed") console.error(`CSV record ${row.row}: rotation succeeded, but notification email could not be confirmed.`);
        break;
      }
    }
    console.log(JSON.stringify(totals));
    return totals.invalid || totals.notify_failed || totals.notify_paced ? 1 : 0;
  }

  const invited: Row[] = [];
  if (action !== "resend-invite") {
    for (let offset = 0; offset < rows.length; offset += 20) {
      const batch = rows.slice(offset, offset + 20);
      const { results } = await send(batch, action === "invite" ? "import" : action, extra);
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
      if (item.invite === "failed") console.error(`CSV record ${row.row}: delivery could not be confirmed; use --resend-invite if needed.`);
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
    "Import failed. Check the CSV format, AWS credentials, and connectivity. Normal imports, --invite, and graceful --rotate are safe to rerun.");
  process.exitCode = 1;
});
