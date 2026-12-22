import { randomBytes } from "node:crypto";
import { chmodSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { pathToFileURL } from "node:url";
import { parseConfig } from "../infra/mailbox-stack.js";
import {
  randomConciergeLocalPart,
  randomPullLocalPart,
  randomWebSubdomain,
} from "../src/endpoint-random.js";

export type RandomizeTargets = {
  web?: boolean;
  pull?: boolean;
  concierge?: boolean;
  all?: boolean;
};

export type EndpointField = "webDomain" | "pullLocalPart" | "conciergeLocalPart";

export type EndpointChange = {
  field: EndpointField;
  before?: string;
  after: string;
};

export type RandomizeResult = {
  updated: Record<string, unknown>;
  changes: EndpointChange[];
  webDomainChanged: boolean;
  mailDomain: string;
};

export const usage =
  "Usage: npm run randomize-endpoints -- <config-path> [--web] [--pull] [--concierge] [--all] [--dry-run]";

export function parseRandomizeArgs(argv: readonly string[]): {
  configPath: string;
  targets: RandomizeTargets;
  dryRun: boolean;
} {
  let web = false;
  let pull = false;
  let concierge = false;
  let all = false;
  let dryRun = false;
  const positional: string[] = [];

  for (const arg of argv) {
    if (arg === "--web") {
      web = true;
    } else if (arg === "--pull") {
      pull = true;
    } else if (arg === "--concierge") {
      concierge = true;
    } else if (arg === "--all") {
      all = true;
    } else if (arg === "--dry-run") {
      dryRun = true;
    } else if (arg.startsWith("-")) {
      throw new Error(`Unknown option: ${arg}\n${usage}`);
    } else {
      positional.push(arg);
    }
  }

  if (positional.length !== 1 || !positional[0]) {
    throw new Error(`Expected exactly one config file path.\n${usage}`);
  }
  if (!web && !pull && !concierge && !all) {
    throw new Error(`Specify at least one target (--web, --pull, --concierge, or --all).\n${usage}`);
  }

  return {
    configPath: positional[0],
    targets: { web, pull, concierge, all },
    dryRun,
  };
}

function nextDistinct(generate: () => string, disallowed: readonly (string | undefined)[]): string {
  const blocked = new Set(disallowed.filter((value): value is string => typeof value === "string"));
  for (let attempt = 0; attempt < 8; attempt++) {
    const candidate = generate();
    if (!blocked.has(candidate)) return candidate;
  }
  throw new Error("Failed to generate a distinct random endpoint.");
}

export function randomizeConfigObject(raw: unknown, targets: RandomizeTargets): RandomizeResult {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("Expected mailbox configuration JSON object.");
  }
  const parsed = parseConfig(raw);
  const { web = false, pull = false, concierge = false, all = false } = targets;
  if (!web && !pull && !concierge && !all) {
    throw new Error("Specify at least one target (--web, --pull, --concierge, or --all).");
  }

  if (web && !parsed.webPortal) {
    throw new Error("Cannot randomize webDomain: webPortal is disabled in this configuration.");
  }
  if (pull && !parsed.emailPull) {
    throw new Error("Cannot randomize pullLocalPart: emailPull is disabled in this configuration.");
  }
  if (concierge && !parsed.emailConcierge) {
    throw new Error("Cannot randomize conciergeLocalPart: emailConcierge is disabled in this configuration.");
  }

  const doWeb = web || (all && parsed.webPortal);
  const doPull = pull || (all && parsed.emailPull);
  const doConcierge = concierge || (all && parsed.emailConcierge);

  const updated: Record<string, unknown> = { ...(raw as Record<string, unknown>) };
  const changes: EndpointChange[] = [];

  if (doWeb) {
    const before = typeof updated.webDomain === "string" ? updated.webDomain : undefined;
    const after = nextDistinct(
      () => `${randomWebSubdomain()}.${parsed.zoneName}`,
      [before, parsed.mailDomain],
    );
    updated.webDomain = after;
    changes.push({ field: "webDomain", before, after });
  }

  if (doPull) {
    const before = typeof updated.pullLocalPart === "string" ? updated.pullLocalPart : undefined;
    const otherConcierge = typeof updated.conciergeLocalPart === "string" ? updated.conciergeLocalPart : undefined;
    const after = nextDistinct(randomPullLocalPart, [before, otherConcierge]);
    updated.pullLocalPart = after;
    changes.push({ field: "pullLocalPart", before, after });
  }

  if (doConcierge) {
    const before = typeof updated.conciergeLocalPart === "string" ? updated.conciergeLocalPart : undefined;
    const otherPull = typeof updated.pullLocalPart === "string" ? updated.pullLocalPart : undefined;
    const after = nextDistinct(randomConciergeLocalPart, [before, otherPull]);
    updated.conciergeLocalPart = after;
    changes.push({ field: "conciergeLocalPart", before, after });
  }

  parseConfig(updated);

  return {
    updated,
    changes,
    webDomainChanged: doWeb,
    mailDomain: parsed.mailDomain,
  };
}

function writePrivateJsonAtomic(configPath: string, content: string): void {
  const dir = dirname(configPath);
  const tempPath = join(dir, `.${basename(configPath)}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`);
  try {
    writeFileSync(tempPath, content, { flag: "wx", mode: 0o600 });
    chmodSync(tempPath, 0o600);
    renameSync(tempPath, configPath);
  } catch (error) {
    try {
      unlinkSync(tempPath);
    } catch {
      // Ignore cleanup errors
    }
    throw error;
  }
}

export function randomizeConfigFile(
  configPath: string,
  targets: RandomizeTargets,
  options: { dryRun?: boolean } = {},
): RandomizeResult {
  const raw = JSON.parse(readFileSync(configPath, "utf8")) as unknown;
  const result = randomizeConfigObject(raw, targets);
  if (!options.dryRun) {
    writePrivateJsonAtomic(configPath, `${JSON.stringify(result.updated, null, 2)}\n`);
  }
  return result;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const { configPath, targets, dryRun } = parseRandomizeArgs(process.argv.slice(2));
    const result = randomizeConfigFile(configPath, targets, { dryRun });
    console.log(dryRun ? `Dry run — no changes written to ${configPath}:` : `Updated ${configPath} (mode 0600):`);
    for (const change of result.changes) {
      if (change.field === "webDomain") {
        console.log(`  webDomain: ${change.before ?? "(none)"} -> ${change.after} (https://${change.after})`);
      } else {
        console.log(`  ${change.field}: ${change.before ?? "(none)"} -> ${change.after} (${change.after}@${result.mailDomain})`);
      }
    }
    if (result.webDomainChanged) {
      console.log("");
      console.log("Note: webDomain changed. WebAuthn passkeys are bound to webDomain (rpID), so students will need to re-register passkeys after `cdk deploy` (accounts, aliases, and school email-code sign-in remain intact).");
      console.log("Note: ACM certificates for webDomain appear in public Certificate Transparency logs; randomizing webDomain prevents guessing predictable defaults rather than keeping the hostname secret from CT monitors.");
    }
    if (!dryRun) {
      console.log("");
      console.log(`Next: npx cdk deploy StudentMailbox -c config=${configPath}`);
    }
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  }
}
