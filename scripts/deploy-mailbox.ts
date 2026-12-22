import { execFileSync } from "node:child_process";
import { resolveNs } from "node:dns/promises";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { isDeepStrictEqual } from "node:util";
import { enabledInterfaces, parseConfig, type StudentInterfaces } from "../infra/mailbox-stack.js";
import { isConciergeModelMode, isServiceLocalPart, type ConciergeModelMode } from "../src/concierge-policy.js";
import {
  isCustomWebSubdomain,
  randomConciergeLocalPart,
  randomPullLocalPart,
  randomWebSubdomain,
} from "../src/endpoint-random.js";

const region = "us-east-1";
const stack = "StudentMailbox";
const ruleSet = "student-mailbox";

type Zone = { Id: string; Name: string; Config?: { PrivateZone?: boolean } };
type ReceiptRules = {
  Metadata?: { Name: string };
  Rules?: { Name: string; Enabled: boolean; Recipients: string[] }[];
};

const dnsName = (name: string) => name.toLowerCase().replace(/\.$/, "");

export function selectZone(domain: string, zones: Zone[]) {
  const [zone, ...duplicates] = zones.filter((z) => !z.Config?.PrivateZone && dnsName(z.Name) === domain);
  if (!zone || duplicates.length) {
    throw new Error("Expected exactly one public Route 53 hosted zone for the domain in this AWS account.");
  }
  return zone.Id.replace(/^\/hostedzone\//, "");
}

export type QuickstartAddressOptions = {
  webSubdomain?: string;
  pullLocalPart?: string;
  conciergeLocalPart?: string;
};

export function resolveQuickstartAddresses(
  domain: string,
  interfaces: StudentInterfaces,
  addresses: QuickstartAddressOptions | undefined,
  saved: unknown,
): QuickstartAddressOptions | undefined {
  if (saved === undefined) return addresses;
  const savedConfig = parseConfig(saved);
  const resolved: QuickstartAddressOptions = { ...addresses };
  if (interfaces.webPortal && resolved.webSubdomain === undefined && savedConfig.webPortal && savedConfig.webDomain) {
    const suffix = `.${domain}`;
    if (savedConfig.webDomain.endsWith(suffix)) {
      const label = savedConfig.webDomain.slice(0, -suffix.length);
      if (isCustomWebSubdomain(label)) resolved.webSubdomain = label;
    }
  }
  if (interfaces.emailPull && resolved.pullLocalPart === undefined && savedConfig.emailPull && savedConfig.pullLocalPart) {
    resolved.pullLocalPart = savedConfig.pullLocalPart;
  }
  if (interfaces.emailConcierge && resolved.conciergeLocalPart === undefined && savedConfig.emailConcierge && savedConfig.conciergeLocalPart) {
    resolved.conciergeLocalPart = savedConfig.conciergeLocalPart;
  }
  return resolved;
}

export function quickstartConfig(
  domain: string,
  zoneId: string,
  interfaces: StudentInterfaces = { webPortal: true, emailPull: false, emailConcierge: false },
  modelMode?: ConciergeModelMode,
  addresses?: QuickstartAddressOptions,
) {
  const mailDomain = `inbox.${domain}`;
  const { webPortal, emailPull, emailConcierge } = interfaces;
  let webSubdomain: string | undefined;
  if (webPortal) {
    if (addresses?.webSubdomain !== undefined) {
      if (!isCustomWebSubdomain(addresses.webSubdomain)) {
        throw new Error(
          "Invalid webSubdomain. Use a custom non-guessable DNS label (6-32 chars, not a predictable default like mailbox or portal).",
        );
      }
      webSubdomain = addresses.webSubdomain;
    } else {
      webSubdomain = randomWebSubdomain();
    }
  }
  let pullLocalPart = emailPull
    ? (addresses?.pullLocalPart !== undefined ? addresses.pullLocalPart : randomPullLocalPart())
    : undefined;
  let conciergeLocalPart = emailConcierge
    ? (addresses?.conciergeLocalPart !== undefined ? addresses.conciergeLocalPart : randomConciergeLocalPart())
    : undefined;
  if (emailPull && emailConcierge && pullLocalPart === conciergeLocalPart) {
    if (addresses?.conciergeLocalPart === undefined) {
      while (conciergeLocalPart === pullLocalPart) conciergeLocalPart = randomConciergeLocalPart();
    } else if (addresses?.pullLocalPart === undefined) {
      while (pullLocalPart === conciergeLocalPart) pullLocalPart = randomPullLocalPart();
    }
  }
  return parseConfig({
    zoneId,
    zoneName: domain,
    webPortal,
    emailPull,
    emailConcierge,
    ...(webPortal && webSubdomain ? { webDomain: `${webSubdomain}.${domain}` } : {}),
    mailDomain,
    schoolDomains: [domain],
    senders: [{ domain: mailDomain, label: "Alias Inbox test", codeLength: 6, linkHosts: [], linkPathPrefixes: [] }],
    captchaProtection: webPortal,
    manageSenderDmarc: true,
    ...(emailPull && pullLocalPart ? { pullLocalPart } : {}),
    ...(emailConcierge && conciergeLocalPart ? { conciergeLocalPart } : {}),
    ...(modelMode ? { conciergeModelMode: modelMode } : {}),
  });
}

export function assertReceiptSet(set: ReceiptRules, mailDomain: string, mustExist: boolean, conciergeAddress?: string, pullAddress?: string) {
  if (!set.Metadata && !mustExist) return;
  const rules = set.Rules ?? [];
  const expected = [
    { Name: "student-mailbox-inbound", Enabled: true, Recipients: [mailDomain] },
    ...(pullAddress ? [{ Name: "student-mailbox-pull", Enabled: true, Recipients: [pullAddress] }] : []),
    ...(conciergeAddress ? [{ Name: "student-mailbox-concierge", Enabled: true, Recipients: [conciergeAddress] }] : []),
  ];
  if (set.Metadata?.Name !== ruleSet ||
      !isDeepStrictEqual(rules.map(({ Name, Enabled, Recipients }) => ({ Name, Enabled, Recipients })), expected)) {
    throw new Error("The SES receipt rule set is not dedicated to this inbox. Use the advanced deployment instructions.");
  }
}

function aws<T>(...args: string[]): T {
  const output = execFileSync("aws", [...args, "--region", region, "--output", "json", "--no-cli-pager"],
    { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
  return (output.trim() ? JSON.parse(output) : {}) as T;
}

function describeStack(name: string) {
  try {
    return aws<{ Stacks: { Outputs?: { OutputKey: string; OutputValue: string }[] }[] }>(
      "cloudformation", "describe-stacks", "--stack-name", name).Stacks[0];
  } catch (error) {
    if (error && typeof error === "object" && "stderr" in error &&
        typeof error.stderr === "string" && error.stderr.includes(`Stack with id ${name} does not exist`)) return;
    throw error;
  }
}

async function deploy(
  domain: string,
  interfaces: StudentInterfaces,
  modelMode?: ConciergeModelMode,
  addresses?: QuickstartAddressOptions,
) {
  const { Account: account } = aws<{ Account: string }>("sts", "get-caller-identity");
  if (!/^\d{12}$/.test(account)) throw new Error("AWS did not return a valid account ID.");
  const { HostedZones } = aws<{ HostedZones: Zone[] }>("route53", "list-hosted-zones");
  const zoneId = selectZone(domain, HostedZones);
  const dir = "cdk.out-private/domain-setup";
  const path = `${dir}/${account}.json`;
  const saved = existsSync(path) ? JSON.parse(readFileSync(path, "utf8")) : undefined;
  const savedConfig = saved !== undefined ? parseConfig(saved) : undefined;
  const effectiveAddresses = resolveQuickstartAddresses(domain, interfaces, addresses, saved);
  const config = quickstartConfig(domain, zoneId, interfaces, modelMode, effectiveAddresses);
  const pullAddress = config.emailPull && config.pullLocalPart
    ? `${config.pullLocalPart}@${config.mailDomain}` : undefined;
  const conciergeAddress = config.emailConcierge && config.conciergeLocalPart
    ? `${config.conciergeLocalPart}@${config.mailDomain}` : undefined;
  const { DelegationSet } = aws<{ DelegationSet: { NameServers: string[] } }>("route53", "get-hosted-zone", "--id", zoneId);
  const publicServers = await resolveNs(domain).catch(() => []);
  if (!isDeepStrictEqual(publicServers.map(dnsName).sort(), DelegationSet.NameServers.map(dnsName).sort())) {
    throw new Error("Public DNS does not delegate the domain to this hosted zone. Verify delegation before deploying.");
  }

  if (savedConfig !== undefined && !isDeepStrictEqual(savedConfig, config)) {
    throw new Error("The generated config belongs to a different setup or was edited. Use the advanced deployment instructions.");
  }
  const prior = describeStack(stack);
  const describeRules = () => aws<ReceiptRules>("ses", "describe-receipt-rule-set", "--rule-set-name", ruleSet);
  if (prior) {
    const url = prior.Outputs?.find(({ OutputKey }) => OutputKey === "StudentUrl")?.OutputValue;
    const deployedInterfaces = prior.Outputs?.find(({ OutputKey }) => OutputKey === "EnabledInterfaces")?.OutputValue;
    const expectedUrl = config.webPortal && config.webDomain ? `https://${config.webDomain}` : undefined;
    if (url !== expectedUrl || (deployedInterfaces && deployedInterfaces !== enabledInterfaces(config)) || !saved) {
      throw new Error("An existing stack is not managed by this quick setup. Use its original deployment configuration.");
    }
  } else {
    const { ResourceRecordSets } = aws<{ ResourceRecordSets: { Name: string }[] }>(
      "route53", "list-resource-record-sets", "--hosted-zone-id", zoneId);
    const hosts = [config.mailDomain, ...(config.webPortal && config.webDomain ? [config.webDomain] : [])];
    if (ResourceRecordSets.some(({ Name }) => hosts.some((host) =>
      dnsName(Name) === host || dnsName(Name).endsWith(`.${host}`)))) {
      throw new Error("The selected mailbox subdomains already have DNS records. Use the advanced deployment instructions.");
    }
    const { RuleSets } = aws<{ RuleSets: { Name: string }[] }>("ses", "list-receipt-rule-sets");
    if (RuleSets.some(({ Name }) => Name === ruleSet)) {
      throw new Error("The default SES receipt rule set already exists. Use the advanced deployment instructions.");
    }
  }
  const active = () => aws<ReceiptRules>("ses", "describe-active-receipt-rule-set");
  const current = active();
  if (!prior && current.Metadata) {
    throw new Error("SES already has an active receipt rule set. Use the advanced deployment instructions to preserve mail delivery.");
  }
  assertReceiptSet(current, config.mailDomain, false, conciergeAddress, pullAddress);

  if (!prior) {
    process.umask(0o077);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    if (saved === undefined) writeFileSync(path, `${JSON.stringify(config, null, 2)}\n`, { flag: "wx", mode: 0o600 });
    const run = (command: string, args: string[]) => execFileSync(command, args, { stdio: "inherit" });
    if (!describeStack("CDKToolkit")) run("npx", ["--no-install", "cdk", "bootstrap", `aws://${account}/${region}`]);
    run("npm", ["run", "build"]);
    const assembly = `${dir}/${account}-assembly`;
    run("npx", ["--no-install", "cdk", "synth", "--strict", "--quiet", "-c", `config=${path}`, "--output", assembly]);
    run("npx", ["--no-install", "cdk", "diff", stack, "--app", assembly]);
    run("npx", ["--no-install", "cdk", "deploy", stack, "--app", assembly, "--require-approval", "broadening",
      "--outputs-file", `${dir}/${account}-outputs.json`]);
  }

  assertReceiptSet(describeRules(), config.mailDomain, true, conciergeAddress, pullAddress);
  const beforeActivation = active();
  assertReceiptSet(beforeActivation, config.mailDomain, false, conciergeAddress, pullAddress);
  if (!beforeActivation.Metadata) {
    aws("ses", "set-active-receipt-rule-set", "--rule-set-name", ruleSet);
  }
  assertReceiptSet(active(), config.mailDomain, true, conciergeAddress, pullAddress);
  const targetSummary = [config.webPortal && config.webDomain ? `https://${config.webDomain}` : undefined,
    pullAddress, conciergeAddress].filter(Boolean).join(" and ");
  console.log(`Deployed (${enabledInterfaces(config)}) ${targetSummary} and verified the dedicated SES receipt rule set is active.`);
  console.log("Wait for SES DKIM and DNS propagation before testing mail. Production sending access is subject to AWS approval.");
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const args = process.argv.slice(2);
  let webPortal = false;
  let emailPull = false;
  let emailConcierge = false;
  let modelMode: ConciergeModelMode | undefined;
  let webSubdomain: string | undefined;
  let pullLocalPart: string | undefined;
  let conciergeLocalPart: string | undefined;
  const positional: string[] = [];
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--web") {
      webPortal = true;
    } else if (args[i] === "--pull") {
      emailPull = true;
    } else if (args[i] === "--concierge") {
      emailConcierge = true;
    } else if (args[i] === "--model-mode") {
      const value = args[++i];
      if (!isConciergeModelMode(value)) {
        console.error("Invalid --model-mode value. Use: nova2 | ergo | nova2-ergo-fallback");
        process.exitCode = 1;
        process.exit();
      }
      modelMode = value;
    } else if (args[i] === "--web-subdomain") {
      const value = args[++i];
      if (!isCustomWebSubdomain(value)) {
        console.error("Invalid --web-subdomain value. Use a custom non-guessable DNS label (6-32 chars, not a predictable default like mailbox or portal).");
        process.exitCode = 1;
        process.exit();
      }
      webSubdomain = value;
    } else if (args[i] === "--pull-local-part") {
      const value = args[++i];
      if (!isServiceLocalPart(value)) {
        console.error("Invalid --pull-local-part value. Use a non-guessable local part (6-32 chars, not reserved).");
        process.exitCode = 1;
        process.exit();
      }
      pullLocalPart = value;
    } else if (args[i] === "--concierge-local-part") {
      const value = args[++i];
      if (!isServiceLocalPart(value)) {
        console.error("Invalid --concierge-local-part value. Use a non-guessable local part (6-32 chars, not reserved).");
        process.exitCode = 1;
        process.exit();
      }
      conciergeLocalPart = value;
    } else if (args[i] === "--mode") {
      console.error("--mode is no longer supported. Enable any combination of independent interfaces: --web, --pull, --concierge");
      process.exitCode = 1;
      process.exit();
    } else {
      positional.push(args[i]);
    }
  }
  const domain = positional[0]?.toLowerCase().replace(/\.$/, "");
  if (positional.length !== 1 || !domain || (!webPortal && !emailPull && !emailConcierge)) {
    console.error("Usage: npm run deploy:mailbox -- example.edu [--web [--web-subdomain <label>]] [--pull [--pull-local-part <name>]] [--concierge [--concierge-local-part <name>] [--model-mode nova2|ergo|nova2-ergo-fallback]]");
    process.exitCode = 1;
  } else {
    try {
      const interfaces: StudentInterfaces = { webPortal, emailPull, emailConcierge };
      const addresses: QuickstartAddressOptions = { webSubdomain, pullLocalPart, conciergeLocalPart };
      quickstartConfig(domain, "ZEXAMPLE", interfaces, modelMode, addresses);
      await deploy(domain, interfaces, modelMode, addresses);
    } catch (error) {
      console.error(error instanceof Error && !("stderr" in error) && !("status" in error)
        ? error.message : "Deployment command failed. Check your AWS credentials, permissions, and the CDK terminal output.");
      process.exitCode = 1;
    }
  }
}
