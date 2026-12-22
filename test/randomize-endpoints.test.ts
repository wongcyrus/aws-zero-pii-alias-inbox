import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { chmodSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { parseConfig } from "../infra/mailbox-stack.js";
import {
  parseRandomizeArgs,
  randomizeConfigFile,
  randomizeConfigObject,
} from "../scripts/randomize-endpoints.js";
import { isServiceLocalPart } from "../src/concierge-policy.js";
import {
  isCustomWebSubdomain,
  randomConciergeLocalPart,
  randomPullLocalPart,
  randomWebSubdomain,
} from "../src/endpoint-random.js";

function sampleRawConfig(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    zoneId: "Z00000000000000000000",
    zoneName: "example.edu",
    webPortal: true,
    emailPull: true,
    emailConcierge: true,
    webDomain: "web-111111111111.example.edu",
    mailDomain: "inbox.example.edu",
    pullLocalPart: "pull-222222222222",
    conciergeLocalPart: "ask-333333333333",
    schoolDomains: ["students.example.edu"],
    captchaProtection: true,
    manageSenderDmarc: false,
    webPush: false,
    systems: [{ id: "classroom-app", label: "Classroom app" }],
    senders: [
      {
        system: "classroom-app",
        domain: "login.example.org",
        label: "Classroom app",
        linkHosts: ["login.example.org"],
        linkPathPrefixes: ["/auth/verify"],
        codeLength: 6,
      },
    ],
    ...overrides,
  };
}

test("endpoint-random generators produce validated 48-bit random identifiers", () => {
  const webA = randomWebSubdomain();
  const webB = randomWebSubdomain();
  assert.equal(webA.length, 16);
  assert.match(webA, /^web-[0-9a-f]{12}$/);
  assert.ok(isCustomWebSubdomain(webA));
  assert.notEqual(webA, webB);

  const pullA = randomPullLocalPart();
  const pullB = randomPullLocalPart();
  assert.equal(pullA.length, 17);
  assert.match(pullA, /^pull-[0-9a-f]{12}$/);
  assert.ok(isServiceLocalPart(pullA));
  assert.notEqual(pullA, pullB);

  const askA = randomConciergeLocalPart();
  const askB = randomConciergeLocalPart();
  assert.equal(askA.length, 16);
  assert.match(askA, /^ask-[0-9a-f]{12}$/);
  assert.ok(isServiceLocalPart(askA));
  assert.notEqual(askA, askB);
  assert.notEqual(pullA, askA);
});

test("isCustomWebSubdomain accepts valid 6-32 char labels and rejects predictable or invalid labels", () => {
  for (const good of ["web-a1b2c3d4e5f6", "a1234b", "class-9k4m2p", `a${"b".repeat(30)}c`]) {
    assert.equal(isCustomWebSubdomain(good), true, `Expected valid: ${good}`);
  }
  for (const predictable of ["mailbox", "mail", "inbox", "webmail", "portal", "login", "auth", "admin", "www"]) {
    assert.equal(isCustomWebSubdomain(predictable), false, `Expected predictable rejection: ${predictable}`);
  }
  for (const invalid of [
    "",
    "abcde",
    `a${"b".repeat(31)}c`,
    "-abcdef",
    "abcdef-",
    "Web-123456",
    "sub.domain",
    "web_123456",
    "web 123456",
    undefined,
    null,
    123456,
  ]) {
    assert.equal(isCustomWebSubdomain(invalid), false, `Expected invalid rejection: ${String(invalid)}`);
  }
});

test("randomizeConfigObject updates only selected enabled interfaces and preserves all other fields", () => {
  const original = sampleRawConfig();

  const pullAndConcierge = randomizeConfigObject(original, { pull: true, concierge: true });
  assert.equal(pullAndConcierge.webDomainChanged, false);
  assert.equal(pullAndConcierge.updated.webDomain, original.webDomain);
  assert.notEqual(pullAndConcierge.updated.pullLocalPart, original.pullLocalPart);
  assert.notEqual(pullAndConcierge.updated.conciergeLocalPart, original.conciergeLocalPart);
  assert.notEqual(pullAndConcierge.updated.pullLocalPart, pullAndConcierge.updated.conciergeLocalPart);
  assert.deepEqual(Object.keys(pullAndConcierge.updated), Object.keys(original));
  assert.deepEqual(pullAndConcierge.updated.senders, original.senders);
  assert.deepEqual(pullAndConcierge.updated.systems, original.systems);
  assert.equal(pullAndConcierge.updated.zoneId, original.zoneId);
  assert.doesNotThrow(() => parseConfig(pullAndConcierge.updated));

  const webOnly = randomizeConfigObject(original, { web: true });
  assert.equal(webOnly.webDomainChanged, true);
  assert.match(String(webOnly.updated.webDomain), /^web-[0-9a-f]{12}\.example\.edu$/);
  assert.notEqual(webOnly.updated.webDomain, original.webDomain);
  assert.equal(webOnly.updated.pullLocalPart, original.pullLocalPart);
  assert.equal(webOnly.updated.conciergeLocalPart, original.conciergeLocalPart);
  assert.doesNotThrow(() => parseConfig(webOnly.updated));

  const allThree = randomizeConfigObject(original, { all: true });
  assert.equal(allThree.webDomainChanged, true);
  assert.equal(allThree.changes.length, 3);
  assert.notEqual(allThree.updated.webDomain, original.webDomain);
  assert.notEqual(allThree.updated.pullLocalPart, original.pullLocalPart);
  assert.notEqual(allThree.updated.conciergeLocalPart, original.conciergeLocalPart);
  assert.doesNotThrow(() => parseConfig(allThree.updated));
});

test("randomizeConfigObject rejects disabled targets and scopes --all strictly to enabled interfaces", () => {
  const emailOnly = sampleRawConfig({
    webPortal: false,
    emailPull: true,
    emailConcierge: false,
  });
  delete emailOnly.webDomain;
  delete emailOnly.conciergeLocalPart;

  assert.throws(() => randomizeConfigObject(emailOnly, { web: true }), /webPortal is disabled/);
  assert.throws(() => randomizeConfigObject(emailOnly, { concierge: true }), /emailConcierge is disabled/);

  const allResult = randomizeConfigObject(emailOnly, { all: true });
  assert.equal(allResult.webDomainChanged, false);
  assert.deepEqual(allResult.changes.map((c) => c.field), ["pullLocalPart"]);
  assert.equal("webDomain" in allResult.updated, false);
  assert.equal("conciergeLocalPart" in allResult.updated, false);
  assert.doesNotThrow(() => parseConfig(allResult.updated));

  const webOnly = sampleRawConfig({
    webPortal: true,
    emailPull: false,
    emailConcierge: false,
  });
  delete webOnly.pullLocalPart;
  delete webOnly.conciergeLocalPart;
  assert.throws(() => randomizeConfigObject(webOnly, { pull: true }), /emailPull is disabled/);
});

test("randomizeConfigFile respects --dry-run and writes mode 0600 on apply", () => {
  const dir = mkdtempSync(join(tmpdir(), "randomize-endpoints-"));
  const filePath = join(dir, "mailbox.config.json");
  try {
    const initial = `${JSON.stringify(sampleRawConfig(), null, 2)}\n`;
    writeFileSync(filePath, initial, { mode: 0o644 });
    chmodSync(filePath, 0o644);

    const dry = randomizeConfigFile(filePath, { all: true }, { dryRun: true });
    assert.equal(dry.changes.length, 3);
    assert.equal(readFileSync(filePath, "utf8"), initial);

    const applied = randomizeConfigFile(filePath, { web: true, pull: true });
    assert.equal(applied.webDomainChanged, true);
    assert.equal(applied.changes.length, 2);
    assert.equal(statSync(filePath).mode & 0o777, 0o600);

    const written = JSON.parse(readFileSync(filePath, "utf8")) as Record<string, unknown>;
    assert.equal(written.webDomain, applied.updated.webDomain);
    assert.equal(written.pullLocalPart, applied.updated.pullLocalPart);
    assert.equal(written.conciergeLocalPart, "ask-333333333333");
    assert.doesNotThrow(() => parseConfig(written));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("parseRandomizeArgs validates CLI flags and CLI dry-run prints passkey note when webDomain changes", () => {
  assert.throws(() => parseRandomizeArgs([]), /Expected exactly one config file path/);
  assert.throws(() => parseRandomizeArgs(["mailbox.config.json"]), /Specify at least one target/);
  assert.throws(() => parseRandomizeArgs(["mailbox.config.json", "--bogus"]), /Unknown option/);
  assert.deepEqual(parseRandomizeArgs(["mailbox.config.json", "--pull", "--concierge", "--dry-run"]), {
    configPath: "mailbox.config.json",
    targets: { web: false, pull: true, concierge: true, all: false },
    dryRun: true,
  });

  const dir = mkdtempSync(join(tmpdir(), "randomize-cli-"));
  const filePath = join(dir, "mailbox.config.json");
  try {
    writeFileSync(filePath, `${JSON.stringify(sampleRawConfig(), null, 2)}\n`, { mode: 0o600 });
    const webOut = execFileSync("npx", ["--no-install", "tsx", "scripts/randomize-endpoints.ts", filePath, "--web", "--dry-run"], {
      encoding: "utf8",
    });
    assert.match(webOut, /Dry run/);
    assert.match(webOut, /webDomain:/);
    assert.match(webOut, /WebAuthn passkeys/);

    const pullOut = execFileSync("npx", ["--no-install", "tsx", "scripts/randomize-endpoints.ts", filePath, "--pull", "--dry-run"], {
      encoding: "utf8",
    });
    assert.match(pullOut, /pullLocalPart:/);
    assert.doesNotMatch(pullOut, /WebAuthn passkeys/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
