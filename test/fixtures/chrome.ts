import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Readable, Writable } from "node:stream";
import { setTimeout as sleep } from "node:timers/promises";
import type { TestContext } from "node:test";

type Reply = { id?: number; result?: unknown; error?: { message: string } };

export async function headlessChrome(t: TestContext) {
  const profile = await mkdtemp(join(tmpdir(), "alias-inbox-chrome-"));
  const browser = spawn(process.env.CHROME_BIN || "google-chrome", [
    "--headless", "--disable-background-networking", "--no-first-run",
    `--user-data-dir=${profile}`, "--remote-debugging-pipe", "about:blank",
  ], { stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"] });
  const input = browser.stdio[3] as Writable;
  const output = browser.stdio[4] as Readable;
  let sequence = 0;
  let buffered = "";
  let stopped: Error | undefined;
  const pending = new Map<number, (reply: Reply | Error) => void>();
  const closed = new Promise<void>((resolve) => browser.once("close", () => resolve()));
  const stop = (error: Error) => {
    stopped = error;
    for (const receive of pending.values()) receive(error);
  };
  browser.once("error", (error) => stop(new Error("Cannot start Chrome; set CHROME_BIN to an installed Chrome executable", { cause: error })));
  browser.once("close", () => stop(new Error("Chrome closed its debugging pipe")));
  input.on("error", stop);
  output.setEncoding("utf8");
  output.on("data", (chunk: string) => {
    buffered += chunk;
    const records = buffered.split("\0");
    buffered = records.pop()!;
    for (const record of records) {
      const reply = JSON.parse(record) as Reply;
      if (reply.id !== undefined) pending.get(reply.id)?.(reply);
    }
  });
  t.after(async () => {
    browser.kill();
    await closed;
    await rm(profile, { recursive: true, force: true });
  });

  function call<T>(method: string, params: object = {}, sessionId?: string): Promise<T> {
    if (stopped) return Promise.reject(stopped);
    const id = ++sequence;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error(`Chrome timed out: ${method}`));
      }, 8000);
      pending.set(id, (reply) => {
        clearTimeout(timer);
        pending.delete(id);
        if (reply instanceof Error) reject(reply);
        else if (reply.error) reject(new Error(`${method}: ${reply.error.message}`));
        else resolve(reply.result as T);
      });
      input.write(`${JSON.stringify({ id, method, params, sessionId })}\0`);
    });
  }

  const { targetId } = await call<{ targetId: string }>("Target.createTarget", { url: "about:blank" });
  const { sessionId } = await call<{ sessionId: string }>("Target.attachToTarget", { targetId, flatten: true });
  await call("WebAuthn.enable", {}, sessionId);
  await call("WebAuthn.addVirtualAuthenticator", { options: {
    protocol: "ctap2", transport: "internal", hasResidentKey: true,
    hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true,
  } }, sessionId);
  const evaluate = async <T>(expression: string) => {
    const response = await call<{ result: { value: T }; exceptionDetails?: { text: string } }>(
      "Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true, userGesture: true }, sessionId,
    );
    assert.ok(!response.exceptionDetails, response.exceptionDetails?.text);
    return response.result.value;
  };
  const wait = async (label: string, expression: string) => {
    for (let attempt = 0; attempt < 120; attempt++) {
      if (await evaluate(expression)) return;
      await sleep(100);
    }
    assert.fail(`Browser did not reach: ${label}`);
  };
  const click = async (selector: string) => {
    assert.ok(await evaluate(`(() => {
      const el = document.querySelector(${JSON.stringify(selector)});
      if (!el?.getClientRects().length || el.disabled) return false;
      el.click();
      return true;
    })()`), `Not clickable: ${selector}`);
  };
  const fill = async (selector: string, value: string) => {
    await evaluate(`document.querySelector(${JSON.stringify(selector)}).value = ${JSON.stringify(value)}`);
  };
  const navigate = async (url: string) => {
    const result = await call<{ errorText?: string }>("Page.navigate", { url }, sessionId);
    assert.equal(result.errorText, undefined);
  };
  return { click, evaluate, fill, navigate, wait };
}
