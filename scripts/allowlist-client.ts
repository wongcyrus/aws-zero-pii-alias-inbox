import { createReadStream } from "node:fs";
import { Sha256 } from "@aws-crypto/sha256-js";
import { defaultProvider } from "@aws-sdk/credential-provider-node";
import { HttpRequest } from "@smithy/protocol-http";
import { SignatureV4 } from "@smithy/signature-v4";
import { parse } from "csv-parse";

export class OperatorError extends Error {}

export async function readRoster(file: string) {
  const parser = createReadStream(file).on("error", (error) => parser.destroy(error)).pipe(parse({
    bom: true, trim: true, skip_empty_lines: true, max_record_size: 2048,
  }));
  const rows: { address: string; row: number }[] = [];
  let number = 0;
  for await (const entry of parser) {
    const values: string[] = entry;
    number++;
    if (number === 1) {
      if (values.length !== 1 || values[0] !== "email") {
        throw new OperatorError('The CSV must have exactly one column named "email".');
      }
      continue;
    }
    if (values.length !== 1 || !values[0] || values[0].length > 254 || rows.length >= 10000) {
      throw new OperatorError(`Invalid record or 10,000-address limit reached at CSV record ${number}.`);
    }
    rows.push({ address: values[0], row: number });
  }
  if (!rows.length) throw new OperatorError("The CSV is empty.");
  return rows;
}

import { isSystemId } from "../src/policy.js";

export function adminClient(endpoint: string, route: "/staff/allowlist" | "/staff/allowlist-export", system?: string) {
  const url = new URL(endpoint);
  const region = /^[a-z0-9]+\.execute-api\.(us-east-1)\.amazonaws\.com$/.exec(url.hostname)?.[1];
  let path = url.pathname;
  if (route === "/staff/allowlist-export") {
    if (system !== undefined) {
      if (!isSystemId(system)) throw new OperatorError("System ID must use lowercase letters, digits, and hyphens.");
      if (path === route) path = `${route}/${system}`;
      else if (path !== `${route}/${system}`) throw new OperatorError("Endpoint path does not match the requested --system.");
    } else if (!/^\/staff\/allowlist-export\/[a-z0-9][a-z0-9-]{0,31}$/.test(path)) {
      throw new OperatorError("Specify --system <id> or pass a system-scoped export endpoint URL.");
    }
  } else if (path !== route) {
    throw new OperatorError("Use the matching endpoint output from the CDK stack.");
  }
  if (url.protocol !== "https:" || !region || url.port || url.username || url.password || url.search || url.hash) {
    throw new OperatorError("Use the matching endpoint output from the CDK stack.");
  }
  url.pathname = path;
  const signer = new SignatureV4({ service: "execute-api", region, credentials: defaultProvider(), sha256: Sha256 });
  return async (data: object) => {
    const body = JSON.stringify(data);
    const request = await signer.sign(new HttpRequest({
      hostname: url.hostname, protocol: url.protocol, method: "POST", path: url.pathname,
      headers: { host: url.hostname, "content-type": "application/json" }, body,
    }));
    return fetch(url, {
      method: "POST", headers: request.headers, body, redirect: "error", signal: AbortSignal.timeout(35000),
    });
  };
}

export function spreadsheetCell(value: string) {
  const safe = /^\s*[=+\-@|]/.test(value) || /^[\t\r\n]/.test(value) ? `'${value}` : value;
  return `"${safe.replaceAll('"', '""')}"`;
}
