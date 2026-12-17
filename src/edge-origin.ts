import { timingSafeEqual } from "node:crypto";
import { GetSecretValueCommand, SecretsManagerClient } from "@aws-sdk/client-secrets-manager";

export const edgeOriginHeader = "x-mailbox-origin-proof";

const secrets = new SecretsManagerClient({});
let cachedProof: Promise<string> | undefined;

export function validEdgeOrigin(expected: string, received: string | undefined) {
  if (!expected || !received || received.length !== expected.length) return false;
  const left = Buffer.from(expected);
  const right = Buffer.from(received);
  return left.length === right.length && timingSafeEqual(left, right);
}

export async function expectedEdgeOrigin(): Promise<string | undefined> {
  if (process.env.EDGE_ORIGIN_PROOF !== undefined) return process.env.EDGE_ORIGIN_PROOF;
  const secretId = process.env.EDGE_ORIGIN_PROOF_SECRET;
  if (!secretId) return undefined;
  return cachedProof ??= secrets.send(new GetSecretValueCommand({ SecretId: secretId }))
    .then(({ SecretString }) => {
      if (!SecretString || SecretString.length < 32) throw new Error("Missing edge origin proof");
      return SecretString;
    }).catch(() => {
      cachedProof = undefined;
      throw new Error("Could not load edge origin proof");
    });
}
