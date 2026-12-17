import { createECDH, createHash } from "node:crypto";
import { GetSecretValueCommand, SecretsManagerClient } from "@aws-sdk/client-secrets-manager";

const client = new SecretsManagerClient({});
let cached: Promise<{ publicKey: string; privateKey: string }> | undefined;

export function deriveVapidKeys(seed: string) {
  const ecdh = createECDH("prime256v1");
  for (let index = 0; ; index++) {
    const key = createHash("sha256").update(`alias-inbox-web-push:${index}:${seed}`).digest();
    try {
      ecdh.setPrivateKey(key);
    } catch (error) {
      if (!(error instanceof RangeError)) throw error;
      continue;
    }
    return { publicKey: ecdh.getPublicKey().toString("base64url"), privateKey: key.toString("base64url") };
  }
}

export function pushKeys() {
  return cached ??= client.send(new GetSecretValueCommand({ SecretId: process.env.PUSH_VAPID_SECRET! }))
    .then(({ SecretString }) => {
      if (!SecretString || SecretString.length < 48) throw new Error("Missing Web Push key seed");
      return deriveVapidKeys(SecretString);
    }).catch(() => {
      cached = undefined;
      throw new Error("Could not load Web Push keys");
    });
}
