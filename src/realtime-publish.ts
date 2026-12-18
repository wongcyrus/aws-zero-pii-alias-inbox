import { Sha256 } from "@aws-crypto/sha256-js";
import { defaultProvider } from "@aws-sdk/credential-provider-node";
import { HttpRequest } from "@smithy/protocol-http";
import { SignatureV4 } from "@smithy/signature-v4";

const httpDns = process.env.REALTIME_HTTP_DNS?.trim() || undefined;
const region = process.env.AWS_REGION ?? "us-east-1";

const signer = httpDns
  ? new SignatureV4({ service: "appsync", region, credentials: defaultProvider(), sha256: Sha256 })
  : undefined;

/**
 * Publishes a payload-free "new-mail" wakeup signal to the account's private
 * AppSync Events channel (/inbox/<accountId>). Zero PII, codes, or subjects
 * ever cross the WebSocket; the browser fetches the message over the normal
 * authenticated GET /api/inbox route.
 */
export async function publishInboxEvent(accountId: string): Promise<void> {
  if (!httpDns || !signer) return;
  const body = JSON.stringify({
    channel: `/inbox/${accountId}`,
    events: [JSON.stringify({ type: "new-mail" })],
  });
  try {
    const signed = await signer.sign(new HttpRequest({
      hostname: httpDns,
      protocol: "https:",
      method: "POST",
      path: "/event",
      headers: { host: httpDns, "content-type": "application/json" },
      body,
    }));
    const response = await fetch(`https://${httpDns}/event`, {
      method: "POST",
      headers: signed.headers,
      body,
      redirect: "error",
      signal: AbortSignal.timeout(2000),
    });
    if (!response.ok) {
      console.warn(`AppSync Events publish returned HTTP ${response.status}`);
    }
  } catch {
    console.warn("Could not publish AppSync Events inbox notification");
  }
}
