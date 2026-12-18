import { get, ephemeral, state } from "./db.js";
import type { Account } from "./db.js";
import { digest, now, validToken } from "./policy.js";

export type RealtimeTokenRecord = {
  pk: string;
  id: string;
  epoch: number;
  expiresAt: number;
};

export type AppSyncLambdaAuthEvent = {
  authorizationToken?: string;
};

export type AppSyncLambdaAuthResponse =
  | { isAuthorized: false }
  | {
    isAuthorized: true;
    handlerContext: { accountId: string };
    ttlOverride: number;
  };

export async function authorizeRealtimeToken(
  token: unknown,
  deps?: {
    getTokenRecord?: (pk: string) => Promise<RealtimeTokenRecord | undefined>;
    getAccount?: (pk: string) => Promise<Account | undefined>;
    nowSeconds?: () => number;
  },
): Promise<AppSyncLambdaAuthResponse> {
  if (!validToken(token)) return { isAuthorized: false };
  const time = (deps?.nowSeconds ?? now)();
  const getTokenRecord = deps?.getTokenRecord ?? ((pk) => get<RealtimeTokenRecord>(ephemeral, pk));
  const getAccount = deps?.getAccount ?? ((pk) => get<Account>(state, pk));

  const record = await getTokenRecord(`RT#${digest(token)}`);
  if (!record || record.expiresAt <= time || typeof record.id !== "string" || !record.id) {
    return { isAuthorized: false };
  }
  const account = await getAccount(`ACCOUNT#${record.id}`);
  if (!account || account.status !== "active" || account.epoch !== record.epoch) {
    return { isAuthorized: false };
  }
  const remaining = Math.max(1, record.expiresAt - time);
  return {
    isAuthorized: true,
    handlerContext: { accountId: account.id },
    // Short cache TTL (max 60s) bounds revocation latency while preventing reconnect storms.
    ttlOverride: Math.min(60, remaining),
  };
}

export async function authorize(event: AppSyncLambdaAuthEvent): Promise<AppSyncLambdaAuthResponse> {
  try {
    return await authorizeRealtimeToken(event?.authorizationToken);
  } catch {
    console.error("Realtime authorizer check failed");
    return { isAuthorized: false };
  }
}
