import assert from "node:assert/strict";
import { test } from "node:test";
import { digest, opaque } from "../src/policy.js";
import { authorizeRealtimeToken } from "../src/realtime-auth.js";

test("authorizeRealtimeToken grants account-scoped context only for active unexpired matching-epoch tokens", async () => {
  const token = opaque();
  const pk = `RT#${digest(token)}`;
  const now = 1700000000;

  const ok = await authorizeRealtimeToken(token, {
    nowSeconds: () => now,
    getTokenRecord: async (key) => (key === pk ? { pk, id: "acct-1", epoch: 2, expiresAt: now + 900 } : undefined),
    getAccount: async (key) => (key === "ACCOUNT#acct-1" ? { id: "acct-1", alias: "amber-river@inbox.example.edu", status: "active", epoch: 2 } : undefined),
  });
  assert.deepEqual(ok, {
    isAuthorized: true,
    handlerContext: { accountId: "acct-1" },
    ttlOverride: 60,
  });

  // Short remaining lifetime caps ttlOverride below 60s
  const shortTtl = await authorizeRealtimeToken(token, {
    nowSeconds: () => now,
    getTokenRecord: async () => ({ pk, id: "acct-1", epoch: 2, expiresAt: now + 20 }),
    getAccount: async () => ({ id: "acct-1", alias: "amber-river@inbox.example.edu", status: "active", epoch: 2 }),
  });
  assert.deepEqual(shortTtl, {
    isAuthorized: true,
    handlerContext: { accountId: "acct-1" },
    ttlOverride: 20,
  });

  // Expired token rejected
  assert.deepEqual(
    await authorizeRealtimeToken(token, {
      nowSeconds: () => now,
      getTokenRecord: async () => ({ pk, id: "acct-1", epoch: 2, expiresAt: now }),
      getAccount: async () => { throw new Error("should not query account for expired token"); },
    }),
    { isAuthorized: false },
  );

  // Disabled account rejected
  assert.deepEqual(
    await authorizeRealtimeToken(token, {
      nowSeconds: () => now,
      getTokenRecord: async () => ({ pk, id: "acct-1", epoch: 2, expiresAt: now + 300 }),
      getAccount: async () => ({ id: "acct-1", alias: "amber-river@inbox.example.edu", status: "disabled", epoch: 2 }),
    }),
    { isAuthorized: false },
  );

  // Mismatched epoch (after recovery/revocation) rejected
  assert.deepEqual(
    await authorizeRealtimeToken(token, {
      nowSeconds: () => now,
      getTokenRecord: async () => ({ pk, id: "acct-1", epoch: 2, expiresAt: now + 300 }),
      getAccount: async () => ({ id: "acct-1", alias: "amber-river@inbox.example.edu", status: "active", epoch: 3 }),
    }),
    { isAuthorized: false },
  );

  // Malformed token rejected before any DB call
  assert.deepEqual(
    await authorizeRealtimeToken("not-a-valid-token", {
      getTokenRecord: async () => { throw new Error("must not hit DB on invalid token"); },
      getAccount: async () => { throw new Error("must not hit DB on invalid token"); },
    }),
    { isAuthorized: false },
  );
});
