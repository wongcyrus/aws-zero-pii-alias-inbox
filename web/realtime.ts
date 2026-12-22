export type RealtimeTokenResponse = {
  httpDns: string;
  realtimeDns: string;
  channel: string;
  token: string;
  expiresAt: number;
};

function base64url(text: string): string {
  return btoa(text).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function createRealtimeClient(params: {
  fetchToken: () => Promise<RealtimeTokenResponse>;
  onNewMail: () => void;
}) {
  let enabled = false;
  let active = false;
  let socket: WebSocket | null = null;
  let reconnectTimer: number | undefined;
  let keepAliveTimer: number | undefined;
  let refreshTokenTimer: number | undefined;
  let backoffMs = 1000;
  let generation = 0;

  function clearTimers() {
    if (reconnectTimer !== undefined) { window.clearTimeout(reconnectTimer); reconnectTimer = undefined; }
    if (keepAliveTimer !== undefined) { window.clearTimeout(keepAliveTimer); keepAliveTimer = undefined; }
    if (refreshTokenTimer !== undefined) { window.clearTimeout(refreshTokenTimer); refreshTokenTimer = undefined; }
  }

  function closeSocket() {
    clearTimers();
    if (socket) {
      const s = socket;
      socket = null;
      s.onopen = null;
      s.onmessage = null;
      s.onerror = null;
      s.onclose = null;
      try { s.close(1000); } catch {}
    }
  }

  function resetKeepAlive(timeoutMs: number, expectedGen: number) {
    if (keepAliveTimer !== undefined) window.clearTimeout(keepAliveTimer);
    keepAliveTimer = window.setTimeout(() => {
      if (generation !== expectedGen) return;
      closeSocket();
      scheduleReconnect();
    }, Math.max(15_000, timeoutMs + 5_000));
  }

  function scheduleReconnect() {
    if (!active || !enabled || document.hidden) return;
    if (reconnectTimer !== undefined) return;
    const delay = backoffMs;
    backoffMs = Math.min(30_000, backoffMs * 2);
    reconnectTimer = window.setTimeout(() => {
      reconnectTimer = undefined;
      void connect();
    }, delay);
  }

  async function connect() {
    if (!active || !enabled || document.hidden) return;
    closeSocket();
    const gen = ++generation;

    let grant: RealtimeTokenResponse;
    try {
      grant = await params.fetchToken();
    } catch {
      if (generation === gen) scheduleReconnect();
      return;
    }
    if (generation !== gen || !active || !enabled || document.hidden) return;
    if (!grant.httpDns || !grant.realtimeDns) {
      scheduleReconnect();
      return;
    }

    const authHeader = { host: grant.httpDns, Authorization: grant.token };
    const subprotocol = `header-${base64url(JSON.stringify(authHeader))}`;
    let ws: WebSocket;
    try {
      ws = new WebSocket(`wss://${grant.realtimeDns}/event/realtime`, ["aws-appsync-event-ws", subprotocol]);
    } catch {
      scheduleReconnect();
      return;
    }
    socket = ws;
    let keepAliveMs = 300_000;
    const subId = crypto.randomUUID ? crypto.randomUUID() : `sub-${Date.now()}-${Math.random().toString(36).slice(2)}`;

    ws.onopen = () => {
      if (generation !== gen) return;
      ws.send(JSON.stringify({ type: "connection_init" }));
      resetKeepAlive(keepAliveMs, gen);
    };

    ws.onmessage = (event) => {
      if (generation !== gen || typeof event.data !== "string") return;
      let msg: { type?: string; connectionTimeoutMs?: number };
      try { msg = JSON.parse(event.data); } catch { return; }

      if (msg.type === "connection_ack") {
        backoffMs = 1000;
        if (typeof msg.connectionTimeoutMs === "number" && msg.connectionTimeoutMs > 0) {
          keepAliveMs = msg.connectionTimeoutMs;
        }
        resetKeepAlive(keepAliveMs, gen);
        ws.send(JSON.stringify({
          type: "subscribe",
          id: subId,
          channel: grant.channel,
          authorization: authHeader,
        }));
        // Proactively rotate before the 15-minute subscribe token expires
        const msUntilRotate = Math.max(60_000, (grant.expiresAt * 1000) - Date.now() - 120_000);
        refreshTokenTimer = window.setTimeout(() => {
          if (generation === gen && active && !document.hidden) void connect();
        }, msUntilRotate);
        return;
      }

      if (msg.type === "ka") {
        resetKeepAlive(keepAliveMs, gen);
        return;
      }

      if (msg.type === "data") {
        resetKeepAlive(keepAliveMs, gen);
        params.onNewMail();
        return;
      }

      if (msg.type === "connection_error" || msg.type === "subscribe_error") {
        closeSocket();
        scheduleReconnect();
      }
    };

    ws.onerror = () => {
      if (generation !== gen) return;
      closeSocket();
      scheduleReconnect();
    };

    ws.onclose = () => {
      if (generation !== gen) return;
      socket = null;
      clearTimers();
      scheduleReconnect();
    };
  }

  return {
    configure(next: boolean) {
      enabled = next;
      if (!enabled) {
        generation++;
        closeSocket();
      } else if (active && !document.hidden && !socket) {
        void connect();
      }
    },
    start() {
      active = true;
      backoffMs = 1000;
      if (enabled && !document.hidden) void connect();
    },
    stop() {
      active = false;
      generation++;
      closeSocket();
    },
    onVisibilityChange() {
      if (document.hidden) {
        generation++;
        closeSocket();
      } else if (active && enabled) {
        backoffMs = 1000;
        void connect();
      }
    },
  };
}
